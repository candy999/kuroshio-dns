'use strict';
// 線路與服務觀測（3.8.0）的頁面測試：公開頁 /line、首頁摘要、詳細頁、設定頁的「線路與服務」分頁。
//
// 一、假資料（一定會跑，不需要執行檔、不需要外網）：自己開一個只服務 data/ 的小網站，API 用 tools/line-fixture.js 的
//     假回應攔截，每一種狀態都打開一次：正常、剛安裝、資料不足、關閉、來源過期、線路整體變慢、串接下游、讀取失敗、
//     黑潮比較差、沒有換過節點的網站、關掉外部來源；桌機 1280、手機 360，深色、淺色。
// 二、真的執行檔（有設 KUROSHIO_BIN 才跑）：啟動 kuroshio，檢查 /line、/api/public/line、/api/linewatch 接得起來。
//
//   node tools/line-e2e.js
//   KUROSHIO_BIN=path/to/kuroshio SHOTS=screenshots-line node tools/line-e2e.js
const { chromium } = require('playwright');
const { spawn } = require('child_process');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');
const FX = require('./line-fixture.js');
const { checkOtherParts } = require('./flow-check.js');

const ROOT = path.resolve(__dirname, '..');
const DATA = path.join(ROOT, 'data');
const BIN = process.env.KUROSHIO_BIN ? path.resolve(process.env.KUROSHIO_BIN) : null;
const SHOTS = path.resolve(process.env.SHOTS || 'screenshots-line');

let pass = 0, fail = 0;
const ok = m => { pass++; console.log(`  ✔ ${m}`); };
const bad = m => { fail++; console.log(`  ✘ ${m}`); };
const check = (cond, m, detail) => (cond ? ok(m) : bad(detail ? `${m}\n     ${detail}` : m));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const freePort = () => new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref(); s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
});
const json = o => ({ status: 200, contentType: 'application/json; charset=utf-8', body: JSON.stringify(o) });

// ---------------------------------------------------------------- 只服務 data/ 的小網站（跟真的網站同一組路徑與 CSP）
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml' };
const PAGES = { '/': 'site/index.html', '/line': 'site/line.html', '/detail/': 'site/detail.html', '/assets/dashboard.js': 'dashboard/dashboard.js', '/assets/dashboard.css': 'dashboard/dashboard.css', '/favicon.svg': 'site/favicon.svg' };
function serve(port) {
    const srv = http.createServer((req, res) => {
        const p = req.url.replace(/\?.*$/, '');
        // 設定頁跟真的一樣：dashboard/、shared/ 掛在設定頁底下，CSP 不准行內樣式
        const admin = p.startsWith('/admin/');
        const rel = admin ? p.slice(7) || 'index.html' : null;
        const f = admin ? path.join(DATA, /^(dashboard|shared)\//.test(rel) ? rel : 'admin/' + rel) : PAGES[p] && path.join(DATA, PAGES[p]);
        if (!f || !f.startsWith(DATA) || !fs.existsSync(f)) { res.writeHead(404); res.end(); return; }
        let b = fs.readFileSync(f);
        if (f.endsWith('.html') && !admin) b = b.toString().replace(/\{\{HOST\}\}/g, 'dns.example.com').replace(/\{\{[A-Z_]+\}\}/g, '');
        res.writeHead(200, { 'Content-Type': TYPES[path.extname(f)] || 'application/octet-stream', ...(admin ? { 'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:" } : {}) });
        res.end(b);
    });
    return new Promise(r => srv.listen(port, '127.0.0.1', () => r(srv)));
}

(async () => {
    fs.mkdirSync(SHOTS, { recursive: true });
    const port = await freePort(), srv = await serve(port), BASE = `http://127.0.0.1:${port}`;
    const browser = await chromium.launch();
    const errors = [], outside = [];
    /** 開一頁：固定時間、攔截 API（state 可以中途換掉），記下錯誤與對外請求 */
    const open = async (url, { state = 'normal', scheme = 'dark', width = 1280, tag = state, motion } = {}) => {
        const ctx = await browser.newContext({ viewport: { width, height: width < 500 ? 780 : 900 }, deviceScaleFactor: 1, locale: 'zh-TW', timezoneId: 'Asia/Taipei', colorScheme: scheme, reducedMotion: motion ? 'no-preference' : 'reduce', hasTouch: width < 500 });
        const page = await ctx.newPage(), h = { state, asked: [], page, close: () => ctx.close() };
        await page.clock.install({ time: FX.NOW });
        page.on('pageerror', e => errors.push(`${tag}：${e.message}`));
        page.on('console', m => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errors.push(`${tag}：${m.text()}`); });
        await page.route('**/*', route => {
            const u = new URL(route.request().url());
            if (u.origin !== BASE) { outside.push(u.href); return route.abort(); }
            const isAdmin = u.pathname.endsWith('/api/linewatch');
            if (u.pathname === '/api/public/line' || isAdmin) {
                const range = u.searchParams.get('range'); h.asked.push(range);
                if (h.state === 'error') return route.fulfill({ status: 503, body: 'no' });
                const d = FX.STATES[h.state](range);
                return route.fulfill(json(isAdmin && u.pathname.startsWith('/api') ? FX.admin(d) : FX.pub(d)));
            }
            if (u.pathname === '/api/session') return route.fulfill(json({ auth: false, loggedIn: true, mode: 'cmd', version: '3.8.0', os: 'test', configFile: 'config.json' }));
            if (u.pathname === '/api/config') return route.fulfill(json({ user: {}, defaults: { linewatch: { enabled: 'auto' } } }));
            if (/\/api\//.test(u.pathname)) return route.fulfill({ status: 503, body: '' });   // 其他區塊不在這裡測（讀不到的樣子）
            return route.continue();
        });
        await page.goto(BASE + url);
        return h;
    };
    const ready = p => p.waitForFunction(() => { const r = document.querySelector('.lw'); return r && !r.classList.contains('lw-loading') && !/讀取中/.test(r.textContent); });
    const text = (p, s = 'body') => p.locator(s).innerText();
    const overflow = p => p.evaluate(() => {
        const w = document.documentElement.clientWidth, out = [];
        if (document.documentElement.scrollWidth > w) out.push('整頁 ' + document.documentElement.scrollWidth);
        document.querySelectorAll('.lw *').forEach(e => { const b = e.getBoundingClientRect(); if (b.width && !e.closest('.tbl, .tip, svg') && b.right > w + 1) out.push((e.className || e.tagName) + ' ' + Math.round(b.right)); });
        return out.slice(0, 5).join('、');
    });
    const shot = (p, name) => p.screenshot({ path: path.join(SHOTS, name + '.png'), fullPage: true });
    const BLOCKS = ['現在的狀態', '延遲：原本與黑潮之後', '可用時段', '五項檢查', 'CDN 燈號', '常用服務', '預警紀錄', '追蹤中的網站', '路線狀態', '測速節點', '今天用了多少', '資料來源與對外連線'];
    /** 還沒量到東西時沒有測速節點 */
    const NO_SPEED = BLOCKS.filter(b => b !== '測速節點');
    const visible = p => p.$$eval('.lw-card:not(.kd-hide) :is(h2, h3)', a => a.filter(x => x.offsetParent).map(x => x.textContent));

    try {
        console.log('公開頁 /line：每一種狀態');
        for (const state of ['normal', 'fresh', 'insufficient', 'off', 'stale', 'busy', 'chained', 'error', 'worse', 'nosites', 'extoff'])
            for (const width of [1280, 360]) for (const scheme of ['dark', 'light']) {
                const tag = `${state} ${width} ${scheme}`, { page: p, close } = await open('/line', { state, width, scheme, tag });
                await ready(p);
                const o = await overflow(p), t = await text(p);
                check(!o && !/undefined|NaN|\[object|null|Infinity/.test(t), `${tag}：沒有超出畫面、沒有壞掉的數字`, o || (t.match(/.{0,30}(undefined|NaN|\[object|null|Infinity).{0,30}/) || [''])[0]);
                await shot(p, `line-${state}-${width}-${scheme}`);
                if (width === 1280 && scheme === 'dark') {
                    const v = (await visible(p)).join('｜'), has = (re, m) => check(re.test(t), `${state}：${m}`);
                    if (['normal', 'fresh', 'insufficient', 'stale', 'busy', 'worse', 'nosites', 'extoff'].includes(state)) check(v === (['fresh', 'nosites'].includes(state) ? NO_SPEED : BLOCKS).join('｜'), `${state}：跟後台一樣的區塊都在`, v);
                    if (state === 'normal') { has(/黑潮的可用率\s*99\.76%/, '黑潮的可用率'); has(/＋0\.55\s*個百分點，多了約 45 分鐘可用/, '差多少'); has(/途中自動切換的部分：＋0\.37/, '途中切換的部分'); has(/改用東京/, '圖上標出換節點'); has(/掛了 11 天/, '官方掛很久的寫出天數'); has(/沒有速度資料|9\.4 MB\/s/, '下載速度'); }
                    if (state === 'fresh') { has(/約 30 分鐘後有第一批數字/, '說明多久有資料'); check((await p.$$('.lw-chart svg')).length === 0, 'fresh：沒有空圖'); }
                    if (state === 'insufficient') has(/資料不足\s*已量到 168 個時段/, '資料不足');
                    if (state === 'off') { check(v === '' && (await p.$$('.lw-card:not(.kd-hide)')).length === 1, 'off：只有一張說明卡', v); has(/沒有開啟線路與服務觀測/, '說明'); }
                    if (state === 'stale') { has(/不明（9 小時前的資料）/, '舊的官方資料寫成不明'); check((await p.$$eval('.lw-off .lw-st', a => a.filter(x => /正常|異常|維護/.test(x.textContent)).length)) === 0, 'stale：官方燈號不沿用舊的顏色'); await p.evaluate(() => document.querySelectorAll('#lw-sources details').forEach(x => { x.open = true; })); check(/讀取失敗，上次成功是 9 小時前；60 分鐘後再試|讀取失敗，上次成功是 9 小時前；1 小時後再試/.test(await text(p, '#lw-sources')), 'stale：來源寫出讀取失敗與下次時間'); }
                    if (state === 'busy') has(/線路整體變慢，可能是家裡正在大量使用/, '整條線變慢');
                    if (state === 'chained') { check(v === '同電信其他人的出國延遲｜CDN 燈號｜常用服務｜今天用了多少｜資料來源與對外連線', 'chained：自己量的區塊都收起來', v); has(/這台接在另一台黑潮後面，節點由上游黑潮選擇/, '說明'); check(!/這台量到|黑潮的可用率/.test(t), 'chained：沒有「這台量到」的欄位'); }
                    if (state === 'error') has(/讀不到資料，稍後會自動重試/, '第一次就讀不到');
                    if (state === 'worse') has(/−0\.31\s*個百分點，少了約 26 分鐘可用/, '比較差也照實寫');
                    if (state === 'nosites') has(/目前沒有被黑潮換過節點的網站/, '沒有可以比較的網站');
                    if (state === 'extoff') { check(!/官方公告\n|方形/.test(await text(p, '#lw-cdn')), 'extoff：沒有官方欄'); has(/已關閉/, '來源標示已關閉'); }
                }
                await close();
            }

        console.log('操作');
        {
            const h = await open('/line', { tag: '操作' }), p = h.page;
            await ready(p);
            check(await p.evaluate(() => !window.__xss && !document.querySelector('.lw img')), '外來的 HTML 只當文字顯示');
            check((await text(p)).includes('<img src=x onerror='), '外來的 HTML 看得到原文');
            const links = await p.$$eval('.lw a', a => a.map(x => [x.href, x.target, x.rel]));
            check(links.length > 10 && links.every(l => /^https:\/\/([a-z]+\.status|atlas)\.example\.com\//.test(l[0]) && l[1] === '_blank' && /noopener/.test(l[2])), '官方連結：https、在來源清單裡、另開視窗', JSON.stringify(links.filter(l => !/^https:\/\/([a-z]+\.status|atlas)\.example\.com\//.test(l[0]))));
            // 公開頁：今天的流量與放慢的原因、沒有達到人數門檻的網站不寫名稱與節點
            const pt = await text(p), ptr = await text(p, '#lw-tracked');
            check(/每天上限 80 MB/.test(pt) && /用到八成了/.test(pt) && /只確認連線 3,510 次/.test(pt), '公開頁：今天用了多少流量、為什麼放慢');
            check(/網站 1/.test(ptr) && /192\.0\.2\.10/.test(ptr) && !/192\.0\.2\.40|www\.example\.com/.test(ptr) && /使用者太少的網站/.test(ptr), '公開頁：沒有達到門檻的網站不寫名稱與節點');
            // 網頁開始回應
            const d0 = await p.getAttribute('.lw-chart path', 'd');
            await p.click('[data-v="web"]');
            check(/網頁開始回應，中位數/.test(await p.getAttribute('.lw-chart svg', 'aria-label')) && await p.getAttribute('.lw-chart path', 'd') !== d0 && !(await p.$$('.lw-chart rect[opacity="0.7"]')).length, '切換成網頁開始回應：換一組線，15 分鐘一點不算斷掉');
            await shot(p, 'line-web-1280-dark');
            await p.click('[data-range="7d"]'); await p.waitForTimeout(200); await ready(p);
            check(await p.getAttribute('[data-v="web"]', 'aria-pressed') === 'true' && /沒有資料/.test(await p.textContent('#lw-latency table')), '換期間記得選的種類；以前沒有的時段寫沒有資料');
            await p.click('[data-range="24h"]'); await p.click('[data-v="connect"]'); await p.waitForTimeout(200); await ready(p);
            // 鍵盤十字線
            await p.focus('.lw-chart'); await p.keyboard.press('ArrowLeft'); await p.keyboard.press('ArrowLeft');
            const tip = p.locator('.lw-chart .tip');
            check(/01:\d\d/.test(await tip.innerText()) && /毫秒/.test(await tip.innerText()) && await tip.evaluate(x => getComputedStyle(x).opacity) === '1', '鍵盤左右鍵看得到每一點的數字', await tip.innerText());
            const before = await tip.innerText();
            // 自動更新（60 秒）後提示框還在原來的位置、打開的表格沒有收起來
            await p.evaluate(() => { document.querySelector('#lw-latency details').open = true; });
            const n = h.asked.length; await p.clock.runFor(61000); await p.waitForTimeout(200); await ready(p);
            check(h.asked.length > n, '每 60 秒自動更新');
            check(await tip.innerText() === before && await p.evaluate(() => document.querySelector('#lw-latency details').open), '自動更新不會關掉提示框與打開的表格');
            await p.keyboard.press('Escape'); check(await tip.evaluate(x => x.style.opacity) === '0', 'Esc 關掉提示框');
            // 滑鼠
            await p.locator('.lw-hit').hover(); check(await tip.evaluate(x => x.style.opacity) === '1', '滑鼠移上去有提示框');
            await p.locator('.lw-cells').first().hover(); check(/原本的節點/.test(await p.locator('#lw-slots .tip').innerText()), '可用時段有提示框');
            await p.mouse.move(2, 2);
            check((await p.$$('#lw-latency details tr')).length === 37, '延遲的表格：最近 3 小時');
            for (const [r, s] of [['7d', '7 天'], ['30d', '30 天']]) {
                await p.click(`.kd-seg button:has-text("${s}")`); await p.waitForTimeout(200); await ready(p);
                check(h.asked[h.asked.length - 1] === r && await p.getAttribute(`.kd-seg button[data-range="${r}"]`, 'aria-pressed') === 'true' && !(await overflow(p)), `切換到 ${s}`);
                await shot(p, `line-normal-${r}-1280-dark`);
            }
            // 之後讀不到：保留最後一次的畫面並寫出時間
            h.state = 'error'; await p.clock.runFor(61000); await p.waitForTimeout(200); await ready(p);
            const t = await text(p); check(/讀不到最新的資料，稍後會自動重試。下面是 \d\d:\d\d 的資料/.test(t) && /黑潮的可用率/.test(t), '讀取失敗時保留上一次的畫面');
            await shot(p, 'line-error-after-1280-dark');
            h.state = 'normal'; await p.clock.runFor(61000); await p.waitForTimeout(200); await ready(p);
            check(!(await p.isVisible('.lw-banner')), '恢復後提示消失');
            await p.click('#theme'); check(await p.evaluate(() => document.documentElement.dataset.theme) === 'light', '深淺色切換');
            await p.reload(); await ready(p); check(await p.evaluate(() => document.documentElement.dataset.theme) === 'light', '重新整理後記得深淺色');
            await h.close();
        }
        {
            const { page: p, close } = await open('/line', { width: 360, tag: '手機' }); await ready(p);
            const n = () => p.$$eval('.lw-svc', a => a.filter(x => x.offsetParent).length), a = await n();
            await p.click('.lw-more'); check(a === 10 && await n() > 10, '手機：服務先列 10 個，可以展開', String(a));
            check(!(await overflow(p)), '手機：展開後沒有超出畫面'); await close();
        }

        console.log('首頁摘要');
        for (const [state, scheme, width] of [['normal', 'dark', 1280], ['normal', 'light', 1280], ['normal', 'dark', 360], ['normal', 'light', 360], ['chained', 'dark', 1280], ['fresh', 'dark', 1280], ['worse', 'light', 360], ['off', 'dark', 1280], ['error', 'dark', 1280]]) {
            const tag = `首頁 ${state} ${width} ${scheme}`, h = await open('/', { state, scheme, width, tag }), p = h.page;
            await p.waitForTimeout(400);
            const vis = await p.isVisible('#line');
            if (state === 'off' || state === 'error') { check(!vis && await p.evaluate(() => document.querySelector('#navLine').hidden), `${tag}：整塊與導覽連結不顯示`); await h.close(); continue; }
            const t = await text(p, '#line'), o = await overflow(p);
            check(vis && !o && !/undefined|NaN|null/.test(t) && await p.getAttribute('#line a.btn', 'href') === '/line', `${tag}：顯示摘要與連結`, o || t.slice(0, 200));
            if (state === 'normal') check(h.asked.includes('24h') && h.asked.includes('30d') && /99\.79%/.test(t) && /＋0\.27/.test(t), `${tag}：可用率是最近 30 天的`);
            if (state === 'chained') check(/節點由上游黑潮選擇/.test(t) && !/可用率/.test(t) && !h.asked.includes('30d'), `${tag}：只有說明與官方燈號`);
            if (state === 'worse') check(/−0\.31/.test(t), `${tag}：比較差也照實寫`);
            await p.locator('#line').screenshot({ path: path.join(SHOTS, `home-${state}-${width}-${scheme}.png`) });
            await h.close();
        }

        console.log('首頁的地圖：改走台灣或鄰近國家');
        for (const [width, scheme] of [[1280, 'dark'], [1280, 'light'], [360, 'light']]) {
            const h = await open('/', { width, scheme, tag: `地圖 ${width} ${scheme}` }), p = h.page;
            await p.waitForTimeout(300);
            if (width === 1280 && scheme === 'dark') for (const [ok, m, more] of await checkOtherParts(p, '首頁')) check(ok, m, more);
            await p.evaluate(routes => {
                for (let x = document.getElementById('map'); x; x = x.parentElement) x.hidden = false;
                window.KuroshioDashboard.routeMap(document.getElementById('map'), document.getElementById('mapTable'), [{ pop: 'HKG', count: 21997, fixed: 14629 }, { pop: 'NRT', count: 15891, fixed: 9576 }, { pop: 'LAX', count: 3230, fixed: 1203 }], { TPE: 26000, KHH: 2400 }, document.getElementById('mapNote'), null, routes);
            }, [{ to: 'TW', count: 25408, fromMs: 138, toMs: 4, pops: ['TPE', 'KHH'], from: [{ pop: 'HKG', count: 14629 }] }, { to: 'JP', count: 1030, fromMs: 140, toMs: 34, pops: ['NRT', 'KIX'], from: [{ pop: 'LAX', count: 820 }, { pop: 'SIN', count: 210 }] }, { to: 'HK', count: 240, fromMs: 92, toMs: 22, pops: [], from: [] }]);
            await p.click('.map-seg [data-to="JP"]');
            check(/改走東京約 34 ms，快了 106 ms/.test(await text(p, '.map-say')) && !(await overflow(p)), `地圖 ${width} ${scheme}：切換到日本`, await overflow(p));
            const box = await p.locator('.map-seg button').first().boundingBox(); if (width < 500) check(box.height >= 40, '手機：切換鈕夠大好按', String(box.height));
            check(await p.evaluate(() => localStorage.getItem('kuroshio-map')) === 'JP', `地圖 ${width} ${scheme}：記住上次選的`);
            await p.locator('.card:has(#map)').screenshot({ path: path.join(SHOTS, `map-JP-${width}-${scheme}.png`) });
            await h.close();
        }

        console.log('詳細頁');
        for (const width of [1280, 360]) {
            const h = await open('/detail/', { width, tag: `詳細頁 ${width}` }), p = h.page;
            await p.waitForSelector('#lw-card, .lw .lw-card:not(.kd-hide) h3'); await ready(p);
            const v = await visible(p); check(v.join('｜') === BLOCKS.join('｜'), `詳細頁 ${width}：跟後台一樣的區塊`, v.join('｜'));
            check(await p.$$eval('#line', a => a.length) === 1 && !(await p.$$('.lw .kd-seg [data-range]')).length, `詳細頁 ${width}：用導覽列的期間`);
            await p.click('[data-range="7d"]'); await p.waitForTimeout(300); check(h.asked.includes('7d'), `詳細頁 ${width}：期間一起換`);
            await p.locator('#line').screenshot({ path: path.join(SHOTS, `detail-normal-${width}-dark.png`) }); await h.close();
        }

        console.log('設定頁');
        for (const [state, width, scheme] of [['normal', 1280, 'light'], ['normal', 1280, 'dark'], ['normal', 360, 'light'], ['normal', 360, 'dark'], ['chained', 1280, 'light'], ['off', 1280, 'light'], ['fresh', 1280, 'light']]) {
            const tag = `設定頁 ${state} ${width} ${scheme}`, h = await open('/admin/#line', { state, width, scheme, tag }), p = h.page;
            await p.waitForSelector('#line-root.lw'); await ready(p);
            const v = await visible(p), t = await text(p, '#tab-line'), o = await overflow(p);
            check(!o && !/undefined|NaN|\[object|null/.test(t), `${tag}：沒有超出畫面、沒有壞掉的數字`, o || (t.match(/.{0,30}(undefined|NaN|\[object|null).{0,30}/) || [''])[0]);
            if (state === 'normal') check(v.join('｜') === BLOCKS.join('｜') && /shop\.example\.com/.test(t) && /198\.51\.100\.20/.test(t) && /每天上限 24 MB/.test(t), `${tag}：網站、路線、測速、用量`, v.join('｜'));
            if (state === 'chained') check(!v.includes('追蹤中的網站') && !v.includes('路線狀態') && /想關掉/.test(t), `${tag}：自己量的收起來`, v.join('｜'));
            await shot(p, `admin-${state}-${width}-${scheme}`);
            if (state === 'off') {
                await p.click('.lw-card a.btn'); await p.waitForTimeout(300);
                check(await p.evaluate(() => location.hash) === '#settings?group=linewatch' && await p.isVisible('#tab-settings'), '設定頁 off：「到設定頁開啟」打開設定分頁');
            }
            if (state === 'normal' && width === 1280 && scheme === 'light') {
                await p.click('[data-tab="status"]'); const n = h.asked.length; await p.clock.runFor(130000); check(h.asked.length === n, '設定頁：離開分頁就不再更新');
            }
            await h.close();
        }
        check(!errors.length, '沒有 JavaScript 錯誤（含 CSP 擋下的樣式）', errors.slice(0, 6).join('\n     '));
        check(!outside.length, '沒有對外的請求', outside.slice(0, 5).join('、'));
        await real(browser);
    } catch (e) { bad('測試中斷：' + (e.stack || e)); } finally { await browser.close(); srv.close(); }
    console.log(`\n通過 ${pass}，失敗 ${fail}；截圖在 ${SHOTS}`);
    process.exit(fail ? 1 : 0);
})();

// ---------------------------------------------------------------- 真的執行檔
/** 回應裡頁面一定要有的欄位（少了畫面會缺一塊） */
function shape(d) {
    const miss = [], need = (o, ks, at) => ks.forEach(k => { if (!o || !(k in o)) miss.push(at + k); });
    need(d, ['enabled', 'generatedAt', 'range', 'chainedFromUpstream', 'level', 'levelText', 'summary', 'latency', 'services', 'cdn', 'stages', 'events', 'sources', 'web', 'tracked', 'routes', 'speeds', 'alert', 'budget', 'ext'], '');
    need(d.summary, ['sites', 'slots', 'lineDownSlots', 'orig', 'pinned', 'served', 'verdict', 'deltaPp', 'deltaMinutes', 'switchDeltaPp', 'switches'], 'summary.');
    need(d.latency, ['t0', 'stepSec', 'orig', 'servedTw', 'servedNear'], 'latency.');
    (d.cdn || []).slice(0, 1).forEach(c => need(c, ['id', 'name', 'own', 'pops'], 'cdn[].'));
    (d.services || []).slice(0, 1).forEach(s => need(s, ['id', 'name', 'measured'], 'services[].'));
    (d.sources || []).slice(0, 1).forEach(s => need(s, ['id', 'name', 'url', 'everySec', 'state'], 'sources[].'));
    return miss.join('、');
}
async function real(browser) {
    if (!BIN) { console.log('真的執行檔：沒有設 KUROSHIO_BIN，不跑'); return; }
    console.log(`真的執行檔 ${BIN}`);
    if (!fs.existsSync(BIN)) { bad('找不到執行檔'); return; }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroshio-line-'));
    const [doh, dns, adm] = [await freePort(), await freePort(), await freePort()];
    const cfg = path.join(dir, 'config.json');
    // 不連外：上游指到沒有服務的埠、外部來源關掉；這裡只檢查路徑、格式、頁面接得起來
    fs.writeFileSync(cfg, JSON.stringify({
        listen: { plain: { binds: ['127.0.0.1'], port: dns }, doh: { enabled: true, host: '127.0.0.1', port: doh, tls: false } },
        site: { enabled: true, hostname: 'dns.example.com' }, admin: { port: adm, auth: false, webDir: path.join(DATA, 'admin') }, filter: { enabled: false },
        linewatch: { enabled: true, external: { status: false, atlas: false } }, upstream: { pinned: ['udp://127.0.0.1:9'] },
        access: { dataFile: path.join(DATA, 'geo', 'tw-ip.json') }, system: { persistDir: path.join(dir, 'state'), dataDir: DATA }
    }));
    let out = '', code = null;
    const child = spawn(BIN, ['run', '-c', cfg], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, NO_COLOR: '1' } });
    child.stdout.on('data', d => { out += d; }); child.stderr.on('data', d => { out += d; }); child.on('exit', c => { code = c; });
    const get = (port, p) => new Promise((resolve, reject) => {
        const r = http.get({ host: '127.0.0.1', port, path: p, headers: { Host: port === doh ? 'dns.example.com' : `127.0.0.1:${port}` } }, res => { let b = ''; res.setEncoding('utf8'); res.on('data', c => { b += c; }); res.on('end', () => resolve({ status: res.statusCode, type: res.headers['content-type'] || '', body: b })); });
        r.on('error', reject); r.setTimeout(5000, () => r.destroy(new Error('逾時')));
    });
    const parse = r => { try { return JSON.parse(r.body); } catch (e) { return null; } };
    let ctx;
    try {
        for (let i = 0; i < 200 && code === null && !out.includes('管理 API http'); i++) await sleep(100);
        if (!out.includes('管理 API http')) throw new Error(`kuroshio 沒有啟動（結束碼 ${code}）\n${out.slice(-600)}`);
        const pg = await get(doh, '/line');
        check(pg.status === 200 && /html/.test(pg.type) && /線路與服務觀測/.test(pg.body) && !/\{\{/.test(pg.body), '/line 有內容，佔位文字都換掉了', `${pg.status} ${pg.type}`);
        for (const r of ['24h', '7d', '30d']) {
            const a = await get(doh, '/api/public/line?range=' + r), d = parse(a);
            check(a.status === 200 && d && d.enabled === true && !shape(d), `/api/public/line?range=${r} 的欄位齊全`, `${a.status} ${d ? shape(d) || 'enabled=' + d.enabled : a.body.slice(0, 80)}`);
        }
        const a = await get(adm, '/api/linewatch?range=24h'), d = parse(a) || {};
        check(a.status === 200 && ['tracked', 'routes', 'alert', 'ext', 'budget'].every(k => k in d), '/api/linewatch 的欄位', `${a.status} ${Object.keys(d).join('、')}`);
        ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: 'zh-TW' });
        for (const [name, url] of [['公開頁', `http://127.0.0.1:${doh}/line`], ['設定頁', `http://127.0.0.1:${adm}/#line`]]) {
            const p = await ctx.newPage(), errs = [];
            p.on('pageerror', e => errs.push(e.message));
            await p.goto(url); await p.waitForTimeout(1500);
            const t = await p.evaluate(() => (document.querySelector('.lw') || {}).innerText || '');
            check(!errs.length && /資料來源與對外連線/.test(t) && !/undefined|NaN|\[object/.test(t), `真的執行檔的${name}畫得出來`, errs.join('；') || t.slice(0, 200));
            await p.screenshot({ path: path.join(SHOTS, `real-${name === '公開頁' ? 'line' : 'admin'}.png`), fullPage: true });
        }
    } catch (e) { bad('真的執行檔：' + e.message); } finally {
        if (ctx) await ctx.close();
        if (code === null) { child.kill(); await sleep(800); if (code === null) child.kill('SIGKILL'); }
        fs.rmSync(dir, { recursive: true, force: true });
    }
}
