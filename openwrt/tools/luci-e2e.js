'use strict';
// CI：用 Playwright 實際打開 LuCI 每一頁（簡易與專業模式），檢查沒有 JavaScript 錯誤、內容有出來、可以儲存
//   BASE=http://127.0.0.1:8080 CONTAINER=owrt node openwrt/tools/luci-e2e.js
//   MOCK=1：對著 openwrt/tools/luci-mock.js（沒有 Docker 時在本機跑），UCI 與檔案改從 mock 讀
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const fs = require('fs');

const BASE = process.env.BASE || 'http://127.0.0.1:8080';
const CONTAINER = process.env.CONTAINER || 'owrt';
const SHOTS = process.env.SHOTS || 'screenshots';
// 用法：node luci-e2e.js [candydns|kuroshio]
const NAME = process.argv[2] || 'candydns';
const TITLE = NAME === 'kuroshio' ? /黑潮 DNS/ : /優選 DNS/;
const PAGES = ['status', 'settings', 'filter', 'cdn', 'community', 'advanced', 'log'].concat(NAME === 'kuroshio' ? ['access', 'dashboard'] : []);
const MOCK = !!process.env.MOCK;
const mockGet = async (p) => { const r = await fetch(BASE + p); if (!r.ok) throw new Error(`mock ${p}: HTTP ${r.status}`); return r.text(); };
/** uci -q get <key>；list 用空白隔開 */
const uciGet = async key => (MOCK ? (await mockGet('/__mock/uci?key=' + encodeURIComponent(key))).trim()
    : execFileSync('docker', ['exec', CONTAINER, 'uci', '-q', 'get', key], { encoding: 'utf-8' }).trim());
const readFile = async file => (MOCK ? mockGet('/__mock/file?path=' + encodeURIComponent(file))
    : execFileSync('docker', ['exec', CONTAINER, 'cat', file], { encoding: 'utf-8' }));

let pass = 0, fail = 0;
const ok = m => { pass++; console.log(`  ✔ ${m}`); };
const bad = m => { fail++; console.log(`  ✘ ${m}`); };
// 3.5.3：mock 在網路路徑警告、好友的錯誤原因、上游名稱、事件等欄位放了 HTML（luci-mock.js 的 XSS），要當純文字顯示
const XSS_TEXT = '<img src=x onerror=';

(async () => {
    fs.mkdirSync(SHOTS, { recursive: true });
    const browser = await chromium.launch();
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    let errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('console', m => { if (m.type() === 'error' && !/favicon|Failed to load resource/.test(m.text())) errors.push(m.text()); });

    await page.goto(`${BASE}/cgi-bin/luci/`);
    await page.waitForLoadState('networkidle');
    if (await page.locator('input[name=luci_username]').count()) {
        await page.fill('input[name=luci_username]', 'root');
        await page.fill('input[name=luci_password]', '');
        await page.press('input[name=luci_password]', 'Enter');
        await page.waitForLoadState('networkidle');
    } else {
        // root 沒有密碼時 LuCI 可能直接進入；不是的話印出頁面內容方便除錯
        console.log('（沒有登入表單）', page.url());
        console.log((await page.content()).slice(0, 3000));
    }
    await page.screenshot({ path: `${SHOTS}/login.png`, fullPage: true });

    /** 外來的文字沒有被當成 HTML 執行（mock 的 XSS 字串會把 window.__xss 加 1） */
    const noScript = async label => {
        await page.waitForTimeout(300);   // 讓壞掉的 <img> 有時間觸發 onerror
        const n = await page.evaluate(() => window.__xss || 0).catch(() => 0);
        n ? bad(`${label}：外來的文字被當成 HTML 執行（window.__xss = ${n}）`) : ok(`${label}：外來的文字沒有被當成 HTML`);
    };

    const visit = async (name, mode) => {
        errors = [];
        await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/${name}`);
        await page.waitForLoadState('networkidle');
        await page.waitForFunction(() => { const v = document.querySelector('#view'); return v && !v.querySelector('.spinning') && v.innerText.trim().length > 20; }, null, { timeout: 20000 }).catch(() => {});
        const text = await page.locator('#view').innerText().catch(() => '');
        await page.screenshot({ path: `${SHOTS}/${mode}-${name}.png`, fullPage: true });
        if (errors.length) bad(`${mode} ${name}：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
        else if (!TITLE.test(text)) bad(`${mode} ${name}：內容沒有出來\n     ${text.slice(0, 300)}`);
        else ok(`${mode} ${name}`);
        if (MOCK) await noScript(`${mode} ${name}`);
        return text;
    };

    /**
     * 社群頁（MOCK）：我的身分、每一種好友狀態、資料品質 / 管道 / 違規、每個動作送出的 rpcd 呼叫（路徑與參數）、確認視窗。
     * mock 的 /__mock/calls 記下所有 kuroshio action 呼叫
     */
    const communityMock = async () => {
        const callsSince = async n => JSON.parse(await mockGet('/__mock/calls?since=' + n));
        const card = d => page.locator(`.kuroshio-peer[data-domain="${d}"]`);
        const cardText = async d => (await card(d).innerText().catch(() => '')).replace(/\s+/g, ' ');
        /** 執行 fn，等到 mock 收到一個 action 呼叫，檢查路徑與參數 */
        const expectCall = async (label, fn, path, query) => {
            const n = (await callsSince(0)).length;
            try {
                await fn();
                let got = [];
                for (let i = 0; i < 50 && !got.length; i++) { await page.waitForTimeout(100); got = await callsSince(n); }
                const c = got[0];
                // 3.6.1：common.action 一律帶 rpcd=1（錯誤才看得到原因），其他參數照舊
                const rest = c ? c.query.split('&').filter(x => x !== 'rpcd=1').join('&') : null;
                c && got.length === 1 && c.path === path && /(^|&)rpcd=1$/.test(c.query) && rest === query ? ok(`社群頁：${label} → ${path}${query ? '?' + query : ''}`)
                    : bad(`社群頁：${label} 應該送出 ${path}?${query}，實際 ${JSON.stringify(got)}`);
            } catch (e) { bad(`社群頁：${label} 操作中斷：${e.message.split('\n')[0]}`); }
            await page.waitForTimeout(300);   // 等重新讀取完成
        };
        const button = (d, name) => card(d).getByRole('button', { name, exact: true });
        const confirm = () => page.click('#kuroshio-confirm');

        await page.waitForSelector('.kuroshio-peer', { timeout: 10000 }).catch(() => {});
        // 我的身分
        const st = (await page.locator('#kuroshio-community-status').innerText().catch(() => '')).replace(/\s+/g, ' ');
        /未就緒/.test(st) && /198\.51\.100\.7/.test((await page.locator('#kuroshio-community-problems').innerText().catch(() => ''))) ? ok('社群頁：未就緒時逐條列出問題') : bad(`社群頁：未就緒的問題沒有列出\n     ${st}`);
        // 時間用固定的台灣格式（2026-11-12 10:22），不跟瀏覽器語系（Playwright 預設是英文）
        /已由 friend\.example\.net 於 \d{4}-\d{2}-\d{2} \d{2}:\d{2} 連入確認/.test(st) && !/\b[AP]M\b|\d{1,2}\/\d{1,2}\/\d{4}/.test(st)
            ? ok('社群頁：時間是 YYYY-MM-DD HH:mm（不跟瀏覽器語系）') : bad(`社群頁：時間格式不對\n     ${st}`);
        /doq:\/\/dns\.example\.com:853/.test(st) && /好友 2 待我審核 1 等待對方同意 1 已封鎖 1/.test(st) && /自我檢查/.test(st)
            ? ok('社群頁：對外網址含 DoQ、好友數、自我檢查時間') : bad(`社群頁：我的身分內容不對\n     ${st}`);
        /_kuroshio\.dns\.example\.com TXT "v=k1; fp=719718821"/.test(await page.locator('#kuroshio-community-txt').innerText().catch(() => '')) && /第二管道/.test(st)
            ? ok('社群頁：TXT 記錄建議值') : bad('社群頁：沒有 TXT 記錄建議值');

        // 每一種狀態
        const states = { 'req.example.net': '待我審核', 'friend.example.net': '好友', 'wait.example.com': '等待對方同意', 'spam.example.com': '已封鎖',
            'blockedme.example.net': '對方已封鎖你', 'rejected.example.com': '已拒絕（', 'theyrejected.example.org': '對方拒絕（', 'gone.example.net': '已刪除' };
        for (const d of Object.keys(states)) {
            const b = await card(d).locator('.kuroshio-badge').innerText().catch(() => '');
            b.startsWith(states[d]) ? ok(`社群頁：${d} 狀態「${b}」`) : bad(`社群頁：${d} 狀態應該是 ${states[d]}，實際「${b}」`);
        }
        const fr = await cardText('friend.example.net');
        /收到 420 筆（違規 3）/.test(fr) && /1234 筆/.test(fr) ? ok('社群頁：上次同步收到幾筆（違規）、保存筆數（3.6.8）') : bad(`社群頁：上次同步／保存筆數不對\n     ${fr}`);
        /節點池 97%、網站驗證 90%、上游 DNS 50%（暫停）/.test(fr) && !/跨 CDN/.test(fr) ? ok('社群頁：資料品質（各 kind 分數、暫停、沒試過的不列）') : bad(`社群頁：資料品質不對\n     ${fr}`);
        /DoQ（指定 DoT）/.test(fr) && /透過邀請碼/.test(fr) && /90%（45\/50）/.test(fr) && /AS4780（遠傳）/.test(fr) && /機房\s*TPE/.test(fr) ? ok('社群頁：目前管道、指定管道、加入方式、命中率、業者（AS 號碼與業者名稱）、機房') : bad(`社群頁：好友細節不對\n     ${fr}`);
        (await card('friend.example.net').locator('select.kuroshio-channel').inputValue().catch(() => '')) === 'dot' ? ok('社群頁：指定管道選單顯示目前的指定') : bad('社群頁：指定管道選單不對');
        const ks = await cardText('keyswap.example.org');
        /同步失敗：連線逾時/.test(ks) && /對方版本較舊（v1）/.test(ks) && /NEW0-KEY1-2222/.test(ks) && /成為好友/.test(ks) ? ok('社群頁：最後錯誤、舊版本、待確認的新金鑰') : bad(`社群頁：好友提醒不對\n     ${ks}`);
        /自動封鎖於/.test(await cardText('spam.example.com')) ? ok('社群頁：自動封鎖時間') : bad('社群頁：沒有自動封鎖時間');
        // 3.5.3：好友回的錯誤原因（存起來、每次開頁都顯示）、未就緒的問題、事件紀錄：看得到原文字
        ks.includes(XSS_TEXT) && (await page.locator('#kuroshio-community-problems').innerText().catch(() => '')).includes(XSS_TEXT)
            && (await page.locator('#view').innerText()).includes('同步失敗（' + XSS_TEXT)
            ? ok('社群頁：好友的錯誤原因、問題、事件當純文字顯示') : bad(`社群頁：好友的錯誤原因沒有照原文字顯示\n     ${ks}`);
        await noScript('社群頁（好友清單）');
        // 每種狀態的按鈕
        const btns = async d => (await card(d).locator('.kuroshio-peer-actions button').allInnerTexts()).join(',');
        // 3.6.7：好友與沒有關係的紀錄可以「更改位址」；沒有關係（也沒封鎖）的紀錄可以「刪除紀錄」
        const want = { 'req.example.net': '同意,拒絕,封鎖', 'friend.example.net': '立即同步,刪除,刪除並封鎖,更改位址', 'keyswap.example.org': '立即同步,刪除,刪除並封鎖,更改位址,接受新金鑰',
            'wait.example.com': '取消,更改位址', 'spam.example.com': '解除封鎖', 'blockedme.example.net': '加好友,更改位址,刪除紀錄', 'gone.example.net': '加好友,更改位址,刪除紀錄' };
        for (const d of Object.keys(want)) {
            const b = await btns(d);
            b === want[d] ? ok(`社群頁：${d} 的按鈕 ${b}`) : bad(`社群頁：${d} 的按鈕應該是 ${want[d]}，實際 ${b}`);
        }
        await page.screenshot({ path: `${SHOTS}/simple-community-peers.png`, fullPage: true });

        // 動作與送出的 rpcd 呼叫
        await expectCall('重新檢查', () => page.click('#kuroshio-community-status button:has-text("重新檢查")'), '/api/community/check', '');
        await page.waitForFunction(() => /就緒/.test(document.getElementById('kuroshio-community-status').innerText) && !document.getElementById('kuroshio-community-problems'), null, { timeout: 5000 })
            .then(() => ok('社群頁：重新檢查後重新讀取（變成就緒）'), () => bad('社群頁：重新檢查後沒有重新讀取'));
        // 確認視窗按「取消」不送出
        const n0 = (await callsSince(0)).length;
        await page.click('#kuroshio-community-status button:has-text("更換金鑰")');
        /產生新的身分金鑰並通知所有好友/.test(await page.locator('.modal').innerText().catch(() => '')) ? ok('社群頁：更換金鑰先確認') : bad('社群頁：更換金鑰沒有確認視窗');
        await page.locator('.modal button:has-text("取消")').click();
        await page.waitForTimeout(500);
        (await callsSince(n0)).length === 0 ? ok('社群頁：確認視窗按取消不送出') : bad('社群頁：確認視窗按取消還是送出了');
        await expectCall('更換金鑰（確認）', async () => { await page.click('#kuroshio-community-status button:has-text("更換金鑰")'); await confirm(); }, '/api/community/rotate', '');
        await page.waitForFunction(() => /已換新金鑰，舊金鑰到 .* 前仍有效/.test(document.getElementById('kuroshio-community-status').innerText), null, { timeout: 5000 })
            .then(() => ok('社群頁：金鑰輪替狀態'), () => bad('社群頁：更換金鑰後沒有顯示輪替狀態'));

        await expectCall('拒絕', () => button('req.example.net', '拒絕').click(), '/api/community/reject', 'domain=req.example.net');
        await expectCall('封鎖（確認）', async () => { await button('req.example.net', '封鎖').click(); await confirm(); }, '/api/community/block', 'domain=req.example.net');
        await expectCall('同意', () => button('req.example.net', '同意').click(), '/api/community/accept', 'domain=req.example.net');
        await page.waitForFunction(() => { const c = document.querySelector('.kuroshio-peer[data-domain="req.example.net"]'); return c && c.dataset.rel === 'friend'; }, null, { timeout: 5000 })
            .then(() => ok('社群頁：同意後重新讀取（變成好友）'), () => bad('社群頁：同意後沒有重新讀取'));
        await expectCall('立即同步', () => button('friend.example.net', '立即同步').click(), '/api/community/sync', 'domain=friend.example.net');
        await expectCall('刪除（確認）', async () => { await button('friend.example.net', '刪除').click(); await confirm(); }, '/api/community/delete', 'domain=friend.example.net');
        await expectCall('刪除並封鎖（確認）', async () => { await button('friend.example.net', '刪除並封鎖').click(); await confirm(); }, '/api/community/delete', 'domain=friend.example.net&block=1');
        await expectCall('指定管道 DoQ', () => card('friend.example.net').locator('select.kuroshio-channel').selectOption('doq'), '/api/community/channel', 'domain=friend.example.net&channel=doq');
        await expectCall('指定管道 自動', () => card('friend.example.net').locator('select.kuroshio-channel').selectOption(''), '/api/community/channel', 'domain=friend.example.net&channel=auto');
        await button('keyswap.example.org', '接受新金鑰').click();
        /NEW0-KEY1-2222-3333-4444-5555-6666-7777/.test(await page.locator('.modal').innerText().catch(() => '')) ? ok('社群頁：接受新金鑰的確認視窗顯示新指紋') : bad('社群頁：接受新金鑰的確認視窗沒有新指紋');
        await expectCall('接受新金鑰（確認）', confirm, '/api/community/accept-key', 'domain=keyswap.example.org');
        await expectCall('取消請求', () => button('wait.example.com', '取消').click(), '/api/community/delete', 'domain=wait.example.com');
        await expectCall('解除封鎖', () => button('spam.example.com', '解除封鎖').click(), '/api/community/unblock', 'domain=spam.example.com');
        await expectCall('加好友（已刪除的對象）', () => button('gone.example.net', '加好友').click(), '/api/community/add', 'domain=gone.example.net');
        await expectCall('更改位址（埠 8443）', async () => {
            await button('gone.example.net', '更改位址').click();
            await page.locator('.modal input').fill('8443');
            await page.locator('.modal button:has-text("確定")').click();
        }, '/api/community/address', 'domain=gone.example.net&address=8443');
        await expectCall('刪除紀錄（確認）', async () => { await button('gone.example.net', '刪除紀錄').click(); await confirm(); }, '/api/community/forget', 'domain=gone.example.net');
        // 用網域加好友：失敗時顯示原因、輸入框保留；成功後清空
        await page.fill('#kuroshio-community-add-input', 'bad.example.com');
        await expectCall('新增好友（失敗）', () => page.press('#kuroshio-community-add-input', 'Enter'), '/api/community/add', 'domain=bad.example.com');
        await page.waitForFunction(() => /bad\.example\.com 沒有回應/.test(document.body.innerText), null, { timeout: 5000 })
            .then(() => ok('社群頁：新增好友失敗顯示原因'), () => bad('社群頁：新增好友失敗沒有顯示原因'));
        (await page.inputValue('#kuroshio-community-add-input')) === 'bad.example.com' ? ok('社群頁：失敗時輸入框保留') : bad('社群頁：失敗時輸入框被清空');
        // 3.5.3：好友回的錯誤原因直接進操作提示：當純文字
        await page.fill('#kuroshio-community-add-input', 'xss.example.com');
        await expectCall('新增好友（對方回的原因有 HTML）', () => page.press('#kuroshio-community-add-input', 'Enter'), '/api/community/add', 'domain=xss.example.com');
        await page.waitForFunction(t => document.body.innerText.includes('對方回應 403 ' + t), XSS_TEXT, { timeout: 5000 })
            .then(() => ok('社群頁：操作提示裡對方回的原因當純文字'), () => bad('社群頁：操作提示沒有照原文字顯示對方回的原因'));
        await noScript('社群頁（操作提示）');
        await page.fill('#kuroshio-community-add-input', 'new.example.net');
        await expectCall('新增好友', () => page.click('button:has-text("送出請求")'), '/api/community/add', 'domain=new.example.net');
        (await page.inputValue('#kuroshio-community-add-input')) === '' ? ok('社群頁：送出成功後清空輸入框') : bad('社群頁：送出成功後沒有清空輸入框');
        /收到請求（人工審核）/.test(await page.locator('#view').innerText()) ? ok('社群頁：事件紀錄') : bad('社群頁：沒有事件紀錄');
        await page.screenshot({ path: `${SHOTS}/simple-community-actions.png`, fullPage: true });
    };

    for (const p of PAGES) {
        const text = await visit(p, 'simple');
        // 3.5.2：積極台灣節點（簡易模式也看得到）
        if (NAME === 'kuroshio' && p === 'cdn') /積極台灣節點/.test(text) ? ok('CDN 頁有「積極台灣節點」') : bad('CDN 頁沒有「積極台灣節點」');
        // 3.5.3：追蹤結果（DNS 答案）裡的 HTML 當純文字
        if (NAME === 'kuroshio' && p === 'cdn' && MOCK) {
            await page.fill('input[placeholder="www.example.com"]', 'www.example.com');
            await page.click('button:has-text("追蹤")');
            await page.waitForFunction(t => [].some.call(document.querySelectorAll('#view pre'), x => x.innerText.includes(t)), XSS_TEXT, { timeout: 5000 })
                .then(() => ok('CDN 頁：追蹤結果的 DNS 答案當純文字'), () => bad('CDN 頁：追蹤結果沒有照原文字顯示'));
            await noScript('CDN 頁（追蹤）');
            // 3.6.1：動作失敗時核心的原因照原文字顯示（rpcd=1：錯誤用 200 回、狀態碼放 status），不是「服務沒有回應」
            await page.fill('input[placeholder="www.example.com"]', 'missing.example.com');
            await page.click('button:has-text("重新驗證")');
            await page.waitForFunction(t => [].some.call(document.querySelectorAll('.alert-message'), x => x.innerText.includes('資料庫裡沒有這個網域') && x.innerText.includes(t)), XSS_TEXT, { timeout: 5000 })
                .then(() => ok('CDN 頁：動作失敗時顯示核心的原因（純文字）'), () => bad('CDN 頁：動作失敗時沒有顯示核心的原因'));
            await noScript('CDN 頁（動作失敗）');
        }
        // 黑潮：共用邏輯 kuroshio/ui-core.js（data/shared/ui-core.js）用 ?v=BUILD 載入成全域的 KuroshioUiCore
        if (NAME === 'kuroshio' && p === 'status') {
            const core = await page.evaluate(() => ({ ok: !!(window.KuroshioUiCore && window.KuroshioUiCore.restorePlan),
                src: [].map.call(document.querySelectorAll('script[src*="ui-core.js"]'), s => s.getAttribute('src')) }));
            core.ok && core.src.length === 1 && /\?v=\d/.test(core.src[0]) ? ok(`共用邏輯 ui-core.js 已載入（${core.src[0]}）`) : bad(`共用邏輯 ui-core.js 沒有載入：${JSON.stringify(core)}`);
        }
        // 3.6.1：「更新過濾清單」要等背景的這一次（runId）結束才顯示結果（以前讀不到 rpcd 包著的 runId，按下去就直接寫「已重新下載」）
        // 只在 MOCK 跑：真正的容器按下去會真的下載清單，而且簡易模式的狀態頁沒有這個按鈕
        if (MOCK && NAME === 'kuroshio' && p === 'status') {
            await page.click('button:has-text("更新過濾清單")');
            await page.waitForFunction(() => [].some.call(document.querySelectorAll('.alert-message'), x => x.innerText.includes('過濾清單沒有變化')), null, { timeout: 8000 })
                .then(() => ok('狀態頁：更新過濾清單等背景結束、照結果顯示（沒有變化）'), () => bad('狀態頁：更新過濾清單沒有等背景結果'));
        }
        // 3.7.0：狀態頁的數字點下去，日誌頁的查詢紀錄帶好篩選（真的容器核心沒跑，沒有這些數字）
        if (MOCK && NAME === 'kuroshio' && p === 'status') {
            const href = await page.getAttribute('#view a.kuroshio-tile:has-text("解析失敗")', 'href').catch(() => null);
            /\/log#result=fail$/.test(href || '') ? ok('狀態頁：「解析失敗」連到篩選好的查詢紀錄') : bad('狀態頁：「解析失敗」沒有連結', String(href));
        }
        if (NAME === 'kuroshio' && p === 'log') {
            await page.evaluate(() => { window.location.hash = '#result=blocked&name=ads.example.com'; });
            await page.waitForTimeout(500);
            const got = await page.evaluate(() => [document.querySelector('#view input[placeholder^="網域（包含"]').value, [].some.call(document.querySelectorAll('#view select'), s => s.value === 'blocked')]);
            got[0] === 'ads.example.com' && got[1] ? ok('日誌頁：網址帶的篩選條件填進畫面') : bad('日誌頁：網址帶的篩選條件沒有用', JSON.stringify(got));
        }
        // 3.6.8：日誌頁有查詢紀錄（時間區間、一鍵複製）、「出問題了」標記、帶金鑰的除錯網址
        if (NAME === 'kuroshio' && p === 'log') {
            /查詢紀錄/.test(text) && /出問題了/.test(text) && /帶金鑰的除錯網址/.test(text) && /複製這個區間的全部/.test(text)
                ? ok('日誌頁：查詢紀錄、「出問題了」標記、除錯網址') : bad('日誌頁：少了查詢紀錄／標記／除錯網址');
            // 附註帶 ' ( ) !：rpcd 的白名單不能擋（3.6.8，encodeURIComponent 不編這幾個字）
            await page.fill('#view input[placeholder^="附一句話"]', "luci e2e (it's)!");
            await page.click('#view button:has-text("出問題了")');
            if (MOCK) {
                // mock：按「出問題了」→ 標記出現（送出的附註）→ 刪除（確認視窗）→ 標記不見
                await page.waitForFunction(() => /luci e2e \(it's\)!/.test(document.getElementById('kuroshio-marks').innerText), null, { timeout: 10000 })
                    .then(() => ok('日誌頁：「出問題了」標記新增成功'), () => bad('日誌頁：「出問題了」標記沒有出現'));
                page.once('dialog', d => d.accept());
                await page.click('#kuroshio-marks button:has-text("刪除")').catch(() => {});
                await page.waitForFunction(() => !/luci e2e/.test(document.getElementById('kuroshio-marks').innerText), null, { timeout: 10000 })
                    .then(() => ok('日誌頁：刪除標記'), () => bad('日誌頁：標記刪不掉'));
            } else {
                // 真的容器沒有跑核心：rpcd 要放行這個路徑（回「服務沒有回應」，不是「不允許的路徑」）
                await page.waitForFunction(() => /服務沒有回應|不允許的路徑|參數格式錯誤/.test(document.body.innerText), null, { timeout: 10000 }).catch(() => {});
                const body = await page.textContent('body');
                /服務沒有回應/.test(body) && !/不允許的路徑|參數格式錯誤/.test(body)
                    ? ok('日誌頁：rpcd 放行「出問題了」（核心沒跑時回服務沒有回應）') : bad('日誌頁：rpcd 沒有放行「出問題了」');
            }
        }
        // 黑潮：基本設定頁要有網域與憑證、固定網域 / DDNS、DNR、存放位置
        if (NAME === 'kuroshio' && p === 'settings') {
            /網域與憑證/.test(text) && /綁定網域/.test(text) && /目前憑證/.test(text) ? ok('設定頁：網域與憑證') : bad('設定頁沒有「網域與憑證」');
            /DNR/.test(text) && /DNR 目前狀態/.test(text) ? ok('設定頁：DNR 開關與目前狀態') : bad('設定頁沒有 DNR');
            /存放位置/.test(text) ? ok('設定頁：存放位置') : bad('設定頁沒有「存放位置」');
            /目前的監聽狀態/.test(text) ? ok('設定頁：監聽狀態') : bad('設定頁沒有「目前的監聽狀態」');
            // DNR：rpcd 的 dnr 方法（kuroshio dnr）給的真正結果；mock 是條件符合，真的容器還沒有網域
            const dnr = await page.locator('#kuroshio-dnr').innerText().catch(() => '');
            (MOCK ? /dns\.example\.com/.test(dnr) && /DoH \+ DoH3/.test(dnr) && /192\.168\.1\.1/.test(dnr) : /網域/.test(dnr))
                ? ok('設定頁：DNR 顯示 kuroshio dnr 的結果') : bad(`設定頁：DNR 內容不對\n     ${dnr}`);
        }
        if (NAME === 'kuroshio' && p === 'community') {
            /好友邀請碼/.test(text) && /我的邀請碼/.test(text) && /貼上好友的邀請碼/.test(text) && /新增好友/.test(text)
                ? ok('社群頁：好友邀請碼與手動新增') : bad(`社群頁沒有邀請碼區塊\n     ${text.slice(0, 300)}`);
            if (MOCK) {
                await page.waitForSelector('#kuroshio-invite-code', { timeout: 10000 }).catch(() => {});
                const c1 = await page.inputValue('#kuroshio-invite-code').catch(() => '');
                /^KRS1\./.test(c1) && /^data:image\/svg\+xml/.test(await page.getAttribute('#kuroshio-invite-qr', 'src').catch(() => '') || '')
                    ? ok('社群頁：我的邀請碼與 QR 碼') : bad(`社群頁：邀請碼沒有出來（${c1}）`);
                await page.click('#kuroshio-invite button:has-text("複製邀請碼")');
                await page.waitForFunction(() => /已複製邀請碼|手動選取/.test(document.body.innerText), null, { timeout: 5000 })
                    .then(() => ok('社群頁：複製邀請碼'), () => bad('社群頁：複製邀請碼沒有反應'));
                await page.click('#kuroshio-invite button:has-text("重新產生")');
                await page.click('#kuroshio-invite-confirm');
                await page.waitForFunction(c => { const e = document.getElementById('kuroshio-invite-code'); return e && e.value !== c; }, c1, { timeout: 10000 })
                    .then(() => ok('社群頁：確認後重新產生邀請碼'), () => bad('社群頁：重新產生後邀請碼沒有換'));
                await page.fill('#kuroshio-invite-input', 'KRS1.TYPO');
                await page.click('#kuroshio-invite button:has-text("加好友")');
                await page.waitForSelector('#kuroshio-invite-result', { timeout: 10000 }).catch(() => {});
                /檢查碼不符/.test(await page.locator('#kuroshio-invite-out').innerText().catch(() => '')) ? ok('社群頁：貼上打錯的邀請碼顯示原因') : bad('社群頁：貼上打錯的邀請碼沒有顯示原因');
                await page.fill('#kuroshio-invite-input', ' KRS1.MOCKGOODAAAA ');
                await page.press('#kuroshio-invite-input', 'Enter');
                await page.waitForFunction(() => /已成為好友/.test((document.getElementById('kuroshio-invite-out') || {}).innerText || ''), null, { timeout: 10000 })
                    .then(() => ok('社群頁：貼上邀請碼逐步顯示結果'), () => bad('社群頁：貼上邀請碼沒有顯示結果'));
                await page.screenshot({ path: `${SHOTS}/simple-community-invite.png`, fullPage: true });
                await communityMock();
                if (errors.length) bad(`社群頁操作後 JavaScript 錯誤\n     ${errors.join('\n     ')}`);
            }
        }
        if (NAME === 'kuroshio' && p === 'access') {
            /只開放台灣（建議）/.test(text) && /全開放/.test(text) && /允許名單/.test(text) && /封鎖名單/.test(text) && /一律允許/.test(text) && /VPN/.test(text) && /優先於一切/.test(text)
                ? ok('連線來源頁：模式、名單與說明') : bad(`連線來源頁內容不對\n     ${text.slice(0, 300)}`);
            if (MOCK) /\d{4}-\d{2}-\d{2} 的資料/.test(text) && /57 次/.test(text) && /192\.0\.2\.128\/25/.test(text) ? ok('連線來源頁：資料日期、拒絕次數、被拒絕最多的網段') : bad('連線來源頁沒有目前狀態');
        }
        // 操作區只有服務在執行時才顯示（實機測試的容器裡服務沒有啟動），所以只在模擬環境檢查
        if (NAME === 'kuroshio' && p === 'status' && MOCK) {
            // 3.3.6 路徑檢查：網路路徑區塊、上游的選上原因、路徑不通、經由攔截者
            /網路路徑/.test(text) && /一般 DNS 被路由器 192\.0\.2\.1 上的黑潮（3\.3\.6）接走：評測不測一般 DNS/.test(text) && !/\[object /.test(text)
                ? ok('狀態頁：網路路徑（一般 DNS 被誰接走、提醒）') : bad('狀態頁的網路路徑區塊不對（沒有提醒，或出現 [object …]）');
            // 3.5.3：路上 DNS 回答的版本文字、上游名稱、錯誤紀錄裡的 HTML 當純文字
            (await page.locator('#kuroshio-path').innerText().catch(() => '')).includes('DNS 軟體（' + XSS_TEXT)
                && text.includes('https://xss.example.net/' + XSS_TEXT) && text.includes('上游回應格式錯誤：' + XSS_TEXT)
                ? ok('狀態頁：網路路徑警告、上游、錯誤紀錄的外來文字照原文字顯示') : bad('狀態頁：外來文字沒有照原文字顯示');
            /自動（最快）/.test(text) && /路徑不通，先不用/.test(text) && /經由攔截者/.test(text)
                ? ok('狀態頁：上游的選上原因、路徑不通、經由攔截者') : bad('狀態頁的上游沒有原因 / 路徑標示');
            // 3.4.0：上游所在地區顯示在原因旁邊；串接上游的角色是「串接」。3.5.0：國別標成註冊地（沒有 regionSource 的舊資料也是）
            // 3.5.0 F4：SERVFAIL 與來不及另外計；F12：驗證節流；F8：網域資料的磁碟用量
            /SERVFAIL 2、來不及 5/.test(text) ? ok('狀態頁：上游的 SERVFAIL 與來不及') : bad('狀態頁的上游沒有「SERVFAIL 2、來不及 5」');
            /CDN 驗證減量中/.test(text) && /每分鐘最多 30 個（這台的上限 60）/.test(text) && /磁碟佔用 2\.2 MB（檔案長度合計 1\.7 MB）/.test(text)
                ? ok('狀態頁：CDN 驗證節流與網域資料') : bad('狀態頁沒有 CDN 驗證節流或網域資料的磁碟用量');
            /自動（覆蓋 · 註冊地 JP）/.test(text) && /udp:\/\/192\.168\.1\.1:53\s+串接/.test(text)
                ? ok('狀態頁：上游的地區（覆蓋 · 註冊地 JP）與串接上游') : bad('狀態頁的上游沒有地區或「串接」角色');
            // 3.4.0 串接：下游與上游兩種角色都顯示，句子用 API 給的；沒有任何按鈕
            {
                const chainText = async () => (await page.locator('#kuroshio-chain').innerText().catch(() => '')).replace(/[ \t]+/g, ' ');
                const chainButtons = () => page.locator('#kuroshio-chain button').count();
                let c = await chainText();
                /下游角色/.test(c) && /串接中：上游 192\.168\.1\.1（黑潮 3\.4\.0），評測結果與 CDN 節點由上游提供/.test(c) && /3F2A-91C0-77B1-0C4E-5D21-9A60-E3F8-12AB/.test(c)
                    && /CDN 節點池/.test(c) && /這台留不下副本/.test(c) && /略過的工作（由上游黑潮提供）：DNS 評測、台灣節點池、CDN 網段分類、CDN IP 範圍/.test(c)
                    ? ok('狀態頁：串接（下游角色：串接中、上游指紋、共用結果、略過的工作）') : bad(`狀態頁：串接的下游角色不對\n     ${c.slice(0, 600)}`);
                /上游角色/.test(c) && /提供資料給下游黑潮：目前 2 台/.test(c) && /有啟用「繞過防護」清單時建議關閉 allow_downstream/.test(c)
                    && /9C01-55E2-0A7B-31D4-8F6C-2E90-B135-7A42/.test(c) && /192\.168\.1\.2/.test(c) && /7E44-0C19-D2A8-6B53-1F07-94CE-38A1-E560/.test(c) && /經 NAT/.test(c)
                    ? ok('狀態頁：串接（上游角色：自己的指紋、連上來的下游、經 NAT）') : bad(`狀態頁：串接的上游角色不對\n     ${c.slice(0, 900)}`);
                // 3.5.0：只有「重新檢查上游黑潮」一個按鈕（沒有同意、核准這類按鈕），按了送出 /api/chain/recheck
                const btnText = (await page.locator('#kuroshio-chain button').allInnerTexts()).join(',');
                (await chainButtons()) === 1 && btnText === '重新檢查上游黑潮' ? ok('狀態頁：串接區塊只有「重新檢查上游黑潮」') : bad(`狀態頁：串接區塊的按鈕不對：${btnText}`);
                try {
                    const before = JSON.parse(await mockGet('/__mock/calls?since=0')).length;
                    await page.click('#kuroshio-chain-recheck');
                    let got = [];
                    for (let i = 0; i < 50 && !got.length; i++) { await page.waitForTimeout(100); got = JSON.parse(await mockGet('/__mock/calls?since=' + before)); }
                    got.length === 1 && got[0].path === '/api/chain/recheck' ? ok('狀態頁：重新檢查 → /api/chain/recheck') : bad(`狀態頁：重新檢查應該送出 /api/chain/recheck，實際 ${JSON.stringify(got)}`);
                } catch (e) { bad(`狀態頁：重新檢查操作中斷：${e.message.split('\n')[0]}`); }
                await mockGet('/__mock/chain?mode=released');
                await page.reload();
                await page.waitForSelector('#kuroshio-chain', { timeout: 15000 }).catch(() => {});
                c = await chainText();
                /上游黑潮 3\.4\.0 不提供資料（allow_downstream 關閉）：自己做評測，會重複使用網路/.test(c)
                    && /不提供資料給下游（allow_downstream 關閉）：下游黑潮會自己重做評測、CDN 掃描、下載清單，重複使用網路（含這台的頻寬）；最近有下游黑潮來問過/.test(c)
                    && /24 小時內來問過的下游\s+4 次/.test(c) && /目前沒有下游連上來/.test(c) && !/建議關閉 allow_downstream/.test(c)
                    ? ok('狀態頁：串接（上游不提供資料、這台 allow_downstream 關：整句「重複使用網路」）') : bad(`狀態頁：串接（不提供資料）不對\n     ${c.slice(0, 900)}`);
                await mockGet('/__mock/chain?mode=off');
                await page.reload();
                await page.waitForSelector('#kuroshio-chain', { timeout: 15000 }).catch(() => {});
                c = await chainText();
                /已關閉/.test(c) && /已關閉串接（chain 關閉）：把上游黑潮當成一般的 DNS 攔截，自己做評測，會重複使用網路/.test(c) && /上游角色/.test(c)
                    ? ok('狀態頁：串接（chain 關閉：兩個區塊都還在）') : bad(`狀態頁：串接（chain 關閉）不對\n     ${c.slice(0, 600)}`);
                await page.screenshot({ path: `${SHOTS}/status-chain-off.png`, fullPage: true });
                await mockGet('/__mock/chain?mode=chained');
                await page.reload();
                await page.waitForSelector('#kuroshio-chain', { timeout: 15000 }).catch(() => {});
                if (errors.length) bad(`狀態頁切換串接狀態後 JavaScript 錯誤\n     ${errors.join('\n     ')}`);
            }
            /立即儲存學習資料/.test(text) && /更新韌體或要斷電前先按一下，學到的資料會馬上寫進儲存空間/.test(text)
                ? ok('狀態頁：操作區有「立即儲存學習資料」與說明') : bad('狀態頁沒有「立即儲存學習資料」');
            {
                const n = JSON.parse(await mockGet('/__mock/calls')).length;
                await page.click('#kuroshio-persist-flush');
                await page.waitForFunction(() => /已儲存學習資料/.test(document.body.innerText), null, { timeout: 5000 }).catch(() => {});
                const calls = JSON.parse(await mockGet('/__mock/calls?since=' + n));
                const note = (await page.locator('body').innerText()).match(/已儲存學習資料[^\n]*/);
                calls.length === 1 && calls[0].path === '/api/persist/flush' && note && /（\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}）：寫了 7 份快照，共 338 KB/.test(note[0])
                    ? ok(`狀態頁：立即儲存學習資料 → /api/persist/flush，顯示「${note[0]}」`) : bad(`狀態頁：立即儲存學習資料結果不對（呼叫 ${JSON.stringify(calls)}，訊息 ${note && note[0]}）`);
            }
        }
        if (NAME === 'kuroshio' && p === 'status' && MOCK) {
            /連線來源/.test(text) && /只開放台灣/.test(text) && /已拒絕 57 次/.test(text) ? ok('狀態頁：連線來源摘要') : bad('狀態頁沒有連線來源摘要');
            /最久未存/.test(text) && /1\.5 小時/.test(text) && /上限 24 小時/.test(text) ? ok('狀態頁：最久未存') : bad('狀態頁沒有「最久未存」');
            // 數字卡片不能超出、也不能貼著所在區塊的邊緣（寬螢幕與手機寬度）
            for (const w of [1280, 390]) {
                await page.setViewportSize({ width: w, height: w === 390 ? 844 : 900 });
                await page.waitForTimeout(400);
                const r = await page.evaluate(() => {
                    const out = { n: 0, bad: [] };
                    document.querySelectorAll('#view .kuroshio-tile').forEach(t => {
                        const sec = t.closest('.cbi-section'), a = t.getBoundingClientRect(), b = sec.getBoundingClientRect();
                        out.n++;
                        if (a.left < b.left + 4 || a.right > b.right - 4) out.bad.push(`${t.innerText.split('\n')[0]}（卡片 ${Math.round(a.left)}–${Math.round(a.right)}，區塊 ${Math.round(b.left)}–${Math.round(b.right)}）`);
                    });
                    out.sw = document.documentElement.scrollWidth;
                    return out;
                });
                r.n >= 6 && !r.bad.length && r.sw <= w + 1 ? ok(`狀態頁 ${w} px：${r.n} 張數字卡片都在區塊內、沒有水平捲動`)
                    : bad(`狀態頁 ${w} px：數字卡片 ${r.n} 張，超出或貼邊：${r.bad.join('、') || '-'}（scrollWidth = ${r.sw}）`);
            }
            await page.setViewportSize({ width: 1280, height: 900 });
            /記憶體控制/.test(text) && /暫時停用：大廣告 清單（3000 條規則）/.test(text) && /縮小 DNS 快取/.test(text) && /保留 16 MB（自動）/.test(text) && /只轉送 DNS/.test(text) && /快取 64 \/ 64 筆/.test(text) && /儲存空間/.test(text) && !/硬體等級/.test(text) ? ok('狀態頁：記憶體控制（保留量、只轉送、動態大小、儲存空間、沒有硬體等級）') : bad('狀態頁沒有記憶體控制');
        }
    }
    // 黑潮：儀表板（共用 kuroshio/dashboard.js，資料經 rpcd 轉送；淺色 / 深色、1280 / 390 px）
    if (NAME === 'kuroshio') {
        for (const [scheme, w] of [['light', 1280], ['dark', 1280], ['light', 390], ['dark', 390]]) {
            errors = [];
            await page.emulateMedia({ colorScheme: scheme });
            await page.setViewportSize({ width: w, height: w === 390 ? 844 : 900 });
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/dashboard`);
            await page.waitForLoadState('networkidle');
            const ready = await page.waitForSelector('#kuroshio-dashboard .tiles .tile', { timeout: 20000 }).then(() => true, () => false);
            await page.waitForTimeout(1500);
            const text = await page.locator('#view').innerText().catch(() => '');
            const sw = await page.evaluate(() => document.documentElement.scrollWidth);
            await page.screenshot({ path: `${SHOTS}/dashboard-${scheme}-${w}.png`, fullPage: true });
            const tag = `儀表板（${scheme === 'dark' ? '深色' : '淺色'} ${w} px）`;
            if (!ready) {
                // 真正的 OpenWrt 容器沒有 procd，黑潮 DNS 服務沒有跑：儀表板要載入，並清楚說明讀不到資料的原因
                const down = /服務沒有回應/.test(text) && /儀表板/.test(text);
                if (!MOCK && down) {
                    ok(`${tag}：服務沒啟動時顯示原因（${text.match(/[^\n]*服務沒有回應[^\n]*/)[0].trim()}）`);
                    sw <= w + 1 ? ok(`${tag}：沒有水平捲動`) : bad(`${tag}：頁面被撐寬（scrollWidth = ${sw}）`);
                } else {
                    bad(`${tag}：沒有畫出總覽\n     ${text.slice(0, 300)}`);
                }
                if (errors.length) bad(`${tag}：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
                continue;
            }
            /總覽/.test(text) && /DNS 查詢/.test(text) && /上游 DNS/.test(text) && /台灣節點池/.test(text) && /自己收集的節點/.test(text) && /正在看 9 個使用中的節點 · 節點故障、換成備用 2 次 · 現在連不上：192\.0\.2\.77/.test(text) && /example\.net/.test(text) && /CDN 網域資料庫/.test(text) && /過濾規則/.test(text) && /排程工作/.test(text)
                ? ok(`${tag}：各區塊都有`) : bad(`${tag}：缺少區塊\n     ${text.slice(0, 300)}`);
            if (MOCK) {
                /youtube\.com/.test(text) && /doubleclick\.net/.test(text) && /Cloudflare/.test(text) && /udp:\/\/192\.0\.2\.53/.test(text) && /www0\.example\.com/.test(text) && /198\.51\.100\.203/.test(text) && /dns-benchmark/.test(text)
                    ? ok(`${tag}：資料來自 rpcd（統計、排行、上游、網域、節點、工作）`) : bad(`${tag}：資料不完整\n     ${text.slice(0, 400)}`);
                (await page.locator('#kuroshio-dashboard .chart svg').count()) >= 2 && (await page.locator('#kuroshio-dashboard .gauge').count()) >= 3
                    ? ok(`${tag}：圖表`) : bad(`${tag}：圖表沒有畫出來`);
            }
            sw <= w + 1 ? ok(`${tag}：沒有水平捲動`) : bad(`${tag}：頁面被撐寬（scrollWidth = ${sw}）`);
            if (scheme === 'dark') {
                const bg = await page.evaluate(() => getComputedStyle(document.querySelector('#kuroshio-dashboard .tile')).backgroundColor);
                const rgb = (bg.match(/\d+/g) || []).slice(0, 3).map(Number);
                rgb.length === 3 && rgb[0] + rgb[1] + rgb[2] < 150 ? ok(`${tag}：深色卡片`) : bad(`${tag}：深色模式沒有套用（${bg}）`);
            }
            if (errors.length) bad(`${tag}：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
        }
        // 線路與服務（3.8.0）：獨立一頁，資料經 rpcd 轉送；外來的文字不能變成元素
        for (const [scheme, w] of [['light', 1280], ['dark', 390]]) {
            errors = [];
            await page.emulateMedia({ colorScheme: scheme });
            await page.setViewportSize({ width: w, height: 900 });
            const reply = page.waitForResponse(x => /\/api\/linewatch/.test(x.request().postData() || ''), { timeout: 20000 }).then(x => x.text()).catch(() => '');
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/line`);
            const tag = `線路與服務（${scheme === 'dark' ? '深' : '淺'}色 ${w} px）`;
            const rpc = await reply;
            if (MOCK) await page.waitForSelector('#kuroshio-line .kd-seg', { timeout: 20000 }).catch(() => {});
            await page.waitForTimeout(800);
            const text = await page.locator('#kuroshio-line').innerText();
            // 真的容器沒有跑核心：rpcd 要放行這個路徑（回「服務沒有回應」，不是「不允許的路徑」），頁面要說明讀不到
            if (!MOCK) /服務沒有回應/.test(rpc) && !/不允許的路徑|參數格式錯誤/.test(rpc) && /讀不到資料/.test(text)
                ? ok(`${tag}：rpcd 放行，核心沒跑時頁面有說明`) : bad(`${tag}：rpcd 回應或頁面說明不對\n     ${rpc.slice(0, 200)}\n     ${text.slice(0, 200)}`);
            if (MOCK) /RIPE Atlas/.test(text) && /Amazon CloudFront/.test(text) && /shop\.example\.com/.test(text) && !(await page.evaluate(() => window.__xss))
                ? ok(`${tag}：燈號與後台的明細`) : bad(`${tag}：資料不完整\n     ${text.slice(0, 300)}`);
            const sw = await page.evaluate(() => document.documentElement.scrollWidth);
            sw <= w + 1 ? ok(`${tag}：沒有水平捲動`) : bad(`${tag}：頁面被撐寬（scrollWidth = ${sw}）`);
            if (errors.length) bad(`${tag}：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
            await page.screenshot({ path: `${SHOTS}/line-${scheme}-${w}.png`, fullPage: true });
        }
        // 網域搜尋（伺服器分頁）與規則檢查
        await page.emulateMedia({ colorScheme: 'light' });
        await page.setViewportSize({ width: 1280, height: 900 });
        await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/dashboard`);
        await page.waitForSelector('#kuroshio-dashboard #kd-domains table tr', { timeout: 20000 }).catch(() => {});
        if (MOCK) {
            await page.fill('#kd-domains input', 'www1');
            await page.waitForTimeout(1200);
            const dt = await page.locator('#kd-domains table').innerText();
            /www1\.example\.com/.test(dt) && !/www2\.example\.com/.test(dt) ? ok('儀表板：網域搜尋（rpcd 帶 q 參數）') : bad(`儀表板：網域搜尋結果不對\n     ${dt.slice(0, 200)}`);
            await page.fill('#kd-filter input', 'ads.example.com');
            await page.click('#kd-filter button');
            await page.waitForTimeout(800);
            /會被擋/.test(await page.locator('#kd-filter pre').innerText()) ? ok('儀表板：規則檢查') : bad('儀表板：規則檢查沒有結果');
        }
        await page.setViewportSize({ width: 1280, height: 900 });
    }

    // 黑潮：每頁最下方有「關於」（核心版本、介面版本、授權、原始碼），狀態頁一定要看得到
    if (NAME === 'kuroshio') {
        await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/status`);
        await page.waitForLoadState('networkidle');
        await page.waitForFunction(() => document.querySelector('.kuroshio-footer[data-ready]'), null, { timeout: 15000 }).catch(() => {});
        const text = await page.locator('#view').innerText().catch(() => '');
        /黑潮 DNS 核心/.test(text) ? ok('狀態頁有「關於」頁尾（黑潮 DNS 核心）') : bad(`狀態頁沒有「關於」頁尾\n     ${text.slice(-300)}`);
        /介面 (v\S+|未知)/.test(text) && /GPL-3\.0-or-later/.test(text) ? ok('頁尾有介面版本與授權') : bad('頁尾沒有介面版本或授權');
    }
    await page.evaluate((n) => localStorage.setItem(n + '-ui-mode', 'pro'), NAME);
    for (const p of PAGES) {
        const text = await visit(p, 'pro');
        if (p === 'advanced' && !/上游 DNS/.test(text)) bad('專業模式：進階頁沒有顯示參數');
        if (p === 'cdn' && !/跨 CDN 備援/.test(text)) bad('專業模式：CDN 頁沒有顯示細部參數');
        if (NAME === 'kuroshio' && p === 'settings' && !/多個監聽位址/.test(text)) bad('專業模式：設定頁沒有「多個監聽位址」');
        if (NAME === 'kuroshio' && p === 'settings') /記憶體控制/.test(text) && /記憶體保留量（MB）/.test(text) && /OOM 分數調整/.test(text) && /儲存保留空間（MB）/.test(text) && !/硬體等級/.test(text) ? ok('專業模式：設定頁有記憶體 / 儲存保留量、OOM 分數，沒有硬體等級') : bad('專業模式：設定頁沒有記憶體控制');
        if (NAME === 'kuroshio' && p === 'filter') /保護/.test(text) ? ok('專業模式：訂閱清單有「保護」欄') : bad('專業模式：訂閱清單沒有「保護」欄');
    }

    // 儲存：在進階頁改一個數值參數，按「儲存並套用」，確認寫進 /etc/config/${NAME}
    errors = [];
    await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/advanced`);
    await page.waitForLoadState('networkidle');
    const field = page.locator(`[id="widget.cbid.${NAME}.resolver.timeout_ms"]`);
    await field.fill('1777');
    await page.locator('.cbi-page-actions .cbi-button-apply, .cbi-page-actions button:has-text("Save & Apply")').first().click();
    await page.waitForTimeout(6000);
    try {
        const v = await uciGet(`${NAME}.resolver.timeout_ms`);
        v === '1777' ? ok('儲存並套用寫入 UCI') : bad(`儲存並套用寫入 UCI（實際：${v}）`);
    } catch (e) { bad(`儲存並套用寫入 UCI（${e.message.split('\n')[0]}）`); }
    await page.screenshot({ path: `${SHOTS}/after-save.png`, fullPage: true });

    // 黑潮：固定網域 / 自備憑證 / DDNS 出口 / IPv6 / DNR / 多位址監聽，儲存後寫進 UCI（專業模式）
    if (NAME === 'kuroshio') {
        errors = [];
        await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/settings`);
        await page.waitForLoadState('networkidle');
        const w = (sec, opt) => page.locator(`[id="widget.cbid.${NAME}.${sec}.${opt}"]`);
        const field = (sec, opt) => page.locator(`[id="cbi-${NAME}-${sec}-${opt}"]`);
        /** 勾選 / 取消（LuCI 的核取方塊上面蓋著 label，直接對 input 送 click） */
        const setCheck = async (sec, opt, on) => {
            const c = page.locator(`[id="cbid.${NAME}.${sec}.${opt}"] input[type=checkbox]`).first();
            if ((await c.isChecked()) !== on) await c.evaluate(el => el.click());
        };
        /** DynamicList 加一項（有選單時輸入框在下拉選單裡，沒有時是一般的輸入框） */
        const addItem = async (sec, opt, value) => {
            const box = page.locator(`[id="cbid.${NAME}.${sec}.${opt}"]`).first();
            const dd = box.locator('.add-item .cbi-dropdown');
            if (await dd.count()) {
                await dd.locator('.open').click();
                const li = dd.locator(`li[data-value="${value}"]`).locator('visible=true');
                if (await li.count()) await li.first().click();
                else {
                    const custom = dd.locator('input.create-item-input').locator('visible=true').first();
                    await custom.fill(value);
                    await custom.press('Enter');
                }
            } else {
                const input = box.locator('.add-item input[type=text]');
                await input.fill(value);
                await input.press('Enter');
            }
        };
        try {
            await w('tls', 'domain').fill('not a domain');
            await w('tls', 'domain').blur();
            (await field('tls', 'domain').locator('.cbi-input-invalid').count()) ? ok('綁定網域：格式錯誤有標示') : bad('綁定網域：格式錯誤沒有標示');
            await w('tls', 'domain').fill('dns.example.com');
            await w('tls', 'cert_mode').selectOption('acme');
            await w('ddns', 'enabled').selectOption('0');
            (await field('tls', 'cert').isVisible()) ? bad('自動申請時不該顯示憑證檔欄位') : ok('自動申請時不顯示憑證檔欄位');
            await w('tls', 'cert_mode').selectOption('manual');
            await w('tls', 'cert').fill('/etc/ssl/example/fullchain.pem');
            await w('tls', 'key').fill('/etc/ssl/example/privkey.pem');
            (await field('ddns', 'ipv6').isVisible()) ? bad('固定網域時不該顯示 DDNS 細項') : ok('固定網域（預設）時不顯示 DDNS 細項');
            await w('ddns', 'enabled').selectOption('1');
            const hint = await field('ddns', 'ipv6').innerText();
            /IPv6/.test(hint) && /擋/.test(hint) ? ok('DDNS：IPv6 預設不發布，並說明原因') : bad(`DDNS：IPv6 沒有說明\n     ${hint}`);
            await setCheck('ddns', 'ipv6', true);
            await addItem('ddns', 'interfaces', 'pppoe-wan');
            await addItem('ddns', 'interfaces', 'wan2');
            await setCheck('main', 'dnr', false);
            await addItem('dot', 'binds', '0.0.0.0');
            await addItem('dot', 'binds', '::');
            await w('doh', 'tls').selectOption('0');
            await page.screenshot({ path: `${SHOTS}/settings-edited.png`, fullPage: true });
            await page.locator('.cbi-page-actions .cbi-button-apply, .cbi-page-actions button:has-text("Save & Apply")').first().click();
            await page.waitForTimeout(6000);
            const want = { 'tls.domain': 'dns.example.com', 'tls.cert_mode': 'manual', 'tls.cert': '/etc/ssl/example/fullchain.pem', 'tls.key': '/etc/ssl/example/privkey.pem',
                'ddns.enabled': '1', 'ddns.ipv6': '1', 'ddns.interfaces': 'pppoe-wan wan2', 'main.dnr': '0', 'dot.binds': '0.0.0.0 ::', 'doh.tls': '0' };
            for (const k of Object.keys(want)) {
                let v;
                try { v = await uciGet(`${NAME}.${k}`); } catch (e) { v = `（${e.message.split('\n')[0]}）`; }
                v === want[k] ? ok(`儲存：${k} = ${v}`) : bad(`儲存：${k} 應該是 ${want[k]}，實際 ${v}`);
            }
            // 改回固定網域：DDNS 關掉，但出口設定留著
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/settings`);
            await page.waitForLoadState('networkidle');
            await w('ddns', 'enabled').selectOption('0');
            await setCheck('main', 'dnr', true);
            await page.locator('.cbi-page-actions .cbi-button-apply, .cbi-page-actions button:has-text("Save & Apply")').first().click();
            await page.waitForTimeout(6000);
            const en = await uciGet(`${NAME}.ddns.enabled`), keep = await uciGet(`${NAME}.ddns.interfaces`).catch(() => '');
            en === '0' && keep === 'pppoe-wan wan2' ? ok('改回固定網域：ddns.enabled = 0，出口設定保留') : bad(`改回固定網域：enabled = ${en}、interfaces = ${keep}`);
        } catch (e) { bad(`設定頁操作中斷：${e.message.split('\n')[0]}`); }
        await page.screenshot({ path: `${SHOTS}/settings-saved.png`, fullPage: true });
        if (errors.length) bad(`設定頁：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
    }

    // 黑潮 3.6.0：DNS 業者（選 DuckDNS：註冊步驟、token 標題、多出口與代理的原因、名稱檢查；憑證另外選 Cloudflare），
    // 每家的 token 存在自己的 UCI 選項，換回 Cloudflare 時不會蓋掉 DuckDNS 的（專業模式）
    if (NAME === 'kuroshio') {
        errors = [];
        await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/settings`);
        await page.waitForLoadState('networkidle');
        const w = (sec, opt) => page.locator(`[id="widget.cbid.${NAME}.${sec}.${opt}"]`);
        const field = (sec, opt) => page.locator(`[id="cbi-${NAME}-${sec}-${opt}"]`);
        const save = async () => {
            await page.locator('.cbi-page-actions .cbi-button-apply, .cbi-page-actions button:has-text("Save & Apply")').first().click();
            await page.waitForTimeout(6000);
        };
        const want = async (key, v, label) => {
            let got;
            try { got = await uciGet(`${NAME}.${key}`); } catch (e) { got = `（${e.message.split('\n')[0]}）`; }
            got === v ? ok(`${label}：${key} = ${v}`) : bad(`${label}：${key} 應該是 ${v}，實際 ${got}`);
        };
        try {
            const info = async () => (await page.locator('#kuroshio-ddns-provider-info').innerText().catch(() => '')).replace(/\s+/g, ' ');
            /區域 → DNS → 編輯/.test(await info()) && await field('ddns', '_token_cloudflare').isVisible() && !(await field('ddns', '_token_duckdns').isVisible())
                ? ok('DNS 業者預設 Cloudflare：註冊步驟與 Cloudflare API Token') : bad(`DNS 業者預設不對\n     ${await info()}`);
            await w('ddns', 'provider').selectOption('duckdns');
            await w('ddns', 'enabled').selectOption('1');
            await page.waitForTimeout(300);
            const di = await info();
            /add domain/.test(di) && await page.getAttribute('#kuroshio-ddns-provider-info .kuroshio-prov-site a', 'href') === 'https://www.duckdns.org/'
                && /DuckDNS 不支援 HTTPS 記錄/.test(di) && /沒有代理功能/.test(di)
                ? ok('選 DuckDNS：註冊步驟、官網連結、這家沒有的功能') : bad(`選 DuckDNS：說明不對\n     ${di}`);
            const tokTitle = await field('ddns', '_token_duckdns').locator('.cbi-value-title').innerText().catch(() => '');
            /DuckDNS Token/.test(tokTitle) && !(await field('ddns', '_token_cloudflare').isVisible())
                ? ok('選 DuckDNS：token 欄位標題跟著換') : bad(`選 DuckDNS：token 欄位不對（${tokTitle}）`);
            !(await field('ddns', 'proxied').isVisible()) && /DuckDNS 只能放一個 IP/.test(await page.locator('#kuroshio-ddns-multiip').innerText().catch(() => ''))
                ? ok('選 DuckDNS：不顯示代理，出口寫原因') : bad('選 DuckDNS：代理還在、或出口沒有原因');
            const recBox = page.locator(`[id="cbid.${NAME}.ddns.record"]`).first();
            const recInput = recBox.locator('.add-item input[type=text]').first();
            await recInput.fill('dns.example.com');
            await recInput.press('End');
            await recInput.press('Enter');
            (await field('ddns', 'record').locator('.cbi-input-invalid').count()) && !/dns\.example\.com/.test(await recBox.innerText())
                ? ok('選 DuckDNS：記錄不在 duckdns.org 底下時擋下來') : bad('選 DuckDNS：不在 duckdns.org 底下的記錄沒有擋');
            await recInput.fill('example.duckdns.org');
            await recInput.press('End');
            await recInput.press('Enter');
            await w('ddns', '_token_duckdns').fill('example-duck-token');
            await w('tls', 'cert_mode').selectOption('acme');
            await w('tls', 'acme_provider').selectOption('cloudflare');
            await page.waitForTimeout(300);
            (await field('tls', '_acme_token_cloudflare').isVisible()) && !(await field('tls', '_acme_token_duckdns').isVisible())
                ? ok('憑證另外選 Cloudflare：顯示 Cloudflare API Token') : bad('憑證另外選 Cloudflare：沒有顯示那一家的 token');
            await w('tls', '_acme_token_cloudflare').fill('example-cf-token');
            await page.screenshot({ path: `${SHOTS}/settings-provider.png`, fullPage: true });
            await save();
            await want('ddns.provider', 'duckdns', 'DNS 業者');
            await want('ddns.record', 'example.duckdns.org', 'DNS 業者');
            await want('dns_account.duckdns_token', 'example-duck-token', 'DNS 業者');
            await want('tls.acme_provider', 'cloudflare', 'DNS 業者');
            await want('cf_account.api_token', 'example-cf-token', 'DNS 業者');
            // 狀態：業者、略過的功能（mock 的 note 有 HTML，要當純文字）、業者限制請求頻率
            if (MOCK) {
                await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/settings`);
                await page.waitForLoadState('networkidle');
                await page.waitForSelector('#kuroshio-ddns', { timeout: 10000 }).catch(() => {});
                const sk = await page.locator('#kuroshio-ddns-skipped').innerText().catch(() => '');
                /DNS 業者：DuckDNS/.test(await page.locator('#kuroshio-ddns').innerText().catch(() => '')) && /前不呼叫它的 API/.test(await page.locator('#kuroshio-ddns-throttled').innerText().catch(() => ''))
                    && /多出口：DuckDNS 只能放一個 IPv4/.test(sk) && sk.includes('不支援 ' + XSS_TEXT)
                    ? ok('DDNS 結果：業者、略過的功能、限制請求頻率') : bad(`DDNS 結果：沒有業者或略過的功能\n     ${sk}`);
                await noScript('DDNS 結果的略過說明');
            }
            // 換回 Cloudflare、固定網域、自備憑證：DuckDNS 的 token 留著
            await w('ddns', 'provider').selectOption('cloudflare');
            await w('ddns', 'enabled').selectOption('0');
            await w('tls', 'cert_mode').selectOption('manual');
            await save();
            await want('ddns.provider', 'cloudflare', '換回 Cloudflare');
            await want('dns_account.duckdns_token', 'example-duck-token', '換回 Cloudflare（DuckDNS 的 token 保留）');

            // Dynu（3.6.1 P8）：Client ID＋Secret 兩個欄位（各自存在 dns_account）、註冊步驟與官網、代理停用的原因、名稱只提示不擋
            await w('ddns', 'provider').selectOption('dynu');
            await page.waitForTimeout(300);
            const yi = await info();
            /API Credentials/.test(yi) && /DDNS Services/.test(yi) && /整組由黑潮管理/.test(yi) && /Dynu 沒有代理功能/.test(yi) && !/不支援 HTTPS 記錄/.test(yi)
                && await page.getAttribute('#kuroshio-ddns-provider-info .kuroshio-prov-site a', 'href') === 'https://www.dynu.com/'
                ? ok('選 Dynu：註冊步驟、官網連結、整組由黑潮管理、只有代理不能用') : bad(`選 Dynu：說明不對\n     ${yi}`);
            const idTitle = await field('ddns', '_id_dynu').locator('.cbi-value-title').innerText().catch(() => '');
            const secTitle = await field('ddns', '_token_dynu').locator('.cbi-value-title').innerText().catch(() => '');
            /Dynu Client ID/.test(idTitle) && /Dynu Secret/.test(secTitle) && !(await field('ddns', '_token_cloudflare').isVisible())
                && (await w('ddns', '_token_dynu').getAttribute('type')) === 'password' && (await w('ddns', '_id_dynu').getAttribute('type')) !== 'password'
                ? ok('選 Dynu：兩個欄位「Dynu Client ID」「Dynu Secret」（Secret 是密碼欄）') : bad(`選 Dynu：欄位不對（${idTitle} / ${secTitle}）`);
            /不是常見的 Dynu 免費網域/.test(await page.locator('#kuroshio-ddns-name-hints').innerText().catch(() => ''))
                && !(await field('ddns', 'record').locator('.cbi-input-invalid').count())
                ? ok('選 Dynu：記錄不在 Dynu 的免費網域底下只提示、不擋') : bad('選 Dynu：名稱提示不對');
            (await page.locator('#kuroshio-ddns-multiip').innerText().catch(() => '')) === '' && !(await field('ddns', 'proxied').isVisible())
                ? ok('選 Dynu：多出口可以用（沒有原因說明），不顯示代理') : bad('選 Dynu：多出口或代理不對');
            await w('ddns', 'enabled').selectOption('1');
            await w('ddns', '_id_dynu').fill('example-dynu-id');
            await w('ddns', '_token_dynu').fill('example-dynu-secret');
            await page.screenshot({ path: `${SHOTS}/settings-provider-dynu.png`, fullPage: true });
            await save();
            await want('ddns.provider', 'dynu', 'Dynu');
            await want('dns_account.dynu_client_id', 'example-dynu-id', 'Dynu');
            await want('dns_account.dynu_secret', 'example-dynu-secret', 'Dynu');
            await want('dns_account.duckdns_token', 'example-duck-token', 'Dynu（DuckDNS 的 token 保留）');
            if (MOCK) {
                // 狀態：業者是 Dynu、同名多筆被拒時的略過說明（核心給的文字當純文字）
                await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/settings`);
                await page.waitForLoadState('networkidle');
                await page.waitForSelector('#kuroshio-ddns', { timeout: 10000 }).catch(() => {});
                const ysk = await page.locator('#kuroshio-ddns-skipped').innerText().catch(() => '');
                /DNS 業者：Dynu/.test(await page.locator('#kuroshio-ddns').innerText().catch(() => '')) && /多出口：Dynu 不接受同一個名稱多筆 IPv4/.test(ysk)
                    && ysk.includes('已略過 ' + XSS_TEXT)
                    ? ok('DDNS 結果（Dynu）：業者、同名多筆被拒的略過說明') : bad(`DDNS 結果（Dynu）不對\n     ${ysk}`);
                await noScript('DDNS 結果（Dynu）的略過說明');
            }
            // 憑證另外選 Dynu（DDNS 是別家）：兩個欄位；跟 DDNS 同一家時不顯示（用 DDNS 區塊的）
            await w('tls', 'cert_mode').selectOption('acme');
            await w('tls', 'acme_provider').selectOption('dynu');
            await page.waitForTimeout(300);
            !(await field('tls', '_acme_id_dynu').isVisible()) && !(await field('tls', '_acme_token_dynu').isVisible())
                ? ok('憑證選 Dynu、DDNS 也是 Dynu：不另外顯示 Client ID／Secret') : bad('憑證跟 DDNS 同一家（Dynu）時不該另外顯示欄位');
            await w('ddns', 'provider').selectOption('cloudflare');
            await page.waitForTimeout(300);
            (await field('tls', '_acme_id_dynu').isVisible()) && (await field('tls', '_acme_token_dynu').isVisible())
                && /Dynu Client ID/.test(await field('tls', '_acme_id_dynu').locator('.cbi-value-title').innerText().catch(() => ''))
                ? ok('憑證另外選 Dynu：顯示 Dynu Client ID 與 Dynu Secret') : bad('憑證另外選 Dynu：沒有顯示兩個欄位');
            await w('tls', 'acme_provider').selectOption('');
            await w('tls', 'cert_mode').selectOption('manual');
            await w('ddns', 'enabled').selectOption('0');
            await save();
            await want('ddns.provider', 'cloudflare', '換回 Cloudflare');
            await want('dns_account.dynu_client_id', 'example-dynu-id', '換回 Cloudflare（Dynu 的 Client ID 保留）');
            await want('dns_account.dynu_secret', 'example-dynu-secret', '換回 Cloudflare（Dynu 的 Secret 保留）');
        } catch (e) { bad(`DNS 業者操作中斷：${e.message.split('\n')[0]}`); }
        if (errors.length) bad(`設定頁（DNS 業者）：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
    }

    // 黑潮 3.6.0 P7：在設定頁註冊 deSEC（MOCK：/api/ddns/desec/* 是 luci-mock.js 模擬的，不對真的 deSEC 送請求）。
    // 欄位與同意勾選、驗證碼圖片、送出失敗換新的驗證碼、等待中、放棄的原因、完成時頁面上方提示「套用」、套用後的 UCI
    if (NAME === 'kuroshio' && MOCK) {
        errors = [];
        const w = (sec, opt) => page.locator(`[id="widget.cbid.${NAME}.${sec}.${opt}"]`);
        const mock = async state => JSON.parse(await mockGet('/__mock/desec' + (state ? '?state=' + state : '')));
        const open = async () => {
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/settings`);
            await page.waitForLoadState('networkidle');
            await w('ddns', 'provider').selectOption('desec');
        };
        const want = async (key, v) => {
            let got;
            try { got = await uciGet(`${NAME}.${key}`); } catch (e) { got = `（${e.message.split('\n')[0]}）`; }
            got === v ? ok(`deSEC 註冊的套用：${key} = ${v}`) : bad(`deSEC 註冊的套用：${key} 應該是 ${v}，實際 ${got}`);
        };
        try {
            await mock('none');
            const cap0 = (await mock()).captchas;
            await open();
            await page.waitForSelector('#kuroshio-desec[data-state=none]', { timeout: 10000 });
            /還沒有帳號？在這裡註冊/.test(await page.locator('#kuroshio-desec-register summary').innerText()) && (await mock()).captchas === cap0
                ? ok('deSEC 註冊：「還沒有帳號？」收起來，還沒打開不拿驗證碼') : bad('deSEC 註冊：沒有「還沒有帳號？」或一開頁就拿驗證碼');
            await page.click('#kuroshio-desec-register summary');
            await page.waitForSelector('#kuroshio-desec-captcha[src^="data:image/png;base64,"]', { state: 'visible', timeout: 10000 });
            ok('deSEC 註冊：打開後顯示驗證碼圖片（data:image/png;base64）');
            (await page.isDisabled('#kuroshio-desec-submit')) && await page.getAttribute('#kuroshio-desec-agree-label a', 'href') === 'https://desec.io/terms'
                && /\.dedyn\.io/.test(await page.locator('#kuroshio-desec-register').innerText())
                ? ok('deSEC 註冊：沒勾同意使用條款不能送出（連到 desec.io/terms），名稱後面固定 .dedyn.io') : bad('deSEC 註冊：同意勾選或條款連結不對');
            const callsBefore = JSON.parse(await mockGet('/__mock/calls')).length;
            await page.fill('#kuroshio-desec-email', 'user+dns@example.com');
            await page.fill('#kuroshio-desec-name', 'Example');
            await page.fill('#kuroshio-desec-solution', 'wrong');
            await page.check('#kuroshio-desec-agree');
            await page.click('#kuroshio-desec-submit');
            await page.waitForFunction(() => /送出失敗/.test((document.getElementById('kuroshio-desec-msg') || {}).innerText || ''), null, { timeout: 10000 });
            const fm = await page.locator('#kuroshio-desec-msg').innerText();
            const sent = JSON.parse(await mockGet('/__mock/calls')).slice(callsBefore).filter(c => c.path === '/api/ddns/desec/signup').pop() || {};
            fm.includes('驗證碼不對或過期，請換一張 ' + XSS_TEXT) ? ok('deSEC 註冊：送出失敗顯示原因（純文字）') : bad(`deSEC 註冊：送出失敗的原因不對\n     ${fm}`);
            /email=user%2Bdns%40example\.com/.test(sent.query || '') && /name=example/.test(sent.query) && /agree=1/.test(sent.query) && /rpcd=1/.test(sent.query) && /captchaId=cap-/.test(sent.query)
                ? ok(`deSEC 註冊：經 rpcd 送出的參數（${sent.query}）`) : bad(`deSEC 註冊：送出的參數不對：${JSON.stringify(sent)}`);
            await page.waitForFunction(() => !document.getElementById('kuroshio-desec-solution').value, null, { timeout: 5000 }).catch(() => {});
            (await mock()).captchas === cap0 + 2 ? ok('deSEC 註冊：送出失敗後換一張新的驗證碼') : bad('deSEC 註冊：送出失敗後沒有換驗證碼');
            await noScript('deSEC 註冊的錯誤訊息');
            // 3.6.1：註冊區塊上方提醒 deSEC 暫停新的 dedyn.io 註冊；送出失敗的訊息在自動換驗證碼之後還在，改了名稱才清掉
            /deSEC 自 2026 年 9 月起暫停新的 dedyn\.io 註冊/.test(await page.locator('#kuroshio-desec-paused').innerText().catch(() => ''))
                ? ok('deSEC 註冊：上方提醒暫停新的 dedyn.io 註冊') : bad('deSEC 註冊：沒有暫停註冊的提醒');
            const shown = async () => page.evaluate(() => { const m = document.getElementById('kuroshio-desec-msg'); return !!m && m.style.display !== 'none' && /送出失敗/.test(m.innerText); });
            await shown() ? ok('deSEC 註冊：自動換驗證碼不清掉失敗的原因') : bad('deSEC 註冊：自動換驗證碼就把失敗的原因清掉了');
            await page.fill('#kuroshio-desec-name', 'example');
            !(await shown()) ? ok('deSEC 註冊：換了名稱就清掉上一次的送出失敗') : bad('deSEC 註冊：換了名稱還留著上一次的送出失敗');
            await page.fill('#kuroshio-desec-solution', 'right');
            await page.click('#kuroshio-desec-submit');
            await page.waitForSelector('#kuroshio-desec[data-state=pending]', { timeout: 10000 });
            /已經寄驗證信到 user\+dns@example\.com，請在 12 小時內點信裡的連結/.test(await page.locator('#kuroshio-desec-pending').innerText())
                && /下次自動檢查：/.test(await page.locator('#kuroshio-desec').innerText()) && !(await page.isDisabled('#kuroshio-desec-check'))
                ? ok('deSEC 註冊：等待中（寄到哪裡、下次自動檢查、我已經點了驗證連結）') : bad('deSEC 註冊：等待中的畫面不對');
            await page.click('#kuroshio-desec-check');
            await page.waitForFunction(() => /秒後可以再按/.test(document.getElementById('kuroshio-desec-check').innerText), null, { timeout: 10000 }).catch(() => {});
            (await page.isDisabled('#kuroshio-desec-check')) && (await page.locator('#kuroshio-desec').innerText()).includes('上一次檢查：還沒完成信箱驗證 ' + XSS_TEXT)
                ? ok('deSEC 註冊：檢查後照 checkAfterMs 停用並倒數，上一次檢查的狀況當純文字') : bad('deSEC 註冊：檢查後沒有倒數或狀況不對');
            await noScript('deSEC 註冊的上一次檢查');
            await page.screenshot({ path: `${SHOTS}/settings-desec-pending.png`, fullPage: true });
            // 放棄：原因逐條列
            await mock('failed');
            await open();
            await page.waitForSelector('#kuroshio-desec[data-state=failed]', { timeout: 10000 });
            const ft = await page.locator('#kuroshio-desec-failed').innerText();
            ft.includes('13 小時內沒有完成信箱驗證 ' + XSS_TEXT) && await page.locator('#kuroshio-desec-failed li').count() === 3 && ft.includes(XSS_TEXT)
                && await page.evaluate(() => document.getElementById('kuroshio-desec-register').open)
                ? ok('deSEC 註冊：放棄時原因逐條列（純文字），表單打開可以重新註冊') : bad(`deSEC 註冊：放棄的畫面不對\n     ${ft}`);
            await noScript('deSEC 註冊放棄的原因');
            // 完成：開頁就醒目提示「套用」；套用 = 業者 deSEC、打開 DDNS、記錄名稱與綁定網域、dns_account.desec_token，儲存並套用
            await mock('done');
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/settings`);
            await page.waitForLoadState('networkidle');
            /註冊完成：example\.dedyn\.io，還沒有套用/.test(await page.locator('#kuroshio-desec-banner').innerText().catch(() => ''))
                ? ok('deSEC 註冊：完成但還沒套用時開頁就醒目提示') : bad('deSEC 註冊：完成時頁面上方沒有提示');
            await page.screenshot({ path: `${SHOTS}/settings-desec-done.png`, fullPage: true });
            await page.click('#kuroshio-desec-banner-apply');
            await page.waitForTimeout(6000);
            await want('ddns.provider', 'desec');
            await want('ddns.enabled', '1');
            await want('ddns.record', 'example.dedyn.io');
            await want('tls.domain', 'example.dedyn.io');
            await want('dns_account.desec_token', 'example-signup-token');
            await want('cf_account.api_token', 'example-cf-token');
            // 後面的測試：換回 Cloudflare、固定網域
            await mock('none');
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/settings`);
            await page.waitForLoadState('networkidle');
            await w('ddns', 'provider').selectOption('cloudflare');
            await w('ddns', 'enabled').selectOption('0');
            await page.locator('.cbi-page-actions .cbi-button-apply, .cbi-page-actions button:has-text("Save & Apply")').first().click();
            await page.waitForTimeout(6000);
        } catch (e) { bad(`deSEC 註冊操作中斷：${e.message.split('\n')[0]}`); }
        if (errors.length) bad(`設定頁（deSEC 註冊）：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
    }

    // 黑潮：連線來源（自訂 ISP、取消一組、允許 / 封鎖名單、測試 IP），儲存後寫進 UCI
    if (NAME === 'kuroshio') {
        errors = [];
        await page.evaluate((n) => localStorage.setItem(n + '-ui-mode', 'simple'), NAME);
        await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/access`);
        await page.waitForLoadState('networkidle');
        const field = opt => page.locator(`[id="cbi-${NAME}-access-${opt}"]`);
        // 裝置清單（3.7.0）：從查詢過的來源加入一台（只有 mock 有固定的來源），儲存後 UCI 有名稱、IP 與 MAC
        if (MOCK) try {
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/settings`);
            await page.click('#kuroshio-client-pick');
            await page.waitForSelector('.modal button[data-ip]');
            (await page.locator('.modal img').count()) ? bad('裝置：來源的主機名稱被當成 HTML') : ok('裝置：來源的主機名稱當純文字');
            await page.click('.modal button[data-ip="192.168.1.50"]');
            await page.waitForSelector(`[id="cbi-${NAME}-client"] tr.cbi-section-table-row`);
            // 表格先出現、設定才寫完：機器忙時要等一下（最多 5 秒）
            const t0 = Date.now();
            while (!(await uciGet(`${NAME}.@client[0].id`).catch(() => '')) && Date.now() - t0 < 5000) await page.waitForTimeout(100);
            const got = [await uciGet(`${NAME}.@client[0].name`), await uciGet(`${NAME}.@client[0].id`)].join('|');
            got === 'tv|192.168.1.50 aa:bb:cc:dd:ee:ff' ? ok('裝置：從查詢過的來源加入，帶出名稱、IP、MAC') : bad(`裝置：加入後的設定不對（${got}）`);
            const heads = (await page.locator(`[id="cbi-${NAME}-client"] tr.cbi-section-table-titles th`).allTextContents()).map(x => x.trim()).filter(Boolean).join('、');
            heads === '名稱、IP／網段／MAC、標籤' ? ok('裝置：表格只有名稱、位址、標籤') : bad('裝置：表格的欄位不對：' + heads);
            await page.screenshot({ path: `${SHOTS}/${NAME}-clients.png`, fullPage: true });
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/status`);
            await page.waitForSelector('#kuroshio-clients-text', { timeout: 15000 });
            const t = await page.textContent('#kuroshio-clients');
            /看不到個別裝置/.test(t) && t.includes(XSS_TEXT) ? ok('狀態頁：寫出看不到個別裝置的原因與裝置清單的錯誤（純文字）') : bad('狀態頁：裝置的提示不對：' + t);
        } catch (e) { bad('裝置清單：' + e.message); }
        await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/access`);
        await page.waitForLoadState('networkidle');
        const addItem = async (opt, value) => {
            const input = page.locator(`[id="cbid.${NAME}.access.${opt}"] .add-item input[type=text]`).first();
            await input.fill(value);
            await input.press('End');   // 驗證在 keyup 時跑：fill 不會觸發，先按一個鍵
            await input.press('Enter');
        };
        try {
            (await field('groups').isVisible()) ? bad('只開放台灣時不該顯示 ISP 勾選') : ok('只開放台灣（預設）時不顯示 ISP 勾選');
            await page.locator(`[id="widget.cbid.${NAME}.access.mode.1"]`).evaluate(el => el.click());
            await page.waitForTimeout(300);
            (await field('groups').isVisible()) ? ok('自訂 ISP：顯示勾選清單') : bad('自訂 ISP：沒有顯示勾選清單');
            const box = page.locator(`[id="cbid.${NAME}.access.groups"]`);
            const ids = await box.locator('input[type=checkbox]:not([data-all])').evaluateAll(cs => cs.map(c => c.value));
            let wantGroups;
            if (ids.length) {
                // 有台灣 IP 資料（mock）：取消「其他台灣網段」
                const gt = await box.innerText();
                /中華電信/.test(gt) && /萬個位址/.test(gt) && /全選（含日後新增的 ISP）/.test(gt) ? ok('ISP 清單：名稱、位址數（萬）、全選') : bad(`ISP 清單內容不對\n     ${gt.slice(0, 200)}`);
                await box.locator('input[value=other]').evaluate(el => el.click());
                (await box.locator('input[data-all]').isChecked()) ? bad('取消一組後「全選」應該跟著取消') : ok('取消一組：全選跟著取消');
                wantGroups = ids.filter(x => x !== 'other').join(' ');
            } else {
                // 服務沒有執行（真的容器）：清單只有「全選」，取消 = 一組都不勾，要寫成 list groups ''
                await box.locator('input[data-all]').evaluate(el => el.click());
                wantGroups = '';
            }
            await addItem('allow', '10.0.0.0/33');
            (await field('allow').locator('.cbi-input-invalid').count()) ? ok('允許名單：前綴長度超過 32 有標示') : bad('允許名單：前綴長度超過 32 沒有標示');
            const allowInput = page.locator(`[id="cbid.${NAME}.access.allow"] .add-item input[type=text]`).first();
            /10\.0\.0\.0\/33/.test(await page.locator(`[id="cbid.${NAME}.access.allow"]`).innerText()) ? bad('允許名單：格式錯誤的項目被加進去') : ok('允許名單：格式錯誤的項目不加入');
            await allowInput.fill('');
            await allowInput.press('End');
            await addItem('allow', '203.0.113.0/24');
            await addItem('allow', '2001:db8::/32');
            await addItem('deny', '198.51.100.7');
            await page.fill('#kuroshio-access-ip', '168.95.1.1');
            await page.click('#kuroshio-access-test');
            await page.waitForFunction(() => /可以連進來|會被擋下|沒有回應/.test(document.getElementById('kuroshio-access-result').innerText), null, { timeout: 10000 }).catch(() => {});
            const tr = await page.locator('#kuroshio-access-result').innerText();
            (MOCK && ids.length ? /可以連進來/.test(tr) && /中華電信/.test(tr) : /可以連進來|會被擋下|沒有回應/.test(tr)) ? ok(`測試 IP：${tr.replace(/\s+/g, ' ')}`) : bad(`測試 IP 結果不對：${tr}`);
            await page.fill('#kuroshio-access-ip', '10.0.0.0/8');
            await page.click('#kuroshio-access-test');
            /請輸入一個 IP/.test(await page.locator('#kuroshio-access-result').innerText()) ? ok('測試 IP：格式錯誤不送出') : bad('測試 IP：格式錯誤沒有提示');
            await page.screenshot({ path: `${SHOTS}/access-edited.png`, fullPage: true });
            await page.locator('.cbi-page-actions .cbi-button-apply, .cbi-page-actions button:has-text("Save & Apply")').first().click();
            await page.waitForTimeout(6000);
            const want = { 'access.mode': 'custom', 'access.groups': wantGroups, 'access.allow': '203.0.113.0/24 2001:db8::/32', 'access.deny': '198.51.100.7' };
            for (const k of Object.keys(want)) {
                let v;
                try { v = await uciGet(`${NAME}.${k}`); } catch (e) { v = `（${e.message.split('\n')[0]}）`; }
                v === want[k] ? ok(`儲存：${k} = ${v || "''"}`) : bad(`儲存：${k} 應該是 ${want[k] || "''"}，實際 ${v}`);
            }
            // 改回只開放台灣：勾選的群組保留
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/access`);
            await page.waitForLoadState('networkidle');
            await page.locator(`[id="widget.cbid.${NAME}.access.mode.0"]`).evaluate(el => el.click());
            await page.locator('.cbi-page-actions .cbi-button-apply, .cbi-page-actions button:has-text("Save & Apply")').first().click();
            await page.waitForTimeout(6000);
            const m2 = await uciGet(`${NAME}.access.mode`), g2 = await uciGet(`${NAME}.access.groups`).catch(() => '（沒有）');
            m2 === 'taiwan' && g2 === wantGroups ? ok('改回只開放台灣：勾選的群組保留') : bad(`改回只開放台灣：mode = ${m2}、groups = ${g2}`);
            if (MOCK && ids.length) {
                // 被拒絕最多的網段：一鍵加入封鎖名單
                await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/access`);
                await page.waitForLoadState('networkidle');
                await page.locator('#kuroshio-access-status button[data-opt=deny][data-net="192.0.2.128/25"]').click();
                const dl = await page.locator(`[id="cbid.${NAME}.access.deny"]`).innerText();
                /192\.0\.2\.128\/25/.test(dl) ? ok('一鍵加入封鎖名單') : bad(`一鍵加入封鎖名單沒有作用\n     ${dl}`);
            }
        } catch (e) { bad(`連線來源頁操作中斷：${e.message.split('\n')[0]}`); }
        await page.screenshot({ path: `${SHOTS}/access-saved.png`, fullPage: true });
        if (errors.length) bad(`連線來源頁：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
    }

    // 黑潮：社群自動規則，專業模式有 require_ip_match / has_txt；存進 UCI 後簡易模式也看得到（不讓設定藏起來）
    if (NAME === 'kuroshio') {
        errors = [];
        const ruleKey = k => `${NAME}.@community_rule[-1].${k}`;
        // 儲存並套用之後 LuCI 會自己重新整理，剛好撞上時再試一次
        const setMode = async m => {
            for (let i = 0; ; i++) {
                try { return await page.evaluate(([n, v]) => localStorage.setItem(n + '-ui-mode', v), [NAME, m]); }
                catch (e) { if (i >= 2) throw e; await page.waitForLoadState('networkidle').catch(() => {}); }
            }
        };
        const modalCheck = async opt => {
            const c = page.locator(`.modal [id$=".${opt}"] input[type=checkbox]`).first();
            if (!(await c.isChecked())) await c.evaluate(el => el.click());
        };
        try {
            await setMode('pro');
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/community`);
            await page.waitForLoadState('networkidle');
            await page.locator(`[id="cbi-${NAME}-community_rule"] .cbi-section-create .cbi-button-add`).first().click();
            await page.waitForSelector('.modal [id$=".has_txt"]', { timeout: 10000 });
            const mt = await page.locator('.modal').innerText();
            /來源 IP 要在對方網域的解析結果裡/.test(mt) && /對方有設定 _kuroshio TXT 記錄/.test(mt) ? ok('自動規則（專業）：有 require_ip_match、has_txt') : bad(`自動規則（專業）：沒有 require_ip_match / has_txt\n     ${mt.slice(0, 300)}`);
            await page.locator('.modal [id$=".name"] input[type=text], .modal input[id$=".name"]').first().fill('e2e 規則');
            await modalCheck('require_ip_match');
            await modalCheck('has_txt');
            await page.locator('.modal .cbi-button-positive').first().click();
            await page.waitForTimeout(500);
            await page.locator('.cbi-page-actions .cbi-button-apply, .cbi-page-actions button:has-text("Save & Apply")').first().click();
            await page.waitForTimeout(6000);
            const got = {};
            for (const k of ['name', 'require_ip_match', 'has_txt']) { try { got[k] = await uciGet(ruleKey(k)); } catch (e) { got[k] = `（${e.message.split('\n')[0]}）`; } }
            got.name === 'e2e 規則' && got.require_ip_match === '1' && got.has_txt === '1' ? ok('自動規則：require_ip_match、has_txt 寫進 UCI') : bad(`自動規則寫進 UCI 不對：${JSON.stringify(got)}`);
            await setMode('simple');
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/community`);
            await page.waitForLoadState('networkidle');
            await page.locator(`[id="cbi-${NAME}-community_rule"] .cbi-section-table-row .cbi-button-edit`).last().click();
            await page.waitForSelector('.modal', { timeout: 10000 });
            /對方有設定 _kuroshio TXT 記錄/.test(await page.locator('.modal').innerText()) ? ok('自動規則（簡易）：已經用到的專業條件仍然顯示') : bad('自動規則（簡易）：已經用到的專業條件被藏起來');
            await page.screenshot({ path: `${SHOTS}/community-rule-modal.png`, fullPage: true });
            await page.locator('.modal button:has-text("Dismiss"), .modal .cbi-button:not(.cbi-button-positive)').first().click().catch(() => {});
        } catch (e) { bad(`自動規則操作中斷：${e.message.split('\n')[0]}`); }
        if (errors.length) bad(`自動規則：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
    }

    // 黑潮：恢復預設清單（UCI 的 filter_list 改回 kuroshio defaults --json 的清單；自己加的保留在後面）與恢復預設自訂規則
    if (NAME === 'kuroshio') {
        errors = [];
        const filterPage = async () => {
            await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/filter`);
            await page.waitForLoadState('networkidle');
            await page.waitForSelector('#kuroshio-restore-lists', { timeout: 20000 });
        };
        const saveApply = async () => {
            await page.locator('.cbi-page-actions .cbi-button-apply, .cbi-page-actions button:has-text("Save & Apply")').first().click();
            await page.waitForTimeout(MOCK ? 1500 : 6000);
        };
        /** 打開「恢復預設清單」，own = 勾「一併移除我自己加的清單」；回傳視窗裡的變更清單文字（沒有確認） */
        const openRestore = async own => {
            await page.click('#kuroshio-restore-lists');
            await page.waitForSelector('#kuroshio-restore-summary', { timeout: 10000 });
            if (own) await page.check('#kuroshio-restore-own');
            return (await page.locator('#kuroshio-restore-summary').innerText()).replace(/\s+/g, ' ');
        };
        const lists = async n => {
            const out = [];
            for (let i = 0; i < n + 1; i++) {
                let url = null, en = null;
                try { url = await uciGet(`${NAME}.@filter_list[${i}].url`); } catch (e) { break; }
                try { en = await uciGet(`${NAME}.@filter_list[${i}].enabled`); } catch (e) { en = '1'; }
                if (!url) break;
                out.push({ url, enabled: en !== '0' });
            }
            return out;
        };
        const same = (got, want) => got.length === want.length && got.every((g, i) => g.url === want[i].url && g.enabled === (want[i].enabled !== false));
        const OWN = 'https://lists.example.com/mine.txt';
        try {
            await filterPage();
            // 預設清單從頁面讀（rpcd defaults = kuroshio defaults --json），不寫死在測試裡
            const defs = await page.evaluate(() => L.require('kuroshio.ui').then(c => (c.defaults.filter || {}).lists || []));
            defs.length >= 3 ? ok(`恢復預設清單：讀到 ${defs.length} 份預設清單`) : bad(`恢復預設清單：預設清單太少（${defs.length}）`);
            // 1. 先整理成預設（連自己加的也移除）
            await openRestore(true);
            if (await page.locator('#kuroshio-restore-confirm').isDisabled()) await page.locator('.modal button:has-text("取消")').click();
            else { await page.click('#kuroshio-restore-confirm'); await page.waitForTimeout(1000); await saveApply(); }
            same(await lists(defs.length), defs) ? ok('恢復預設清單：UCI 跟預設清單一樣（名稱、網址、啟用、順序）') : bad(`恢復預設清單：UCI 跟預設不同\n     ${JSON.stringify(await lists(defs.length))}`);
            // 2. 改網址、改啟用、刪一份、加一份自己的放最前面
            const a = 0, b = defs.findIndex((d, i) => i > 0 && d.enabled !== false), c = [1, 2, 3].find(i => i !== b);
            await filterPage();
            await page.evaluate(([a, b, c, own]) => L.require('uci').then(uci => {
                const ls = uci.sections('kuroshio', 'filter_list');
                uci.set('kuroshio', ls[a]['.name'], 'url', 'https://old.example.net/list.txt');
                uci.set('kuroshio', ls[b]['.name'], 'enabled', '0');
                uci.remove('kuroshio', ls[c]['.name']);
                return uci.save().then(() => {
                    const sid = uci.add('kuroshio', 'filter_list');
                    uci.set('kuroshio', sid, 'name', '我的清單');
                    uci.set('kuroshio', sid, 'url', own);
                    uci.set('kuroshio', sid, 'enabled', '0');
                    uci.move('kuroshio', sid, uci.sections('kuroshio', 'filter_list')[0]['.name']);
                    return uci.save();
                });
            }), [a, b, c, OWN]);
            await filterPage();
            const sum = await openRestore(false);
            await page.screenshot({ path: `${SHOTS}/filter-restore-confirm.png`, fullPage: true });
            const want = [`會新增（1） ${defs[c].name}`, `網址改回預設（1） ${defs[a].name}：https://old.example.net/list.txt → ${defs[a].url}`,
                `啟用狀態改回預設（1） ${defs[b].name}：停用 → 啟用`, '順序 改回預設的順序', '保留你自己加的清單（1，排在預設清單後面） 我的清單'];
            const miss = want.filter(w => !sum.includes(w));
            !miss.length && !/會移除/.test(sum) ? ok('恢復預設清單：確認視窗列出新增、網址、啟用、順序、保留') : bad(`恢復預設清單：確認視窗內容不對（缺 ${miss.join('、')}）\n     ${sum}`);
            await page.check('#kuroshio-restore-own');
            /會移除（1） 我的清單（自己加的）/.test((await page.locator('#kuroshio-restore-summary').innerText()).replace(/\s+/g, ' '))
                ? ok('恢復預設清單：勾「一併移除我自己加的清單」→ 列在會移除') : bad('恢復預設清單：勾選後沒有列出要移除自己的清單');
            await page.uncheck('#kuroshio-restore-own');
            await page.click('#kuroshio-restore-confirm');
            await page.waitForFunction(() => /已改成這個版本的預設清單/.test(document.body.innerText), null, { timeout: 10000 }).catch(() => {});
            await saveApply();
            same(await lists(defs.length + 1), defs.concat([{ url: OWN, enabled: false }]))
                ? ok('恢復預設清單：預設清單復原，自己加的排在最後、維持停用') : bad(`恢復預設清單：結果不對\n     ${JSON.stringify(await lists(defs.length + 1))}`);
            // 3. 一併移除自己加的
            await filterPage();
            await openRestore(true);
            await page.click('#kuroshio-restore-confirm');
            await page.waitForTimeout(1000);
            await saveApply();
            same(await lists(defs.length), defs) ? ok('恢復預設清單：一併移除自己加的清單') : bad(`恢復預設清單：自己加的沒有移除\n     ${JSON.stringify(await lists(defs.length))}`);

            // 自訂網域對應（3.7.0）：新增一筆、帶埠號時說明原因、存進 UCI、刪除
            await filterPage();
            const rwSec = page.locator('#cbi-kuroshio-rewrite');
            /不能指定埠號/.test(await rwSec.innerText()) ? ok('自訂網域對應：寫明不能指定埠號') : bad('自訂網域對應：沒有寫不能指定埠號');
            await rwSec.locator('.cbi-button-add').first().click();
            await page.waitForSelector('.modal [data-name="answer"] input', { timeout: 10000 });
            await page.fill('.modal [data-name="domain"] input', '*.lab.example.com');
            await page.fill('.modal [data-name="answer"] input', '192.168.1.2:8080');
            await page.locator('.modal [data-name="answer"] input').blur();
            await page.locator('.modal [data-name="answer"] .cbi-input-invalid').count() ? ok('自訂網域對應：帶埠號不收') : bad('自訂網域對應：帶埠號沒有擋下來');
            await page.fill('.modal [data-name="answer"] input', '192.168.1.2');
            await page.locator('.modal .cbi-button-positive').first().click();
            await page.waitForSelector('.modal [data-name="answer"]', { state: 'detached', timeout: 10000 });
            await page.screenshot({ path: `${SHOTS}/filter-rewrites.png`, fullPage: true });
            await saveApply();
            const rwGet = async k => { try { return await uciGet(`${NAME}.@rewrite[0].${k}`); } catch (e) { return null; } };
            const rwGot = [await rwGet('enabled'), await rwGet('domain'), await rwGet('answer')].join(' ');
            rwGot === '1 *.lab.example.com 192.168.1.2' ? ok('自訂網域對應：存進 UCI') : bad(`自訂網域對應：UCI 不對（${rwGot}）`);
            await filterPage();
            // LuCI 按刪除時自己會先存一次、存完才重畫；等那一列消失再套用，不然同一筆會刪兩次
            const rwDel = '#cbi-kuroshio-rewrite .cbi-button-remove', rwRows = await page.locator(rwDel).count();
            await page.locator(rwDel).first().click();
            await page.waitForFunction(([q, n]) => document.querySelectorAll(q).length < n, [rwDel, rwRows], { timeout: 10000 });
            await saveApply();
            !(await rwGet('domain')) ? ok('自訂網域對應：刪除') : bad('自訂網域對應：刪除後還在');

            // 恢復預設自訂規則：目前內容備份成 .bak，編輯框與檔案換成套件附帶的預設規則
            await filterPage();
            const ta0 = page.locator('textarea').first();
            await ta0.fill('||e2e-before-reset.example^\n');
            await page.locator('.cbi-page-actions .cbi-button-save, .cbi-page-actions button:has-text("Save")').first().click();
            await page.waitForTimeout(2000);
            await filterPage();
            // 檢查規則（3.7.0）：開頁時先檢查一次，逐行列出原因（mock 固定回兩筆）
            if (MOCK) {
                const rc = await page.locator('#kuroshio-rules-check').innerText().catch(() => '');
                /1 行沒有採用、1 行要留意/.test(rc) && /隱藏網頁元素/.test(rc) ? ok('檢查規則：列出行號與原因') : bad(`檢查規則：沒有顯示\n     ${rc.slice(0, 200)}`);
                await page.screenshot({ path: `${SHOTS}/filter-rules-check.png`, fullPage: true });
            }
            await page.click('button:has-text("恢復預設自訂規則")');
            /custom-rules\.txt\.bak/.test(await page.locator('.modal').innerText()) ? ok('恢復預設自訂規則：先確認，說明備份位置') : bad('恢復預設自訂規則：確認視窗沒有說明備份');
            await page.click('#kuroshio-rules-confirm');
            await page.waitForFunction(() => /已恢復預設自訂規則/.test(document.body.innerText), null, { timeout: 10000 }).catch(() => {});
            const def = await readFile('/usr/share/kuroshio/default-custom-rules.txt');
            const now = await readFile(`/etc/${NAME}/custom-rules.txt`), bak = await readFile(`/etc/${NAME}/custom-rules.txt.bak`).catch(() => '');
            now === def && (await page.locator('textarea').first().inputValue()).trim() === def.trim() ? ok('恢復預設自訂規則：檔案與編輯框都是預設規則') : bad(`恢復預設自訂規則：內容不對\n     ${now.slice(0, 120)}`);
            /e2e-before-reset\.example/.test(bak) ? ok('恢復預設自訂規則：原本的內容備份在 custom-rules.txt.bak') : bad(`恢復預設自訂規則：沒有備份（${bak.slice(0, 120)}）`);
            await page.screenshot({ path: `${SHOTS}/filter-rules-reset.png`, fullPage: true });
        } catch (e) { bad(`恢復預設操作中斷：${e.message.split('\n')[0]}`); }
        if (errors.length) bad(`恢復預設：JavaScript 錯誤\n     ${errors.join('\n     ')}`);
    }

    // 自訂規則：編輯後存檔應寫進 /etc/<名稱>/custom-rules.txt
    await page.goto(`${BASE}/cgi-bin/luci/admin/services/${NAME}/filter`);
    await page.waitForLoadState('networkidle');
    const ta = page.locator('textarea').first();
    await ta.fill((await ta.inputValue()) + '\n||e2e-test.example^\n');
    await page.locator('.cbi-page-actions .cbi-button-save, .cbi-page-actions button:has-text("Save")').first().click();
    await page.waitForTimeout(3000);
    const rules = await readFile(`/etc/${NAME}/custom-rules.txt`);
    await page.screenshot({ path: `${SHOTS}/after-rules-save.png`, fullPage: true });
    /e2e-test\.example/.test(rules) ? ok('自訂規則寫入檔案')
        : bad(`自訂規則寫入檔案\n     檔案開頭：${rules.slice(0, 200)}\n     textarea 數量：${await page.locator('textarea').count()}\n     ${errors.join('\n     ')}`);

    await browser.close();
    console.log(`\n結果：${pass} 通過、${fail} 失敗`);
    process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
