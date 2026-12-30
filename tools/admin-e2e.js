'use strict';
// CI：Windows 本機設定頁（data/admin）端對端測試。自己啟動 kuroshio（暫存設定檔、空著的埠號），用 Playwright 實際操作：
// 登入、狀態、簡易 / 專業模式、改設定並儲存（伺服器在程式內重新啟動）、原始 JSON、網域與憑證 / 多網卡 / 多位址監聽 / 存放位置、連線來源、
// 恢復預設清單 / 自訂規則、社群（邀請碼、我的身分、新增好友、好友清單與動作〔模擬資料〕、事件紀錄、自動規則）、工具（含立即儲存學習資料）、
// 備份匯出 / 匯入、日誌、手機寬度、深色模式、登出。
//
//   cargo build -p kuroshio && node tools/admin-e2e.js
//   KUROSHIO_BIN=path/to/kuroshio SHOTS=screenshots-admin node tools/admin-e2e.js
const { chromium } = require('playwright');
const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const http = require('http');
const net = require('net');
const os = require('os');
const path = require('path');
// 設定頁版本（data/admin/app.js 的 UI_VERSION）：改版時不用改這個測試
const UI_VERSION = (fs.readFileSync(path.join(__dirname, '..', 'data', 'admin', 'app.js'), 'utf-8').match(/var UI_VERSION = '([^']+)'/) || [])[1] || '?';

const ROOT = path.resolve(__dirname, '..');
const BIN = process.env.KUROSHIO_BIN ? path.resolve(process.env.KUROSHIO_BIN) : path.join(ROOT, 'target', 'debug', process.platform === 'win32' ? 'kuroshio.exe' : 'kuroshio');
const SHOTS = path.resolve(process.env.SHOTS || 'screenshots-admin');
const WEB = path.join(ROOT, 'data', 'admin');
const { checkFlow, checkFlowEmpty, checkOtherParts, checkDataTables } = require('./flow-check.js');

let pass = 0, fail = 0;
const ok = m => { pass++; console.log(`  ✔ ${m}`); };
const bad = m => { fail++; console.log(`  ✘ ${m}`); };
const check = (cond, m, detail) => (cond ? ok(m) : bad(detail ? `${m}\n     ${detail}` : m));
// 等到條件成立（最多 8 秒）再檢查：CI 主機忙的時候，固定等零點幾秒會來不及
const soon = async (cond, ms = 8000) => {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) if (await Promise.resolve().then(cond).catch(() => false)) return;
};
// 3.5.3：外來的文字（路上 DNS 回答的版本、好友回的錯誤原因、上游名稱）放 HTML，要當純文字顯示、不能被執行
const XSS = '<img src=x onerror="window.__xss=(window.__xss||0)+1">';
const XSS_TEXT = '<img src=x onerror=';

const freePort = () => new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
});

/** 直接送 HTTP 請求（可以自己帶 Origin / Host，瀏覽器做不到） */
const raw = (port, method, p, headers, body) => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: p, headers: headers || {} }, res => {
        let data = '';
        res.on('data', c => { data += c; });
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
});

const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
    fs.mkdirSync(SHOTS, { recursive: true });
    if (!fs.existsSync(BIN)) {
        console.error(`找不到執行檔 ${BIN}（先 cargo build -p kuroshio，或用 KUROSHIO_BIN 指定）`);
        process.exit(2);
    }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroshio-admin-'));
    const [adminPort, dnsPort] = [await freePort(), await freePort()];
    const cfgFile = path.join(dir, 'config.json');
    const initial = {
        listen: { plain: { binds: ['127.0.0.1'], port: dnsPort } },
        admin: { port: adminPort, auth: true, webDir: WEB },
        cdn: { enabled: false },
        filter: { enabled: false },
        resolver: { specialUse: false },
        system: { persistDir: path.join(dir, 'state') },
        upstream: { pinned: ['udp://127.0.0.1:9'] },
        // 台灣 IP 資料用版控裡的那一份（測試的執行檔旁邊沒有 data 目錄）
        access: { dataFile: path.join(ROOT, 'data', 'geo', 'tw-ip.json') },
        // DDNS 打開時（deSEC 註冊的「套用」）不對真的業者與查 IP 的網站送請求
        ddns: { api: 'http://127.0.0.1:9/api/v1', url4: 'http://127.0.0.1:9/', url6: 'http://127.0.0.1:9/' },
        // 設定頁不認識的欄位，存檔後要保留
        xTest: { keep: true }
    };
    fs.writeFileSync(cfgFile, JSON.stringify(initial, null, 2));
    // 備份用的學習資料（CDN 關閉時服務不會動這些檔案，匯出直接讀磁碟）
    fs.mkdirSync(path.join(dir, 'state'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'state', 'cdn-domains.json'), JSON.stringify({ domains: [
        { name: 'a.example', provider: 'cloudflare', hits: 12, firstSeen: 1, lastSeen: 2, policy: 'always', v4: { verdict: 'ok', at: 100 } }] }));
    fs.writeFileSync(path.join(dir, 'state', 'blacklist.txt'), '# 測試\n203.0.113.9\n');
    // 儀表板用的統計（31 天的範例資料，見 tools/dashboard-seed.js）
    fs.writeFileSync(path.join(dir, 'state', 'stats.json'), JSON.stringify(require('./dashboard-seed.js').stats()));

    let out = '';
    const child = spawn(BIN, ['run', '-c', cfgFile], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, NO_COLOR: '1' } });
    child.stdout.on('data', d => { out += d; });
    child.stderr.on('data', d => { out += d; });
    let exited = null;
    child.on('exit', c => { exited = c; });

    const BASE = `http://127.0.0.1:${adminPort}`;
    let browser;
    try {
        // 等管理 API 起來
        let up = false;
        for (let i = 0; i < 100 && exited === null; i++) {
            try { const r = await raw(adminPort, 'GET', '/api/session'); if (r.status === 200) { up = true; break; } } catch (e) { /* 還沒好 */ }
            await sleep(200);
        }
        if (!up) throw new Error(`kuroshio 沒有啟動（結束碼 ${exited}）`);
        const token = fs.readFileSync(path.join(dir, 'admin.token'), 'utf-8').trim();
        console.log(`kuroshio ${BIN}\n設定頁 ${BASE}/  設定檔 ${cfgFile}`);

        // ---------------- 後端的存取控制（瀏覽器做不到的請求）
        console.log('存取控制');
        check((await raw(adminPort, 'GET', '/api/status')).status === 401, '沒登入時 /api/status 回 401');
        check((await raw(adminPort, 'GET', '/api/status', { Host: 'evil.example.com' })).status === 403, '非本機 Host 回 403（防 DNS rebinding）');
        const xs = await raw(adminPort, 'PUT', '/api/config', { Origin: 'http://evil.example', Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, '{}');
        check(xs.status === 403, '跨站 PUT（Origin 不是本機）回 403');
        check(JSON.parse(fs.readFileSync(cfgFile, 'utf-8')).xTest, '跨站 PUT 沒有改到設定檔');
        const ab = await raw(adminPort, 'GET', '/api/about');
        let about = {};
        try { about = JSON.parse(ab.body); } catch (e) { /* 下面報錯 */ }
        check(ab.status === 200 && about.license === 'GPL-3.0-or-later' && /^https:\/\//.test(about.source || ''), '/api/about 不用登入');
        const qr = await raw(adminPort, 'GET', '/api/qr');
        check(qr.status === 200 && /svg/.test(qr.headers['content-type']) && /<svg/.test(qr.body), '/api/qr 回 SVG（不用登入）');
        const js = await raw(adminPort, 'GET', '/app.js');
        check(js.status === 200 && /javascript/.test(js.headers['content-type']), '靜態檔 app.js');
        check(!/innerHTML|insertAdjacentHTML|document\.write|outerHTML/.test(js.body), 'app.js 不用 innerHTML（伺服器字串一律 textContent）');
        const uc = await raw(adminPort, 'GET', '/shared/ui-core.js');
        check(uc.status === 200 && /javascript/.test(uc.headers['content-type']) && /KuroshioUiCore/.test(uc.body), '介面共用邏輯 /shared/ui-core.js（data/shared/）');
        const fj = await raw(adminPort, 'GET', '/fields.json');
        let fields = null;
        try { fields = JSON.parse(fj.body); } catch (e) { /* 下面報錯 */ }
        check(fields && fields.groups && fields.groups.length >= 8, 'fields.json 可以解析');
        check((await raw(adminPort, 'GET', '/api/backup/export?kind=full')).status === 401, '沒登入時不能下載備份（401）');
        const xi = await raw(adminPort, 'POST', '/api/backup/import', { Origin: 'http://evil.example', Authorization: `Bearer ${token}` }, 'x');
        check(xi.status === 403, '跨站匯入備份（Origin 不是本機）回 403');
        // 會改東西的動作只接受 POST（GET 會被 <img src> 之類的偷偷觸發）
        for (const p of ['/api/persist/flush', '/api/filter/reset-rules']) {
            check((await raw(adminPort, 'GET', p, { Authorization: `Bearer ${token}` })).status === 405, `GET ${p} 回 405（只接受 POST）`);
            check((await raw(adminPort, 'POST', p, { Origin: 'http://evil.example', Authorization: `Bearer ${token}` }, '{}')).status === 403, `跨站 POST ${p} 回 403`);
        }
        check(!/candy\.moe/.test(js.body + fj.body), '沒有寫死真實網域');

        // ---------------- 瀏覽器
        browser = await chromium.launch();
        // bypassCSP：Playwright 的 waitForFunction 在頁面裡用 new Function 建立條件，會被設定頁嚴格的 CSP 擋下；
        // 頁面自己的程式不受影響（CSP 標籤另外檢查）
        const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: 'zh-TW', bypassCSP: true });
        const page = await ctx.newPage();
        {
            const html = fs.readFileSync(path.join(WEB, 'index.html'), 'utf-8');
            check(/Content-Security-Policy[^>]*script-src 'self'/.test(html) && !/unsafe-eval|unsafe-inline/.test(html.match(/Content-Security-Policy[^>]*>/)[0]), '設定頁有嚴格的 CSP（只允許自己的檔案）');
        }
        const errors = [];
        page.on('pageerror', e => errors.push(e.message));
        page.on('console', m => { if (m.type() === 'error' && !/favicon|Failed to load resource|ERR_CONNECTION_REFUSED|ERR_EMPTY_RESPONSE|ERR_CONNECTION_RESET/.test(m.text())) errors.push(m.text()); });
        const shot = name => page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: true });

        console.log('登入');
        await page.goto(`${BASE}/`);
        await page.waitForSelector('#login:not([hidden])');
        check(await page.isHidden('#main'), '沒登入時只顯示登入表單');
        await page.waitForFunction(() => /v\d/.test(document.getElementById('foot').textContent));
        const foot = await page.textContent('#foot');
        check(foot.includes('v' + about.version) && /GPL-3\.0-or-later/.test(foot) && /原始碼/.test(foot), '登入畫面也有頁尾（版本、授權、原始碼）', foot);
        check(await page.getAttribute('#foot-src', 'href') === about.source && await page.getAttribute('#foot-src', 'rel') === 'noopener noreferrer' && await page.getAttribute('#foot-src', 'target') === '_blank', '頁尾原始碼連結（新分頁、noopener noreferrer）');
        await shot('01-login');
        await page.fill('#login-token', 'wrong-token');
        await page.click('#login-form button[type=submit]');
        await page.waitForSelector('#login-err:not([hidden])');
        check(/不正確/.test(await page.textContent('#login-err')), 'token 錯誤時顯示錯誤訊息');
        check(!/login=failed/.test(page.url()), '網址列的 ?login=failed 已清掉');
        await page.goto(`${BASE}/?login=failed`);
        await page.waitForSelector('#login-err:not([hidden])');
        ok('/?login=failed 顯示錯誤');
        await page.fill('#login-token', token);
        await page.click('#login-form button[type=submit]');
        await page.waitForSelector('#main:not([hidden])');
        ok('token 正確 → 進入主畫面');

        console.log('狀態');
        await page.waitForSelector('#st-tiles .tile');
        const tiles = await page.textContent('#st-tiles');
        check(/版本/.test(tiles) && /3\.\d/.test(tiles), '狀態：版本', tiles.slice(0, 200));
        check(/cmd 直接執行/.test(tiles), '狀態：執行方式');
        check(/硬體/.test(tiles) && !/硬體等級/.test(tiles) && /系統記憶體/.test(tiles) && /拉回台灣/.test(tiles) && /p50/.test(tiles), '狀態：硬體（沒有等級）、記憶體、拉回台灣、回應時間');
        check(/最久未存/.test(tiles) && /上限 (\d+ 分鐘|\d+(\.\d)? 小時)(?![\d.])/.test(tiles) && !/上限 \d+\.\d{2,}/.test(tiles), '狀態：最久未存與上限', tiles.slice(-200));
        // 狀態要是「寬裕」；只有可用記憶體在保留量以上、狀態是 PSI（別的程式在等記憶體）造成的「吃緊」也算對：
        // CI 機器剛裝完瀏覽器時 PSI 還高，吃緊要 PSI 平靜一段時間才放鬆，啟動一秒就看狀態不一定寬裕（3.5.2 發布 CI）
        const memOk = (() => {
            if (/寬裕/.test(tiles)) return true;
            const num = re => { const m = tiles.match(re); return m ? Number(m[1].replace(/,/g, '')) : NaN; };
            const avail = num(/可用 ([\d,]+) MB/), reserve = num(/保留 ([\d,]+) MB（自動）/);
            const psiTight = /吃緊/.test(tiles) && /PSI [\d.]+%/.test(tiles) && avail > reserve;
            if (psiTight) console.log('     （這台機器 PSI 偏高：狀態是吃緊，可用記憶體在保留量以上，照預期）');
            return psiTight;
        })();
        check(/保留 [\d,]+ MB（自動）/.test(tiles) && memOk, '狀態：記憶體控制（系統保留量、狀態）', tiles.slice(0, 400));
        check(/快取 [\d,]+ \/ [\d,]+ 筆/.test(tiles), '狀態：動態大小（快取）', tiles.slice(0, 500));
        check(/儲存空間/.test(tiles) && /保留 .*（自動）/.test(tiles), '狀態：儲存保留空間', tiles.slice(-300));
        const lst = await page.textContent('#st-listen');
        check(lst.includes(String(dnsPort)) && /DoH3/.test(lst) && /DoQ/.test(lst), '狀態：監聽埠號', lst.slice(0, 300));
        check((await page.textContent('#st-up')).includes('udp://127.0.0.1:9'), '狀態：上游列表');
        check(await page.isVisible('#notice'), '狀態頁顯示 Windows 提醒（UDP 443 / UDP 853、setup）');
        check(/UDP 443/.test(await page.textContent('#notice')) && /kuroshio\.exe setup/.test(await page.textContent('#notice')), '提醒內容');
        const t1 = await page.textContent('#st-updated');
        await page.waitForFunction(t => document.getElementById('st-updated').textContent !== t, t1, { timeout: 12000 }).then(() => ok('狀態每 5 秒自動更新'), () => bad('狀態沒有自動更新'));
        await shot('02-status');

        console.log('狀態：串接（3.4.0）');
        {
            // 真的服務：兩個角色的區塊都一定顯示（這台沒有上游黑潮），句子用 API 給的
            const realChain = JSON.parse((await raw(adminPort, 'GET', '/api/chain', { Authorization: `Bearer ${token}` })).body || 'null');
            const downReal = await page.textContent('#st-chain-down').catch(() => '');
            const upReal = await page.textContent('#st-chain-up').catch(() => '');
            // 節點金鑰第一次需要時才建立：還沒有時指紋是 null，畫面寫「還沒有節點金鑰」
            check(realChain && downReal.includes(realChain.text) && realChain.serving && upReal.includes(realChain.serving.text)
                && upReal.includes(realChain.serving.fingerprint || '還沒有節點金鑰'),
                '串接：下游與上游角色都顯示，文字照 /api/chain', `${downReal.slice(0, 200)} / ${upReal.slice(0, 200)}`);
            // 假的 /api/status：串接中、上游不提供資料、上游角色（allow_downstream 關 / 開著有下游）
            const FP_UP = '3F2A-91C0-77B1-0C4E-5D21-9A60-E3F8-12AB', FP_ME = '9C01-55E2-0A7B-31D4-8F6C-2E90-B135-7A42', FP_DOWN = '7E44-0C19-D2A8-6B53-1F07-94CE-38A1-E560';
            const now = Date.now();
            const servingOn = { allowDownstream: true, text: '提供資料給下游黑潮：目前 1 台',
                note: '區網裡任何會講這個協定的裝置都拿得到資料與放行；有啟用「繞過防護」清單時建議關閉 allow_downstream', nodeId: '0f1e2d3c4b5a6978', fingerprint: FP_ME,
                downstreams: [{ address: '192.168.1.2', nodeId: '1a2b3c4d5e6f7081', fingerprint: FP_DOWN, version: '3.4.0', viaNat: true, names: 6, firstSeen: now - 7200e3, lastSeen: now - 60e3, expiresAt: now + 840e3 }],
                share: { ready: true, requests: 3, chunks: 9, lastAt: now - 600e3, cacheBytes: 81234 }, probes: { count24h: 0, lastAt: null }, refused: { rate: 0, notPrivate: 0, notAllowed: 0 } };
            const servingOff = Object.assign({}, servingOn, { allowDownstream: false, note: null, downstreams: [],
                text: '不提供資料給下游（allow_downstream 關閉）：下游黑潮會自己重做評測、CDN 掃描、下載清單，重複使用網路（含這台的頻寬）',
                share: { ready: false, requests: 0, chunks: 0, lastAt: null, cacheBytes: 0 }, probes: { count24h: 2, lastAt: now - 300e3 } });
            const upstream = { address: '192.168.1.1', proto: 'udp', via: 'gateway', version: '3.4.0', nodeId: 'a1b2c3d4e5f60718', fingerprint: FP_UP, allowDownstream: true,
                caps: ['share', 'reg'], path: ['a1b2c3d4e5f60718'], depth: 2, viaNat: false, since: now - 3600e3, lastOkAt: now - 20e3, failures: 0, keyChangedAt: null, previousFingerprint: null,
                registered: { ok: true, at: now - 300e3, expiresAt: now + 600e3, names: 6 }, error: null };
            const FP_NEW = '77AA-0B1C-2D3E-4F50-6172-8394-A5B6-C7D8';
            const CASES = {
                // 3.5.3：上游的金鑰換了、等確認
                keyUnconfirmed: { enabled: true, state: 'released', reason: 'key-unconfirmed', text: `暫停串接：上游黑潮的金鑰換了（舊指紋 ${FP_UP}，新指紋 ${FP_NEW}），確認是你換的才接受；在那之前用自己的加密上游`,
                    upstream: Object.assign({}, upstream, { fingerprint: FP_NEW, since: null, lastOkAt: null, registered: null }), backupActive: false, retryAt: now + 60e3,
                    pendingKey: { fingerprint: FP_NEW, previousFingerprint: FP_UP, at: now - 60e3 }, shared: null, serving: servingOn },
                chained: { enabled: true, state: 'chained', reason: null, text: '串接中：上游 192.168.1.1（黑潮 3.4.0），評測結果與 CDN 節點由上游提供', upstream, backupActive: false, retryAt: null,
                    shared: { enabled: true, lastSyncAt: now - 1800e3, nextSyncAt: now + 3600e3, error: null, skippedJobs: ['dns-benchmark', 'cdn-pool'],
                        objects: [{ kind: 'upstreams', at: now - 7200e3, bytes: 6624, importedAt: now - 1800e3, fresh: true, error: null }] }, serving: servingOff },
                notAllowed: { enabled: true, state: 'released', reason: 'not-allowed', text: '上游黑潮 3.4.0 不提供資料（allow_downstream 關閉）：自己做評測，會重複使用網路；每 10 分鐘確認一次，上游重新開放就自動接回',
                    upstream: Object.assign({}, upstream, { via: null, allowDownstream: false, caps: [], since: null, lastOkAt: null, registered: null }), backupActive: false, retryAt: null, shared: null, serving: servingOn }
            };
            let mode = 'chained';
            await page.route('**/api/status', async r => {
                const res = await r.fetch();
                const j = await res.json();
                j.chain = CASES[mode];
                // 3.5.3：路徑檢查的警告（帶著路上 DNS 回答的版本文字）、上游名稱與原因放 HTML
                j.network = { path: { enabled: true, checkedAt: now, summary: '一般 DNS 被接走', warnings: ['路由器或業者的 DNS 軟體（' + XSS + '）'] } };
                // 3.5.3：公開頁對外開放，詳細頁是自動產生的隨機路徑
                j.site = { public: true, detailPath: '/d-0123456789abcdef', detailUrl: 'https://dns.example.net/d-0123456789abcdef/', detailRandom: true, detailGuessable: false };
                j.upstreams = [{ id: 'udp://192.168.1.1:53', type: 'udp', role: 'chain', ok: 10, fail: 0, avgMs: 2.1, reason: null, region: null, pathBlocked: false, via: null },
                    { id: 'https://xss.example.net/' + XSS, type: 'doh', role: 'auto', ok: 0, fail: 0, avgMs: null, reason: XSS, region: null, pathBlocked: false, via: null },
                    { id: 'tls://dns.example.net', type: 'dot', role: 'auto', ok: 5, fail: 0, avgMs: 31, reason: '覆蓋', region: 'JP', regionSource: 'registered', near: true, pathBlocked: false, via: null,
                        servfail: 2, late: 7, unanswered: 1 }].concat(j.upstreams || []);
                // 3.5.0 F12、F8：CDN 驗證節流（減量中）與網域資料的磁碟用量
                j.cdn = Object.assign({}, j.cdn || {}, { pace: { enabled: true, lite: false, perMin: 30, maxPerMin: 60, minPerMin: 7, paced: true, usedLastMin: 30, usedThisMin: 4, cpuPct: 41, waited: 12, capped: 3, since: Date.now() - 300e3 },
                    dbEntries: 2000, dbDiskKB: 2218, dbFileKB: 1722, dbBudgetKB: null, cdnDirKB: 2600 });
                r.fulfill({ response: res, body: JSON.stringify(j) });
            });
            const show = async m => {
                mode = m;
                await page.goto(`${BASE}/#settings`);
                await page.goto(`${BASE}/#status`);
                await page.waitForFunction(t => (document.getElementById('st-chain-down') || {}).textContent && document.getElementById('st-chain-down').textContent.includes(t), CASES[m].text, { timeout: 10000 }).catch(() => {});
                return [await page.textContent('#st-chain-down').catch(() => ''), await page.textContent('#st-chain-up').catch(() => '')];
            };
            let [down, up] = await show('chained');
            check(down.includes('串接中：上游 192.168.1.1（黑潮 3.4.0），評測結果與 CDN 節點由上游提供') && down.includes(FP_UP) && /上游評測結果/.test(down) && /略過的工作（由上游黑潮提供）：DNS 評測、台灣節點池/.test(down),
                '串接畫面：串接中（上游指紋、共用結果、略過的工作）', down.slice(0, 400));
            const upTable = await page.textContent('#st-up');
            check(/串接/.test(upTable) && /自動（覆蓋 · 鄰近（註冊地 JP））/.test(upTable), '上游表格：串接上游的角色、地區（3.5.0：註冊地）顯示在原因旁邊', upTable.slice(0, 300));
            check(/SERVFAIL 2、來不及 7/.test(upTable), '上游表格：SERVFAIL 與來不及另外計（3.5.0 F4）', upTable.slice(0, 300));
            {
                const all = await page.textContent('body');
                await page.waitForTimeout(300);
                check(all.includes('DNS 軟體（' + XSS_TEXT) && upTable.includes('https://xss.example.net/' + XSS_TEXT) && !(await page.evaluate(() => window.__xss)),
                    '狀態：網路路徑警告、上游名稱裡的 HTML 當純文字（3.5.3）', `__xss = ${await page.evaluate(() => window.__xss)}`);
            }
            const cdnInfo = (await page.textContent('#st-cdn-pace').catch(() => '')) + ' ' + (await page.textContent('#st-cdn-store').catch(() => ''));
            check(/CDN 驗證減量中/.test(cdnInfo) && /磁碟佔用 2\.2 MB（檔案長度合計 1\.7 MB）/.test(cdnInfo) && await page.isVisible('#st-cdn-pace.msg.warn'),
                'CDN 驗證節流（減量中，提醒樣式）與網域資料的磁碟用量（3.5.0 F12、F8）', cdnInfo.slice(0, 300));
            check(up.includes('不提供資料給下游（allow_downstream 關閉）：下游黑潮會自己重做評測、CDN 掃描、下載清單，重複使用網路（含這台的頻寬）') && /目前沒有下游連上來/.test(up) && !/建議關閉/.test(up),
                '串接畫面：上游角色 allow_downstream 關閉的說明（整句）', up.slice(0, 400));
            check((await page.locator('#st-chain button').count()) === 0, '串接畫面：沒有任何按鈕');
            await shot('02b-status-chain');
            [down, up] = await show('notAllowed');
            check(down.includes('上游黑潮 3.4.0 不提供資料（allow_downstream 關閉）：自己做評測，會重複使用網路；每 10 分鐘確認一次，上游重新開放就自動接回') && await page.isVisible('#st-chain-down .msg.warn'),
                '串接畫面：上游不提供資料（allow_downstream 關閉）…會重複使用網路（提醒樣式、整句）', down.slice(0, 300));
            check(up.includes('提供資料給下游黑潮：目前 1 台') && up.includes('有啟用「繞過防護」清單時建議關閉 allow_downstream') && up.includes(FP_ME) && up.includes(FP_DOWN) && up.includes('192.168.1.2') && /經 NAT/.test(up),
                '串接畫面：上游角色開著時的說明與連上來的下游清單（指紋、位址、經 NAT）', up.slice(0, 500));
            const sd = await page.textContent('#st-site-detail').catch(() => '');
            check(sd.includes('https://dns.example.net/d-0123456789abcdef/') && /隨機路徑/.test(sd) && await page.isVisible('#st-site-regen'),
                '公開頁的詳細頁（3.5.3）：顯示完整網址與「重新產生網址」', sd.slice(0, 200));
            [down] = await show('keyUnconfirmed');
            check(down.includes(FP_NEW) && down.includes(FP_UP) && /等你確認/.test(down) && await page.isVisible('#st-chain-accept') && await page.isVisible('#st-chain-down .msg.warn'),
                '串接畫面：上游的金鑰換了（3.5.3）：新舊指紋、提醒樣式、「接受新的金鑰」按鈕', down.slice(0, 400));
            await page.setViewportSize({ width: 390, height: 800 });
            await page.waitForTimeout(300);
            const w = await page.evaluate(() => document.documentElement.scrollWidth);
            check(w <= 391, '串接畫面：390 px 寬沒有水平捲動', `scrollWidth = ${w}`);
            await shot('02c-status-chain-mobile');
            await page.setViewportSize({ width: 1280, height: 900 });
            await page.unroute('**/api/status');
        }

        console.log('設定：簡易 / 專業');
        await page.evaluate(() => localStorage.removeItem('kuroshio-ui-mode'));
        await page.goto(`${BASE}/#settings`);
        await page.waitForSelector('#cfg-groups button');
        const groups = await page.$$eval('#cfg-groups button', bs => bs.map(b => b.textContent));
        check(['服務與監聽', '網域與憑證', '連線來源', '上游', '過濾', 'CDN', 'DDNS', '憑證', '公開頁', '社群', '系統', '日誌'].every(g => groups.some(x => x.includes(g))), '設定分類齊全', groups.join(' / '));
        check(!groups.some(x => x.includes('原始 JSON')), '簡易模式沒有原始 JSON');
        check(await page.isVisible('[data-key="listen.doh.windowsMode"]'), '服務與監聽：Windows 443 模式');
        check(await page.isVisible('[data-key="listen.plain.port"]') && !(await page.isVisible('[data-key="listen.doh.trustProxy"]')), '簡易模式隱藏專業欄位');
        check(await page.isVisible('#notice'), '服務與監聽分類也顯示 Windows 提醒');
        // 3.5.2：積極台灣節點（簡易模式也看得到，預設開）
        await page.click('#cfg-groups button[data-group=cdn]');
        check(await page.isVisible('[data-key="cdn.twFirst"]') && await page.isChecked('[data-key="cdn.twFirst"] input[type=checkbox]')
            && /積極台灣節點/.test(await page.textContent('[data-key="cdn.twFirst"]')), 'CDN：積極台灣節點（簡易模式、預設開）');
        await page.click('#cfg-groups button[data-group=listen]');
        await shot('03-settings-simple');
        await page.click('#mode-toggle button[data-mode=pro]');
        check(await page.isVisible('[data-key="listen.doh.trustProxy"]'), '切到專業模式顯示全部欄位');
        await page.reload();
        await page.waitForSelector('#cfg-groups button');
        check(await page.evaluate(() => localStorage.getItem('kuroshio-ui-mode')) === 'pro' && await page.isVisible('[data-key="listen.doh.trustProxy"]'), '專業模式記在瀏覽器（重新整理後保留）');
        // 預設值顯示成提示文字
        const ph = await page.getAttribute('[data-key="listen.doh.port"] input', 'placeholder');
        check(/^\d+$/.test(ph || ''), '數字欄位用伺服器預設值當提示文字', ph);

        console.log('設定：修改並儲存');
        await page.selectOption('[data-key="listen.doh.windowsMode"] select', 'httpsys');
        await page.fill('[data-key="listen.doh.port"] input', 'abc');
        check(await page.isVisible('[data-key="listen.doh.port"] .err-text'), '格式錯誤時顯示錯誤');
        check(await page.isDisabled('#btn-save'), '有錯誤時不能儲存');
        await page.fill('[data-key="listen.doh.port"] input', '');
        await page.click('#cfg-groups button[data-group=upstream]');
        await page.fill('[data-key="resolver.timeoutMs"] input', '1777');
        await page.fill('[data-key="upstream.fallback"] textarea', 'udp://127.0.0.2\nudp://127.0.0.3');
        await page.check('[data-key="resolver.specialUse"] input[type=checkbox]');
        await page.click('#cfg-groups button[data-group=filter]');
        check(await page.locator('[data-key="filter.lists"] tbody tr').count() >= 5, '過濾：訂閱清單表格（伺服器預設清單）');
        const prot = page.locator('[data-key="filter.lists"] select[aria-label="保護"]');
        check(await prot.count() >= 5, '過濾（專業模式）：訂閱清單有「保護」欄');
        await prot.nth(0).selectOption('true');
        check(/項未儲存的變更/.test(await page.textContent('#save-msg')), '儲存列顯示未儲存的變更數', await page.textContent('#save-msg'));
        check(await page.locator('#cfg-groups .dot').count() >= 2, '有變更的分類有標示');
        await shot('04-settings-pro-edited');
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent) || !document.getElementById('login').hidden, null, { timeout: 40000 });
        const smsg = await page.textContent('#save-msg');
        check(/已儲存並套用/.test(smsg), '儲存 → 等服務重新啟動 → 成功訊息', smsg);
        check(await page.isHidden('#login'), '重新載入後仍然是登入狀態');
        const saved = JSON.parse(fs.readFileSync(cfgFile, 'utf-8'));
        check(saved.resolver && saved.resolver.timeoutMs === 1777, '設定檔：resolver.timeoutMs = 1777');
        check(saved.listen && saved.listen.doh && saved.listen.doh.windowsMode === 'httpsys', '設定檔：listen.doh.windowsMode = httpsys');
        check(JSON.stringify(saved.upstream && saved.upstream.fallback) === '["udp://127.0.0.2","udp://127.0.0.3"]', '設定檔：清單欄位一行一個');
        check(!('specialUse' in (saved.resolver || {})), '設定檔：改回預設值的欄位被移除（只存跟預設不同的欄位）', JSON.stringify(saved.resolver));
        check(saved.listen.doh.port === undefined, '設定檔：清空的欄位不寫入');
        check(saved.xTest && saved.xTest.keep === true, '設定檔：不認識的欄位保留');
        check(saved.filter && saved.filter.lists && saved.filter.lists[0].protect === true && !('protect' in saved.filter.lists[1]), '設定檔：清單的保護旗標存成布林、沒選的不寫', JSON.stringify(saved.filter && saved.filter.lists && saved.filter.lists.slice(0, 2)));
        check(saved.admin && saved.admin.webDir === WEB && saved.listen.plain.port === dnsPort && saved.filter.enabled === false, '設定檔：原本的設定保留');
        check(/設定頁更新了/.test(out) && /重新載入/.test(out), '伺服器重新載入');
        const cfgApi = await page.evaluate(() => fetch('/api/config').then(r => r.json()));
        check(cfgApi.effective.resolver.timeoutMs === 1777, '重新載入後生效（/api/config effective）');
        await page.click('#cfg-groups button[data-group=upstream]');
        check(await page.inputValue('[data-key="resolver.timeoutMs"] input') === '1777', '重新讀取後表單顯示新值');
        await shot('05-settings-saved');

        console.log('設定：恢復預設清單、恢復預設自訂規則');
        {
            // 預設清單從伺服器讀（GET /api/config 的 defaults），不寫死在測試裡
            const defs = (await page.evaluate(() => fetch('/api/config').then(r => r.json()))).defaults.filter.lists;
            const OWN = 'https://lists.example.com/mine.txt';
            const saveWait = async () => {
                await page.click('#btn-save');
                await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent), null, { timeout: 40000 });
                return JSON.parse(fs.readFileSync(cfgFile, 'utf-8'));
            };
            const sameLists = (got, want) => Array.isArray(got) && got.length === want.length
                && got.every((g, i) => g.url === want[i].url && (g.enabled !== false) === (want[i].enabled !== false) && g.name === want[i].name);
            check(defs.length >= 3, `恢復預設清單：讀到 ${defs.length} 份預設清單`);
            await page.click('#cfg-groups button[data-group=filter]');
            const tbl = '[data-key="filter.lists"]';
            // 改網址、停用一份預設啟用的、刪一份、加一份自己的（停用）
            const b = defs.findIndex((d, i) => i > 0 && d.enabled !== false), c = [1, 2, 3].find(i => i !== b);
            await page.fill(`${tbl} tbody tr:nth-child(1) input[aria-label="網址"]`, 'https://old.example.net/list.txt');
            await page.uncheck(`${tbl} tbody tr:nth-child(${b + 1}) input[aria-label="啟用"]`);
            await page.click(`${tbl} tbody tr:nth-child(${c + 1}) button.danger`);
            await page.click(`${tbl} button:has-text("新增一列")`);
            await page.fill(`${tbl} tbody tr:last-child input[aria-label="名稱"]`, '我的清單');
            await page.fill(`${tbl} tbody tr:last-child input[aria-label="網址"]`, OWN);
            await page.uncheck(`${tbl} tbody tr:last-child input[aria-label="啟用"]`);
            await page.click('#restore-lists');
            await page.waitForSelector('#restore-box:not([hidden]) #restore-summary');
            const sum = (await page.textContent('#restore-summary')).replace(/\s+/g, ' ');
            const want = [`會新增（1）${defs[c].name}`, `網址改回預設（1）${defs[0].name}：https://old.example.net/list.txt → ${defs[0].url}`,
                `啟用狀態改回預設（1）${defs[b].name}：停用 → 啟用`, `${defs[0].name}：保護「保護」→「自動」`, '保留你自己加的清單（1，排在預設清單後面）我的清單'];
            const miss = want.filter(w => !sum.includes(w));
            check(!miss.length && !/會移除/.test(sum), '恢復預設清單：確認區塊列出新增、網址、啟用、保護、保留', `缺 ${miss.join('、')}\n     ${sum}`);
            await page.check('#restore-own');
            check(/會移除（1）我的清單（自己加的）/.test((await page.textContent('#restore-summary')).replace(/\s+/g, ' ')), '恢復預設清單：勾「一併移除我自己加的清單」→ 列在會移除');
            await page.uncheck('#restore-own');
            await shot('05b-restore-lists');
            await page.click('#restore-confirm');
            check(await page.isHidden('#restore-box') && /項未儲存的變更/.test(await page.textContent('#save-msg')), '恢復預設清單：確定後是未儲存的變更（還要按儲存並套用）');
            let saved2 = await saveWait();
            check(sameLists(saved2.filter.lists, defs.concat([{ name: '我的清單', url: OWN, enabled: false }])), '恢復預設清單：存檔後預設清單復原，自己加的排在最後、維持停用',
                JSON.stringify(saved2.filter.lists));
            await page.click('#cfg-groups button[data-group=filter]');
            await page.click('#restore-lists');
            await page.check('#restore-own');
            await page.click('#restore-confirm');
            saved2 = await saveWait();
            check(!('lists' in (saved2.filter || {})), '恢復預設清單：一併移除自己加的 → 跟預設一樣，設定檔不寫 filter.lists', JSON.stringify(saved2.filter));
            await page.click('#cfg-groups button[data-group=filter]');
            await page.click('#restore-lists');
            check(await page.isDisabled('#restore-confirm') && /已經跟這個版本的預設一樣/.test(await page.textContent('#restore-summary')), '恢復預設清單：已經是預設時不能按確定');
            await page.click('#restore-cancel');

            // 自訂網域對應（3.7.0）：新增、欄位檢查、儲存後真的照對應回答、停用
            const rw = '[data-key="rewrites"]';
            check(/不能指定埠號/.test(await page.textContent('#cfg-group')) && !(await page.locator(`${rw} button:has-text("恢復預設清單")`).count()),
                '自訂網域對應：寫明不能指定埠號，沒有「恢復預設清單」');
            await page.click(`${rw} button:has-text("新增一列")`);
            await page.fill(`${rw} tbody tr:last-child input[aria-label="網域"]`, 'nas.example.com');
            await page.fill(`${rw} tbody tr:last-child input[aria-label^="對應到"]`, '192.168.1.2:8080');
            check(/不能指定埠號/.test(await page.textContent(`${rw} .err-text`)), '自訂網域對應：帶埠號時說明原因', await page.textContent(`${rw} .err-text`));
            await page.fill(`${rw} tbody tr:last-child input[aria-label^="對應到"]`, '192.168.1.2');
            const askNas = () => page.evaluate(() => fetch('/api/trace?name=nas.example.com&type=A').then(r => r.json())).then(r => JSON.stringify(r.rewrite));
            let got = await saveWait();
            check(got.rewrites.length === 1 && got.rewrites[0].domain === 'nas.example.com' && got.rewrites[0].answer === '192.168.1.2' && got.rewrites[0].enabled !== false,
                '自訂網域對應：寫進設定檔', JSON.stringify(got.rewrites));
            check(await askNas() === '{"answers":["192.168.1.2"],"cname":null}', '自訂網域對應：儲存後生效', await askNas());
            const out = execFileSync(BIN, ['query', 'nas.example.com', '-s', `127.0.0.1:${dnsPort}`], { encoding: 'utf-8' });
            check(/192\.168\.1\.2/.test(out), '自訂網域對應：實際查詢拿到設定的 IP', out);
            await shot('05c-rewrites');
            await page.uncheck(`${rw} tbody tr:last-child input[aria-label="啟用"]`);
            got = await saveWait();
            check(got.rewrites.length === 1 && got.rewrites[0].enabled === false && await askNas() === 'null', '自訂網域對應：停用', JSON.stringify(got.rewrites));

            // 恢復預設自訂規則：先備份成 custom-rules.txt.bak，換成這個版本的預設規則
            const rulesFile = path.join(dir, 'custom-rules.txt');
            fs.writeFileSync(rulesFile, '||e2e-before-reset.example^\n');
            await page.waitForFunction(() => /custom-rules\.txt/.test(document.getElementById('rules-file').textContent), null, { timeout: 5000 }).catch(() => {});
            check(await page.textContent('#rules-file') === rulesFile, '自訂規則：顯示檔案位置', await page.textContent('#rules-file'));
            // 檢查規則（3.7.0）：哪一行寫錯、為什麼；規則文字是外來的，要當純文字顯示
            fs.writeFileSync(rulesFile, '||good.example.com^$client=192.168.1.50\nexample.com##' + XSS + '\n||*^\n');
            await page.click('#custom-rules button:has-text("檢查規則")');
            await page.waitForSelector('#rules-check tbody tr', { timeout: 10000 }).catch(() => {});
            const rc = await page.textContent('#rules-check');
            check(/1 行沒有採用、1 行要留意/.test(rc) && rc.includes(XSS_TEXT) && /全部斷網|每一台/.test(rc), '檢查規則：列出行號與原因', rc);
            check(!(await page.evaluate(() => window.__xss)), '檢查規則：規則文字不會被當成 HTML 執行');
            await shot('05b-custom-rules-check');
            fs.writeFileSync(rulesFile, '||e2e-before-reset.example^\n');
            page.once('dialog', dl => dl.dismiss());
            await page.click('#custom-rules button:has-text("恢復預設自訂規則")');
            await sleep(500);
            check(fs.readFileSync(rulesFile, 'utf-8') === '||e2e-before-reset.example^\n', '恢復預設自訂規則：確認視窗按取消不變');
            page.once('dialog', dl => dl.accept());
            await page.click('#custom-rules button:has-text("恢復預設自訂規則")');
            await page.waitForSelector('#rules-reset-msg:not([hidden])', { timeout: 10000 });
            const rmsg = await page.textContent('#rules-reset-msg');
            check(/已恢復預設自訂規則/.test(rmsg) && rmsg.includes(rulesFile + '.bak'), '恢復預設自訂規則：顯示備份位置', rmsg);
            check(fs.readFileSync(rulesFile + '.bak', 'utf-8') === '||e2e-before-reset.example^\n', '恢復預設自訂規則：原本的內容備份在 custom-rules.txt.bak');
            check(fs.readFileSync(rulesFile, 'utf-8') === fs.readFileSync(path.join(ROOT, 'rules', 'default-custom-rules.txt'), 'utf-8'), '恢復預設自訂規則：檔案換成預設規則');
            page.once('dialog', dl => dl.accept());
            await page.click('#custom-rules button:has-text("恢復預設自訂規則")');
            await page.waitForFunction(() => /不需要變更/.test(document.getElementById('rules-reset-msg').textContent), null, { timeout: 10000 }).catch(() => {});
            check(/不需要變更/.test(await page.textContent('#rules-reset-msg')) && fs.readFileSync(rulesFile + '.bak', 'utf-8') === '||e2e-before-reset.example^\n', '恢復預設自訂規則：已經是預設時不動檔案、不蓋掉備份');
            await shot('05c-custom-rules-reset');
        }

        console.log('設定：原始 JSON');
        await page.click('#cfg-groups button[data-group=raw]');
        const rawText = await page.inputValue('#raw-json');
        check(JSON.parse(rawText).resolver.timeoutMs === 1777, '原始 JSON 顯示目前的使用者設定');
        await page.fill('#raw-json', '{ "listen": ');
        await page.click('#raw-save');
        check(/JSON 格式錯誤/.test(await page.textContent('#cfg-group .msg')), '原始 JSON：格式錯誤不送出');
        const bad1 = JSON.parse(rawText);
        bad1.listen.plain.port = 'x';
        await page.fill('#raw-json', JSON.stringify(bad1, null, 2));
        await page.click('#raw-save');
        await page.waitForFunction(() => /失敗/.test(document.getElementById('save-msg').textContent), null, { timeout: 10000 }).catch(() => {});
        check(/儲存失敗：.*listen\.plain\.port/.test(await page.textContent('#save-msg')), '原始 JSON：伺服器拒絕（400）時顯示原因', await page.textContent('#save-msg'));
        check(JSON.parse(fs.readFileSync(cfgFile, 'utf-8')).listen.plain.port === dnsPort, '原始 JSON：被拒絕時設定檔沒有變');
        await page.click('#btn-discard');
        check(/沒有未儲存的變更/.test(await page.textContent('#save-msg')), '放棄變更');
        await shot('06-settings-raw');

        console.log('網域與憑證、多網卡、多位址監聽、存放位置');
        // 測試憑證：有 openssl 才產生（沒有時只檢查「找不到檔案」的顯示）
        const certFile = path.join(dir, 'own', 'fullchain.pem'), keyFile = path.join(dir, 'own', 'privkey.pem');
        fs.mkdirSync(path.dirname(certFile), { recursive: true });
        let haveCert = false;
        try {
            execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '30', '-subj', '/CN=dns.example.com',
                '-addext', 'subjectAltName=DNS:dns.example.com', '-addext', 'basicConstraints=critical,CA:FALSE', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' });
            haveCert = fs.existsSync(certFile) && fs.existsSync(keyFile);
        } catch (e) { /* 沒有 openssl */ }
        const ifApi = await page.evaluate(() => fetch('/api/interfaces').then(r => r.json()));
        check(Array.isArray(ifApi.interfaces), '/api/interfaces 回網卡清單');
        // 網卡清單換成固定的內容（每台機器的網卡不一樣）
        const fakeIfaces = { interfaces: [
            { name: 'lo', label: 'lo', up: true, addrs: [{ ip: '127.0.0.1', family: 4, scope: 'loopback' }] },
            { name: 'eth0', label: '乙太網路', up: true, addrs: [{ ip: '203.0.113.25', family: 4, scope: 'public' }, { ip: '2001:db8::25', family: 6, scope: 'public' },
                { ip: '2001:db8::a1b2', family: 6, scope: 'public', temporary: true, deprecated: true }, { ip: 'fe80::1', family: 6, scope: 'linklocal' }] },
            { name: 'eth1', label: '乙太網路 2', up: true, addrs: [{ ip: '192.168.1.10', family: 4, scope: 'private' }] },
            { name: 'wlan0', label: 'Wi-Fi', up: false, addrs: [] }
        ] };
        await page.route('**/api/interfaces', r => r.fulfill({ contentType: 'application/json', body: JSON.stringify(fakeIfaces) }));
        await page.reload();
        await page.waitForSelector('#cfg-groups button');
        const field = k => `[data-key="${k}"]`;

        await page.click('#cfg-groups button[data-group=domain]');
        await page.waitForSelector('#panel-paths[data-ready]');
        const pathsText = await page.textContent('#panel-paths');
        check(pathsText.includes(cfgFile) && pathsText.includes(path.join(dir, 'state')) && /設定檔/.test(pathsText) && /憑證檔/.test(pathsText) && /私鑰檔/.test(pathsText) && /社群金鑰/.test(pathsText),
            '存放位置：列出設定檔、學習資料、憑證、金鑰的位置', pathsText.slice(0, 300));
        check(/含密鑰/.test(pathsText) && pathsText.includes(path.join(dir, 'admin.token')) && !pathsText.includes(token), '存放位置：只有路徑，沒有密鑰內容');
        check(await page.locator('#panel-paths button.copy').count() >= 6, '存放位置：每個路徑有複製按鈕');
        await ctx.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => {});
        await page.locator('#panel-paths button.copy').first().click();
        await page.waitForSelector('#toast:not([hidden])');
        check((await page.textContent('#toast')).includes('已複製：' + cfgFile), '存放位置：複製按鈕', await page.textContent('#toast'));
        check(/還沒有設定憑證/.test(await page.textContent('#panel-cert')) && /還沒有填憑證檔/.test(await page.textContent('#cert-hint')), '憑證：還沒設定時的說明');

        await page.fill(`${field('domain')} input`, 'https://dns.example.com/');
        check(await page.isVisible(`${field('domain')} .err-text`) && await page.isDisabled('#btn-save'), '綁定網域：格式錯誤不能儲存');
        await page.fill(`${field('domain')} input`, 'DNS.Example.com.');
        check(!(await page.isVisible(`${field('domain')} .err-text`)), '綁定網域：格式正確');
        check(await page.isChecked(`${field('ddns.enabled')} input[type=radio] >> nth=0`), 'DDNS 預設是「固定網域，不需要更新」');
        check(await page.isChecked(`${field('acme.enabled')} input[type=radio] >> nth=0`), '憑證預設是「使用我自己的憑證檔」');
        await page.fill(`${field('tls.cert')} input`, certFile);
        check(/要一起填/.test(await page.textContent(`${field('tls.key')} .err-text`)) && await page.isDisabled('#btn-save'), '憑證檔與私鑰檔要一起填');
        await page.fill(`${field('tls.key')} input`, keyFile);
        check(!(await page.isVisible(`${field('tls.key')} .err-text`)) && !(await page.isDisabled('#btn-save')), '兩個都填了就可以儲存');
        await page.check(`${field('acme.enabled')} input[type=radio] >> nth=1`);
        check(/會覆蓋/.test(await page.textContent('#cert-hint')), '改成自動申請而且填了憑證檔：提醒會被覆蓋');
        await page.check(`${field('acme.enabled')} input[type=radio] >> nth=0`);
        check(!(await page.locator('#cert-hint .msg').count()), '改回自己的憑證檔：提醒消失');

        // 多位址監聽（專業模式）、DoH 的 TLS 模式、IIS 站台名稱
        await page.click('#cfg-groups button[data-group=listen]');
        await page.waitForSelector('#panel-listeners[data-ready]');
        check(/沒有開啟任何加密協議/.test(await page.textContent('#panel-listeners')), '監聽狀態：沒有加密協議時的說明');
        const dotPort = await freePort();
        await page.fill(`${field('listen.dot.binds')} textarea`, '127.0.0.1\n999.1.1.1');
        check(/第 2 行/.test(await page.textContent(`${field('listen.dot.binds')} .err-text`)) && await page.isDisabled('#btn-save'), '監聽位址：不是 IP 不能儲存');
        await page.fill(`${field('listen.dot.binds')} textarea`, '127.0.0.1\n[::1]:853');
        check(await page.isVisible(`${field('listen.dot.binds')} .err-text`), '監聽位址：不接受中括號與埠號');
        await page.fill(`${field('listen.dot.binds')} textarea`, '127.0.0.1');
        const pickerOpts = await page.$$eval(`${field('listen.dot.binds')} select.picker option`, os => os.map(o => o.value));
        check(pickerOpts.includes('0.0.0.0') && pickerOpts.includes('::') && pickerOpts.includes('203.0.113.25') && pickerOpts.includes('192.168.1.10') && !pickerOpts.includes('fe80::1'),
            '監聽位址：可以從網卡位址挑選（不列鏈路本地位址）', pickerOpts.join(' '));
        // 192.0.2.1 不是這台機器的位址：綁定會失敗，用來檢查失敗原因的顯示
        await page.fill(`${field('listen.dot.binds')} textarea`, '127.0.0.1\n192.0.2.1');
        await page.selectOption(`${field('listen.doh.binds')} select.picker`, '192.168.1.10');
        await page.selectOption(`${field('listen.doh.binds')} select.picker`, '203.0.113.25');
        await page.selectOption(`${field('listen.doh.binds')} select.picker`, '192.168.1.10');
        check(await page.inputValue(`${field('listen.doh.binds')} textarea`) === '192.168.1.10\n203.0.113.25', '監聽位址：挑選的位址加到清單（不重複）');
        await page.fill(`${field('listen.dot.port')} input`, String(dotPort));
        if (haveCert) await page.check(`${field('listen.dot.enabled')} input[type=checkbox]`);
        await page.selectOption(`${field('listen.doh.tls')} select`, 'false');
        check(await page.isHidden(field('listen.doh.iisSite')), 'IIS 站台名稱：不是 IIS 反向代理模式時不顯示');
        await page.selectOption(`${field('listen.doh.windowsMode')} select`, 'iis-proxy');
        check(await page.isVisible(field('listen.doh.iisSite')) && /自動匯入/.test(await page.textContent(field('listen.doh.iisSite'))), 'IIS 站台名稱：IIS 反向代理模式才顯示，說明憑證會自動匯入並綁定');
        await page.fill(`${field('listen.doh.iisSite')} input`, 'bad/site"name');
        check(await page.isVisible(`${field('listen.doh.iisSite')} .err-text`), 'IIS 站台名稱：不允許的字元');
        await page.fill(`${field('listen.doh.iisSite')} input`, 'Default Web Site');

        // DDNS：出口（網卡）多選、IPv6 預設不發布
        await page.click('#cfg-groups button[data-group=ddns]');
        await page.waitForSelector(`${field('ddns.interfaces')} .iface`);
        const ifText = await page.textContent(field('ddns.interfaces'));
        check(/eth0/.test(ifText) && /乙太網路 2/.test(ifText) && /203\.0\.113\.25/.test(ifText) && /暫時位址/.test(ifText) && /已停用/.test(ifText) && /未連線/.test(ifText) && !/fe80::1/.test(ifText),
            'DDNS 出口：列出網卡與位址（標示暫時 / 已停用 / 未連線）', ifText.slice(0, 300));
        check(!(await page.locator(`${field('ddns.interfaces')} input[value=lo]`).count()), 'DDNS 出口：不列迴路介面');
        check(!(await page.isChecked(`${field('ddns.ipv6')} input[type=checkbox]`)) && /IPv6/.test(await page.textContent(`${field('ddns.ipv6')} .help`)) && /擋/.test(await page.textContent(`${field('ddns.ipv6')} .help`)),
            'DDNS：IPv6 預設不發布，並說明原因');
        await page.check(`${field('ddns.ipv6')} input[type=checkbox]`);
        await page.check(`${field('ddns.interfaces')} input[value=eth0]`);
        await page.check(`${field('ddns.interfaces')} input[value=eth1]`);
        await page.fill(`${field('ddns.records')} textarea`, 'not a domain');
        check(await page.isVisible(`${field('ddns.records')} .err-text`), 'DDNS 記錄：格式錯誤');
        await page.fill(`${field('ddns.records')} textarea`, '');
        check(/DDNS 沒有啟用（固定網域）/.test(await page.textContent('#panel-ddns')), 'DDNS 結果：固定網域時說明不會更新記錄');
        await shot('06b-ddns-edited');
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent) || !document.getElementById('login').hidden, null, { timeout: 40000 });
        check(/已儲存並套用/.test(await page.textContent('#save-msg')), '儲存網域、憑證、出口、監聽位址', await page.textContent('#save-msg'));
        const cfg2 = (await page.evaluate(() => fetch('/api/config').then(r => r.json())));
        const u2 = cfg2.user;
        check(u2.domain === 'dns.example.com', '設定：domain = dns.example.com（整理成小寫、去掉結尾的點）', JSON.stringify(u2.domain));
        check(u2.tls && u2.tls.cert === certFile && u2.tls.key === keyFile, '設定：tls.cert / tls.key（自己的憑證檔）', JSON.stringify(u2.tls));
        check(u2.acme === undefined && !(u2.ddns && 'enabled' in u2.ddns) && cfg2.effective.acme.enabled === false && cfg2.effective.ddns.enabled === false, '設定：固定網域、自備憑證（不開 DDNS、不開 ACME）');
        check(u2.ddns && u2.ddns.ipv6 === true && JSON.stringify(u2.ddns.interfaces) === '["eth0","eth1"]' && !('records' in u2.ddns), '設定：ddns.ipv6 = true、ddns.interfaces = [eth0, eth1]', JSON.stringify(u2.ddns));
        check(JSON.stringify(u2.listen.dot.binds) === '["127.0.0.1","192.0.2.1"]' && JSON.stringify(u2.listen.doh.binds) === '["192.168.1.10","203.0.113.25"]', '設定：listen.dot.binds / listen.doh.binds', JSON.stringify(u2.listen));
        check(u2.listen.doh.tls === false && u2.listen.doh.windowsMode === 'iis-proxy' && u2.listen.doh.iisSite === 'Default Web Site', '設定：listen.doh.tls = false（布林）、iisSite', JSON.stringify(u2.listen.doh));
        check(JSON.stringify(cfg2.effective.acme.domains) === '["dns.example.com"]' && cfg2.effective.site.hostname === 'dns.example.com', '綁定網域自動帶到憑證與公開頁');
        const paths2 = await page.evaluate(() => fetch('/api/paths').then(r => r.json()));
        check(paths2.tls.source === 'manual' && paths2.tls.cert === certFile && paths2.tls.exists === haveCert, '/api/paths：憑證來源是自備憑證', JSON.stringify(paths2.tls));

        await page.click('#cfg-groups button[data-group=domain]');
        await page.waitForSelector('#panel-cert[data-ready]');
        const certText = await page.textContent('#panel-cert');
        check(/自己的憑證檔/.test(certText) && certText.includes(certFile), '憑證狀態：來源與位置', certText.slice(0, 200));
        if (haveCert) check(/有效（剩 \d+ 天）/.test(certText) && /CN=dns\.example\.com/.test(certText) && /有涵蓋 dns\.example\.com/.test(certText), '憑證狀態：主體、到期、有涵蓋綁定網域', certText);
        else check(/找不到檔案/.test(certText), '憑證狀態：檔案不存在時顯示（這台機器沒有 openssl，略過憑證內容檢查）', certText);
        check(await page.inputValue(`${field('domain')} input`) === 'dns.example.com', '重新讀取後顯示綁定網域');
        await shot('06c-domain');
        await page.click('#cfg-groups button[data-group=ddns]');
        await page.waitForSelector(`${field('ddns.interfaces')} .iface`);
        check(await page.isChecked(`${field('ddns.interfaces')} input[value=eth0]`) && await page.isChecked(`${field('ddns.interfaces')} input[value=eth1]`) && !(await page.isChecked(`${field('ddns.interfaces')} input[value=wlan0]`)),
            '重新讀取後出口的勾選狀態保留');
        if (haveCert) {
            await page.click('#cfg-groups button[data-group=listen]');
            await page.waitForSelector('#panel-listeners[data-ready]');
            const lt = await page.textContent('#panel-listeners');
            check(/DoT/.test(lt) && lt.includes(String(dotPort)) && /執行中/.test(lt) && /綁定失敗/.test(lt) && /192\.0\.2\.1/.test(lt), '監聽狀態：每個位址一列，綁定失敗列出原因', lt);
            await shot('06d-listeners');
            await page.goto(`${BASE}/#status`);
            await page.waitForFunction(() => /綁定失敗/.test(document.getElementById('st-listen').textContent), null, { timeout: 8000 }).catch(() => {});
            const sl = await page.textContent('#st-listen');
            check(/綁定失敗/.test(sl) && /192\.0\.2\.1/.test(sl) && /127\.0\.0\.1/.test(sl), '狀態分頁：監聽表格列出綁定失敗的位址與原因', sl);
            await page.goto(`${BASE}/#settings`);
            await page.waitForSelector('#cfg-groups button');
        } else ok('（沒有 openssl：略過加密監聽的綁定結果檢查）');

        // ---------------- DNS 業者（3.6.0 P4，規格 12 第 5.2、5.3 節）
        // DDNS 與 ACME 都不開著存（不對真的業者、Let's Encrypt 送請求），只檢查畫面與存進去的設定
        console.log('DNS 業者（3.6.0）');
        await page.click('#cfg-groups button[data-group=ddns]');
        await page.waitForSelector('#dns-provider-info[data-provider]');
        const lab = async k => (await page.textContent(`${field(k)} .lab`)).replace(await page.textContent(`${field(k)} .lab .key`), '').trim();
        const provSel = `${field('ddns.provider')} select`;
        const provText = async () => (await page.textContent('#dns-provider-info')).replace(/\s+/g, ' ');
        check(await page.inputValue(provSel) === '' && await lab('ddns.apiToken') === 'Cloudflare API Token' && /區域 → DNS → 編輯/.test(await provText())
            && !(await page.isDisabled(`${field('ddns.httpsRecord')} input`)) && !(await page.isDisabled(`${field('ddns.proxied')} input`)),
            '業者預設 Cloudflare：token 標題、註冊步驟，HTTPS 記錄與代理可以選', `${await lab('ddns.apiToken')} / ${await provText()}`);
        const provOpts = await page.$$eval(`${provSel} option`, os => os.map(o => o.textContent));
        const provIds = await page.$$eval(`${provSel} option`, os => os.map(o => o.value).filter(Boolean));
        check(provOpts.some(o => /deSEC（免費 <名稱>\.dedyn\.io）/.test(o)) && provOpts.some(o => /DuckDNS（免費 <名稱>\.duckdns\.org）/.test(o))
            && provOpts.some(o => /Dynu（免費 <名稱>\.freeddns\.org 等）/.test(o)) && provIds.join(',') === 'cloudflare,duckdns,dynu,desec',
            '業者下拉選單：四家（Cloudflare、DuckDNS、Dynu、deSEC）', provOpts.join(' / '));
        check(await page.isHidden(field('ddns.apiId')), 'Client ID 欄位只有 Dynu 顯示');
        await page.selectOption(provSel, 'duckdns');
        const duckInfo = await provText();
        check(await lab('ddns.apiToken') === 'DuckDNS Token', '選 DuckDNS：token 欄位標題跟著換', await lab('ddns.apiToken'));
        check(/add domain/.test(duckInfo) && await page.getAttribute('#dns-provider-info .prov-site a', 'href') === 'https://www.duckdns.org/'
            && await page.getAttribute('#dns-provider-info .prov-site a', 'rel') === 'noopener noreferrer', '選 DuckDNS：註冊步驟與官網連結', duckInfo);
        check(await page.isDisabled(`${field('ddns.httpsRecord')} input`) && /DuckDNS 不支援 HTTPS 記錄：瀏覽器第一次連線先走 HTTP\/2/.test(await page.textContent(`${field('ddns.httpsRecord')} .cap-note`)),
            '選 DuckDNS：HTTPS 記錄停用並寫原因');
        check(await page.isDisabled(`${field('ddns.proxied')} input`) && /沒有代理功能/.test(await page.textContent(`${field('ddns.proxied')} .cap-note`)), '選 DuckDNS：代理停用並寫原因');
        check(/DuckDNS 只能放一個 IP，多出口時只發布預設路由的/.test(await page.textContent(`${field('ddns.interfaces')} .cap-note`)), '選 DuckDNS：多出口寫原因');
        check(await page.isHidden(field('ddns.zone')), 'Zone 只有 Cloudflare 顯示');
        await page.check(`${field('ddns.enabled')} input[type=checkbox]`);
        await page.fill(`${field('ddns.records')} textarea`, 'dns.example.com');
        check(/DuckDNS 只能更新 duckdns\.org 底下的名稱/.test(await page.textContent(`${field('ddns.records')} .err-text`)) && await page.isDisabled('#btn-save'),
            '選 DuckDNS：記錄不在 duckdns.org 底下時擋下來');
        await page.fill(`${field('ddns.records')} textarea`, 'example.duckdns.org');
        check(!(await page.isVisible(`${field('ddns.records')} .err-text`)) && !(await page.isDisabled('#btn-save')), '選 DuckDNS：<名稱>.duckdns.org 可以儲存');
        await shot('06e-provider-duckdns');
        // Dynu（3.6.1 P8）：Client ID＋Secret 兩個欄位、註冊步驟與官網、HTTPS 記錄可以選、代理停用、整組由黑潮管理、名稱只提示不擋
        await page.selectOption(provSel, 'dynu');
        const dynuInfo = await provText();
        check(await page.isVisible(field('ddns.apiId')) && await lab('ddns.apiId') === 'Dynu Client ID' && await lab('ddns.apiToken') === 'Dynu Secret',
            '選 Dynu：兩個欄位「Dynu Client ID」「Dynu Secret」', `${await lab('ddns.apiId')} / ${await lab('ddns.apiToken')}`);
        check(/API Credentials/.test(dynuInfo) && /DDNS Services/.test(dynuInfo) && /整組由黑潮管理/.test(dynuInfo)
            && await page.getAttribute('#dns-provider-info .prov-site a', 'href') === 'https://www.dynu.com/', '選 Dynu：註冊步驟、官網連結、整組由黑潮管理', dynuInfo);
        check(!(await page.isDisabled(`${field('ddns.httpsRecord')} input`)) && !(await page.locator(`${field('ddns.interfaces')} .cap-note`).count())
            && await page.isDisabled(`${field('ddns.proxied')} input`) && /Dynu 沒有代理功能/.test(await page.textContent(`${field('ddns.proxied')} .cap-note`)),
            '選 Dynu：HTTPS 記錄、多出口可以用，代理停用並寫原因');
        await page.fill(`${field('ddns.records')} textarea`, 'dns.example.com');
        check(/不是常見的 Dynu 免費網域/.test(await page.textContent(`${field('ddns.records')} .name-hint`)) && !(await page.isVisible(`${field('ddns.records')} .err-text`))
            && !(await page.isDisabled('#btn-save')), '選 Dynu：不在 Dynu 的免費網域底下只提示、不擋');
        await page.fill(`${field('ddns.records')} textarea`, 'example.dynu.net');
        check(!(await page.locator(`${field('ddns.records')} .name-hint`).count()), '選 Dynu：Dynu 的網域（example.dynu.net）沒有提示');
        await shot('06e2-provider-dynu');
        await page.selectOption(provSel, 'desec');
        check(await page.isHidden(field('ddns.apiId')), '換成 deSEC：Client ID 欄位收起來（不會送給別家）');
        check(await lab('ddns.apiToken') === 'deSEC Token' && /整組由黑潮管理/.test(await provText()) && /desec\.io/.test(await provText()), '選 deSEC：token 標題、註冊步驟、整組由黑潮管理');
        check(!(await page.isDisabled(`${field('ddns.httpsRecord')} input`)) && !(await page.locator(`${field('ddns.httpsRecord')} .cap-note`).count())
            && await page.isDisabled(`${field('ddns.proxied')} input`), '選 deSEC：HTTPS 記錄可以選，代理停用');
        await page.fill(`${field('ddns.records')} textarea`, 'dns.example.com');
        check(/不在 dedyn\.io 底下/.test(await page.textContent(`${field('ddns.records')} .name-hint`)) && !(await page.isVisible(`${field('ddns.records')} .err-text`))
            && !(await page.isDisabled('#btn-save')), '選 deSEC：不在 dedyn.io 底下只提示、不擋');
        await page.fill(`${field('ddns.records')} textarea`, 'example.dedyn.io');
        check(!(await page.locator(`${field('ddns.records')} .name-hint`).count()), '選 deSEC：<名稱>.dedyn.io 沒有提示');
        await page.uncheck(`${field('ddns.enabled')} input[type=checkbox]`);
        await page.fill(`${field('ddns.apiToken')} input`, 'example-desec-token');
        // 憑證：驗證用的業者另外選時要填那一家的 token；renewDays / propagationSec 的 0 = 自動
        await page.click('#cfg-groups button[data-group=acme]');
        await page.waitForSelector(field('acme.provider'));
        check(/目前用：deSEC（跟 DDNS 同一家）/.test(await page.textContent(field('acme.provider'))) && /預設（跟 DDNS 同一家）/.test(await page.textContent(`${field('acme.provider')} select`))
            && await lab('acme.apiToken') === 'deSEC Token（空白 = 用 DDNS 的）', '憑證：驗證用的業者預設跟 DDNS 同一家', await lab('acme.apiToken'));
        check(await page.isHidden(field('acme.zone')), '憑證：跟 DDNS 同一家（deSEC）時不顯示 Zone');
        await page.check(`${field('acme.enabled')} input[type=checkbox]`);
        await page.selectOption(`${field('acme.provider')} select`, 'cloudflare');
        check(await lab('acme.apiToken') === 'Cloudflare API Token' && /要填 Cloudflare API Token/.test(await page.textContent(`${field('acme.apiToken')} .err-text`))
            && await page.isDisabled('#btn-save') && await page.isVisible(field('acme.zone')), '憑證：另外選 Cloudflare 時要填那一家的 token（沒填不能存）');
        await page.fill(`${field('acme.apiToken')} input`, 'example-cf-token');
        check(!(await page.isVisible(`${field('acme.apiToken')} .err-text`)), '憑證：填了 token 就可以存');
        // 憑證另外選 Dynu：Client ID 也要填
        check(await page.isHidden(field('acme.apiId')), '憑證：Client ID 欄位只有選 Dynu 時顯示');
        await page.selectOption(`${field('acme.provider')} select`, 'dynu');
        check(await page.isVisible(field('acme.apiId')) && await lab('acme.apiId') === 'Dynu Client ID' && await lab('acme.apiToken') === 'Dynu Secret'
            && /要填 Dynu Client ID/.test(await page.textContent(`${field('acme.apiId')} .err-text`)) && await page.isDisabled('#btn-save'),
            '憑證：另外選 Dynu 時兩個欄位都要填（沒填 Client ID 不能存）', await lab('acme.apiId'));
        await page.fill(`${field('acme.apiId')} input`, 'example-dynu-id');
        check(!(await page.isVisible(`${field('acme.apiId')} .err-text`)), '憑證：填了 Client ID 就可以存');
        await page.fill(`${field('acme.apiId')} input`, '');
        await page.selectOption(`${field('acme.provider')} select`, 'cloudflare');
        check(/預設：自動（效期的 1\/3）/.test(await page.textContent(`${field('acme.renewDays')} .meta`)) && /預設：業者預設/.test(await page.textContent(`${field('acme.propagationSec')} .meta`))
            && /1\/3/.test(await page.textContent(`${field('acme.renewDays')} .help`)) && /deSEC、DuckDNS 與 Dynu 60 秒/.test(await page.textContent(`${field('acme.propagationSec')} .help`)),
            '憑證：續期天數與等待秒數的 0 = 自動');
        await page.fill(`${field('acme.renewDays')} input`, '0');
        check(!(await page.isVisible(`${field('acme.renewDays')} .err-text`)), '憑證：續期天數可以填 0');
        await page.selectOption(`${field('acme.provider')} select`, 'duckdns');
        await page.fill(`${field('acme.domains')} textarea`, 'example.duckdns.org\n*.example.duckdns.org');
        check(/不能同時申請 example\.duckdns\.org 與 \*\.example\.duckdns\.org/.test(await page.textContent(`${field('acme.domains')} .err-text`)), '憑證：DuckDNS 網域本身與萬用字元不能同時申請');
        await page.fill(`${field('acme.domains')} textarea`, '');
        await page.selectOption(`${field('acme.provider')} select`, 'cloudflare');
        await page.uncheck(`${field('acme.enabled')} input[type=checkbox]`);
        await shot('06f-acme-provider');
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent) || !document.getElementById('login').hidden, null, { timeout: 40000 });
        check(/已儲存並套用/.test(await page.textContent('#save-msg')), '儲存 DNS 業者', await page.textContent('#save-msg'));
        // /api/config 把 token 遮起來（********），token 本身看設定檔
        const u3 = (await page.evaluate(() => fetch('/api/config').then(r => r.json()))).user, f3 = JSON.parse(fs.readFileSync(cfgFile, 'utf-8'));
        check(u3.ddns.apiToken === '********' && f3.ddns.apiToken === 'example-desec-token' && f3.acme.apiToken === 'example-cf-token', '設定：兩家的 token 分開存（設定頁讀回來是遮起來的）');
        check(u3.ddns && u3.ddns.provider === 'desec' && JSON.stringify(u3.ddns.records) === '["example.dedyn.io"]' && !('enabled' in u3.ddns)
            && u3.acme && u3.acme.provider === 'cloudflare' && !('renewDays' in u3.acme) && !('enabled' in u3.acme),
            '設定：ddns.provider = desec、acme.provider = cloudflare 與各自的 token', JSON.stringify({ ddns: u3.ddns, acme: u3.acme }));
        // 換業者時 token 還是原本那一家的：不能存（不把 deSEC 的 token 送給 DuckDNS）
        await page.click('#cfg-groups button[data-group=ddns]');
        await page.waitForSelector(provSel);
        await page.selectOption(provSel, 'duckdns');
        check(/換了業者：這一欄還是 deSEC 的 token，請改填 DuckDNS Token/.test(await page.textContent(`${field('ddns.apiToken')} .err-text`)) && await page.isDisabled('#btn-save'),
            '換業者沒改 token：不能存', await page.textContent(`${field('ddns.apiToken')} .err-text`));
        await page.fill(`${field('ddns.apiToken')} input`, 'example-duck-token');
        check(!(await page.isVisible(`${field('ddns.apiToken')} .err-text`)), '換業者並填了新的 token：可以存');
        await page.click('#btn-discard');
        check(await page.inputValue(provSel) === 'desec', '放棄變更：業者回到 deSEC');
        // 狀態：業者、略過的功能（核心給的文字當純文字）、業者限制請求頻率
        await page.route('**/api/ddns', r => r.fulfill({ contentType: 'application/json', body: JSON.stringify({
            enabled: true, provider: 'duckdns', lastRun: Date.now() - 60000, error: '業者限制請求頻率，600 秒後再試', throttledUntil: Date.now() + 600000,
            caps: { multiIp: false, httpsRecord: false, txt: true, ownerMark: false, proxied: false, readBack: false },
            skipped: [{ what: 'multiIp', note: 'DuckDNS 只能放一個 IPv4，其他出口沒有發布 ' + XSS }, { what: 'httpsRecord', note: XSS }],
            sources: [], records: [] }) }));
        await page.click('#cfg-groups button[data-group=acme]');
        await page.click('#cfg-groups button[data-group=ddns]');
        await page.waitForSelector('#panel-ddns[data-ready]');
        const dp = await page.textContent('#panel-ddns');
        check(/DNS 業者：DuckDNS/.test(dp) && /業者限制請求頻率：.*前不呼叫它的 API/.test(await page.textContent('#ddns-throttled')), 'DDNS 結果：業者與限制請求頻率', dp.slice(0, 300));
        const sk = await page.textContent('#ddns-skipped');
        check(/多出口：DuckDNS 只能放一個 IPv4/.test(sk) && sk.includes('HTTPS 記錄：' + XSS_TEXT) && !(await page.evaluate(() => window.__xss)),
            'DDNS 結果：略過的功能（核心給的文字當純文字，3.5.3）', sk);
        await shot('06g-ddns-skipped');
        await page.unroute('**/api/ddns');

        // ---------------- 在設定頁註冊 deSEC（3.6.0 P7，規格 12 第 7A.4、7A.6 節）：/api/ddns/desec/* 用模擬的（不對真的 deSEC 送請求）
        console.log('在設定頁註冊 deSEC（3.6.0）');
        const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=';
        let sst = { state: 'none', domain: null, email: null, startedAt: null, nextCheckAt: null, tries: 0, error: null }, capN = 0;
        const sPosts = [];
        await page.route('**/api/ddns/desec/**', async r => {
            const u = new URL(r.request().url()), m = r.request().method(), p = u.pathname.replace('/api/ddns/desec/', '');
            const json = (o, status) => r.fulfill({ status: status || 200, contentType: 'application/json', body: JSON.stringify(o) });
            if (p === 'captcha') { capN++; return json({ id: 'cap-' + capN, image: PNG }); }
            if (p === 'signup' && m === 'GET') return json(sst);
            let body = {};
            try { body = JSON.parse(r.request().postData() || '{}'); } catch (e) { /* 沒有內容 */ }
            sPosts.push({ p, body });
            if (p === 'signup') {
                if (body.solution === 'wrong') return json({ error: '驗證碼不對或過期，請換一張 ' + XSS, newCaptcha: true }, 400);
                const now = Date.now();
                sst = { state: 'pending', domain: body.name + '.dedyn.io', email: body.email, startedAt: now, nextCheckAt: now + 60000, tries: 0, error: null, deadlineAt: now + 46800000, checkAfterMs: 0 };
                return json(sst);
            }
            if (p === 'signup/check') { sst = Object.assign({}, sst, { tries: sst.tries + 1, error: '還沒完成信箱驗證 ' + XSS, checkAfterMs: 30000 }); return json(sst); }
            if (p === 'signup/apply') { const d = sst.domain; sst = { state: 'none', domain: null, email: null, tries: 0, error: null }; return json({ domain: d, token: 'example-signup-token' }); }
            return json({ error: '測試沒有模擬 ' + p }, 404);
        });
        await page.reload();
        await page.waitForSelector('#cfg-groups button');
        await page.click('#cfg-groups button[data-group=ddns]');
        await page.waitForSelector('#desec-signup[data-state=none]');
        check(/還沒有帳號？在這裡註冊/.test(await page.textContent('#desec-register summary')) && capN === 0, 'deSEC 註冊：「還沒有帳號？」收起來，還沒打開不跟 deSEC 拿驗證碼');
        await page.click('#desec-register summary');
        await page.waitForSelector('#desec-captcha:not([hidden])');
        check(capN === 1 && (await page.getAttribute('#desec-captcha', 'src')) === 'data:image/png;base64,' + PNG, 'deSEC 註冊：打開後顯示驗證碼圖片（data:image/png;base64）');
        check(await page.isDisabled('#desec-submit') && await page.getAttribute('#desec-register .chk a', 'href') === 'https://desec.io/terms'
            && /\.dedyn\.io/.test(await page.textContent('#desec-register .desec-name')), 'deSEC 註冊：沒勾同意使用條款不能送出（條款連到 desec.io/terms），名稱後面固定 .dedyn.io');
        await page.fill('#desec-email', 'user@example.com');
        await page.fill('#desec-name', 'Bad_Name');
        await page.fill('#desec-solution', 'x');
        await page.check('#desec-agree');
        await page.click('#desec-submit');
        check(/名稱只能用小寫英文、數字與 -/.test(await page.textContent('#desec-msg')) && !sPosts.length, 'deSEC 註冊：名稱格式不對時不送出', await page.textContent('#desec-msg'));
        await page.fill('#desec-name', 'Example');
        await page.fill('#desec-solution', 'wrong');
        await page.click('#desec-submit');
        await page.waitForFunction(() => /送出失敗/.test(document.getElementById('desec-msg').textContent));
        for (let i = 0; i < 50 && capN < 2; i++) await sleep(100);
        await page.waitForFunction(() => !document.getElementById('desec-solution').value && /^data:image\/png;base64,/.test(document.getElementById('desec-captcha').getAttribute('src') || ''), null);
        check((await page.textContent('#desec-msg')).includes('驗證碼不對或過期，請換一張 ' + XSS_TEXT) && !(await page.evaluate(() => window.__xss)) && capN === 2,
            'deSEC 註冊：送出失敗顯示原因（純文字）、自動換一張驗證碼', await page.textContent('#desec-msg'));
        // 3.6.1：註冊區塊上方提醒 deSEC 暫停新的 dedyn.io 註冊；送出失敗的訊息改了名稱才清掉（自動換驗證碼不清）
        check(/deSEC 自 2026 年 9 月起暫停新的 dedyn\.io 註冊，送出可能被拒；已有帳號的照常貼 token/.test(await page.textContent('#desec-paused').catch(() => '')),
            'deSEC 註冊：上方提醒暫停新的 dedyn.io 註冊');
        await page.fill('#desec-name', 'example');
        check(await page.evaluate(() => document.getElementById('desec-msg').hidden), 'deSEC 註冊：換了名稱就清掉上一次的送出失敗');
        await page.fill('#desec-solution', 'right');
        await page.click('#desec-submit');
        await page.waitForSelector('#desec-signup[data-state=pending]');
        const sp = sPosts.filter(x => x.p === 'signup').pop();
        check(JSON.stringify(sp.body) === JSON.stringify({ email: 'user@example.com', name: 'example', captchaId: 'cap-2', solution: 'right', agree: true }), 'deSEC 註冊：送出的內容（名稱轉小寫、新的驗證碼、agree: true）', JSON.stringify(sp.body));
        check(/已經寄驗證信到 user@example\.com，請在 12 小時內點信裡的連結/.test(await page.textContent('#desec-pending-title')) && /下次自動檢查：/.test(await page.textContent('#desec-signup'))
            && !(await page.isDisabled('#desec-check')), 'deSEC 註冊：等待中顯示寄到哪裡、下次自動檢查、可以按「我已經點了驗證連結」');
        await page.click('#desec-check');
        await page.waitForFunction(() => /秒後可以再按/.test(document.getElementById('desec-check').textContent));
        check(await page.isDisabled('#desec-check') && (await page.textContent('#desec-signup')).includes('上一次檢查：還沒完成信箱驗證 ' + XSS_TEXT) && !(await page.evaluate(() => window.__xss)),
            'deSEC 註冊：檢查後照 checkAfterMs 停用並倒數，上一次檢查的狀況當純文字', await page.textContent('#desec-check'));
        await shot('06h-desec-pending');
        // 放棄：原因逐條列（純文字），表單打開可以重新註冊
        sst = { state: 'failed', domain: 'example.dedyn.io', email: 'user@example.com', tries: 90, error: '13 小時內沒有完成信箱驗證 ' + XSS, reasons: ['沒有點驗證信裡的連結', '這個 email 已經註冊過 deSEC', XSS] };
        await page.reload();
        await page.waitForSelector('#cfg-groups button');
        await page.click('#cfg-groups button[data-group=ddns]');
        await page.waitForSelector('#desec-signup[data-state=failed]');
        const ft = await page.textContent('#desec-failed');
        check(ft.includes('13 小時內沒有完成信箱驗證 ' + XSS_TEXT) && /這個 email 已經註冊過 deSEC/.test(ft) && await page.locator('#desec-failed li').count() === 3
            && await page.evaluate(() => document.getElementById('desec-register').open) && !(await page.evaluate(() => window.__xss)), 'deSEC 註冊：放棄時原因逐條列（純文字），可以重新註冊', ft);
        // 完成：設定頁上方醒目提示「套用」；套用 = 業者 deSEC、記錄名稱與綁定網域、token、打開 DDNS，存檔
        sst = { state: 'done', domain: 'example.dedyn.io', email: 'user@example.com', tries: 3, error: null, doneAt: Date.now() };
        await page.reload();
        await page.waitForSelector('#desec-done-banner');
        check(/註冊完成：example\.dedyn\.io，還沒有套用/.test(await page.textContent('#desec-done-banner')), 'deSEC 註冊：完成但還沒套用時設定頁上方醒目提示');
        await page.click('#cfg-groups button[data-group=ddns]');
        await page.waitForSelector('#desec-signup[data-state=done]');
        check(/註冊完成：example\.dedyn\.io/.test(await page.textContent('#desec-done-title')), 'deSEC 註冊：完成畫面');
        await shot('06i-desec-done');
        await page.click('#desec-signup button.primary');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒|請先修正/.test(document.getElementById('save-msg').textContent), null, { timeout: 40000 });
        check(/已儲存並套用/.test(await page.textContent('#save-msg')), 'deSEC 註冊：「套用」後照平常的方式存檔', await page.textContent('#save-msg'));
        const f4 = JSON.parse(fs.readFileSync(cfgFile, 'utf-8'));
        check(f4.ddns.provider === 'desec' && JSON.stringify(f4.ddns.records) === '["example.dedyn.io"]' && f4.domain === 'example.dedyn.io' && f4.ddns.apiToken === 'example-signup-token' && f4.ddns.enabled === true,
            '套用後設定：業者 deSEC、記錄名稱與綁定網域、token、DDNS 打開', JSON.stringify({ domain: f4.domain, ddns: f4.ddns }));
        await page.waitForFunction(() => !document.getElementById('desec-done-banner'), null, { timeout: 5000 }).catch(() => {});
        check(!(await page.locator('#desec-done-banner').count()), '套用之後不再提示');
        await page.unroute('**/api/ddns/desec/**');
        // 後面的測試要 DDNS 關著
        await page.click('#cfg-groups button[data-group=ddns]');
        await page.uncheck(`${field('ddns.enabled')} input[type=checkbox]`);
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent), null, { timeout: 40000 });
        console.log('裝置');
        const readCfg = () => JSON.parse(fs.readFileSync(cfgFile, 'utf-8'));
        await page.route('**/api/clients', r => r.fulfill({ contentType: 'application/json', body: JSON.stringify({
            configured: 0, max: 256, problems: [], clientInfo: false, mac: { supported: false, active: false, entries: 0 },
            visibility: { state: 'maybe', reason: 'self', source: '127.0.0.1', text: '最近的查詢全部來自這台機器自己（127.0.0.1）。' },
            recent: [{ ip: '192.168.1.50', count: 12, mac: 'aa:bb:cc:dd:ee:ff', host: XSS, name: null }, { ip: '192.168.1.51', count: 3, mac: null, host: null, name: '手機' }] }) }));
        await page.click('#cfg-groups button[data-group=clients]');
        await page.waitForSelector('#clients-visibility');
        const devText = await page.textContent('#panel-clients');
        check(/全部來自這台/.test(devText) && /不支援用 MAC/.test(devText) && /已在清單/.test(devText) && devText.includes(XSS_TEXT), '裝置：看不看得到、MAC 不支援、最近的來源（主機名稱當純文字）', devText);
        await page.click('#panel-clients button[aria-label*="192.168.1.50"]');
        const devRow = `${field('clients')} tbody tr`;
        const devIn = i => page.locator(`${devRow} input[type=text]`).nth(i);
        check(await devIn(1).inputValue() === '192.168.1.50, aa:bb:cc:dd:ee:ff', '裝置：從最近的來源加入，帶出 IP 與 MAC');
        await devIn(0).fill('客廳電視');
        await devIn(1).fill('192.168.1.x');
        check(await page.isDisabled('#btn-save') && /不是 IP、網段或 MAC/.test(await page.textContent(`${field('clients')} .err-text`)), '裝置：寫錯的 IP 不能儲存');
        await devIn(1).fill('192.168.1.50，192.168.1.64/28');
        await devIn(2).fill('device_tv, my_tag');
        await shot('06d-clients');
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent), null, { timeout: 40000 });
        const dev0 = (readCfg().clients || [{}])[0];
        check(dev0.name === '客廳電視' && String(dev0.ids) === '192.168.1.50,192.168.1.64/28' && String(dev0.tags) === 'device_tv,my_tag', '裝置：存進設定檔的格式正確', JSON.stringify(readCfg().clients));
        await page.click(`${field('clients')} button.danger`);
        check(await page.locator(devRow).textContent() === '還沒有裝置', '裝置：刪除');
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent), null, { timeout: 40000 });
        check(readCfg().clients === undefined, '裝置：清空後設定檔不留這一欄');
        await page.unroute('**/api/clients');

        console.log('連線來源');
        await page.click('#cfg-groups button[data-group=access]');
        await page.waitForSelector('#panel-access[data-ready]');
        const accText = await page.textContent('#panel-access');
        check(/只開放台灣/.test(accText) && /\d{4}-\d{2}-\d{2} 的資料/.test(accText) && !(await page.locator('#access-failopen').count()), '連線來源：目前狀態（模式、資料日期，資料讀得到就沒有警告）', accText.slice(0, 300));
        check(await page.isChecked(`${field('access.mode')} input[type=radio] >> nth=0`) && await page.isHidden(field('access.groups')), '預設「只開放台灣」，不顯示 ISP 勾選');
        const accDesc = await page.textContent('#cfg-group');
        check(/區網/.test(accDesc) && /好友/.test(accDesc) && /一律允許/.test(accDesc) && /VPN/.test(accDesc) && /優先於一切/.test(accDesc), '說明區網 / 本機 / 好友一律允許、VPN 與國外監測要加允許、封鎖優先於一切');
        await page.check(`${field('access.mode')} input[type=radio] >> nth=1`);
        await page.waitForSelector(`${field('access.groups')} .agroups[data-ready]`);
        check(await page.isVisible(field('access.groups')), '自訂 ISP：顯示勾選清單');
        const grText = await page.textContent(field('access.groups'));
        check(/中華電信/.test(grText) && /萬個位址/.test(grText) && /全選（含日後新增的 ISP）/.test(grText), 'ISP 清單：名稱、位址數（萬）、全選', grText.slice(0, 200));
        check(await page.isChecked(`${field('access.groups')} input[value="*"]`) && await page.isChecked(`${field('access.groups')} input[value=cht]`), '預設全選');
        check(/AS\d+/.test(grText), '專業模式：ISP 顯示 ASN');
        const allIds = await page.$$eval(`${field('access.groups')} input[type=checkbox]`, cs => cs.map(c => c.value).filter(v => v !== '*'));
        await page.uncheck(`${field('access.groups')} input[value=other]`);
        check(!(await page.isChecked(`${field('access.groups')} input[value="*"]`)), '取消一組：全選跟著取消');
        await page.fill(`${field('access.allow')} textarea`, '203.0.113.0/24\n2001:DB8::/33');
        await page.fill(`${field('access.deny')} textarea`, '198.51.100.7\n10.0.0.0/33');
        check(/第 2 行/.test(await page.textContent(`${field('access.deny')} .err-text`)) && /0～32/.test(await page.textContent(`${field('access.deny')} .err-text`)) && await page.isDisabled('#btn-save'), '封鎖名單：前綴長度超過 32 不能儲存');
        for (const badNet of ['2001:db8::/129', '300.1.1.1', 'example.com', '1.2.3.4/24/1', '[::1]']) {
            await page.fill(`${field('access.deny')} textarea`, badNet);
            check(await page.isVisible(`${field('access.deny')} .err-text`) && await page.isDisabled('#btn-save'), `封鎖名單：「${badNet}」格式錯誤`);
        }
        await page.fill(`${field('access.deny')} textarea`, '198.51.100.7');
        check(!(await page.isVisible(`${field('access.deny')} .err-text`)) && !(await page.isDisabled('#btn-save')), '格式正確就可以儲存');
        // 測試 IP（依已套用的設定：只開放台灣）
        const testIp = async ip => {
            await page.fill('#access-test-ip', ip);
            await page.press('#access-test-ip', 'Enter');
            await page.waitForFunction(() => !document.getElementById('access-test-out').hidden, null, { timeout: 5000 }).catch(() => {});
            await page.waitForTimeout(300);
            return page.textContent('#access-test-out');
        };
        let tv = await testIp('192.0.2.300');
        check(/請輸入一個 IP/.test(tv), '測試 IP：格式錯誤不送出', tv);
        tv = await testIp('168.95.1.1');
        check(/可以連進來/.test(tv) && /中華電信/.test(tv), '測試 IP：中華電信的 IP 可以連（台灣網段：中華電信）', tv);
        tv = await testIp('8.8.8.8');
        check(/會被擋下/.test(tv) && /不在允許的網段/.test(tv), '測試 IP：國外 IP 被擋', tv);
        tv = await testIp('192.168.1.5');
        check(/可以連進來/.test(tv) && /私有/.test(tv), '測試 IP：私有位址一律允許', tv);
        await shot('06f-access-edited');
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent) || !document.getElementById('login').hidden, null, { timeout: 40000 });
        check(/已儲存並套用/.test(await page.textContent('#save-msg')), '儲存連線來源', await page.textContent('#save-msg'));
        const ua = (await page.evaluate(() => fetch('/api/config').then(r => r.json()))).user.access || {};
        const wantGroups = allIds.filter(x => x !== 'other');
        check(ua.mode === 'custom' && JSON.stringify(ua.groups) === JSON.stringify(wantGroups), '設定：access.mode = custom、access.groups = 勾選的群組（沒有 other）', JSON.stringify(ua));
        check(JSON.stringify(ua.allow) === '["203.0.113.0/24","2001:db8::/33"]' && JSON.stringify(ua.deny) === '["198.51.100.7"]', '設定：access.allow / access.deny（IPv6 轉小寫）', JSON.stringify(ua));
        await page.click('#cfg-groups button[data-group=access]');
        await page.waitForSelector('#panel-access[data-ready]');
        check(/自訂 ISP（開放 \d+ \/ \d+ 組）/.test(await page.textContent('#panel-access')), '目前狀態：自訂 ISP 與開放的組數', (await page.textContent('#panel-access')).slice(0, 200));
        tv = await testIp('203.0.113.9');
        check(/可以連進來/.test(tv) && /自訂允許 203\.0\.113\.0\/24/.test(tv), '測試 IP：允許名單', tv);
        tv = await testIp('198.51.100.7');
        check(/會被擋下/.test(tv) && /自訂封鎖/.test(tv), '測試 IP：封鎖名單', tv);
        await page.waitForSelector(`${field('access.groups')} .agroups[data-ready]`);
        check(!(await page.isChecked(`${field('access.groups')} input[value=other]`)) && await page.isChecked(`${field('access.groups')} input[value=cht]`), '重新讀取後勾選狀態保留');
        // 被拒絕最多的網段：一鍵加入封鎖 / 允許（真的拒絕要從外面連，這裡換成固定的統計）
        await page.route('**/api/access', async r => {
            const res = await r.fetch();
            const j = await res.json();
            j.denied = { total: 57, byListener: { dot: 40, doh: 17 } };
            j.topDenied = [{ net: '192.0.2.128/25', count: 31 }, { net: '2001:db8:8800::/48', count: 26 }];
            r.fulfill({ response: res, body: JSON.stringify(j) });
        });
        await page.click('#cfg-groups button[data-group=upstream]');
        await page.click('#cfg-groups button[data-group=access]');
        await page.waitForSelector('#panel-access[data-ready]');
        check(/57 次/.test(await page.textContent('#panel-access')) && /192\.0\.2\.128\/25/.test(await page.textContent('#panel-access')), '目前狀態：拒絕次數與被拒絕最多的網段');
        await page.click('#panel-access button[aria-label="把 192.0.2.128/25 加入封鎖名單"]');
        check(await page.inputValue(`${field('access.deny')} textarea`) === '198.51.100.7\n192.0.2.128/25' && /項未儲存的變更/.test(await page.textContent('#save-msg')), '一鍵加入封鎖名單（還沒有儲存）');
        await page.click('#panel-access button[aria-label="把 2001:db8:8800::/48 加入允許名單"]');
        check(/2001:db8:8800::\/48/.test(await page.inputValue(`${field('access.allow')} textarea`)), '一鍵加入允許名單');
        await shot('06g-access-top');
        await page.click('#btn-discard');
        await page.unroute('**/api/access');
        await page.check(`${field('access.groups')} input[value="*"]`);
        check(await page.isChecked(`${field('access.groups')} input[value=other]`) && /未儲存/.test(await page.textContent(field('access.groups'))), '勾「全選」：每一組都勾上');
        await page.click('#btn-discard');
        await page.goto(`${BASE}/#status`);
        await page.waitForFunction(() => /連線來源自訂 ISP/.test(document.getElementById('st-tiles').textContent), null, { timeout: 8000 }).catch(() => {});
        const tilesA = await page.textContent('#st-tiles');
        check(/連線來源/.test(tilesA) && /自訂 ISP/.test(tilesA) && /已拒絕 \d+ 次/.test(tilesA), '狀態分頁：連線來源摘要', tilesA.slice(-200));
        await page.goto(`${BASE}/#settings`);
        await page.waitForSelector('#cfg-groups button');

        // 390 px：新面板不能把頁面撐寬
        await page.setViewportSize({ width: 390, height: 800 });
        for (const g of ['domain', 'ddns', 'listen', 'clients', 'access']) {
            await page.click(`#cfg-groups button[data-group=${g}]`);
            await page.waitForTimeout(600);
            const w = await page.evaluate(() => document.documentElement.scrollWidth);
            check(w <= 391, `390 px 寬沒有水平捲動：設定 → ${g}`, `scrollWidth = ${w}`);
            await shot(`06e-mobile-${g}`);
        }
        await page.setViewportSize({ width: 1280, height: 900 });
        await page.unroute('**/api/interfaces');

        console.log('社群：好友邀請碼');
        await page.goto(`${BASE}/#settings`);
        await page.waitForSelector('#cfg-groups button');
        await page.click('#cfg-groups button[data-group=community]');
        await page.waitForFunction(() => /社群模式沒有啟用/.test((document.getElementById('invite-mine') || {}).textContent || ''), null, { timeout: 10000 })
            .then(() => ok('邀請碼：社群模式沒有啟用時的說明'), () => bad('邀請碼：沒有「社群模式沒有啟用」的說明'));
        await page.check(`${field('community.enabled')} input[type=checkbox]`);
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent), null, { timeout: 40000 });
        check(/已儲存並套用/.test(await page.textContent('#save-msg')), '啟用社群模式並儲存', await page.textContent('#save-msg'));
        await page.click('#cfg-groups button[data-group=community]');
        await page.waitForSelector('#invite-code', { timeout: 10000 }).catch(() => {});
        const code1 = ((await page.textContent('#invite-code').catch(() => '')) || '').trim();
        check(/^KRS1\.[A-Z2-7]{60,}$/.test(code1), '我的邀請碼：KRS1. 開頭', code1);
        check(/^data:image\/svg\+xml/.test(await page.getAttribute('#invite-qr', 'src').catch(() => '') || ''), '我的邀請碼：QR 碼');
        check(/還沒就緒/.test(await page.textContent('#invite-mine')), '我的邀請碼：社群還沒就緒時提醒好友暫時無法加入');
        await page.click('#invite-mine button:has-text("複製邀請碼")');
        await page.waitForFunction(c => document.getElementById('toast').textContent.includes(c), code1, { timeout: 5000 }).catch(() => {});
        check((await page.textContent('#toast')).includes(code1), '我的邀請碼：複製', await page.textContent('#toast'));
        const st1 = await page.evaluate(() => fetch('/api/community/status').then(r => r.text()));
        check(!st1.includes(code1) && /"invite"/.test(st1), '狀態 API 只有邀請碼的建立時間，沒有邀請碼本身');
        page.once('dialog', d => d.dismiss());
        await page.click('#invite-mine button:has-text("重新產生")');
        await page.waitForTimeout(300);
        check((await page.textContent('#invite-code')).trim() === code1, '重新產生：按取消就不變');
        page.once('dialog', d => d.accept());
        await page.click('#invite-mine button:has-text("重新產生")');
        await page.waitForFunction(c => { const e = document.getElementById('invite-code'); return e && e.textContent.trim() !== c; }, code1, { timeout: 10000 }).catch(() => {});
        const code2 = ((await page.textContent('#invite-code').catch(() => '')) || '').trim();
        check(/^KRS1\./.test(code2) && code2 !== code1, '重新產生：確認後換成新的邀請碼', code2);
        // 貼上：打錯一個字 → 檢查碼擋下；自己的邀請碼、社群沒就緒 → 列出缺什麼
        const i = Math.floor(code2.length / 2);
        const typo = code2.slice(0, i) + (code2[i] === 'Q' ? 'R' : 'Q') + code2.slice(i + 1);
        await page.fill('#invite-input', '  ' + typo + '  ');
        await page.click('#community-invite button:has-text("加好友")');
        await page.waitForSelector('#invite-verdict', { timeout: 15000 }).catch(() => {});
        check(/檢查碼/.test(await page.textContent('#invite-result').catch(() => '')), '貼上邀請碼：打錯字時顯示檢查碼不符', await page.textContent('#invite-result').catch(() => ''));
        await page.fill('#invite-input', code2);
        await page.press('#invite-input', 'Enter');
        await page.waitForFunction(() => /就緒/.test((document.getElementById('invite-result') || {}).textContent || ''), null, { timeout: 30000 }).catch(() => {});
        const res2 = await page.textContent('#invite-result').catch(() => '');
        check(/還沒就緒/.test(res2) && await page.locator('#invite-result .invite-problems li').count() >= 1 && /完成/.test(res2) && /失敗/.test(res2), '貼上邀請碼：我這邊沒就緒時逐步列出缺什麼', res2);
        await shot('06f-community-invite');
        await page.setViewportSize({ width: 390, height: 800 });
        await page.waitForTimeout(300);
        const cw = await page.evaluate(() => document.documentElement.scrollWidth);
        check(cw <= 391, '390 px 寬沒有水平捲動：設定 → 社群（邀請碼）', `scrollWidth = ${cw}`);
        await shot('06f-mobile-community');
        await page.setViewportSize({ width: 1280, height: 900 });
        console.log('社群：我的身分、新增好友、好友與請求、事件紀錄、自動規則');
        // 真的服務：社群已啟用但還沒就緒（沒有網域），自我檢查列出缺什麼；用網域加好友 → 服務回「未就緒」
        await page.waitForFunction(() => /未就緒/.test((document.getElementById('community-status') || {}).textContent || ''), null, { timeout: 10000 }).catch(() => {});
        check(/未就緒/.test(await page.textContent('#community-status')) && await page.locator('#cm-problems li').count() >= 1,
            '我的身分：未就緒時逐條列出自我檢查的問題（真的服務）', await page.textContent('#community-status'));
        await page.click('#community-status button:has-text("重新檢查")');
        await page.waitForFunction(() => /已重新檢查/.test(document.getElementById('toast').textContent), null, { timeout: 15000 }).catch(() => {});
        check(/已重新檢查/.test(await page.textContent('#toast')), '我的身分：重新檢查（POST /api/community/check）', await page.textContent('#toast'));
        {
            // 時間用固定的台灣格式（2026-11-12 10:22），不跟瀏覽器語系（Playwright 預設是英文，舊寫法會變成 11/12/2026, 10:22:03 AM）
            const t = await page.textContent('#community-status');
            check(/\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(t) && !/\d{1,2}\/\d{1,2}\/\d{4}|\b[AP]M\b/.test(t), '我的身分：時間是 YYYY-MM-DD HH:mm（不跟瀏覽器語系）', t);
        }
        await page.fill('#community-add-input', 'friend.example.com');
        await page.click('#community-add button:has-text("送出請求")');
        await page.waitForSelector('#community-add-result .msg', { timeout: 15000 }).catch(() => {});
        check(/未就緒/.test(await page.textContent('#community-add-result').catch(() => '')), '新增好友：服務回覆的原因顯示出來（真的服務：未就緒）', await page.textContent('#community-add-result').catch(() => ''));

        // 好友清單與動作用模擬資料（真的好友需要公開網域與憑證）：攔截 /api/community/peers、events 與各動作，記下送出的請求
        const now = Date.now();
        let peers = [
            { domain: 'in.example.net', rel: 'in', info: { asn: 3462, colo: 'TPE', rttMs: 12, jitterMs: 2, lossPct: 0 }, stats: {}, fingerprint: 'AB:CD:EF:01:23:45:67:89:AB:CD' },
            { domain: 'in2.example.net', rel: 'in', info: { asn: 17421, colo: 'KHH' }, stats: {} },
            { domain: 'friend.example.com', rel: 'friend', channel: 'doq', invitedAt: now - 86400000, friendSince: now - 86400000, lastSyncOk: now - 60000,
                info: { isp: 'cht', colo: 'TPE', ver: '3.6.7', rttMs: 25, jitterMs: 3, lossPct: 1 }, stats: { offered: 120, stored: 345, invalid: 2, tried: 40, ok: 38, fail: 2 },
                scores: { node: { score: 0.9, ok: 9, fail: 0, invalid: 0 }, site: { score: 0.95, ok: 38, fail: 2, invalid: 0 } } },
            { domain: 'keys.example.org', rel: 'friend', channel: 'https', preferChannel: 'https', lastError: '連線逾時（對方回應 500 ' + XSS + '）', pendingKey: { kid: 'aa', fingerprint: '11:22:33' }, stats: {},
                info: { asn: 9924, colo: XSS } },
            { domain: 'out.example.org', rel: 'out', stats: {} },
            { domain: 'blocked.example.net', rel: 'none', myBlock: true, stats: {} }
        ];
        const posted = [];
        await page.route('**/api/community/**', async r => {
            const u = new URL(r.request().url());
            const name = u.pathname.replace('/api/community/', ''), d = u.searchParams.get('domain');
            const json = v => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(v) });
            if (name === 'peers') return json(peers);
            if (name === 'events') return json([{ at: now, domain: 'friend.example.com', type: '成為好友', detail: '透過邀請碼加入' }, { at: now - 1000, domain: 'in.example.net', type: '收到請求', detail: '' },
                { at: now - 2000, domain: 'keys.example.org', type: '同步失敗', detail: XSS }]);
            if (r.request().method() !== 'POST' || name === 'check' || name.startsWith('invite')) return r.continue();
            posted.push({ name, domain: d, block: u.searchParams.get('block'), channel: u.searchParams.get('channel'), address: u.searchParams.get('address'), method: r.request().method() });
            const p = peers.find(x => x.domain === d);
            if (name === 'accept' && p) p.rel = 'friend';
            else if (name === 'reject' && p) { p.rel = 'none'; p.rejectedUntil = now + 7 * 86400000; }
            else if (name === 'delete' && p) peers = peers.filter(x => x !== p);
            else if (name === 'unblock' && p) p.myBlock = false;
            else if (name === 'forget' && p) peers = peers.filter(x => x !== p);
            else if (name === 'address' && p) p.manualEndpoints = u.searchParams.get('address') ? ['https://' + d + ':' + u.searchParams.get('address')] : [];
            else if (name === 'channel' && p) p.preferChannel = u.searchParams.get('channel') === 'auto' ? null : u.searchParams.get('channel');
            else if (name === 'add' && d === 'xss.example.com') return json({ ok: false, reason: '對方回應 403 ' + XSS });
            else if (name === 'add') peers.push({ domain: d, rel: 'out', stats: {} });
            return json({ ok: true });
        });
        const card = dm => `#community-peers .cm-peer[data-domain="${dm}"]`;
        // 重新進入分類（面板重新讀取，拿到模擬資料）
        await page.click('#cfg-groups button[data-group=community]');
        await page.waitForSelector(card('friend.example.com'), { timeout: 10000 }).catch(() => {});
        check(await page.locator('#community-peers .cm-peer').count() === 6, '好友與請求：每個對象一張卡片', String(await page.locator('#community-peers .cm-peer').count()));
        const fr = await page.textContent(card('friend.example.com')).catch(() => '');
        check(/好友/.test(fr) && /業者AS3462（中華電信）機房TPE版本3\.6\.7/.test(fr) && /25 ms（抖動 3、掉包 1%）/.test(fr) && /DoQ/.test(fr) && /透過邀請碼/.test(fr) && /95%（38\/40）/.test(fr)
            && /收到 120 筆（違規 2）/.test(fr) && /保存筆數345 筆/.test(fr) && /節點池 90%/.test(fr) && /網站驗證 95%/.test(fr), '好友：狀態、業者（ISP 群組換成主要 AS 號碼與業者名稱）、機房、版本、連線品質、管道、邀請碼加入、命中率、上次同步（收到筆數）、保存筆數、資料品質', fr);
        // 3.6.7：沒有業者資料時不顯示這一列（以前一直是「-」）
        const outCard = await page.textContent(card('out.example.org')).catch(() => '');
        check(outCard !== '' && !/業者|機房|版本/.test(outCard), '好友：沒有資料時不顯示「業者」「機房」「版本」', outCard);
        check(/待我審核/.test(await page.textContent(card('in.example.net'))) && /業者AS3462（中華電信）機房TPE/.test(await page.textContent(card('in.example.net'))), '待我審核的請求');
        check(/等待對方同意/.test(await page.textContent(card('out.example.org'))) && /已封鎖/.test(await page.textContent(card('blocked.example.net'))), '等待對方同意、已封鎖');
        const kc = await page.textContent(card('keys.example.org'));
        check(/連線逾時/.test(kc) && /沒有用舊金鑰簽名/.test(kc) && /指定 HTTPS/.test(kc), '最後錯誤、待確認的新金鑰、指定的管道', kc);
        check(/成為好友.*透過邀請碼加入/.test(await page.textContent('#community-events')), '事件紀錄');
        await page.waitForTimeout(300);
        check(kc.includes('連線逾時（對方回應 500 ' + XSS_TEXT) && kc.includes(XSS_TEXT + '"window.__xss') && (await page.textContent('#community-events')).includes(XSS_TEXT)
            && !(await page.evaluate(() => window.__xss)), '好友回的錯誤原因、機房、事件裡的 HTML 當純文字（3.5.3）', kc);
        await shot('06g-community-peers');
        await page.emulateMedia({ colorScheme: 'dark' });
        await shot('06g-dark-community-peers');
        await page.setViewportSize({ width: 390, height: 800 });
        await page.waitForTimeout(300);
        const pw = await page.evaluate(() => document.documentElement.scrollWidth);
        check(pw <= 391, '390 px 寬沒有水平捲動：設定 → 社群（好友與請求）', `scrollWidth = ${pw}`);
        await page.locator('#community-peers').screenshot({ path: path.join(SHOTS, '06g-mobile-dark-community-peers.png') });
        await page.emulateMedia({ colorScheme: 'light' });
        await page.locator('#community-peers').screenshot({ path: path.join(SHOTS, '06g-mobile-community-peers.png') });
        await page.setViewportSize({ width: 1280, height: 900 });

        const lastPost = () => posted[posted.length - 1] || {};
        // 等到送出指定的動作（清單會在每個動作後重新讀取、重畫：CI 機器慢時不能只看「最後一筆」）
        const waitPost = async (name, ms = 8000) => {
            const end = Date.now() + ms;
            while (Date.now() < end) { if (lastPost().name === name) return lastPost(); await page.waitForTimeout(100); }
            return lastPost();
        };
        await page.click(`${card('in.example.net')} button:has-text("同意")`);
        await page.waitForFunction(s => !/待我審核/.test(document.querySelector(s).textContent), card('in.example.net'), { timeout: 5000 }).catch(() => {});
        check(lastPost().name === 'accept' && lastPost().domain === 'in.example.net' && lastPost().method === 'POST' && !/待我審核/.test(await page.textContent(card('in.example.net'))),
            '同意請求：POST /api/community/accept?domain=…，清單重新讀取', JSON.stringify(lastPost()));
        await page.click(`${card('in2.example.net')} button:has-text("拒絕")`);
        await page.waitForFunction(s => /已拒絕/.test(document.querySelector(s).textContent), card('in2.example.net'), { timeout: 5000 }).catch(() => {});
        check(lastPost().name === 'reject' && /已拒絕（.* 前不能再請求）/.test(await page.textContent(card('in2.example.net'))), '拒絕請求：顯示幾天內不能再請求', JSON.stringify(lastPost()));
        await page.click(`${card('friend.example.com')} button:has-text("立即同步")`);
        await page.waitForFunction(() => /已同步/.test(document.getElementById('toast').textContent), null, { timeout: 5000 }).catch(() => {});
        check(lastPost().name === 'sync' && lastPost().domain === 'friend.example.com' && /已同步/.test(await page.textContent('#toast')), '立即同步', JSON.stringify(lastPost()));
        // 「立即同步」之後清單會重新讀取並重畫：等重畫完再選，選到的才是新的選單；還是被重畫蓋掉就再選一次
        await page.waitForLoadState('networkidle').catch(() => {});
        for (let i = 0; i < 3 && lastPost().name !== 'channel'; i++) {
            await page.selectOption(`${card('friend.example.com')} select.cm-channel`, 'dot').catch(() => {});
            await waitPost('channel', 3000);
        }
        await page.waitForFunction(() => /已指定管道/.test(document.getElementById('toast').textContent), null, { timeout: 5000 }).catch(() => {});
        check(lastPost().name === 'channel' && lastPost().channel === 'dot', '指定管道（DoT 優先）', JSON.stringify(lastPost()));
        await page.waitForLoadState('networkidle').catch(() => {});
        page.once('dialog', dl => dl.dismiss());
        await page.click(`${card('friend.example.com')} button:has-text("刪除並封鎖")`);
        await page.waitForTimeout(300);
        check(lastPost().name === 'channel' && await page.locator(card('friend.example.com')).count() === 1, '刪除：按取消就不送出');
        page.once('dialog', dl => dl.accept());
        await page.click(`${card('friend.example.com')} button:has-text("刪除並封鎖")`);
        await page.waitForFunction(s => !document.querySelector(s), card('friend.example.com'), { timeout: 5000 }).catch(() => {});
        check(lastPost().name === 'delete' && lastPost().block === '1' && await page.locator(card('friend.example.com')).count() === 0, '刪除並封鎖：確認後送出 block=1，清單少一筆', JSON.stringify(lastPost()));
        page.once('dialog', dl => dl.accept());
        await page.click(`${card('keys.example.org')} button:text-is("刪除")`);
        await page.waitForFunction(s => !document.querySelector(s), card('keys.example.org'), { timeout: 5000 }).catch(() => {});
        check(lastPost().name === 'delete' && lastPost().domain === 'keys.example.org' && !lastPost().block, '刪除好友', JSON.stringify(lastPost()));
        await page.click(`${card('blocked.example.net')} button:has-text("解除封鎖")`);
        await page.waitForFunction(s => !/已封鎖/.test(document.querySelector(s).textContent), card('blocked.example.net'), { timeout: 5000 }).catch(() => {});
        check(lastPost().name === 'unblock' && await page.locator(`${card('blocked.example.net')} button:has-text("加好友")`).count() === 1, '解除封鎖後可以再加好友', JSON.stringify(lastPost()));
        // 3.6.7：沒有關係的紀錄可以更改位址（之後「加好友」帶上埠號）、整筆刪除
        page.once('dialog', dl => dl.accept('8443'));
        await page.click(`${card('blocked.example.net')} button:has-text("更改位址")`);
        await soon(async () => lastPost().name === 'address' && /（手動）/.test(await page.textContent(card('blocked.example.net'))));
        check(lastPost().name === 'address' && lastPost().domain === 'blocked.example.net' && lastPost().address === '8443', '更改位址：送出網域與位址', JSON.stringify(lastPost()));
        check(/位址https:\/\/blocked\.example\.net:8443（手動）/.test(await page.textContent(card('blocked.example.net'))), '更改位址後卡片顯示手動指定的位址', await page.textContent(card('blocked.example.net')));
        page.once('dialog', dl => dl.accept());
        await page.click(`${card('blocked.example.net')} button:has-text("刪除紀錄")`);
        await page.waitForFunction(s => !document.querySelector(s), card('blocked.example.net'), { timeout: 5000 }).catch(() => {});
        check(lastPost().name === 'forget' && await page.locator(card('blocked.example.net')).count() === 0, '刪除紀錄：確認後整筆刪掉', JSON.stringify(lastPost()));
        await page.fill('#community-add-input', 'new.example.com');
        await page.press('#community-add-input', 'Enter');
        await page.waitForSelector(card('new.example.com'), { timeout: 5000 }).catch(() => {});
        check(lastPost().name === 'add' && lastPost().domain === 'new.example.com' && /已送出好友請求/.test(await page.textContent('#community-add-result'))
            && /等待對方同意/.test(await page.textContent(card('new.example.com')).catch(() => '')) && await page.inputValue('#community-add-input') === '',
            '新增好友（網域）：送出後清單出現「等待對方同意」', JSON.stringify(lastPost()));
        // 3.5.3：好友回的錯誤原因直接進操作提示：當純文字
        await page.fill('#community-add-input', 'xss.example.com');
        await page.press('#community-add-input', 'Enter');
        await page.waitForFunction(t => (document.getElementById('community-add-result') || {}).textContent.includes(t), '對方回應 403 ' + XSS_TEXT, { timeout: 5000 }).catch(() => {});
        await soon(async () => (await page.textContent('#community-add-result')).includes('對方回應 403 '));
        await page.waitForTimeout(300);
        check((await page.textContent('#community-add-result')).includes('對方回應 403 ' + XSS_TEXT) && !(await page.evaluate(() => window.__xss)),
            '新增好友失敗：對方回的原因裡的 HTML 當純文字（3.5.3）', await page.textContent('#community-add-result'));
        check(posted.every(x => x.method === 'POST'), '所有動作都用 POST');
        await page.unroute('**/api/community/**');

        // 自動規則：存在 community.rules，跟其他設定一起儲存
        await page.click('#community-rule-add');
        await page.fill('.cm-rule[data-index="0"] .cm-rule-name', '中華電信');
        await page.fill('#cm-r0-asn', '3462, 4780');
        await page.fill('#cm-r0-colo', 'tpe');
        await page.fill('#cm-r0-max_rtt_ms', '30');
        await page.fill('#cm-r0-min_mutual', 'abc');
        check(/格式不正確/.test(await page.textContent('#save-msg')) && await page.locator('#cm-r0-min_mutual.invalid').count() === 1, '自動規則：格式錯誤時標出來、不能儲存', await page.textContent('#save-msg'));
        await page.fill('#cm-r0-min_mutual', '');
        await page.click('#community-rule-add');
        await page.fill('.cm-rule[data-index="1"] .cm-rule-name', '封鎖測試');
        await page.selectOption('.cm-rule[data-index="1"] select', 'block');
        await page.fill('#cm-r1-domain_suffix', 'bad.example.net');
        await page.click('.cm-rule[data-index="1"] button[aria-label="第 2 條規則往上移"]');
        await page.click('.cm-rule[data-index="1"] summary');
        await shot('06h-community-rules');
        await page.setViewportSize({ width: 390, height: 800 });
        await page.waitForTimeout(300);
        const rw = await page.evaluate(() => document.documentElement.scrollWidth);
        check(rw <= 391, '390 px 寬沒有水平捲動：設定 → 社群（自動規則）', `scrollWidth = ${rw}`);
        await page.locator('#community-rules').screenshot({ path: path.join(SHOTS, '06h-mobile-community-rules.png') });
        await page.setViewportSize({ width: 1280, height: 900 });
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent), null, { timeout: 40000 });
        const rules = (JSON.parse(fs.readFileSync(cfgFile, 'utf-8')).community || {}).rules;
        // 設定檔的鍵依字母排序：比對前先排好
        const canon = v => JSON.stringify(v, (k, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.keys(x).sort().reduce((o, key) => { o[key] = x[key]; return o; }, {}) : x));
        check(canon(rules) === canon([
            { enabled: true, name: '封鎖測試', action: 'block', domain_suffix: ['bad.example.net'] },
            { enabled: true, name: '中華電信', action: 'accept', asn: [3462, 4780], colo: ['TPE'], max_rtt_ms: 30 }]),
        '自動規則：存進 community.rules（順序、數字、清單、大寫機房代碼）', JSON.stringify(rules));
        await page.click('#cfg-groups button[data-group=community]');
        await page.waitForSelector('.cm-rule[data-index="1"]', { timeout: 10000 }).catch(() => {});
        check(await page.inputValue('#cm-r1-asn').catch(() => '') === '3462, 4780', '自動規則：儲存後重新讀取顯示一樣的內容');
        await page.click('.cm-rule[data-index="0"] button:text-is("刪除")');
        await page.click('.cm-rule[data-index="0"] button:text-is("刪除")');
        check(/沒有規則/.test(await page.textContent('#community-rules')), '自動規則：刪除全部');
        // 關回來（後面的測試不需要社群）
        await page.uncheck(`${field('community.enabled')} input[type=checkbox]`);
        await page.click('#btn-save');
        await page.waitForFunction(() => /已儲存並套用|失敗|沒有在 30 秒/.test(document.getElementById('save-msg').textContent), null, { timeout: 40000 });

        console.log('工具');
        await page.goto(`${BASE}/#tools`);
        await page.waitForSelector('#tool-cache button');
        await page.click('#tool-cache button');
        await page.waitForSelector('#tool-cache .verdict:not([hidden])');
        check(/快取已清除/.test(await page.textContent('#tool-cache .verdict')), '清除快取');
        check(/更新韌體或要斷電前先按一下，學到的資料會馬上寫進儲存空間/.test(await page.textContent('#tool-persist')), '立即儲存學習資料：說明');
        await page.click('#tool-persist button');
        await page.waitForFunction(() => /已儲存學習資料|失敗/.test(document.querySelector('#tool-persist .verdict').textContent), null, { timeout: 15000 }).catch(() => {});
        check(/^已儲存學習資料（\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}）：(寫了 \d+ 份快照，共 \d|沒有新的變動)/.test(await page.textContent('#tool-persist .verdict')), '立即儲存學習資料：顯示時間與寫了幾份',
            await page.textContent('#tool-persist .verdict'));
        check(/手動儲存學習資料/.test(out), '立即儲存學習資料：伺服器記了一行日誌');
        await page.fill('#tool-filter input[type=text]', 'ads.example.com');
        await page.click('#tool-filter button.primary');
        await page.waitForSelector('#tool-filter .verdict:not([hidden])');
        check(/過濾沒有啟用|沒有命中|封鎖|放行/.test(await page.textContent('#tool-filter .verdict')), '過濾規則檢查', await page.textContent('#tool-filter .verdict'));
        await page.fill('#tool-trace input[type=text]', 'example.com');
        await page.click('#tool-trace button.primary');
        await page.waitForFunction(() => /上游有回應|失敗/.test(document.querySelector('#tool-trace .verdict').textContent), null, { timeout: 15000 }).catch(() => {});
        check(/上游有回應/.test(await page.textContent('#tool-trace .verdict')) && /"upstreams"/.test(await page.textContent('#tool-trace pre')), '追蹤網域', await page.textContent('#tool-trace .verdict'));
        await page.waitForSelector('#tool-jobs button[data-job]');
        check(await page.locator('#tool-jobs button[data-job]').count() === 5, '排程工作列表');
        check(/台灣 IP 清單/.test(await page.textContent('#tool-jobs table')) && /每月 1 日起（每台錯開）/.test(await page.textContent('#tool-jobs table')), '排程工作：台灣 IP 清單每月、每台錯開');
        await page.click('#tool-jobs button[data-job="cdn-ranges"]');
        await page.waitForFunction(() => /已排入|沒有排入|失敗/.test(document.querySelector('#tool-jobs .verdict').textContent), null, { timeout: 10000 }).catch(() => {});
        // CDN 關閉時 CDN 的工作沒有註冊：要顯示原因，不能當成成功
        check(/沒有排入：未知的工作/.test(await page.textContent('#tool-jobs .verdict')), '立即執行排程工作（功能關閉時顯示原因）', await page.textContent('#tool-jobs .verdict'));
        check(/週日/.test(await page.textContent('#tool-jobs table')), '排程星期顯示成中文');
        await page.waitForSelector('#tool-acme .verdict:not([hidden])');
        check(/沒有啟用/.test(await page.textContent('#tool-acme .verdict')), 'ACME 沒啟用時顯示說明');
        await page.click('#tool-acme button.primary');
        await page.waitForFunction(() => /失敗/.test(document.querySelector('#tool-acme .verdict').textContent), null, { timeout: 10000 }).catch(() => {});
        check(/失敗：內建 ACME 沒有啟用/.test(await page.textContent('#tool-acme .verdict')), 'ACME 立即申請：沒啟用時顯示錯誤', await page.textContent('#tool-acme .verdict'));
        await page.click('#tool-ddns button.primary');
        await page.waitForFunction(() => /失敗/.test(document.querySelector('#tool-ddns .verdict').textContent), null, { timeout: 10000 }).catch(() => {});
        check(/DDNS 未啟用/.test(await page.textContent('#tool-ddns .verdict')), 'DDNS 立即更新：沒啟用時顯示錯誤');
        await page.selectOption('#tool-view select', '/api/cdn/status');
        await page.click('#tool-view button.primary');
        await page.waitForSelector('#tool-view .verdict:not([hidden])');
        check(/沒有啟用/.test(await page.textContent('#tool-view .verdict')), '查看資料：功能關閉時（404）顯示原因');
        await page.selectOption('#tool-view select', '/api/routing');
        await page.click('#tool-view button.primary');
        await page.waitForFunction(() => /路由/.test(document.querySelector('#tool-view .verdict').textContent), null, { timeout: 5000 }).catch(() => {});
        check(!(await page.isHidden('#tool-view pre')), '查看資料：顯示 JSON');
        await shot('07-tools');

        console.log('備份與分享');
        await page.waitForSelector('#tool-backup #backup-full');
        check(/完整備份/.test(await page.textContent('#tool-backup')) && /私鑰/.test(await page.textContent('#tool-backup')), '備份卡片說明兩種檔案（完整備份含私鑰）');
        const download = async sel => {
            const [d] = await Promise.all([page.waitForEvent('download', { timeout: 20000 }), page.click(sel)]);
            const p = path.join(dir, d.suggestedFilename());
            await d.saveAs(p);
            return p;
        };
        const fullFile = await download('#backup-full');
        check(/^kuroshio-full-\d{8}\.kuroshio$/.test(path.basename(fullFile)) && fs.statSync(fullFile).size > 0, '下載完整備份（非空的 .kuroshio 檔）', path.basename(fullFile));
        const shareFile = await download('#backup-share');
        check(/^kuroshio-share-\d{8}\.kuroshio$/.test(path.basename(shareFile)) && fs.statSync(shareFile).size > 0, '下載分享檔（非空的 .kuroshio 檔）', path.basename(shareFile));
        const zlib = require('zlib');
        if (zlib.zstdDecompressSync) {
            const unpack = f => JSON.parse(zlib.zstdDecompressSync(fs.readFileSync(f)).toString('utf-8'));
            const fb = unpack(fullFile), sb = unpack(shareFile);
            check(fb.format === 'kuroshio-backup' && fb.kind === 'full' && fb.files['cdn-domains.json'].json.domains[0].hits === 12, '完整備份內容（含查詢次數）');
            const sd = sb.files['cdn-domains.json'].json.domains[0];
            check(sb.kind === 'share' && sd.name === 'a.example' && !('hits' in sd) && !('policy' in sd) && !('lastSeen' in sd) && !sb.files['blacklist.txt'] && !sb.files['upstreams.json'], '分享檔內容（沒有次數、時間、手動設定，也沒有上游評測與黑名單）', JSON.stringify(sd));
        }
        // 3.5.3：「匯入分享資料」不收完整備份（檔案不能自己選擇完整還原）
        await page.setInputFiles('#backup-file', fullFile);
        await page.click('#backup-import-share');
        await page.waitForFunction(() => /匯入失敗/.test(document.querySelector('#tool-backup .verdict').textContent), null, { timeout: 15000 }).catch(() => {});
        const rv = await page.textContent('#tool-backup .verdict');
        check(/匯入失敗/.test(rv) && /完整備份/.test(rv) && /還原/.test(rv), '「匯入分享資料」選了完整備份：拒絕並說明改用還原', rv);
        check(await page.isVisible('#backup-import-restore'), '有「還原完整備份」按鈕');
        await page.setInputFiles('#backup-file', shareFile);
        await page.click('#backup-import-share');
        await page.waitForFunction(() => /匯入完成|失敗|沒有在 30 秒|沒有讀到/.test(document.querySelector('#tool-backup .verdict').textContent), null, { timeout: 45000 }).catch(() => {});
        const bv = await page.textContent('#tool-backup .verdict');
        const bo = await page.textContent('#tool-backup pre');
        check(/匯入完成/.test(bv) && /CDN 網域驗證紀錄/.test(bo) && !/汙染 DNS 黑名單/.test(bo), '匯入分享檔 → 服務重新啟動 → 顯示合併結果', bv + '\n     ' + bo);
        check(/匯入分享檔完成/.test(out), '伺服器記錄匯入結果');
        await shot('07b-backup');

        console.log('關於');
        await page.goto(`${BASE}/#about`);
        await page.waitForFunction(() => /GPL/.test(document.getElementById('about-kv').textContent));
        const ak = await page.textContent('#tab-about');
        check(ak.includes(about.version) && /設定頁版本/.test(ak) && ak.includes(UI_VERSION), '關於：核心版本與設定頁版本');
        check(ak.includes(about.source) && ak.includes(about.target) && /GPL-3\.0-or-later/.test(ak) && /散布/.test(ak), '關於：授權、原始碼網址、編譯平台、GPL 說明');
        check(await page.evaluate(() => { const i = document.getElementById('about-qr'); return i.complete && i.naturalWidth > 0; }), '關於：QR 碼圖片載入');
        check(await page.isVisible('#foot'), '主畫面也有頁尾');
        await shot('08-about');

        console.log('日誌');
        await page.goto(`${BASE}/#log`);
        await page.waitForFunction(() => document.getElementById('log-pre').textContent.length > 20, null, { timeout: 10000 }).catch(() => {});
        check(/管理 API/.test(await page.textContent('#log-pre')), '日誌：最近的紀錄');
        await page.fill('#log-filter', '重新載入');
        check(!/管理 API/.test(await page.textContent('#log-pre')) && /重新載入/.test(await page.textContent('#log-pre')), '日誌：關鍵字篩選');
        await page.fill('#log-filter', '');
        // 查詢紀錄（3.5.0；3.6.8 文字）：預設沒開；按「暫時開啟 60 分鐘」之後顯示到幾點自動關閉；按「取消暫時開啟」又關掉
        await page.waitForFunction(() => /沒有開啟|暫時開啟|一律保留/.test(document.getElementById('qlog-state').textContent), null, { timeout: 10000 }).catch(() => {});
        check(/沒有開啟/.test(await page.textContent('#qlog-state')), '日誌：查詢紀錄預設沒開');
        await page.click('#qlog-on');
        await page.waitForFunction(() => /暫時開啟，到 .* 自動關閉/.test(document.getElementById('qlog-state').textContent), null, { timeout: 10000 }).catch(() => {});
        check(/暫時開啟，到 .* 自動關閉/.test(await page.textContent('#qlog-state')), '日誌：查詢紀錄暫時開啟');
        check(/實際可回看到/.test(await page.textContent('#qlog-state')) || /0 筆/.test(await page.textContent('#qlog-state')), '日誌：顯示實際可回看到幾點（或還沒有紀錄）');
        // 3.6.8「出問題了」標記：新增 → 出現在清單與標記下拉選單 → 刪除
        await page.fill('#mark-note', 'e2e 測試標記');
        await page.click('#mark-add');
        await page.waitForFunction(() => /e2e 測試標記/.test(document.getElementById('mark-list').textContent), null, { timeout: 10000 }).catch(() => {});
        check(/e2e 測試標記/.test(await page.textContent('#mark-list')) && /收集中/.test(await page.textContent('#mark-list')), '日誌：「出問題了」標記出現在清單（收集中）');
        check(await page.$$eval('#qlog-mark option', os => os.length) === 2, '日誌：標記可以在下拉選單選');
        // 一鍵複製（給 AI 的文字）：測試環境的剪貼簿可能不能用，退回手動複製框也算
        await page.click('#qlog-copy-all');
        await page.waitForFunction(() => /已複製查詢紀錄/.test(document.getElementById('toast').textContent) || document.querySelector('.copybox'), null, { timeout: 5000 }).catch(() => {});
        const copied = await page.evaluate(() => { const b = document.querySelector('.copybox textarea'); return b ? b.value : document.getElementById('toast').textContent; });
        check(/查詢紀錄|已複製/.test(copied), '日誌：複製這個區間的全部', copied.slice(0, 80));
        await page.evaluate(() => { const b = document.querySelector('.copybox'); if (b) b.parentNode.removeChild(b); });
        page.once('dialog', d => d.accept());
        await page.click('#mark-list .btn.danger');
        await page.waitForFunction(() => !/e2e 測試標記/.test(document.getElementById('mark-list').textContent), null, { timeout: 10000 }).catch(() => {});
        check(!/e2e 測試標記/.test(await page.textContent('#mark-list')), '日誌：刪除標記');
        // 3.6.8 帶金鑰的除錯網址：新增（只顯示一次）→ 清單 → 作廢
        await page.fill('#dkey-name', 'e2e 手機');
        await page.click('#dkey-add');
        await page.waitForSelector('#dkey-new:not([hidden])', { timeout: 10000 }).catch(() => {});
        const dk = await page.textContent('#dkey-new');
        check(/只會顯示這一次/.test(dk) && /\/debug\/[0-9a-f]{32}\//.test(dk), '日誌：新增除錯網址，顯示一次金鑰', dk.slice(0, 120));
        check(/e2e 手機/.test(await page.textContent('#dkey-body')) && /唯讀/.test(await page.textContent('#dkey-body')), '日誌：除錯網址清單（預設唯讀）');
        check(!(await page.textContent('#dkey-body')).includes((dk.match(/[0-9a-f]{32}/) || ['x'])[0]), '日誌：清單不顯示金鑰');
        await page.click('#dkey-new button:last-child');
        page.once('dialog', d => d.accept());
        await page.click('#dkey-body .btn.danger');
        await page.waitForFunction(() => !/e2e 手機/.test(document.getElementById('dkey-body').textContent), null, { timeout: 10000 }).catch(() => {});
        check(!/e2e 手機/.test(await page.textContent('#dkey-body')), '日誌：作廢除錯網址');
        await page.click('#qlog-off');
        await page.waitForFunction(() => /沒有開啟/.test(document.getElementById('qlog-state').textContent), null, { timeout: 10000 }).catch(() => {});
        check(/沒有開啟/.test(await page.textContent('#qlog-state')), '日誌：查詢紀錄關閉');
        await shot('09-log');

        console.log('儀表板（共用 dashboard.js、管理 API 的完整資料）');
        {
            const dj = await raw(adminPort, 'GET', '/dashboard/dashboard.js');
            check(dj.status === 200 && /javascript/.test(dj.headers['content-type']), '靜態檔 dashboard/dashboard.js');
            check(!/innerHTML|insertAdjacentHTML|document\.write|outerHTML|setAttribute\('style'/.test(dj.body), 'dashboard.js 不用 innerHTML、不寫 style 屬性（嚴格 CSP）');
            check((await raw(adminPort, 'GET', '/dashboard/dashboard.css')).status === 200, '靜態檔 dashboard/dashboard.css');
            check((await raw(adminPort, 'GET', '/api/dashboard')).status === 401, '沒登入時 /api/dashboard 回 401');
            // 不略過 CSP 的另一個瀏覽器分頁（帶同一個登入 cookie）：CSP 擋下任何東西都會在主控台留下錯誤
            const strict = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: 'zh-TW' });
            await strict.addCookies(await ctx.cookies());
            const sp = await strict.newPage();
            const csp = [];
            sp.on('pageerror', e => csp.push(e.message));
            // CDN 沒開時節點池等 API 回 404（畫面上說明「沒有啟用」），不算錯誤
            sp.on('console', m => { if ((m.type() === 'error' && !/Failed to load resource/.test(m.text())) || /Content Security Policy|Refused to/.test(m.text())) csp.push(m.text()); });
            await sp.goto(`${BASE}/#dashboard`);
            await sp.waitForSelector('#dash-root .tiles .tile');
            await sp.waitForSelector('#dash-root #kd-live .rank-row');
            await soon(async () => /已驗證可加速網站/.test(await sp.textContent('#dash-root')) && await sp.locator('#kd-overview .chart svg').count() === 1 && await sp.locator('#kd-live .chart svg').count() === 1);
            await sp.waitForTimeout(1500);
            const dt = await sp.textContent('#dash-root');
            check(/DNS 查詢/.test(dt) && /拉回台灣/.test(dt) && /已驗證可加速網站/.test(dt), '儀表板：總覽', dt.slice(0, 200));
            check(await sp.locator('#kd-overview .chart svg').count() === 1 && await sp.locator('#kd-live .chart svg').count() === 1, '儀表板：最近 60 分鐘、近 30 天的圖');
            const live = await sp.textContent('#kd-live');
            check(/youtube\.com/.test(live) && /doubleclick\.net/.test(live) && /Cloudflare/.test(live), '儀表板：熱門網站、被擋網域、CDN 排行（範例資料）', live.slice(0, 300));
            // 範例資料裡只有 1 位使用者造訪的網站：公開頁預設也列（minClients = 1），管理介面一定列
            check(/cloudflare\.com/.test(live), '儀表板：排行不受 site.minClients 限制');
            check(/快取直接回應/.test(live) && /\d+\.\d%/.test(live), '儀表板：查詢去向');
            // 3.7.0：數字點下去直接打開篩選好的查詢紀錄（滑鼠、鍵盤都可以）
            const qf = () => sp.evaluate(() => ({ tab: !document.getElementById('tab-log').hidden, r: document.getElementById('qlog-result').value, n: document.getElementById('qlog-name').value }));
            await sp.locator('#kd-overview .tile', { hasText: '攔截' }).first().click();
            await soon(async () => { const f = await qf(); return f.tab && f.r === 'blocked'; });
            const f1 = await qf();
            check(f1.tab && f1.r === 'blocked' && f1.n === '', '儀表板：點「攔截」打開擋掉的查詢紀錄', JSON.stringify(f1));
            await sp.goBack();
            await sp.waitForSelector('#dash-root #kd-live .rank-row');
            await sp.locator('#kd-live .rank-row', { hasText: 'doubleclick.net' }).first().press('Enter');
            await soon(async () => { const f = await qf(); return f.tab && f.n === 'doubleclick.net'; });
            const f2 = await qf();
            check(f2.tab && f2.r === 'blocked' && f2.n === 'doubleclick.net', '儀表板：被擋網域按 Enter 帶網域篩選', JSON.stringify(f2));
            await sp.goto(`${BASE}/#status`);
            await sp.locator('#tab-status a.tile-log', { hasText: '解析失敗' }).click();
            await soon(async () => { const f = await qf(); return f.tab && f.r === 'fail' && f.n === ''; });
            const f3 = await qf();
            check(f3.tab && f3.r === 'fail' && f3.n === '', '狀態：點「解析失敗」打開失敗的查詢紀錄，之前的條件清掉', JSON.stringify(f3));
            await sp.goto(`${BASE}/#dashboard`);
            await sp.waitForSelector('#dash-root #kd-live .rank-row');
            const routing = await sp.textContent('#kd-routing');
            check(/Cloudflare/.test(routing) && /CloudFront/.test(routing) && await sp.locator('#kd-routing .gauge').count() >= 3, '儀表板：機會成本（表格與環形儀表）', routing.slice(0, 200));
            check(await sp.locator('#kd-map svg').count() >= 1, '儀表板：路由地圖');
            // 3.5.1：CDN 連線去向（數字跟 /api/dashboard 一致）；其他圖的「其他」與「沒辨識出來」分開、估計值標樣本數
            const dashApi = async range => JSON.parse((await raw(adminPort, 'GET', `/api/dashboard?range=${range}`, { Authorization: `Bearer ${token}` })).body);
            const flowShot = name => sp.locator('#kd-routing .kd-flowcard').screenshot({ path: path.join(SHOTS, `${name}.png`) });
            const today = await dashApi('today');
            check(today.routing.length === 7 && today.routing.every(r => r.alreadyTw + r.accelerated + r.stillAbroad === r.connections && typeof r.savedSamples === 'number'),
                '/api/dashboard 的 routing：三塊加起來等於連線數、平均縮短帶樣本數', JSON.stringify(today.routing).slice(0, 300));
            for (const c of await checkFlow(sp, '#kd-routing .flowchart', '#kd-routing .kd-flowcard table', today.routing, 1280, '管理頁 淺色 1280 px')) check(...c);
            for (const c of [...await checkFlowEmpty(sp, '管理頁'), ...await checkOtherParts(sp, '管理頁')]) check(...c);
            check(await sp.locator('#kd-routing .gauge').count() === 6 && await sp.locator('#kd-routing .gauge.other').count() === 1, '儀表板：環形儀表前 5 家＋「其他」一張');
            check(/其他 2 家/.test(await sp.textContent('#kd-live .rank-row.other')), '儀表板：CDN 排行前 8 家以外合併成「其他」');
            const tilesText = await sp.textContent('#kd-overview .tiles');
            check(/次量測/.test(tilesText) && /網站中位數差距/.test(tilesText) && /個網站兩邊都量到/.test(tilesText), '儀表板：平均縮短、網站中位數旁邊標樣本數', tilesText.slice(0, 300));
            // 3.5.1：網站中位數含台灣比較慢的網站，可以是負的：負的寫「慢」、不寫「縮短」，跟 API 的正負一致
            const med = today.acceleration.medianSavedMs;
            check(typeof med !== 'number' || (med < 0 ? /台灣節點慢/.test(tilesText) : med > 0 ? /台灣節點快/.test(tilesText) : /兩邊一樣/.test(tilesText)), '儀表板：網站中位數的說明跟正負一致', `${med} / ${tilesText.slice(0, 200)}`);
            const mt = await sp.evaluate(() => [-5, 12.5, 0, null].map(v => window.KuroshioDashboard.medianText(v)));
            check(JSON.stringify(mt) === JSON.stringify(['台灣節點慢 5 ms', '台灣節點快 12.5 ms', '兩邊一樣', '—']) && !mt.some(t => /縮短/.test(t)), '儀表板：中位數是負的時寫「慢」、不寫「縮短」', JSON.stringify(mt));
            const rtHead = await sp.textContent('#kd-routing .card:not(.kd-flowcard) > .tbl table tr');
            check(/原本就在台灣/.test(rtHead) && /量測樣本/.test(rtHead), '儀表板：機會成本表多「原本就在台灣」「量測樣本」', rtHead);
            await flowShot('flow-admin-light-1280');
            // 每張折線圖的 y 軸刻度（text-anchor = end 的 axis 標籤）不能重複；剛啟動的服務流量幾乎為 0，涵蓋最大值 0～1 的情況
            const dupAxes = await sp.evaluate(() => [...document.querySelectorAll('#tab-dashboard .chart svg')].map((s, i) => {
                const ends = [...s.querySelectorAll('text.axis[text-anchor="end"]')];
                // y 軸刻度在左側同一個 x（L - 8）；最後一個 x 軸標籤也是靠右對齊，但在圖的右邊，排除掉
                const lx = Math.min(...ends.map(t => +t.getAttribute('x')));
                const labels = ends.filter(t => +t.getAttribute('x') === lx).map(t => t.textContent);
                const dup = labels.filter((v, j) => labels.indexOf(v) !== j);
                return dup.length ? `第 ${i + 1} 張圖（${s.getAttribute('aria-label') || s.closest('[id]')?.id || ''}）：${labels.join(', ')}` : '';
            }).filter(Boolean));
            check(dupAxes.length === 0, '儀表板：折線圖的 y 軸刻度沒有重複', dupAxes.join(' / '));
            check((await sp.textContent('#kd-upstreams')).includes('udp://127.0.0.1:9'), '儀表板：上游（完整網址）');
            check(/沒有啟用/.test(await sp.textContent('#kd-pools')), '儀表板：CDN 沒開時說明「沒有啟用」');
            const jobs = JSON.parse((await raw(adminPort, 'GET', '/api/jobs', { Authorization: `Bearer ${token}` })).body || 'null');
            const jobNames = Object.keys((jobs && jobs.config) || {});
            const jt = await sp.textContent('#kd-jobs');
            check(jobNames.every(n => jt.includes(n)), '儀表板：排程工作', `${jobNames} / ${jt.slice(0, 200)}`);
            await sp.fill('#kd-filter input', 'ads.example.com');
            await sp.click('#kd-filter button');
            await sp.waitForSelector('#kd-filter pre:not(:empty)');
            check(/不會被擋|過濾|失敗/.test(await sp.textContent('#kd-filter pre')), '儀表板：規則檢查有結果');
            await sp.click('#dash-root .kd-seg button[data-range="7d"]');
            await soon(async () => /近 7 天共/.test(await sp.textContent('#kd-live')));
            check(/近 7 天共/.test(await sp.textContent('#kd-live')), '儀表板：切換 7 天');
            await sp.screenshot({ path: path.join(SHOTS, '13-dashboard.png'), fullPage: true });
            await sp.setViewportSize({ width: 390, height: 844 });
            await sp.waitForTimeout(800);
            const dw = await sp.evaluate(() => document.documentElement.scrollWidth);
            check(dw <= 391, '儀表板：390 px 寬沒有水平捲動（寬表格在框裡捲動）', `scrollWidth = ${dw}`);
            const week = await dashApi('7d');
            for (const c of await checkFlow(sp, '#kd-routing .flowchart', '#kd-routing .kd-flowcard table', week.routing, 390, '管理頁 淺色 390 px（7 天）')) check(...c);
            // 3.5.1：展開所有數據表之後也沒有水平捲動、最後一欄捲得到（以前整頁被撐到 466 px）
            for (const c of await checkDataTables(sp, 390, '管理頁 淺色 390 px')) check(...c);
            await flowShot('flow-admin-light-390');
            await sp.screenshot({ path: path.join(SHOTS, '14-dashboard-mobile.png'), fullPage: true });
            await sp.emulateMedia({ colorScheme: 'dark' });
            await sp.setViewportSize({ width: 1280, height: 900 });
            await sp.waitForTimeout(500);
            const cardBg = await sp.evaluate(() => getComputedStyle(document.querySelector('#dash-root .tile')).backgroundColor);
            const crgb = (cardBg.match(/\d+/g) || []).slice(0, 3).map(Number);
            check(crgb.length === 3 && crgb[0] + crgb[1] + crgb[2] < 150, '儀表板：深色模式', cardBg);
            await sp.screenshot({ path: path.join(SHOTS, '15-dashboard-dark.png'), fullPage: true });
            for (const c of await checkFlow(sp, '#kd-routing .flowchart', '#kd-routing .kd-flowcard table', week.routing, 1280, '管理頁 深色 1280 px')) check(...c);
            await flowShot('flow-admin-dark-1280');
            await sp.setViewportSize({ width: 390, height: 844 });
            await sp.waitForTimeout(500);
            for (const c of await checkFlow(sp, '#kd-routing .flowchart', '#kd-routing .kd-flowcard table', week.routing, 390, '管理頁 深色 390 px')) check(...c);
            for (const c of await checkDataTables(sp, 390, '管理頁 深色 390 px')) check(...c);
            await flowShot('flow-admin-dark-390');
            await sp.screenshot({ path: path.join(SHOTS, '16-dashboard-dark-mobile.png'), fullPage: true });
            check(csp.length === 0, '儀表板：沒有 JavaScript 錯誤、沒有違反 CSP', csp.join('\n     '));
            await strict.close();
            // 切到別的分頁：自動更新暫停（不再呼叫 API）
            await page.goto(`${BASE}/#dashboard`);
            await page.waitForSelector('#dash-root .tiles .tile');
            const calls = [];
            page.on('request', r => { if (/\/api\/dashboard/.test(r.url())) calls.push(r.url()); });
            await page.goto(`${BASE}/#log`);
            await page.waitForTimeout(16000);
            check(calls.length === 0, '離開儀表板分頁後不再自動更新', calls.join(' '));
        }

        console.log('手機寬度、深色模式');
        await page.setViewportSize({ width: 360, height: 740 });
        for (const t of ['status', 'dashboard', 'settings', 'tools', 'log', 'about']) {
            await page.goto(`${BASE}/#${t}`);
            await page.waitForTimeout(t === 'status' || t === 'tools' ? 1200 : 500);
            const w = await page.evaluate(() => document.documentElement.scrollWidth);
            check(w <= 361, `360 px 寬沒有水平捲動：${t}`, `scrollWidth = ${w}`);
            await shot(`10-mobile-${t}`);
        }
        await page.setViewportSize({ width: 1280, height: 900 });
        await page.emulateMedia({ colorScheme: 'dark' });
        await page.goto(`${BASE}/#status`);
        await page.waitForSelector('#st-tiles .tile');
        const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
        const rgb = (bg.match(/\d+/g) || []).slice(0, 3).map(Number);
        check(rgb.length === 3 && rgb[0] + rgb[1] + rgb[2] < 150, '深色模式（prefers-color-scheme）', bg);
        await shot('11-dark-status');
        await page.goto(`${BASE}/#settings`);
        await page.waitForSelector('#cfg-groups button');
        await shot('12-dark-settings');
        await page.emulateMedia({ colorScheme: 'light' });

        console.log('登出');
        await page.click('#logout');
        await page.waitForSelector('#login:not([hidden])');
        const st = await page.evaluate(() => fetch('/api/status').then(r => r.status));
        check(st === 401, '登出後 API 回 401');

        check(errors.length === 0, '整個過程沒有 JavaScript 錯誤', errors.join('\n     '));
    } catch (e) {
        bad(`測試中斷：${e.stack || e}`);
    } finally {
        if (browser) await browser.close();
        if (exited === null) {
            child.kill('SIGINT');
            for (let i = 0; i < 50 && exited === null; i++) await sleep(100);
            if (exited === null) child.kill('SIGKILL');
        }
        if (fail) console.log('\n---- kuroshio 輸出（最後 60 行）----\n' + out.split('\n').slice(-60).join('\n'));
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch (e) { /* Windows 上檔案可能還被占用 */ }
    }
    console.log(`\n${pass} 通過，${fail} 失敗；截圖在 ${SHOTS}`);
    process.exit(fail ? 1 : 0);
})();
