'use strict';
// OpenWrt 預設設定檔 openwrt/kuroshio/files/kuroshio.config 的檢查：node openwrt/tools/test-uci-config.js（CI 的 LuCI 那一步也跑）
//
// UCI → 核心設定的轉換在 Rust（crates/kuroshio-config/src/uci.rs），轉換規則與這個檔的內容由
// crates/kuroshio-config/tests/uci.rs 測（2.x 時是 Node 的 uci-config.js，這支測試以前測的是那個）。
// 這裡檢查 Rust 測試看不到的部分：
// - 檔案本身 uci 讀得進來（每一行都認得、同名區段型別一致），轉成 `ubus call uci get` 的格式（核心讀的就是這個）
// - LuCI 頁面用到的具名區段、安裝與服務腳本讀的區段都在預設檔裡（具名區段不存在時 LuCI 那一塊整個不會顯示）
// - 預設值是安全的：裝好先不啟用、對外的服務都關著、不帶入任何網域或金鑰
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { parse } = require('./uci-to-json');

const REPO = path.join(__dirname, '..', '..');
const FILES = path.join(REPO, 'openwrt/kuroshio/files');
const DEFAULT = fs.readFileSync(path.join(FILES, 'kuroshio.config'), 'utf-8').replace(/\r\n/g, '\n');
const LUCI = path.join(REPO, 'openwrt/luci-app-kuroshio');

let pass = 0, fail = 0;
function t(name, fn) {
    try { fn(); pass++; console.log(`  ✔ ${name}`); } catch (e) { fail++; console.log(`  ✘ ${name}\n     ${e.message}`); }
}
const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
const rel = f => path.relative(REPO, f);

let values = {};
t('uci 讀得進來（同名區段型別一致），轉成 ubus 的格式', () => {
    values = parse(DEFAULT).values;
    const secs = Object.values(values);
    assert.ok(secs.length > 10, `只有 ${secs.length} 個區段`);
    for (const s of secs) {
        assert.ok(s['.type'] && s['.name'] && typeof s['.anonymous'] === 'boolean' && Number.isInteger(s['.index']), JSON.stringify(s));
    }
    // 匿名區段（訂閱清單、排程工作）的名稱同 ubus：cfg 加 6 位十六進位
    assert.ok(secs.filter(s => s['.anonymous']).every(s => /^cfg[0-9a-f]{6}$/.test(s['.name'])));
});
t('每一行都認得（區段、option、list、註解、空行）', () => {
    const bad = DEFAULT.split('\n')
        .map((l, i) => [i + 1, l.trim()])
        .filter(([, l]) => l && !l.startsWith('#') && !/^(config|option|list)\s+\S+(\s+('[^']*'|"[^"]*"|\S+))?$/.test(l));
    assert.deepStrictEqual(bad, []);
});

const byName = name => values[name];
const types = new Set(Object.values(values).map(s => s['.type']));

// LuCI：m.section(form.NamedSection, '<名稱>', '<型別>', …)
const named = [];
for (const f of walk(LUCI).filter(f => f.endsWith('.js'))) {
    const src = fs.readFileSync(f, 'utf-8');
    for (const m of src.matchAll(/form\.NamedSection\s*,\s*'([^']+)'\s*,\s*'([^']+)'/g)) named.push({ file: rel(f), name: m[1], type: m[2] });
    for (const m of src.matchAll(/uci\.get\('kuroshio',\s*'([^']+)'/g)) named.push({ file: rel(f), name: m[1], type: null });
}
t(`LuCI 用到的具名區段都在預設檔裡（${new Set(named.map(n => n.name)).size} 個）`, () => {
    assert.ok(named.length > 10, `只找到 ${named.length} 個`);
    const missing = named.filter(n => !byName(n.name) || (n.type && byName(n.name)['.type'] !== n.type));
    assert.deepStrictEqual(missing.map(n => `${n.file}：${n.name}（${n.type || '任何型別'}）${byName(n.name) ? `，預設檔是 ${byName(n.name)['.type']}` : '不在預設檔'}`), []);
});
t('LuCI 的表格區段（訂閱清單、各家 CDN、排程工作）預設檔有內容', () => {
    for (const ty of ['filter_list', 'cdn_provider', 'job']) assert.ok(types.has(ty), ty);
});

// 安裝與服務腳本：uci get kuroshio.<區段>.<option>、config_get / config_get_bool <變數> <區段> <option>
t('腳本讀的區段都在預設檔裡', () => {
    const refs = [];
    for (const f of walk(FILES).filter(f => !f.endsWith('.config'))) {
        const src = fs.readFileSync(f, 'utf-8');
        for (const m of src.matchAll(/uci\s+(?:-q\s+)?get\s+kuroshio\.([a-z0-9_]+)\.[a-z0-9_]+/g)) refs.push([rel(f), m[1]]);
        if (/config_load\s+kuroshio/.test(src)) {
            for (const m of src.matchAll(/config_get(?:_bool)?\s+\S+\s+([a-z0-9_]+)\s+[a-z0-9_]+/g)) refs.push([rel(f), m[1]]);
        }
    }
    assert.ok(refs.length > 0, '沒有找到腳本讀 UCI 的地方');
    assert.deepStrictEqual(refs.filter(([, s]) => !byName(s)).map(([f, s]) => `${f}：${s}`), []);
});

const opt = (sec, k) => (byName(sec) || {})[k];
t('裝好先不啟用；接管模式是 dnsmasq 上游', () => {
    assert.strictEqual(opt('main', 'enabled'), '0');
    assert.strictEqual(byName('main')['.type'], 'kuroshio');
    // 不接管 53 埠：dnsmasq 把查詢轉給黑潮（127.0.0.1:5335），裝好之後不會影響區網原本的 DNS
    assert.strictEqual(opt('main', 'redirect'), 'dnsmasq-upstream');
});
t('對外的服務預設關閉：DoH、DoT、DoQ、DDNS、公開網頁、社群共享', () => {
    for (const s of ['doh', 'dot', 'doq', 'ddns', 'site', 'community']) assert.strictEqual(opt(s, 'enabled'), '0', s);
    for (const s of ['doh', 'dot']) assert.notStrictEqual(opt(s, 'open_wan'), '1', `${s} 預設不開放外網`);
});
t('不帶入任何網域、金鑰或 token', () => {
    assert.strictEqual(opt('tls', 'domain') || '', '');
    const secret = /token|secret|password|passwd|api_key|apikey/;
    const filled = [];
    for (const s of Object.values(values)) {
        for (const [k, v] of Object.entries(s)) {
            if (k.startsWith('.') || !secret.test(k)) continue;
            const vs = Array.isArray(v) ? v : [v];
            if (vs.some(x => x !== '')) filled.push(`${s['.name']}.${k}`);
        }
    }
    assert.deepStrictEqual(filled, []);
});

console.log(`\n結果：${pass} 通過、${fail} 失敗`);
process.exit(fail ? 1 : 0);
