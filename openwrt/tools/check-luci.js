'use strict';
// CI：LuCI 頁面語法檢查（LuCI 的 view 最外層有 return，所以包成函式再解析）＋ JSON 檔格式
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..', process.argv[2] || 'luci-app-kuroshio');
let fail = 0;
const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
for (const f of walk(root)) {
    const src = fs.readFileSync(f, 'utf-8');
    try {
        if (f.endsWith('.js')) new Function(src);   // eslint-disable-line no-new-func
        else if (f.endsWith('.json')) JSON.parse(src);
        else continue;
        console.log(`  ✔ ${path.relative(root, f)}`);
    } catch (e) { fail++; console.log(`  ✘ ${path.relative(root, f)}：${e.message}`); }
}
// 介面檔案的版本標記（common.js 的 BUILD 與每個頁面的 BUILD）要跟 Cargo.toml 的版本一致：
// 頁面用它判斷瀏覽器是不是還在用快取的舊檔案，改版時忘了改就會一直誤判
const cargo = path.join(__dirname, '..', '..', 'Cargo.toml');
if (fs.existsSync(cargo)) {
    const want = (fs.readFileSync(cargo, 'utf-8').match(/^version = "([^"]+)"/m) || [])[1];
    for (const f of walk(root).filter(f => f.endsWith('.js'))) {
        const m = fs.readFileSync(f, 'utf-8').match(/^var BUILD = '([^']*)';/m);
        if (!m) continue;
        if (m[1] === want) console.log(`  ✔ ${path.relative(root, f)}：BUILD ${m[1]}`);
        else { fail++; console.log(`  ✘ ${path.relative(root, f)}：BUILD ${m[1]}，Cargo.toml 是 ${want}`); }
    }
}
// LuCI 的 E(標籤, 屬性, 單一字串) 會把字串當 HTML（3.7.2：查詢紀錄的標記備註、好友給的位址因此能帶進指令碼）。
// 第三個參數不是固定文字、不是陣列、也不是另一個元素時，要用 T()（純文字）；確定是元素的變數寫在 NODES
const NODES = /^(node|table|body|rows|box|input|list|svg|img|own|label|sel|btn|wrap|content|pre|notes|acts|steps|nodes)$/;
function args(src, i) {            // i：左括號之後；回傳各參數的原文
    const out = []; let depth = 0, from = i;
    for (; i < src.length; i++) {
        const c = src[i];
        if (c === "'" || c === '"' || c === '`') { const q = c; i++; while (i < src.length && src[i] !== q) { if (src[i] === '\\') i++; i++; } continue; }
        if (c === '/' && src[i + 1] === '/') { while (src[i] !== '\n') i++; continue; }
        if (c === '/' && src[i + 1] === '*') { i = src.indexOf('*/', i) + 1; continue; }
        if (c === '/' && /[(,=:[!&|?{};\n]\s*$/.test(src.slice(Math.max(0, i - 5), i))) { i++; while (src[i] !== '/') { if (src[i] === '\\') i++; if (src[i] === '[') while (src[i] !== ']') { if (src[i] === '\\') i++; i++; } i++; } continue; }
        if ('([{'.includes(c)) depth++;
        else if (')]}'.includes(c)) { if (!depth) { out.push(src.slice(from, i)); return out; } depth--; }
        else if (c === ',' && !depth) { out.push(src.slice(from, i)); from = i + 1; }
    }
    return out;
}
const LIT = String.raw`'(?:[^'\\]|\\.)*'`;
function safeChild(x) {
    x = x.trim();
    if (!x || x[0] === '[' || /\.(map|concat|filter)\(/.test(x) || NODES.test(x)) return true;
    if (/^(E|T|common\.T|dom\.create|document\.createTextNode|common\.\w+|this\.\w+|self\.\w+|badge|btn|text|txt|node|keepNumbers)\(/.test(x)) return true;
    if (/^[\w.]+ \? \[/.test(x) || !/\S/.test(x)) return true;
    if (/^(null|undefined|\d+)$/.test(x)) return true;
    let y = x.replace(new RegExp(`_\\((${LIT}(?:\\s*\\+\\s*${LIT})*)\\)`, 'g'), '$1');
    const m = y.match(new RegExp(`^(${LIT})\\.format\\(`));
    if (m) return !/%s/.test(m[1]);
    y = y.replace(new RegExp(LIT, 'g'), "''");
    return /^(''|\s|\+)*$/.test(y) || /^[\w.]+ \?\s*''\s*:\s*''$/.test(y);
}
if (!process.argv[2]) for (const f of walk(root).filter(f => f.endsWith('.js'))) {
    const src = fs.readFileSync(f, 'utf-8');
    for (const m of src.matchAll(/(?<![\w.])E\(/g)) {
        const a = args(src, m.index + 2);
        if (a.length < 3 || !/^\s*'/.test(a[0]) || safeChild(a[2])) continue;
        fail++;
        console.log(`  ✘ ${path.relative(root, f)}:${src.slice(0, m.index).split('\n').length}：E() 的單一字串會當成 HTML，改用 T()：${a[2].trim().slice(0, 90)}`);
    }
}
process.exit(fail ? 1 : 0);
