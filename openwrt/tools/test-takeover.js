'use strict';
// CI：OpenWrt 的接管腳本 openwrt/kuroshio/files/takeover.sh 對 dnsmasq 選項的修改（3.7.0：附上裝置資訊）。
// 在暫存目錄跑真正的腳本（路徑換成暫存目錄），uci 用假的，檢查：
//   - dnsmasq-upstream 模式加上 addsubnet、addmac 與 strip*；切換模式、停用時精確還原，使用者原有的值回來
//   - dnsmasq 還有別的上游、韌體不支援、使用者關掉時一律不附，並寫明原因（不能讓裝置的 IP 與 MAC 外流）
//   node openwrt/tools/test-takeover.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { spawnSync } = require('child_process');

const FILES = path.join(__dirname, '..', 'kuroshio', 'files');
const D = 'dhcp.@dnsmasq[0].';
const OURS = { addsubnet: '32,128', addmac: '1', stripsubnet: '1', stripmac: '1' };

const FAKE_UCI = `#!/usr/bin/env node
const fs = require('fs'), f = process.env.FAKE_UCI, s = JSON.parse(fs.readFileSync(f, 'utf-8'));
let a = process.argv.slice(2); if (a[0] === '-q') a = a.slice(1);
// 跟真的一樣：batch 一行一個指令，沒有引號的 # 之後是註解
if (a[0] === 'batch') {
    for (const l of fs.readFileSync(0, 'utf-8').split('\\n')) {
        const w = (l.match(/^(?:'[^']*'|[^'#])*/) || [''])[0].trim().replace(/'/g, ''), n = w.indexOf(' ');
        if (w) require('child_process').spawnSync(process.execPath, [__filename, w.slice(0, n), w.slice(n + 1)]);
    }
    process.exit(0);
}
if (a[0] === 'show') { for (const [k, v] of Object.entries(s)) if (k.startsWith(a[1] + '.')) console.log(k + '=' + (k.split('.').length === 2 ? v : "'" + [].concat(v).join("' '") + "'")); process.exit(0); }
const [cmd, x = ''] = a, i = x.indexOf('='), k = i < 0 ? x : x.slice(0, i), v = i < 0 ? '' : x.slice(i + 1);
const save = () => fs.writeFileSync(f, JSON.stringify(s));
if (cmd === 'get') { if (s[x] === undefined) process.exit(1); console.log([].concat(s[x]).join(' ')); }
else if (cmd === 'set') { s[k] = v; save(); }
else if (cmd === 'add_list') { s[k] = [].concat(s[k] || [], v); save(); }
else if (cmd === 'del_list') { if (!s[k]) process.exit(1); s[k] = [].concat(s[k]).filter(y => y !== v); if (!s[k].length) delete s[k]; save(); }
else if (cmd === 'delete') { if (s[x] === undefined) process.exit(1); delete s[x]; save(); }
else if (cmd !== 'commit' && cmd !== 'changes') process.exit(1);
`;

function setup(uci, files) {
    const r = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroshio-takeover-'));
    const put = (f, text, mode) => { const p = path.join(r, f); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, text, { mode: mode || 0o755 }); };
    const reroot = t => t.replace(/(^|[\s"'=(])\/(etc|usr|tmp)\//gm, (m, a, b) => `${a}${r}/${b}/`);
    for (const f of ['takeover.sh', 'lan.sh', 'guard.sh']) put('usr/libexec/kuroshio/' + f, reroot(fs.readFileSync(path.join(FILES, f), 'utf-8')));
    put('bin/uci', FAKE_UCI, 0o755);
    for (const c of ['ubus', 'jsonfilter', 'logger']) put('bin/' + c, '#!/bin/sh\nexit 1\n', 0o755);
    put('etc/init.d/dnsmasq', '#!/bin/sh\n# append_bool "$cfg" stripsubnet "--strip-subnet"\n', 0o755);
    for (const [f, t] of Object.entries(files || {})) put(f, t, 0o755);
    const db = path.join(r, 'uci.json');
    fs.writeFileSync(db, JSON.stringify(Object.assign({ 'kuroshio.main.redirect': 'dnsmasq-upstream' }, uci)));
    const get = () => JSON.parse(fs.readFileSync(db, 'utf-8'));
    return {
        get,
        set: o => { const s = get(); for (const [k, v] of Object.entries(o)) { if (v === null) delete s[k]; else s[k] = v; } fs.writeFileSync(db, JSON.stringify(s)); },
        run: cmd => {
            const p = spawnSync('sh', [path.join(r, 'usr/libexec/kuroshio/takeover.sh'), cmd], { encoding: 'utf-8', env: { ...process.env, FAKE_UCI: db, PATH: `${r}/bin:${process.env.PATH}` } });
            assert.strictEqual(p.status, 0, p.stderr);
            assert.strictEqual(p.stderr, '');
        },
        root: r,
        env: { ...process.env, FAKE_UCI: db, PATH: `${r}/bin:${process.env.PATH}` },
        greps: () => fs.readFileSync(db + '.grep', 'utf-8'),
        why: () => ((fs.existsSync(path.join(r, 'etc/kuroshio/.applied')) && fs.readFileSync(path.join(r, 'etc/kuroshio/.applied'), 'utf-8').match(/^client_info=(.*)$/m)) || [])[1],
        done: () => fs.rmSync(r, { recursive: true, force: true })
    };
}
const picked = s => Object.fromEntries(Object.keys(OURS).filter(k => s[D + k] !== undefined).map(k => [k, s[D + k]]));

let pass = 0, fail = 0;
function t(name, uci, files, fn) {
    const x = setup(uci, files);
    try { fn(x); pass++; console.log(`  ✔ ${name}`); } catch (e) { fail++; console.log(`  ✘ ${name}\n     ${e.message}`); } finally { x.done(); }
}

t('附上裝置資訊；重複套用不變；停用後回到原樣', {}, {}, x => {
    const before = x.get();
    x.run('apply');
    assert.deepStrictEqual(picked(x.get()), OURS);
    assert.deepStrictEqual(x.get()[D + 'server'], ['127.0.0.1#5335']);
    assert.strictEqual(x.why(), '1');
    const first = x.get();
    x.run('apply');
    assert.deepStrictEqual(x.get(), first);
    x.run('revert');
    assert.deepStrictEqual(x.get(), before);
});
t('自訂網域對應：放行內網 IP，dnsmasq 自己管的網域底下的轉給本程式（含埠號）；停用後拿掉', {
    [D + 'local']: '/lan/', [D + 'rebind_domain']: ['old.example.com'],
    'kuroshio.a': 'rewrite', 'kuroshio.a.domain': 'nas.example.com', 'kuroshio.b': 'rewrite', 'kuroshio.b.domain': '*.lab.example.com',
    'kuroshio.c': 'rewrite', 'kuroshio.c.domain': 'nas.lan', 'kuroshio.d': 'rewrite', 'kuroshio.d.domain': 'off.lan', 'kuroshio.d.enabled': '0',
    'kuroshio.e': 'rewrite', 'kuroshio.e.domain': 'typo.lan', 'kuroshio.e.enabled': 'n', 'kuroshio.f': 'rewrite', 'kuroshio.f.domain': 'on.lan', 'kuroshio.f.enabled': 'on',
}, {}, x => {
    const before = x.get();
    x.run('apply');
    assert.deepStrictEqual(x.get()[D + 'rebind_domain'], ['old.example.com', 'nas.example.com', 'lab.example.com', 'nas.lan', 'on.lan']);
    assert.deepStrictEqual(x.get()[D + 'server'], ['127.0.0.1#5335', '/nas.lan/127.0.0.1#5335', '/on.lan/127.0.0.1#5335']);
    assert.strictEqual(x.why(), '1', '轉給本程式的不算別的上游');
    x.run('revert');
    assert.deepStrictEqual(x.get(), before);
});
t('切換到其他接管模式：裝置資訊的選項拿掉', {}, {}, x => {
    x.run('apply');
    x.set({ 'kuroshio.main.redirect': 'redirect' });
    x.run('apply');
    assert.deepStrictEqual(picked(x.get()), {});
    assert.strictEqual(x.why(), undefined);
});
t('使用者原有的值：接管時換成我們的，還原時放回去；接管期間他自己改過的不動', { [D + 'addsubnet']: '24,56', [D + 'addmac']: 'text' }, {}, x => {
    x.run('apply');
    assert.deepStrictEqual(picked(x.get()), OURS);
    x.set({ [D + 'addmac']: 'base64' });
    x.run('revert');
    assert.deepStrictEqual(picked(x.get()), { addsubnet: '24,56', addmac: 'base64' });
});
t('升級前就接管過的（舊的備份檔沒有新欄位）：照樣還原', { [D + 'addsubnet']: '24,56' },
    { 'etc/kuroshio/.dnsmasq-backup': 'noresolv=\ncachesize=500\nport=\ndns_service=\n', 'etc/kuroshio/.applied': 'mode=dnsmasq-upstream\n' }, x => {
        x.run('apply');
        x.run('revert');
        assert.deepStrictEqual(picked(x.get()), { addsubnet: '24,56' });
        assert.strictEqual(x.get()[D + 'cachesize'], '500');
    });
for (const [what, server] of [['一般上游', '192.0.2.53'], ['指定網域轉給別台', '/corp.example.com/192.0.2.53'], ['本機的另一個轉送程式', '127.0.0.1#5053']]) {
    t(`dnsmasq 另外設了 DNS（${what}）：不附，免得外流`, { [D + 'server']: [server] }, {}, x => {
        x.run('apply');
        assert.deepStrictEqual(picked(x.get()), {});
        assert.strictEqual(x.why(), 'other-dns');
    });
}
t('只在本機回答的網域（server=/lan/）不算別的上游', { [D + 'server']: ['/lan/', '/example.com/#'] }, { 'etc/dnsmasq.conf': '# server=192.0.2.1\nserver=/ads.example.com/\n' }, x => {
    x.run('apply');
    assert.strictEqual(x.why(), '1');
});
t('設定檔裡寫的上游也看得到', {}, { 'etc/dnsmasq.conf': 'server=/ads.example.com/\nserver=192.0.2.1\n' }, x => {
    x.run('apply');
    assert.strictEqual(x.why(), 'other-dns');
    assert.deepStrictEqual(picked(x.get()), {});
});
t('只看 dnsmasq 的設定檔：沒設 confdir 時不翻根目錄', {}, { 'bin/grep': '#!/bin/sh\necho "$*" >> "$FAKE_UCI.grep"\nPATH=${PATH#*:} exec grep "$@"\n' }, x => {
    x.run('apply');
    assert.strictEqual(x.why(), '1');
    assert.ok(!/ \/[^/ ]+$/m.test(x.greps()), x.greps());
});
t('有設 confdir：裡面寫的上游看得到', {}, { 'etc/my.d/a.conf': 'server=192.0.2.1\n' }, x => {
    x.set({ [D + 'confdir']: x.root + '/etc/my.d,*.conf' });
    x.run('apply');
    assert.strictEqual(x.why(), 'other-dns');
});
t('關掉 client_info：不附', { 'kuroshio.main.client_info': '0' }, {}, x => {
    x.run('apply');
    assert.strictEqual(x.why(), 'off');
    assert.deepStrictEqual(picked(x.get()), {});
});
t('韌體的 dnsmasq 沒有 strip 選項：不附（裝置可以冒充別台）', {}, { 'etc/init.d/dnsmasq': '#!/bin/sh\n' }, x => {
    x.run('apply');
    assert.strictEqual(x.why(), 'unsupported');
    assert.deepStrictEqual(picked(x.get()), {});
});
// 3.7.1：啟動之後才多了別的上游
t('附上之後使用者加了別的上游：看得出來，重新套用就不再附', {}, {}, x => {
    const leaks = () => spawnSync('sh', [path.join(x.root, 'usr/libexec/kuroshio/takeover.sh'), 'client-info-leaks'], { env: x.env }).status;
    x.run('apply');
    assert.strictEqual(leaks(), 1);
    x.set({ [D + 'server']: [].concat(x.get()[D + 'server'], '192.0.2.1') });
    assert.strictEqual(leaks(), 0);
    x.run('apply');
    assert.strictEqual(x.why(), 'other-dns');
    assert.strictEqual(leaks(), 1, '不附了就不會一直重新載入');
});
// 守護程式：備援（還原）→ 恢復（重新接管）之後，附不附裝置資訊變了就要重新載入本程式一次；沒變不重新載入
for (const [name, after, want] of [['變了', 'other-dns', 1], ['沒變', '1', 0]])
    t(`備援恢復後裝置資訊的狀態${name}：重新載入 ${want} 次`, {}, {
        'bin/sleep': '#!/bin/sh\necho >> "$FAKE_UCI.n"\n[ $(wc -l < "$FAKE_UCI.n") -gt 12 ] && kill $PPID\nexit 0\n',
        // 前 4 圈程式不在，之後回來
        'bin/pidof': '#!/bin/sh\n[ $(wc -l < "$FAKE_UCI.n") -gt 4 ]\n',
        'usr/bin/kuroshio': '#!/bin/sh\nexit 0\n',
        'etc/kuroshio/.applied': 'client_info=1\n',
        'etc/init.d/kuroshio': '#!/bin/sh\necho "$1" >> "$FAKE_UCI.reload"\n'
    }, x => {
        const guard = path.join(x.root, 'usr/libexec/kuroshio/guard.sh');
        fs.writeFileSync(path.join(x.root, 'usr/libexec/kuroshio/takeover.sh'),
            `#!/bin/sh\ncase $1 in revert) rm -f ${x.root}/etc/kuroshio/.applied ;; apply) echo client_info=${after} > ${x.root}/etc/kuroshio/.applied ;; *) exit 1 ;; esac\n`, { mode: 0o755 });
        spawnSync('sh', [guard], { env: x.env, timeout: 20000 });
        const f = x.env.FAKE_UCI + '.reload';
        assert.strictEqual(x.why(), after);
        assert.strictEqual(fs.existsSync(f) ? fs.readFileSync(f, 'utf-8').trim().split('\n').length : 0, want);
    });

console.log(`接管腳本：${pass} 通過、${fail} 失敗`);
process.exit(fail ? 1 : 0);
