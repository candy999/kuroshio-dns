'use strict';
// CI：OpenWrt 的憑證腳本 openwrt/kuroshio/files/acme.sh（3.6.0 P5、P6）。用假的 acme.sh、kuroshio cert-info、uci、jsonfilter
// 在暫存目錄跑真正的腳本（KUROSHIO_TEST_ROOT），檢查：
//   - 四家業者的 acme.sh 參數（--dns、--dnssleep）與 token 的環境變數（不出現在指令列）、錯誤訊息（Dynu：3.6.1）
//   - 續期照憑證效期的 1/3（90 天剩 30、64 天剩 21、45 天剩 15），沒到就不呼叫 acme.sh；tls.acme_renew_days 有填照填
//   - 讀不到憑證時照 issue 申請；換過業者時照現在的設定重新申請（不用 acme.sh 記錄的舊業者）
//   node openwrt/tools/test-acme-sh.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const SCRIPT = path.join(ROOT, 'openwrt', 'kuroshio', 'files', 'acme.sh');

let pass = 0, fail = 0;
const check = (cond, m, detail) => {
    if (cond) { pass++; console.log(`  ✔ ${m}`); } else { fail++; console.log(`  ✘ ${m}${detail ? '\n     ' + String(detail).split('\n').join('\n     ') : ''}`); }
};

const write = (f, text, mode) => { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, text); if (mode) fs.chmodSync(f, mode); };

/** 一個乾淨的假系統：uci 的值、cert-info 的輸出、acme.sh 記錄的驗證方式 */
function setup(o) {
    const r = fs.mkdtempSync(path.join(os.tmpdir(), 'kuroshio-acme-'));
    const bin = path.join(r, 'bin');
    // 假的 uci：只支援 uci -q get kuroshio.<區段>.<選項>（值放在 uci.txt，一行一個 key=value）
    write(path.join(bin, 'uci'), `#!/bin/sh
[ "$1" = -q ] && shift
[ "$1" = get ] || exit 1
v=$(grep -F "$2=" "${r}/uci.txt" | head -n 1)
[ -n "$v" ] || exit 1
echo "\${v#*=}"
`, 0o755);
    // 假的 jsonfilter：jsonfilter -e '@.a.b'（讀標準輸入；沒有這個值時回 1，跟真的一樣不印東西）
    write(path.join(bin, 'jsonfilter'), `#!/usr/bin/env node
const a = process.argv.slice(2), e = a[a.indexOf('-e') + 1] || '';
let v; try { v = JSON.parse(require('fs').readFileSync(0, 'utf-8')); } catch (x) { process.exit(1); }
for (const k of e.replace(/^@\\.?/, '').split('.').filter(Boolean)) v = v == null ? undefined : v[k];
if (v === undefined || v === null) process.exit(1);
console.log(typeof v === 'object' ? JSON.stringify(v) : String(v));
`, 0o755);
    // 假的 acme.sh：記下參數與三家 token 的環境變數；結束碼放在 acme-rc
    write(path.join(r, 'usr/lib/acme/client/acme.sh'), `#!/bin/sh
echo "CF_Token=\${CF_Token-unset} DEDYN_TOKEN=\${DEDYN_TOKEN-unset} DuckDNS_Token=\${DuckDNS_Token-unset} ARGS=$*" >> "${r}/acme-calls.log"
echo "DEDYN_NAME=\${DEDYN_NAME-unset}" >> "${r}/acme-env.log"
echo "Dynu_ClientId=\${Dynu_ClientId-unset} Dynu_Secret=\${Dynu_Secret-unset}" >> "${r}/acme-dynu.log"
exit "$(cat "${r}/acme-rc" 2>/dev/null || echo 0)"
`, 0o755);
    // 假的 kuroshio：cert-info 印 certinfo.json（沒有 = 還沒有憑證）
    write(path.join(r, 'usr/bin/kuroshio'), `#!/bin/sh
[ "$1" = cert-info ] || exit 1
if [ -f "${r}/certinfo.json" ]; then cat "${r}/certinfo.json"; else echo '{"running":false,"cert":null,"log":"","certError":"還沒有憑證"}'; fi
`, 0o755);
    write(path.join(r, 'usr/libexec/kuroshio/takeover.sh'), '#!/bin/sh\nexit 0\n', 0o755);
    fs.mkdirSync(path.join(r, 'tmp'), { recursive: true });
    fs.mkdirSync(path.join(r, 'var/run'), { recursive: true });
    const uci = Object.assign({ 'tls.cert_mode': 'acme', 'tls.domain': 'dns.example.com', 'cf_account.api_token': 'cf-secret' }, o.uci || {});
    write(path.join(r, 'uci.txt'), Object.entries(uci).filter(([, v]) => v !== null).map(([k, v]) => `kuroshio.${k}=${v}`).join('\n') + '\n');
    if (o.cert) {
        write(path.join(r, 'certinfo.json'), JSON.stringify({ running: false, log: '',
            cert: { subject: 'CN=x', issuer: 'CN=y', san: o.cert.san || 'DNS:' + (uci['tls.domain'] || 'dns.example.com'), daysLeft: o.cert.left, lifetimeDays: o.cert.life } }));
    }
    if (o.hook) {
        const d = uci['tls.domain'];
        write(path.join(r, 'etc/kuroshio/acme', `${d}_ecc`, `${d}.conf`), `Le_Domain='${d}'\nLe_Webroot='${o.hook}'\nLe_Keylength='ec-256'\n`);
    }
    if (o.rc != null) write(path.join(r, 'acme-rc'), String(o.rc));
    return { r, bin };
}

function run(o, cmd) {
    const { r, bin } = setup(o);
    const p = spawnSync('sh', [SCRIPT, cmd], { encoding: 'utf-8', env: { ...process.env, KUROSHIO_TEST_ROOT: r, PATH: `${bin}:${process.env.PATH}` } });
    const read = f => { try { return fs.readFileSync(path.join(r, f), 'utf-8'); } catch (e) { return ''; } };
    const lines = f => read(f).split('\n').filter(Boolean);
    const out = { status: p.status, stdout: p.stdout + p.stderr, calls: lines('acme-calls.log'), env: lines('acme-env.log'), dynu: lines('acme-dynu.log'), log: read('tmp/kuroshio-acme.log') };
    fs.rmSync(r, { recursive: true, force: true });
    return out;
}
const issueCall = c => c.find(x => / --issue /.test(x)) || '';
const renewCall = c => c.find(x => / --renew /.test(x)) || '';

console.log('續期時間（效期的 1/3）');
for (const [life, notYet, due, at] of [[90, 31, 29, 30], [64, 22, 20, 21], [45, 16, 14, 15]]) {
    let x = run({ cert: { left: notYet, life }, hook: 'dns_cf' }, 'cron');
    check(x.calls.length === 0 && x.log.includes(`還不用續期：剩 ${notYet} 天（效期 ${life} 天，剩不到 ${at} 天才續期）`), `${life} 天的憑證剩 ${notYet} 天：不呼叫 acme.sh`, x.log + x.calls.join('\n'));
    x = run({ cert: { left: due, life }, hook: 'dns_cf' }, 'cron');
    const rc = renewCall(x.calls);
    check(/--renew -d dns\.example\.com --force --ecc/.test(rc) && /^CF_Token=cf-secret /.test(rc) && x.log.includes(`剩 ${due} 天到期（效期 ${life} 天，剩不到 ${at} 天就續期）`)
        && x.calls.some(c => / --install-cert /.test(c)), `${life} 天的憑證剩 ${due} 天：--renew --force`, x.log + x.calls.join('\n'));
}
let x = run({ cert: { left: 35, life: 90 }, hook: 'dns_cf', uci: { 'tls.acme_renew_days': '40' } }, 'cron');
check(/--renew/.test(renewCall(x.calls)), 'tls.acme_renew_days 有填：照填（90 天剩 35 天、填 40 → 續期）', x.log);
x = run({ cert: { left: 25, life: null }, hook: 'dns_cf' }, 'cron');
check(/--renew/.test(renewCall(x.calls)) && x.log.includes('效期 ? 天，剩不到 30 天'), '讀不到效期（舊版 kuroshio）：用 30 天', x.log);
x = run({ cert: { left: 5, life: 90 }, hook: 'dns_cf', uci: { 'tls.cert_mode': 'manual' } }, 'cron');
check(x.calls.length === 0 && x.log === '', '自備憑證（cert_mode = manual）：cron 什麼都不做', x.log);

console.log('讀不到憑證、網域換了、業者換了');
x = run({}, 'cron');
check(/--issue --dns dns_cf -d dns\.example\.com/.test(issueCall(x.calls)) && !/--force/.test(issueCall(x.calls)) && x.log.includes('讀不到憑證（還沒有憑證）'),
    '讀不到憑證：照 issue 申請（不加 --force）', x.log + x.calls.join('\n'));
x = run({ cert: { left: 80, life: 90, san: 'DNS:old.example.com' }, hook: 'dns_cf' }, 'cron');
check(/--issue .*--force/.test(issueCall(x.calls)) && x.log.includes('憑證沒有涵蓋 dns.example.com'), '憑證沒有涵蓋綁定網域：照新網域重新申請', x.log);
x = run({ cert: { left: 80, life: 90, san: 'DNS:*.example.com, DNS:example.com' }, hook: 'dns_cf' }, 'cron');
check(x.calls.length === 0, '萬用字元憑證涵蓋綁定網域：不續期', x.log);
x = run({ cert: { left: 10, life: 90 }, hook: 'dns_cf', uci: { 'tls.domain': 'example.dedyn.io', 'ddns.provider': 'desec', 'dns_account.desec_token': 'desec-secret' } }, 'cron');
check(/--issue --dns dns_desec --dnssleep 60 -d example\.dedyn\.io .*--force/.test(issueCall(x.calls)) && !renewCall(x.calls) && x.log.includes('跟現在的業者（dns_desec）不同'),
    '換過業者（acme.sh 記錄的是 dns_cf，現在是 deSEC）：照現在的設定重新申請', x.log + x.calls.join('\n'));

console.log('三家業者');
x = run({}, 'issue');
check(/^CF_Token=cf-secret DEDYN_TOKEN=unset DuckDNS_Token=unset ARGS=--home .* --issue --dns dns_cf -d dns\.example\.com --server letsencrypt --keylength ec-256$/.test(issueCall(x.calls)),
    'Cloudflare：--dns dns_cf、CF_Token，不加 --dnssleep（acme.sh 自己檢查）', issueCall(x.calls));
x = run({ uci: { 'tls.domain': 'example.dedyn.io', 'ddns.provider': 'desec', 'dns_account.desec_token': 'desec-secret' } }, 'issue');
check(/^CF_Token=unset DEDYN_TOKEN=desec-secret DuckDNS_Token=unset ARGS=.* --issue --dns dns_desec --dnssleep 60 -d example\.dedyn\.io /.test(issueCall(x.calls)) && /deSEC DNS 驗證，驗證記錄等 60 秒/.test(x.stdout),
    'deSEC（跟 DDNS 同一家）：--dns dns_desec --dnssleep 60、DEDYN_TOKEN', x.stdout + issueCall(x.calls));
check(x.env[0] === 'DEDYN_NAME=example.dedyn.io', 'deSEC：<名稱>.dedyn.io 另外帶 DEDYN_NAME（較舊版的 dns_desec.sh 需要）', x.env.join('\n'));
x = run({ uci: { 'tls.domain': 'home.example.dedyn.io', 'ddns.provider': 'desec', 'dns_account.desec_token': 'desec-secret' } }, 'issue');
check(x.env[0] === 'DEDYN_NAME=example.dedyn.io', 'deSEC：更深一層的名稱，DEDYN_NAME 是 dedyn.io 底下的那一個', x.env.join('\n'));
x = run({ uci: { 'tls.domain': 'dns.example.com', 'ddns.provider': 'desec', 'dns_account.desec_token': 'desec-secret' } }, 'issue');
check(x.env[0] === 'DEDYN_NAME=unset' && /--dns dns_desec/.test(issueCall(x.calls)), 'deSEC 管自己的網域：不帶 DEDYN_NAME（dns_desec.sh 自己找）', x.env.join('\n'));
x = run({ uci: { 'tls.domain': 'example.duckdns.org', 'ddns.provider': 'cloudflare', 'tls.acme_provider': 'duckdns', 'dns_account.duckdns_token': 'duck-secret' } }, 'issue');
check(/^CF_Token=unset DEDYN_TOKEN=unset DuckDNS_Token=duck-secret ARGS=.* --issue --dns dns_duckdns --dnssleep 60 -d example\.duckdns\.org /.test(issueCall(x.calls)),
    'DuckDNS（tls.acme_provider 另外選）：--dns dns_duckdns --dnssleep 60、DuckDNS_Token', issueCall(x.calls));
check(x.env.every(e => e === 'DEDYN_NAME=unset'), '其他業者不帶 DEDYN_NAME', x.env.join('\n'));
check(x.calls.every(c => !/(cf|desec|duck)-secret/.test(c.replace(/^.*? ARGS=/, ''))), 'token 不出現在 acme.sh 的指令列', x.calls.join('\n'));
x = run({ uci: { 'ddns.provider': 'desec' } }, 'issue');
check(x.calls.length === 0 && /沒有設定 deSEC Token/.test(x.stdout) && x.status !== 0, '沒有 token：「沒有設定 deSEC Token」，不呼叫 acme.sh', x.stdout);
x = run({ uci: { 'tls.acme_provider': 'duckdns', 'dns_account.duckdns_token': 'duck-secret' } }, 'issue');
check(x.calls.length === 0 && /DuckDNS 只能申請 duckdns\.org 底下的名稱（dns\.example\.com）/.test(x.stdout), 'DuckDNS：網域不在 duckdns.org 底下，申請前就提示', x.stdout);
x = run({ uci: { 'ddns.provider': 'route53' } }, 'issue');
check(x.calls.length === 0 && /不認識的 DNS 業者「route53」/.test(x.stdout), '不認識的業者：不呼叫 acme.sh', x.stdout);
x = run({ rc: 1, uci: { 'tls.domain': 'example.dedyn.io', 'ddns.provider': 'desec', 'dns_account.desec_token': 'desec-secret' } }, 'issue');
check(/申請失敗（代碼 1，deSEC DNS 驗證；請確認 deSEC Token 與網域）/.test(x.stdout) && !/desec-secret/.test(x.stdout), '申請失敗：錯誤訊息寫業者，不寫 token', x.stdout);
x = run({ cert: { left: 10, life: 64 }, hook: 'dns_duckdns', uci: { 'tls.domain': 'example.duckdns.org', 'ddns.provider': 'duckdns', 'dns_account.duckdns_token': 'duck-secret' } }, 'cron');
check(/^CF_Token=unset DEDYN_TOKEN=unset DuckDNS_Token=duck-secret ARGS=.* --renew -d example\.duckdns\.org --force --ecc$/.test(renewCall(x.calls)), 'DuckDNS 的續期：--renew --force、DuckDNS_Token', x.calls.join('\n'));

console.log('Dynu（3.6.1）');
const DYNU = { 'dns_account.dynu_client_id': 'dynu-id-value', 'dns_account.dynu_secret': 'dynu-secret' };
x = run({ uci: Object.assign({ 'tls.domain': 'example.dynu.net', 'ddns.provider': 'dynu' }, DYNU) }, 'issue');
check(/^CF_Token=unset DEDYN_TOKEN=unset DuckDNS_Token=unset ARGS=.* --issue --dns dns_dynu --dnssleep 60 -d example\.dynu\.net /.test(issueCall(x.calls)) && /Dynu DNS 驗證，驗證記錄等 60 秒/.test(x.stdout),
    'Dynu（跟 DDNS 同一家）：--dns dns_dynu --dnssleep 60', x.stdout + issueCall(x.calls));
check(x.dynu[0] === 'Dynu_ClientId=dynu-id-value Dynu_Secret=dynu-secret', 'Dynu：Client ID 與 Secret 放在 Dynu_ClientId、Dynu_Secret', x.dynu.join('\n'));
check(x.calls.every(c => !/dynu-(id-value|secret)/.test(c.replace(/^.*? ARGS=/, ''))), 'Dynu 的 Client ID、Secret 不出現在 acme.sh 的指令列', x.calls.join('\n'));
x = run({ uci: Object.assign({ 'tls.domain': 'home.example.dynu.net', 'ddns.provider': 'cloudflare', 'tls.acme_provider': 'dynu' }, DYNU) }, 'issue');
check(/--issue --dns dns_dynu --dnssleep 60 -d home\.example\.dynu\.net /.test(issueCall(x.calls)) && /^CF_Token=unset /.test(issueCall(x.calls)) && x.dynu[0] === 'Dynu_ClientId=dynu-id-value Dynu_Secret=dynu-secret',
    'Dynu（tls.acme_provider 另外選）：不帶 Cloudflare 的 token', issueCall(x.calls) + '\n' + x.dynu.join('\n'));
x = run({ uci: { 'tls.domain': 'dns.example.com', 'ddns.provider': 'cloudflare' } }, 'issue');
check(x.dynu.length > 0 && x.dynu.every(l => l === 'Dynu_ClientId=unset Dynu_Secret=unset'), '別家：不帶 Dynu 的環境變數', x.dynu.join('\n'));
x = run({ uci: { 'tls.domain': 'example.dynu.net', 'ddns.provider': 'dynu', 'dns_account.dynu_secret': 'dynu-secret' } }, 'issue');
check(x.calls.length === 0 && /沒有設定 Dynu Client ID/.test(x.stdout) && x.status !== 0, '沒有 Client ID：「沒有設定 Dynu Client ID」，不呼叫 acme.sh', x.stdout);
x = run({ uci: { 'tls.domain': 'example.dynu.net', 'ddns.provider': 'dynu', 'dns_account.dynu_client_id': 'dynu-id-value' } }, 'issue');
check(x.calls.length === 0 && /沒有設定 Dynu Secret/.test(x.stdout), '沒有 Secret：「沒有設定 Dynu Secret」', x.stdout);
x = run({ rc: 1, uci: Object.assign({ 'tls.domain': 'example.dynu.net', 'ddns.provider': 'dynu' }, DYNU) }, 'issue');
check(/申請失敗（代碼 1，Dynu DNS 驗證；請確認 Dynu Secret 與網域）/.test(x.stdout) && !/dynu-(id-value|secret)/.test(x.stdout), 'Dynu 申請失敗：錯誤訊息不寫 Client ID、Secret', x.stdout);
x = run({ cert: { left: 10, life: 64 }, hook: 'dns_dynu', uci: Object.assign({ 'tls.domain': 'example.dynu.net', 'ddns.provider': 'dynu' }, DYNU) }, 'cron');
check(/ --renew -d example\.dynu\.net --force --ecc$/.test(renewCall(x.calls)) && x.dynu[0] === 'Dynu_ClientId=dynu-id-value Dynu_Secret=dynu-secret', 'Dynu 的續期：--renew --force、Dynu_ClientId／Dynu_Secret', x.calls.join('\n'));

console.log(`\nacme.sh：通過 ${pass}，失敗 ${fail}`);
process.exit(fail ? 1 : 0);
