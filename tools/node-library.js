'use strict';
// 把實測結果整理成黑潮附帶的資料（3.8.0，規格 06 第 3.18 節）。平常不用跑；有新的實測資料時才重做。
//
//   node tools/node-library.js library --results 結果.gz --names s1.tsv,s2.tsv --rules rules.tsv --share share.tsv \
//        --asn 3462 --date 2027-01-01 [--ranges data/cdn/ranges] [--out data/seed/cdn-nodes.bin]
//        加 --family 6 做 IPv6 的那一份（預設輸出 data/seed/cdn-nodes6.bin；--base-share 是 IPv4 的借用資料，IPv6 沒量過的類型用它）
//   node tools/node-library.js seed --tiers 梯次.gz --date 2027-01-01 [--data data]
//   node tools/node-library.js show [--file data/seed/cdn-nodes.bin] [--provider tencent]
//
// 輸入（都是 tab 分隔的文字，副檔名 .gz 的先解壓）：
//   結果：業者、IP、D/L、來源、up/down、延遲毫秒、成功次數、狀態碼、網頁毫秒、錯誤、驗證網站、機房標頭
//   名稱：網站名稱、標記、A/AAAA、網段、rcode、CNAME（逗號分隔，照回應順序）、IP（逗號分隔）
//   規則：s<TAB>CNAME 後綴<TAB>業者；r<TAB>CNAME 樣式（正規表示式）<TAB>業者；其他開頭的略過
//   借用：業者|CNAME 尾段、網站、IP、own/known、自己的 IP、連線、握手、首位元組、狀態、錯誤、快取、same/diff
//        （known＝拿同類的已知節點開這個網站；same＝開出來是同一個網站）
//   梯次：業者、IP、網段、延遲、梯次、機房、國家、依據（第一行是欄位名稱）
//
// 輸出的節點庫裡沒有任何網站名稱：只有業者、CNAME 的最後三段（至少 MIN_SITES 個不同主網域的網站都用到的才記），
// 沒收錄的 CDN 連主網域都不寫，只寫雜湊。IPv4、IPv6 各一個檔。格式見 crates/kuroshio-cdn/src/nodelib.rs。
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const ROOT = path.resolve(__dirname, '..');
const MAGIC = 'KRNL';
/// 格式：1＝IPv4、2＝IPv6（3.8.1；只有位址那一欄不同）
const V6 = process.argv[process.argv.indexOf('--family') + 1] === '6';
const FORMAT = V6 ? 2 : 1;
/// 一種 CNAME 類型至少要有幾個不同主網域的網站用到才記（少的可能就是某個網站自己的名稱）
const MIN_SITES = 5;
/// 沒收錄的 CDN：節點至少服務過幾個不同主網域的網站才收（只服務一個的多半是那個網站自己的主機，別的網站用不到）
const OTHER_MIN_SITES = 2;
/// 幾毫秒以內當成在台灣；整家有幾個 /24 才算「台灣有」，1 個以上算「很少」
const TW_MS = 15;
const TW_MANY = 20;
/// 公布官方 IP 範圍、節點共用的業者：不在範圍裡的剔除，不記類型（任何節點都一樣）
const SHARED = ['cloudflare', 'cloudfront', 'fastly', 'gcore', 'azure'];
/// 程式內建、官方清單沒有列的範圍（providers.rs 的 extra_v4／extra_v6）
const EXTRA = { fastly: ['185.199.108.0/22', '2606:50c0::/32'] };
/// 同一家、同一種類型、同一個 /24、同一個延遲級距只留代表：這麼近以內的留幾個、其餘留幾個
const NEAR_MS = 65, KEEP_NEAR = 3, KEEP_FAR = 1;
/// 雲端主機、負載平衡：CNAME 一樣也是各網站自己的機器，別的網站用不到，不收。
/// 補測量過可借用程度低的（share.tsv）會自動略過，這裡只列沒量到、但性質一樣的
const CLOUD = /^(amazonaws\.com(\.cn)?|awsglobalaccelerator\.com|awsapprunner\.com|(gov-)?ncloudslb\.com|naverncp\.com|aliyunga\d+\.com|alicloudapi\.com|cloudapp\.net|herokuspace\.com|tencent-cloud\.net)$/;
/// 可借用程度（拿同類的已知節點開別的網站，多少比例打得開）：至少幾組資料才算、九成以上算高、一成以下算低
const SHARE_MIN = 5, SHARE_HIGH = 0.9, SHARE_LOW = 0.1;
const LOW = 0, MIDDLE = 1, HIGH = 2;
/// 連線時間在這個範圍的是第一個封包掉了、系統 1 秒後重送，不是節點的延遲
const RESENT = [900, 1200];

// ---------------- 延遲分級（跟 nodelib.rs 的 LEVELS 一樣） ----------------
// 0～63 每 4 毫秒一級、64～127 每 8、128～255 每 16
const levelOf = ms => (ms < 64 ? ms / 4 : ms < 128 ? 16 + (ms - 64) / 8 : 24 + Math.min(ms - 128, 127) / 16) | 0;

// ---------------- 小工具 ----------------
const args = (() => {
    const o = { _: process.argv[2] };
    for (let i = 3; i < process.argv.length; i += 2) o[process.argv[i].replace(/^--/, '')] = process.argv[i + 1];
    return o;
})();
const need = k => {
    if (!args[k]) { console.error(`缺少 --${k}`); process.exit(2); }
    return args[k];
};
/** 一行一行讀（大檔不整個變成字串）；壓縮檔先解開 */
function* lines(file) {
    let b = fs.readFileSync(file);
    if (/\.gz$/.test(file)) b = zlib.gunzipSync(b);
    for (let at = 0; at < b.length;) {
        let e = b.indexOf(10, at);
        if (e < 0) e = b.length;
        yield b.toString('utf8', at, e).replace(/\r$/, '');
        at = e + 1;
    }
}
const v4num = s => {
    const p = s.split('.');
    if (p.length !== 4) return -1;
    let n = 0;
    for (const x of p) { if (!/^\d{1,3}$/.test(x) || +x > 255) return -1; n = n * 256 + +x; }
    return n;
};
/** IPv6 → 128 位元整數；寫法不對回 null */
function v6num(s) {
    const halves = s.split('::');
    if (halves.length > 2) return null;
    const part = h => (h ? h.split(':') : []);
    const a = part(halves[0]), b = halves.length === 2 ? part(halves[1]) : [];
    const fill = 8 - a.length - b.length;
    if (halves.length === 2 ? fill < 1 : fill !== 0) return null;
    let n = 0n;
    for (const g of [...a, ...Array(fill).fill('0'), ...b]) {
        if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
        n = (n << 16n) | BigInt(parseInt(g, 16));
    }
    return n;
}
const isV6 = ip => ip.includes(':');
const seg24 = ip => ip.slice(0, ip.lastIndexOf('.'));
/** 同網段：IPv4 看 /24，IPv6 看 /64 */
const netOf = ip => (isV6(ip) ? String(v6num(ip) >> 64n) : seg24(ip));
const less = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
/** 主網域：最後兩段；像 com.tw、co.jp 的取三段（同 providers.rs 的 zone_of） */
function zone(h) {
    const p = h.replace(/\.$/, '').toLowerCase().split('.');
    const shared = p.length > 2 && p.at(-1).length === 2 && (p.at(-2).length <= 2 || ['com', 'net', 'org', 'gov', 'edu', 'idv'].includes(p.at(-2)));
    return p.slice(shared ? -3 : -2).join('.');
}
/** CNAME 類型：四段以上取最後三段，不到的取主網域（第三段多半是那個網站自己的代號；同 nodelib.rs 的 kind_of） */
const kindOf = c => {
    const p = c.replace(/\.$/, '').toLowerCase().split('.');
    return p.length >= 4 ? p.slice(-3).join('.') : zone(c);
};
const short = zone;
/** FNV-1a 64 位元，16 個十六進位字（沒收錄的 CDN 只記這個；同 nodelib.rs 的 zone_hash） */
function hash(s) {
    let h = 0xcbf29ce484222325n;
    for (const c of Buffer.from(s)) h = BigInt.asUintN(64, (h ^ BigInt(c)) * 0x100000001b3n);
    return h.toString(16).padStart(16, '0');
}

// ---------------- 官方範圍 ----------------
function loadRanges(dir) {
    const r4 = [], r6 = [];
    const add = (name, cidr) => {
        const [ip, len] = cidr.split('/');
        if (isV6(ip)) {
            const n = v6num(ip), size = 1n << BigInt(128 - +len);
            r6.push([n, n + size - 1n, name]);
        } else {
            const n = v4num(ip);
            r4.push([n, n + 2 ** (32 - +len) - 1, name]);
        }
    };
    for (const name of SHARED) {
        for (const fam of ['ipv4', 'ipv6']) {
            for (const l of lines(path.join(dir, `${name}-${fam}.txt`))) if (/^[0-9a-f.:]+\/\d+$/i.test(l.trim())) add(name, l.trim());
        }
        for (const c of EXTRA[name] || []) add(name, c);
    }
    const sort = r => r.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    sort(r4); sort(r6);
    return ip => {
        const v6 = isV6(ip), r = v6 ? r6 : r4, n = v6 ? v6num(ip) : v4num(ip);
        let lo = 0, hi = r.length;
        while (lo < hi) { const m = (lo + hi) >> 1; if (r[m][0] <= n) lo = m + 1; else hi = m; }
        // 範圍會互相包含：往前多看幾個
        for (let i = lo - 1; i >= 0 && i >= lo - 4; i--) if (n <= r[i][1]) return r[i][2];
        return null;
    };
}

// ---------------- 分類規則（CNAME → 業者） ----------------
function loadRules(file) {
    const suf = new Map(), pat = [];
    for (const l of lines(file)) {
        const [t, a, b] = l.split('\t');
        if (t === 's' && b) suf.set(a.toLowerCase(), b);
        if (t === 'r' && b) pat.push([new RegExp(a), b]);
    }
    return c => {
        const p = c.replace(/\.$/, '').toLowerCase().split('.');
        for (let i = 0; i < p.length; i++) { const v = suf.get(p.slice(i).join('.')); if (v) return v; }
        const h = p.join('.');
        return pat.find(([re]) => re.test(h))?.[1] || null;
    };
}

// ---------------- 可借用程度 ----------------
/** 回（業者，類型）→ 程度；沒有指定類型的是整家。資料不夠的看 `base`（IPv6 用 IPv4 的），都沒有是「中間」 */
function loadShare(file, base) {
    const other = base && loadShare(base);
    const by = new Map();
    const add = (k, ok) => { const x = by.get(k) || by.set(k, [0, 0]).get(k); x[0] += ok; x[1]++; };
    for (const l of file ? lines(file) : []) {
        const r = l.split('\t');
        if (r[3] !== 'known') continue;
        const [p, tail] = r[0].split('|'), ok = r[11] === 'same' ? 1 : 0;
        if (p.startsWith('other:')) { add('other\t' + hash(p.slice(6)), ok); continue; }
        add(p, ok);
        add(p + '\t' + tail, ok);
        if (tail !== short(tail)) add(p + '\t' + short(tail), ok);
    }
    const level = k => {
        const [n, all] = by.get(k) || [0, 0];
        if (all < SHARE_MIN && other) return other(...k.split('\t'));
        return all < SHARE_MIN ? MIDDLE : n / all >= SHARE_HIGH ? HIGH : n / all <= SHARE_LOW ? LOW : MIDDLE;
    };
    return (p, k) => level(k ? p + '\t' + k : p);
}

// ---------------- 讀實測結果：連得上的（業者、IP、延遲），標錯業者的剔除 ----------------
function loadResults(file, owner) {
    const nodes = new Map(), dropped = {};
    const note = (why, p) => { (dropped[why] ||= {})[p] = (dropped[why][p] || 0) + 1; };
    for (const l of lines(file)) {
        const r = l.split('\t');
        if (r[4] !== 'up') continue;
        const [name, ip] = r, ms = +r[5];
        if (ms >= RESENT[0] && ms <= RESENT[1]) { note('第一個封包重送', name); continue; }
        if (!(ms >= 0) || (isV6(ip) ? v6num(ip) === null : v4num(ip) < 0)) { note('格式不對', name); continue; }
        let p = name.startsWith('other') ? 'other' : name;
        const own = owner(ip);
        if (own && own !== p) { note(`其實在 ${own} 的範圍`, p); p = own; }
        else if (!own && SHARED.includes(p)) { note('不在官方範圍', p); continue; }
        const old = nodes.get(ip);
        if (!old || ms < old.ms) nodes.set(ip, { p, ms, status: +r[7] || 0, err: r[9] || '' });
    }
    return { nodes, dropped };
}

// ---------------- 節點庫 ----------------
function library() {
    const owner = loadRanges(args.ranges || path.join(ROOT, 'data/cdn/ranges'));
    const rules = loadRules(need('rules'));
    const { nodes, dropped } = loadResults(need('results'), owner);
    // 每個類型有哪些主網域的網站用到、每個節點服務過哪些類型／幾個主網域
    const sites = new Map();      // 網站 → [CNAME, IP 集合]
    for (const f of need('names').split(',')) {
        for (const l of lines(f)) {
            const p = l.split('\t');
            if (!p[5] || !p[6]) continue;
            const ips = p[6].split(',').filter(i => nodes.has(i));
            if (!ips.length) continue;
            const c = p[5].split(',').at(-1);
            const s = sites.get(p[0]) || sites.set(p[0], [c, new Set()]).get(p[0]);
            for (const i of ips) s[1].add(i);
        }
    }
    // （業者，類型）→ 主網域。類型只認「CNAME 也屬於這一家」的：別家的 CNAME、網站自己的名稱不記
    const key = (p, k) => p + '\t' + k;
    const zones = new Map(), served = new Map();
    const each = fn => {
        for (const [name, [c, ips]] of sites) {
            const z = zone(name), cz = zone(c), by = rules(c);
            for (const ip of ips) {
                const p = nodes.get(ip).p;
                if (SHARED.includes(p)) fn(ip, p, null, z);
                else if (p === 'other') { if (!by && cz !== z) fn(ip, p, cz, z); }
                else if (by === p) fn(ip, p, kindOf(c), z);
            }
        }
    };
    const put = (m, k, v) => (m.get(k) || m.set(k, new Set()).get(k)).add(v);
    each((ip, p, k, z) => { if (k) put(zones, key(p, k), z); });
    // 太少網站用到的，改記最後兩段。第三段跟用它的網站同名（同一個品牌在很多國家各有一個網域）、或是一長串代號的也是
    const named = new Map();
    const isName = (p, k) => {
        const id = key(p, k), l = k.split('.')[0];
        if (!named.has(id)) named.set(id, /^[0-9a-f]{12,}$/.test(l) || [...zones.get(id)].some(z => z.split('.')[0] === l));
        return named.get(id) && k !== short(k);
    };
    const canon = (p, k) => (p === 'other' || (zones.get(key(p, k)).size >= MIN_SITES && !isName(p, k)) ? k : short(k));
    const zones2 = new Map();
    each((ip, p, k, z) => {
        put(served, ip, z);
        if (k) put(zones2, key(p, canon(p, k)), z);
    });
    const kinds = new Map(), cloud = new Set();
    each((ip, p, k) => {
        if (!k) return;
        const c = canon(p, k);
        if (p === 'other' && CLOUD.test(c)) cloud.add(hash(c));
        if (zones2.get(key(p, c)).size >= MIN_SITES) put(kinds, ip, p === 'other' ? hash(c) : c);
    });
    // 分業者。同類的節點開不了別的網站的（可借用程度低）不收節點，只在類型表裡留一筆，讀的人才知道不必試
    const share = loadShare(args.share, args['base-share']);
    const low = (p, k) => share(p, k) === LOW || (p === 'other' && cloud.has(k));
    const by = new Map();
    for (const [ip, n] of nodes) {
        if (isV6(ip) !== V6 || (n.p === 'other' && (!kinds.has(ip) || served.get(ip).size < OTHER_MIN_SITES))) continue;
        const b = by.get(n.p) || by.set(n.p, { v4: [], low: new Set() }).get(n.p);
        const all = [...(kinds.get(ip) || [])], ok = all.filter(k => !low(n.p, k)).sort();
        if (n.p !== 'other') for (const k of all) if (low(n.p, k)) b.low.add(k);
        if (all.length && !ok.length) continue;
        const pop = Math.min(7, 32 - Math.clz32(served.get(ip)?.size || 0));   // 服務過幾個網站：0、1、2～3、4～7…
        b.v4.push({ ip, n: V6 ? v6num(ip) : v4num(ip), ms: n.ms, pop, kinds: ok });
    }
    for (const b of by.values()) {
        b.near = new Set(b.v4.filter(x => x.ms < TW_MS).map(x => netOf(x.ip))).size;
        // 代表：服務過比較多網站的、比較快的先留
        const seen = new Map();
        b.v4 = b.v4.sort((x, y) => y.pop - x.pop || x.ms - y.ms || less(x.n, y.n)).filter(x => {
            const k = `${netOf(x.ip)} ${levelOf(x.ms)} ${x.kinds}`, n = (seen.get(k) || 0) + 1;
            seen.set(k, n);
            return n <= (x.ms < NEAR_MS ? KEEP_NEAR : KEEP_FAR);
        }).sort((x, y) => less(x.n, y.n));
    }
    const out = encode(by, share);
    const file = args.out || path.join(ROOT, V6 ? 'data/seed/cdn-nodes6.bin' : 'data/seed/cdn-nodes.bin');
    fs.writeFileSync(file, out);
    console.log('剔除或改記：', JSON.stringify(dropped));
    show(file);
}

function encode(by, share) {
    const names = [...by.keys()].sort();
    const blocks = [], head = [];
    for (const p of names) {
        const { v4, low, near } = by.get(p);
        head.push({ p, tw: p === 'other' ? 3 : near >= TW_MANY ? 2 : near ? 1 : 0, share: share(p), n: v4.length });
        blocks.push(pack(block4(v4, low, k => share(p, k))));
    }
    const h = [];
    h.push(Buffer.from(MAGIC), Buffer.from([FORMAT]), u32(+need('asn')), u32(+need('date').replace(/-/g, '')), Buffer.from([names.length]));
    head.forEach((x, i) => {
        h.push(Buffer.from([x.p.length]), Buffer.from(x.p), Buffer.from([x.tw, x.share]), u32(x.n), u32(blocks[i].raw), u32(blocks[i].z.length));
    });
    return Buffer.concat([...h, ...blocks.map(b => b.z)]);
}
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const pack = raw => {
    const c = zlib.constants;
    return { raw: raw.length, z: raw.length ? zlib.zstdCompressSync(raw, { params: { [c.ZSTD_c_compressionLevel]: 22, [c.ZSTD_c_checksumFlag]: 1 } }) : raw };
};
const varint6 = (out, n) => { for (; n > 127n; n >>= 7n) out.push(Number(n & 127n) | 128); out.push(Number(n)); };
const varint = (out, n) => { while (n > 127) { out.push((n % 128) | 128); n = Math.floor(n / 128); } out.push(n); };
/** 一家的內容：類型表（可借用程度、名稱）、類型組合表，然後三欄（位址差、延遲級距＋服務過幾個網站、類型組合） */
function block4(v4, low, share) {
    const kinds = [...new Set([...v4.flatMap(x => x.kinds), ...low])].sort();
    const ki = new Map(kinds.map((k, i) => [k, i]));
    const count = new Map();
    for (const x of v4) { const k = x.kinds.join(' '); count.set(k, (count.get(k) || 0) + 1); }
    count.delete('');
    // 第 0 組是「類型不明」；常用的編號小
    const sets = ['', ...[...count].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(x => x[0])];
    const si = new Map(sets.map((k, i) => [k, i]));
    const o = [];
    varint(o, kinds.length);
    for (const k of kinds) { o.push(share(k), k.length); o.push(...Buffer.from(k)); }
    varint(o, sets.length - 1);
    for (const s of sets.slice(1)) { const l = s.split(' '); varint(o, l.length); for (const k of l) varint(o, ki.get(k)); }
    let prev = V6 ? 0n : 0;
    for (const x of v4) { (V6 ? varint6 : varint)(o, x.n - prev); prev = x.n; }
    for (const x of v4) o.push((levelOf(x.ms) << 3) | x.pop);
    for (const x of v4) varint(o, si.get(x.kinds.join(' ')));
    return Buffer.from(o);
}

// ---------------- 節點池、IPv6 節點、台灣網段清單 ----------------
/// 有節點池、IPv6 節點的幾家。Fastly 在台灣沒有節點，那一份是各機房的代表，這裡不動
const POOLS = ['cloudflare', 'cloudfront', 'azure'];
/** 原本的先留：更新延遲、拿掉這次不在台灣的，再用新量到的補到原本的個數（個數不變，定期檢查的量就不變） */
function seed() {
    const dir = args.data || path.join(ROOT, 'data'), at = Date.parse(need('date') + 'T00:00:00Z'), iso = new Date(at).toISOString();
    const owner = loadRanges(path.join(dir, 'cdn/ranges'));
    const read = f => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    const write = (f, v) => fs.writeFileSync(path.join(dir, f), JSON.stringify(v));
    const key = ip => (isV6(ip) ? String(v6num(ip)) : ip);
    // 這次在台灣的：機房代碼跟延遲都說是台灣；Azure 沒有機房代碼，只看延遲
    const tw = new Map(POOLS.map(p => [p, new Map()])), seen = new Set(), doubt = new Set();
    for (const l of lines(need('tiers'))) {
        const [p, ip, , ms, , pop, country, why] = l.split('\t');
        if (!tw.has(p) || owner(ip) !== p) continue;
        seen.add(key(ip));
        // 連線很近、內容卻是國外機房給的：那個網段不算台灣的
        if (pop && country !== 'TW' && !isV6(ip)) doubt.add(seg24(ip));
        if (+ms < TW_MS && (pop ? country === 'TW' && !why.includes('矛盾') : true)) tw.get(p).set(key(ip), { ip, ms: +ms, pop: pop || 'TPE', sure: !!pop || p === 'azure' });
    }
    const fastest = (p, v6) => [...tw.get(p).values()].filter(x => isV6(x.ip) === v6 && x.sure).sort((a, b) => a.ms - b.ms || (a.ip < b.ip ? -1 : 1));
    const pools = read('seed/cdn-pools.json'), v6 = read('seed/v6-nodes.json'), log = [];
    for (const p of POOLS) {
        const d = pools.providers[p], n = d.v4.length, n6 = d.v6.length;
        const keep = list => list.filter(x => tw.get(p).has(key(x.ip)) || !seen.has(key(x.ip))).map(x => {
            const t = tw.get(p).get(key(x.ip));
            return t ? { ...x, ms: t.ms, pop: t.pop, checkedAt: at } : x;
        });
        const fill = (list, max, fam, net) => {
            const used = new Set(list.map(x => net(x.ip)));
            for (const t of fastest(p, fam)) {
                if (list.length >= max) break;
                if (used.has(net(t.ip))) continue;
                used.add(net(t.ip));
                list.push({ ip: t.ip, ms: t.ms, ...(fam ? { permanent: true } : { speed: null }), pop: t.pop, checkedAt: at });
            }
            return list;
        };
        const had = new Set([...d.v4, ...d.v6].map(x => x.ip));
        d.v4 = fill(keep(d.v4), n, false, seg24).sort((a, b) => a.ms - b.ms);
        d.v6 = fill(keep(d.v6), n6, true, key).sort((a, b) => a.ms - b.ms);
        log.push(`${p} 節點池：IPv4 ${d.v4.length}、IPv6 ${d.v6.length}，換掉 ${[...had].filter(ip => ![...d.v4, ...d.v6].some(x => x.ip === ip)).length}`);
        const old = v6.providers[p] || {}, out = {};
        for (const [ip, x] of Object.entries(old)) {
            const t = tw.get(p).get(key(ip));
            if (t) out[ip] = { firstSeen: x.firstSeen, pop: t.pop, ms: t.ms, lastOk: iso, fails: 0 };
            else if (!seen.has(key(ip))) out[ip] = x;
        }
        for (const t of fastest(p, true)) {
            if (Object.keys(out).length >= Object.keys(old).length) break;
            if (!out[t.ip]) out[t.ip] = { firstSeen: iso, pop: t.pop, ms: t.ms, lastOk: iso, fails: 0 };
        }
        v6.providers[p] = out;
        log.push(`${p} IPv6 節點：${Object.keys(out).length}，換掉 ${Object.keys(old).filter(ip => !out[ip]).length}`);
        // 台灣網段清單：舊的全部留著（這次沒量到不代表沒有），新的加在後面、從其他兩份拿掉
        const file = k => path.join(dir, `cdn/scan/${p}-ipv4-${k}.txt`);
        const list = k => fs.readFileSync(file(k), 'utf8').split('\n').filter(Boolean);
        const now = list('TW'), set = new Set(now);
        const add = [...new Set(fastest(p, false).map(x => seg24(x.ip)).filter(s => !doubt.has(s)).map(s => s + '.0/24'))].filter(s => !set.has(s)).sort((a, b) => v4num(a.split('/')[0]) - v4num(b.split('/')[0]));
        fs.writeFileSync(file('TW'), [...now, ...add].join('\n'));
        const fresh = new Set(add);
        for (const k of ['Global', 'Dead']) fs.writeFileSync(file(k), list(k).filter(s => !fresh.has(s)).join('\n'));
        log.push(`${p} 台灣網段：${now.length} → ${now.length + add.length}`);
    }
    pools.savedAt = v6.savedAt = iso;
    write('seed/cdn-pools.json', pools);
    write('seed/v6-nodes.json', v6);
    console.log(log.join('\n'));
}

// ---------------- 看內容 ----------------
const SHARE = ['低', '中', '高'];
function show(file) {
    const b = fs.readFileSync(file);
    let at = 5;
    const r32 = () => { at += 4; return b.readUInt32LE(at - 4); };
    const asn = r32(), date = r32(), n = b[at++], rows = [];
    for (let i = 0; i < n; i++) {
        const l = b[at++], p = b.toString('utf8', at, at + l);
        at += l;
        const tw = ['沒有', '很少', '有', '不明'][b[at++]];
        const share = SHARE[b[at++]];
        rows.push({ 業者: p, 台灣: tw, 可借用: share, 節點: r32(), 解開: r32(), 壓縮: r32() });
    }
    for (const r of rows) {
        const raw = zlib.zstdDecompressSync(b.subarray(at, at + r.壓縮));
        at += r.壓縮;
        r.類型 = raw[0] < 128 ? raw[0] : (raw[0] & 127) + raw[1] * 128;
        if (args.provider === r.業者) {
            let k = raw[0] < 128 ? 1 : 2;
            for (let i = 0; i < r.類型; i++) { console.log(' ', SHARE[raw[k]], raw.toString('utf8', k + 2, k + 2 + raw[k + 1])); k += 2 + raw[k + 1]; }
        }
    }
    console.table(rows);
    const sum = k => rows.reduce((a, r) => a + r[k], 0);
    console.log(`AS${asn} ${date}：${rows.length} 家、${sum('節點')} 個 ${b[4] === 2 ? 'IPv6' : 'IPv4'}，檔案 ${b.length} bytes`);
}

if (args._ === 'library') library();
else if (args._ === 'seed') seed();
else if (args._ === 'show') show(args.file || path.join(ROOT, 'data/seed/cdn-nodes.bin'));
else { console.error('用法見檔案開頭：library、seed、show'); process.exit(2); }
