'use strict';
// 線路與服務觀測（3.8.0）的假回應：/api/public/line 與 /api/linewatch 在各種狀態下的樣子，給 tools/line-e2e.js 用。
// 數字都是假的（固定亂數種子、固定時間，每次一樣）；網址與網域只用 example.com，位址只用文件用 IP。
// 時間固定在 2027-01-02 01:45（台灣時間），內容照 2027-01-01 的事件：往新加坡的節點變慢 10 分鐘，2 分鐘後換到東京。

const NOW = Date.parse('2027-01-02T01:45:00+08:00');
const MIN = 60e3, HOUR = 3600e3, DAY = 864e5;
// 外來的文字（官方事件標題、來源名稱）放 HTML：要當純文字顯示、不能被執行
const XSS = '<img src=x onerror="window.__xss=(window.__xss||0)+1">';
const clone = x => JSON.parse(JSON.stringify(x));
const status = id => `https://${id}.status.example.com/`;

function series(range) {
    let seed = 7; const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
    const [n, step] = { '24h': [288, 300], '7d': [168, 3600], '30d': [30, 86400] }[range];
    const t0 = Math.floor(NOW / (step * 1000)) * step * 1000 - (n - 1) * step * 1000, EV = range === '24h' ? 270 : n - 2, amp = range === '24h' ? 1 : .5;
    const r1 = v => +v.toFixed(1), o = { t0, stepSec: step, orig: [], servedTw: [], servedNear: [], isp: [], ispNote: '同電信其他人到境外根伺服器的延遲（RIPE Atlas，6 台的中位數），不是同一個目的地，只看走勢' };
    for (let i = 0; i < n; i++) {
        const h = new Date(t0 + i * step * 1000 + 8 * HOUR).getUTCHours(), eve = range === '30d' ? .5 : h >= 20 && h < 23 ? 1 : 0;
        o.orig.push(r1(146 + rnd() * 8 * amp + eve * (8 + rnd() * 14)));
        o.servedTw.push(r1(4.6 + rnd() * 1.4 + eve * rnd() * 2));
        o.servedNear.push(r1(range === '24h' && i === EV ? 733 : range === '24h' && i === EV + 1 ? 190 : range === '24h' && i === EV + 2 ? 124 : 70 + rnd() * 5 + eve * rnd() * 9));
        o.isp.push(r1(35 + rnd() * 3 + eve * rnd() * 6 + (range === '24h' && i === EV + 1 ? 70 : range === '24h' && i === EV + 2 ? 110 : 0)));
    }
    if (range === '24h') for (const i of [120, 121]) o.orig[i] = o.servedTw[i] = o.servedNear[i] = null;   // 黑潮重新啟動
    return o;
}

const strip = (len, bad) => { const a = Array(len).fill(1); for (const [i, v] of bad) a[Math.round(i * (len - 1) / 47)] = v; return a.join(''); };
function services(range) {
    const [len, step] = { '24h': [48, 1800], '7d': [28, 21600], '30d': [30, 86400] }[range];
    const t0 = Math.ceil(NOW / (step * 1000)) * step * 1000 - len * step * 1000;
    const st = (o, k) => ({ t0, stepSec: step, orig: strip(len, o), served: strip(len, k) });
    const off = (id, state = 'ok', ago = 6 * DAY, extra) => Object.assign({ state, since: NOW - ago, ageSec: 1260, url: status(id) }, extra);
    const on = (id, name, official, o, k, bad, good, slots = 286) => Object.assign({ id, name, measured: true, slots, orig: { avail: bad }, served: { avail: good }, strip: st(o, k) }, official ? { official } : {});
    const same = (id, name, official, k, a) => Object.assign(on(id, name, official, k, k, a, a), { same: true });
    const only = (id, name, official) => ({ id, name, official, measured: false });
    return [
        on('github', 'GitHub', off('github'), [[9, 2], [20, 0], [31, 3], [45, 3], [46, 3]], [[20, 0], [45, 2]], .9755, 1),
        on('discord', 'Discord', off('discord'), [[20, 0], [40, 2], [41, 2]], [[20, 0]], 1, 1),
        on('notion', 'Notion', off('notion', 'minor', 40 * MIN), [[20, 0], [44, 3], [45, 3]], [[20, 0], [44, 3], [45, 2]], .9825, .9923),
        on('spotify', 'Spotify', off('spotify'), [[20, 0]], [[20, 0], [45, 3]], 1, .9965),
        same('google', 'Google', off('google'), [[20, 0]], 1),
        same('youtube', 'YouTube', null, [[20, 0], [38, 2]], 1),
        same('line', 'LINE', null, [[20, 0]], 1),
        same('netflix', 'Netflix', null, [[20, 0], [12, 3]], .9965),
        only('figma', 'Figma', off('figma')), only('openai', 'OpenAI（ChatGPT）', off('openai')), only('slack', 'Slack', off('slack')),
        only('dropbox', 'Dropbox', off('dropbox')), only('zoom', 'Zoom', off('zoom', 'maint', 2 * HOUR)), only('reddit', 'Reddit', off('reddit')),
        only('twitch', 'Twitch', off('twitch')), only('wikimedia', '維基百科', off('wikimedia')), only('apple', 'Apple', off('apple')),
        { id: 'momo', name: 'momo 購物網', measured: false }   // 沒有官方來源、也沒有量到：不列出來
    ];
}

const P = (code, official, own, ownMs, officialDays) => Object.assign({ code, own }, official ? { official } : {}, ownMs ? { ownMs } : {}, officialDays ? { officialDays } : {});
const cdn = () => [
    { id: 'cloudflare', name: 'Cloudflare', official: { state: 'minor', text: 'Partially Degraded Service ' + XSS, since: NOW - 11 * DAY, ageSec: 240, url: status('cloudflare') }, own: { state: 'ok', tw: true },
        pops: [P('TPE', 'ok', 'ok', 4.1), P('KHH', 'ok', 'nodata'), P('HKG', 'maint', 'nodata', 0, 11), P('NRT', 'ok', 'ok', 38.2), P('KIX', 'ok', 'nodata'), P('SIN', 'ok', 'nodata')], incidents: [{ title: 'Network performance issues in APAC ' + XSS, since: NOW - 5 * HOUR }] },
    { id: 'cloudfront', name: 'Amazon CloudFront', official: { state: 'ok', since: NOW - 30 * DAY, ageSec: 400, url: status('aws') }, own: { state: 'ok', tw: true }, pops: [P('TPE', 'ok', 'ok', 5), P('HKG', 'ok', 'nodata'), P('NRT', 'ok', 'ok', 38.4), P('SIN', 'ok', 'slow', 124)] },
    { id: 'akamai', name: 'Akamai', official: { state: 'ok', since: NOW - 9 * DAY, ageSec: 500, url: status('akamai') }, own: { state: 'ok', tw: true }, pops: [P('TPE', null, 'ok', 4.8)] },
    { id: 'fastly', name: 'Fastly', official: null, own: { state: 'ok', tw: false }, pops: [P('HKG', null, 'ok', 24.6), P('NRT', null, 'ok', 36.9)] },
    { id: 'gcore', name: 'Gcore', official: { state: 'ok', since: NOW - 3 * DAY, ageSec: 300, url: status('gcore') }, own: { state: 'nodata' }, pops: [] },
    { id: 'azure', name: 'Azure', official: { state: 'ok', since: NOW - 3 * DAY, ageSec: 300, url: 'https://evil.example.net/' }, own: { state: 'nodata' }, pops: [] },   // 網址不在來源清單裡：只顯示文字
    { id: 'imperva', name: 'Imperva', official: { state: 'ok', since: NOW - 20 * DAY, ageSec: 600, url: status('imperva') }, own: { state: 'nodata' }, pops: [P('TPE', 'ok', 'nodata'), P('HKG', 'ok', 'nodata')] },
    { id: 'bunny', name: 'Bunny', official: { state: 'ok', since: NOW - 20 * DAY, ageSec: 600, url: status('bunny') }, own: { state: 'ok', tw: false }, pops: [P('SIN', null, 'ok', 71.3)] }
];

const events = () => [
    { at: NOW - 75 * MIN, kind: 'recover', provider: 'cloudfront', place: 'SIN', text: '往新加坡的節點連續 5 分鐘正常，換回原本選的節點；答案的有效時間回到 60 秒。' },
    { at: NOW - 85 * MIN, kind: 'degraded', provider: 'cloudfront', place: 'NRT', beforeMs: 38, duringMs: 108, text: '往東京的節點變慢（38 → 108 毫秒），沒有更好的節點可以換，維持不動。' },
    { at: NOW - 88 * MIN, kind: 'switch', reason: 'slow', provider: 'cloudfront', place: 'SIN', toPlace: 'NRT', beforeMs: 71, duringMs: 733, text: '往新加坡的節點持續變慢（71 → 733 毫秒）而且首頁 4 秒沒有回應，確認東京的節點可用，改用東京。' },
    { at: NOW - 89 * MIN, kind: 'suspect', provider: 'cloudfront', place: 'SIN', text: '往新加坡的節點連續 60 秒嚴重變慢：答案的有效時間縮短到 20 秒，開始完整檢查。台灣的對照節點正常，不是家裡的線路。' },
    { at: NOW - 80 * MIN, kind: 'recover', provider: 'cloudfront', place: 'NRT', text: '往東京的節點連續 5 分鐘正常。' },
    { at: NOW - 217 * MIN, kind: 'ext', text: 'RIPE Atlas：同電信有 4 台探測點出國變慢。黑潮檢查了 3 條出國的路線，都正常，沒有換節點。' }
];

const sources = () => [{ id: 'atlas', kind: 'line', name: 'RIPE Atlas', url: 'https://atlas.example.com/', everySec: 720, lastOk: NOW - 3 * MIN, state: 'ok' }]
    .concat(['cloudflare', 'aws', 'akamai', 'gcore', 'imperva', 'bunny'].map((id, i) => ({ id: 'status:' + id, kind: 'cdn', name: ({ aws: 'Amazon（CloudFront）' }[id] || id[0].toUpperCase() + id.slice(1)) + ' 狀態頁', url: status(id), everySec: 900, lastOk: NOW - (4 + i) * MIN, state: 'ok' })))
    .concat(['github', 'discord', 'notion', 'spotify', 'google', 'figma', 'openai', 'slack', 'dropbox', 'zoom', 'reddit', 'twitch', 'wikimedia', 'apple'].map((id, i) => ({
        id: 'status:' + id, kind: 'svc', name: (id === 'zoom' ? 'Zoom ' + XSS : id[0].toUpperCase() + id.slice(1)) + ' 狀態頁', url: id === 'reddit' ? 'javascript:window.__xss=1' : status(id), everySec: 3600,
        lastOk: NOW - (id === 'twitch' ? 9 * 60 : 12 + i) * MIN, state: id === 'twitch' ? 'failing' : 'ok', ...(id === 'twitch' ? { nextTry: NOW + 62 * MIN } : {})
    })));

/** 網頁開始回應：24 小時只有完整檢查的時段有（每 15 分鐘）；7 天的前 4 天是升級前，沒有資料 */
function web(range) {
    const l = series(range), pick = (a, f) => a.map((v, i) => typeof v !== 'number' || (range === '24h' ? i % 3 : range === '7d' && i < 96) ? null : +f(v).toFixed(1));
    return { t0: l.t0, stepSec: l.stepSec, orig: pick(l.orig, v => v * 3.1), servedTw: pick(l.servedTw, v => v * 3 + 18), servedNear: pick(l.servedNear, v => Math.min(v, 900) * 2.9) };
}

/** 7 天、30 天：官方每天的正常比例平均 */
const withUptime = (d, range) => { if (range !== '24h') { d.services.forEach((v, i) => { if (v.official && i % 2 === 0) v.official.uptime = .9987; }); d.cdn.forEach(c => { if (c.official) c.official.uptime = .9969; c.pops.forEach(p => { if (p.official) p.uptime = p.official === 'maint' ? 0.6333 : 1; }); }); } return d; };

/** 正常：今天凌晨有過一次事件，已經恢復 */
function normal(range = '24h') {
    const [slots, sites, down, o, p, k, dp, dm, sp, sw] = {
        '24h': [1650, 6, 2, .9921, .9939, .9976, .55, 45, .37, 3],
        '7d': [11420, 7, 5, .9947, .9958, .9981, .34, 194, .23, 9],
        '30d': [48900, 9, 14, .9952, .9961, .9979, .27, 660, .18, 31]
    }[range];
    const sv = services(range);
    return withUptime({
        enabled: true, generatedAt: NOW, startedAt: NOW - 40 * DAY, range, slotSec: 300, isp: 'cht', chainedFromUpstream: false, level: 'calm',
        levelText: '線路平穩。今天凌晨往新加坡的節點變慢過 10 分鐘，黑潮在 2 分鐘後換到東京。',
        summary: { sites, slots, lineDownSlots: down, orig: { avail: o, good: o - .02 }, pinned: { avail: p, good: p - .01 }, served: { avail: k, good: k - .008 }, verdict: 'better', deltaPp: dp, deltaMinutes: dm, switchDeltaPp: sp, switches: sw },
        latency: series(range), web: web(range), services: sv,
        others: { sites: 4, slots: 1144, orig: { avail: .9921 }, served: { avail: .9965 }, strip: { ...sv[0].strip, orig: strip(sv[0].strip.orig.length, [[20, 0], [12, 2], [45, 3], [46, 2]]), served: strip(sv[0].strip.orig.length, [[20, 0], [45, 3]]) } },
        cdn: cdn(),
        stages: {
            site: null,
            orig: { connectMs: 148, tlsMs: 151, ttfbMs: 210, mbps: 0.8, content: 'ok', states: { connect: 'ok', tls: 'ok', ttfb: 'ok', speed: 'slow', content: 'ok' } },
            served: { connectMs: 4.8, tlsMs: 9.1, ttfbMs: 31, mbps: 9.4, content: 'ok', states: { connect: 'ok', tls: 'ok', ttfb: 'ok', speed: 'ok', content: 'ok' } }
        },
        events: events(), sources: sources()
    }, range);
}

const noOwn = d => { d.web = null; d.services.forEach(v => { v.measured = false; ['slots', 'orig', 'served', 'strip', 'same'].forEach(k => delete v[k]); }); delete d.others; d.cdn.forEach(c => { c.own = { state: 'nodata' }; c.pops.forEach(p => { p.own = 'nodata'; delete p.ownMs; }); }); d.stages = { site: null, orig: null, served: null }; d.events = []; return d; };
const nul = a => a.map(() => null);

const STATES = {
    normal,
    /** 剛安裝：還沒有任何時段，外部來源也還沒讀 */
    fresh(range) {
        const d = noOwn(normal(range));
        Object.assign(d, { startedAt: NOW - 9 * MIN, levelText: '線路平穩。', web: null, latency: { t0: d.latency.t0, stepSec: d.latency.stepSec, orig: [], servedTw: [], servedNear: [], isp: [] }, summary: { sites: 0, slots: 0, lineDownSlots: 0, orig: null, pinned: null, served: null, verdict: 'insufficient', deltaPp: null, deltaMinutes: null, switchDeltaPp: null, switches: 0 } });
        d.services.forEach(v => { if (v.official) v.official = { state: 'unknown', url: v.official.url }; }); d.cdn.forEach(c => { if (c.official) c.official = { state: 'unknown', url: c.official.url }; delete c.incidents; c.pops = []; });
        d.sources.forEach(s => { s.state = 'pending'; s.lastOk = null; delete s.nextTry; });
        return d;
    },
    /** 資料不足：量了兩個多小時 */
    insufficient(range) {
        const d = normal(range), n = d.latency.orig.length, keep = range === '24h' ? 30 : 2;
        d.levelText = '線路平穩。';
        ['orig', 'servedTw', 'servedNear'].forEach(k => { d.latency[k] = d.latency[k].map((v, i) => i < n - keep ? null : v > 200 ? 74 : v); });
        d.services = d.services.map(v => { if (v.strip) { const c = s => s.split('').map((x, i) => i < s.length - 5 ? '0' : '1').join(''); v.strip.orig = c(v.strip.orig); v.strip.served = c(v.strip.served); v.orig = { avail: 1 }; v.served = { avail: 1 }; v.verdict = 'insufficient'; } return v; });
        delete d.others; d.events = [];
        Object.assign(d.summary, { slots: 168, sites: 6, lineDownSlots: 0, orig: { avail: 1, good: 1 }, pinned: { avail: 1, good: 1 }, served: { avail: 1, good: 1 }, verdict: 'insufficient', deltaPp: null, deltaMinutes: null, switchDeltaPp: null, switches: 0 });
        return d;
    },
    /** 關閉 */
    off: () => ({ enabled: false }),
    /** 官方狀態頁讀不到超過 3 倍間隔：燈號變成不明，不沿用舊的顏色 */
    stale(range) {
        const d = normal(range);
        d.cdn.concat(d.services).forEach(v => { if (v.official) Object.assign(v.official, { state: 'unknown', ageSec: 9 * 3600 }); });
        d.sources.forEach(s => { if (s.kind !== 'line') Object.assign(s, { state: 'failing', lastOk: NOW - 9 * HOUR, nextTry: NOW + HOUR }); });
        return d;
    },
    /** 線路整體變慢（家裡在大量下載或電信端壅塞）：不是個別節點的問題 */
    busy(range) {
        const d = normal(range), n = d.latency.orig.length;
        d.level = 'busy'; d.levelText = '線路整體變慢，可能是家裡正在大量使用或電信端壅塞，不是個別節點的問題。';
        ['orig', 'servedTw', 'servedNear'].forEach((k, j) => { for (let i = n - 6; i < n; i++) d.latency[k][i] = [310, 92, 205][j] + (i % 3) * 14; });
        d.events.unshift({ at: NOW - 24 * MIN, kind: 'busy', text: '有平常數字的 9 條路線裡有 7 條同時變慢（含台灣的），判斷是整條線路變慢：不換節點，也不縮短答案的有效時間。' });
        return d;
    },
    /** 串接下游：節點由上游選，沒有自己的前後比較；官方燈號與同電信走勢照常 */
    chained(range) {
        const d = noOwn(normal(range));
        d.chainedFromUpstream = true; d.summary = { sites: 0, slots: 0, lineDownSlots: 0, orig: null, pinned: null, served: null, verdict: 'insufficient', switches: 0 };
        ['orig', 'servedTw', 'servedNear'].forEach(k => { d.latency[k] = nul(d.latency[k]); });
        return d;
    },
    /** 黑潮比較差：照實顯示 */
    worse(range) {
        const d = normal(range);
        d.levelText = '線路平穩。';
        Object.assign(d.summary, { orig: { avail: .9983, good: .98 }, pinned: { avail: .9941, good: .97 }, served: { avail: .9952, good: .975 }, verdict: 'worse', deltaPp: -.31, deltaMinutes: -26, switchDeltaPp: .11 });
        return d;
    },
    /** 量了很久，但沒有任何網站被換過節點 */
    nosites(range) {
        const d = noOwn(normal(range));
        d.levelText = '線路平穩。'; d.summary = { sites: 0, slots: 0, lineDownSlots: 0, orig: null, pinned: null, served: null, verdict: 'insufficient', switches: 0 };
        ['orig', 'servedTw', 'servedNear'].forEach(k => { d.latency[k] = nul(d.latency[k]); });
        return d;
    },
    /** 只關掉外部來源 */
    extoff(range) {
        const d = normal(range);
        d.sources.forEach(s => { s.state = 'off'; }); d.cdn.forEach(c => { c.official = null; delete c.incidents; c.pops.forEach(p => { delete p.official; delete p.officialDays; }); }); d.services.forEach(v => { delete v.official; });
        d.latency.isp = nul(d.latency.isp); delete d.latency.ispNote;
        return d;
    }
};

/** 設定頁的 /api/linewatch：合計以外，加上個別網站、節點、路線、測速、名額與用量 */
function admin(d) {
    d = clone(d);
    if (!d.enabled) return d;
    const own = !d.chainedFromUpstream && d.summary.slots > 0, s0 = (d.services[0] || {}).strip;
    const A = (orig, served) => ({ orig: { avail: orig, good: orig }, pinned: { avail: (orig + served) / 2, good: served }, served: { avail: served, good: served } });
    const T = (site, provider, place, ips, state, slots, conn, avail) => ({ site, named: true, service: null, same: false, provider, place, tw: place === 'TPE', orig: ips[0], pinned: ips[1], served: ips[2], state, slots, connSlots: conn,
        avail, verdict: 'better', stages: d.stages, strip: s0, connectMs: null, fullAt: NOW - 8 * MIN, fullNow: state !== 'ok' });
    d.tracked = own ? [
        T('shop.example.com', 'cloudfront', 'NRT', ['198.51.100.7', '192.0.2.10', '192.0.2.10'], 'ok', 286, 188, A(.9931, .9996)),
        T('www.example.com', 'cloudflare', 'TPE', ['198.51.100.20', '192.0.2.40', '192.0.2.40'], 'ok', 286, 190, A(.9965, 1)),
        T('img.example.net', 'fastly', 'HKG', ['2001:db8:1::7', '2001:db8:2::10', '2001:db8:2::44'], 'slow', 240, 120, A(.9912, .9958))
    ] : [];
    const R = (node, provider, net, place, state, x) => ({ node, provider, net, place, tw: place === 'TPE', state, why: null, since: null, ttlUntil: null, heldUntil: null, lastAt: NOW, switches24h: 0, flapping: false, ...x });
    d.routes = own ? [
        R('192.0.2.10', 'cloudfront', '192.0.2.0/24', 'SIN', 'held', { why: 1, usualMs: 71, lastMs: 733, since: NOW - 89 * MIN, ttlUntil: NOW + 9 * MIN, heldUntil: NOW + 4 * MIN, switches24h: 1 }),
        R('198.51.100.9', 'cloudfront', '198.51.100.0/24', 'NRT', 'degraded', { why: 1, usualMs: 38, lastMs: 108, since: NOW - 85 * MIN, ttlUntil: NOW + 9 * MIN }),
        R('192.0.2.140', 'cloudflare', '192.0.2.128/25', 'TPE', 'ok', { usualMs: 4.1, lastMs: 4.4 })
    ] : [];
    d.speeds = own ? [
        { ip: '192.0.2.40', provider: 'cloudflare', orig: false, mbps: 9.4, usualMbps: 9.1, at: NOW - 70 * MIN },
        { ip: '198.51.100.20', provider: 'cloudflare', orig: true, mbps: .8, usualMbps: 1.1, at: NOW - 130 * MIN }
    ] : [];
    d.alert = { stats: { suspect: 41, dismissed: 33, lineBusy: 4, switched: 4, improved: 4, bounced: 0 }, quota: { switches: { used: 3, max: 24 }, recheckHour: { used: 0, max: 24 }, recheckDay: { used: 5, max: 96 }, external: { used: 1, max: 6 }, ttlGlobalSec: { used: 600, max: 10800 }, speedRoutineBytes: { used: 12582912, max: 16777216 }, speedExtraBytes: { used: 2097152, max: 8388608 } } };
    d.ext = { sources: d.sources.map((s, i) => ({ ...s, fails: s.state === 'failing' ? 5 : 0, next: NOW + (i + 1) * MIN, requestsToday: 48 - i, bytesToday: 240000 - i * 4500, etag: true })), atlas: { probes: 6, measurements: [1013, 1009, 1001], calibratedAt: NOW - 20 * HOUR } };
    d.budget = { dailyMB: 80, totalBytesToday: own ? 68157440 : 4194304, httpsBytesToday: own ? 47185920 : 0, httpsToday: own ? 1640 : 0, connsToday: own ? 3510 : 0, speedBytesToday: own ? 14680064 : 0, speedDailyMB: 24, extBytesToday: 6291456, flashBytes: 41000,
        slotSec: 300, fullEverySec: 900, fullIdleSec: 3600, speedEverySec: 14400, saving: own ? 'slow' : 'none', savingText: own ? '今天的流量用到八成了：先停例行的測速與外部資料，剩下的留給異常時的檢查' : '' };
    return d;
}

/** 公開的那一份：欄位跟設定頁一樣；沒有達到人數門檻的網站不寫名稱與節點 */
function pub(d) {
    d = admin(d);
    if (!d.enabled) return d;
    if (d.tracked[1]) { Object.assign(d.tracked[0], { site: 'example.com' }); Object.assign(d.tracked[1], { site: '網站 1', named: false, orig: null, pinned: null, served: null }); Object.assign(d.routes[2], { node: null, net: null }); }
    if (d.speeds[1]) d.speeds[1].ip = null;
    d.ext.atlas = null;
    return d;
}

module.exports = { NOW, XSS, STATES, admin, pub };
