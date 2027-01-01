/*!
 * 黑潮 DNS 介面共用邏輯（LuCI kuroshio/ui.js、Windows 設定頁 data/admin/app.js 共用；第三方韌體也可以直接載入）
 * 授權：GPL-3.0-or-later
 *
 * 只放跟介面框架無關的純函式（不碰 DOM、不發請求），載入後是全域的 KuroshioUiCore：
 *   fmtTime(t, mode, tzOffsetMin)   日期時間固定格式（2026-11-12 10:22）
 *   fmtBytes(b)                     位元組 → B / KB / MB
 *   pct(x, digits, empty)           比例 → 百分比（3.5.1：不是全部最多 99%、不是 0 最少 <1%）
 *   certCovers(info, domain)        憑證的 SAN 有沒有涵蓋這個網域（含萬用字元）
 *   restorePlan(cur, defs, removeOwn)  「恢復預設清單」的比對結果
 *   restoreSummary(changes, tr)     「恢復預設清單」的變更清單（文字，畫面由各介面自己組）
 *   chainView(chain, tr, now)       /api/status 的 chain（串接模式）→ 狀態頁顯示用的資料（下游與上游兩種角色）
 *   benchScope(b, tr)               /api/benchmark 的 tiers、probe（評測範圍、惡意網站探測）→ 一行摘要
 *   controlSummary(list, tr)        /api/benchmark 的 protected[]（對照組）→ 一行摘要
 *   regionLabel(u, tr)              上游的地區（region、regionSource、near）→「台灣」「鄰近（註冊地 GB）」「註冊地 GB」「鄰近」
 *   upstreamExtra(u, tr)            上游的 servfail、late（3.5.0 F4）→「SERVFAIL 3、來不及 5」（都沒有回 ''）
 *   clientsView(clients, tr)        /api/status 的 clients（3.7.0）→ 看不看得到個別裝置、裝置清單寫錯的地方
 *   paceView(pace, tr)              /api/status 的 cdn.pace（3.5.0 F12）→ CDN 驗證節流的一句話
 *   prefetchText(p, tr)             /api/status 的 prefetch（enabled、usefulPct、used、unused；3.7.0）→ 一行摘要
 *   warmupView(w, tr)               /api/status 的 warmup（開機預熱；3.7.0）→ { text, slowed: [每台一行] }
 *   cdnStoreText(cdn, tr)           /api/status 的 cdn（dbEntries、dbDiskKB、dbFileKB、dbBudgetKB、cdnDirKB；3.5.0 F8）→ 一行摘要
 *   agoText(t, now, tr)             多久以前（剛剛／5 分鐘前／3 小時前／2 天前；未來的是「…後」）
 *   freshnessView(list, tr, now)    /api/status 的 freshness（3.5.0 E1）→ 資料新鮮度表格的每一列
 *   findingsView(list, tr, now)     /api/status 的 findings（3.5.0 E2）→ 發現清單的每一筆
 *   reachView(cdn, tr)              /api/status 的 cdn（reach、popHealth、popSwitch、popAudit；3.5.0 E3～E7）→ 線路區塊
 *   pathsView(paths, stale, tr)     /api/dashboard 的 paths、stale（3.5.0 E8）→ 兩條路對照
 *   historySeries(h)                /api/dashboard 的 history（3.5.0 E9）→ 畫圖用的點
 *   ispGroupText(ig, tr)            /api/community/status 的 ispGroup（3.5.0 E10）→「你的群組：cht」
 *   dnsProvider(id, tr)             DNS 業者（3.6.0；Dynu 3.6.1）的名稱、註冊步驟、token 欄位標題、能力不足的說明
 *   dnsProviders(tr)                四家業者（下拉選單用）
 *   dnsNameHints(p, names, kind, tr)  記錄名稱 / 憑證網域跟業者對不上時的提示（DuckDNS 要擋下來的標 block）
 *   ddnsView(st, tr, now)           /api/ddns 的 provider、skipped、throttledUntil（3.6.0）→ 狀態區塊顯示用
 *   desecForm(f, tr)                在設定頁註冊 deSEC：表單檢查（email、名稱、驗證碼、同意條款）
 *   desecPausedNote(tr)             deSEC 註冊區塊上方的提醒（2026-09 起暫停新的 dedyn.io 註冊）
 *   desecSignupView(st, tr, now)    /api/ddns/desec/signup 的狀態 → 顯示用（等待中、完成、放棄的原因）
 *   qlogText(d, opt)                /api/querylog（或標記）的回應 → 一鍵複製給 AI 看的純文字（說明、摘要、Tab 分隔明細；3.6.8）
 *   qlogHash(f)                     查詢紀錄的篩選（result、name、client）→ 網址 # 後面的參數（儀表板數字點下去用；3.7.0）
 *   qlogFromHash(hash)              反過來：網址的 # → 篩選條件（不認得的結果丟掉；沒有參數回 null）
 *   fmtPp(x)                        線路與服務觀測（3.8.0）：差幾個百分點 →「＋0.55」「−2.10」「0」（負的照樣寫）
 *   verdictText(s, tr)              /api/linewatch 的 summary（verdict、deltaPp、deltaMinutes、slots）→ { kind, value, note }
 *   format(template, args)          %s / %d 代換
 * 每個函式的輸入與預期輸出在 data/shared/ui-core.tests.json（CI 用 tools/ui-core-test.js 檢查）。
 *
 * 寫法限制：
 *   - ES5 語法（舊瀏覽器、各家路由器韌體的網頁都能直接載入），不是 ES module
 *   - Padavan 的 httpd 會解析 .js 檔裡的模板標記，所以這個檔（以及 data/ 底下所有 .js / .css）
 *     不能出現「小於＋百分比」「百分比＋大於」「小於＋井號」「井號＋大於」這四種兩字元組合，
 *     註解、字串、正規表示式都算（CI 的 tools/check-data-assets.js 會檢查）
 */
(function (root) {
	'use strict';

	function p2(n) { return (n < 10 ? '0' : '') + n; }

	/**
	 * 比例（0～1）→ 百分比文字（3.5.1）。四捨五入不把「不是全部」寫成 100%、「不是 0」寫成 0%：
	 * 0 < x < 1 時最多 99%（小數一位時 99.9%），四捨五入成 0 時寫 <1%（<0.1%）；剛好 0、1 與超出範圍的照實寫。
	 * digits = 小數位數（預設 0）；不是數字回 empty（預設 '-'）。
	 * 共用儀表板（data/dashboard/dashboard.js 的 pct）是同一份規則，tools/ui-core-test.js 用同一組向量檢查
	 */
	function pct(x, digits, empty) {
		if (typeof x !== 'number' || !isFinite(x)) return empty === undefined ? '-' : empty;
		var d = digits > 0 ? digits : 0, s = (x * 100).toFixed(d), step = Math.pow(10, -d);
		if (x > 0 && x < 1) {
			if (+s >= 100) s = (100 - step).toFixed(d);
			else if (+s <= 0) return '<' + step.toFixed(d) + '%';
		}
		return s + '%';
	}

	/**
	 * 日期時間一律用台灣習慣的固定格式，不跟瀏覽器語系（英文瀏覽器原本會顯示 11/12/2026, 10:22:03 AM）：
	 * fmtTime(t) = 2026-11-12 10:22（24 小時制）；mode 'sec' 加秒、'date' 只有日期、'time' = 10:22、'timesec' = 10:22:03。
	 * t 可以是毫秒、毫秒字串或 ISO 字串；空的回 '-'，看不懂的原樣回傳。
	 * tzOffsetMin：指定時區（UTC 往東幾分鐘，台灣 = 480）；不給 = 瀏覽器的本地時區（測試用來固定結果）。
	 * 跟共用儀表板 data/dashboard/dashboard.js 的 KuroshioDashboard.fmtTime 同一份規則。
	 */
	function fmtTime(t, mode, tzOffsetMin) {
		if (t === null || t === undefined || t === '' || t === 0) return '-';
		var d = new Date(typeof t === 'number' || /^\d+$/.test(t) ? Number(t) : t);
		if (isNaN(d)) return String(t);
		var Y, M, D, h, m, s;
		if (typeof tzOffsetMin === 'number') {
			var u = new Date(d.getTime() + tzOffsetMin * 60000);
			Y = u.getUTCFullYear(); M = u.getUTCMonth(); D = u.getUTCDate(); h = u.getUTCHours(); m = u.getUTCMinutes(); s = u.getUTCSeconds();
		} else {
			Y = d.getFullYear(); M = d.getMonth(); D = d.getDate(); h = d.getHours(); m = d.getMinutes(); s = d.getSeconds();
		}
		var date = Y + '-' + p2(M + 1) + '-' + p2(D);
		var hm = p2(h) + ':' + p2(m), sec = ':' + p2(s);
		return mode === 'date' ? date : mode === 'time' ? hm : mode === 'timesec' ? hm + sec : date + ' ' + hm + (mode === 'sec' ? sec : '');
	}

	/** 位元組：1023 B、12 KB（整數）、1.5 MB（一位小數）；null / undefined 回 '-' */
	function fmtBytes(b) {
		if (b === null || b === undefined) return '-';
		if (b < 1024) return b + ' B';
		if (b < 1048576) return (b / 1024).toFixed(0) + ' KB';
		return (b / 1048576).toFixed(1) + ' MB';
	}

	/** 憑證（certinfo：san = "DNS:a.example.com, DNS:*.example.com"）有沒有涵蓋這個網域（含萬用字元），跟後端 certinfo::covers 一樣 */
	function certCovers(info, domain) {
		var d = String(domain || '').replace(/\.$/, '').toLowerCase();
		return String((info && info.san) || '').split(', ').some(function (n) {
			if (n.slice(0, 4) !== 'DNS:') return false;
			n = n.slice(4).toLowerCase();
			if (n === d) return true;
			var i = d.indexOf('.');
			return n.slice(0, 2) === '*.' && i > 0 && d.slice(i + 1) === n.slice(2);
		});
	}

	/** 依序代換 %s / %d（%d 取整數）；%% = 百分比符號本身 */
	function format(template, args) {
		var i = 0;
		args = args || [];
		return String(template).replace(/%([sd%])/g, function (all, k) {
			if (k === '%') return '%';
			var v = args[i++];
			return k === 'd' ? String(parseInt(v, 10)) : String(v);
		});
	}

	/**
	 * 「恢復預設清單」要怎麼改：比對目前的過濾清單與這個版本的預設清單。
	 * cur / defs：{ name, url, category, enabled(布林), protect(布林或 undefined), bypass(布林；'1' 也算),
 *   probe(布林或 undefined；'0'／'1' 也算，3.5.0 F10 惡意網站探測抽樣) }；cur 可以多帶 ref（LuCI 的 UCI 區段 ID）。
	 * 對應方式：先用網址找，找不到再用名稱找（所以只改了網址的預設清單會被改回預設網址）。
	 * 網址不在預設裡的是使用者自己加的：保留、排在預設清單後面（removeOwn = true 時移除）。
	 * 回傳 { result, changes }：
	 *   result：新的清單順序，[{ def（整理過的預設）, raw（傳進來的原始物件）, from（對應到 cur 的第幾個，-1 = 新增）}
	 *           或 { own（整理過的自訂清單）, raw, from }]
	 *   changes：{ add, remove, url, enabled, other, keep, reorder, count }（count = 變更項目數，0 = 不需要變更）
	 */
	function probeOf(v) {
		if (v === true || v === 1 || v === '1') return true;
		if (v === false || v === 0 || v === '0') return false;
		return undefined;
	}
	function restorePlan(curRaw, defsRaw, removeOwn) {
		var norm = function (x) {
			var p = x.protect;
			return { name: String(x.name || ''), url: String(x.url || '').trim(), category: x.category || 'ads', enabled: x.enabled !== false,
				protect: (p === undefined || p === null || p === '') ? undefined : !!p,
				// 繞過防護：只有標成 true 的才帶（沒有標 = undefined，跟 false 一樣；整理過的結果不多一欄）
				bypass: (x.bypass === true || x.bypass === 1 || x.bypass === '1') ? true : undefined,
				// 惡意網站探測抽樣（3.5.0 F10）：沒寫 = 自動（依分類與網址）；明寫才帶
				probe: probeOf(x.probe), ref: x.ref };
		};
		curRaw = curRaw || [];
		defsRaw = defsRaw || [];
		var cur = curRaw.map(norm), defs = defsRaw.map(norm);
		var used = cur.map(function () { return false; }), match = defs.map(function () { return -1; });
		var find = function (test) {
			for (var j = 0; j < cur.length; j++) if (!used[j] && test(cur[j])) { used[j] = true; return j; }
			return -1;
		};
		defs.forEach(function (d, i) { match[i] = find(function (c) { return c.url === d.url; }); });
		defs.forEach(function (d, i) { if (match[i] < 0) match[i] = find(function (c) { return c.name !== '' && c.name === d.name; }); });
		var defUrl = {};
		defs.forEach(function (d) { defUrl[d.url] = true; });
		var ch = { add: [], remove: [], url: [], enabled: [], other: [], keep: [], reorder: false, count: 0 };
		var result = [];
		defs.forEach(function (d, i) {
			var j = match[i];
			result.push({ def: d, raw: defsRaw[i], from: j });
			if (j < 0) { ch.add.push(d); return; }
			var c = cur[j], o = [];
			if (c.url !== d.url) ch.url.push({ name: d.name, from: c.url, to: d.url });
			if (c.enabled !== d.enabled) ch.enabled.push({ name: d.name, from: c.enabled, to: d.enabled });
			if (c.name !== d.name) o.push({ what: 'name', from: c.name, to: d.name });
			if (c.category !== d.category) o.push({ what: 'category', from: c.category, to: d.category });
			if (c.protect !== d.protect) o.push({ what: 'protect', from: c.protect, to: d.protect });
			if (c.bypass !== d.bypass) o.push({ what: 'bypass', from: c.bypass, to: d.bypass });
			if (c.probe !== d.probe) o.push({ what: 'probe', from: c.probe, to: d.probe });
			if (o.length) ch.other.push({ name: d.name, diffs: o });
		});
		cur.forEach(function (c, j) {
			if (used[j]) return;
			var own = !defUrl[c.url];
			if (own && !removeOwn) { result.push({ own: c, raw: curRaw[j], from: j }); ch.keep.push(c); }
			else ch.remove.push({ name: c.name, url: c.url, own: own });
		});
		var order = result.filter(function (r) { return r.from >= 0; }).map(function (r) { return r.from; });
		ch.reorder = order.some(function (v, i) { return i > 0 && v < order[i - 1]; });
		ch.count = ch.add.length + ch.remove.length + ch.url.length + ch.enabled.length + ch.other.length + (ch.reorder ? 1 : 0);
		return { result: result, changes: ch };
	}

	var CAT = { ads: '廣告 / 追蹤', telemetry: '遙測 / 驗證', malware: '惡意 / 詐騙' };

	/**
	 * 「恢復預設清單」確認畫面的變更清單（只有文字，節點由各介面自己組）。
	 * changes：restorePlan 回傳的 changes；tr：翻譯函式（LuCI 傳 _，不給 = 原文）。
	 * 回傳 { empty, blocks }：沒有變更時 empty 是提示文字、blocks 是空陣列；
	 * 有變更時 empty = null，blocks = [{ cls（add / remove / url / enabled / other / reorder / keep）, title, items: [文字] }]，
	 * 沒有項目的區塊不列出。
	 */
	function restoreSummary(ch, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!ch || !ch.count) return { empty: t('目前的訂閱清單已經跟這個版本的預設一樣，不需要變更。'), blocks: [] };
		var onOff = function (v) { return v ? t('啟用') : t('停用'); };
		var prot = function (v) { return v === undefined ? t('自動') : v ? t('保護') : t('不保護'); };
		var cat = function (v) { return CAT[v] ? t(CAT[v]) : v; };
		var yes = function (v) { return v ? t('是') : t('否'); };
		var probe = function (v) { return v === undefined ? t('自動') : v ? t('抽') : t('不抽'); };
		var blocks = [];
		var block = function (cls, title, items) { if (items.length) blocks.push({ cls: cls, title: title, items: items }); };
		var otherText = function (o) {
			return o.name + '：' + o.diffs.map(function (x) {
				if (x.what === 'name') return format(t('名稱「%s」→「%s」'), [x.from, x.to]);
				if (x.what === 'category') return format(t('分類「%s」→「%s」'), [cat(x.from), cat(x.to)]);
				if (x.what === 'bypass') return format(t('繞過防護「%s」→「%s」'), [yes(x.from), yes(x.to)]);
				if (x.what === 'probe') return format(t('探測抽樣「%s」→「%s」'), [probe(x.from), probe(x.to)]);
				return format(t('保護「%s」→「%s」'), [prot(x.from), prot(x.to)]);
			}).join('、');
		};
		block('add', format(t('會新增（%d）'), [ch.add.length]), ch.add.map(function (d) { return d.name + '（' + onOff(d.enabled) + '）'; }));
		block('remove', format(t('會移除（%d）'), [ch.remove.length]), ch.remove.map(function (d) { return (d.name || d.url) + (d.own ? t('（自己加的）') : t('（重複的預設清單）')); }));
		block('url', format(t('網址改回預設（%d）'), [ch.url.length]), ch.url.map(function (d) { return d.name + '：' + d.from + ' → ' + d.to; }));
		block('enabled', format(t('啟用狀態改回預設（%d）'), [ch.enabled.length]), ch.enabled.map(function (d) { return d.name + '：' + onOff(d.from) + ' → ' + onOff(d.to); }));
		block('other', format(t('名稱 / 分類 / 保護 / 繞過防護 / 探測抽樣改回預設（%d）'), [ch.other.length]), ch.other.map(otherText));
		if (ch.reorder) block('reorder', t('順序'), [t('改回預設的順序（自己加的清單排在預設清單後面）')]);
		block('keep', format(t('保留你自己加的清單（%d，排在預設清單後面）'), [ch.keep.length]), ch.keep.map(function (d) { return d.name || d.url; }));
		return { empty: null, blocks: blocks };
	}

	// ---------------------------------------------------------------- 串接模式（3.4.0）
	var CHAIN_JOB = { 'dns-benchmark': 'DNS 評測', 'cdn-pool': '台灣節點池', 'cdn-scan': 'CDN 網段分類', 'cdn-ranges': 'CDN IP 範圍' };
	var CHAIN_KIND = { upstreams: '上游評測結果', 'cdn-pools': 'CDN 節點池', 'cdn-v6': 'CDN IPv6 節點', 'cdn-ranges': 'CDN 官方範圍', 'filter-copy': '過濾清單副本' };
	var CHAIN_ERR = {
		'no-room': '這台留不下副本', 'not-subscribed': '這台沒有訂閱這份清單', 'newer-format': '格式比這台新', 'hash-mismatch': '內容跟清單對不上',
		'too-large': '太大', 'memory': '記憶體不夠，這次沒有同步', 'no-share': '上游還沒有共用結果', 'no-response': '上游沒有回應', 'no-tcp': '上游不能用 TCP 傳'
	};
	/** 下游角色的原因（state = released）：這幾種是「上游的情況」，不是異常，用一般樣式 */
	var CHAIN_CALM = { 'not-allowed': 1, 'upstream-too-old': 1, 'unsupported': 1, 'gone': 1 };
	var DAY_MS = 86400000;

	/**
	 * /api/status 的 chain（規格 10 的 1.10、3.7、4.5）→ 狀態頁顯示用的資料。不判斷狀態轉移、不拼狀態句子：
	 * 主要的句子直接用 API 給的 text、serving.text、serving.note，這裡只把其他欄位整理成「標籤：值」。
	 * tr：翻譯函式（LuCI 傳 _，不給 = 原文）；now：現在的毫秒（判斷公鑰是不是 24 小時內換過；不給 = Date.now()）。
	 * 回傳 { down, up }，兩個一定都有（狀態頁兩個區塊都要顯示）：
	 *   down：{ badge: { text, kind（ok / warn / off）}, text, warn（true = text 用提醒樣式）, rows: [{ label, value }],
	 *           objects: [{ name, at, imported, state, ok }]（共用結果）, skipped: [工作名稱] 或 null（沒有串接時），
	 *           pending: { fingerprint, previous, at }（上游的金鑰換了、等確認；3.5.3，沒有時不帶這個欄位） }
	 *   up：  { badge, text, warn, note, rows, downstreams: [{ fingerprint, address, version, firstSeen, lastSeen, nat }] }
	 */
	function chainView(c, tr, now) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (typeof now !== 'number') now = Date.now();
		c = c || {};
		var row = function (rows, label, value) { if (value !== null && value !== undefined && value !== '') rows.push({ label: t(label), value: String(value) }); };
		var errText = function (e) { return CHAIN_ERR[e] ? t(CHAIN_ERR[e]) + '（' + e + '）' : String(e); };

		// 下游角色：這台向上游黑潮拿資料
		var down = { badge: null, text: c.text || t('沒有串接的資料'), warn: false, rows: [], objects: [], skipped: null };
		var keyChanged = !!(c.upstream && c.upstream.keyChangedAt && now - c.upstream.keyChangedAt < DAY_MS);
		if (c.enabled === false) down.badge = { text: t('已關閉'), kind: 'off' };
		else if (c.state === 'chained') down.badge = c.backupActive ? { text: t('串接中（暫時用自己的上游）'), kind: 'warn' } : { text: t('串接中'), kind: 'ok' };
		else if (c.state === 'detected' || c.state === 'verifying') down.badge = { text: t('驗證中'), kind: 'warn' };
		else if (c.state === 'released' && c.reason === 'key-unconfirmed') down.badge = { text: t('金鑰換了，等你確認'), kind: 'warn' };
		else if (c.state === 'released') down.badge = { text: t('沒有串接'), kind: CHAIN_CALM[c.reason] ? 'off' : 'warn' };
		else down.badge = { text: t('沒有偵測到'), kind: 'off' };
		// 「會重複使用網路」（上游不提供、自己的 chain 關著）與異常都用提醒樣式，整句照 API 原樣顯示
		down.warn = down.badge.kind === 'warn' || keyChanged || /重複/.test(down.text);
		var u = c.upstream;
		if (u) {
			row(down.rows, '上游位址', u.address ? u.address + (u.via === 'intercept' ? t('（經攔截）') : '') + (u.proto ? ' · ' + String(u.proto).toUpperCase() : '') : null);
			row(down.rows, '上游版本', u.version ? t('黑潮') + ' ' + u.version : null);
			row(down.rows, '上游指紋', u.fingerprint);
			if (keyChanged) row(down.rows, '換過的舊指紋', (u.previousFingerprint || '?') + format(t('（%s 換過）'), [fmtTime(u.keyChangedAt)]));
			if (c.state === 'chained') {
				row(down.rows, '串接層數', format(t('%d 層（上限 4 層）'), [u.depth || 2]));
				if (u.viaNat) row(down.rows, '經 NAT', t('是：上游看到的是另一台 NAT 的位址'));
				row(down.rows, '串接開始', u.since ? fmtTime(u.since) : null);
				row(down.rows, '上游最後確認（心跳）', u.lastOkAt ? fmtTime(u.lastOkAt, 'sec') : null);
			}
			if (u.failures) row(down.rows, '連續失敗', format(t('%d 次'), [u.failures]));
			var r = u.registered;
			if (r) row(down.rows, '向上游登記', r.ok ? format(t('已登記 %d 個主機名稱，到期 %s'), [r.names || 0, fmtTime(r.expiresAt)])
				: t('登記失敗') + (r.error ? '：' + r.error : ''));
			// 經攔截綁定、沒設 chainPin（3.5.3）：建議鎖定指紋或改成直連
			if (u.hint) row(down.rows, '提醒', t(String(u.hint)));
		}
		// 上游黑潮的金鑰換了、等確認（3.5.3）：pending = { fingerprint, previous, at }，狀態頁顯示「接受新的金鑰」按鈕
		var pk = c.pendingKey;
		if (pk && pk.fingerprint) {
			down.pending = { fingerprint: String(pk.fingerprint), previous: pk.previousFingerprint ? String(pk.previousFingerprint) : '?', at: fmtTime(pk.at) };
			down.warn = true;
			row(down.rows, '等待確認的新指紋', down.pending.fingerprint + format(t('（%s 出現；之前的 %s）'), [down.pending.at, down.pending.previous]));
		}
		if (c.backupActive) row(down.rows, '目前的上游', t('暫時用自己的加密上游'));
		if (c.retryAt) row(down.rows, '下次重試', fmtTime(c.retryAt, 'sec'));
		var sh = c.shared;
		if (sh) {
			row(down.rows, '共用結果上次同步', sh.lastSyncAt ? fmtTime(sh.lastSyncAt) + (sh.error ? ' · ' + errText(sh.error) : '') : (sh.error ? errText(sh.error) : t('還沒同步')));
			row(down.rows, '共用結果下次同步', sh.nextSyncAt ? fmtTime(sh.nextSyncAt) : null);
			down.objects = (sh.objects || []).map(function (o) {
				return {
					name: (CHAIN_KIND[o.kind] ? t(CHAIN_KIND[o.kind]) : o.kind) + (o.name ? ' ' + o.name : ''),
					at: fmtTime(o.at), imported: fmtTime(o.importedAt),
					state: o.error ? t('沒有匯入') + '：' + errText(o.error) : o.fresh ? t('新鮮') : t('過期（照排程自己做）'),
					ok: !!o.fresh && !o.error
				};
			});
			down.skipped = (sh.skippedJobs || []).map(function (j) { return CHAIN_JOB[j] ? t(CHAIN_JOB[j]) : j; });
		}

		// 上游角色：這台提供資料給下游黑潮
		var s = c.serving;
		var up = { badge: { text: t('沒有資料'), kind: 'off' }, text: t('還沒有上游角色的資料（服務啟動中）'), warn: false, note: null, rows: [], downstreams: [] };
		if (s) {
			var ds = s.downstreams || [];
			up.text = s.text || '';
			up.note = s.allowDownstream ? (s.note || null) : null;
			up.warn = !s.allowDownstream;
			up.badge = s.allowDownstream ? { text: ds.length ? format(t('提供中（%d 台）'), [ds.length]) : t('提供中'), kind: 'ok' } : { text: t('不提供'), kind: 'off' };
			// 節點金鑰第一次需要時才建立（有下游來問、或社群用到）：還沒有時指紋是 null
			row(up.rows, '這台的指紋', s.fingerprint || t('還沒有節點金鑰（第一次需要時才建立）'));
			row(up.rows, '節點 ID', s.nodeId);
			var sc = s.share;
			if (s.allowDownstream && sc) {
				row(up.rows, '共用結果', sc.ready ? format(t('已準備好（快取 %s）'), [fmtBytes(sc.cacheBytes || 0)]) : t('還沒準備好（這台還沒有評測結果或節點池）'));
				if (sc.requests) row(up.rows, '下游拿過', format(t('%d 次'), [sc.requests]) + (sc.lastAt ? format(t('，最近 %s'), [fmtTime(sc.lastAt)]) : ''));
			}
			var pr = s.probes;
			if (pr && (pr.count24h || !s.allowDownstream)) row(up.rows, '24 小時內來問過的下游', format(t('%d 次'), [pr.count24h || 0]) + (pr.lastAt ? format(t('，最近 %s'), [fmtTime(pr.lastAt)]) : ''));
			var rf = s.refused || {};
			var refused = [];
			if (rf.rate) refused.push(format(t('太頻繁 %d'), [rf.rate]));
			if (rf.notPrivate) refused.push(format(t('不是區網來源 %d'), [rf.notPrivate]));
			if (rf.notAllowed) refused.push(format(t('沒有開放 %d'), [rf.notAllowed]));
			row(up.rows, '拒絕的串接查詢', refused.join('、'));
			up.downstreams = ds.map(function (d) {
				return { fingerprint: d.fingerprint || '-', address: d.address || '-', version: d.version || '-',
					firstSeen: fmtTime(d.firstSeen), lastSeen: fmtTime(d.lastSeen), nat: d.viaNat ? t('經 NAT') : '' };
			});
		}
		return { down: down, up: up };
	}

	/**
	 * 每日評測的對照組（/api/benchmark 的 protected[]，3.5.0）→ 一行摘要：
	 * 「對照組 44 台：判出 30、沒判出 2、沒測到 12；回歸 0」。沒有對照組（空的、舊版沒有這個欄位）回 null。
	 * result：detected（判出過濾）、passed（沒判出）、untested（沒測到）；regress = true 是以前判得出、今天沒判出
	 */
	function controlSummary(list, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!list || !list.length) return null;
		var n = { detected: 0, passed: 0, untested: 0 }, reg = 0;
		list.forEach(function (c) {
			if (c && n.hasOwnProperty(c.result)) n[c.result]++;
			if (c && c.regress === true) reg++;
		});
		return format(t('對照組 %d 台：判出 %d、沒判出 %d、沒測到 %d；回歸 %d'), [list.length, n.detected, n.passed, n.untested, reg]);
	}

	/**
	 * 每日評測測了哪些（/api/benchmark 的 tiers、probe，3.5.0）→ 一行摘要；舊版沒有 tiers 回 null。
	 *   tiers.mode = 'a'：只測 A 級為主——tiers.onlyA 是 true＝設定 a（只用 A 級，B 級不測、不選；
	 *     tiers.promotedSkipped 是其中依歷史升上來的、今天不測的，promoted／trial 是 0。舊版這時把同一批寫在 trial，不拿來顯示）；
	 *     不是（或舊版沒有）＝小機器的 auto（減量，A 級加少數 B 級）；'ab'：全部都測
	 *   probe.malware.state：ok（有判斷）、invalid／fuse／no-reference（今天失效，沒拿來判斷）、
	 *     no-source（3.5.0 F10：probe.txt 沒有、也抽不到）、off／empty（沒有跑，不顯示）
	 *   probe.malware.source（3.5.0 F10）：{ manual, sampled, alive, lists }，有判斷時加在後面；舊版沒有就不加
	 */
	function benchScope(b, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		var ti = b && b.tiers;
		if (!ti || !ti.mode) return null;
		var n = function (v) { return typeof v === 'number' ? v : 0; };
		var out = ti.mode === 'a' && ti.onlyA
			? (n(ti.promotedSkipped)
				? format(t('評測範圍：只用 A 級（A 級 %d；B 級 %d 個不測、不選，含依歷史升上來的 %d 個）'), [n(ti.a), n(ti.skippedB), n(ti.promotedSkipped)])
				: format(t('評測範圍：只用 A 級（A 級 %d；B 級 %d 個不測、不選）'), [n(ti.a), n(ti.skippedB)]))
			: ti.mode === 'a'
			? format(t('評測範圍：只測 A 級（A 級 %d、依歷史拉上來的 B 級 %d、沿用 %d、補位 %d、探索 %d；其餘 B 級 %d 個今天不測）'),
				[n(ti.a), n(ti.promoted) + n(ti.trial), n(ti.incumbent), n(ti.fill), n(ti.explore), n(ti.skippedB)])
			: t('評測範圍：全部都測');
		var m = b.probe && b.probe.malware;
		var src = m && m.source;
		if (m && m.state === 'ok') {
			out += format(t('；惡意網站探測：%d 台有擋（不選）'), [n(m.blockedBy)]);
			if (src && typeof src === 'object' && (n(src.manual) || n(src.sampled)))
				out += format(t('（探測網域：probe.txt %d 個、從 %d 份清單抽樣 %d 個裡 %d 個還解析得到）'), [n(src.manual), n(src.lists), n(src.sampled), n(src.alive)]);
		} else if (m && (m.state === 'invalid' || m.state === 'fuse' || m.state === 'no-reference')) out += t('；惡意網站探測今天失效，沒有拿來判斷');
		else if (m && m.state === 'no-source') out += t('；惡意網站探測今天沒有探測網域（probe.txt 沒有、也沒有抽到），沒有判斷');
		return out;
	}

	/**
	 * 上游的地區（/api/upstreams、/api/status 的 upstreams[]，或 upstreams.json 的 selected[]；3.5.0）→ 顯示文字。
	 * 評測用 ip-api 查到的國別是 IP 的「註冊地」，任播的公共 DNS 在東京的節點也會標成 GB、AU，所以不寫成實際位置：
	 *   regionSource = 'tw-net'（位址在台灣網段）：「台灣」
	 *   註冊地、near：「鄰近（註冊地 GB）」；註冊地、不 near：「註冊地 GB」
	 *   沒有國別：near 是「鄰近」，否則 ''（不顯示）
	 * 沒有 regionSource（舊版）一律當註冊地。跟 data/dashboard/dashboard.js 的 KuroshioDashboard.regionLabel 同一份規則
	 */
	function regionLabel(u, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!u) return '';
		var region = u.region ? String(u.region) : '', near = u.near === true;
		if (region && u.regionSource === 'tw-net') return t('台灣');
		if (region) return format(t(near ? '鄰近（註冊地 %s）' : '註冊地 %s'), [region]);
		return near ? t('鄰近') : '';
	}

	/**
	 * 上游的 SERVFAIL 與來不及回答的次數（/api/status、/api/upstreams 的 upstreams[]：servfail、late；3.5.0 F4）→
	 * 「SERVFAIL 3、來不及 5」，放在成功率旁邊。成功率照舊用 ok ÷ (ok + fail)。都是 0 或舊版沒有這兩欄時回 ''。
	 *   servfail：這台正常回應了 SERVFAIL 的次數（多台都 SERVFAIL＝網域壞掉，不算任何一台失敗）
	 *   late：別的上游先答完、這台還沒回來就被取消的次數（連續 8 次而且沒成功過才算 1 次失敗）
	 */
	function upstreamExtra(u, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!u) return '';
		var out = [];
		if (typeof u.servfail === 'number' && u.servfail > 0) out.push(format(t('SERVFAIL %d'), [u.servfail]));
		if (typeof u.late === 'number' && u.late > 0) out.push(format(t('來不及 %d'), [u.late]));
		return out.join('、');
	}

	/**
	 * /api/status 的 clients（3.7.0）→ { text（給裝置清單頁）, warn, status（狀態頁要不要也寫）, problems, mac（這個系統不能用 MAC 時的說明，否則空白）}；舊版 null。
	 * 狀態頁：確定看不到才寫；「可能看不到」（來源全部是這台自己，只有一台在用也會這樣）要有設定裝置清單才寫，免得誤報
	 */
	function clientsView(c, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		var v = c && c.visibility;
		if (!v || typeof v.state !== 'string') return null;
		var some = c.configured > 0, hidden = v.state === 'hidden';
		return {
			text: v.text ? t(v.text) : v.state === 'unknown' ? t('查詢還太少，還看不出能不能分辨個別裝置。') : t('看得到個別裝置的位址。'),
			warn: some && hidden,
			status: hidden || (some && v.state === 'maybe'),
			problems: [].concat(c.problems || []),
			mac: c.mac && c.mac.supported === false ? t('這個系統還不支援用 MAC 認裝置，請填 IP 或網段。') : ''
		};
	}

	/**
	 * /api/status 的 cdn.pace（3.5.0 F12：新網域很多時的 CDN 驗證節流）→ { text, warn（減量中）} 或 null（舊版、CDN 關、空物件）。
	 * pace：{ enabled（cdn.verifyPacing）, lite（cdn.lite）, perMin（目前的速率；關掉而且不是小機器是 null）, maxPerMin, minPerMin,
	 *         paced（減量中；小機器永遠是 true）, usedLastMin, usedThisMin, cpuPct（null＝沒交或量不到）, waited（只問過一次所以沒排）,
	 *         capped（名額用完沒排）, since（進入減量中的時間，毫秒；不在減量中是 null）}
	 * 小機器（lite）永遠在減量，那是它的常態，不用提醒樣式
	 */
	function paceView(p, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!p || typeof p !== 'object' || typeof p.enabled !== 'boolean') return null;
		if (!p.enabled) {
			return { text: p.lite === true && typeof p.perMin === 'number'
				? format(t('CDN 驗證節流已關閉（小機器照舊：只驗證問過 2 次以上的網域，每分鐘最多 %d 個）'), [p.perMin])
				: t('CDN 驗證節流已關閉（只有小機器有每分鐘上限）'), warn: false };
		}
		var num = function (v) { return typeof v === 'number' ? v : 0; };
		var lite = p.lite === true;
		var rate = format(t('每分鐘最多 %d 個（這台的上限 %d）'), [num(p.perMin), num(p.maxPerMin)]);
		var text = lite
			? format(t('CDN 驗證：小機器減量模式，只驗證問過 2 次以上的網域，%s'), [rate])
			: p.paced
			? format(t('CDN 驗證減量中：新網域很多（或 CPU 很忙），先只驗證問過 2 次以上的網域，%s；還沒驗證的照常回原本的答案'), [rate])
			: format(t('CDN 驗證：正常速度，%s'), [rate]);
		var more = [];
		if (typeof p.usedLastMin === 'number') more.push(format(t('最近一分鐘 %d 個'), [p.usedLastMin]));
		if (typeof p.cpuPct === 'number') more.push(format(t('CPU %d%%'), [p.cpuPct]));
		if (num(p.waited)) more.push(format(t('只問過一次先不驗證 %d 次'), [p.waited]));
		if (num(p.capped)) more.push(format(t('名額用完沒排 %d 次'), [p.capped]));
		if (p.paced && !lite && msOf(p.since)) more.push(format(t('從 %s 起'), [fmtTime(msOf(p.since))]));
		if (more.length) text += '（' + more.join('、') + '）';
		return { text: text, warn: !!p.paced && !lite };
	}

	/**
	 * /api/status 的 cdn（3.5.0 F8）→ CDN 網域資料的一行摘要；沒有 dbEntries（CDN 關、舊版）回 null。
	 *   dbDiskKB：網域分片實際佔用的區塊（磁碟預算比的是這個）；dbFileKB：檔案長度合計（3.4.x 的量法）；
	 *   dbBudgetKB：磁碟預算（null＝不限）；cdnDirKB：整個 cdn/ 目錄實際佔用（含節點池等，只顯示、不算進預算）
	 */
	function cdnStoreText(cdn, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!cdn || typeof cdn.dbEntries !== 'number') return null;
		var kb = function (v) { return fmtBytes(v * 1024); };
		var out = [format(t('CDN 網域資料 %d 筆'), [cdn.dbEntries])];
		if (typeof cdn.dbDiskKB === 'number') {
			out.push(format(t('磁碟佔用 %s'), [kb(cdn.dbDiskKB)]) +
				(typeof cdn.dbFileKB === 'number' && cdn.dbFileKB !== cdn.dbDiskKB ? format(t('（檔案長度合計 %s）'), [kb(cdn.dbFileKB)]) : ''));
		}
		if (typeof cdn.dbBudgetKB === 'number') out.push(format(t('預算 %s'), [kb(cdn.dbBudgetKB)]));
		if (typeof cdn.cdnDirKB === 'number') out.push(format(t('cdn 目錄合計 %s（含節點池等，不算進預算）'), [kb(cdn.cdnDirKB)]));
		return out.join(' · ');
	}

	/** 預取有沒有用（3.7.0）：關掉時說一聲；還沒有資料時回 null；舊版核心沒有這個欄位也回 null */
	function prefetchText(p, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!p || typeof p !== 'object') return null;
		if (p.enabled === false) return t('預取已關閉');
		if (typeof p.usefulPct !== 'number') return null;
		return format(t('預取後有用到 %s%（%d／%d）'), [p.usefulPct, p.used, p.used + p.unused]);
	}

	/** 開機預熱的進度（3.7.0）；沒有預熱（關掉、沒有名單）或舊版核心回 null */
	function warmupView(w, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!w || typeof w !== 'object' || !w.state || w.state === 'off') return null;
		var WHY = { timeout: t('沒有回應變多'), refused: t('拒絕回答變多'), slow: t('回應變慢') };
		var STOP = { memory: t('記憶體不足'), noAnswer: t('上游都沒有回應'), timeLimit: t('超過時間上限'), reload: t('重新載入') };
		var n = format(t('%d／%d 個'), [w.done || 0, w.total || 0]), text;
		if (w.state === 'skipped') text = t('沿用上一輪的快取，不用預熱');
		else if (w.state === 'waiting') text = w.startsInSec ? format(t('%d 秒後開始，共 %d 個'), [w.startsInSec, w.total || 0]) : format(t('等網路檢查完成就開始，共 %d 個'), [w.total || 0]);
		else if (w.state === 'running') text = format(t('進行中 %s，目前每秒 %s 個（上限 %d）'), [n, w.perSec || 0, w.maxPerSec || 0]);
		else if (w.state === 'stopped') text = format(t('提早停手 %s：%s'), [n, STOP[w.why] || w.why || '-']);
		else text = format(t('完成 %s'), [n]);
		if (w.failed) text += format(t('，失敗 %d 個'), [w.failed]);
		var slowed = (Array.isArray(w.slowed) ? w.slowed : []).map(function (u) {
			return u.id + '：' + (WHY[u.why] || '-') + format(t('，放慢過 %d 次'), [u.times || 0]) +
				(u.restSec ? format(t('，休息中（剩 %d 秒）'), [u.restSec]) : format(t('，現在每秒最多 %s 筆'), [u.perSec || 0]));
		});
		return { text: text, slowed: slowed };
	}

	// ---------------------------------------------------------------- 觀測（3.5.0 E 組）
	var HOUR_MS = 3600000, MIN_MS = 60000;

	/** 多久以前：不到 1 分鐘「剛剛」、「5 分鐘前」「3 小時前」「2 天前」；未來的時間是「…後」；空的回 '-' */
	function agoText(t, now, tr) {
		var tt = typeof tr === 'function' ? tr : function (s) { return s; };
		if (t === null || t === undefined || t === '' || t === 0) return '-';
		if (typeof now !== 'number') now = Date.now();
		var d = now - Number(t);
		if (isNaN(d)) return '-';
		var fut = d < 0;
		d = Math.abs(d);
		if (d < MIN_MS) return fut ? tt('馬上') : tt('剛剛');
		if (d < HOUR_MS) return format(tt(fut ? '%d 分鐘後' : '%d 分鐘前'), [Math.round(d / MIN_MS)]);
		if (d < DAY_MS) return format(tt(fut ? '%d 小時後' : '%d 小時前'), [Math.round(d / HOUR_MS)]);
		return format(tt(fut ? '%d 天後' : '%d 天前'), [Math.round(d / DAY_MS)]);
	}

	/**
	 * /api/status 的 freshness（3.5.0 E1）→ 資料新鮮度表格：
	 * [{ key, label, last（多久以前）, lastAt（日期時間）, state, kind（ok / warn / err / off）, next }]。
	 * state：由上游提供／失敗中（連續 N 次）／過期／還沒成功過／正常。舊版核心沒有這個欄位回 []
	 */
	function freshnessView(list, tr, now) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!list || !list.length) return [];
		return list.map(function (x) {
			var state, kind;
			var fails = Math.max(1, x.fails || 0);
			if (x.failing) { state = format(t('失敗中（連續 %d 次）'), [fails]); kind = fails >= 3 ? 'err' : 'warn'; }
			else if (x.source === 'chain') { state = x.stale ? t('由上游提供（過期）') : t('由上游提供'); kind = x.stale ? 'warn' : 'ok'; }
			else if (x.stale) { state = t('過期'); kind = 'warn'; }
			else if (x.pending) { state = t('還沒成功過'); kind = 'off'; }
			else { state = t('正常'); kind = 'ok'; }
			if (x.failingItems) state += format(t('（%d 項失敗）'), [x.failingItems]);
			return {
				key: x.key, label: x.label ? t(x.label) : x.key,
				last: x.lastOkAt ? agoText(x.lastOkAt, now, t) : t('還沒成功過'), lastAt: fmtTime(x.lastOkAt),
				state: state, kind: kind, next: fmtTime(x.nextAt), note: x.note || ''
			};
		});
	}

	/**
	 * /api/status 的 findings（3.5.0 E2）→ [{ key, sev（warn / info）, text, meta（「3 次，最近 5 分鐘前」）, dim（不 active，淡色）}]。
	 * 順序照 API（warn 在前、新的在前）；不認得的 key 照 text 顯示。舊版核心沒有這個欄位回 []
	 */
	function findingsView(list, tr, now) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!list || !list.length) return [];
		return list.map(function (x) {
			return {
				key: x.key, sev: x.sev === 'warn' ? 'warn' : 'info', text: x.text || x.key,
				meta: format(t('%d 次，最近 %s'), [x.count || 1, agoText(x.lastAt, now, t)]),
				dim: x.active === false
			};
		});
	}

	var SWITCH_REASON = {
		'single-pop': '這條線只到得了一個機房，不做機房切換',
		'nearest-provider': '最近節點型的 CDN 由自己的機房選擇處理，不做機房切換',
		'chained': '串接中：節點由上游黑潮處理，不做機房切換',
		'chain-pop-unreliable': '上游給的機房跟這台量到的常常不一樣，暫時不做機房切換',
		'memory': '記憶體偏低，暫時不做機房切換',
		'disabled': '機房切換已關閉（只彙總）',
		'ok': '到得了兩個以上的機房：某個機房持續變差時，會暫時把它的節點排到後面'
	};
	var FAMILY = { v4: 'IPv4', v6: 'IPv6' };
	/** 秒或毫秒都接受（小於 10^11 當成秒） */
	var msOf = function (v) { return typeof v === 'number' && v > 0 ? (v < 1e11 ? v * 1000 : v) : null; };

	/**
	 * /api/status 的 cdn（3.5.0 E3～E7：reach、popHealth、popSwitch、popAudit、slowerFuseUntil）→ 線路區塊。
	 * 沒有 reach（CDN 關、舊版核心、還沒算）回 null。回傳：
	 *   { lines: [一句話（IPv4、IPv6）], note（WAN 變動後還沒重新確認）, unconfirmed, pops: [{ family, pop, city, nodes, prefixes, providers, ms }],
	 *     nearby: [{ provider, pop, prefixes }], health: { text, rows: [{ provider, family, pop, nodes, bad, failRate, ms, held }] }, audit, fuse }
	 */
	function reachView(cdn, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		var r = cdn && cdn.reach;
		if (!r || typeof r !== 'object' || (!r.v4 && !r.v6)) return null;
		var lines = [], pops = [];
		['v4', 'v6'].forEach(function (f) {
			var x = r[f];
			if (!x) return;
			if (x.text) lines.push(x.text);
			(x.pops || []).forEach(function (p) {
				pops.push({ family: FAMILY[f], pop: p.pop || '-', city: p.city || '', nodes: p.nodes || 0, prefixes: p.prefixes || 0,
					providers: p.providers || 0, ms: typeof p.medianMs === 'number' ? p.medianMs + ' ms' : '-' });
			});
		});
		var ps = cdn.popSwitch, ph = cdn.popHealth || [];
		var health = {
			text: ps ? (SWITCH_REASON[ps.reason] ? t(SWITCH_REASON[ps.reason]) : String(ps.reason || '')) +
				(ps.switches24h ? format(t('（24 小時內切換 %d 次）'), [ps.switches24h]) : '') : null,
			rows: ph.map(function (h) {
				var until = msOf(h.heldUntil);
				return { provider: h.provider || '-', family: h.family === 6 ? 'IPv6' : 'IPv4', pop: h.pop || '-', nodes: h.nodes || 0, bad: h.bad || 0,
					failRate: pct(h.failRate),
					ms: typeof h.medianMs === 'number' ? h.medianMs + ' ms' : '-',
					held: h.held ? (until ? format(t('暫時排到後面，到 %s'), [fmtTime(until)]) : t('暫時排到後面')) : '' };
			})
		};
		var a = cdn.popAudit;
		var audit = a && a.enabled !== false && (a.confirmed || a.mismatch || a.pending)
			? format(t('上游給的節點：已確認機房 %d、量到不一樣 %d、還沒確認 %d'), [a.confirmed || 0, a.mismatch || 0, a.pending || 0]) +
				// 3.5.0 F7：前幾名（解除串接後馬上會回給裝置的）裡還沒確認的
				(typeof a.pendingServed === 'number' ? format(t('（前幾名還沒確認 %d）'), [a.pendingServed]) : '') : null;
		var fuseAt = msOf(cdn.slowerFuseUntil);
		return {
			lines: lines,
			note: r.stale ? t('還沒重新確認（WAN 剛變動、或串接中節點由上游處理；下一輪健檢會更新）') : null,
			unconfirmed: r.unconfirmed ? format(t('另有 %d 個上游給的節點還沒在這台確認機房'), [r.unconfirmed]) : null,
			pops: pops,
			nearby: (r.nearby || []).map(function (n) { return { provider: n.provider || '-', pop: n.pop || '-', prefixes: n.prefixes || 0 }; }),
			health: health,
			audit: audit,
			fuse: fuseAt ? format(t('太多網站都量到台灣節點比原本慢（可能是量測問題）：%s 前照常換台灣節點'), [fmtTime(fuseAt)]) : null
		};
	}

	var pctText = function (x) { return pct(x, 1); };
	var msText = function (x) { return typeof x === 'number' ? x + ' ms' : '-'; };

	/**
	 * /api/dashboard 的 paths、stale（3.5.0 E8）→ 兩條路對照：
	 * { summary, rows: [{ label, orig, tw }], stale: { text, warn（最近 15 分鐘或 1 小時超過 5%）} }。沒有 paths（公開頁、舊版）回 null
	 */
	function pathsView(p, stale, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!p || !p.orig || !p.tw) return null;
		var o = p.orig, w = p.tw;
		var saved = typeof p.medianSavedMs === 'number' ? p.medianSavedMs : null;
		var out = {
			summary: format(t('%d 個網站，兩邊都量到延遲的 %d 個：台灣比較快 %d、比較慢 %d'), [p.sites || 0, p.both || 0, p.twFaster || 0, p.twSlower || 0]) +
				(saved !== null ? format(t('；中位數%s'), [saved >= 0 ? format(t('省下 %s'), [msText(saved)]) : format(t('多 %s'), [msText(-saved)])]) : ''),
			rows: [
				{ label: t('成功'), orig: String(o.ok || 0), tw: String(w.ok || 0) },
				{ label: t('失敗'), orig: String(o.fail || 0), tw: String(w.fail || 0) },
				{ label: t('延遲中位數'), orig: msText(o.medianMs), tw: msText(w.medianMs) },
				{ label: t('原本在國外'), orig: String(o.abroad || 0), tw: '-' },
				{ label: t('比原本慢、暫時用原本的答案'), orig: '-', tw: String(w.slower || 0) }
			],
			stale: null
		};
		if (stale && typeof stale.rateToday === 'number') {
			out.stale = {
				text: format(t('過期快取的回答：今天 %s、最近 15 分鐘 %s、最近 1 小時 %s'), [pctText(stale.rateToday), pctText(stale.rate15m), pctText(stale.rate1h)]),
				warn: (stale.rate15m || 0) > 0.05 || (stale.rate1h || 0) > 0.05
			};
		}
		return out;
	}

	/**
	 * /api/dashboard 的 history（3.5.0 E9，欄位分開的陣列）→ 畫圖用的點：
	 * [{ t（毫秒）, q, blocked, servfail, stale, miss, p50, p95, tw（換成台灣的比例，0～100）}]；p50／p95 是 null（沒有問上游）的給 0。
	 * 沒有歷史回 []
	 */
	function historySeries(h) {
		if (!h || !h.n || !h.q) return [];
		var step = (h.stepSec || 300) * 1000, from = (h.from || 0) * 1000, out = [];
		var at = function (k, i) { var a = h[k]; return a && typeof a[i] === 'number' ? a[i] : 0; };
		for (var i = 0; i < h.n; i++) {
			var ab = at('abroad', i);
			out.push({ t: from + i * step, q: at('q', i), blocked: at('blocked', i), servfail: at('servfail', i), stale: at('stale', i), miss: at('miss', i),
				p50: at('p50', i), p95: at('p95', i), tw: ab ? Math.round(at('tw', i) * 1000 / ab) / 10 : 0 });
		}
		return out;
	}

	/** /api/community/status 的 ispGroup（3.5.0 E10）→「你的群組：cht（同群組的好友 2 位）」；沒開分享回 null */
	function ispGroupText(ig, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!ig || !ig.share) return null;
		if (!ig.mine) return t('你的群組：偵測不到（不帶給好友）');
		return format(t('你的群組：%s'), [ig.mine]) + (ig.sameGroupFriends ? format(t('（同群組的好友 %d 位）'), [ig.sameGroupFriends]) : '');
	}

	/*
	 * DNS 業者（3.6.0 P4，規格 12 第 2.2、5.2 節）：DDNS 與憑證 DNS 驗證用的業者。三個介面（Windows 設定頁、LuCI、
	 * 第三方韌體）的業者名稱、註冊步驟、token 欄位標題、能力不足的說明都從這裡拿，業者相關的文字只放這一個地方。
	 * caps 跟核心 dnsprov::Caps 一樣（/api/ddns 的 caps）；文字要跟核心 ddns.rs 的 skipped 說明意思一致。
	 */
	// 順序：Cloudflare（自己的網域，沒寫業者的舊設定就是它），免費子網域 DuckDNS 排第一、Dynu 第二
	// （deSEC 2026-09 起暫停新的 dedyn.io 註冊，3.6.1）
	var DNS_IDS = ['cloudflare', 'duckdns', 'dynu', 'desec'];
	var DNS_INFO = {
		cloudflare: {
			label: 'Cloudflare', option: 'Cloudflare（自己的網域）', tokenLabel: 'Cloudflare API Token', zone: null,
			site: 'https://dash.cloudflare.com/profile/api-tokens', siteText: 'Cloudflare 後台的 API 權杖',
			caps: { multiIp: true, httpsRecord: true, txt: true, ownerMark: true, proxied: true, readBack: true },
			steps: ['網域交給 Cloudflare 代管（NS 指到 Cloudflare）', '到 Cloudflare 後台「我的設定檔 → API 權杖」建立權杖，權限：區域 → DNS → 編輯、區域 → 區域 → 讀取', '複製權杖貼到這裡'],
			notes: ['只更新、刪除黑潮建立的記錄（記錄的註解是 kuroshio-ddns），別人手動加的不動。']
		},
		desec: {
			label: 'deSEC', option: 'deSEC（免費 <名稱>.dedyn.io）', tokenLabel: 'deSEC Token', zone: 'dedyn.io',
			site: 'https://desec.io/', siteText: 'desec.io',
			caps: { multiIp: true, httpsRecord: true, txt: true, ownerMark: false, proxied: false, readBack: true },
			steps: ['到 desec.io 選 dynDNS 註冊，填 email 與想要的名稱，輸入驗證碼', '到信箱點驗證連結', '複製 token 貼到這裡'],
			notes: ['這個名稱的 A／AAAA 整組由黑潮管理：別人手動加在同一組的 IP 會被換掉。其他名稱、其他類型（例如 TXT、MX）不會碰。']
		},
		duckdns: {
			label: 'DuckDNS', option: 'DuckDNS（免費 <名稱>.duckdns.org）', tokenLabel: 'DuckDNS Token', zone: 'duckdns.org',
			site: 'https://www.duckdns.org/', siteText: 'duckdns.org',
			caps: { multiIp: false, httpsRecord: false, txt: true, ownerMark: false, proxied: false, readBack: false },
			steps: ['到 duckdns.org 用 GitHub 或 Google 帳號登入', '輸入想要的名稱，按 add domain', '複製頁面上方的 token 貼到這裡'],
			notes: ['同一張憑證不能同時申請 <名稱>.duckdns.org 與 *.<名稱>.duckdns.org（DuckDNS 一個名稱一次只能放一筆驗證記錄）。']
		},
		// 3.6.1 P8：OAuth2 的 Client ID＋Secret（兩個欄位；OpenWrt 的 acme.sh dns_dynu 用同一組）
		dynu: {
			label: 'Dynu', option: 'Dynu（免費 <名稱>.freeddns.org 等）', tokenLabel: 'Dynu Secret', idLabel: 'Dynu Client ID', zone: 'freeddns.org',
			site: 'https://www.dynu.com/', siteText: 'dynu.com',
			caps: { multiIp: true, httpsRecord: true, txt: true, ownerMark: false, proxied: false, readBack: true },
			steps: ['到 dynu.com 註冊（email），收信啟用帳號', '控制台「DDNS Services」新增，選一個免費的網域（例如 <名稱>.freeddns.org）', '控制台「API Credentials」複製 OAuth2 的 Client ID 與 Secret，貼到這裡'],
			notes: ['這個名稱的 A／AAAA 整組由黑潮管理：別人手動加在同一組的 IP 會被換掉。其他名稱、其他類型（例如 TXT、MX）不會碰。',
				'網域本身只有一個 IP 時寫在 Dynu 的主要 IP，多出口時每個 IP 一筆同名記錄（Dynu 有同名記錄時只發布記錄）；Dynu 不接受同一個名稱多筆時，自動改成只發布一個 IP。Dynu 自己的更新程式（或路由器內建的 Dynu DDNS）不要同時更新同一個名稱。',
				'免費帳號不能加 HTTPS 記錄（Dynu 回額度不足）：黑潮自動略過、24 小時後再試，其他照常；瀏覽器第一次連線先走 HTTP/2，之後照常換成 HTTP/3。']
		}
	};
	/** Dynu 常見的免費網域（名稱提示用；Dynu 也能管自己的網域，不在這裡面只提示、不擋） */
	// 2026-12 實測 Dynu 控制台「DDNS Services」的下拉選單：前 12 個免費帳號能選；接著是要付費（Members only）與只給企業帳號
	// （dynu.net、dynu.org）的
	var DYNU_ZONES = ['accesscam.org', 'camdvr.org', 'ddnsfree.com', 'ddnsgeek.com', 'ezgateway.net', 'freeddns.org', 'gleeze.com',
		'loseyourip.com', 'mywire.org', 'theworkpc.com', 'webredirect.org', 'xubi.org',
		'1cooldns.com', 'bumbleshrimp.com', 'ddnsguru.com', 'dynuddns.com', 'dynuddns.net', 'mysynology.net', 'roxa.org', 'xn--tt-8ja.net',
		'yyuyy.com', 'dynu.net', 'dynu.org'];
	/** 能力不足的功能（順序固定）與原因；%s = 業者名稱 */
	var DNS_LIMITS = [
		['multiIp', '%s 只能放一個 IP，多出口時只發布預設路由的（有勾選出口時用第一個偵測成功的）'],
		['httpsRecord', '%s 不支援 HTTPS 記錄：瀏覽器第一次連線先走 HTTP/2，之後照常換成 HTTP/3'],
		['proxied', '%s 沒有代理功能（只有 Cloudflare 有）']
	];
	var DNS_WHAT = { multiIp: '多出口', httpsRecord: 'HTTPS 記錄', proxied: '代理' };

	/**
	 * 一家 DNS 業者的說明：{ id, known, label, option（下拉選單的文字）, tokenLabel, idLabel（除了 token 還要另一個 ID 的業者才有，
	 *   例如 Dynu 的「Dynu Client ID」；其他業者沒有這個屬性）, zone（免費子網域的網域，Cloudflare 是 null）,
	 *   site, siteText, steps[]（註冊步驟）, notes[]（要特別說明的，例如 deSEC 整組由黑潮管理）, caps, limits: [{ what, text }] }。
	 * 不認識的業者（核心會記錯誤並停用 DDNS）：known = false、label = 原值、沒有步驟
	 */
	function dnsProvider(id, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		var key = String(id == null || id === '' ? 'cloudflare' : id);
		var d = Object.prototype.hasOwnProperty.call(DNS_INFO, key) ? DNS_INFO[key] : null;
		if (!d) {
			return { id: key, known: false, label: key, option: key, tokenLabel: t('API Token'), zone: null, site: null, siteText: null,
				steps: [], notes: [format(t('不認識的 DNS 業者「%s」：DDNS 會停用。請改選 Cloudflare、DuckDNS、Dynu 或 deSEC'), [key])],
				caps: { multiIp: false, httpsRecord: false, txt: false, ownerMark: false, proxied: false, readBack: false }, limits: [] };
		}
		var caps = {};
		Object.keys(d.caps).forEach(function (k) { caps[k] = d.caps[k]; });
		return {
			id: key, known: true, label: d.label, option: t(d.option), tokenLabel: d.tokenLabel, idLabel: d.idLabel, zone: d.zone, site: d.site, siteText: d.siteText,
			steps: d.steps.map(function (s) { return t(s); }), notes: d.notes.map(function (s) { return t(s); }), caps: caps,
			limits: DNS_LIMITS.filter(function (l) { return !caps[l[0]]; }).map(function (l) { return { what: l[0], text: format(t(l[1]), [d.label]) }; })
		};
	}

	/** 下拉選單用：四家業者（順序固定）的 dnsProvider() */
	function dnsProviders(tr) {
		return DNS_IDS.map(function (id) { return dnsProvider(id, tr); });
	}

	/**
	 * 名稱檢查（規格 12 第 5.2 節）：names = DDNS 的記錄或憑證的網域；kind = 'ddns' | 'acme'。
	 * 回 [{ name, block, text }]：block = true 是這家業者一定做不到（DuckDNS 只能更新 duckdns.org 底下的名稱；
	 * 憑證同一個 DuckDNS 名稱只能放一筆驗證記錄），介面要擋下來；false 只是提示（deSEC、Dynu 也能管自己的網域）。
	 * 跟核心 dnsprov::duckdns::check_acme 同一套規則（更深一層的名稱在 DuckDNS 上是同一個名稱）
	 */
	function dnsNameHints(provider, names, kind, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		var p = provider == null || provider === '' ? 'cloudflare' : String(provider), out = [], seen = {};
		var under = function (n, z) { return n.length > z.length + 1 && n.slice(-(z.length + 1)) === '.' + z; };
		var dynuName = function (n) { return DYNU_ZONES.some(function (z) { return under(n, z); }); };
		[].concat(names || []).forEach(function (raw) {
			var n = String(raw == null ? '' : raw).trim().toLowerCase().replace(/\.$/, '');
			if (!n) return;
			var bare = n.replace(/^\*\./, '');
			if (p === 'duckdns') {
				if (!under(bare, 'duckdns.org')) {
					out.push({ name: n, block: true, text: format(t('%s 不在 duckdns.org 底下：DuckDNS 只能更新 duckdns.org 底下的名稱'), [n]) });
					return;
				}
				if (kind !== 'acme') return;
				var labels = bare.split('.'), sub = labels[labels.length - 3];
				if (seen[sub]) out.push({ name: n, block: true, text: format(t('DuckDNS 一次只能放一筆驗證記錄，不能同時申請 %s 與 %s'), [seen[sub], n]) });
				else seen[sub] = n;
			} else if (p === 'desec') {
				if (!under(bare, 'dedyn.io')) {
					out.push({ name: n, block: false, text: format(t('%s 不在 dedyn.io 底下：deSEC 也能管自己的網域（網域要先加進這個 deSEC 帳號），確定是自己的網域就不用改'), [n]) });
				}
			} else if (p === 'dynu') {
				if (!dynuName(bare)) {
					out.push({ name: n, block: false, text: format(t('%s 不是常見的 Dynu 免費網域（例如 freeddns.org）：Dynu 也能管自己的網域（網域要先加進這個 Dynu 帳號），確定這個名稱在你的 Dynu 帳號裡就不用改'), [n]) });
				}
			} else if (p === 'cloudflare') {
				if (under(bare, 'dedyn.io')) out.push({ name: n, block: false, text: format(t('%s 是 deSEC 的名稱：DNS 業者要選 deSEC'), [n]) });
				else if (under(bare, 'duckdns.org')) out.push({ name: n, block: false, text: format(t('%s 是 DuckDNS 的名稱：DNS 業者要選 DuckDNS'), [n]) });
				else if (dynuName(bare)) out.push({ name: n, block: false, text: format(t('%s 是 Dynu 的名稱：DNS 業者要選 Dynu'), [n]) });
			}
		});
		return out;
	}

	/**
	 * /api/ddns（3.6.0）→ 狀態區塊多顯示的：{ provider（業者名稱，舊版核心沒有時是 null）, skipped: [{ what, label, note }]
	 * （因為業者能力不足而略過的功能；note 是核心給的文字，介面要當純文字）, throttled（業者限制請求頻率時的一句話，沒有是 null） }
	 */
	function ddnsView(st, tr, now) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (!st || st.enabled === false) return { provider: null, skipped: [], throttled: null };
		if (typeof now !== 'number') now = Date.now();
		var prov = st.provider ? dnsProvider(st.provider, t).label : null;
		var skipped = [].concat(st.skipped || []).map(function (x) {
			var w = x && x.what != null ? String(x.what) : '';
			return { what: w, label: DNS_WHAT[w] ? t(DNS_WHAT[w]) : w, note: x && x.note != null ? String(x.note) : '' };
		});
		var until = typeof st.throttledUntil === 'number' ? st.throttledUntil : null;
		var throttled = until && until > now
			? format(t('業者限制請求頻率：%s 前不呼叫它的 API（%s），這段期間保留上次的結果'), [fmtTime(until), agoText(until, now, t)])
			: null;
		return { provider: prov, skipped: skipped, throttled: throttled };
	}

	/*
	 * 在設定頁註冊 deSEC（3.6.0 P7，規格 12 第 7A.4 節）：表單檢查與狀態的顯示文字（Windows 設定頁、LuCI 同一份）。
	 * 規則跟核心 dnsprov::desec_signup 一樣：名稱只能小寫英文、數字、-，1～63 字元，不能以 - 開頭或結尾
	 */
	var DESEC_ZONE = 'dedyn.io';
	var DESEC_TERMS = 'https://desec.io/terms';
	var DESEC_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
	var EMAIL = /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/;

	/**
	 * 註冊表單的檢查：f = { email, name, solution, agree }。名稱後面的 .dedyn.io 可有可無、大寫轉小寫。
	 * 回 { ok, email, name, domain, errors: { email?, name?, solution?, agree? } }（errors 是給人看的文字）
	 */
	function desecForm(f, tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		f = f || {};
		var email = String(f.email == null ? '' : f.email).trim();
		var name = String(f.name == null ? '' : f.name).trim().toLowerCase().replace(/\.$/, '');
		if (name.slice(-(DESEC_ZONE.length + 1)) === '.' + DESEC_ZONE) name = name.slice(0, -(DESEC_ZONE.length + 1));
		var solution = String(f.solution == null ? '' : f.solution).trim(), errors = {};
		if (!email) errors.email = t('請填 email（deSEC 會寄驗證信到這裡）');
		else if (!EMAIL.test(email) || email.length > 254) errors.email = t('email 格式不對');
		if (!name) errors.name = t('請填想要的名稱');
		else if (name.indexOf('.') >= 0) errors.name = t('名稱只能是一層（不能有「.」），後面固定是 .dedyn.io');
		else if (!DESEC_NAME.test(name)) errors.name = t('名稱只能用小寫英文、數字與 -，1～63 字元，不能以 - 開頭或結尾');
		if (!solution) errors.solution = t('請輸入驗證碼圖片裡的字');
		if (f.agree !== true) errors.agree = t('要先勾選同意 deSEC 的使用條款');
		return { ok: !Object.keys(errors).length, email: email, name: name, domain: name ? name + '.' + DESEC_ZONE : '', errors: errors };
	}

	/**
	 * deSEC 註冊區塊上方的提醒（3.6.1）：deSEC 自 2026-09-21 起暫停新的 dedyn.io 註冊（恢復時間未定）。
	 * 只是提醒「可能被拒」：真的被拒時核心會把 deSEC 的錯誤翻成白話（dnsprov::desec_signup 的 PAUSED_HINT）
	 */
	function desecPausedNote(tr) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		return t('deSEC 自 2026 年 9 月起暫停新的 dedyn.io 註冊，送出可能被拒；已有帳號的照常貼 token');
	}

	/**
	 * GET /api/ddns/desec/signup 的狀態 → 顯示用：{ state, domain, title, lines[], error, reasons[], checkWaitSec, terms }。
	 * state：none（顯示註冊表單）／pending（等驗證信）／done（等「套用」）／failed（放棄了：error 與 reasons 逐條列）。
	 * 核心給的文字（email、domain、error、reasons）原樣放進來，介面一律當純文字
	 */
	function desecSignupView(st, tr, now) {
		var t = typeof tr === 'function' ? tr : function (s) { return s; };
		if (typeof now !== 'number') now = Date.now();
		st = st || {};
		var state = ['pending', 'done', 'failed'].indexOf(st.state) >= 0 ? st.state : 'none';
		var domain = st.domain ? String(st.domain) : '', out = { state: state, domain: domain, title: '', lines: [], error: null, reasons: [], checkWaitSec: 0, terms: DESEC_TERMS };
		if (state === 'none') {
			out.title = t('還沒有帳號？在這裡註冊');
		} else if (state === 'pending') {
			out.title = format(t('已經寄驗證信到 %s，請在 12 小時內點信裡的連結'), [st.email ? String(st.email) : '-']);
			if (st.nextCheckAt) out.lines.push(format(t('下次自動檢查：%s（%s）'), [fmtTime(st.nextCheckAt), agoText(st.nextCheckAt, now, t)]));
			out.lines.push(format(t('名稱：%s；已經檢查 %d 次'), [domain || '-', st.tries || 0]));
			if (st.deadlineAt) out.lines.push(format(t('到 %s 還沒完成就放棄'), [fmtTime(st.deadlineAt)]));
			if (st.error) out.lines.push(format(t('上一次檢查：%s'), [String(st.error)]));
			out.checkWaitSec = typeof st.checkAfterMs === 'number' && st.checkAfterMs > 0 ? Math.ceil(st.checkAfterMs / 1000) : 0;
		} else if (state === 'done') {
			out.title = format(t('註冊完成：%s'), [domain]);
			out.lines.push(t('按「套用」：DNS 業者改成 deSEC，記錄名稱、綁定網域改成這個名稱，token 填進設定並儲存。'));
			if (st.doneAt) out.lines.push(format(t('拿到 token 的時間：%s'), [fmtTime(st.doneAt)]));
		} else {
			out.title = domain ? format(t('沒有完成 %s 的註冊'), [domain]) : t('註冊沒有完成');
			out.error = st.error ? String(st.error) : null;
			out.reasons = [].concat(st.reasons || []).map(function (x) { return String(x); });
		}
		return out;
	}

	var QTYPE = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS' };
	var QRESULT = { hit: '快取', miss: '上游', blocked: '擋掉', stale: '過期資料', rewrite: '自訂對應' };
	var QFILTER = { hit: '快取', miss: '上游', blocked: '擋掉', stale: '過期資料', rewrite: '自訂對應', swap: 'CDN 換過', fail: '失敗' };
	var RCODE = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };

	var QCHECK = {
		verified: '換過，已驗證',
		ecs: '換過，ECS 找到的（已驗證）',
		cross: '換過，別家 CDN（已驗證）',
		trial: '換過，還沒驗證先試用',
		forced: '換過，手動設成一定換（不看驗證）',
		pending: '沒換，還沒驗證完',
		failed: '沒換，驗證失敗',
		'no-node': '沒換，沒有更好的節點'
	};

	var QLOG_RESULTS = ['blocked', 'fail', 'swap', 'miss', 'hit', 'stale', 'rewrite'];

	/** 查詢紀錄的篩選 → 'result=blocked&name=example.com'（空的不寫） */
	function qlogHash(f) {
		return ['result', 'name', 'client'].filter(function (k) { return f && f[k]; })
			.map(function (k) { return k + '=' + encodeURIComponent(String(f[k])); }).join('&');
	}

	/** '#log?result=blocked&name=example.com' → { result, name, client }；沒有參數回 null */
	function qlogFromHash(hash) {
		var out = { result: '', name: '', client: '' }, found = false;
		String(hash || '').replace(/^#?([a-z]+\?)?/, '').split('&').forEach(function (x) {
			var i = x.indexOf('='), k = x.slice(0, i), v;
			if (i < 1 || !Object.prototype.hasOwnProperty.call(out, k)) return;
			try { v = decodeURIComponent(x.slice(i + 1)); } catch (e) { return; }
			if (!v || v.length > 255 || (k === 'result' && QLOG_RESULTS.indexOf(v) < 0)) return;
			out[k] = v;
			found = true;
		});
		return found ? out : null;
	}

	/** 查詢紀錄的 cdnCheck → 「CDN 換過，已驗證」（3.6.9）；沒有這個欄位是空字串，不認得的代碼照原樣寫 */
	function qlogCheck(code) { return code === 'v6-slow' ? 'IPv6 比較慢，先走 IPv4' : code ? 'CDN ' + (QCHECK[code] || code) : ''; }

	/**
	 * 查詢紀錄 → 一鍵複製給 AI 看的純文字（3.6.8）。d = /api/querylog 或 /api/querylog/mark 的回應（entries 新的在前）；
	 * opt = { version, now（毫秒）, tz（時區偏移分鐘，例如 480；沒給用瀏覽器的）, since, until（毫秒）,
	 *         name, client, result（篩選條件）, mark（標記：{at, note}）, title }。
	 * 不遮任何東西：來源 IP、答案 IP 照實寫（除錯用）
	 */
	function qlogText(d, opt) {
		opt = opt || {};
		d = d || {};
		var tz = typeof opt.tz === 'number' ? opt.tz : undefined;
		var es = [].concat(d.entries || []).reverse();
		var t = function (ms, mode) { return fmtTime(ms, mode || 'sec', tz); };
		var tzText = tz === undefined ? '' : '（UTC' + (tz < 0 ? '-' : '+') + p2(Math.floor(Math.abs(tz) / 60)) + ':' + p2(Math.abs(tz) % 60) + '）';
		var L = [];
		L.push(opt.title || '黑潮 DNS 查詢紀錄（給 AI 除錯用）');
		L.push('版本：' + (opt.version || '-') + '｜匯出：' + t(opt.now) + tzText);
		if (opt.mark) L.push('「出問題了」標記：' + t(opt.mark.at) + (opt.mark.note ? '「' + opt.mark.note + '」' : ''));
		var range = [];
		if (opt.since || opt.until) range.push('區間：' + (opt.since ? t(opt.since) : '最早') + ' ～ ' + (opt.until ? t(opt.until) : '現在'));
		var f = [];
		if (opt.name) f.push('網域含「' + opt.name + '」');
		if (opt.client) f.push('來源 ' + opt.client);
		if (opt.result && QFILTER[opt.result]) f.push('結果：' + QFILTER[opt.result]);
		if (f.length) range.push('篩選：' + f.join('、'));
		if (range.length) L.push(range.join('｜'));
		var total = typeof d.total === 'number' ? d.total : es.length;
		L.push('筆數：' + es.length + ' 筆' + (total > es.length ? '（符合 ' + total + ' 筆，只附最新的 ' + es.length + ' 筆）' : ''));
		if (d.oldest) L.push('紀錄最早可回看到：' + t(d.oldest) + (d.shrunk ? '（記憶體不足，已自動縮短）' : ''));
		L.push('');
		L.push('欄位說明：');
		L.push('- 時間：查詢時間；次數 ×N = 2 秒內同樣的查詢（同來源、網域、類型、結果、答案）重複 N 次，已合併成一筆，「至」是最後一次');
		L.push('- 結果：快取＝黑潮快取直接回答；上游＝問了上游；擋掉＝過濾擋掉；過期資料＝上游失敗或更新中，先回舊資料；自訂對應＝使用者自己設的網域對應或 $dnsrewrite 規則，不是上游給的');
		L.push('- rcode：NOERROR 正常、SERVFAIL 失敗、NXDOMAIN 網域不存在、REFUSED 拒絕');
		L.push('- 答案：回給裝置的 IP（最多 4 個，「+N」表示還有 N 個）；「原 IP」＝CDN 換節點之前上游給的 IP；CNAME＝經過別名');
		L.push('- 〔CDN …〕：CDN 換節點的依據。「換過，已驗證」＝這個網域在換上的節點實際連過、可以用；「沒換，還沒驗證完」「沒換，驗證失敗」＝回的是上游原本的答案；沒寫＝不是 CDN、設定不換，或本來就在台灣');
		L.push('- 上游：答案從哪裡來（上游網址、cache）；擋掉時是「分類：規則」；自訂對應時是對應到的網域（對應到 IP 就看答案）');
		L.push('');
		var cnt = { hit: 0, miss: 0, blocked: 0, stale: 0, rewrite: 0 }, fail = 0, swap = 0, top = {}, blocked = {}, failed = {};
		es.forEach(function (e) {
			var n = e.count || 1;
			cnt[e.result] = (cnt[e.result] || 0) + n;
			top[e.name] = (top[e.name] || 0) + n;
			if (e.result === 'blocked') blocked[e.name] = (blocked[e.name] || 0) + n;
			else if (e.rcode && !(e.result === 'rewrite' && e.rcode !== 2)) { fail += n; var k = e.name + '（' + (RCODE[e.rcode] || 'rcode ' + e.rcode) + '）'; failed[k] = (failed[k] || 0) + n; }
			if (e.original && e.cdnCheck !== 'v6-slow') swap += n;
		});
		var rank = function (o, max) {
			return Object.keys(o).sort(function (a, b) { return o[b] - o[a] || (a < b ? -1 : a > b ? 1 : 0); }).slice(0, max)
				.map(function (k) { return k + ' ×' + o[k]; }).join('、') || '無';
		};
		L.push('摘要：');
		L.push('- 快取 ' + cnt.hit + '、上游 ' + cnt.miss + '、擋掉 ' + cnt.blocked + '、過期資料 ' + cnt.stale + (cnt.rewrite ? '、自訂對應 ' + cnt.rewrite : '') + '；失敗（rcode 不是 NOERROR）' + fail + '；CDN 換過節點 ' + swap);
		L.push('- 被擋：' + rank(blocked, 20));
		L.push('- 失敗：' + rank(failed, 20));
		L.push('- 最常查：' + rank(top, 10));
		L.push('');
		L.push('明細（舊 → 新，Tab 分隔）：');
		L.push(['時間', '次數', '來源', '網域', '類型', '結果', 'rcode', '延遲ms', 'TTL', '答案', '上游'].join('\t'));
		es.forEach(function (e) {
			var ans = [].concat(e.answers || []).join(' ');
			var more = (e.answerCount || 0) - (e.answers || []).length;
			if (more > 0) ans += ' +' + more;
			if (e.original) ans += '（原 ' + e.original + '）';
			if (e.cname) ans = (ans ? ans + ' ' : '') + 'CNAME';
			if (e.cdnCheck) ans = (ans ? ans + ' ' : '') + '〔' + qlogCheck(e.cdnCheck) + '〕';
			L.push([
				t(e.at),
				e.count ? '×' + e.count + ' 至 ' + t(e.last, 'timesec') : '1',
				e.client ? e.client + (e.device ? '（' + e.device + '）' : '') : '',
				e.name || '',
				QTYPE[e.type] || String(e.type),
				QRESULT[e.result] || e.result || '',
				RCODE[e.rcode] || String(e.rcode),
				String(e.ms === undefined ? '' : e.ms),
				String(e.ttl === undefined ? '' : e.ttl),
				ans || '-',
				e.source || ''
			].join('\t'));
		});
		return L.join('\n');
	}

	/**
	 * 差幾個百分點（3.8.0 線路與服務觀測）：＋0.55、−2.10；四捨五入到小數兩位是 0 的寫 0。
	 * 負的一樣寫出來，不藏。共用儀表板（data/dashboard/dashboard.js）是同一份規則，tools/ui-core-test.js 用同一組向量檢查
	 */
	function fmtPp(x) {
		if (typeof x !== 'number' || !isFinite(x)) return '—';
		var s = Math.abs(x).toFixed(2);
		return s === '0.00' ? '0' : (x < 0 ? '−' : '＋') + s;
	}

	/**
	 * 黑潮跟原本比起來怎樣（/api/linewatch 的 summary）→ { kind, value, note }：value 是大字，note 是下面那行說明。
	 * kind：better／worse／same／insufficient。比較差的時候用同樣的寫法照實顯示
	 */
	function verdictText(s, tr) {
		var _ = tr || function (x) { return x; };
		s = s || {};
		var kind = s.verdict, pp = s.deltaPp, m = Math.round(Math.abs(s.deltaMinutes || 0));
		if ((kind !== 'better' && kind !== 'worse' && kind !== 'same') || typeof pp !== 'number') {
			return { kind: 'insufficient', value: _('資料不足'), note: format(_('已量到 %s 個時段'), [s.slots || 0]) };
		}
		if (kind === 'same') return { kind: kind, value: _('差不多'), note: format(_('相差 %s 個百分點'), [fmtPp(pp)]) };
		var h = Math.floor(m / 60), r = m % 60;
		var span = h ? format(_('%s 小時'), [h]) + (r ? ' ' + format(_('%s 分鐘'), [r]) : '') : format(_('%s 分鐘'), [m]);
		var note = m ? format(kind === 'better' ? _('個百分點，多了約 %s可用') : _('個百分點，少了約 %s可用'), [span]) : _('個百分點');
		return { kind: kind, value: fmtPp(pp), note: note };
	}

	var core = {
		fmtPp: fmtPp,
		verdictText: verdictText,
		qlogText: qlogText,
		qlogCheck: qlogCheck,
		fmtTime: fmtTime,
		fmtBytes: fmtBytes,
		pct: pct,
		certCovers: certCovers,
		format: format,
		restorePlan: restorePlan,
		restoreSummary: restoreSummary,
		chainView: chainView,
		controlSummary: controlSummary,
		benchScope: benchScope,
		regionLabel: regionLabel,
		upstreamExtra: upstreamExtra,
		clientsView: clientsView,
		paceView: paceView,
		cdnStoreText: cdnStoreText,
		prefetchText: prefetchText,
		warmupView: warmupView,
		agoText: agoText,
		freshnessView: freshnessView,
		findingsView: findingsView,
		reachView: reachView,
		pathsView: pathsView,
		historySeries: historySeries,
		ispGroupText: ispGroupText,
		dnsProvider: dnsProvider,
		dnsProviders: dnsProviders,
		dnsNameHints: dnsNameHints,
		ddnsView: ddnsView,
		desecForm: desecForm,
		desecPausedNote: desecPausedNote,
		desecSignupView: desecSignupView,
		qlogHash: qlogHash,
		qlogFromHash: qlogFromHash
	};

	if (root) root.KuroshioUiCore = core;
	if (typeof module === 'object' && module.exports) module.exports = core;
})(typeof window !== 'undefined' ? window : (typeof self !== 'undefined' ? self : null));
