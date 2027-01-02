'use strict';
'require view';
'require poll';
'require rpc';
'require uci';
'require ui';
'require kuroshio.ui as common';

var callStatus = rpc.declare({ object: 'kuroshio', method: 'status' });
var callAcmeStatus = rpc.declare({ object: 'kuroshio', method: 'acme_status' });

var MODES = {
	'none': _('不接管'),
	'dnsmasq-upstream': _('作為 dnsmasq 的上游'),
	'redirect': _('重定向 53 埠（基本）'),
	'hijack': _('積極劫持'),
	'exchange': _('取代 dnsmasq（53 埠）')
};
var JOBS = { 'dns-benchmark': _('DNS 評測'), 'cdn-ranges': _('CDN IP 範圍'), 'cdn-scan': _('CDN 網段分類'), 'cdn-pool': _('台灣節點池'), 'cdn-recheck': _('CDN 節點重新驗證'), 'tw-ip': _('台灣 IP 清單') };

function fmtNum(n) { return (n == null) ? '-' : Number(n).toLocaleString(); }
// 百分比（3.5.1：ui-core.js 的 pct，不是全部最多 99.9%、不是 0 最少 <0.1%）
function pct(a, b) { return b ? common.pct(a / b, 1) : '-'; }
function fmtTime(t, mode) { return common.time(t, mode); }
function fmtBytes(b) { return common.bytes(b); }
/* 還沒存的時間：0 = 都存了 */
function fmtAge(s) {
	if (s == null) return '-';
	if (s <= 0) return _('全部已存');
	if (s < 3600) return _('%d 分鐘').format(Math.max(1, Math.round(s / 60)));
	return _('%s 小時').format((s / 3600).toFixed(1));
}
// 時間長度（小時，可以是小數）→ 10 分鐘 / 24 小時 / 1.5 小時（「最久未存」的上限：記憶體或磁碟上是 10 分鐘）
function fmtHours(h) {
	if (h == null) return '-';
	var s = Math.round(h * 3600);
	if (s < 3600) return _('%d 分鐘').format(Math.max(1, Math.round(s / 60)));
	var x = s / 3600;
	return _('%s 小時').format(x % 1 === 0 ? String(x) : x.toFixed(1));
}
function fmtUptime(s) {
	if (s == null) return '-';
	var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
	return (d ? d + _('天') + ' ' : '') + h + _('小時') + ' ' + m + _('分');
}

/** 表格（外面包一層可以左右捲動的框）；num = 數字欄（靠右） */
function table(head, rows, num) {
	return common.scroll(common.table(head, rows, null, num));
}

function mbOf(kb) { return kb != null ? fmtNum(Math.round(kb / 1024)) : '-'; }

/* 記憶體控制動態決定的大小（規格 09） */
function memSizes(z) {
	if (!z) return '';
	var out = [];
	if (z.cacheEntries != null) out.push(_('快取 %s / %s 筆').format(fmtNum(z.cacheEntries), fmtNum(z.cacheMax)));
	if (z.cdnInRam != null) out.push(_('CDN %s 筆').format(fmtNum(z.cdnInRam)) + (z.cdnOnDiskOnly ? _('（另 %s 筆在 Flash）').format(fmtNum(z.cdnOnDiskOnly)) : ''));
	if (z.filterListRules != null) out.push(_('清單 %s 條').format(fmtNum(z.filterListRules)));
	return out.join(' · ');
}

var tile = function(label, value, sub, f) { return common.tile(label, value, sub, f); };
// 外來的字串（核心 API 的提醒、路徑檢查的版本文字、上游名稱…）一律當純文字（見 kuroshio/ui.js 的說明）
var T = common.T;

// 瀏覽器快取：LuCI 用固定的 ?v=（LuCI 本身的版本）載入外掛的檔案，升級黑潮之後瀏覽器可能還拿到舊的 common.js，
// 新功能就會按了沒反應。版本對不上時重新下載本外掛的所有檔案（更新瀏覽器快取）再重新整理一次；還是對不上就提示
var BUILD = '3.8.1';
if (common.build !== BUILD) (function() {
	var key = 'kuroshio-ui-refresh-' + BUILD;
	var v = L.env.resource_version ? '?v=' + L.env.resource_version : '';
	var files = ['kuroshio/ui', 'view/kuroshio_ui/access', 'view/kuroshio_ui/advanced', 'view/kuroshio_ui/cdn', 'view/kuroshio_ui/community', 'view/kuroshio_ui/dashboard', 'view/kuroshio_ui/filter', 'view/kuroshio_ui/line', 'view/kuroshio_ui/log', 'view/kuroshio_ui/settings', 'view/kuroshio_ui/status'];
	var tried = false;
	try { tried = !!window.sessionStorage.getItem(key); window.sessionStorage.setItem(key, '1'); } catch (e) {}
	if (!tried && window.fetch)
		// kuroshio/ui-core.js（共用邏輯）由 kuroshio/ui.js 用 ?v=BUILD 載入，一起更新
		Promise.all(files.map(function(f) { return L.env.base_url + '/' + f + '.js' + v; }).concat([L.env.base_url + '/kuroshio/ui-core.js?v=' + BUILD])
			.map(function(u) { return fetch(u, { cache: 'reload' }).catch(function() {}); }))
			.then(function() { window.location.reload(); });
	else
		ui.addNotification(null, E('p', {}, _('瀏覽器還在用舊版黑潮 DNS 的介面檔案（快取），部分功能可能沒有反應。請清除這個網站的瀏覽資料，或改用無痕視窗開啟。')), 'warning');
})();

return view.extend({
	load: function() {
		return Promise.all([uci.load('kuroshio'), L.resolveDefault(callStatus(), {}), L.resolveDefault(callAcmeStatus(), null), common.ready]);
	},

	/** 立即儲存學習資料（POST /api/persist/flush）：顯示時間、寫了幾份、多大 */
	flushNow: function() {
		return common.action('/api/persist/flush').then(function(r) {
			var x = common.result(r);
			if (!x || x.ok === false) return common.notify({ ok: false, error: (x && x.error) || (r && r.error) || _('儲存失敗') });
			var at = fmtTime(x.at, 'sec');
			common.notify(r, x.files ? _('已儲存學習資料（%s）：寫了 %d 份快照，共 %s').format(at, x.files, fmtBytes(x.bytes))
				: _('已儲存學習資料（%s）：沒有新的變動，不需要寫入').format(at));
		});
	},

	runJob: function(name) {
		return common.action('/api/jobs/run', { name: name }).then(function(r) { common.notify(r, _('已排入背景執行')); });
	},

	/**
	 * 對照組的一行摘要（3.5.0）：讀 /api/benchmark（評測結果原樣），只在評測時間變了才重讀（狀態每 10 秒更新，評測一天一次）
	 */
	controlLine: function(st) {
		var self = this, api = st && st.api && st.api.ok ? st.api.result : null;
		var at = api && api.autoUpstreams ? api.autoUpstreams.generatedAt || '' : '';
		if (this._ctlAt === at) return Promise.resolve(this._ctl || null);
		return L.resolveDefault(common.fetch('/api/benchmark'), null).then(function(b) {
			self._ctlAt = at;
			self._ctl = b ? common.controlSummary(b.protected) : null;
			// 評測範圍與惡意網站探測（3.5.0）
			self._scope = b ? common.benchScope(b) : null;
			return self._ctl;
		});
	},

	renderBody: function(st, acme) {
		var self = this;
		var enabled = uci.get('kuroshio', 'main', 'enabled') === '1';
		var mode = uci.get('kuroshio', 'main', 'redirect') || 'dnsmasq-upstream';
		var api = st && st.api && st.api.ok ? st.api.result : null;

		var head = common.section(_('服務'), [
			E('p', {}, [
				common.badge(st && st.running ? _('執行中') : (enabled ? _('未執行（請看日誌）') : _('已停用')), st && st.running ? 'ok' : (enabled ? 'err' : 'off')),
				' · ', _('DNS 接管：'), MODES[mode] || mode,
				api ? ' · ' + _('已執行 ') + fmtUptime(api.stats && api.stats.uptimeSec) : ''
			])
		]);
		if (!api) return E([], [head]);

		var d = (api.stats && api.stats.today) || {};
		var q = d.query || 0;
		var cdn = (api.cdn && api.cdn.stats) || {};
		var routeAcc = 0, routeN = 0;
		Object.keys(d.route || {}).forEach(function(k) { routeAcc += d.route[k].acc || 0; routeN += d.route[k].n || 0; });

		var tiles = common.section(_('今天'), [
			common.tiles([
				tile(_('查詢'), fmtNum(q), _('快取命中 ') + pct(d.hit || 0, q)),
				tile(_('攔截'), fmtNum(d.blocked), _('廣告 %s · 遙測 %s · 惡意 %s').format(fmtNum(d.blockedAds), fmtNum(d.blockedTelemetry), fmtNum(d.blockedMalware)), { result: 'blocked' }),
				tile(_('解析失敗'), fmtNum(d.servfail), _('回 SERVFAIL 的次數'), { result: 'fail' }),
				tile(_('拉回台灣'), fmtNum(routeAcc), _('CDN 連線的 ') + pct(routeAcc, routeN)),
				tile(_('CDN 置換'), fmtNum(cdn.rewrites), _('ECS %s · 跨 CDN %s').format(fmtNum(cdn.ecsRewrites), fmtNum(cdn.crossRewrites)), { result: 'swap' }),
				tile(_('快取筆數'), fmtNum(api.cacheEntries), _('CDN 網域庫 ') + fmtNum(api.cdn && api.cdn.domains)),
				tile(_('過濾規則'), fmtNum(api.filter && (api.filter.lists + api.filter.custom)), _('自訂 ') + fmtNum(api.filter && api.filter.custom))
			])
		]);

		// 硬體與效能（3.0）
		var sys = api.system || {}, per = sys.persist || {}, lat = d.latency || {}, ls = api.listeners || {}, mem = sys.memory || {};
		var ms = function(x) { return x && x.p50 != null ? x.p50 + ' / ' + (x.p95 != null ? x.p95 : '>1000') + ' ms' : '-'; };
		var protos = ['doh', 'doh3', 'dot', 'doq'].filter(function(k) { return ls[k]; }).map(function(k) { return { doh: 'DoH', doh3: 'DoH3', dot: 'DoT', doq: 'DoQ' }[k] + ':' + ls[k]; });
		var hw = common.section(_('硬體與效能'), [
			common.tiles([
				tile(_('硬體'), (sys.memTotalMB ? sys.memTotalMB + ' MB · ' : '') + (sys.cores || '?') + _(' 核'), sys.arch || ''),
				tile(_('系統記憶體'), mem.availKB != null ? _('可用 %s MB').format(mbOf(mem.availKB)) : (sys.memAvailableMB != null ? _('可用 %s MB').format(sys.memAvailableMB) : '-'),
					_('保留 %s MB（%s）').format(mbOf(mem.reserveKB), mem.reserveAuto ? _('自動') : _('設定')) +
					(mem.headroomKB != null ? _(' · 保留以上 %s MB').format(mbOf(mem.headroomKB)) : '') +
					(mem.enabled ? ' · ' + (mem.stateLabel || mem.state) + (mem.growth === false ? _('（不再長大）') : '') : '') +
					(mem.psi ? ' · PSI ' + mem.psi.someAvg10 + '%' : '')),
				// system.rssKB 讀不到時退回 memory.rssKB（3.5.0 F6）
				tile(_('本程式記憶體'), (sys.rssKB || mem.rssKB) ? ((sys.rssKB || mem.rssKB) / 1024).toFixed(1) + ' MB' : '-', memSizes(mem.sizes)),
				tile(_('快取命中率'), d.hitRate != null ? d.hitRate + '%' : '-', _('預取 %s · 斷線回舊資料 %s').format(fmtNum(d.prefetch), fmtNum(d.stale)) +
					(common.prefetchText(api.prefetch) ? ' · ' + common.prefetchText(api.prefetch) : '')),
				tile(_('回應時間 p50 / p95'), ms(lat.hit), _('問上游 ') + ms(lat.miss)),
				tile(_('Flash 寫入（今天）'), per.busy ? _('寫入中…') : per.bytesToday != null ? (per.bytesToday / 1024).toFixed(0) + ' KB' : '-', (per.storage || '') + _(' · 間隔 ') + (per.effectiveIntervalMin != null ? per.effectiveIntervalMin : (per.intervalMin || '-')) + _(' 分') +
					(per.estimatedDailyBytes != null ? _(' · 預估每天 ') + (per.estimatedDailyBytes / 1024).toFixed(0) + ' KB' : '')),
				tile(_('最久未存'), fmtAge(per.oldestUnsavedSec), (per.maxAgeHours != null ? _('上限 %s').format(fmtHours(per.maxAgeHours)) : '') +
					(per.forcedByAge ? _(' · 到期強制寫入 %s 次').format(fmtNum(per.forcedByAge)) : '') + (per.lowSpace ? _(' · 儲存空間不足（只寫核心資料）') : '')),
				per.space && per.space.reserveBytes != null ? tile(_('儲存空間'), per.space.freeBytes != null ? _('可用 %s KB').format(fmtNum(Math.round(per.space.freeBytes / 1024))) : '-',
					_('保留 %s KB（%s）').format(fmtNum(Math.round(per.space.reserveBytes / 1024)), per.space.reserveAuto ? _('自動') : _('設定')) +
					(per.space.optionalBytes ? _(' · 可重建的資料 %s KB').format(fmtNum(Math.round(per.space.optionalBytes / 1024))) : '') +
					(per.space.keepingOptional === false ? _(' · 空間吃緊：只留核心') : '')) : '',
				tile(_('加密協議'), protos.length ? protos.length + _(' 種') : _('未開啟'), protos.join(' · ') + (ls.ddr ? ' · DDR' : '')),
				tile(_('過濾記憶體'), api.filter && api.filter.memoryBytes != null ? (api.filter.memoryBytes / 1048576).toFixed(1) + ' MB' : '-', api.filter && api.filter.domains != null ? fmtNum(api.filter.domains) + _(' 個網域') : '')
			])
		]);

		// 記憶體控制（規格 09）：釋出中的項目、停用中的過濾清單（停用期間少了這些保護，要明顯）
		var shed = mem.shed || [], fl = api.filter || {};
		var sim = mem.simulated;
		var memSec = (shed.length || fl.notice || mem.floor || sim || mem.futile) ? common.section(_('記憶體控制'), [
			// 測試開關（3.5.0，system.testHooks）：模擬記憶體不足中
			sim ? T('div', { 'class': 'alert-message warning' }, _('測試模式：模擬系統可用記憶體只剩 %s MB（還有 %s 分鐘，到期自動恢復）。不是測試的話請把設定的 system.testHooks 關掉。').format(sim.availMB, Math.ceil((sim.remainingSec || 0) / 60))) : '',
			mem.protectedSuspended ? E('div', { 'class': 'alert-message danger' }, _('記憶體嚴重不足：連保護清單（惡意 / 反詐騙）都暫停了，只剩自訂規則；DNS 照常轉送。記憶體回來後自動恢復。'))
				: (mem.floor ? E('div', { 'class': 'alert-message danger' }, _('記憶體不足：只轉送 DNS（暫停 CDN 調整、快取最小）。記憶體回來後自動恢復。')) : ''),
			// 退讓於事無補（3.5.0）：缺口是其他程式造成，黑潮全部讓出也補不了（路由器上幾乎不會出現）
			mem.futile ? E('div', { 'class': 'alert-message warning' }, _('系統可用記憶體不足是其他程式造成，黑潮讓出也補不了：只停止長大、照樣寫出快照，不縮快取、不停用過濾清單。')) : '',
			fl.notice ? T('div', { 'class': 'alert-message warning' }, fl.notice) : '',
			T('p', {}, _('目前：%s（系統可用 %s MB / 保留 %s MB）').format(mem.stateLabel || mem.state || '-', mbOf(mem.availKB), mbOf(mem.reserveKB)) +
				(mem.waiting ? ' · ' + mem.waiting : '')),
			shed.length ? table([_('已釋出'), _('內容'), _('約'), _('時間')], shed.map(function(x) {
				return [x.label, x.detail || '', (x.freedBytes / 1024).toFixed(0) + ' KB', fmtTime(x.at)];
			}), [2]) : ''
		], { 'id': 'kuroshio-memory' }) : '';

		// 連線來源限制（規格 08）：模式、拒絕次數、資料日期；資料讀不到時公網來源一律擋下，要明顯提醒
		var ac = api.access;
		var accSec = ac ? common.section(_('連線來源'), [
			ac.failClosed ? T('div', { 'class': 'alert-message danger' }, _('台灣 IP 資料讀不到：公網來源暫時一律擋下（區網、好友、自訂允許照常）') + (ac.warning ? '：' + ac.warning : ''))
				: (ac.warning ? T('div', { 'class': 'alert-message warning' }, ac.warning) : ''),
			E('p', {}, [
				T('strong', {}, { taiwan: _('只開放台灣'), custom: _('自訂 ISP'), open: _('全開放') }[ac.mode] || ac.mode || '-'),
				' · ', _('已拒絕 %s 次（啟動後）').format(fmtNum(ac.denied && ac.denied.total)),
				ac.generatedAt ? ' · ' + _('台灣 IP 資料 %s').format(ac.generatedAt) : '',
				' · ', E('a', { 'href': L.url('admin/services/kuroshio/access') }, _('設定'))
			])
		], { 'id': 'kuroshio-access' }) : '';

		// 加密監聽：每個位址一列，綁定失敗列出原因
		var detail = [].concat(api.listenersDetail || []);
		var lsSec = detail.length ? common.section(_('加密監聽'), [
			common.scroll(common.listenerTable(detail))
		], { 'id': 'kuroshio-listeners' }) : '';

		// 網路路徑（3.3.6）：一般 DNS 有沒有被接走、被誰；被擋的協定；IPv6
		var np = (api.network && api.network.path) || null;
		// 警告裡有路上 DNS 回答的版本文字（誰都可能回）：當純文字
		var pathSec = np ? common.section(_('網路路徑'), (np.warnings || []).map(function(w) {
			return T('div', { 'class': 'alert-message warning' }, w);
		}).concat([
			E('p', {}, np.checkedAt ? [
				String(np.summary || ''),
				' · ', _('檢查於 %s').format(fmtTime(np.checkedAt)),
				np.enabled === false ? ' · ' + _('路徑檢查已關閉') : ''
			] : (np.enabled === false ? _('路徑檢查已關閉') : _('還沒檢查（啟動後幾秒內完成）')))
		]), { 'id': 'kuroshio-path' }) : '';

		// 看不到個別裝置（3.7.0）：什麼時候寫由 ui-core.js 的 clientsView 決定
		var dv = common.clientsView(api.clients);
		var devSec = dv && (dv.status || dv.problems.length) ? common.section(_('裝置'), [
			dv.status ? T('div', { 'class': dv.warn ? 'alert-message warning' : 'cbi-section-descr', 'id': 'kuroshio-clients-text' }, dv.text) : ''
		].concat(dv.problems.map(function(p) { return T('div', { 'class': 'alert-message warning' }, _('裝置清單：') + p); })), { 'id': 'kuroshio-clients' }) : '';

		// 資料新鮮度與發現（3.5.0 E1、E2）：舊版核心沒有這兩個欄位時不顯示；跟上面的提醒（warnings）分開
		var fresh = Array.isArray(api.freshness) ? common.freshnessView(api.freshness) : null;
		var freshSec = fresh && fresh.length ? common.section(_('資料新鮮度'), [
			table([_('項目'), _('上次成功'), _('狀態'), _('下次')], fresh.map(function(r) {
				return [r.label + (r.note ? '（' + r.note + '）' : ''), r.last, common.badge(r.state, r.kind), r.next];
			}))
		], { 'id': 'kuroshio-freshness' }) : '';
		var finds = Array.isArray(api.findings) ? common.findingsView(api.findings) : null;
		var findSec = finds ? common.section(_('發現'), finds.length ? finds.map(function(f) {
			return E('p', { 'style': 'margin:.2em 0' + (f.dim ? ';opacity:.55' : '') }, [
				common.badge(f.sev === 'warn' ? _('注意') : _('資訊'), f.sev === 'warn' ? 'warn' : 'off'), ' ', String(f.text == null ? '' : f.text), ' ',
				T('span', { 'class': 'cbi-value-description', 'style': 'display:inline' }, f.meta)
			]);
		}).concat([E('p', {}, E('button', { 'class': 'btn cbi-button', 'click': function() {
			// 3.6.8：一鍵複製給 AI
			common.copyText([_('黑潮 DNS 狀態的「發現」（版本 %s，%s）').format(api.version || '-', new Date().toLocaleString())].concat(finds.map(function(f) {
				return '- ' + (f.sev === 'warn' ? _('[注意] ') : '') + f.text + '（' + f.meta + '）';
			})).join('\n'));
		} }, _('複製發現（給 AI）')))]) : [E('p', { 'class': 'cbi-section-descr' }, _('目前沒有觀察到特別的現象'))], { 'id': 'kuroshio-findings' }) : '';

		// 這條線到得了哪些台灣機房（3.5.0 E3～E7）：一句話＋摺疊的機房表；CDN 關、舊版核心時不顯示
		var rv = api.cdn ? common.reachView(api.cdn) : null;
		var reachSec = rv ? common.section(_('線路'), [].concat(
			rv.lines.map(function(l) { return T('p', { 'style': 'margin:.2em 0' }, l); }),
			[rv.note, rv.unconfirmed, rv.audit].filter(function(x) { return !!x; }).map(function(l) { return T('p', { 'class': 'cbi-section-descr' }, l); }),
			rv.fuse ? [T('div', { 'class': 'alert-message warning' }, rv.fuse)] : [],
			rv.pops.length ? [E('details', {}, [E('summary', {}, _('機房明細')), table([_('家族'), _('機房'), _('節點'), _('網段'), _('CDN'), _('延遲')], rv.pops.map(function(p) {
				return [p.family, p.pop + (p.city ? ' ' + p.city : ''), p.nodes, p.prefixes, p.providers, p.ms];
			}), [2, 3, 4, 5])])] : [],
			rv.health.text || rv.health.rows.length ? [E('details', {}, [E('summary', {}, _('機房健康')),
				rv.health.text ? T('p', { 'class': 'cbi-section-descr' }, rv.health.text) : '',
				rv.health.rows.length ? table([_('CDN'), _('家族'), _('機房'), _('節點'), _('壞的'), _('失敗率'), _('延遲'), ''], rv.health.rows.map(function(h) {
					return [h.provider, h.family, h.pop, h.nodes, h.bad, h.failRate, h.ms, h.held];
				}), [3, 4, 5, 6]) : ''])] : []
		), { 'id': 'kuroshio-reach' }) : '';

		// CDN 驗證節流與網域資料的磁碟用量（3.5.0 F12、F8）：舊版核心沒有這些欄位時不顯示
		var pv = api.cdn ? common.paceView(api.cdn.pace) : null, store = api.cdn ? common.cdnStoreText(api.cdn) : null;
		var cdnSec = pv || store ? common.section(_('CDN 驗證與資料'), [
			pv ? T('div', { 'class': pv.warn ? 'alert-message warning' : 'cbi-section-descr', 'id': 'kuroshio-cdn-pace' }, pv.text) : '',
			store ? T('p', { 'class': 'cbi-section-descr', 'id': 'kuroshio-cdn-store' }, store) : ''
		], { 'id': 'kuroshio-cdn-info' }) : '';

		// 開機預熱（3.7.0）：進度、速度、因為丟包／拒絕而放慢的上游
		var wv = common.warmupView(api.warmup);
		var warmSec = wv ? common.section(_('開機預熱'), [wv.text].concat(wv.slowed).map(function(l) {
			return T('p', { 'class': 'cbi-section-descr' }, l);
		}), { 'id': 'kuroshio-warmup' }) : '';

		// 串接模式（3.4.0）：下游角色（這台向上游黑潮拿資料）與上游角色（提供資料給下游）兩個區塊都一定顯示。
		// 主要的句子直接用 API 給的 text / serving.text / serving.note；沒有同意、核准這類按鈕（上游黑潮的金鑰換了時的「接受新的金鑰」除外，3.5.3）。
		// 只有「重新檢查」（3.5.0）：立刻重新偵測上游黑潮（跟路徑檢查後的重新偵測一樣），不改任何設定
		var chain = api.chain || null, cv = chain ? common.chainView(chain) : null;
		var kvTable = function(rows) { return rows.length ? table([_('項目'), _('內容')], rows.map(function(r) { return [r.label, r.value]; })) : ''; };
		var say = function(text, warn) { return T('div', { 'class': warn ? 'alert-message warning' : 'cbi-section-descr', 'style': 'white-space:normal' }, text); };
		// 純文字節點（外來字串不當成 HTML）
		var txt = function(tag, attrs, text) { var n = E(tag, attrs || {}); n.textContent = text == null ? '' : String(text); return n; };
		// 上游黑潮的金鑰換了、等確認（3.5.3）：「接受新的金鑰」按鈕（指紋一定要跟等待確認的相同）
		var pend = cv && cv.down.pending;
		var acceptBtn = pend ? E('p', { 'style': 'margin-top:.6em' }, txt('button', { 'class': 'btn cbi-button cbi-button-apply', 'id': 'kuroshio-chain-accept', 'click': ui.createHandlerFn(self, function() {
			if (!window.confirm(_('確定上游黑潮的新金鑰是你自己換的（重灌、換機器）嗎？') + '\n' + _('新指紋：') + pend.fingerprint + '\n' + _('之前的指紋：') + pend.previous + '\n' +
				_('不確定的話請先不要接受（這段時間用自己的加密上游，什麼都不會壞），或在設定裡填 chainPin。'))) return;
			return common.action('/api/chain/accept-key', { fp: pend.fingerprint }).then(function(r) { common.notify(r, _('已接受新的金鑰，重新串接中；幾秒後重新整理就看得到結果')); });
		}) }, _('接受新的金鑰'))) : '';
		var chainSec = chain ? common.section(_('串接'), cv ? [
			E('div', { 'id': 'kuroshio-chain-down' }, [
				E('h4', {}, [_('下游角色：向上游黑潮拿資料'), ' ', common.badge(cv.down.badge.text, cv.down.badge.kind)]),
				say(cv.down.text, cv.down.warn),
				acceptBtn,
				kvTable(cv.down.rows),
				cv.down.objects.length ? table([_('共用結果'), _('上游產生'), _('匯入'), _('狀態')], cv.down.objects.map(function(o) { return [o.name, o.at, o.imported, o.state]; })) : '',
				cv.down.skipped ? T('p', { 'style': 'margin-top:.6em' }, _('略過的工作（由上游黑潮提供）：') + (cv.down.skipped.length ? cv.down.skipped.join('、') : _('沒有，照排程自己做'))) : '',
				E('p', { 'style': 'margin-top:.6em' }, E('button', { 'class': 'btn cbi-button', 'id': 'kuroshio-chain-recheck', 'click': ui.createHandlerFn(self, function() {
					return common.action('/api/chain/recheck').then(function(r) { common.notify(r, _('已重新檢查上游黑潮，幾秒後重新整理就看得到結果')); });
				}) }, _('重新檢查上游黑潮')))
			]),
			E('div', { 'id': 'kuroshio-chain-up' }, [
				E('h4', {}, [_('上游角色：提供資料給下游黑潮'), ' ', common.badge(cv.up.badge.text, cv.up.badge.kind)]),
				say(cv.up.text, cv.up.warn),
				cv.up.note ? T('p', { 'class': 'cbi-section-descr' }, cv.up.note) : '',
				kvTable(cv.up.rows),
				common.scroll(common.table([_('連上來的下游（指紋）'), _('位址'), _('版本'), _('第一次出現'), _('最後出現'), ''], cv.up.downstreams.map(function(d) {
					return [d.fingerprint, d.address, d.version, d.firstSeen, d.lastSeen, d.nat];
				}), _('目前沒有下游連上來')))
			])
		] : [say(chain.text || '-', false)], { 'id': 'kuroshio-chain' }) : '';

		// 公開頁的詳細頁（3.5.3）：對外開放時預設路徑換成隨機路徑，這裡顯示完整網址，可以重新產生
		var site = api.site;
		var siteSec = site && site.detailPath ? common.section(_('公開頁的詳細頁'), [
			E('p', { 'class': site.detailGuessable ? 'alert-message warning' : 'cbi-section-descr', 'id': 'kuroshio-site-detail' }, [
				txt('span', {}, (site.public ? _('對外開放，') : _('只在區網，')) + _('詳細頁（不出現在首頁的連結，只靠網址保護，請勿轉傳）：')),
				txt('code', {}, site.detailUrl || (site.detailPath + '/')),
				txt('span', {}, site.detailRandom ? _('（自動產生的隨機路徑）') : site.detailGuessable ? _('（路徑很容易猜到，建議改成不好猜的路徑，或改回 /detail 讓黑潮自動換成隨機路徑）') : '')
			]),
			site.detailRandom ? E('p', {}, txt('button', { 'class': 'btn cbi-button', 'id': 'kuroshio-site-regen', 'click': ui.createHandlerFn(self, function() {
				if (!window.confirm(_('重新產生後，舊的詳細頁網址立刻失效（服務會重新載入設定）。確定嗎？'))) return;
				return common.action('/api/site/regenerate-detail').then(function(r) { common.notify(r, _('已重新產生，幾秒後重新整理就看得到新的網址')); });
			}) }, _('重新產生網址'))) : ''
		], { 'id': 'kuroshio-site' }) : '';

		var ups = (api.upstreams || []).map(function(u) {
			var role = { pinned: _('固定'), auto: _('自動'), fallback: _('備援'), chain: _('串接') }[u.role] || u.role;
			// 選上的原因；上游所在地區放在原因旁邊（3.5.0：國別是 IP 的註冊地，標成「註冊地 GB」「鄰近（註冊地 GB）」）
			var why = [u.reason, common.regionLabel(u)].filter(function(x) { return !!x; }).join(' · ');
			if (why) role += '（' + why + '）';
			var note = [];
			if (u.benched) note.push(_('從未成功，先不用'));
			else if (u.paused) note.push(_('暫停中'));
			if (u.pathBlocked) note.push(_('路徑不通，先不用'));
			if (u.via === 'interceptor') note.push(_('經由攔截者'));
			// SERVFAIL 與來不及回答另外計（3.5.0 F4）：成功率照舊用成功 ÷（成功＋失敗）
			var more = common.upstreamExtra(u);
			if (more) note.push(more);
			return [u.id, role, fmtNum(u.ok), fmtNum(u.fail), u.avgMs != null ? u.avgMs + ' ms' : '-', note.join(' · ')];
		});
		var upSec = common.section(_('上游'), [
			T('p', { 'class': 'cbi-section-descr' }, api.autoUpstreams && api.autoUpstreams.source === 'default-list'
				? _('自動上游來自預設名單（還沒評測，%d 台）：第一次評測完成後換成評測結果').format(api.autoUpstreams.count || 0)
				: api.autoUpstreams ? (api.autoUpstreams.source === 'chain'
				? _('自動上游來自上游黑潮 %s 的評測（串接的共用結果；最快 = 速度最好；覆蓋 = 補足 CDN 節點涵蓋）').format(api.autoUpstreams.generatedAt)
				: _('自動上游來自 %s 的評測（最快 = 速度最好；覆蓋 = 補足 CDN 節點涵蓋）').format(api.autoUpstreams.generatedAt)) : _('還沒有每日評測結果，暫時使用固定上游與備援。')),
			table([_('上游'), _('角色'), _('成功'), _('失敗'), _('平均延遲'), ''], ups, [2, 3, 4]),
			this._scope ? T('p', { 'class': 'cbi-section-descr', 'id': 'kuroshio-bench-scope' }, this._scope) : '',
			this._ctl ? T('p', { 'class': 'cbi-section-descr', 'id': 'kuroshio-control' }, this._ctl + _('（有過濾的大型 DNS，用來確認評測判得出過濾；永遠不選）')) : ''
		]);

		var jobs = api.jobs || {};
		var jobRows = Object.keys(jobs.config || {}).map(function(n) {
			var c = jobs.config[n], s = (jobs.state || {})[n] || {};
			var running = jobs.running && jobs.running.name === n;
			return [
				JOBS[n] || n,
				(c.monthDays ? _('每月 %s 日').format([].concat(c.monthDays).join(',')) + (c.jitterDays ? _('起（每台錯開）') : '') + ' ' : '') + [].concat(c.at || []).join(', ') + (c.weekdays ? ' (' + c.weekdays.join(',') + ')' : '') + (c.enabled === false ? ' ' + _('已停用') : ''),
				running ? _('執行中…') : fmtTime(s.lastEnd),
				(jobs.detail && jobs.detail[n] && jobs.detail[n].text) || ((jobs.catchUpProvided || []).indexOf(n) >= 0 ? _('由上游黑潮提供，暫不補跑') : (jobs.catchUpWaiting || []).indexOf(n) >= 0 ? _('等補跑時段（%s）').format(jobs.catchUpWindow) : '') || (s.lastCode === 0 ? _('成功') : (s.lastCode == null ? '-' : _('失敗（%s）').format(s.lastCode))),
				E('button', { 'class': 'btn cbi-button', 'disabled': running ? '' : null, 'click': ui.createHandlerFn(self, 'runJob', n) }, _('立即執行'))
			];
		});
		var jobSec = common.section(_('排程工作'), [table([_('工作'), _('排程'), _('上次結束'), _('結果'), ''], jobRows)]);

		var extra = [];
		if (acme) {
			var c = acme.cert;
			extra.push([_('憑證'), c ? _('%s · 到期 %s（剩 %d 天）').format(c.san || c.subject, c.validTo, c.daysLeft) : (acme.certError || '-')]);
		}
		if (api.ownIp) extra.push([_('網域目前指向'), (api.ownIp.ips || []).join(', ') + (api.ownIp.changedAt ? _('（%s 變更）').format(fmtTime(api.ownIp.changedAt)) : '')]);
		var infoSec = common.section(_('其他'), [table([_('項目'), _('內容')], extra)]);

		var actions = common.section(_('操作'), [
			E('div', { 'class': 'kuroshio-row' }, [
				E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(self, function() { return common.action('/api/cache/flush').then(function(r) { common.notify(r, _('快取已清除')); }); }) }, _('清除快取')),
				E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(self, function() { return common.filterUpdate().then(function(r) { common.notify(r, r && r.changed === false ? _('過濾清單沒有變化') : _('已重新下載過濾清單')); }); }) }, _('更新過濾清單')),
				E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(self, function() { return common.action('/api/ddns/update').then(function(r) { common.notify(r, _('DDNS 已更新')); }); }) }, _('立即更新 DDNS'))
			]),
			E('div', { 'class': 'kuroshio-row', 'style': 'margin-top:.6em' }, [
				E('button', { 'class': 'btn cbi-button cbi-button-action', 'id': 'kuroshio-persist-flush', 'click': ui.createHandlerFn(self, 'flushNow') }, _('立即儲存學習資料')),
				E('span', { 'class': 'cbi-value-description', 'style': 'margin:0' }, _('更新韌體或要斷電前先按一下，學到的資料會馬上寫進儲存空間'))
			])
		]);

		var errs = (api.errors && api.errors.recent) || [];
		var errSec = errs.length ? common.section(_('最近的錯誤（共 %d 次）').format(api.errors.count), [
			common.pre(errs.slice(0, 10).map(function(e) { return fmtTime(e.at, 'sec') + '  ' + e.msg; }).join('\n'))
		]) : '';

		return E([], [head, tiles, findSec, freshSec, hw, memSec, accSec, lsSec, pathSec, devSec, reachSec, cdnSec, warmSec, chainSec, siteSec, upSec, jobSec, infoSec, actions, errSec]);
	},

	render: function(data) {
		var self = this, acme = data[2];
		var box = E('div', {}, this.renderBody(data[1], acme));
		// 對照組的摘要另外讀（/api/benchmark），讀到之後再畫一次
		this.controlLine(data[1]).then(function(t) { if (t) box.replaceChildren(self.renderBody(data[1], acme)); });
		poll.add(function() {
			return L.resolveDefault(callStatus(), {}).then(function(st) {
				return self.controlLine(st).then(function() { box.replaceChildren(self.renderBody(st, acme)); });
			});
		}, 10);
		return E([], [E('h2', {}, _('黑潮 DNS · 狀態')), box, common.footer({ open: true })]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
