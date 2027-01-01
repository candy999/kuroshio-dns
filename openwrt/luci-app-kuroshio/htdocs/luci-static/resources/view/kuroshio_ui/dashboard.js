'use strict';
'require view';
'require ui';
'require kuroshio.ui as common';

// 儀表板：跟公開頁、Windows 設定頁共用同一份 kuroshio/dashboard.js（套件從 data/dashboard/ 安裝進來）。
// 資料經 rpcd（kuroshio.api）轉送到本機管理 API，是完整資料（排行不受公開頁的人數門檻限制）；
// 公開頁關著也能用，不需要開任何埠。圖表在瀏覽器畫，路由器只給 JSON。

// 瀏覽器快取：LuCI 用固定的 ?v=（LuCI 本身的版本）載入外掛的檔案，升級黑潮之後瀏覽器可能還拿到舊的 common.js，
// 新功能就會按了沒反應。版本對不上時重新下載本外掛的所有檔案（更新瀏覽器快取）再重新整理一次；還是對不上就提示
var BUILD = '3.8.0';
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
		return common.dashLoad();
	},

	render: function(ok) {
		var root = common.dashRoot('kuroshio-dashboard');
		if (ok) {
			var KD = window.KuroshioDashboard;
			KD.mount(root, {
				adapter: KD.callAdapter(common.dashCall.bind(common)),
				sections: KD.ADMIN_SECTIONS,
				idPrefix: 'kd-',
				rich: true,
				toolbar: true,
				domainsMode: 'server',
				showErrors: true,
				// 數字點下去看查詢紀錄（3.7.0）
				onLog: function(f) { var u = common.qlogUrl(f); if (u) window.location.href = u; },
				refreshMs: 15000
			});
		} else {
			root.appendChild(common.dashMissing());
		}
		return E([], [
			E('h2', {}, _('黑潮 DNS · 儀表板')),
			E('p', { 'class': 'cbi-section-descr' },
				_('查詢量、加速成效、上游、CDN 台灣節點與網域資料庫、過濾規則、排程工作。資料直接從路由器上的服務讀取（完整資料，不受公開頁的人數門檻限制）；公開網頁關著也看得到，不需要開任何埠。')),
			root,
			common.footer()
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
