'use strict';
'require view';
'require form';
'require ui';
'require kuroshio.ui as common';

var LABELS = {
	cloudflare: 'Cloudflare', cloudfront: 'Amazon CloudFront', fastly: 'Fastly', gcore: 'Gcore', azure: 'Azure Front Door / CDN',
	akamai: 'Akamai', other: _('其他 CDN'), cdnetworks: 'CDNetworks', tencent: _('騰訊雲 CDN / EdgeOne'),
	alibaba: _('阿里雲 CDN'), wangsu: _('網宿'), bytedance: _('字節跳動 BytePlus'), apple: 'Apple CDN'
};
// 停止營運、3.8.0 移除的：舊設定檔還留著這幾段，不顯示
var RETIRED = { edgio: 1, stackpath: 1 };
var ANYCAST = { cloudflare: 1, cloudfront: 1, fastly: 1, gcore: 1, azure: 1 };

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
		return Promise.all([common.loadDefaults(), common.ready]).then(function(r) { return r[0]; });
	},

	render: function() {
		var pro = common.isPro();
		var m, s, o;
		var num = function(name, title, path, desc, dt) { return common.num(s, null, name, title, path, desc, dt); };

		m = new form.Map('kuroshio', _('黑潮 DNS · CDN 台灣節點'),
			_('Cloudflare、CloudFront 等常把台灣用戶導去國外機房。這裡把答案換成台北、高雄節點，並先用 HTTPS 實際連線驗證網站能正常運作才換；Akamai 等 DNS 分流型 CDN 則帶台灣網段的 ECS 找出更近的節點。'));

		// ---------------- 總開關與驗證 ----------------
		s = m.section(form.NamedSection, 'cdn', 'cdn', _('節點置換'));
		if (pro) {
			s.tab('verify', _('驗證'));
			s.tab('pool', _('節點池'));
			s.tab('cross', _('跨 CDN 備援'));
			s.tab('misc', _('其他'));
		}
		// 專業模式有分頁，基本選項放在第一個分頁
		var add = function(cls, name, title, desc) { return pro ? s.taboption('verify', cls, name, title, desc) : s.option(cls, name, title, desc); };

		o = add(form.Flag, 'enabled', _('啟用 CDN 台灣節點置換'));
		o.rmempty = false;

		o = add(form.ListValue, 'trial_mode', _('未驗證的網站'),
			_('還沒驗證過的網站要怎麼回答。「先回原始結果」最穩：驗證通過後下一次查詢才換台灣節點。'));
		o.value('original', _('先回原始結果，驗證通過才換（推薦）'));
		o.value('alias', _('先換台灣節點，驗證失敗再改回'));
		o.default = common.def('cdn.trialMode') || 'original';

		o = add(form.ListValue, 'v6_policy', _('沒有台灣 IPv6 節點時'));
		o.value('drop', _('丟棄該 CDN 的 IPv6 位址（避免 IPv6 繞回國外，推薦）'));
		o.value('keep', _('保留'));
		o.default = common.def('cdn.v6Policy') || 'drop';

		// 積極台灣節點（3.5.2，預設開）
		o = add(form.Flag, 'tw_first', _('積極台灣節點'),
			_('盡可能轉向台灣節點：CDN 網站的 IPv6 換不到台灣節點、IPv4 已經是驗證過的台灣節點時，先不回 IPv6 的位址（AAAA 回空答案、HTTPS 記錄拿掉 IPv6 提示，60 秒後重新判斷），讓裝置改走 IPv4 的台灣節點；手機、電腦有 IPv6 時會先走 IPv6，不這樣做會繞去國外。IPv4 也換不到台灣、還在驗證，或 IPv4 的台灣節點很塞（健檢量到兩成以上連不上、延遲明顯比平常或比 IPv6 高、節點池空了）時照常回 IPv6。只影響黑潮認得的 CDN 網域，只有 IPv6 的服務不受影響。'));
		o.default = common.def('cdn.twFirst') === false ? '0' : '1';
		o.rmempty = false;

		// IPv6 比較慢時先走 IPv4（3.7.0，預設開）
		o = add(form.Flag, 'v6_slow_skip', _('IPv6 比較慢時先走 IPv4'),
			_('同一個網站（不限 CDN）的 IPv6 明顯比 IPv4 慢，或 IPv6 連不上、IPv4 可以時，先不回 IPv6 的位址，讓裝置走 IPv4；手機、電腦有 IPv6 時會先走 IPv6，不這樣做會一直走比較慢的那條。用黑潮本來就會量的延遲判斷，不多發測試；IPv6 恢復後自動照常回，沒把握時也照常回。偏好 IPv6 優先，或家裡有只用 IPv6 的裝置時關掉。'));
		o.default = common.def('cdn.v6SlowSkip') === false ? '0' : '1';
		o.rmempty = false;
		// 節點故障時立刻換備用（3.7.0，預設開）
		o = add(form.Flag, 'watch', _('節點故障時立刻換備用'),
			_('每 30 秒看一次正在用的節點還連不連得上（小機器 60 秒），壞了馬上換這個網站驗證過的另一個節點，都沒有就照原本的答案；恢復後自動用回來。只看有人在用的，沒有人用就不看。開著時，換過節點的答案最多讓裝置記 60 秒。'));
		o.default = common.def('cdn.watch') === false ? '0' : '1';
		o.rmempty = false;

		if (pro) {
			var t = function(tab, name, title, path, desc, dt) { return common.num(s, tab, name, title, path, desc, dt); };
			t('verify', 'trial_ttl', _('未驗證時的 TTL（秒）'), 'cdn.trialTtl');
			t('verify', 'verify_ok_hours', _('驗證通過有效時間（小時）'), 'cdn.verifyOkHours', _('熱門網域到期前會自動複驗。'));
			t('verify', 'verify_fail_hours', _('驗證失敗後重試（小時）'), 'cdn.verifyFailHours', _('每次失敗加倍。'));
			t('verify', 'verify_fail_max_days', _('重試間隔上限（天）'), 'cdn.verifyFailMaxDays');
			t('verify', 'verify_timeout_ms', _('驗證逾時（毫秒）'), 'cdn.verifyTimeoutMs');
			t('verify', 'verify_concurrency', _('同時驗證數'), 'cdn.verifyConcurrency');
			// 新網域很多時的驗證節流（3.5.0 F12）
			o = s.taboption('verify', form.Flag, 'verify_pacing', _('新網域很多時 CDN 驗證自動減量'),
				_('每分鐘的驗證有上限，並依黑潮自己用掉的 CPU 自動調整（55% 以上減半、30% 以下慢慢加回）。名額用完或 CPU 很忙時只問過 1 次的網域先不驗證（照常回原本的答案），問過 2 次以上的照常驗證；壓力解除後幾分鐘自己恢復。關掉＝只有小機器有每分鐘 30 個的上限。'));
			o.default = common.def('cdn.verifyPacing') === false ? '0' : '1';
			o.rmempty = false;
			o = s.taboption('verify', form.Value, 'verify_per_min', _('CDN 驗證每分鐘上限'),
				_('留空 = 自動：小機器 30；沒有 AES 指令的（MT7621 類）核心數 × 30；有 AES 的核心數 × 60、最多 480。範圍 6～1200。'));
			o.rmempty = true;
			o.placeholder = _('自動（%s）').format(common.def('cdn.verifyPerMin') != null ? common.def('cdn.verifyPerMin') : 'auto');
			o.validate = function(id, v) { return !v || v === 'auto' || (/^\d+$/.test(v) && +v >= 6 && +v <= 1200) || _('請填 6～1200 的整數，或留空（自動）'); };
			t('verify', 'nearest_min_gain_ms', _('沒有台灣 POP 時最少快幾毫秒才換'), 'cdn.nearestMinGainMs', _('Fastly 等：換到鄰近國家節點的門檻。'));

			t('pool', 'serve_count', _('每次回幾個台灣 IP'), 'cdn.serveCount');
			t('pool', 'min_pool', _('可用節點少於幾個就重建'), 'cdn.minPool');
			t('pool', 'health_interval_min', _('節點池健檢間隔（分鐘）'), 'cdn.healthIntervalMin');
			t('pool', 'quality_interval_min', _('鄰近節點品質重測（分鐘）'), 'cdn.qualityIntervalMin', _('Fastly：海纜壅塞、掉包變多時自動換 POP。'));

			o = s.taboption('cross', form.Flag, 'cross_enabled', _('啟用跨 CDN 備援'),
				_('原本的 CDN 在台灣沒有節點（例如 Fastly）時，測試同一個網站是不是也放在 Cloudflare、CloudFront、Azure、Akamai 的台灣節點上；憑證與網頁內容都一致才採用。'));
			o.default = common.def('cdn.cross.enabled') === false ? '0' : '1';
			o.rmempty = false;
			o = s.taboption('cross', form.Flag, 'cross_request_score', _('握手也要比較快才換'),
				_('原本的條件都通過之後，再比連線＋TLS 握手的時間（不含網站自己產生內容的時間）：比原站快 5% 以上才採用；已經在用的，差 10% 以內都留著。關掉＝3.4.x：只看 TCP 連線的延遲。'));
			o.default = common.def('cdn.cross.requestScore') === false ? '0' : '1';
			o.rmempty = false;
			t('cross', 'cross_min_orig_ms', _('原本延遲超過幾毫秒才嘗試'), 'cdn.cross.minOrigMs');
			t('cross', 'cross_recheck_hours', _('複驗間隔（小時）'), 'cdn.cross.recheckHours');
			t('cross', 'cross_fail_days', _('失敗後幾天再試'), 'cdn.cross.failDays');
			t('cross', 'cross_akamai_max_ms', _('Akamai 台灣節點延遲上限（毫秒）'), 'cdn.cross.akamaiMaxMs');
			t('cross', 'cross_concurrency', _('同時測試數'), 'cdn.cross.concurrency');

			o = s.taboption('misc', form.Flag, 'multi_cdn', _('尊重多來源 CDN'),
				_('網站自己在多家 CDN 之間分流時，每一家各自驗證、各自換成那一家的台灣節點，不硬綁其中一家，也不替它換到別家；網站換了 CDN 或第一層 CNAME 時，舊的跨 CDN 與 ECS 結果失效、重新驗證。關掉＝3.4.x 的行為。'));
			o.default = common.def('cdn.multiCdn') === false ? '0' : '1';
			o.rmempty = false;
			t('misc', 'max_entries', _('CDN 網域資料庫上限（筆）'), 'cdn.maxEntries', _('記憶體較小的機器可以調低。'));
			t('misc', 'db_disk_budget_kb', _('CDN 網域資料的磁碟預算（KB）'), 'cdn.dbDiskBudgetKB', _('留空 = 自動：狀態目錄所在的儲存空間小於 64 MB（路由器的 Flash）時用總容量的 30%，超過時淘汰最久沒用的網域，把空間留給過濾清單的本機副本；64 MB 以上不限。0 = 不限。下限 512 KB。'));
		}

		// ---------------- 各家 CDN ----------------
		s = m.section(form.GridSection, 'cdn_provider', _('各家 CDN'),
			_('任播型（Cloudflare、CloudFront、Fastly、Gcore、Azure）用 IP 置換；DNS 分流型（Akamai 等）用 ECS 找台灣節點。'));
		s.anonymous = false;
		s.addremove = false;
		s.filter = function(sid) { return !RETIRED[sid]; };
		s.sectiontitle = function(sid) { return LABELS[sid] || sid; };

		o = s.option(form.DummyValue, '_type', _('類型'));
		o.cfgvalue = function(sid) { return ANYCAST[sid] ? _('任播 · IP 置換') : _('DNS 分流 · ECS'); };
		o.modalonly = false;
		o = s.option(form.Flag, 'enabled', _('啟用'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;
		if (pro) {
			o = s.option(form.Flag, 'ecs', _('用 ECS 找台灣節點'));
			o.modalonly = true;
			o = s.option(form.Value, 'serve_count', _('每次回幾個 IP'));
			o.datatype = 'uinteger';
			o.placeholder = String(common.def('cdn.serveCount') || 4);
			o.modalonly = true;
			o = s.option(form.DynamicList, 'seed_v4', _('種子節點（IPv4）'), _('節點池還沒建立前先用這些台灣 IP，每日工作會自動更新節點池。'));
			o.datatype = 'ip4addr';
			o.modalonly = true;
		}

		// ---------------- ECS ----------------
		s = m.section(form.NamedSection, 'ecs', 'ecs', _('ECS 突破（DNS 分流型 CDN）'),
			_('帶不同的台灣網段（沒有夠近的再帶鄰近國家的）去問支援 ECS 的 DNS，找到明顯更近且 HTTPS 驗證通過的節點才換。本機對外 IP 的 /24 會自動放在最前面。'));
		o = s.option(form.DynamicList, 'tw_subnet', _('台灣網段'), _('放你用戶實際所在的 ISP 網段效果最好。'));
		o.datatype = 'cidr4';
		// 自己收集節點（3.7.0，預設開）
		o = s.option(form.Flag, 'learn', _('自己收集各家 CDN 的節點'),
			_('全部 CDN（沒收錄的也算）都找更近的節點：先用台灣網段問，沒有夠近的再問鄰近國家，挑品質最好的。找到的節點會留著給同一家 CDN 的其他網站試，每個網站都要用 HTTPS 驗證過才換；連不上或一直很慢的才淘汰。原本就快的網站不動。'));
		o.default = common.def('cdn.ecs.learn') === false ? '0' : '1';
		o.rmempty = false;
		o = s.option(form.DynamicList, 'near_subnet', _('鄰近國家網段'),
			_('台灣問不到夠近的節點時才問。預設依序是香港、沖繩、福岡、大阪、東京、首爾、馬尼拉、新加坡、廣東。'));
		o.datatype = 'cidr4';
		o.depends('learn', '1');
		if (pro) {
			o = s.option(form.DynamicList, 'resolver', _('支援 ECS 的 DNS'), _('Cloudflare 1.1.1.1 不支援 ECS。'));
			num('min_gain_ms', _('至少快幾毫秒'), 'cdn.ecs.minGainMs');
			num('min_gain_ratio', _('且至少快幾成'), 'cdn.ecs.minGainRatio', _('0.3 = 30%'), 'ufloat');
			num('result_hours', _('結果有效時間（小時）'), 'cdn.ecs.resultHours');
			num('concurrency', _('同時查詢數'), 'cdn.ecs.concurrency');
		}

		// ---------------- 線路與服務觀測（3.8.0，預設開） ----------------
		s = m.section(form.NamedSection, 'linewatch', 'linewatch', _('線路與服務觀測'),
			_('在同一條線路上，把「原本的節點」與「黑潮給的節點」各量一次，看得到差多少；線路不穩時提早檢查、縮短答案的有效時間，確認有更好的節點才換。結果在儀表板與公開頁的「線路」看得到。'));
		o = s.option(form.Flag, 'enabled', _('啟用'),
			_('會定時連到正在使用的 CDN 節點做完整檢查，並讀取 RIPE Atlas 與各家官方狀態頁的公開資料（那些網站看得到這台的對外 IP，看不到你查過哪些網域）。機器資源不足時可以關掉；關掉之後節點連不上時仍會自動換備用。'));
		o.default = common.def('linewatch.enabled') === false ? '0' : '1';
		o.rmempty = false;
		o = s.option(form.Flag, 'alert', _('線路變慢時提早因應'),
			_('正在用的節點持續變慢時，把答案的有效時間從 60 秒縮短到 20 秒，確認有更好的節點才換過去，恢復後自動換回。關掉＝只量測、只顯示。'));
		o.default = common.def('linewatch.alert') === false ? '0' : '1';
		o.rmempty = false;
		o.depends('enabled', '1');
		o = s.option(form.ListValue, 'speed', _('下載速度檢查'),
			_('用 CDN 業者自己提供的測速檔，每次最多 512 KB。有些節點反應很快但下載很慢，只看延遲看不出來。'));
		o.value('observe', _('慢到不能用、而且有快很多的節點才換（推薦）'));
		o.value('switch', _('比平常慢很多也換'));
		o.value('off', _('不測'));
		o.default = common.def('linewatch.speed') || 'observe';
		o.depends('enabled', '1');
		o = s.option(form.Flag, 'public', _('在公開頁顯示'),
			_('內容跟這裡的「線路」分頁一樣。服務對外開放時，使用者太少的網站不寫名稱與節點；不含這台的對外 IP 與裝置。'));
		o.default = common.def('linewatch.public') === false ? '0' : '1';
		o.rmempty = false;
		o.depends('enabled', '1');
		if (pro) {
			o = s.option(form.Flag, 'ext_status', _('讀取官方狀態頁'),
				_('各家 CDN 與常用服務自己公布的狀態。只用來顯示與提早檢查，不會直接換節點。'));
			o.default = common.def('linewatch.external.status') === false ? '0' : '1';
			o.rmempty = false;
			o.depends('enabled', '1');
			o = s.option(form.Flag, 'ext_atlas', _('讀取 RIPE Atlas'),
				_('同一家電信其他公開探測點的出國延遲，用來判斷是不是整家電信的線路變慢。'));
			o.default = common.def('linewatch.external.atlas') === false ? '0' : '1';
			o.rmempty = false;
			o.depends('enabled', '1');
			o = s.option(form.DynamicList, 'ext_skip', _('不讀取的來源'), _('來源代號，例如 zoom。'));
			o.depends('enabled', '1');
			o = s.option(form.Value, 'daily_mb', _('監控每天最多用多少流量（MB）'),
				_('網站檢查、測速、外部資料加起來。留空 = 自動：一般機器 80、小機器 25；0 = 不限。用到八成先停測速與外部資料，用完後只確認連不連得上。'));
			o.placeholder = _('自動');
			o.rmempty = true;
			o.validate = function(id, v) { return !v || v === 'auto' || /^\d+$/.test(v) || _('請填 0 以上的整數，或留空（自動）'); };
			o.depends('enabled', '1');
			o = s.option(form.Value, 'speed_daily_mb', _('其中測速最多用多少（MB）'),
				_('留空 = 自動：一般機器 24、小機器 10。0 = 不測。'));
			o.placeholder = _('自動');
			o.rmempty = true;
			o.validate = function(id, v) { return !v || v === 'auto' || /^\d+$/.test(v) || _('請填 0 以上的整數，或留空（自動）'); };
			o.depends('enabled', '1');
			o = s.option(form.ListValue, 'lite', _('減量'), _('減量時檢查的網站比較少、間隔比較長，功能都還在。'));
			o.value('auto', _('自動（跟著小機器判斷）'));
			o.value('1', _('減量'));
			o.value('0', _('不減量'));
			o.default = 'auto';
			o.depends('enabled', '1');
		}

		// ---------------- 工具：節點池、網域 ----------------
		var poolBox = E('div', {}, E('em', {}, _('讀取中…')));
		var loadPools = function() {
			return common.api('/api/cdn/pools').then(function(r) {
				poolBox.innerHTML = '';
				if (!r || r.ok === false) { poolBox.appendChild(common.T('em', {}, (r && r.error) || _('服務未啟動'))); return; }
				var rows = Object.keys(r.result || {}).map(function(k) {
					var p = r.result[k];
					var ok4 = (p.v4 || []).filter(function(x) { return !x.bad; });
					return E('tr', { 'class': 'tr' }, [
						common.T('td', { 'class': 'td' }, LABELS[k] || k),
						common.T('td', { 'class': 'td' }, '%d / %d'.format(ok4.length, (p.v4 || []).length)),
						common.T('td', { 'class': 'td' }, String((p.v6 || []).length)),
						common.T('td', { 'class': 'td' }, ok4.slice(0, 4).map(function(x) { return x.ip + (x.ms != null ? ' (' + Math.round(x.ms) + 'ms)' : ''); }).join(', ') || '-'),
						common.T('td', { 'class': 'td' }, p.scan ? 'TW %d · Global %d · Dead %d'.format(p.scan.tw, p.scan.global, p.scan.dead) : '-')
					]);
				});
				poolBox.appendChild(E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, _('CDN')), E('th', { 'class': 'th' }, _('IPv4 可用 / 全部')), E('th', { 'class': 'th' }, _('IPv6')),
						E('th', { 'class': 'th' }, _('最快節點')), E('th', { 'class': 'th' }, _('/24 掃描'))
					])
				].concat(rows)));
			});
		};

		var nameIn = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'www.example.com', 'style': 'max-width:22em' });
		var policy = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': 'auto' }, _('自動驗證')), E('option', { 'value': 'always' }, _('一律置換')), E('option', { 'value': 'never' }, _('永不置換'))
		]);
		var out = E('div');
		var show = function(r) {
			out.innerHTML = '';
			if (!r || r.ok === false) return common.notify(r);
			var body = JSON.stringify(r.result, null, 2);
			// 3.6.8：結果一鍵複製（給 AI）
			out.appendChild(E('button', { 'class': 'btn cbi-button', 'click': function() {
				common.copyText(_('黑潮 DNS 網域工具：%s（%s）').format(nameIn.value.trim(), new Date().toLocaleString()) + '\n' + body);
			} }, _('複製結果（給 AI）')));
			out.appendChild(common.pre(body));
		};
		var name = function() { var v = nameIn.value.trim().toLowerCase(); if (!v) ui.addNotification(null, E('p', {}, _('請輸入網域')), 'warning'); return v; };
		var btn = function(label, fn, cls) { return E('button', { 'class': 'btn cbi-button ' + (cls || ''), 'click': ui.createHandlerFn(null, fn) }, label); };

		var tools = E([], [
			E('div', { 'class': 'cbi-section kuroshio-sec' }, [
				E('h3', {}, _('台灣節點池')),
				E('p', { 'class': 'cbi-section-descr' }, _('每天 05:30 重建，每 30 分鐘健檢。')),
				poolBox,
				E('div', { 'style': 'margin-top:.5em;display:flex;gap:.5em;flex-wrap:wrap' }, [
					btn(_('重新整理'), loadPools),
					btn(_('立即重建節點池'), function() { return common.action('/api/jobs/run', { name: 'cdn-pool' }).then(function(r) { common.notify(r, _('已排入背景執行，完成後自動套用')); }); }, 'cbi-button-action')
				])
			]),
			E('div', { 'class': 'cbi-section kuroshio-sec' }, [
				E('h3', {}, _('網域工具')),
				E('p', { 'class': 'cbi-section-descr' }, _('追蹤一個網域的完整解析過程，或手動指定要不要換台灣節點。')),
				E('div', { 'style': 'display:flex;gap:.5em;flex-wrap:wrap;align-items:center' }, [
					nameIn,
					btn(_('追蹤'), function() { var n = name(); if (n) return common.api('/api/trace', { name: n, type: 'A' }).then(show); }, 'cbi-button-action'),
					btn(_('為什麼沒換到台灣'), function() { var n = name(); if (n) return common.api('/api/cdn/explain', { name: n }).then(show); }),
					btn(_('重新驗證'), function() { var n = name(); if (n) return common.action('/api/cdn/verify', { name: n, family: 4 }).then(show); }),
					btn(_('ECS 突破'), function() { var n = name(); if (n) return common.action('/api/cdn/ecs', { name: n }).then(show); }),
					policy,
					btn(_('套用策略'), function() { var n = name(); if (n) return common.action('/api/cdn/policy', { name: n, policy: policy.value }).then(show); })
				]),
				out
			])
		]);

		window.setTimeout(loadPools, 100);
		return m.render().then(function(node) { return E([], [common.modeBar(), node, tools, common.footer()]); });
	}
});
