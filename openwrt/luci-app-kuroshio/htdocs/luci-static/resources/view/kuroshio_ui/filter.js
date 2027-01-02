'use strict';
'require view';
'require form';
'require fs';
'require ui';
'require uci';
'require dom';
'require kuroshio.ui as common';

var RULES = '/etc/kuroshio/custom-rules.txt';
// 這個版本的預設自訂規則（套件附帶，升級時更新）
var DEFAULT_RULES = '/usr/share/kuroshio/default-custom-rules.txt';
var CONF = 'kuroshio';
// 自訂網域對應兩欄的格式（跟設定頁 data/admin/fields.json 的 rewrites 同一套；核心載入時會再檢查一次）
var REWRITE_DOMAIN = /^(?:\*\.)?(?!.*\.\d+\.?$)(?!\d+$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$/;
var REWRITE_ANSWER = /^(?:(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*|(?!.*\.\d+\.?$)(?!\d+$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?)$/;

/** 換行統一、去掉結尾空白再比較（記事本存成 CRLF 也算一樣） */
function sameText(a, b) {
	var n = function(t) { return String(t || '').replace(/\r\n/g, '\n').replace(/\s+$/, ''); };
	return n(a) === n(b);
}

/** UCI 的 filter_list 區段 → restorePlan 用的格式 */
function currentLists() {
	return uci.sections(CONF, 'filter_list').map(function(x) {
		var p = x.protect;
		return { ref: x['.name'], name: x.name, url: x.url, category: x.category, enabled: x.enabled !== '0',
			protect: (p == null || p === '') ? undefined : p === '1', bypass: x.bypass === '1',
			probe: (x.probe == null || x.probe === '') ? undefined : x.probe === '1' };
	});
}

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
		return Promise.all([
			common.loadDefaults(),
			L.resolveDefault(fs.read(RULES), ''),
			common.ready
		]);
	},

	render: function(data) {
		var self = this;
		var rules = data[1] || '';
		var pro = common.isPro();
		var m, s, o;

		m = new form.Map('kuroshio', _('黑潮 DNS · 廣告過濾'),
			_('判定順序：自訂規則是最高原則，命中就不看任何訂閱清單（白名單 @@ 也會蓋過所有清單）；沒有命中才看訂閱清單。支援 AdGuard / hosts 語法，也會檢查 CNAME 鏈。'));

		s = m.section(form.NamedSection, 'filter', 'filter', _('過濾'));
		o = s.option(form.Flag, 'enabled', _('啟用過濾'));
		o.rmempty = false;
		if (pro) {
			common.num(s, null, 'update_interval_hours', _('清單更新間隔（小時）'), 'filter.updateIntervalHours');
			common.num(s, null, 'blocked_ttl', _('被擋網域的 TTL（秒）'), 'filter.blockedTtl',
				_('裝置收到「被擋」的答案後記多久（0～3600，預設 60）。越長裝置重複查被擋網域的次數越少；解除封鎖後，裝置最多要等這麼久才會重新查詢（黑潮這邊立刻生效）。'));
			// 擋掉時怎麼回答（3.7.0）
			o = s.option(form.ListValue, 'blocking_mode', _('擋掉時怎麼回答'),
				_('選項跟 AdGuard Home 一樣。有些裝置拿到 0.0.0.0 會一直重連，可以改成「不存在」試試。回「拒絕」時，有些裝置會改問備用的 DNS，等於沒擋。登記中的下游黑潮一律用預設的回答方式。'));
			o.value('default', _('0.0.0.0／::（預設）'));
			o.value('nxdomain', _('不存在（NXDOMAIN）'));
			o.value('refused', _('拒絕（REFUSED）'));
			o.value('custom_ip', _('指定的 IP'));
			o.default = 'default';
			o = s.option(form.Value, 'blocking_ipv4', _('擋掉時回的 IPv4'), _('空白 = IPv4 查詢回空答案。'));
			o.datatype = 'ip4addr("nomask")';
			o.placeholder = '192.168.1.2';
			o.depends('blocking_mode', 'custom_ip');
			o = s.option(form.Value, 'blocking_ipv6', _('擋掉時回的 IPv6'), _('空白 = IPv6 查詢回空答案。'));
			o.datatype = 'ip6addr("nomask")';
			o.depends('blocking_mode', 'custom_ip');
			o = common.flag(s, null, 'relaxed_modifiers', _('寬鬆套用瀏覽器規則'), 'filter.relaxedModifiers',
				_('EasyList 這類瀏覽器清單有很多帶 $third-party、$script 修飾詞的規則。關閉（預設，同 AdGuard Home）= 略過這些規則；打開 = 整個網域封鎖，擋得更多但可能誤殺。'));
			// 內建一定通過的服務（3.5.0 F11）
			o = common.flag(s, null, 'protect_comm', _('內建服務與通訊類網域不被清單誤擋'), 'filter.protectComm',
				_('內建的六類服務就算被訂閱清單擋到也放行（自訂規則照樣優先）：推播（照常換台灣節點）；時間同步、連線偵測、憑證撤銷、地震速報（這四類也不改寫 CDN 答案）；系統與安全更新（照常換台灣節點，只保證不被誤擋）。清單擋掉整個 CDN 的規則（例如整個 CloudFront）也不採用。關掉＝新的五類照清單擋、照常改寫，擋整個 CDN 的規則照收。'));
		}

		// ---------------- 訂閱清單 ----------------
		s = m.section(form.GridSection, 'filter_list', _('訂閱清單'), _('分類一層一層往上疊：廣告為底，遙測疊在上面，惡意在最上層。同一個網域出現在多份清單時只算一次，歸到最上層的分類（例如同時在廣告與惡意清單 → 算惡意）。統計依分類分開計算。hosts 格式裡寫的 IP 一律不採用，只當成封鎖該網域。'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;
		s.nodescriptions = true;

		// 「新增」按鈕旁邊加「恢復預設清單」
		var addButtons = s.renderSectionAdd;
		s.renderSectionAdd = function() {
			var node = addButtons.apply(this, arguments);
			node.appendChild(E('button', {
				'class': 'cbi-button cbi-button-neutral', 'id': 'kuroshio-restore-lists', 'style': 'margin-left:.5em',
				'title': _('把訂閱清單改回這個版本的預設；自己加的清單會保留'),
				'click': ui.createHandlerFn(self, 'restoreLists', m)
			}, _('恢復預設清單')));
			return node;
		};

		o = s.option(form.Flag, 'enabled', _('啟用'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;
		o = s.option(form.Value, 'name', _('名稱'));
		o.rmempty = false;
		o = s.option(form.Value, 'url', _('網址'));
		o.rmempty = false;
		o.validate = function(id, v) { return /^https?:\/\/\S+$/.test(v) || _('請輸入 http:// 或 https:// 開頭的網址'); };
		o.textvalue = function(sid) {
			var v = String(this.cfgvalue(sid) || '');
			return common.esc(v.length > 60 ? v.slice(0, 57) + '…' : v);
		};
		o = s.option(form.ListValue, 'category', _('分類'));
		o.value('ads', _('廣告 / 追蹤'));
		o.value('telemetry', _('遙測 / 驗證'));
		o.value('malware', _('惡意 / 詐騙'));
		o.default = 'ads';
		if (pro) {
			o = s.option(form.ListValue, 'protect', _('保護'),
				_('記憶體不足時也不暫時停用。自動 = 惡意 / 詐騙類保護（例如 165 反詐騙），其他不保護。'));
			o.value('', _('自動'));
			o.value('1', _('保護'));
			o.value('0', _('不保護'));
			o.optional = true;
			// 3.4.0：繞過防護類的清單（擋加密 DNS／VPN／代理）。沒勾 = 不寫這個選項
			o = s.option(form.Flag, 'bypass', _('繞過防護'),
				_('這份是繞過防護類的清單。上游的 allow_downstream 開著時，不擋已登記的下游黑潮解析它自己的上游主機名稱。'));
			o.default = '0';
			o.rmempty = true;
			// 3.5.0 F10：每日評測的惡意網站探測能不能從這份抽網域。自動 = 不寫這個選項（惡意類抽；TW165、TWNIC-RPZ、新註冊網域、繞過防護不抽）
			o = s.option(form.ListValue, 'probe', _('探測抽樣'),
				_('每日評測的惡意網站探測能不能從這份的本機副本抽網域。自動 = 啟用中的惡意 / 詐騙類才抽；TW165、TWNIC-RPZ（台灣業者的 DNS 依法停止解析）、新註冊網域、繞過防護預設不抽。'));
			o.value('', _('自動'));
			o.value('1', _('抽'));
			o.value('0', _('不抽'));
			o.optional = true;
		}

		// ---------------- 自訂網域對應（3.7.0）----------------
		s = m.section(form.GridSection, 'rewrite', _('自訂網域對應'), _('內網服務用名字開：例如 nas.example.com 對應到 192.168.1.2。預設只回答區網的裝置，先於過濾、快取與上游。DNS 只能對應 IP，不能指定埠號；要用不同埠號的服務，請對應到反向代理那一台。*.lab.example.com 涵蓋所有子網域，不含 lab.example.com 本身；同一個網域可以寫好幾列（多個 IP）。最多 256 筆。'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;
		s.nodescriptions = true;
		o = s.option(form.Flag, 'enabled', _('啟用'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;
		o = s.option(form.Value, 'domain', _('網域'));
		o.rmempty = false;
		o.placeholder = 'nas.example.com';
		o.validate = function(id, v) { return REWRITE_DOMAIN.test(v) || _('網域欄只填網域，例如 nas.example.com 或 *.lab.example.com（中文網域請填 xn-- 開頭的寫法）'); };
		o = s.option(form.Value, 'answer', _('對應到（IP 或另一個網域）'), _('IPv4、IPv6 或另一個網域。DNS 只能對應 IP，不能指定埠號。'));
		o.rmempty = false;
		o.placeholder = '192.168.1.2';
		o.validate = function(id, v) { return REWRITE_ANSWER.test(v) || _('只填 IPv4、IPv6 或另一個網域；DNS 只能對應 IP，不能指定埠號'); };
		if (pro) {
			s = m.section(form.NamedSection, 'main', 'kuroshio', _('自訂網域對應的對象'));
			o = s.option(form.Flag, 'rewrites_public', _('也開放給外面'),
				_('預設關閉：從外面用 DoH／DoT 連進來的，當作沒有這些對應、照一般流程解析。打開後外面也會拿到這裡設的答案（包括區網的 IP）。前面有反向代理時，要先打開「信任 X-Forwarded-For」才分得出是不是從外面來的。'));
			o.default = '0';
			o.rmempty = false;
		}

		// ---------------- 自訂規則 ----------------
		s = m.section(form.NamedSection, 'filter', 'filter', _('自訂規則'),
			E([], [
				_('最高原則：這裡的規則永遠優先於所有訂閱清單。一行一條，例：||ads.example.com^ 封鎖、@@||good.example.com^ 白名單、! 或 # 開頭是註解。存檔後 3 秒內生效，不用重啟。'),
				E('br'),
				_('分類段落：用「! @begin 分類」開頭、「! @end」結尾，把一段規則標成 廣告 / 遙測 / 惡意（也可以寫 ads / telemetry / malware），統計就會歸到該分類；段落外的規則算「自訂」。標記本身是註解，AdGuard Home 也能直接讀。'),
				common.T('pre', { 'style': 'margin:.4em 0;font-size:12px' }, '! @begin 遙測\n||telemetry.example.com^\n! @end'),
				_('從 AdGuard Home 複製過來的規則可以直接用，也支援 $client（指定裝置）、$ctag、$denyallow、$dnstype、$dnsrewrite（改寫答案）、$important、$badfilter；這幾個修飾詞只在這裡有效，訂閱清單不能用。例：'),
				common.T('pre', { 'style': 'margin:.4em 0;font-size:12px' }, '||*^$client=192.168.1.50\n@@||example.com^$client=192.168.1.50\n||nas.example.com^$dnsrewrite=192.168.1.2')
			]));
		o = s.option(form.TextValue, '_rules');
		o.rows = 20;
		o.monospace = true;
		o.wrap = 'off';
		o.cfgvalue = function() { return rules; };
		o.write = function(sid, value) {
			value = String(value || '').replace(/\r\n/g, '\n');
			if (value === rules) return;
			rules = value;
			return fs.write(RULES, value.replace(/\n*$/, '\n')).then(function() { return checkRules(true); });
		};
		o.remove = function() { return this.write(null, ''); };
		var rulesOpt = o;

		// 逐行檢查（3.7.0）：哪一行寫錯、不支援、或不會生效。檢查的是已經存檔的內容；開這一頁與存檔後各檢查一次
		var chk = E('div', { 'id': 'kuroshio-rules-check' });
		var checkRules = function(quiet) {
			return L.resolveDefault(common.api('/api/filter/rules-check'), null).then(function(r) {
				var x = r && r.ok !== false && r.result;
				if (!x) return quiet ? null : common.notify(r || { ok: false, error: _('服務沒有回應') });
				var kids = [], bad = x.errors || 0, warn = x.warnings || 0;
				if (!bad && !warn)
					kids.push(E('p', {}, _('沒有發現問題：%d 條規則都有採用。').format(x.rules || 0)));
				else
					kids.push(E('p', { 'class': 'alert-message ' + (bad ? 'error' : 'warning') }, _('%d 行沒有採用、%d 行要留意；其他 %d 條照常生效。').format(bad, warn, x.rules || 0)));
				(x.files || []).forEach(function(f) {
					if (f.error) kids.push(common.T('p', {}, f.file + '：' + f.error));
					if (f.truncated) kids.push(common.T('p', {}, _('%s 太大，只檢查前面的部分。').format(f.file)));
					if (!(f.issues || []).length) return;
					kids.push(E('table', { 'class': 'table' }, [E('tr', { 'class': 'tr table-titles' }, [_('行'), _('規則'), _('原因')].map(function(h) { return common.T('th', { 'class': 'th' }, h); }))].concat(f.issues.map(function(i) {
						return E('tr', { 'class': 'tr' }, [
							common.T('td', { 'class': 'td' }, String(i.line)),
							common.T('td', { 'class': 'td', 'style': 'font-family:monospace;word-break:break-all' }, i.text),
							common.T('td', { 'class': 'td' }, (i.level === 'error' ? _('沒有採用：') : '') + i.message)
						]);
					}))));
					var more = (f.errors || 0) + (f.warnings || 0) - f.issues.length;
					if (more > 0) kids.push(E('p', {}, _('還有 %d 筆沒有列出，先修正上面的再檢查一次。').format(more)));
				});
				if (quiet && !bad && !warn) kids = [];
				dom.content(chk, kids);
			});
		};
		o = s.option(form.Button, '_check_rules', ' ', _('檢查已經存檔的規則：哪一行寫錯、不支援、或不會生效。'));
		o.inputtitle = _('檢查規則');
		o.inputstyle = 'action';
		o.cfgvalue = function() { return null; };
		o.write = o.remove = function() {};
		o.onclick = function() { return checkRules(false); };

		o = s.option(form.Button, '_reset_rules', ' ');
		o.inputtitle = _('恢復預設自訂規則');
		o.inputstyle = 'reset';
		o.cfgvalue = function() { return null; };
		o.write = o.remove = function() {};
		o.onclick = function() {
			ui.showModal(_('恢復預設自訂規則'), [
				E('p', {}, _('把自訂規則換成這個版本的預設規則。編輯框裡還沒儲存的修改也會被取代。')),
				common.T('p', {}, _('目前的內容會先備份成 %s（只保留最近一次）。').format(RULES + '.bak')),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, _('取消')), ' ',
					E('button', { 'class': 'btn cbi-button-negative', 'id': 'kuroshio-rules-confirm', 'click': ui.createHandlerFn(self, function() {
						ui.hideModal();
						return resetRules();
					}) }, _('恢復預設'))
				])
			]);
		};

		/** 編輯框與比較用的內容換成 text（已經寫進檔案了，存檔時不會再寫一次） */
		var showRules = function(text) {
			rules = String(text || '').replace(/\r\n/g, '\n');
			var w = rulesOpt.getUIElement('filter');
			if (w) w.setValue(rules);
			checkRules(true);
		};
		// 預設規則從套件附帶的檔案讀；讀不到時改請服務處理（服務會用執行檔內建的預設規則）
		var resetRules = function() {
			return L.resolveDefault(fs.read(DEFAULT_RULES), null).then(function(def) {
				if (def == null || !def.trim()) {
					return common.action('/api/filter/reset-rules').then(function(r) {
						var x = common.result(r);
						if (!x) return common.notify(r);
						return L.resolveDefault(fs.read(RULES), '').then(function(t) {
							showRules(t);
							common.notify(r, x.changed === false ? _('自訂規則已經是這個版本的預設，不需要變更。')
								: _('已恢復預設自訂規則，3 秒內生效。原本的內容備份在 %s').format(x.backup || RULES + '.bak'));
						});
					});
				}
				return L.resolveDefault(fs.read(RULES), null).then(function(cur) {
					if (cur != null && sameText(cur, def)) {
						showRules(def);
						return common.notify({}, _('自訂規則已經是這個版本的預設，不需要變更。'));
					}
					var backup = (cur == null) ? Promise.resolve() : fs.write(RULES + '.bak', cur);
					return backup.then(function() { return fs.write(RULES, def); }).then(function() {
						showRules(def);
						common.notify({}, cur == null ? _('已恢復預設自訂規則，3 秒內生效。')
							: _('已恢復預設自訂規則，3 秒內生效。原本的內容備份在 %s').format(RULES + '.bak'));
					});
				});
			}).catch(function(e) {
				common.notify({ ok: false, error: _('恢復預設自訂規則失敗：%s').format(e.message || e) });
			});
		};

		// ---------------- 檢查工具 ----------------
		var out = E('div');
		var input = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': 'ads.example.com', 'style': 'max-width:24em' });
		var device = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('裝置（選填：IP 或名稱）'), 'style': 'max-width:16em' });
		var check = function() {
			var name = input.value.trim();
			if (!name) return;
			var ask = { name: name };
			if (device.value.trim()) ask.client = device.value.trim();
			return common.api('/api/filter/check', ask).then(function(r) {
				if (!r || r.ok === false) return common.notify(r);
				var x = r.result || {};
				var verdict = x.action === 'block' ? _('會被封鎖') : x.action === 'allow' ? _('白名單放行') : x.action === 'rewrite' ? _('會被改寫') : _('沒有命中任何規則');
				if (x.answer) verdict += _('，回「%s」').format(x.answer);
				if (x.client) verdict += _('（裝置：%s）').format((x.client.name ? x.client.name + ' ' : '') + x.client.ip);
				else if (x.deviceRules) verdict += _('（有只套用在某些裝置的規則，這裡沒有算進去；要看某一台的結果請填裝置）');
				out.innerHTML = '';
				out.appendChild(E('p', {}, [common.T('strong', {}, verdict), document.createTextNode(x.rule ? ' — ' + x.rule : ''), x.tier ? '（' + (x.tier === 'custom' ? _('自訂規則') : _('訂閱清單')) + '）' : '']));
				out.appendChild(common.pre(JSON.stringify(x, null, 2)));
				// 3.6.8：結果一鍵複製（給 AI）
				out.appendChild(E('button', { 'class': 'btn cbi-button', 'click': function() {
					common.copyText(_('黑潮 DNS 過濾規則檢查：%s（%s）').format(name, new Date().toLocaleString()) + '\n' + _('結果：') + verdict + (x.rule ? ' — ' + x.rule : '') + '\n' + JSON.stringify(x, null, 2));
				} }, _('複製結果（給 AI）')));
			});
		};
		[input, device].forEach(function(i) { i.addEventListener('keydown', function(ev) { if (ev.key === 'Enter') { ev.preventDefault(); check(); } }); });

		var tools = E('div', { 'class': 'cbi-section kuroshio-sec' }, [
			E('h3', {}, _('規則檢查')),
			E('div', { 'style': 'display:flex;gap:.5em;flex-wrap:wrap' }, [
				input, device,
				E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': ui.createHandlerFn(this, check) }, _('檢查')),
				E('button', {
					'class': 'btn cbi-button',
					'click': ui.createHandlerFn(this, function() {
						return common.filterUpdate().then(function(r) { common.notify(r, r && r.changed === false ? _('訂閱清單沒有變化') : _('已重新下載訂閱清單')); });
					})
				}, _('立即更新清單'))
			]),
			out
		]);

		return m.render().then(function(node) {
			// 檢查結果放在「檢查規則」按鈕那一列下面
			var row = node.querySelector('[data-name="_check_rules"]');
			(row ? row.parentNode : node).insertBefore(chk, row ? row.nextSibling : null);
			checkRules(true);
			return E([], [common.modeBar(), node, tools, common.footer()]);
		});
	},

	/**
	 * 恢復預設清單：預設值來自 rpcd 的 defaults（kuroshio defaults --json），不寫死在介面裡。
	 * 先把表單裡還沒存的修改暫存，列出會改什麼，確認後改 UCI（暫存），再按「儲存並套用」生效
	 */
	restoreLists: function(m) {
		var defs = ((common.defaults || {}).filter || {}).lists;
		if (!Array.isArray(defs) || !defs.length)
			return common.notify({ ok: false, error: _('讀不到這個版本的預設清單（kuroshio defaults --json 沒有回應），沒有變更。') });
		return m.save(null, true).then(function() {
			var cur = currentLists();
			var own = E('input', { 'type': 'checkbox', 'id': 'kuroshio-restore-own' });
			var box = E('div', { 'id': 'kuroshio-restore-summary' });
			var plan = null;
			var okBtn = E('button', { 'class': 'btn cbi-button-negative', 'id': 'kuroshio-restore-confirm', 'click': ui.createHandlerFn(this, function() {
				if (!plan) return;
				ui.hideModal();
				return applyRestore(m, cur, plan);
			}) }, _('恢復預設清單'));
			var draw = function() {
				// 瀏覽器還在用升級前快取的 common.js（沒有這兩個函式）：說清楚原因，不要讓按鈕按了沒反應
				if (typeof common.restorePlan !== 'function' || typeof common.restoreSummary !== 'function') {
					plan = null;
					okBtn.disabled = true;
					dom.content(box, E('p', { 'class': 'alert-message warning' }, _('瀏覽器還在用升級前的介面檔案（快取）。請按 Ctrl+F5（Mac 是 Cmd+Shift+R）強制重新整理這一頁再試一次。')));
					return;
				}
				try {
					plan = common.restorePlan(cur, defs, own.checked);
					dom.content(box, common.restoreSummary(plan.changes));
					okBtn.disabled = !plan.changes.count;
				} catch (e) {
					plan = null;
					okBtn.disabled = true;
					dom.content(box, common.T('p', { 'class': 'alert-message error' }, _('無法比對目前的清單：%s').format(e && e.message || e)));
				}
			};
			own.addEventListener('change', draw);
			ui.showModal(_('恢復預設清單'), [
				E('p', {}, _('把訂閱清單改回這個版本的預設：名稱、網址、分類、啟用狀態與順序。網址不在預設裡的清單是你自己加的，會保留並排在預設清單後面（啟用狀態不變）。')),
				box,
				E('p', {}, E('label', {}, [own, ' ', _('一併移除我自己加的清單')])),
				E('p', { 'class': 'cbi-value-description' }, _('按下「恢復預設清單」後，還要按頁面下方的「儲存並套用」才會生效。')),
				E('div', { 'class': 'right' }, [E('button', { 'class': 'btn', 'click': ui.hideModal }, _('取消')), ' ', okBtn])
			]);
			draw();
		}, function(e) {
			common.notify({ ok: false, error: _('表單裡有格式不正確的欄位，請先修正：%s').format(e && e.message || e) });
		});
	}
});

/**
 * 依 restorePlan 改 UCI（暫存，還沒套用）。分兩次存：
 * 第一次新增、改值、排順序；第二次才刪除區段與選項（LuCI 同一次存檔裡有刪除時不會送出順序）
 */
function applyRestore(m, cur, plan) {
	var order = [], unset = [], unsetBypass = [], unsetProbe = [], keep = {};
	plan.result.forEach(function(r) {
		var sid;
		if (r.own) {
			sid = r.own.ref;
		} else {
			var d = r.def, old = r.from >= 0 ? cur[r.from] : null;
			sid = old ? old.ref : uci.add(CONF, 'filter_list');
			uci.set(CONF, sid, 'name', d.name);
			uci.set(CONF, sid, 'url', d.url);
			uci.set(CONF, sid, 'category', d.category);
			uci.set(CONF, sid, 'enabled', d.enabled ? '1' : '0');
			if (d.protect !== undefined) uci.set(CONF, sid, 'protect', d.protect ? '1' : '0');
			else if (old && old.protect !== undefined) unset.push(sid);
			// 繞過防護的標記照預設值（restorePlan 整理過的 def 沒有這一欄，看原始的預設 raw）
			if (r.raw && r.raw.bypass === true) uci.set(CONF, sid, 'bypass', '1');
			else if (old && old.bypass) unsetBypass.push(sid);
			// 惡意網站探測抽樣的標記（3.5.0 F10）：預設有寫就照寫，沒寫就拿掉
			if (r.raw && (r.raw.probe === true || r.raw.probe === false)) uci.set(CONF, sid, 'probe', r.raw.probe ? '1' : '0');
			else if (old && old.probe !== undefined) unsetProbe.push(sid);
		}
		if (r.from >= 0) keep[r.from] = true;
		order.push(sid);
	});
	order.forEach(function(sid) { uci.move(CONF, sid, null); });
	return uci.save().then(function() {
		cur.forEach(function(c, j) { if (!keep[j]) uci.remove(CONF, c.ref); });
		unset.forEach(function(sid) { uci.unset(CONF, sid, 'protect'); });
		unsetBypass.forEach(function(sid) { uci.unset(CONF, sid, 'bypass'); });
		unsetProbe.forEach(function(sid) { uci.unset(CONF, sid, 'probe'); });
		return uci.save();
	}).then(function() { return m.load(); }).then(function() { return m.reset(); }).then(function() {
		var ch = plan.changes;
		common.notify({}, _('已改成這個版本的預設清單（%d 項變更），按下方「儲存並套用」後生效。').format(ch.count));
	}).catch(function(e) {
		common.notify({ ok: false, error: _('恢復預設清單失敗：%s').format(e && e.message || e) });
	});
}
