'use strict';
'require view';
'require form';
'require poll';
'require ui';
'require uci';
'require kuroshio.ui as common';

// 功能、用語跟 Windows 設定頁（data/admin/community.js）一樣（規格 03 第 10 節）
var REL = { friend: _('好友'), out: _('等待對方同意'), 'in': _('待我審核'), none: '-' };
var CHANNEL = { doq: 'DoQ', dot: 'DoT', https: 'HTTPS' };
var KIND = { node: _('節點池'), site: _('網站驗證'), cross: _('跨 CDN'), upstream: _('上游 DNS') };
var MUTED = 'font-size:12px;opacity:.75';

// 好友回的文字（錯誤原因、機房、指紋）、網域、核心的提示一律當純文字（見 kuroshio/ui.js 的說明）
var T = common.T;

function fmtTime(t, mode) { return common.time(t, mode); }

function peerState(p) {
	if (p.rel === 'friend') return REL.friend;
	if (p.myBlock) return _('已封鎖');
	if (p.theirBlock) return _('對方已封鎖你');
	if (p.rel === 'none' && p.rejectedUntil && p.rejectedUntil > Date.now()) return _('已拒絕（%s 前不能再請求）').format(fmtTime(p.rejectedUntil, 'date'));
	if (p.rel === 'none' && p.theirRejectUntil && p.theirRejectUntil > Date.now()) return _('對方拒絕（%s 前不能再請求）').format(fmtTime(p.theirRejectUntil, 'date'));
	if (p.rel === 'none' && p.deletedAt) return _('已刪除');
	return REL[p.rel] || p.rel;
}

/** 狀態標籤的顏色（跟 Windows 設定頁一樣） */
function stateKind(p) {
	if (p.rel === 'friend') return 'ok';
	if (p.rel === 'in') return 'warn';
	if (p.myBlock || p.theirBlock) return 'err';
	return p.rel === 'out' ? 'warn' : 'off';
}

// 好友卡片的「業者」（3.6.7）：AS 號碼（業者名稱）。對方自報的 ASN 優先；沒有時用對方給的 ISP 群組
// （兩邊都開 community.shareIspGroup 才有）的主要 AS 號碼。台灣已知業者的 AS 號碼同 data/geo/tw-ip.json 的群組
var ISP_NAME = { cht: '中華電信', twm: '台灣大哥大', tstar: '台灣之星', fet: '遠傳', aptg: '亞太電信', kbro: '凱擘', cns: '中嘉寬頻', tbc: '台灣寬頻', cable: '有線電視寬頻', tanet: '學術網路', gsn: '政府網路' };
var ISP_ASNS = { cht: [3462, 17421, 17419, 131598], twm: [24158, 131614, 131647, 131648, 131649, 131650, 9924, 4636, 4747], tstar: [24157], fet: [9674, 18412, 4780, 9919, 24161], aptg: [17709, 24154, 24155, 7482, 131142], kbro: [38841], cns: [9416, 18042], tbc: [131596], cable: [24159, 131602, 131607, 131611, 131625, 131627, 132738, 18413, 9922, 17809, 18419, 24163, 24164, 24165, 18182], tanet: [1659, 17713, 17717, 131150, 18043, 7539, 18414, 9264, 18217, 24167, 9916, 17711, 17712, 17716, 18047, 18177, 18420, 38844, 38847, 38848, 63899], gsn: [4782] };
var ASN_ISP = {};
Object.keys(ISP_ASNS).forEach(function (g) { ISP_ASNS[g].forEach(function (a) { ASN_ISP[a] = g; }); });
/** 連線品質：抖動要連線兩次以上才有；掉包只有收到好友請求時量（3.6.11：沒量到的不寫成 0） */
function qualityLine(info) {
	if (info.rttMs == null) return '-';
	var more = [];
	if (info.jitterMs != null) more.push(_('抖動 %d').format(info.jitterMs));
	if (info.lossPct != null) more.push(_('掉包 %d%%').format(info.lossPct));
	return _('%d ms').format(info.rttMs) + (more.length ? '（' + more.join('、') + '）' : '');
}
/** 3.6.7：通訊位址（對方身分文件寫的 + 我手動指定的） */
function addrLine(p) {
	var list = (p.endpoints || []).slice();
	(p.manualEndpoints || []).forEach(function (e) { list.unshift(e + _('（手動）')); });
	return list.join('、');
}
function ispLine(info) {
	var g = info.asn ? ASN_ISP[info.asn] : info.isp;
	var a = info.asn || (ISP_ASNS[info.isp] || [])[0];
	var name = g ? (ISP_NAME[g] || g) : '';
	if (a) return 'AS' + a + (name ? '（' + name + '）' : '');
	return name;
}

/** 資料品質：各種資料的分數（有試過的才列） */
function quality(p) {
	var sc = p.scores || {};
	var parts = Object.keys(KIND).map(function(k) {
		var x = sc[k];
		if (!x || !((x.ok || 0) + (x.fail || 0) + (x.invalid || 0))) return null;
		return KIND[k] + ' ' + Math.round(100 * x.score) + '%' + (x.paused ? _('（暫停）') : '');
	}).filter(Boolean);
	return parts.length ? parts.join('、') : '-';
}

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
		return Promise.all([
			common.loadDefaults(),
			L.resolveDefault(common.api('/api/community/status'), null),
			L.resolveDefault(uci.load('kuroshio'), null),
			common.ready
		]);
	},

	/** 送出動作；成功後重新讀取全部面板。回傳 Promise<是否成功> */
	act: function(path, params, okText) {
		var self = this;
		return common.action(path, params).then(function(r) {
			var res = r && r.result;
			if (!r || r.ok === false) {
				ui.addNotification(null, T('p', {}, (r && r.error) || _('操作失敗')), 'danger');
				return false;
			}
			if (res && res.ok === false) {
				ui.addNotification(null, T('p', {}, res.reason || _('操作失敗')), 'warning');
				return self.refresh().then(function() { return false; });
			}
			ui.addNotification(null, T('p', {}, okText || _('完成')), 'info');
			return self.refresh().then(function() { return true; });
		});
	},

	/** 3.6.7：更改好友的通訊位址（對外的 HTTPS 埠號） */
	changeAddress: function(p) {
		var self = this;
		var input = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '8443', 'style': 'width:100%',
			'aria-label': _('位址'), 'value': (p.manualEndpoints || []).join(' ') });
		ui.showModal(_('更改 %s 的位址').format(p.domain), [
			common.T('p', {}, _('目前：%s').format(addrLine(p) || '-')),
			common.T('p', {}, _('對方黑潮對外的位址：只填埠號 = HTTPS（例如 8443）；DoT、DoQ 用別的埠時一起填，用空白分開（例如 8443 dot://%s:8853 doq://%s:8853）。會先連過去確認是對方的黑潮才儲存。留空 = 用對方身分文件寫的位址。').format(p.domain, p.domain)),
			input,
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, [_('取消')]), ' ',
				E('button', { 'class': 'btn cbi-button-action', 'click': ui.createHandlerFn(self, function() {
					ui.hideModal();
					return self.act('/api/community/address', { domain: p.domain, address: input.value.trim() },
						p.rel === 'friend' ? _('已更改位址並同步') : _('已更改位址並送出請求'));
				}) }, [_('確定')])
			])
		]);
	},

	/** 先跳確認視窗，按確認按鈕才送出 */
	confirmAct: function(title, text, okLabel, path, params, okText) {
		var self = this;
		ui.showModal(title, [
			T('p', {}, text),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, _('取消')), ' ',
				E('button', { 'class': 'btn cbi-button-negative', 'id': 'kuroshio-confirm', 'click': ui.createHandlerFn(self, function() {
					ui.hideModal();
					return self.act(path, params, okText);
				}) }, [okLabel])
			])
		]);
	},

	renderStatus: function(st) {
		if (!st || st.ok === false || !st.result) return E('div', { 'class': 'cbi-section kuroshio-sec' }, E('em', {}, _('服務沒有在執行，或社群模式沒有啟用。')));
		var s = st.result;
		if (!s.enabled) return E('div', { 'class': 'cbi-section kuroshio-sec' }, E('em', {}, _('社群模式沒有啟用：在下方打開並「儲存並套用」。')));
		var c = s.check || {}, ep = s.endpoints || {}, n = s.counts || {};
		var rows = [
			[_('狀態'), s.ready ? common.badge(_('就緒'), 'ok') : E('div', {}, [common.badge(_('未就緒'), 'err'),
				E('ul', { 'id': 'kuroshio-community-problems', 'style': 'margin:.3em 0 0 1.2em' }, (c.problems || []).map(function(p) { return T('li', {}, p); }))])],
			[_('網域'), s.domain || '-'],
			[_('公鑰指紋'), T('code', {}, s.fingerprint || '-')],
			[_('對外網址'), [ep.doh, ep.dot, ep.doq].filter(Boolean).join('　') || '-'],
			[_('憑證'), c.cert && c.cert.validTo ? _('%s 到期（剩 %d 天）').format(c.cert.validTo, c.cert.daysLeft) : '-'],
			[_('外部連線'), s.externalConfirmed ? _('已由 %s 於 %s 連入確認').format(s.externalConfirmed.from, fmtTime(s.externalConfirmed.at)) : _('還沒有其他節點連進來過（加好友時對方會回連驗證）')],
			[_('好友'), _('好友 %d　待我審核 %d　等待對方同意 %d　已封鎖 %d').format(n.friends || 0, n.incoming || 0, n.outgoing || 0, n.blocked || 0)],
			[_('自我檢查'), fmtTime(c.at)]
		];
		if (s.txt && s.txt.value && s.domain)
			rows.push([_('TXT 記錄（選用）'), E('div', { 'id': 'kuroshio-community-txt' }, [
				T('code', { 'style': 'word-break:break-all' }, s.txt.name + '  TXT  "' + s.txt.value + '"'),
				E('div', { 'style': MUTED }, _('有設定時好友會多比對一次金鑰（第二管道）；沒設定也可以。'))])]);
		if (s.rotation) rows.push([_('金鑰輪替'), _('已換新金鑰，舊金鑰到 %s 前仍有效（好友會自動更新）').format(fmtTime(s.rotation.until))]);
		return E('div', { 'class': 'cbi-section kuroshio-sec', 'id': 'kuroshio-community-status' }, [
			E('h3', {}, _('我的身分')),
			E('table', { 'class': 'table' }, rows.map(function(r) {
				return E('tr', { 'class': 'tr' }, [T('td', { 'class': 'td left', 'width': '25%' }, r[0]), E('td', { 'class': 'td left', 'style': 'overflow-wrap:anywhere' }, common.text(r[1]))]);
			})),
			E('div', { 'style': 'margin-top:.5em;display:flex;gap:.5em;flex-wrap:wrap' }, [
				E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, 'act', '/api/community/check', {}, _('已重新檢查')) }, _('重新檢查')),
				E('button', { 'class': 'btn cbi-button cbi-button-negative', 'click': ui.createHandlerFn(this, 'confirmAct', _('更換金鑰'),
					_('產生新的身分金鑰並通知所有好友（舊金鑰在過渡期內仍有效）。確定要更換嗎？'), _('更換金鑰'), '/api/community/rotate', {}, _('已更換金鑰並通知好友')) }, _('更換金鑰'))
			])
		]);
	},

	renderPeer: function(p) {
		var self = this, d = p.domain, info = p.info || {}, st = p.stats || {};
		var btn = function(label, path, params, cls, ok, confirmText) {
			var fn = confirmText ? ui.createHandlerFn(self, 'confirmAct', label, confirmText, label, path, params, ok)
				: ui.createHandlerFn(self, 'act', path, params, ok);
			return T('button', { 'class': 'btn cbi-button ' + (cls || ''), 'click': fn }, label);
		};
		var acts = [];
		if (p.rel === 'in') acts.push(btn(_('同意'), '/api/community/accept', { domain: d }, 'cbi-button-positive', _('已同意')),
			btn(_('拒絕'), '/api/community/reject', { domain: d }, '', _('已拒絕')),
			btn(_('封鎖'), '/api/community/block', { domain: d }, 'cbi-button-negative', _('已封鎖'), _('封鎖 %s？對方之後的請求一律不受理。').format(d)));
		else if (p.rel === 'friend') acts.push(btn(_('立即同步'), '/api/community/sync', { domain: d }, '', _('已同步')),
			btn(_('刪除'), '/api/community/delete', { domain: d }, 'cbi-button-negative', _('已刪除'), _('刪除好友 %s？').format(d)),
			btn(_('刪除並封鎖'), '/api/community/delete', { domain: d, block: '1' }, 'cbi-button-negative', _('已刪除並封鎖'), _('刪除並封鎖 %s？對方之後的請求一律不受理。').format(d)));
		else if (p.rel === 'out') acts.push(btn(_('取消'), '/api/community/delete', { domain: d }, '', _('已取消')));
		if (p.myBlock) acts.push(btn(_('解除封鎖'), '/api/community/unblock', { domain: d }, '', _('已解除封鎖')));
		else if (p.rel === 'none') acts.push(btn(_('加好友'), '/api/community/add', { domain: d }, 'cbi-button-action', _('已送出請求')));
		// 3.6.7：對方換了埠（例如 443 給別的服務用、改到 8443）→ 先確認新位址連得到才存，存了立刻重試
		if (!p.myBlock && p.rel !== 'in')
			acts.push(T('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(self, 'changeAddress', p) }, _('更改位址')));
		if (p.rel === 'none' && !p.myBlock) acts.push(btn(_('刪除紀錄'), '/api/community/forget', { domain: d }, 'cbi-button-negative', _('已刪除紀錄'),
			_('刪除 %s 的紀錄？之後對方再送請求會當成第一次。').format(d)));
		if (p.pendingKey) acts.push(btn(_('接受新金鑰'), '/api/community/accept-key', { domain: d }, '', _('已接受新金鑰'),
			_('確定是 %s 本人換的金鑰嗎？新指紋：%s').format(d, p.pendingKey.fingerprint || '-')));
		if (p.rel === 'friend') {
			var sel = E('select', { 'class': 'cbi-input-select kuroshio-channel', 'aria-label': _('指定管道'), 'style': 'width:auto' },
				[['', _('管道：自動')], ['doq', _('DoQ 優先')], ['dot', _('DoT 優先')], ['https', _('HTTPS 優先')]].map(function(o) {
					return T('option', { 'value': o[0] }, o[1]);
				}));
			sel.value = p.preferChannel || '';
			sel.addEventListener('change', function() {
				sel.disabled = true;
				self.act('/api/community/channel', { domain: d, channel: sel.value || 'auto' }, _('已指定管道')).then(function() { sel.disabled = false; });
			});
			acts.push(sel);
		}

		var hit = st.tried ? Math.round(100 * (st.ok || 0) / st.tried) + '%（' + st.ok + '/' + st.tried + '）' : '-';
		var kv = [
			[_('業者'), ispLine(info)],
			[_('機房'), info.colo || ''],
			// 3.6.7：對方在同步回應裡給的版本；同步成功過卻沒給的是 3.6.6 以前的版本
			[_('版本'), info.ver || (p.lastSyncOk ? _('3.6.6 或更舊') : '')],
			[_('位址'), addrLine(p)],
			[_('連線品質'), qualityLine(info)],
			// 3.6.8：「提供筆數」其實是上次同步收到幾筆，改成「上次同步」與「保存筆數」
			[_('上次同步'), p.lastSyncOk ? fmtTime(p.lastSyncOk) + _('，收到 %d 筆').format(st.offered || 0) + (st.invalid ? _('（違規 %d）').format(st.invalid) : '') : '-'],
			[_('保存筆數'), st.stored != null ? _('%d 筆').format(st.stored) : ''],
			[_('命中率'), hit],
			[_('資料品質'), quality(p)],
			[_('管道'), p.channel ? (CHANNEL[p.channel] || p.channel) + (p.preferChannel ? _('（指定 %s）').format(CHANNEL[p.preferChannel] || p.preferChannel) : '') : '-'],
			[_('加入'), p.invitedAt ? _('透過邀請碼，%s').format(fmtTime(p.invitedAt)) : (p.friendSince ? _('成為好友 %s').format(fmtTime(p.friendSince)) : '-')]
		];
		// 3.6.7：沒有資料的「業者」「機房」不顯示（以前一直是「-」：ASN、機房黑潮目前不填，ISP 群組要兩邊都開分享才有）
		kv = kv.filter(function (x) { return x[1] !== ''; });
		var notes = [];
		// 好友回的錯誤原因（存在核心，每次開頁都會顯示）：當純文字
		if (p.lastError) notes.push(E('div', { 'class': 'kuroshio-peer-error', 'style': 'color:#c00;font-size:12px' }, [T('span', {}, p.lastError), ' ',
			E('button', { 'class': 'btn cbi-button', 'style': 'padding:0 .6em;line-height:1.8em', 'click': function(ev) {
				ev.preventDefault();
				common.copyText([_('黑潮 DNS 好友同步錯誤（%s）').format(fmtTime(Date.now())), _('好友：') + d, _('錯誤：') + p.lastError,
					_('上次同步成功：') + fmtTime(p.lastSyncOk), _('下次重試：') + fmtTime(p.nextTry), _('管道：') + (p.channel || '-'), _('位址：') + addrLine(p),
					_('對方版本：') + ((p.info || {}).ver || '-')].join('\n'));
			} }, _('複製（給 AI）'))]));
		if (p.oldVersion) notes.push(E('div', { 'style': 'color:#b36b00;font-size:12px' }, _('對方版本較舊（v1），每 6 小時重試')));
		if (p.pendingKey) notes.push(T('div', { 'style': 'color:#b36b00;font-size:12px' }, _('對方換了金鑰，但沒有用舊金鑰簽名：確認是對方本人換的才接受。新指紋 %s').format(p.pendingKey.fingerprint || '-')));
		if (p.autoBlockAt) notes.push(T('div', { 'style': MUTED }, _('自動封鎖於 %s').format(fmtTime(p.autoBlockAt))));
		return E('div', { 'class': 'kuroshio-peer', 'data-domain': d, 'data-rel': p.rel,
			'style': 'border:1px solid rgba(127,127,127,.35);border-radius:6px;padding:.6em .8em;margin:.6em 0' }, [
			E('div', { 'style': 'display:flex;gap:.6em;align-items:center;flex-wrap:wrap' }, [
				T('strong', { 'style': 'font-family:monospace;word-break:break-all' }, d),
				common.badge(peerState(p), stateKind(p)),
				p.fingerprint ? T('span', { 'style': MUTED + ';font-family:monospace' }, String(p.fingerprint).slice(0, 19) + '…') : ''
			]),
			notes.length ? E('div', { 'style': 'margin-top:.3em' }, notes) : '',
			E('dl', { 'style': 'display:grid;grid-template-columns:repeat(auto-fill,minmax(13em,1fr));gap:.4em 1.2em;margin:.5em 0' }, kv.map(function(x) {
				return E('div', { 'style': 'min-width:0' }, [T('dt', { 'style': MUTED + ';font-weight:normal' }, x[0]), T('dd', { 'style': 'margin:0;overflow-wrap:anywhere' }, x[1])]);
			})),
			acts.length ? E('div', { 'class': 'kuroshio-peer-actions', 'style': 'display:flex;gap:.4em;flex-wrap:wrap;align-items:center' }, acts) : ''
		]);
	},

	renderPeers: function(peers) {
		var list = Array.isArray(peers) ? peers : [];
		if (!list.length) return E('em', {}, _('還沒有好友'));
		return E('div', { 'id': 'kuroshio-community-peers' }, list.map(L.bind(this.renderPeer, this)));
	},

	/** 我的邀請碼：只有這裡拿得到（其他 API 都沒有邀請碼本身） */
	loadInvite: function() {
		var self = this;
		return L.resolveDefault(common.api('/api/community/invite'), null).then(function(r) { self.drawInvite(r); });
	},

	drawInvite: function(r) {
		var self = this, box = this.inviteBox, res = r && r.result;
		// 核心回了錯誤（common.action 帶 rpcd=1：有 status）：照核心的原因寫（純文字）
		if (r && r.ok === false && r.status) {
			box.replaceChildren(T('em', {}, r.error || _('無法產生邀請碼')));
			return;
		}
		if (!r || r.ok === false || !res || (res.ok === undefined && !res.code)) {
			box.replaceChildren(E('em', {}, _('服務沒有在執行，或社群模式沒有啟用：啟用並「儲存並套用」後才有邀請碼。')));
			return;
		}
		if (!res.ok) {
			box.replaceChildren(T('em', {}, res.reason || _('無法產生邀請碼')));
			return;
		}
		var code = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'id': 'kuroshio-invite-code', 'readonly': 'readonly', 'value': res.code,
			'style': 'width:100%;font-family:monospace;font-size:12px' });
		var copy = function() {
			var done = function() { ui.addNotification(null, E('p', {}, _('已複製邀請碼')), 'info'); };
			// LuCI 常常用 http 開（不是安全環境，沒有 Clipboard API）：退回選取文字 + execCommand
			var legacy = function() {
				code.focus();
				code.select();
				var ok = false;
				try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
				if (ok) done(); else ui.addNotification(null, E('p', {}, _('無法自動複製，請手動選取邀請碼')), 'warning');
			};
			if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(res.code).then(done, legacy);
			legacy();
		};
		var refresh = function() {
			ui.showModal(_('重新產生邀請碼'), [
				E('p', {}, _('重新產生後，舊的邀請碼立刻失效（已經加入的好友不受影響）。確定要重新產生嗎？')),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': ui.hideModal }, _('取消')), ' ',
					E('button', { 'class': 'btn cbi-button-negative', 'id': 'kuroshio-invite-confirm', 'click': ui.createHandlerFn(self, function() {
						ui.hideModal();
						return common.action('/api/community/invite/refresh', {}).then(function(x) {
							self.drawInvite(x);
							if (x && x.result && x.result.ok) ui.addNotification(null, E('p', {}, _('已重新產生邀請碼，舊的已失效')), 'info');
						});
					}) }, _('重新產生'))
				])
			]);
		};
		var qr = res.qr ? E('img', { 'id': 'kuroshio-invite-qr', 'alt': _('我的邀請碼 QR 碼'), 'width': 160, 'height': 160,
			'style': 'background:#fff;padding:4px;border-radius:4px', 'src': 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(res.qr) }) : '';
		box.replaceChildren(E('div', {}, [
			res.ready ? '' : T('p', { 'style': 'color:#b36b00' }, _('社群模式還沒就緒（%s）：好友暫時無法用這個邀請碼加你。').format((res.problems || []).join('；'))),
			E('div', { 'style': 'display:flex;gap:1em;flex-wrap:wrap;align-items:flex-start' }, [qr,
				E('div', { 'style': 'flex:1 1 18em;min-width:0' }, [code,
					T('div', { 'style': 'font-size:12px;opacity:.75;margin:.3em 0' }, _('建立於 %s　身分指紋 %s').format(fmtTime(res.createdAt), res.fingerprint || '-')),
					E('div', { 'style': 'display:flex;gap:.5em;flex-wrap:wrap' }, [
						E('button', { 'class': 'btn cbi-button', 'click': copy }, _('複製邀請碼')),
						E('button', { 'class': 'btn cbi-button cbi-button-negative', 'click': refresh }, _('重新產生'))]),
					E('p', { 'style': 'font-size:12px;opacity:.75' }, _('邀請碼等同好友密碼：只給想加的好友，可以重複使用；外流時按「重新產生」，舊的立刻失效。'))])])
		]));
	},

	useInvite: function(input, out) {
		var self = this, code = input.value.replace(/\s+/g, '');
		if (!code) { out.replaceChildren(E('em', {}, _('請先貼上好友的邀請碼'))); return; }
		out.replaceChildren(E('em', {}, _('驗證中…（會回連對方確認身分，最多約 30 秒）')));
		return common.action('/api/community/invite/use', { code: code }).then(function(r) {
			var d = r && r.result;
			if (!r || r.ok === false || !d) { out.replaceChildren(T('p', { 'style': 'color:#c00' }, (r && r.error) || _('服務沒有在執行，或社群模式沒有啟用'))); return; }
			if (d.error && !d.steps) { out.replaceChildren(T('p', { 'style': 'color:#c00' }, d.error)); return; }
			var steps = (d.steps || []).map(function(s) {
				return E('li', {}, [E('strong', { 'style': 'color:' + (s.ok ? 'green' : '#c00') }, s.ok ? _('完成') : _('失敗')), ' ', common.text(s.text)]);
			});
			var verdict = d.ok ? (d.stage === 'accepted' ? _('已成為好友：%s').format(d.domain) : _('已送出請求，等待 %s 審核').format(d.domain)) : (d.reason || _('加好友失敗'));
			out.replaceChildren(E('div', { 'id': 'kuroshio-invite-result' }, [
				E('ol', {}, steps),
				(d.problems || []).length ? E('ul', { 'class': 'kuroshio-invite-problems' }, d.problems.map(function(p) { return T('li', {}, p); })) : '',
				T('p', { 'style': 'font-weight:bold;color:' + (d.ok ? 'green' : '#c00') }, verdict)]));
			if (d.ok) { input.value = ''; return self.refresh(); }
		});
	},

	refresh: function() {
		var self = this;
		return Promise.all([
			L.resolveDefault(common.api('/api/community/status'), null),
			L.resolveDefault(common.api('/api/community/peers'), null),
			L.resolveDefault(common.api('/api/community/events'), null)
		]).then(function(r) {
			self.statusBox.replaceChildren(self.renderStatus(r[0]));
			self.peerBox.replaceChildren(self.renderPeers(r[1] && r[1].result));
			var ev = (r[2] && Array.isArray(r[2].result)) ? r[2].result : [];
			self.eventBox.replaceChildren(common.pre(ev.slice(0, 80).map(function(e) {
				return fmtTime(e.at, 'sec') + '  ' + e.domain + '  ' + e.type + (e.detail ? '（' + e.detail + '）' : '');
			}).join('\n') || _('沒有紀錄')));
		});
	},

	render: function(data) {
		var self = this, pro = common.isPro();
		var m, s, o;

		this.statusBox = E('div', {}, this.renderStatus(data[1]));
		this.peerBox = E('div', {}, E('em', {}, _('讀取中…')));
		this.eventBox = E('div');
		this.inviteBox = E('div', {}, E('em', {}, _('讀取中…')));
		var inviteInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'id': 'kuroshio-invite-input', 'placeholder': 'KRS1.…',
			'spellcheck': 'false', 'autocomplete': 'off', 'style': 'flex:1 1 18em;min-width:0;font-family:monospace' });
		var inviteOut = E('div', { 'id': 'kuroshio-invite-out' });
		var useInvite = function() { return self.useInvite(inviteInput, inviteOut); };
		inviteInput.addEventListener('keydown', function(ev) { if (ev.key === 'Enter') { ev.preventDefault(); useInvite(); } });

		var input = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'id': 'kuroshio-community-add-input', 'placeholder': 'dns.example.net', 'style': 'max-width:22em' });
		var add = function() {
			var d = input.value.trim();
			if (!d) return;
			return self.act('/api/community/add', { domain: d }, _('已送出好友請求')).then(function(ok) { if (ok) input.value = ''; });
		};
		input.addEventListener('keydown', function(ev) { if (ev.key === 'Enter') { ev.preventDefault(); add(); } });

		// 頁面標題放最上面（表單在頁面下半部）
		var header = E([], [
			E('h2', {}, _('黑潮 DNS · 社群')),
			E('div', { 'class': 'cbi-map-descr' }, _('跟好友交換台灣節點池、網站驗證結果、上游 DNS。只分享自己驗證過的資料；收到的資料一律在本機驗證後才使用，CDN 官方範圍外的 IP 直接丟掉。'))
		]);
		m = new form.Map('kuroshio');

		s = m.section(form.NamedSection, 'community', 'community', _('設定'),
			_('需要先在「基本設定」設好網域、憑證，並打開 DoH 或 DoT 其中一種（共享走同一個加密連線，不另開埠）。'));
		o = s.option(form.Flag, 'enabled', _('啟用社群模式'));
		o.rmempty = false;
		o = common.flag(s, null, 'share_domains', _('分享網站驗證結果'), 'community.shareDomains', _('只分享網域雜湊，不公開網站名稱。'));
		o = common.flag(s, null, 'share_upstreams', _('分享上游 DNS'), 'community.shareUpstreams', _('好友收到後只當每日評測的候選。'));
		o = common.flag(s, null, 'use_hints', _('使用好友的 CDN 資料'), 'community.useHints', _('好友給的網站驗證結果、跨 CDN 結果、台灣節點只當候選，本機驗證通過才使用。關掉 = 只靠自己找。'));
		o = common.flag(s, null, 'use_upstreams', _('使用好友的上游 DNS'), 'community.useUpstreams', _('好友給的上游只當每日評測的候選（合計最多 100 個），照常經過汙染、封殺、速度檢查。'));
		// ISP 群組（3.5.0 E10，預設關）：開關旁邊顯示「你的群組：○○」
		var ig = data[1] && data[1].result ? common.ispGroupText(data[1].result.ispGroup) : null;
		o = common.flag(s, null, 'share_isp_group', _('跟好友說我用哪一家業者（ISP 群組）'), 'community.shareIspGroup',
			_('開了之後好友會知道你用哪一家業者（群組，例如 cht），不含 IP；身分文件不放，只有好友拿得到。收到的群組只用來決定好友提示的先後（同一家業者的先驗證），信任一律來自本機驗證。') +
			(ig ? ' ' + common.esc(ig) : ''));
		common.num(s, null, 'stale_days', _('好友幾天連不上就自動刪除'), 'community.staleDays');
		if (pro) {
			common.num(s, null, 'reject_days', _('拒絕後幾天才能再請求'), 'community.rejectDays');
			common.num(s, null, 'sync_interval', _('多久向好友拉一次資料（分鐘）'), 'community.syncIntervalMin');
			common.num(s, null, 'max_friends', _('好友數上限'), 'community.maxFriends', _('達到上限後，自動同意的請求改成人工審核。'));
			common.num(s, null, 'min_hit_rate', _('命中率下限'), 'community.minHitRate', _('好友給的資料在我這邊驗證成功的比例（0～1），試過 20 次以上還低於下限就暫停採用那一種資料，每 3 天重試一小批。預設 0.3；0 = 不檢查。'), 'range(0,1)');
			common.flag(s, null, 'auto_delete_low_hit_rate', _('命中率太低時自動刪除好友'), 'community.autoDeleteLowHitRate', _('試過 20 次以上還低於命中率下限就自動刪除。'));
			common.num(s, null, 'pow_bits', _('好友請求的工作量證明難度'), 'community.powBits', _('越高越難灌請求，但對方送請求也越久。'));
		}

		// 自動規則
		s = m.section(form.GridSection, 'community_rule', _('自動規則'),
			_('收到好友請求時由上往下比對，第一條「所有有填的條件都符合」的規則決定動作；都不符合就等人工審核。你刪除過的對象一律人工審核。'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;
		s.nodescriptions = true;
		o = s.option(form.Flag, 'enabled', _('啟用'));
		o.default = '1';
		o.rmempty = false;
		o.editable = true;
		o = s.option(form.Value, 'name', _('名稱'));
		o = s.option(form.ListValue, 'action', _('動作'));
		o.value('accept', _('同意'));
		o.value('manual', _('人工審核'));
		o.value('reject', _('拒絕'));
		o.value('block', _('封鎖'));
		o.default = 'accept';
		o = s.option(form.DynamicList, 'domain_suffix', _('網域結尾'), _('例如 example.net'));
		o.modalonly = true;
		o = s.option(form.DynamicList, 'asn', _('電信業者 ASN'), _('例如 3462（中華電信）、4780（Seednet）、9924（台灣固網）、17421（遠傳）'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		o = s.option(form.Flag, 'same_asn', _('跟我同一家電信業者'));
		o.modalonly = true;
		o = s.option(form.DynamicList, 'colo', _('Cloudflare 機房'), _('對方自報，例如 TPE、KHH'));
		o.modalonly = true;
		o = s.option(form.Value, 'max_rtt_ms', _('延遲上限（毫秒）'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		o = s.option(form.Value, 'max_jitter_ms', _('抖動上限（毫秒）'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		o = s.option(form.Value, 'max_loss', _('掉包率上限（%）'));
		o.datatype = 'range(0,100)';
		o.modalonly = true;
		o = s.option(form.Value, 'min_age_days', _('對方至少運作幾天'), _('對方自報，只能證明「至少」'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		o = s.option(form.Value, 'min_mutual', _('至少幾個共同好友'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		o = s.option(form.Value, 'max_friends', _('我的好友數少於'));
		o.datatype = 'uinteger';
		o.modalonly = true;
		// 專業模式才有的條件；簡易模式下已經有規則用到時也顯示（跟 Windows 設定頁一樣，不讓設定藏起來）
		var rules = uci.sections('kuroshio', 'community_rule');
		[['require_ip_match', _('來源 IP 要在對方網域的解析結果裡')], ['has_txt', _('對方有設定 _kuroshio TXT 記錄')]].forEach(function(c) {
			if (!pro && !rules.some(function(r) { return r[c[0]] != null; })) return;
			o = s.option(form.Flag, c[0], c[1]);
			o.modalonly = true;
		});

		var tools = E([], [
			E('div', { 'class': 'cbi-section kuroshio-sec', 'id': 'kuroshio-invite' }, [
				E('h3', {}, _('好友邀請碼')),
				E('p', { 'class': 'cbi-section-descr' }, _('互加好友最快的方法：把「我的邀請碼」傳給朋友，朋友貼到他的黑潮 DNS 就會自動成為好友，馬上開始交換資料。雙方都要先符合社群條件（網域、DoH / DoT / DoQ 至少一種、網域解析得到）。')),
				E('h4', {}, _('我的邀請碼')),
				this.inviteBox,
				E('h4', {}, _('貼上好友的邀請碼')),
				E('div', { 'style': 'display:flex;gap:.5em;flex-wrap:wrap' }, [inviteInput,
					E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': ui.createHandlerFn(this, useInvite) }, _('加好友'))]),
				inviteOut
			]),
			E('div', { 'class': 'cbi-section kuroshio-sec' }, [
				E('h3', {}, _('新增好友')),
				E('p', { 'class': 'cbi-section-descr' }, _('輸入對方的網域（非標準埠可以寫成 網域:埠）。對方會回連驗證你的網域與憑證；你的出口 IP 必須跟網域解析出的 IP 一樣。')),
				E('div', { 'style': 'display:flex;gap:.5em;flex-wrap:wrap' }, [input,
					E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': ui.createHandlerFn(this, add) }, _('送出請求'))])
			]),
			E('div', { 'class': 'cbi-section kuroshio-sec' }, [E('h3', {}, _('好友與請求')), this.peerBox]),
			E('div', { 'class': 'cbi-section kuroshio-sec' }, [E('h3', {}, _('事件紀錄')), this.eventBox])
		]);

		this.refresh();
		this.loadInvite();
		poll.add(L.bind(this.refresh, this), 15);
		return m.render().then(function(node) { return E([], [common.modeBar(), header, self.statusBox, tools, node, common.footer()]); });
	}
});
