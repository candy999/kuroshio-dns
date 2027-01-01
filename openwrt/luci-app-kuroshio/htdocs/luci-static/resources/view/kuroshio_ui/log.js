'use strict';
'require view';
'require poll';
'require rpc';
'require ui';
'require kuroshio.ui as common';

var callLog = rpc.declare({ object: 'kuroshio', method: 'log', params: ['lines'], expect: { lines: [] } });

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
	load: function() { return Promise.all([L.resolveDefault(callLog(300), []), common.ready]).then(function(r) { return r[0]; }); },

	render: function(lines) {
		var pre = E('pre', { 'style': 'white-space:pre-wrap;font-size:12px;max-height:70vh;overflow:auto' });
		var follow = E('input', { 'type': 'checkbox', 'checked': '' });
		var show = function(l) {
			pre.textContent = (l && l.length) ? l.join('\n') : _('沒有紀錄（服務可能還沒啟動）');
			if (follow.checked) pre.scrollTop = pre.scrollHeight;
		};
		show(lines);
		// 查詢紀錄（3.5.0；3.6.8 一律保留、時間區間、結果篩選、完整答案、標記、除錯網址、一鍵複製）
		var RESULT = { hit: _('快取'), miss: _('上游'), blocked: _('擋掉'), stale: _('過期資料'), rewrite: _('自訂對應') };
		var QTYPE = { 1: 'A', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS' };
		var p2 = function(n) { return (n < 10 ? '0' : '') + n; };
		var ts = function(ms, sec) {
			if (!ms) return '-';
			var d = new Date(ms);
			return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ' + p2(d.getHours()) + ':' + p2(d.getMinutes()) + (sec ? ':' + p2(d.getSeconds()) : '');
		};
		var toInput = function(ms) { return ms ? ts(ms, true).replace(' ', 'T') : ''; };
		var fromInput = function(v) { if (!v) return ''; var t = new Date(v).getTime(); return isNaN(t) ? '' : t; };
		var stamp = function() { return ts(Date.now()).replace(/[-: ]/g, '').replace(/^(\d{8})/, '$1-'); };
		var row = 'display:flex;gap:.5em;flex-wrap:wrap;align-items:center;margin-bottom:.5em';
		var btn = function(label, fn, cls) { return E('button', { 'class': 'btn cbi-button ' + (cls || ''), 'click': ui.createHandlerFn(null, fn) }, label); };
		var coreVer = null;
		common.loadAbout().then(function(a) { coreVer = a && a.core && a.core.version; });
		var version = function() { return coreVer || BUILD; };

		var qState = E('p', { 'class': 'cbi-section-descr', 'id': 'kuroshio-qlog-state' });
		var qName = E('input', { 'type': 'search', 'placeholder': _('網域（包含這段文字）') });
		var qClient = E('input', { 'type': 'search', 'placeholder': _('來源 IP') });
		var qResult = E('select', {}, [['', _('全部結果')], ['blocked', _('擋掉')], ['fail', _('失敗（rcode 不是 0）')], ['swap', _('CDN 換過節點')], ['miss', _('上游')], ['hit', _('快取')], ['stale', _('過期資料')], ['rewrite', _('自訂對應')]]
			.map(function(o) { return common.T('option', { 'value': o[0] }, o[1]); }));
		var qSince = E('input', { 'type': 'datetime-local', 'step': '1' });
		var qUntil = E('input', { 'type': 'datetime-local', 'step': '1' });
		var qMark = E('select', {}, [E('option', { 'value': '' }, _('（不限標記）'))]);
		var qCount = E('span', { 'class': 'cbi-section-descr' });
		var qBody = E('div', { 'id': 'kuroshio-qlog' });
		var markBox = E('div', { 'id': 'kuroshio-marks' });
		var keyBox = E('div', { 'id': 'kuroshio-dkeys' });
		var marks = [], last = null;
		var markOf = function(id) { return marks.filter(function(m) { return String(m.id) === String(id); })[0] || null; };
		var query = function(limit) {
			var q = { limit: limit };
			[['name', qName.value.trim()], ['client', qClient.value.trim()], ['result', qResult.value], ['since', fromInput(qSince.value)], ['until', fromInput(qUntil.value)], ['id', qMark.value]]
				.forEach(function(x) { if (x[1] !== '') q[x[0]] = x[1]; });
			var m = markOf(q.id);
			return { path: q.id ? '/api/querylog/mark' : '/api/querylog', q: q, opt: {
				version: version(), now: Date.now(), tz: -new Date().getTimezoneOffset(),
				since: q.since || (m ? m.from : undefined), until: q.until || (m ? m.to : undefined),
				name: q.name, client: q.client, result: q.result, mark: m ? { at: m.at, note: m.note } : null,
				title: m ? _('黑潮 DNS 查詢紀錄：「出問題了」標記（給 AI 除錯用）') : undefined } };
		};
		var stateText = function(d) {
			if (!d.enabled) return _('沒有開啟（「出問題了」標記也只收得到之後的紀錄）');
			var t = d.permanent ? _('一律保留 %d 分鐘').format(d.keepMinutes) : _('暫時開啟，到 %s 自動關閉').format(ts(d.until));
			t += _('：%d 筆（最多 %d 筆）').format(d.size || 0, d.capacity || 0);
			if (d.shrunk) t += _('；記憶體不足，暫時從 %d 筆縮小').format(d.configuredCapacity);
			if (d.oldest) t += _('；實際可回看到 %s').format(ts(d.oldest, true));
			return t;
		};
		var loadQ = function() {
			var x = query(200);
			return common.api(x.path, x.q).then(function(r) {
				var d = (r && r.result) || {};
				last = { d: d, opt: x.opt };
				if (!qMark.value) qState.textContent = stateText(d);
				var n = (d.entries || []).length;
				qCount.textContent = n ? _('顯示最新 %d 筆').format(n) + (d.total > n ? _('（符合 %d 筆）').format(d.total) : '') : '';
				var rows = (d.entries || []).map(function(e) {
					var ans = [].concat(e.answers || []).join(' ');
					var more = (e.answerCount || 0) - (e.answers || []).length;
					if (more > 0) ans += ' +' + more;
					if (e.original) ans += _('（原 %s）').format(e.original);
					if (e.cname) ans += ' CNAME';
					if (e.cdnCheck) ans += '〔' + common.qlogCheck(e.cdnCheck) + '〕';
					return [ts(e.at, true), e.count ? '×' + e.count : '', e.client + (e.device ? '（' + e.device + '）' : ''), e.name, QTYPE[e.type] || String(e.type),
						(RESULT[e.result] || e.result) + (e.rcode ? ' (rcode ' + e.rcode + ')' : ''), e.ms + ' ms', ans || '-', e.source || ''];
				});
				qBody.textContent = '';
				qBody.appendChild(common.scroll(common.table([_('時間'), _('次數'), _('來源'), _('網域'), _('類型'), _('結果'), _('延遲'), _('答案'), _('答案來源')], rows, _('沒有紀錄'))));
			});
		};
		// 路由器上一次最多 2,000 筆（rpcd 要整段轉送）
		var grabAll = function(dl) {
			var x = query(2000);
			return common.api(x.path, x.q).then(function(r) {
				var text = common.qlogText((r && r.result) || {}, x.opt);
				if (dl) common.download(text, 'kuroshio-querylog-' + stamp() + '.txt'); else return common.copyText(text);
			});
		};
		var markCard = function(m) {
			var num = function(v, max) { return E('input', { 'type': 'number', 'min': max === 168 ? '1' : '0', 'max': String(max), 'value': String(v), 'style': 'width:5em' }); };
			var before = num(m.before, 120), after = num(m.after, 120), keep = num(Math.max(1, Math.round((m.expires - m.at) / 3600000)), 168);
			var note = E('input', { 'type': 'text', 'maxlength': '100', 'value': m.note || '' });
			var grab = function(dl) {
				return common.api('/api/querylog/mark', { id: m.id, limit: 2000 }).then(function(r) {
					var text = common.qlogText((r && r.result) || {}, { version: version(), now: Date.now(), tz: -new Date().getTimezoneOffset(), since: m.from, until: m.to, mark: { at: m.at, note: m.note }, title: _('黑潮 DNS 查詢紀錄：「出問題了」標記（給 AI 除錯用）') });
					if (dl) common.download(text, 'kuroshio-mark-' + stamp() + '.txt'); else return common.copyText(text);
				});
			};
			var flags = [];
			if (m.active) flags.push(_('收集中'));
			if (m.cutByCap) flags.push(_('筆數上限捨棄了兩端'));
			if (m.cutByMemory) flags.push(_('因記憶體不足縮短'));
			return E('div', { 'class': 'cbi-section', 'style': 'padding:.6em;margin:.4em 0' }, [
				E('p', {}, [common.T('strong', {}, ts(m.at, true) + (m.note ? '「' + m.note + '」' : '')), flags.length ? ' （' + flags.join('、') + '）' : '']),
				common.T('p', { 'class': 'cbi-section-descr' }, _('實際涵蓋 %s～%s，%d 筆；%s 自動刪除').format(ts(m.from, true), ts(m.to, true), m.size, ts(m.expires))),
				E('div', { 'style': row }, [
					btn(_('看紀錄'), function() { qMark.value = String(m.id); qSince.value = ''; qUntil.value = ''; return loadQ(); }),
					btn(_('複製（給 AI）'), function() { return grab(false); }),
					btn(_('下載 .txt'), function() { return grab(true); }),
					btn(_('刪除'), function() {
						if (!window.confirm(_('刪除這個標記？鎖住的紀錄會一起清掉。'))) return;
						return common.action('/api/querylog/mark/delete', { id: m.id }).then(function(r) { common.notify(r, _('已刪除標記')); return refresh(); });
					}, 'cbi-button-remove')
				]),
				E('div', { 'style': row }, [_('前'), before, _('分鐘、後'), after, _('分鐘，保留'), keep, _('小時'), note,
					btn(_('儲存'), function() {
						return common.action('/api/querylog/mark/update', { id: m.id, before: before.value, after: after.value, keep: keep.value, note: note.value }).then(function(r) { common.notify(r, _('已更新標記')); return refresh(); });
					})])
			]);
		};
		var loadMarks = function() {
			return common.api('/api/querylog/marks').then(function(r) {
				var d = (r && r.result) || {}, cur = qMark.value;
				marks = d.marks || [];
				while (qMark.options.length > 1) qMark.remove(1);
				marks.forEach(function(m) { qMark.appendChild(common.T('option', { 'value': String(m.id) }, ts(m.at, true) + (m.note ? '「' + m.note + '」' : ''))); });
				qMark.value = markOf(cur) ? cur : '';
				markBox.textContent = '';
				if (!marks.length) markBox.appendChild(E('p', { 'class': 'cbi-section-descr' }, _('目前沒有標記（最多 %d 個，每個最多 %d 筆）').format(d.max || 0, d.recordsMax || 0)));
				marks.forEach(function(m) { markBox.appendChild(markCard(m)); });
			});
		};
		var noteIn = E('input', { 'type': 'text', 'maxlength': '100', 'placeholder': _('附一句話（例如：某 App 打不開）'), 'style': 'min-width:16em' });
		var addMark = function() {
			return common.action('/api/querylog/mark/add', { note: noteIn.value.trim() }).then(function(r) {
				if (r && r.ok !== false) {
					noteIn.value = '';
					var x = r.result || {};
					ui.addNotification(null, common.T('p', {}, x.warning || _('已標記：鎖住 %d 筆，之後 %d 分鐘的也會收進來').format(x.size || 0, x.after || 0)), 'info');
				} else common.notify(r);
				return refresh();
			});
		};
		// 帶金鑰的除錯網址
		var kName = E('input', { 'type': 'text', 'maxlength': '40', 'placeholder': _('名稱（例如：我的手機）') });
		var kExp = E('select', {}, [['0', _('無期限')], ['1', _('1 天')], ['7', _('7 天')], ['30', _('30 天')], ['90', _('90 天')], ['until', _('到指定時間')]]
			.map(function(o) { return common.T('option', { 'value': o[0] }, o[1]); }));
		kExp.value = '7';
		var kUntil = E('input', { 'type': 'datetime-local', 'style': 'display:none' });
		kExp.addEventListener('change', function() { kUntil.style.display = kExp.value === 'until' ? '' : 'none'; });
		var kAct = E('input', { 'type': 'checkbox' });
		var addKey = function() {
			var q = { name: kName.value.trim(), act: kAct.checked ? 1 : 0 };
			if (kExp.value === 'until') {
				q.until = fromInput(kUntil.value);
				if (!q.until || q.until <= Date.now()) { ui.addNotification(null, E('p', {}, _('到期時間要填未來的時間')), 'warning'); return; }
			} else if (kExp.value !== '0') q.days = kExp.value;
			return common.action('/api/debug/keys/add', q).then(function(r) {
				if (!r || r.ok === false) return common.notify(r);
				var d = r.result || {}, link = d.url || d.path;
				kName.value = '';
				ui.showModal(_('除錯網址（只會顯示這一次）'), [
					E('p', {}, _('請現在存到手機（加入書籤或掃 QR 碼）。黑潮只存雜湊，之後看不到這組金鑰。')),
					common.T('p', { 'style': 'font-family:monospace;overflow-wrap:anywhere' }, link),
					d.url ? '' : E('p', { 'class': 'alert-message warning' }, _('找不到這台的網域或 DoH 沒開：請在前面接上「https://你的網域:DoH 對外埠號」。')),
					d.qr ? E('img', { 'src': 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(d.qr), 'width': '200', 'height': '200', 'alt': 'QR' }) : '',
					E('div', { 'class': 'right' }, [
						E('button', { 'class': 'btn cbi-button', 'click': function() { common.copyText(link); } }, _('複製網址')), ' ',
						E('button', { 'class': 'btn cbi-button cbi-button-action', 'click': ui.hideModal }, _('我存好了'))
					])
				]);
				return refresh();
			});
		};
		var loadKeys = function() {
			return common.api('/api/debug/keys').then(function(r) {
				var keys = ((r && r.result) || {}).keys || [];
				keyBox.textContent = '';
				keyBox.appendChild(common.scroll(common.table([_('名稱'), _('權限'), _('建立'), _('到期'), _('上次使用'), ''], keys.map(function(k) {
					return [k.name || _('（沒有名稱）'), k.act ? _('可以操作') : _('唯讀'), ts(k.created), k.expires ? ts(k.expires) + (k.expired ? _('（已過期）') : '') : _('無期限'),
						k.lastUsed ? ts(k.lastUsed, true) + (k.lastIp ? '（' + k.lastIp + '）' : '') : '-',
						btn(_('作廢'), function() {
							if (!window.confirm(_('作廢「%s」？用這組網址的裝置會立刻打不開。').format(k.name || k.id))) return;
							return common.action('/api/debug/keys/revoke', { id: k.id }).then(function(x) { common.notify(x, _('已作廢')); return loadKeys(); });
						}, 'cbi-button-remove')];
				}), _('還沒有除錯網址'))));
			});
		};
		var refresh = function() { return Promise.all([loadMarks(), loadKeys()]).then(loadQ); };
		var quick = function(min) { return function() { qMark.value = ''; qSince.value = min ? toInput(Date.now() - min * 60000) : ''; qUntil.value = ''; return loadQ(); }; };
		[qResult, qMark, qSince, qUntil].forEach(function(x) { x.addEventListener('change', loadQ); });
		// 儀表板、狀態頁的數字點下去帶過來的篩選（3.7.0）：其他條件清掉，捲到查詢紀錄
		var applyHash = function() {
			var f = common.qlogFromHash(window.location.hash);
			if (!f) return false;
			qResult.value = f.result; qName.value = f.name; qClient.value = f.client;
			qSince.value = qUntil.value = qMark.value = '';
			window.setTimeout(function() { if (qState.isConnected) qState.parentNode.scrollIntoView(); }, 200);
			return true;
		};
		applyHash();
		window.addEventListener('hashchange', function() { if (qState.isConnected && applyHash()) loadQ(); });
		refresh();
		poll.add(function() { return L.resolveDefault(callLog(300), []).then(show); }, 5);
		return E([], [
			E('h2', {}, _('黑潮 DNS · 日誌')),
			E('div', { 'class': 'cbi-section kuroshio-sec' }, [
				E('label', { 'style': 'display:inline-flex;gap:.4em;align-items:center' }, [follow, _('自動捲到最新')]),
				pre
			]),
			E('div', { 'class': 'cbi-section kuroshio-sec' }, [
				E('h3', {}, _('查詢紀錄')),
				E('p', { 'class': 'cbi-section-descr' }, _('每一筆查詢的網域、來源、結果、回給裝置的 IP 與延遲，除錯用（不遮 IP）。只在記憶體、不寫磁碟、不進備份。設定裡勾「查詢紀錄一律保留」可以一直記錄（保留時間可調，記憶體不夠時自動縮短）；沒勾時可以暫時開啟 60 分鐘。')),
				qState,
				E('div', { 'style': row }, [
					btn(_('暫時開啟 60 分鐘'), function() { return common.action('/api/querylog/enable', { minutes: '60' }).then(loadQ); }, 'cbi-button-action'),
					btn(_('取消暫時開啟'), function() { return common.action('/api/querylog/enable', { minutes: '0' }).then(loadQ); }),
					qName, qClient, qResult
				]),
				E('div', { 'style': row }, [_('從'), qSince, _('到'), qUntil,
					btn(_('最近 5 分鐘'), quick(5)), btn(_('15 分鐘'), quick(15)), btn(_('60 分鐘'), quick(60)), btn(_('全部'), quick(0)), qMark]),
				E('div', { 'style': row }, [
					btn(_('查詢'), loadQ, 'cbi-button-action'),
					btn(_('複製目前顯示的'), function() { return last ? common.copyText(common.qlogText(last.d, last.opt)) : null; }),
					btn(_('複製這個區間的全部（給 AI）'), function() { return grabAll(false); }),
					btn(_('下載 .txt'), function() { return grabAll(true); }),
					qCount
				]),
				qBody
			]),
			E('div', { 'class': 'cbi-section kuroshio-sec' }, [
				E('h3', {}, _('「出問題了」標記')),
				E('p', { 'class': 'cbi-section-descr' }, _('遇到問題時按一下：前後各 30 分鐘的查詢紀錄會被鎖住（預設保留 48 小時），不會被新紀錄擠掉，回家再查或貼給 AI。前後幾分鐘、保留多久都可以改。')),
				E('div', { 'style': row }, [noteIn, btn(_('出問題了'), addMark, 'cbi-button-action')]),
				markBox
			]),
			E('div', { 'class': 'cbi-section kuroshio-sec' }, [
				E('h3', {}, _('帶金鑰的除錯網址')),
				E('p', { 'class': 'cbi-section-descr' }, _('給手機在外面用：打開就能看查詢紀錄、按「出問題了」、檢查網域、一鍵複製給 AI。網址走 DoH 的埠號（要先開 DoH 與網域），金鑰只在新增時顯示一次，黑潮只存雜湊；最多 10 組，不用了就作廢。')),
				E('div', { 'style': row }, [kName, _('期限'), kExp, kUntil,
					E('label', { 'style': 'display:inline-flex;gap:.3em;align-items:center' }, [kAct, _('可以操作（清快取、不換節點、暫時放行）')]),
					btn(_('新增'), addKey, 'cbi-button-action')]),
				keyBox
			]),
			common.footer()
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
