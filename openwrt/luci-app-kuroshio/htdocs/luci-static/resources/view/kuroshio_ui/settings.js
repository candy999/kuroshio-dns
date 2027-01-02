'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require uci';
'require tools.widgets as widgets';
'require kuroshio.ui as common';

var callAcmeStatus = rpc.declare({ object: 'kuroshio', method: 'acme_status' });
var callAcmeIssue = rpc.declare({ object: 'kuroshio', method: 'acme_issue' });
var callDnr = rpc.declare({ object: 'kuroshio', method: 'dnr' });

function certSummary(st) {
	if (!st) return _('讀取中…');
	if (st.cert) {
		var c = st.cert;
		return _('%s，到期 %s（剩 %d 天）').format(c.san || c.subject, c.validTo, c.daysLeft);
	}
	return st.certError || _('還沒有憑證');
}

var T = common.T;

/** 目前的憑證：來源、位置、有效期間、有沒有涵蓋綁定網域（/api/paths；服務沒有執行時用 acme.sh 的狀態） */
function certPanel(paths, acme) {
	var t = paths && paths.tls, mode = uci.get('kuroshio', 'tls', 'cert_mode') || 'acme', dom = uci.get('kuroshio', 'tls', 'domain') || '';
	var info = t ? t.info : (acme && acme.cert), rows = [];
	var row = function(k, v) { rows.push([k, v]); };
	row(_('來源'), mode === 'manual' ? _('自己的憑證檔（只讀取，不會申請或覆蓋）') : _('自動申請（acme.sh）'));
	if (t) {
		row(_('憑證檔'), common.pathCell(t.cert));
		row(_('私鑰檔'), common.pathCell(t.key));
	}
	var state;
	if (t && !t.exists) state = common.badge(mode === 'manual' ? _('找不到檔案（憑證檔或私鑰檔不存在）') : _('還沒有申請到憑證'), 'err');
	else if (!info) state = common.badge((acme && acme.certError) || _('還沒有憑證'), 'err');
	else if (info.daysLeft < 0) state = common.badge(_('已經過期'), 'err');
	else if (info.daysLeft < 14) state = common.badge(_('快到期（剩 %d 天）').format(info.daysLeft), 'warn');
	else state = common.badge(_('有效（剩 %d 天）').format(info.daysLeft), 'ok');
	row(_('狀態'), state);
	if (info) {
		row(_('主體'), info.subject || '-');
		row(_('涵蓋的名稱'), info.san || _('（沒有 SAN）'));
		row(_('到期'), info.validTo || '-');
		if (dom) row(_('綁定網域'), common.certCovers(info, dom) ? common.badge(_('有涵蓋 %s').format(dom), 'ok') : common.badge(_('沒有涵蓋 %s（用戶端會出現憑證錯誤）').format(dom), 'err'));
	}
	return E('div', { 'id': 'kuroshio-cert' }, [common.table([_('項目'), _('內容')], rows),
		paths ? '' : T('div', { 'class': 'cbi-value-description' }, _('服務沒有執行：只顯示 acme.sh 的憑證資訊。'))]);
}

var DDNS_ACTION = { created: _('已新增'), updated: _('已更新'), unchanged: _('沒有變'), deleted: _('已移除'), kept: _('暫時保留'), skip: _('略過'), error: _('失敗') };

/** DDNS 上一次檢查的結果：每個出口偵測到的 IP、每筆記錄 */
function ddnsPanel(st) {
	if (!st) return T('em', {}, _('服務沒有執行，無法讀取。'));
	if (st.enabled === false) return T('em', {}, _('DDNS 沒有啟用（固定網域）：不會更新 DNS 記錄。'));
	var bad = function(x) { return E('span', {}, [common.badge(DDNS_ACTION[x.action] || _('失敗'), x.action === 'skip' ? 'warn' : 'err'), T('div', { 'style': 'color:#b42318;font-size:12px' }, x.error || '')]); };
	// 3.6.0：業者、業者限制請求頻率、因為業者能力不足而略過的功能（核心給的文字一律當純文字）
	var v = common.ddnsView(st);
	return E('div', { 'id': 'kuroshio-ddns' }, [
		st.error ? T('p', { 'class': 'alert-message warning' }, _('上次更新有錯誤：') + st.error) : '',
		T('p', {}, _('上次檢查：') + common.time(st.lastRun)),
		v && v.provider ? E('p', { 'id': 'kuroshio-ddns-provider' }, [common.text(_('DNS 業者：')), T('strong', {}, v.provider)]) : '',
		v && v.throttled ? T('p', { 'class': 'alert-message warning', 'id': 'kuroshio-ddns-throttled' }, v.throttled) : '',
		v && v.skipped.length ? E('div', { 'id': 'kuroshio-ddns-skipped' }, [T('strong', {}, _('略過的功能（業者不支援）')),
			E('ul', { 'style': 'margin:.2em 0 .6em 1.2em' }, v.skipped.map(function(x) { return E('li', {}, [T('strong', {}, x.label + '：'), common.text(x.note)]); }))]) : '',
		common.table([_('出口（網卡）'), _('類型'), _('偵測到的 IP'), _('狀態')], [].concat(st.sources || []).map(function(x) {
			return [x.interface || _('自動（預設路由）'), 'IPv' + x.family, x.ip || '-', x.ok ? common.badge(_('正常'), 'ok') : bad(x)];
		}), _('還沒有偵測結果')),
		common.table([_('名稱'), _('類型'), _('內容'), _('結果')], [].concat(st.records || []).map(function(x) {
			return [x.name, x.type, x.content || x.ip || '-', x.ok ? common.badge(DDNS_ACTION[x.action] || x.action || '-', x.action === 'kept' ? 'warn' : 'ok') : bad(x)];
		}), _('還沒有更新過'))
	]);
}

/**
 * DNS 業者（3.6.0）：註冊步驟與官網、要特別說明的（deSEC 整組由黑潮管理）、這家沒有的功能、記錄名稱的提示。
 * 文字都在 ui-core.js 的 dnsProvider（Windows 設定頁同一份）。業者換了、記錄改了就重畫（見 refreshProvider）；
 * 業者專屬的區塊（P7 在這裡註冊 deSEC）加在 PROVIDER_EXTRA[業者]
 */
var PROVIDER_EXTRA = {};

/*
 * 在設定頁註冊 deSEC（3.6.0 P7，規格 12 第 7A.4 節）：表單檢查與顯示文字在 ui-core.js 的 desecForm、desecSignupView
 * （Windows 設定頁同一份）。經 rpcd 呼叫，參數放 query（common.action 一律帶 rpcd=1：uclient-fetch 碰到 4xx／5xx
 * 不輸出內容，核心這時把錯誤用 200 回、狀態碼放 status，common.action 換回 ok: false）。從 deSEC、核心來的文字一律當純文字；
 * 驗證碼圖片只放 data:image/png;base64。
 * 打開「還沒有帳號？」才跟 deSEC 拿驗證碼。「套用」由 render() 設定的 desecApply 把結果填進表單、儲存並套用
 */
var DESEC = '/api/ddns/desec/';
var B64 = /^[A-Za-z0-9+/=]+$/;
var desecApply = null, desecNode = null;

function desecCall(path, params) {
	return common.action(DESEC + path, params).then(function(r) {
		// 錯誤：common.action 已經把 status（原本的狀態碼）換成 ok: false。等待中的狀態也有 error（上一次檢查的狀況），不是錯誤
		if (!r || r.ok === false) return { ok: false, error: (r && r.error) || _('服務沒有回應'), retryAfter: r && r.retryAfter, status: r && r.status };
		return { ok: true, data: r.result || {} };
	}, function(e) { return { ok: false, error: String((e && e.message) || e) }; });
}

function desecStatus() {
	return L.resolveDefault(common.api(DESEC + 'signup'), null).then(function(r) {
		return (r && r.ok !== false && r.result && typeof r.result === 'object') ? r.result : null;
	});
}

function desecBlock() {
	var box = E('div', { 'id': 'kuroshio-desec', 'style': 'margin-top:.6em' }, T('em', {}, _('讀取 deSEC 註冊狀態中…')));
	var core = window.KuroshioUiCore, timer = null, tick = null, last = null;
	var alive = function() { return document.body.contains(box); };
	var stop = function() { window.clearTimeout(timer); window.clearInterval(tick); };
	var fill = function(nodes) {
		while (box.firstChild) box.removeChild(box.firstChild);
		nodes.forEach(function(n) { if (n) box.appendChild(n); });
	};
	var msgNode = function(id) { return E('div', { 'id': id, 'class': 'alert-message', 'style': 'display:none;margin:.4em 0' }); };
	var say = function(n, lines, kind) {
		while (n.firstChild) n.removeChild(n.firstChild);
		[].concat(lines).forEach(function(t) { n.appendChild(T('div', {}, t)); });
		n.className = 'alert-message ' + (kind || 'notice');
		n.style.display = '';
	};
	var btn = function(id, text, cls, fn) {
		var b = T('button', { 'type': 'button', 'id': id, 'class': 'btn cbi-button' + (cls ? ' ' + cls : '') }, text);
		b.addEventListener('click', function(ev) {
			ev.preventDefault();
			if (b.disabled) return;
			b.disabled = true;
			Promise.resolve(fn(b)).then(function() { b.disabled = false; }, function() { b.disabled = false; });
		});
		return b;
	};
	var lines = function(v) { return E('ul', { 'style': 'margin:.2em 0 .4em 1.4em' }, v.lines.map(function(x) { return T('li', {}, x); })); };
	var load = function() {
		return desecStatus().then(function(st) {
			if (!st || !core || typeof core.desecSignupView !== 'function') {
				stop();
				last = null;
				fill([T('p', { 'class': 'alert-message warning' }, _('讀不到 deSEC 註冊的狀態（服務沒有執行？）'))]);
				return;
			}
			// 沒有註冊、放棄：狀態沒變就不重畫（不清掉正在填的表單）
			if (last && st.state === last && (st.state === 'none' || st.state === 'failed')) return;
			draw(st);
		});
	};
	var draw = function(st) {
		stop();
		var v = core.desecSignupView(st, function(s) { return _(s); });
		last = v.state;
		box.setAttribute('data-state', v.state);
		if (v.state === 'pending') return drawPending(v);
		if (v.state === 'done') return drawDone(v);
		var nodes = [];
		// 註冊區塊上方的提醒（3.6.1）：deSEC 暫停新的 dedyn.io 註冊期間送出可能被拒
		if (typeof core.desecPausedNote === 'function')
			nodes.push(T('p', { 'class': 'alert-message warning', 'id': 'kuroshio-desec-paused', 'style': 'margin:.4em 0' }, core.desecPausedNote(function(s) { return _(s); })));
		if (v.state === 'failed') {
			nodes.push(E('div', { 'class': 'alert-message error', 'id': 'kuroshio-desec-failed' }, [T('strong', {}, v.title),
				v.error ? T('p', {}, v.error) : '',
				v.reasons.length ? T('p', {}, _('可能的原因：')) : '',
				v.reasons.length ? E('ul', { 'style': 'margin:.2em 0 .2em 1.4em' }, v.reasons.map(function(x) { return T('li', {}, x); })) : '']));
		}
		nodes.push(form(v));
		fill(nodes);
	};
	var drawPending = function(v) {
		var msg = msgNode('kuroshio-desec-msg'), until = Date.now() + v.checkWaitSec * 1000;
		var check = btn('kuroshio-desec-check', '', '', function() {
			say(msg, _('檢查中…'));
			return desecCall('signup/check').then(function(r) {
				if (r.ok) {
					draw(r.data);
					var m2 = document.getElementById('kuroshio-desec-msg');
					if (m2 && r.data.state === 'pending') say(m2, _('還沒有完成信箱驗證：請確認點了信裡的連結（看上面「上一次檢查」）'), 'warning');
					return;
				}
				if (r.retryAfter) until = Date.now() + r.retryAfter * 1000;
				say(msg, _('檢查失敗：') + r.error, 'error');
			});
		});
		var label = function() {
			var left = Math.ceil((until - Date.now()) / 1000);
			check.disabled = left > 0;
			check.textContent = _('我已經點了驗證連結') + (left > 0 ? _('（%d 秒後可以再按）').format(left) : '');
		};
		var cancel = btn('kuroshio-desec-cancel', _('取消註冊'), 'cbi-button-negative', function() {
			if (!window.confirm(_('取消這次 deSEC 註冊？之後點信裡的連結也不會完成，要重新註冊。'))) return;
			return desecCall('signup/cancel').then(function(r) { if (r.ok) draw(r.data); else say(msg, _('取消失敗：') + r.error, 'error'); });
		});
		fill([T('p', { 'class': 'alert-message notice', 'id': 'kuroshio-desec-pending' }, v.title), lines(v),
			E('div', { 'class': 'kuroshio-row' }, [check, cancel]), msg]);
		label();
		tick = window.setInterval(function() { if (alive()) label(); else stop(); }, 1000);
		// 等驗證信時每 20 秒重新讀一次狀態（本機 API；核心自己照 1／10 分鐘跟 deSEC 確認）；區塊不在頁面上就停
		timer = window.setTimeout(function() { if (alive()) load(); }, 20000);
	};
	var drawDone = function(v) {
		var msg = msgNode('kuroshio-desec-apply-msg');
		fill([E('p', { 'class': 'alert-message success', 'id': 'kuroshio-desec-done' }, [T('strong', {}, v.title)]), lines(v),
			E('div', { 'class': 'kuroshio-row' }, [btn('kuroshio-desec-apply', _('套用'), 'cbi-button-apply', function() {
				return desecApply ? desecApply(function(t) { say(msg, t, 'error'); }) : null;
			})]), msg]);
	};
	var form = function(v) {
		var det = E('details', { 'id': 'kuroshio-desec-register' });
		if (v.state === 'failed') det.open = true;
		var input = function(id, type, ph) { return E('input', { 'id': id, 'type': type, 'class': 'cbi-input-text', 'autocomplete': 'off', 'spellcheck': 'false', 'placeholder': ph || '' }); };
		var email = input('kuroshio-desec-email', 'email', 'you@example.com');
		var name = input('kuroshio-desec-name', 'text', 'example');
		var sol = input('kuroshio-desec-solution', 'text');
		var img = E('img', { 'id': 'kuroshio-desec-captcha', 'alt': _('驗證碼'), 'style': 'display:none;max-width:100%;background:#fff;border-radius:4px' });
		var capMsg = T('span', { 'id': 'kuroshio-desec-captcha-msg', 'style': 'opacity:.75' }, '');
		var agree = E('input', { 'type': 'checkbox', 'id': 'kuroshio-desec-agree' });
		var msg = msgNode('kuroshio-desec-msg');
		var captchaId = null, capTimer = null, loaded = false, failed = false;
		var submit = T('button', { 'type': 'button', 'id': 'kuroshio-desec-submit', 'class': 'btn cbi-button cbi-button-apply', 'disabled': '' }, _('送出註冊'));
		// 上一次「送出失敗」的訊息：換了名稱、按了「換一張」、收起再打開表單時清掉（送出失敗後自動換驗證碼不清，原因要留著給人看）
		var clearFail = function() {
			if (!failed) return;
			failed = false;
			msg.style.display = 'none';
			while (msg.firstChild) msg.removeChild(msg.firstChild);
		};
		// 驗證碼：10 秒內最多一張（核心限制）；被擋時照 retryAfter 自動再拿一次
		var captcha = function() {
			window.clearTimeout(capTimer);
			captchaId = null;
			sol.value = '';
			capMsg.textContent = _('拿驗證碼中…');
			return desecCall('captcha').then(function(r) {
				var d = r.data || {};
				if (r.ok && typeof d.image === 'string' && B64.test(d.image) && d.id) {
					captchaId = String(d.id);
					img.src = 'data:image/png;base64,' + d.image;
					img.style.display = '';
					capMsg.textContent = '';
					return;
				}
				img.style.display = 'none';
				capMsg.textContent = _('拿不到驗證碼：') + (r.ok ? _('格式不對') : r.error);
				if (r.retryAfter && alive()) capTimer = window.setTimeout(function() { if (alive()) captcha(); }, r.retryAfter * 1000 + 200);
			});
		};
		det.addEventListener('toggle', function() {
			if (!det.open) return;
			clearFail();
			if (!loaded) { loaded = true; captcha(); }
		});
		name.addEventListener('input', clearFail);
		agree.addEventListener('change', function() { submit.disabled = !agree.checked; });
		submit.addEventListener('click', function(ev) {
			ev.preventDefault();
			if (submit.disabled) return;
			var f = core.desecForm({ email: email.value, name: name.value, solution: sol.value, agree: agree.checked }, function(s) { return _(s); });
			if (!captchaId && !f.errors.solution) f.errors.solution = _('還沒有驗證碼：請按「換一張」');
			var errs = Object.keys(f.errors).map(function(k) { return f.errors[k]; });
			if (errs.length) return say(msg, errs, 'error');
			submit.disabled = true;
			say(msg, _('送出中…'));
			desecCall('signup', { email: f.email, name: f.name, captchaId: captchaId, solution: sol.value.trim(), agree: 1 }).then(function(r) {
				if (r.ok) return draw(r.data);
				submit.disabled = !agree.checked;
				say(msg, [_('送出失敗：') + r.error].concat(r.retryAfter ? [_('請 %d 秒後再試。').format(r.retryAfter)] : []), 'error');
				failed = true;
				// 驗證碼用過一次就失效：送出失敗一律換新的
				captcha();
			});
		});
		var newCaptcha = T('button', { 'type': 'button', 'id': 'kuroshio-desec-captcha-new', 'class': 'btn cbi-button' }, _('換一張'));
		newCaptcha.addEventListener('click', function(ev) { ev.preventDefault(); clearFail(); captcha(); });
		var row = function(label, field) {
			return E('div', { 'class': 'kuroshio-row', 'style': 'margin:.4em 0' }, [T('span', { 'style': 'min-width:7em' }, label), field]);
		};
		[T('summary', { 'style': 'cursor:pointer;font-weight:600' }, v.state === 'failed' ? _('重新註冊') : v.title),
			T('p', { 'style': 'opacity:.8' }, _('黑潮替你跟 deSEC 註冊免費的 <名稱>.dedyn.io：填 email 與想要的名稱，到信箱點驗證連結，黑潮就自己拿到 token。註冊用的密碼由黑潮產生，拿到 token 就丟掉（之後要用 deSEC 網站，用「忘記密碼」設定自己的）。已經有 deSEC 帳號的，照上面的步驟手動貼 token。')),
			row(_('email'), email),
			row(_('想要的名稱'), E('span', { 'class': 'kuroshio-row', 'style': 'gap:.2em' }, [name, T('code', {}, '.dedyn.io')])),
			row(_('驗證碼圖片'), E('span', { 'class': 'kuroshio-row' }, [img, newCaptcha, capMsg])),
			row(_('驗證碼'), sol),
			E('label', { 'id': 'kuroshio-desec-agree-label', 'style': 'display:block;margin:.4em 0' }, [agree, common.text(' ' + _('我同意 deSEC 的')), common.link(v.terms, _('使用條款'))]),
			E('div', { 'class': 'kuroshio-row' }, [submit]), msg].forEach(function(n) { det.appendChild(n); });
		return det;
	};
	box.kuroshioLoad = load;
	load();
	return box;
}

PROVIDER_EXTRA.desec = function() {
	// 同一個節點重複用：業者、記錄改了重畫「註冊與限制」時，正在填的表單與倒數不會不見
	if (!desecNode) desecNode = desecBlock();
	else window.setTimeout(desecNode.kuroshioLoad, 0);
	return desecNode;
};
function providerInfo(id, names) {
	var info = common.dnsProvider(id), nodes = [];
	if (!info.known) return E('div', { 'id': 'kuroshio-ddns-provider-info', 'data-provider': info.id }, info.notes.map(function(n) { return T('p', { 'class': 'alert-message error' }, n); }));
	nodes.push(T('strong', {}, _('註冊步驟（%s）').format(info.label)));
	nodes.push(E('ol', { 'style': 'margin:.2em 0 .4em 1.4em' }, info.steps.map(function(x) { return T('li', {}, x); })));
	if (info.site) nodes.push(E('div', { 'class': 'kuroshio-prov-site' }, [common.text(_('官網：')), common.link(info.site, info.siteText)]));
	info.notes.forEach(function(n) { nodes.push(T('p', { 'class': 'alert-message notice kuroshio-prov-note', 'style': 'margin:.4em 0' }, n)); });
	if (info.limits.length)
		nodes.push(E('div', { 'class': 'kuroshio-prov-limits' }, [T('div', { 'style': 'margin-top:.4em' }, _('這家沒有的功能：')),
			E('ul', { 'style': 'margin:.2em 0 .4em 1.4em' }, info.limits.map(function(l) { return T('li', { 'data-what': l.what }, l.text); }))]));
	var hints = common.dnsNameHints(info.id, names, 'ddns');
	if (hints.length)
		nodes.push(E('div', { 'id': 'kuroshio-ddns-name-hints' }, hints.map(function(h) { return T('p', { 'class': 'alert-message ' + (h.block ? 'error' : 'warning'), 'style': 'margin:.4em 0' }, h.text); })));
	if (PROVIDER_EXTRA[info.id]) nodes.push(PROVIDER_EXTRA[info.id](info));
	return E('div', { 'id': 'kuroshio-ddns-provider-info', 'data-provider': info.id }, nodes);
}

/**
 * DNR：kuroshio dnr 判斷的結果（會發布什麼、沒發的原因；依已套用的設定）＋ dhcp.lan 裡目前實際發布的內容。
 * 舊版 rpcd 沒有 dnr 方法時，退回依設定推測原因
 */
function dnrPanel(paths, dnr) {
	var on = uci.get('kuroshio', 'main', 'dnr') !== '0';
	if (!on) return T('em', {}, _('已關閉：不發布。'));
	var opt = [].concat(uci.get('dhcp', 'lan', 'dhcp_option') || []).filter(function(x) { return /^162,/.test(x); });
	var ra = [].concat(uci.get('dhcp', 'lan', 'dnr') || []);
	var published = opt.length || ra.length;
	var pubText = [opt.length ? _('DHCPv4（選項 162）') : '', ra.length ? _('RA / DHCPv6 %d 筆').format(ra.length) : ''].filter(Boolean).join('、');
	var nodes = [];

	if (dnr && typeof dnr.ok === 'boolean' && !dnr.error) {
		if (dnr.ok) {
			nodes.push(E('div', {}, [published ? common.badge(_('發布中'), 'ok') : common.badge(_('條件符合，還沒有發布'), 'warn'),
				T('span', {}, ' ' + (published ? pubText : _('儲存並套用後就會發布。')))]));
			nodes.push(T('div', { 'style': 'margin:.4em 0' }, _('網域（ADN）：') + (dnr.adn || '-')));
			var P = { h2: 'DoH', h3: 'DoH3', dot: 'DoT', doq: 'DoQ' };
			nodes.push(common.table([_('優先順序'), _('協議'), _('埠號'), _('位址'), _('路徑')], [].concat(dnr.protocols || []).map(function(x) {
				return [String(x.priority), [].concat(x.alpn || []).map(function(a) { return P[a] || a; }).join(' + '), String(x.port),
					[].concat(x.addrs || []).join('、') || '-', x.dohpath || '-'];
			}), _('沒有協議')));
		} else {
			nodes.push(E('div', {}, [common.badge(_('目前沒有發布'), 'off'), T('span', { 'id': 'kuroshio-dnr-reason' }, ' ' + (dnr.reason || _('原因不明')))]));
			if (published) nodes.push(T('div', { 'class': 'cbi-value-description' }, _('dhcp 設定裡還有舊的 DNR 內容（%s），儲存並套用後會移除。').format(pubText)));
		}
		return E('div', { 'id': 'kuroshio-dnr' }, nodes);
	}

	// 沒有 dnr 方法（舊版）或讀不到：看 dhcp 設定，沒發時依設定推測原因
	if (published) {
		return E('div', { 'id': 'kuroshio-dnr' }, [common.badge(_('發布中'), 'ok'), T('span', {}, ' ' + pubText)]
			.concat(ra.map(function(x) { return T('code', { 'style': 'display:block;word-break:break-all;font-size:12px' }, x); })));
	}
	var why = [], dom = uci.get('kuroshio', 'tls', 'domain') || '', info = paths && paths.tls && paths.tls.info;
	if (!dom) why.push(_('還沒有填綁定網域'));
	if (!['doh', 'dot', 'doq'].some(function(k) { return uci.get('kuroshio', k, 'enabled') === '1'; })) why.push(_('沒有開啟 DoH / DoT / DoQ'));
	if (paths && (!info || info.daysLeft < 0)) why.push(_('沒有有效的憑證'));
	else if (info && dom && !common.certCovers(info, dom)) why.push(_('憑證沒有涵蓋綁定網域'));
	return E('div', { 'id': 'kuroshio-dnr' }, [common.badge(_('目前沒有發布'), 'off'), T('span', {}, ' ' + (why.length ? why.join('；') : _('條件符合的話，儲存並套用後就會發布；仍然沒有發布時原因會寫在系統日誌（DNR 沒有發：…）。'))),
		dnr && dnr.error ? T('div', { 'class': 'cbi-value-description' }, _('讀不到 DNR 的判斷結果：') + dnr.error) : '']);
}

/** 存放位置（/api/paths）：只有路徑，沒有密鑰內容 */
function pathsSection(p) {
	var body;
	if (!p) body = E('p', {}, [T('em', {}, _('服務沒有執行，無法讀取。啟用並套用後再回來看。'))]);
	else {
		var t = p.tls || {}, manual = (uci.get('kuroshio', 'tls', 'cert_mode') || 'acme') === 'manual';
		var note = function(text, share, secret) {
			return E('span', {}, [T('span', {}, text + ' '), share ? common.badge(_('其他服務可以讀取'), 'ok') : '', ' ', secret ? common.badge(_('含密鑰，請勿外流'), 'warn') : '']);
		};
		body = common.table([_('項目'), _('位置'), _('用途')], [
			[_('設定檔'), common.pathCell(p.configFile || '/etc/config/kuroshio'), note(_('UCI 設定（用這個頁面修改）。DNS 業者的 token 也在裡面。'), false, true)],
			[_('設定資料夾'), common.pathCell(p.configDir), note(_('憑證（自動申請時）、自訂規則、評測名單。'))],
			[_('憑證檔'), common.pathCell(t.cert), note(manual ? _('自己的憑證檔（PEM），黑潮 DNS 只讀取。') : _('acme.sh 申請的憑證（含中繼憑證，PEM），續期時會更新。'), !!t.cert)],
			[_('私鑰檔'), common.pathCell(t.key), note(_('憑證的私鑰（PEM）。其他服務要共用時，請確認只有需要的帳號讀得到。'), !!t.key, !!t.key)],
			[_('學習資料'), common.pathCell(p.stateDir), note(_('評測結果、節點池、CDN 網域庫、統計。'))],
			[_('執行期暫存'), common.pathCell(p.runtimeDir), note(_('放在記憶體，重新開機就清掉。'))],
			[_('程式附帶的資料'), common.pathCell(p.shareDir), note(_('內建名單，升級套件時更新。'))],
			[_('自訂規則'), common.pathCell(p.customRules), note(_('自己加的過濾規則（「過濾」頁可以編輯）。'))],
			[_('評測報表'), common.pathCell(p.benchmarkDir), note(_('每日 DNS 評測的報表。'))],
			[_('社群金鑰'), common.pathCell(p.communityKeyDir), note(_('好友社群的身分金鑰。'), false, true)]
		]);
	}
	return E('div', { 'class': 'cbi-section kuroshio-sec', 'id': 'kuroshio-paths' }, [
		T('h3', {}, _('存放位置')),
		T('div', { 'class': 'cbi-section-descr' }, _('各種檔案實際放在哪裡（已套用的設定）。其他服務（例如 uhttpd、nginx）要共用憑證時，直接讀取下面的憑證檔與私鑰檔即可。這裡只顯示路徑，不會顯示密鑰內容。')),
		E('div', { 'class': 'kuroshio-scroll' }, body)
	]);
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

// 裝置標籤（3.7.0）：沿用 AdGuard Home 的名稱
var CLIENT_TAGS = ['device_audio', 'device_camera', 'device_gameconsole', 'device_laptop', 'device_nas', 'device_pc', 'device_phone', 'device_printer', 'device_tablet', 'device_tv', 'device_other', 'os_android', 'os_ios', 'os_linux', 'os_macos', 'os_windows', 'os_other', 'user_admin', 'user_regular', 'user_child'];

/** 從今天查詢過的來源挑一台加進裝置清單（還沒有儲存） */
function pickClient(m) {
	return common.fetch('/api/clients').then(function(d) {
		var v = d ? common.clientsView(d) : null;
		var add = function(x) {
			var used = uci.sections('kuroshio', 'client'), base = x.host || _('裝置 %s').format(x.ip.replace(/^.*[.:]/, '')), name = base;
			for (var n = 2; used.some(function(c) { return c.name === name; }); n++) name = base + ' ' + n;
			var sid = uci.add('kuroshio', 'client');
			uci.set('kuroshio', sid, 'name', name);
			uci.set('kuroshio', sid, 'id', x.mac ? [x.ip, x.mac] : [x.ip]);
			ui.hideModal();
			return m.save(null, true);
		};
		var rows = [].concat((d && d.recent) || []).map(function(x) {
			return [x.ip, x.mac || '-', x.name || x.host || '-', fmtNumber(x.count), x.name ? common.badge(_('已在清單'), 'ok') :
				T('button', { 'class': 'btn cbi-button cbi-button-add', 'data-ip': x.ip, 'click': function(ev) { ev.preventDefault(); add(x); } }, _('加入'))];
		});
		ui.showModal(_('從查詢過的來源加入'), [
			v && v.text ? T('p', {}, v.text) : '',
			common.scroll(common.table([_('IP'), _('MAC'), _('名稱'), _('查詢'), ''], rows, d ? _('今天還沒有其他裝置來查詢') : _('服務沒有執行，無法讀取。'))),
			E('div', { 'class': 'right' }, T('button', { 'class': 'btn cbi-button', 'click': ui.hideModal }, _('關閉')))
		]);
	});
}
function fmtNumber(n) { return Number(n || 0).toLocaleString('zh-TW'); }

return view.extend({
	load: function() {
		return Promise.all([
			common.loadDefaults(),
			L.resolveDefault(callAcmeStatus(), null),
			common.fetch('/api/interfaces'),
			common.fetch('/api/paths'),
			common.fetch('/api/ddns'),
			common.fetch('/api/status', { lite: 1 }),
			uci.load('kuroshio'),
			L.resolveDefault(uci.load('dhcp'), null),
			L.resolveDefault(callDnr(), null),
			common.ready,
			// 在設定頁註冊 deSEC（3.6.0）：完成但還沒套用時頁面上方提示
			desecStatus()
		]);
	},

	render: function(data) {
		var acme = data[1];
		var ifaces = (data[2] && Array.isArray(data[2].interfaces)) ? data[2].interfaces : [];
		var paths = data[3], ddnsStatus = data[4], status = data[5], dnr = data[8], signup = data[10];
		var pro = common.isPro();
		var m, s, o, self = this;

		// DNS 業者（3.6.0）：每家的 token 分開存（cf_account.api_token、dns_account.desec_token、dns_account.duckdns_token、
		// dns_account.dynu_secret）。Dynu（3.6.1）另外要 Client ID（dns_account.dynu_client_id），只會送給 Dynu
		var providers = common.dnsProviders();
		var TOKEN_AT = { cloudflare: ['cf_account', 'api_token'], desec: ['dns_account', 'desec_token'], duckdns: ['dns_account', 'duckdns_token'],
			dynu: ['dns_account', 'dynu_secret'] };
		var ID_AT = { dynu: ['dns_account', 'dynu_client_id'] };
		// 舊版升級上來還沒有這兩個區段時先建立（不然 token 存不進去）
		['cf_account', 'dns_account'].forEach(function(n) { if (!uci.get('kuroshio', n)) uci.add('kuroshio', n, n); });
		var ddnsProvider = uci.get('kuroshio', 'ddns', 'provider') || 'cloudflare';
		var records = [].concat(uci.get('kuroshio', 'ddns', 'record') || []);
		/** 記錄名稱：沒填 = 綁定網域 */
		var recordNames = function() {
			if (records.length) return records;
			var d = uci.get('kuroshio', 'tls', 'domain');
			return d ? [d] : [];
		};
		/** 這家的 token 欄位：存在那一家自己的 UCI 選項；隱藏時保留（換業者不會蓋掉另一家的） */
		var tokenOption = function(opt, id) {
			opt.ucisection = TOKEN_AT[id][0];
			opt.ucioption = TOKEN_AT[id][1];
			opt.password = true;
			opt.retain = true;
			return opt;
		};
		/** 這家的 ID 欄位（Dynu 的 Client ID；不是密碼，照樣分開存、隱藏時保留） */
		var idOption = function(opt, id) {
			opt.ucisection = ID_AT[id][0];
			opt.ucioption = ID_AT[id][1];
			opt.retain = true;
			opt.validate = function(sid, v) { return !v || /^[\x21-\x7e]{1,200}$/.test(v) || _('Client ID 只能有英數字與符號，不能有空白'); };
			return opt;
		};
		/** 業者只能放一個 IP 時，出口欄位多一句原因（DuckDNS） */
		var multiIpNote = function() {
			var lim = common.dnsProvider(ddnsProvider).limits.filter(function(l) { return l.what === 'multiIp'; })[0];
			return lim ? lim.text : '';
		};
		/** 業者或記錄換了：重畫「註冊與限制」、更新出口欄位的說明 */
		var refreshProvider = function() {
			var box = document.getElementById('kuroshio-ddns-provider-info');
			if (box) box.parentNode.replaceChild(providerInfo(ddnsProvider, recordNames()), box);
			var note = document.getElementById('kuroshio-ddns-multiip');
			if (note) note.textContent = multiIpNote();
		};

		/** 多位址監聽：可以從網卡位址挑選，也可以自己輸入 */
		var bindsOption = function(name, title, desc) {
			var b = s.option(form.DynamicList, name, title, desc);
			b.datatype = 'ipaddr("nomask")';
			b.placeholder = '0.0.0.0';
			b.value('0.0.0.0', '0.0.0.0（' + _('所有 IPv4 位址') + '）');
			b.value('::', '::（' + _('所有 IPv6 位址') + '）');
			ifaces.forEach(function(i) {
				(i.addrs || []).forEach(function(a) {
					// 鏈路本地位址要指定網卡才能綁定，後端不接受
					if (a.scope === 'linklocal' || a.scope === 'loopback') return;
					b.value(a.ip, a.ip + '（' + i.name + '、' + common.scopeName(a.scope) + (a.temporary ? '、' + _('暫時') : '') + (a.deprecated ? '、' + _('已停用') : '') + '）');
				});
			});
			return b;
		};

		m = new form.Map('kuroshio', _('黑潮 DNS · 基本設定'),
			_('DoH / DoT / 區網 DNS，並行上游與 IP 測速、廣告過濾、CDN 走台灣節點。儲存並套用後服務會自動重新啟動。'));

		// ---------------- 服務與 DNS 接管 ----------------
		s = m.section(form.NamedSection, 'main', 'kuroshio', _('服務'));
		o = s.option(form.Flag, 'enabled', _('啟用'));
		o.rmempty = false;

		o = s.option(form.ListValue, 'redirect', _('DNS 接管方式'),
			_('區網裝置的 DNS 查詢怎麼交給本程式。不確定就選「作為 dnsmasq 的上游伺服器」。'));
		o.value('none', _('無（不接管，自行把裝置的 DNS 指到 路由器:埠號）'));
		o.value('dnsmasq-upstream', _('作為 dnsmasq 的上游伺服器（推薦，保留區網主機名稱）'));
		o.value('redirect', _('重定向 53 埠到本程式（基本：一條防火牆規則）'));
		o.value('hijack', _('積極劫持（IPv4 → 區網 IP、IPv6 → ULA，沒有 ULA 會自動建立，DHCP 也發路由器當 DNS）'));
		o.value('exchange', _('使用 53 埠取代 dnsmasq（dnsmasq 只做 DHCP 與區網主機名稱）'));
		o.default = 'dnsmasq-upstream';

		o = s.option(form.Value, 'dns_port', _('DNS 埠號'), _('本程式在區網聽的埠。「取代 dnsmasq」時固定用 53。'));
		o.datatype = 'port';
		o.placeholder = '5335';
		o.depends('redirect', 'none');
		o.depends('redirect', 'dnsmasq-upstream');
		o.depends('redirect', 'redirect');
		o.depends('redirect', 'hijack');

		o = s.option(form.Value, 'exchange_port', _('dnsmasq 改用的埠號'), _('讓出 53 埠後 dnsmasq 改聽這個埠，只回答區網主機名稱。'));
		o.datatype = 'port';
		o.placeholder = '5354';
		o.depends('redirect', 'exchange');

		o = s.option(form.Flag, 'ddr', _('自動發現（DDR）'), _('區網裝置（Windows 11、iPhone、Mac）會自動改用 DoH / DoT / DoQ 加密連線，不用手動設定。需要設定網域並開啟至少一種加密協議。'));
		o.rmempty = false;

		o = s.option(form.Flag, 'dnr', _('用 DHCP / RA 通知加密 DNS（DNR）'),
			_('RFC 9463：在 DHCP 與 IPv6 RA 裡告訴區網裝置這台路由器有加密 DNS（網域、位址、協議），裝置不用先查詢就能改用加密連線。要有綁定網域、涵蓋網域的有效憑證，而且加密協議聽得到區網位址才會發布；條件不符就不發。IPv6（RA）需要 OpenWrt 25.12 以上。'));
		o.default = '1';
		o.rmempty = false;
		common.panel(s, '_dnr_status', _('DNR 目前狀態'), function() { return dnrPanel(paths, dnr); });

		o = s.option(form.Flag, 'client_info', _('dnsmasq 附上裝置資訊'),
			_('dnsmasq 在前面時，黑潮只看得到 dnsmasq。打開後 dnsmasq 會附上裝置的 IP 與 MAC，黑潮才認得出是哪一台（查詢紀錄、裝置清單、用裝置寫的規則）。只給這台路由器上的黑潮，不會轉給上游；dnsmasq 另外設了別的 DNS 伺服器時自動不附。'));
		o.default = '1';
		o.rmempty = false;
		o.depends('redirect', 'dnsmasq-upstream');

		// ---------------- 裝置清單（3.7.0；下面還會用 s 加服務的欄位，這裡用自己的變數）----------------
		var cs = m.section(form.GridSection, 'client', _('裝置'),
			_('幫家裡的裝置取名字、貼標籤（最多 256 台）。查詢紀錄與熱門用戶端會顯示名稱，自訂規則可以用 $client（名稱、IP、網段）與 $ctag（標籤）只套用在某幾台。手機的「私人 Wi-Fi 位址」會換 MAC，IPv6 位址也會換，建議在路由器把 IP 固定下來。'));
		cs.anonymous = true;
		cs.addremove = true;
		cs.sortable = true;
		cs.nodescriptions = true;
		var addClientButtons = cs.renderSectionAdd;
		cs.renderSectionAdd = function() {
			var node = addClientButtons.apply(this, arguments);
			node.appendChild(T('button', {
				'class': 'cbi-button cbi-button-neutral', 'id': 'kuroshio-client-pick', 'style': 'margin-left:.5em',
				'click': ui.createHandlerFn(this, pickClient, m)
			}, _('從查詢過的來源加入')));
			return node;
		};
		o = cs.option(form.Value, 'name', _('名稱'));
		o.rmempty = false;
		o.placeholder = _('客廳電視');
		o.validate = function(sid, v) {
			if (!v) return _('請輸入名稱');
			var self = this, same = this.section.cfgsections().some(function(x) { return x !== sid && self.formvalue(x) === v; });
			return !same || _('名稱不能重複');
		};
		o = cs.option(form.DynamicList, 'id', _('IP／網段／MAC'), _('可以寫好幾個；比對順序是 IP、MAC、範圍最小的網段。'));
		o.datatype = 'or(ipaddr, cidr, macaddr)';
		o.rmempty = false;
		o.placeholder = '192.168.1.50';
		o = cs.option(form.DynamicList, 'tag', _('標籤'), _('沿用 AdGuard Home 的標籤，也可以自己取（小寫英文、數字、底線）。'));
		o.validate = function(sid, v) { return !v || /^[a-z0-9_]+$/.test(v) || _('只能用小寫英文、數字與底線'); };
		CLIENT_TAGS.forEach(function(t) { o.value(t); });

		// ---------------- 記憶體與儲存（沒有硬體等級，規格 09）----------------
		var ss = m.section(form.NamedSection, 'system', 'system', _('記憶體與儲存'),
			_('記憶體有空就多用（快取、CDN 資料庫、過濾清單），系統可用記憶體低於保留量就依序讓出來，DNS 轉送永遠不停；同時連線數依 CPU 核心數自動決定。狀態頁看得到保留量與目前的大小。'));
		ss.option(form.DummyValue, '_auto', _('調整方式')).cfgvalue = function() { return _('自動（依系統可用記憶體與 CPU 核心數）'); };
		o = ss.option(form.Flag, 'restart_fallback', _('重新啟動期間的 DNS 備援'));
		o.uciconfig = 'kuroshio';
		o.ucisection = 'main';
		o.description = _('本程式重新啟動或沒有回答時，暫時讓 dnsmasq 直接用 WAN 的上游轉送（裝置一定有 DNS；這段期間沒有過濾與 CDN 調整），回來後自動接管。取代 dnsmasq（exchange）模式不支援。');
		o.default = '1';
		o.rmempty = false;
		if (pro) {
			o = ss.option(form.Value, 'persist_max_age_hours', _('最久未存（小時）'),
				_('學到的資料至少每隔這麼久一定存一次（最多 24 小時）。越小，斷電時遺失越少，但 Flash 寫入越多。'));
			o.datatype = 'range(1,24)';
			o.placeholder = '24';
			o = ss.option(form.Value, 'storage_reserve_mb', _('儲存保留空間（MB）'),
				_('Flash 至少留這麼多給系統（opkg 安裝、改設定、jffs2 回收）。空間在保留量以上時，過濾清單的本機副本、統計這類可重建的資料大方留著（重開機更快、少下載）；低於保留量就依序刪日誌 → 清單副本 → 可重建的資料，核心資料絕不自動刪除。空白或 0 = 自動（max(1 MB, 10%)）；跟百分比都填取大的。'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o = ss.option(form.Value, 'storage_reserve_percent', _('儲存保留空間（%）'), _('檔案系統大小的百分比（最多 90）。'));
			o.datatype = 'range(0,90)';
			o.placeholder = '0';
			o = ss.option(form.Flag, 'memory_governor', _('記憶體控制'),
				_('系統可用記憶體低於保留量時依序讓出：診斷緩衝 → DNS 快取 → CDN 冷資料移到 Flash → （真的不足時）優先順序最低的過濾清單 → 只轉送（暫停 CDN 調整、快取最小）→ 最後才暫停保護清單。區網的 DNS 轉送永遠不停，寬裕後依相反順序恢復。'));
			o.default = '1';
			o.rmempty = false;
			o = ss.option(form.Value, 'memory_reserve_mb', _('記憶體保留量（MB）'),
				_('系統可用記憶體至少留這麼多給其他程式；低於它就讓出記憶體，高於它 + 遲滯才恢復、才讓快取長大。空白或 0 = 自動：max(16 MB, 實體記憶體 5%, min_free_kbytes × 3)。'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o.depends('memory_governor', '1');
			o = ss.option(form.Value, 'memory_reserve_percent', _('記憶體保留量（%）'), _('實體記憶體的百分比（最多 90）；跟 MB 都填取大的。'));
			o.datatype = 'range(0,90)';
			o.placeholder = '0';
			o.depends('memory_governor', '1');
			o = ss.option(form.Value, 'oom_score_adj', _('OOM 分數調整'),
				_('記憶體用完時核心挑誰停掉：負數 = 不優先挑本程式（DNS 停了等於斷網）。預設 -500：本程式要吃掉超過一半記憶體才會跟一般程式同分；-1000 = 完全豁免（不建議：真的漏記憶體時整台會卡死）。'));
			o.datatype = 'range(-1000,1000)';
			o.placeholder = '-500';
		}

		o = s.option(form.Flag, 'listen_ipv6', _('同時處理 IPv6'),
			_('積極劫持會另外建立 IPv6 規則並發送路由器的 ULA 位址（fd00::/8，不用 2001: 公網位址）；環境有 IPv6 但沒有 ULA 時會自動建立 ULA 前綴（第一次會重新載入網路，區網短暫中斷）。取代 dnsmasq 模式有 ULA 就使用。關閉時只處理 IPv4。'));
		o.default = '1';
		o.rmempty = false;

		if (pro) {
			o = s.option(form.DynamicList, 'local_domain', _('區網網域'),
				_('重定向 / 取代模式下，這些網域（以及私有 IP 的反查）交回 dnsmasq 回答。'));
			o.placeholder = 'lan';
			o.depends('redirect', 'redirect');
			o.depends('redirect', 'hijack');
			o.depends('redirect', 'exchange');

			o = s.option(widgets.ZoneSelect, 'lan_zone', _('區網防火牆區域'));
			o.default = 'lan';
			o = s.option(widgets.ZoneSelect, 'wan_zone', _('外網防火牆區域'));
			o.default = 'wan';

			o = s.option(form.DynamicList, 'allow_from', _('允許查詢的來源'), _('區網 DNS 只回答這些網段（空白用預設的私有網段）。'));
			o.datatype = 'cidr';
			o.placeholder = '192.168.0.0/16';

			o = s.option(form.Value, 'admin_port', _('管理 API 埠號'), _('只綁 127.0.0.1，LuCI 透過它讀取狀態。'));
			o.datatype = 'port';
			o.placeholder = '8054';

			o = s.option(form.Flag, 'query_log', _('查詢紀錄一律保留'), _('打開後一直記錄，保留下面設定的時間，出問題時可以回頭查（含回給用戶端的 IP）。只在記憶體（不寫進 Flash、不進備份），重新開機就沒了；記憶體不足時會自動縮短，在「日誌」頁看實際可回看到幾點。沒打開時可以在「日誌」頁暫時開啟（最長 60 分鐘）。'));
			o = s.option(form.Value, 'query_log_minutes', _('查詢紀錄保留幾分鐘'), _('1～1440 分鐘（預設 120）。實際能保留多久還要看筆數上限（依記憶體 8,000～100,000 筆）與查詢量。'));
			o.datatype = 'range(1,1440)';
			o.placeholder = '120';
			o.depends('query_log', '1');
			o = s.option(form.ListValue, 'log_level', _('日誌等級'));
			o.value('info', _('一般'));
			o.value('debug', _('除錯（更詳細）'));

			o = s.option(form.Value, 'data_dir', _('資料目錄'),
				_('評測結果、節點池、CDN 網域庫、統計的存放位置。空白 = 程式目錄；可指定到外接硬碟，例如 /mnt/sda1/kuroshio。'));
			o.placeholder = '/usr/share/kuroshio/state';
		}

		// ---------------- DoH / DoT ----------------
		s = m.section(form.NamedSection, 'doh', 'doh', _('DNS over HTTPS'), _('網址是 https://網域/dns-query。需要先在下方設定網域與憑證；只在區網使用的話不必打開。'));
		o = s.option(form.Flag, 'enabled', _('啟用'));
		o.rmempty = false;
		o = s.option(form.Value, 'port', _('監聽埠號'), _('LuCI 通常已經佔用 443，所以預設聽 8443，再由防火牆把外網 443 轉過來。'));
		o.datatype = 'port';
		o.placeholder = '8443';
		o = s.option(form.Flag, 'http3', _('HTTP/3（DoH3）'), _('同一個埠號的 UDP 也提供 DoH3（QUIC），掉包環境比較穩；開放外網時防火牆會一併加 UDP。DoH 回應會帶 Alt-Svc 告訴用戶端。記憶體 200 MB 以下的路由器不會開 QUIC。'));
		o.rmempty = false;
		o = s.option(form.Flag, 'open_wan', _('開放外網連線'), _('在防火牆加入規則，讓外網可以連到 DoH。'));
		o.rmempty = false;
		o = s.option(form.Value, 'wan_port', _('外網埠號'), _('外面看到的埠號（一般用 443；443 被占用時可以用其他埠，例如 8443）。公開頁的網址、iPhone 描述檔、Alt-Svc、HTTPS 記錄都用這個埠號。'));
		o.datatype = 'port';
		o.placeholder = '443';
		o.depends('open_wan', '1');
		if (pro) {
			o = s.option(form.Flag, 'trust_proxy', _('信任 X-Forwarded-For'), _('只有前面還有反向代理時才打開，否則用戶端可以偽造來源 IP。'));
			o = s.option(form.Value, 'host', _('監聽位址'), _('下面的「多個監聽位址」有填時不使用這一欄。'));
			o.datatype = 'ipaddr("nomask")';
			o.placeholder = '0.0.0.0';
			bindsOption('binds', _('多個監聽位址'), _('有填就取代「監聽位址」。IPv4 與 IPv6 可以同時寫（0.0.0.0 與 ::），也可以只聽某幾個位址。其中一個綁定失敗只記警告，其他照常。'));
			bindsOption('http3_binds', _('DoH3 的監聽位址'), _('空白 = 跟 DoH 同樣的位址。')).depends('http3', '1');
			o = s.option(form.ListValue, 'tls', _('DoH 自己做 TLS'), _('自動：有憑證就用 TLS。前面有反向代理（例如 nginx）處理 TLS 時才選「關閉」。'));
			o.value('auto', _('自動'));
			o.value('1', _('開啟（一律 TLS）'));
			o.value('0', _('關閉（純 HTTP，TLS 交給前面的反向代理）'));
			o.default = 'auto';
		}

		s = m.section(form.NamedSection, 'dot', 'dot', _('DNS over TLS'), _('Android「私人 DNS」用這個。同樣需要網域與憑證。'));
		o = s.option(form.Flag, 'enabled', _('啟用'));
		o.rmempty = false;
		o = s.option(form.Value, 'port', _('監聽埠號'));
		o.datatype = 'port';
		o.placeholder = '853';
		o = s.option(form.Flag, 'open_wan', _('開放外網連線'));
		o.rmempty = false;
		if (pro) {
			// 3.6.8：上游的路由器（數據機）做了埠號轉送、外面的數字跟這裡不同時填
			o = s.option(form.Value, 'wan_port', _('外網埠號'), _('外面看到的埠號跟監聽的不同（例如上游路由器把 8853 轉到這台的 853）時填外面的；好友的連線位址與公開頁都用它。空白 = 跟監聽的一樣。Android「私人 DNS」只能連 853。'));
			o.datatype = 'port';
			o.placeholder = _('跟監聽的一樣');
			bindsOption('binds', _('多個監聽位址'), _('空白 = 0.0.0.0（所有 IPv4 位址）。IPv4 與 IPv6 可以同時寫。'));
		}

		s = m.section(form.NamedSection, 'doq', 'doq', _('DNS over QUIC（DoQ）'), _('UDP 853，延遲最低；AdGuard 系列 App 支援。跟 DoT 共用憑證與「開放外網連線」設定。記憶體 200 MB 以下的路由器不會開 QUIC。'));
		o = s.option(form.Flag, 'enabled', _('啟用'));
		o.rmempty = false;
		if (pro) {
			o = s.option(form.Value, 'port', _('監聽埠號（UDP）'));
			o.datatype = 'port';
			o.placeholder = '853';
			o = s.option(form.Value, 'wan_port', _('外網埠號（UDP）'), _('外面看到的 UDP 埠號跟監聽的不同時填外面的；好友的連線位址用它。空白 = 跟監聽的一樣。'));
			o.datatype = 'port';
			o.placeholder = _('跟監聽的一樣');
			bindsOption('binds', _('多個監聽位址'), _('空白 = 0.0.0.0（所有 IPv4 位址）。IPv4 與 IPv6 可以同時寫。'));
		}
		common.panel(s, '_listeners', _('目前的監聽狀態'), function() {
			return status ? E('div', { 'id': 'kuroshio-listeners' }, common.listenerTable(status.listenersDetail)) : T('em', {}, _('服務沒有執行，無法讀取。'));
		}, _('DoH / DoT / DoQ 實際綁定的位址（已套用的設定）；綁定失敗會列出原因。'));

		// ---------------- 網域與憑證 ----------------
		s = m.section(form.NamedSection, 'tls', 'tls', _('網域與憑證'),
			_('DoH / DoT / DoQ 共用同一個網域與憑證。自動申請用 DNS 驗證（Cloudflare、DuckDNS、Dynu、deSEC），不需要開 80 埠；剩下的天數少於憑證效期的 1/3 就自動續期（90 天的憑證剩 30 天、64 天剩 21 天）。已經有憑證（例如其他服務在維護）就選「使用我自己的憑證檔」。'));
		o = s.option(form.Value, 'domain', _('綁定網域'), _('固定網域或 DDNS 名稱，例如 dns.example.com。憑證、社群、DDNS 記錄沒有另外填時都用它。'));
		o.datatype = 'hostname';
		o.placeholder = 'dns.example.com';
		o.validate = function(sid, v) {
			if (!v) return true;
			return (/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(v) && !/\.\d+$/.test(v)) || _('請輸入完整的網域名稱，例如 dns.example.com');
		};

		o = s.option(form.ListValue, 'cert_mode', _('憑證來源'));
		o.value('acme', _('自動申請（Let’s Encrypt + DNS 驗證）'));
		o.value('manual', _('使用我自己的憑證檔（只讀取，不會申請或覆蓋）'));
		o.default = 'acme';

		o = s.option(form.Value, 'acme_email', _('聯絡信箱'), _('憑證到期通知用，可留空。'));
		o.datatype = 'email';
		o.depends('cert_mode', 'acme');

		// 驗證用的 DNS 業者（3.6.0）：空白 = 跟 DDNS 同一家；另外選時在這裡填那一家的 token（每家的 token 分開存，跟 DDNS 區塊的是同一個）
		o = s.option(form.ListValue, 'acme_provider', _('驗證用的 DNS 業者'),
			_('預設跟 DDNS 同一家。也可以另外選，例如 DDNS 用 DuckDNS、憑證用 Cloudflare 的自己網域；另外選時要填那一家的 token。DuckDNS 只能申請 duckdns.org 底下的名稱。'));
		o.value('', _('跟 DDNS 同一家'));
		providers.forEach(function(p) { o.value(p.id, p.option); });
		o.depends('cert_mode', 'acme');
		providers.forEach(function(p) {
			var opts = [];
			if (p.idLabel && ID_AT[p.id])
				opts.push(idOption(s.option(form.Value, '_acme_id_' + p.id, p.idLabel, _('「驗證用的 DNS 業者」跟 DDNS 不同時才需要；跟 DDNS 區塊的 %s 是同一個。').format(p.idLabel)), p.id));
			opts.push(tokenOption(s.option(form.Value, '_acme_token_' + p.id, p.tokenLabel, _('「驗證用的 DNS 業者」跟 DDNS 不同時才需要；跟 DDNS 區塊的 %s 是同一個。').format(p.tokenLabel)), p.id));
			// 跟 DDNS 的業者不同時才顯示（同一家時在 DDNS 區塊填）
			opts.forEach(function(t) {
				providers.forEach(function(q) {
					if (q.id === p.id) return;
					var d = { 'acme_provider': p.id };
					d['kuroshio.ddns.provider'] = q.id;
					t.depends(d);
				});
			});
		});
		if (pro) {
			o = s.option(form.ListValue, 'acme_server', _('憑證機構'));
			o.value('letsencrypt', "Let's Encrypt");
			o.value('letsencrypt_test', _("Let's Encrypt 測試環境（不受頻率限制，憑證不被信任）"));
			o.value('zerossl', 'ZeroSSL');
			o.value('google', 'Google Trust Services');
			o.default = 'letsencrypt';
			o.depends('cert_mode', 'acme');
			o = s.option(form.ListValue, 'acme_key', _('金鑰類型'));
			o.value('ec-256', 'ECDSA P-256');
			o.value('ec-384', 'ECDSA P-384');
			o.value('2048', 'RSA 2048');
			o.value('4096', 'RSA 4096');
			o.default = 'ec-256';
			o.depends('cert_mode', 'acme');
		}
		var absPath = function(sid, v) { return !v || /^\/[^\s]*$/.test(v) || _('請輸入完整路徑（/ 開頭，不能有空白）'); };
		o = s.option(form.Value, 'cert', _('憑證檔（含中繼憑證）'), _('PEM 檔的完整路徑，例如 /etc/ssl/dns.example.com/fullchain.pem。空白 = /etc/kuroshio/cert.pem。'));
		o.placeholder = '/etc/kuroshio/cert.pem';
		o.depends('cert_mode', 'manual');
		o.retain = true;
		o.validate = absPath;
		o = s.option(form.Value, 'key', _('私鑰檔'), _('PEM 檔的完整路徑。空白 = /etc/kuroshio/key.pem。'));
		o.placeholder = '/etc/kuroshio/key.pem';
		o.depends('cert_mode', 'manual');
		o.retain = true;
		o.validate = absPath;

		common.panel(s, '_cert_status', _('目前憑證'), function() { return certPanel(paths, acme); }, _('已套用的設定。修改後請先「儲存並套用」。'));

		o = s.option(form.Button, '_issue', _('立即申請'), _('請先「儲存並套用」網域與 DNS 業者的 token。申請約需 1～3 分鐘（deSEC、DuckDNS、Dynu 要多等 1 分鐘讓驗證記錄生效）。'));
		o.inputtitle = _('申請 / 更新憑證');
		o.inputstyle = 'apply';
		o.depends('cert_mode', 'acme');
		o.onclick = function() {
			var box = E('div', {}, common.pre(_('啟動中…')));
			ui.showModal(_('申請憑證'), [box, E('div', { 'class': 'right' }, E('button', { 'class': 'btn', 'click': ui.hideModal }, _('關閉')))]);
			return callAcmeIssue().then(function(r) {
				if (r && r.started === false) box.firstChild.textContent = r.error;
				var tick = function() {
					return callAcmeStatus().then(function(st) {
						box.firstChild.textContent = (st.log || '') + (st.running ? '\n…' : '\n\n' + certSummary(st));
						if (st.running) window.setTimeout(tick, 3000);
					});
				};
				window.setTimeout(tick, 1500);
			});
		};

		// ---------------- DDNS（DNS 業者在最上面；3.6.0）----------------
		s = m.section(form.NamedSection, 'ddns', 'ddns', _('DDNS（網域的 IP 由誰更新）'),
			_('固定網域：IP 不會變，或已經由其他服務在更新，只要在上面填綁定網域。自動更新：公網 IP 變了就更新 DNS 業者的記錄。沒有自己的網域可以用 DuckDNS 或 Dynu 的免費名稱（要多出口或 HTTPS 記錄用 Dynu；deSEC 自 2026 年 9 月起暫停新的 dedyn.io 註冊，已經有帳號的照常可以用）。憑證的 DNS 驗證預設也用這裡的業者與 token。'));
		o = s.option(form.ListValue, 'provider', _('DNS 業者'), _('DDNS 與憑證的 DNS 驗證用哪一家（憑證可以在「網域與憑證」另外選）。每家的 token 分開存，換業者不會蓋掉另一家的。'));
		providers.forEach(function(p) { o.value(p.id, p.option); });
		o.default = 'cloudflare';
		o.rmempty = false;
		o.onchange = function(ev, sid, v) {
			ddnsProvider = v;
			refreshProvider();
			// 記錄名稱的檢查跟著業者換（DuckDNS 只能更新 duckdns.org 底下的名稱）
			var r = this.section.getUIElement(sid, 'record');
			if (r) r.triggerValidation();
		};
		common.panel(s, '_provider_info', _('註冊與限制'), function() { return providerInfo(ddnsProvider, recordNames()); });
		providers.forEach(function(p) {
			if (p.idLabel && ID_AT[p.id]) {
				o = s.option(form.Value, '_id_' + p.id, p.idLabel, p.id === 'dynu' ? _('Dynu 控制台「API Credentials」的 OAuth2 Client ID（Secret 填在下一欄）。') : null);
				idOption(o, p.id);
				o.depends('provider', p.id);
			}
			o = s.option(form.Value, '_token_' + p.id, p.tokenLabel, p.id === 'cloudflare' ? _('權限：區域 → DNS → 編輯、區域 → 區域 → 讀取。') : null);
			tokenOption(o, p.id);
			o.depends('provider', p.id);
		});

		o = s.option(form.ListValue, 'enabled', _('更新方式'));
		o.value('0', _('固定網域，不需要更新'));
		o.value('1', _('由黑潮 DNS 自動更新（DDNS）'));
		o.default = '0';
		o.rmempty = false;
		// 改回固定網域時，底下的設定留著（之後再打開不用重填）
		var dd = function(opt) { opt.depends('enabled', '1'); opt.retain = true; return opt; };
		o = dd(s.option(form.DynamicList, 'record', _('要更新的記錄'), _('完整網域名稱，例如 home.example.com。空白 = 用綁定網域。記錄不存在會自動建立。DuckDNS 填 <名稱>.duckdns.org、Dynu 填 <名稱>.freeddns.org 等（或 Dynu 帳號裡的其他網域）、deSEC 填 <名稱>.dedyn.io。')));
		o.datatype = 'hostname';
		// DuckDNS 只能更新 duckdns.org 底下的名稱：擋下來；deSEC、Dynu 也能管自己的網域：只在上面的說明提示
		o.validate = function(sid, v) {
			if (!v) return true;
			var p = this.section.formvalue(sid, 'provider') || ddnsProvider;
			var b = common.dnsNameHints(p, [v], 'ddns').filter(function(h) { return h.block; })[0];
			return b ? b.text : true;
		};
		o.onchange = function(ev, sid, v) { records = [].concat(v || []); refreshProvider(); };
		o = dd(s.option(form.ListValue, 'ip_source', _('IP 來源'),
			_('上網查：從每個出口各自連出去問公網 IP（路由器在其他路由器後面也正確）。讀取網路介面：直接用介面上的公網位址。')));
		o.value('web', _('上網查公網 IP（推薦）'));
		o.value('interface', _('讀取網路介面上的位址'));
		o.default = 'web';
		o = dd(s.option(form.DynamicList, 'interfaces', _('要發布的出口（網路介面）'),
			_('多條對外線路時，選擇要發布哪幾個出口的 IP，同一個名稱會發布多筆記錄。空白 = 自動（預設路由走的那一個出口）。') +
			(ifaces.length ? '' : ' ' + _('服務沒有執行，讀不到介面清單：請直接輸入介面名稱，例如 pppoe-wan。')) +
			// description 會當 HTML：固定的 span，文字（業者能力不足的原因）用 esc()，換業者時 refreshProvider 改 textContent
			' <span id="kuroshio-ddns-multiip" style="color:#8a5a00">' + common.esc(multiIpNote()) + '</span>'));
		o.placeholder = 'pppoe-wan';
		o.validate = function(sid, v) { return !v || /^[A-Za-z0-9_.@:-]{1,32}$/.test(v) || _('介面名稱只能有英數字與 . _ - @ :'); };
		ifaces.forEach(function(i) {
			// 迴路介面不會是對外的出口
			if ((i.addrs || []).length && i.addrs.every(function(a) { return a.scope === 'loopback'; })) return;
			o.value(i.name, common.ifaceText(i));
		});
		o = dd(s.option(form.Flag, 'ipv4', _('發布 IPv4（A）')));
		o.default = '1';
		o.rmempty = false;
		o = dd(s.option(form.Flag, 'ipv6', _('發布 IPv6（AAAA）'),
			_('預設關閉：不少線路（例如中華電信）會擋外面連進來的 IPv6，發布了別人反而連不上。確定外面連得進來再打開；關閉時會移除自己建立的 AAAA 記錄。')));
		o.default = '0';
		o.rmempty = false;
		o = dd(s.option(form.Value, 'interval', _('檢查間隔（分鐘）')));
		o.datatype = 'range(1,1440)';
		o.placeholder = '5';
		if (pro) {
			o = s.option(widgets.DeviceSelect, 'iface4', _('IPv4 介面（舊欄位）'), _('舊版設定：上面有選出口時不使用。'));
			o.noaliases = true;
			o.retain = true;
			o.depends({ enabled: '1', ip_source: 'interface' });
			o = s.option(widgets.DeviceSelect, 'iface6', _('IPv6 介面（舊欄位）'), _('空白 = 同 IPv4 介面'));
			o.noaliases = true;
			o.retain = true;
			o.depends({ enabled: '1', ip_source: 'interface' });
			// 代理、Zone 只有 Cloudflare 有（其他業者不顯示；原因寫在上面的「註冊與限制」）
			o = s.option(form.Flag, 'proxied', _('經過 Cloudflare 代理（橘色雲朵）'), _('DoT 不能經過代理，給 DoH / DoT 用的記錄請保持關閉。'));
			o.depends({ enabled: '1', provider: 'cloudflare' });
			o.retain = true;
			o = dd(s.option(form.Value, 'ttl', _('TTL（秒）'), _('1 = 業者自動（Cloudflare 自動、deSEC 用網域的最小 TTL、DuckDNS 固定、Dynu 用網域的 TTL）；其他值照填，但不低於業者的最小值。')));
			o.datatype = 'uinteger';
			o.placeholder = '1';
			o = s.option(form.Value, 'zone', _('Zone'), _('只有 Cloudflare 用。空白 = 從記錄名稱自動判斷'));
			o.depends({ enabled: '1', provider: 'cloudflare' });
			o.retain = true;
			o.datatype = 'hostname';
			o = dd(s.option(form.Value, 'force_hours', _('強制確認間隔（小時）'), _('IP 沒變時多久重新向業者確認一次記錄（DuckDNS 讀不到記錄，到時間就重送一次）。')));
			o.datatype = 'uinteger';
			o.placeholder = '24';
			o = dd(s.option(form.Value, 'url4', _('IPv4 查詢網址')));
			o.placeholder = 'https://1.1.1.1/cdn-cgi/trace';
			o = dd(s.option(form.Value, 'url6', _('IPv6 查詢網址')));
			o.placeholder = 'https://[2606:4700:4700::1111]/cdn-cgi/trace';
		}
		common.panel(s, '_ddns_status', _('目前發布的結果'), function() { return ddnsPanel(ddnsStatus); });
		o = s.option(form.Button, '_ddns_now', _('立即更新'), _('服務執行中才能使用。'));
		o.depends('enabled', '1');
		o.inputtitle = _('立即更新');
		o.onclick = function() {
			return common.action('/api/ddns/update').then(function(r) {
				var st = r && r.result;
				if (!r || r.ok === false || !st) return common.notify(r);
				var lines = (st.records || []).map(function(x) { return '%s %s %s：%s'.format(x.name, x.type, x.ip || '', x.ok ? x.action : x.error); });
				ui.addNotification(null, E('div', {}, [T('p', {}, st.error || _('DDNS 已更新')), common.pre(lines.join('\n'))]), st.error ? 'warning' : 'info');
			});
		};

		if (pro) {
			s = m.section(form.NamedSection, 'site', 'site', _('公開網頁'), _('Windows 版的官網與統計頁。OpenWrt 上建議關閉，改用 LuCI 狀態頁；關閉不影響 DoH。'));
			o = s.option(form.Flag, 'enabled', _('啟用'));
			o.rmempty = false;
			o = s.option(form.Value, 'min_clients', _('排行最少人數'),
				_('公開頁的網站排行只列出至少這麼多位不同使用者造訪過的網站。留空 = 自動：對外開放（公開頁、DoH 都開著、有設定網域）時 2，其他 1。LuCI 的儀表板不受限制。'));
			o.datatype = 'and(uinteger,min(1))';
			o.placeholder = _('自動');
			o.depends('enabled', '1');
		}

		/**
		 * deSEC 註冊的「套用」：跟核心拿一次 token（只有這裡會回 token），把 DNS 業者改成 deSEC、打開 DDNS、
		 * 記錄名稱與綁定網域改成這個名稱、token 填進 dns_account.desec_token，再照平常的方式「儲存並套用」
		 * （OpenWrt 的 acme.sh 讀 UCI，要套用才拿得到 token）。只改表單上的值：其他還沒儲存的修改照樣一起存
		 */
		var widget = function(sec, opt) {
			var x = m.lookupOption(opt, sec);
			return x ? x[0].getUIElement(x[1]) : null;
		};
		desecApply = function(fail) {
			return desecCall('signup/apply').then(function(r) {
				var d = r.data || {};
				if (!r.ok || !d.domain || !d.token) return fail(_('套用失敗：') + (r.ok ? _('核心沒有回 token') : r.error));
				var set = function(sec, opt, v) { var w = widget(sec, opt); if (w) w.setValue(v); return !!w; };
				set('ddns', 'provider', 'desec');
				set('ddns', 'enabled', '1');
				ddnsProvider = 'desec';
				records = [String(d.domain)];
				return Promise.resolve(m.checkDepends()).then(function() {
					var ok = set('ddns', 'record', [String(d.domain)]) & set('ddns', '_token_desec', String(d.token)) & set('tls', 'domain', String(d.domain));
					if (!ok) return fail(_('套用失敗：找不到要填的欄位（請重新整理頁面再按一次）'));
					m.checkDepends();
					refreshProvider();
					return self.handleSaveApply(null, '0');
				});
			});
		};
		var banner = '';
		if (signup && signup.state === 'done' && window.KuroshioUiCore && typeof window.KuroshioUiCore.desecSignupView === 'function') {
			var sv = window.KuroshioUiCore.desecSignupView(signup, function(x) { return _(x); });
			var bmsg = E('div', { 'class': 'alert-message error', 'style': 'display:none' });
			var bbtn = T('button', { 'type': 'button', 'id': 'kuroshio-desec-banner-apply', 'class': 'btn cbi-button cbi-button-apply' }, _('套用'));
			bbtn.addEventListener('click', function(ev) {
				ev.preventDefault();
				bbtn.disabled = true;
				desecApply(function(t) { bmsg.textContent = t; bmsg.style.display = ''; }).then(function() { bbtn.disabled = false; }, function() { bbtn.disabled = false; });
			});
			banner = E('div', { 'class': 'alert-message warning', 'id': 'kuroshio-desec-banner' }, [
				T('strong', {}, sv.title + _('，還沒有套用')),
				T('p', {}, _('按「套用」把 DNS 業者（deSEC）、記錄名稱、綁定網域與 token 寫進設定並儲存套用。憑證（acme.sh）讀的是 UCI 的設定，沒有套用就拿不到 token。')),
				bbtn, bmsg]);
		}

		return m.render().then(function(node) { return E([], [common.modeBar(), banner, node, pathsSection(paths), common.footer()]); });
	}
});
