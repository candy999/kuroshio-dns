'use strict';
// 黑潮 DNS 本機設定頁（Windows 版；規格 02 第 6、7.2 節、規格 07）
// 原生 JS、不需要編譯。伺服器給的字串一律用 textContent 放進頁面，不組 HTML。
(function () {
	/** 這個設定頁本身的版本（核心版本由 /api/about 提供；兩者不同時「關於」分頁兩個都會顯示） */
	var UI_VERSION = '3.8.1';

	// ---------------------------------------------------------------- 小工具
	var $ = function (id) { return document.getElementById(id); };
	var MODE_KEY = 'kuroshio-ui-mode';  // 跟 LuCI 用同一個名稱
	var LOG_KEY = 'kuroshio-admin-log';
	var NOTICE_KEY = 'kuroshio-admin-notice';

	var store = {
		get: function (k) { try { return window.localStorage.getItem(k); } catch (e) { return null; } },
		set: function (k, v) { try { window.localStorage.setItem(k, v); } catch (e) { /* 私密瀏覽、停用儲存空間 */ } }
	};

	/** 建立元素：attrs 的 text = textContent、on* = 事件、class、其他照 setAttribute；children 可以是字串（文字節點）或元素 */
	function el(tag, attrs, children) {
		var e = document.createElement(tag);
		Object.keys(attrs || {}).forEach(function (k) {
			var v = attrs[k];
			if (v == null || v === false) return;
			if (k === 'text') e.textContent = String(v);
			else if (k === 'class') e.className = v;
			else if (k.slice(0, 2) === 'on' && typeof v === 'function') e.addEventListener(k.slice(2), v);
			else if (k === 'value') e.value = v;
			else if (k === 'checked') e.checked = !!v;
			else e.setAttribute(k, v === true ? '' : String(v));
		});
		append(e, children);
		return e;
	}
	function append(e, children) {
		[].concat(children == null ? [] : children).forEach(function (c) {
			if (c == null || c === false) return;
			e.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
		});
		return e;
	}
	function clear(e) { while (e.firstChild) e.removeChild(e.firstChild); return e; }
	function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

	function clone(v) { return v === undefined ? undefined : JSON.parse(JSON.stringify(v)); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function deepEqual(a, b) {
		if (a === b) return true;
		if (Array.isArray(a)) {
			if (!Array.isArray(b) || a.length !== b.length) return false;
			for (var i = 0; i < a.length; i++) if (!deepEqual(a[i], b[i])) return false;
			return true;
		}
		if (isObj(a) && isObj(b)) {
			var ka = Object.keys(a), kb = Object.keys(b);
			if (ka.length !== kb.length) return false;
			return ka.every(function (k) { return Object.prototype.hasOwnProperty.call(b, k) && deepEqual(a[k], b[k]); });
		}
		return false;
	}
	function getPath(obj, key) {
		return String(key).split('.').reduce(function (a, k) { return isObj(a) ? a[k] : undefined; }, obj);
	}
	function setPath(obj, key, val) {
		var ks = String(key).split('.'), o = obj;
		for (var i = 0; i < ks.length - 1; i++) {
			if (!isObj(o[ks[i]])) o[ks[i]] = {};
			o = o[ks[i]];
		}
		o[ks[ks.length - 1]] = val;
	}
	function delPath(obj, key) {
		var ks = String(key).split('.');
		(function walk(o, i) {
			if (!isObj(o)) return;
			if (i === ks.length - 1) { delete o[ks[i]]; return; }
			walk(o[ks[i]], i + 1);
			if (isObj(o[ks[i]]) && !Object.keys(o[ks[i]]).length) delete o[ks[i]];
		})(obj, 0);
	}
	/** 只留跟預設值不同的欄位（規格 02 第 4 節：config.json 只存跟預設值不同的欄位）；預設值沒有的欄位一律保留 */
	function prune(user, defs) {
		var out = {};
		Object.keys(user || {}).forEach(function (k) {
			var v = user[k], d = isObj(defs) ? defs[k] : undefined;
			if (v === null) return;  // null 在合併時等於沒寫
			if (isObj(v) && isObj(d)) {
				var p = prune(v, d);
				if (Object.keys(p).length) out[k] = p;
			} else if (d === undefined || !deepEqual(v, d)) {
				out[k] = clone(v);
			}
		});
		return out;
	}

	var nf = new Intl.NumberFormat('zh-TW');
	function fmtNum(n) { return n == null || n === '' || isNaN(n) ? '-' : nf.format(n); }
	// 百分比（3.5.1：ui-core.js 的 pct，不是全部最多 99.9%、不是 0 最少 <0.1%）
	function pct(a, b) { return b ? core.pct(a / b, 1) : '-'; }
	/**
	 * 跟介面框架無關的共用邏輯（日期時間、位元組、憑證涵蓋、恢復預設清單）：shared/ui-core.js（data/shared/，
	 * 跟 LuCI、第三方韌體同一份），index.html 在這個檔之前載入成全域的 KuroshioUiCore
	 */
	var core = window.KuroshioUiCore || {};
	/** 日期時間：2026-11-12 10:22（固定格式、不跟瀏覽器語系）；mode 見 ui-core.js 的 fmtTime */
	function fmtTime(t, mode) {
		if (!t) return '-';
		var c = core.fmtTime ? core : window.KuroshioDashboard;
		return c && c.fmtTime ? c.fmtTime(t, mode) : String(t);
	}
	function fmtUptime(s) {
		if (s == null) return '-';
		var d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
		return (d ? d + ' 天 ' : '') + (d || h ? h + ' 小時 ' : '') + m + ' 分';
	}
	/** 還沒存的時間：0 = 都存了 */
	function fmtAge(sec) {
		if (sec == null) return '-';
		if (sec <= 0) return '全部已存';
		if (sec < 3600) return Math.max(1, Math.round(sec / 60)) + ' 分鐘';
		return (sec / 3600).toFixed(1) + ' 小時';
	}
	/** 時間長度（小時，可以是小數）→ 10 分鐘 / 24 小時 / 1.5 小時（「最久未存」的上限：記憶體或磁碟上是 10 分鐘） */
	function fmtHours(h) {
		if (h == null) return '-';
		var s = Math.round(h * 3600);
		if (s < 3600) return Math.max(1, Math.round(s / 60)) + ' 分鐘';
		var x = s / 3600;
		return (x % 1 === 0 ? String(x) : x.toFixed(1)) + ' 小時';
	}
	/** 位元組 → 1023 B / 12 KB / 1.5 MB（ui-core.js 的 fmtBytes） */
	function fmtBytes(b) { return core.fmtBytes(b); }
	/** 位址數量：一萬以上用「萬」（1,401 萬），跟一般人講 IP 數量的方式一樣 */
	function fmtWan(n) {
		if (n == null || isNaN(n)) return '-';
		return n >= 10000 ? nf.format(Math.floor(n / 10000)) + ' 萬' : nf.format(n);
	}
	function pretty(v) { return typeof v === 'string' ? v : JSON.stringify(v, null, 2); }

	// ---------------------------------------------------------------- 格式檢查（後端不接受的值不寫進設定）
	/** IPv4 位址（不接受前面補 0，跟後端的解析一致） */
	function isIPv4(s) {
		var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
		return !!m && m.slice(1).every(function (x) { return +x <= 255 && (x.length === 1 || x.charAt(0) !== '0'); });
	}
	/** IPv6 位址（不含 %網卡、不含中括號） */
	function isIPv6(s) {
		if (!/^[0-9a-fA-F:.]+$/.test(s) || s.indexOf(':') < 0) return false;
		var dbl = s.split('::');
		if (dbl.length > 2) return false;
		var groups = function (part) { return part === '' ? [] : part.split(':'); };
		var all = groups(dbl[0]).concat(dbl.length === 2 ? groups(dbl[1]) : []), n = 0;
		for (var i = 0; i < all.length; i++) {
			var g = all[i];
			if (g.indexOf('.') >= 0) {
				if (i !== all.length - 1 || !isIPv4(g)) return false;
				n += 2;
			} else {
				if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return false;
				n++;
			}
		}
		return dbl.length === 2 ? n <= 7 : n === 8;
	}
	function isIP(s) { return isIPv4(s) || isIPv6(s); }
	/** IP 或網段（IP/前綴長度；IPv4 0～32、IPv6 0～128）。主機位元不是 0 也接受（後端取網段），跟後端 parse_cidr 一致 */
	function checkCidr(s) {
		var m = /^([^/\s]+)(?:\/(\d{1,3}))?$/.exec(s);
		if (!m) return { err: '格式是 IP 或 IP/前綴長度，例如 203.0.113.7、198.51.100.0/24、2001:db8::/32' };
		var v4 = isIPv4(m[1]);
		if (!v4 && !isIPv6(m[1])) return { err: '「' + m[1] + '」不是 IP 位址（不含埠號與中括號）' };
		if (m[2] == null) return { val: v4 ? m[1] : m[1].toLowerCase() };
		var n = Number(m[2]), max = v4 ? 32 : 128;
		if (n > max) return { err: (v4 ? 'IPv4' : 'IPv6') + ' 的前綴長度是 0～' + max };
		return { val: (v4 ? m[1] : m[1].toLowerCase()) + '/' + n };
	}
	/** 完整網域名稱（至少兩段；不是 IP） */
	function isDomain(s) {
		if (!s || s.length > 253) return false;
		var ls = s.split('.');
		if (ls.length < 2 || /^\d+$/.test(ls[ls.length - 1])) return false;
		return ls.every(function (l) { return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(l); });
	}
	/** validate → 檢查一個值：回 { val }（整理過的值）或 { err } */
	var VALID = {
		domain: function (s) {
			var d = s.replace(/\.$/, '').toLowerCase();
			return isDomain(d) ? { val: d } : { err: '請輸入完整的網域名稱，例如 dns.example.com（不含 https:// 與路徑）' };
		},
		record: function (s) {
			var d = s.replace(/\.$/, '').toLowerCase();
			return isDomain(d.replace(/^\*\./, '')) ? { val: d } : { err: '請輸入完整的網域名稱，例如 home.example.com' };
		},
		cidr: checkCidr,
		ip: function (s) {
			return isIP(s) ? { val: s } : { err: '請輸入 IP 位址，例如 0.0.0.0、192.168.1.10 或 ::（不含埠號、中括號與 %網卡）' };
		},
		iisSite: function (s) {
			// 跟後端 iiscert::valid_site 一樣：文字、數字、空白與 . _ - ( )，最多 128 位元組
			var bytes = window.TextEncoder ? new TextEncoder().encode(s).length : s.length * 3;
			return /^[\p{L}\p{N} ._()-]+$/u.test(s) && bytes <= 128 ? { val: s } : { err: '站台名稱只能有文字、數字、空白與 . _ - ( )' };
		}
	};
	function validate(f, s) { return f.validate && VALID[f.validate] ? VALID[f.validate](s) : { val: s }; }

	/**
	 * 複製文字到剪貼簿（設定頁在 127.0.0.1，可以用 Clipboard API；不行時退回舊方法，
	 * 再不行就跳出已經全選的文字框讓人手動複製）。label = 提示裡的說明（長文字不整段顯示）
	 */
	function copyText(text, label) {
		var legacy = function () {
			var ta = el('textarea', { class: 'offscreen', readonly: true, 'aria-hidden': 'true' });
			ta.value = text;
			document.body.appendChild(ta);
			ta.select();
			var okc = false;
			try { okc = document.execCommand('copy'); } catch (e) { okc = false; }
			document.body.removeChild(ta);
			return okc ? Promise.resolve() : Promise.reject(new Error('copy'));
		};
		var p = navigator.clipboard && navigator.clipboard.writeText ? navigator.clipboard.writeText(text).catch(legacy) : legacy();
		return p.then(function () {
			toast(label ? '已複製' + label + '（' + text.length + ' 字）' : text.length > 120 ? '已複製（' + text.length + ' 字）' : '已複製：' + text);
		}, function () { manualCopy(text); });
	}
	/** 瀏覽器不讓網頁複製：跳出已全選的文字框 */
	function manualCopy(text) {
		var ta = el('textarea', { readonly: true, rows: 14 });
		ta.value = text;
		var box = el('div', { role: 'dialog', 'aria-modal': 'true', class: 'copybox' }, [
			el('div', { class: 'card' }, [
				el('p', { text: '這個瀏覽器不讓網頁直接複製：文字已經全選，請按 Ctrl+C（手機長按「複製」）。' }),
				ta,
				el('p', {}, [el('button', { type: 'button', class: 'btn small', text: '關閉', onclick: function () { document.body.removeChild(box); } })])
			])
		]);
		document.body.appendChild(box);
		ta.focus();
		ta.select();
	}
	/** 存成文字檔 */
	function downloadText(text, name) {
		var a = el('a', { download: name });
		a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
		document.body.appendChild(a);
		a.click();
		setTimeout(function () { URL.revokeObjectURL(a.href); document.body.removeChild(a); }, 1000);
	}
	function stamp() { var d = new Date(), p = function (n) { return (n < 10 ? '0' : '') + n; }; return d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + '-' + p(d.getHours()) + p(d.getMinutes()); }

	var toastTimer;
	function toast(text, isErr) {
		var t = $('toast');
		t.textContent = text;
		t.className = 'toast' + (isErr ? ' err' : '');
		t.hidden = false;
		clearTimeout(toastTimer);
		toastTimer = setTimeout(function () { t.hidden = true; }, 3500);
	}

	// ---------------------------------------------------------------- 後端
	/** 呼叫管理 API；回 { status, ok, data }，網路錯誤時 status = 0。401 → 回到登入畫面 */
	function api(path, opts) {
		opts = opts || {};
		var init = { method: opts.method || 'GET', credentials: 'same-origin', cache: 'no-store', headers: {} };
		if (opts.raw !== undefined) {
			// 檔案內容（匯入備份）
			init.headers['content-type'] = 'application/octet-stream';
			init.body = opts.raw;
		} else if (opts.body !== undefined) {
			init.headers['content-type'] = 'application/json';
			init.body = typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body);
		}
		return fetch(path, init).then(function (r) {
			return r.text().then(function (t) {
				var data = null;
				try { data = t ? JSON.parse(t) : null; } catch (e) { data = t; }
				if (r.status === 401 && !opts.noAuthRedirect) showLogin('登入已過期，請重新登入。');
				return { status: r.status, ok: r.ok, data: data };
			});
		}, function (e) {
			return { status: 0, ok: false, data: { error: '連不上服務（' + e.message + '）' } };
		});
	}
	function errText(r) {
		if (r.status === 0) return r.data.error;
		var d = r.data;
		var msg = d && typeof d === 'object' && d.error ? d.error : (typeof d === 'string' && d ? d : 'HTTP ' + r.status);
		return r.status === 404 ? msg + '（這個功能沒有啟用）' : msg;
	}
	function qs(params) {
		return Object.keys(params).filter(function (k) { return params[k] !== '' && params[k] != null; })
			.map(function (k) { return encodeURIComponent(k) + '=' + encodeURIComponent(params[k]); }).join('&');
	}

	// ---------------------------------------------------------------- 狀態
	var S = {
		session: null,
		fields: null,
		cfg: null,          // GET /api/config 的回應
		cfgError: null,
		orig: {},           // 目前檔案裡的使用者設定（已去掉跟預設相同的欄位）
		work: {},           // 編輯中的使用者設定
		errors: {},         // 欄位格式錯誤：key → 訊息
		group: null,
		tab: null,
		saving: false,
		rawDirty: false,
		ifaces: null,       // GET /api/interfaces 的 Promise（網卡清單，整個頁面共用）
		live: []            // 目前這個分類裡，欄位一改就要重畫的面板
	};
	var isPro = function () { return store.get(MODE_KEY) === 'pro'; };

	// ---------------------------------------------------------------- 開始
	document.addEventListener('DOMContentLoaded', boot);

	function boot() {
		var params = new URLSearchParams(location.search);
		var failed = params.get('login') === 'failed';
		if (location.search) history.replaceState(null, '', location.pathname + location.hash);
		$('login-err').hidden = !failed;

		var nt = $('notice');
		nt.open = store.get(NOTICE_KEY) !== 'closed';
		nt.addEventListener('toggle', function () { store.set(NOTICE_KEY, nt.open ? 'open' : 'closed'); });

		bindStatic();
		loadAbout();
		api('/api/session', { noAuthRedirect: true }).then(function (r) {
			$('boot').hidden = true;
			if (!r.ok || !r.data) {
				$('boot').hidden = false;
				$('boot').textContent = '讀取失敗：' + errText(r);
				return;
			}
			S.session = r.data;
			header();
			if (S.session.auth && !S.session.loggedIn) showLogin(failed ? null : '');
			else startMain();
		});
	}

	// ---------------------------------------------------------------- 關於（版本、授權、原始碼；不用登入）
	function safeUrl(u) { return typeof u === 'string' && /^https?:\/\/[^\s]+$/i.test(u) ? u : null; }
	function loadAbout() {
		return api('/api/about', { noAuthRedirect: true }).then(function (r) {
			S.about = r.ok && isObj(r.data) ? r.data : null;
			var a = S.about || {};
			$('foot-name').textContent = '黑潮 DNS ' + (a.version ? 'v' + a.version : '');
			var lic = $('foot-license');
			if (a.license) lic.textContent = a.license;
			if (safeUrl(a.licenseUrl)) lic.href = a.licenseUrl;
			var src = $('foot-src'), u = safeUrl(a.source);
			src.textContent = u ? u.replace(/^https?:\/\//, '') : '-';
			if (u) src.href = u; else src.removeAttribute('href');
			if (S.tab === 'about') renderAbout();
		});
	}
	function renderAbout() {
		var a = S.about || {};
		var link = function (u, text) {
			var ok = safeUrl(u);
			return ok ? el('a', { href: ok, target: '_blank', rel: 'noopener noreferrer', text: text || ok }) : (text || u || '-');
		};
		var rows = [
			['名稱', a.name || '黑潮 DNS（Kuroshio DNS）'],
			['核心版本', a.version || (S.session && S.session.version) || '-'],
			['設定頁版本', UI_VERSION + (a.version && a.version !== UI_VERSION ? '（跟核心版本不同：設定頁檔案可能是別的版本）' : '')],
			['授權', a.license ? link(a.licenseUrl, a.license) : '-'],
			['原始碼', link(a.source)],
			['程式語言', a.language || '-'],
			['編譯平台', a.target || '-'],
			['功能', [].concat(a.features || []).join('、') || '-'],
			['執行方式', S.session ? (S.session.mode === 'service' ? 'Windows 服務' : 'cmd 直接執行') + ' · ' + (S.session.os || '') : '-'],
			['設定檔', (S.session && S.session.configFile) || '-']
		];
		var tb = clear($('about-kv').tBodies[0]);
		rows.forEach(function (r) { tb.appendChild(el('tr', {}, [el('th', { text: r[0] }), el('td', {}, r[1])])); });
		$('about-src').textContent = safeUrl(a.source) || '';
		if (!S.about) tb.appendChild(el('tr', {}, el('td', { colspan: 2, class: 'empty', text: '讀取不到 /api/about（核心版本較舊？）' })));
	}

	function header() {
		var s = S.session;
		$('hdr-sub').textContent = '本機設定頁 · ' + (s.version || '');
		var m = $('hdr-mode');
		m.textContent = s.mode === 'service' ? 'Windows 服務' : 'cmd 直接執行';
		m.hidden = false;
		$('logout').hidden = !s.auth;
	}

	function showLogin(msg) {
		stopTimers();
		if (dash) dash.pause();
		if (line) line.pause();
		$('main').hidden = true;
		$('login').hidden = false;
		$('logout').hidden = true;
		if (msg) {
			$('login-err').textContent = msg;
			$('login-err').hidden = false;
		}
		setTimeout(function () { $('login-token').focus(); }, 0);
	}

	function startMain() {
		$('login').hidden = true;
		$('main').hidden = false;
		var loadFields = S.fields ? Promise.resolve() : fetch('fields.json', { cache: 'no-store' })
			.then(function (r) { return r.json(); })
			.then(function (f) { S.fields = f; }, function () { S.fields = { groups: [] }; });
		Promise.all([loadFields, loadConfig()]).then(function () {
			route();
			startTimers();
		});
	}

	function loadConfig() {
		if (S.session.uci) {
			S.cfg = null;
			S.cfgError = 'uci';
			return Promise.resolve();
		}
		return api('/api/config').then(function (r) {
			if (r.status === 401) return;
			if (!r.ok) {
				S.cfg = null;
				S.cfgError = r.status === 404 ? 'uci' : errText(r);
				return;
			}
			S.cfg = r.data;
			S.cfgError = null;
			S.orig = prune(r.data.user || {}, r.data.defaults || {});
			// 編輯從「檔案原本的內容」開始：不認識的欄位、跟預設相同的欄位都先保留，存檔時才整理
			S.work = clone(isObj(r.data.user) ? r.data.user : {});
			S.errors = {};
			S.rawDirty = false;
		});
	}

	// ---------------------------------------------------------------- 分頁
	var TABS = ['status', 'dashboard', 'line', 'settings', 'tools', 'log', 'about'];
	function route() {
		// #log?result=blocked&name=…：儀表板、狀態的數字點下去帶過來的篩選（3.7.0）
		var t = location.hash.replace('#', '').replace(/\?.*$/, '');
		if (TABS.indexOf(t) < 0) t = 'status';
		S.tab = t;
		document.querySelectorAll('#tabs a').forEach(function (a) {
			a.setAttribute('aria-selected', a.getAttribute('data-tab') === t ? 'true' : 'false');
		});
		TABS.forEach(function (x) { $('tab-' + x).hidden = x !== t; });
		if (t === 'status') refreshStatus();
		showDashboard(t === 'dashboard');
		showLine(t === 'line');
		if (t === 'settings') {
			// #settings?group=linewatch：其他分頁的「設定」連結直接打開那一組（3.8.0）
			var g = /\?group=([a-z0-9-]+)$/.exec(location.hash);
			if (g) S.group = g[1];
			renderSettings();
		}
		noticeVisibility();
		if (t === 'tools') renderTools();
		if (t === 'log') { qlogApplyHash(); refreshLog(); refreshQlog(); }
		if (t === 'about') renderAbout();
	}

	/** Windows 提醒：狀態分頁與「服務與監聽」設定才顯示 */
	function noticeVisibility() {
		$('notice').hidden = !(S.tab === 'status' || (S.tab === 'settings' && S.group === 'listen' && !S.cfgError));
	}

	function bindStatic() {
		window.addEventListener('hashchange', route);
		// 登入用 fetch 送出：伺服器的 Referrer-Policy 是 no-referrer，瀏覽器原生表單 POST 會帶 `Origin: null`，
		// 被「拒絕跨站請求」擋下；fetch 是同源 CORS 模式，一定帶真正的 Origin
		$('login-form').addEventListener('submit', function (ev) {
			ev.preventDefault();
			var btn = $('login-form').querySelector('button');
			btn.disabled = true;
			fetch('/login', {
				method: 'POST', credentials: 'same-origin', cache: 'no-store',
				headers: { 'content-type': 'application/x-www-form-urlencoded' },
				body: 'token=' + encodeURIComponent($('login-token').value.trim())
			}).then(function (r) {
				btn.disabled = false;
				if (/login=failed/.test(r.url) || !r.ok) {
					$('login-err').textContent = r.ok || r.status === 303 ? 'token 不正確，請再試一次。' : '登入失敗：HTTP ' + r.status;
					$('login-err').hidden = false;
					$('login-token').select();
					return;
				}
				location.reload();
			}, function (e) {
				btn.disabled = false;
				$('login-err').textContent = '連不上服務（' + e.message + '）';
				$('login-err').hidden = false;
			});
		});
		$('mode-toggle').addEventListener('click', function (ev) {
			var b = ev.target.closest('button[data-mode]');
			if (!b) return;
			store.set(MODE_KEY, b.getAttribute('data-mode'));
			renderSettings();
			noticeVisibility();
		});
		$('btn-save').addEventListener('click', function () { saveForm(); });
		$('btn-discard').addEventListener('click', function () {
			S.work = clone(S.cfg.user || {});
			S.errors = {};
			S.rawDirty = false;
			renderSettings();
			toast('已放棄未儲存的變更');
		});
		$('log-refresh').addEventListener('click', refreshLog);
		$('log-filter').addEventListener('input', showLog);
		// 查詢紀錄（3.5.0；3.6.8 時間區間、結果篩選、標記、除錯網址、一鍵複製）
		$('qlog-on').addEventListener('click', function () { api('/api/querylog/enable?minutes=60', { method: 'POST' }).then(refreshQlog); });
		$('qlog-off').addEventListener('click', function () { api('/api/querylog/enable?minutes=0', { method: 'POST' }).then(function (r) { if (r.ok && r.data && r.data.message) toast(r.data.message); refreshQlog(); }); });
		$('qlog-refresh').addEventListener('click', refreshQlog);
		['qlog-name', 'qlog-client', 'qlog-result', 'qlog-since', 'qlog-until', 'qlog-mark'].forEach(function (id) { $(id).addEventListener('change', refreshQlog); });
		[].forEach.call(document.querySelectorAll('[data-qlog-min]'), function (b) {
			b.addEventListener('click', function () {
				var m = +b.getAttribute('data-qlog-min');
				$('qlog-mark').value = '';
				$('qlog-since').value = m ? toLocalInput(Date.now() - m * 60000) : '';
				$('qlog-until').value = '';
				refreshQlog();
			});
		});
		$('qlog-copy').addEventListener('click', function () {
			if (!qlogLast) return toast('先按「查詢」', true);
			copyText(core.qlogText(qlogLast.data, qlogLast.opt), '查詢紀錄');
		});
		$('qlog-copy-all').addEventListener('click', function () { qlogAll(false); });
		$('qlog-dl').addEventListener('click', function () { qlogAll(true); });
		$('mark-add').addEventListener('click', addMark);
		$('dkey-exp').addEventListener('change', function () { $('dkey-until').hidden = $('dkey-exp').value !== 'until'; });
		$('dkey-add').addEventListener('click', addDebugKey);
		var saved = {};
		try { saved = JSON.parse(store.get(LOG_KEY) || '{}') || {}; } catch (e) { saved = {}; }
		if (saved.lines) $('log-lines').value = String(saved.lines);
		if (saved.auto === false) $('log-auto').checked = false;
		var keep = function () { store.set(LOG_KEY, JSON.stringify({ lines: +$('log-lines').value, auto: $('log-auto').checked })); };
		$('log-lines').addEventListener('change', function () { keep(); refreshLog(); });
		$('log-auto').addEventListener('change', keep);
		window.addEventListener('beforeunload', function (ev) {
			if (S.cfg && isDirty() && !S.saving) { ev.preventDefault(); ev.returnValue = ''; }
		});
		document.addEventListener('visibilitychange', function () {
			if (document.visibilityState === 'visible' && !$('main').hidden) tick();
		});
	}

	// 狀態每 5 秒、日誌自動更新也是 5 秒；頁面看不到時不更新
	var timer = null;
	function startTimers() { stopTimers(); timer = setInterval(tick, 5000); }
	function stopTimers() { if (timer) clearInterval(timer); timer = null; }
	function tick() {
		if (document.visibilityState !== 'visible' || S.saving) return;
		if (S.tab === 'status') refreshStatus();
		if (S.tab === 'log' && $('log-auto').checked) { refreshLog(); refreshQlog(); }
	}

	// ---------------------------------------------------------------- 儀表板分頁
	// 共用儀表板（dashboard/dashboard.js，跟公開頁、LuCI 同一份）＋管理 API 的完整資料（排行不受 site.minClients 限制、上游網址不遮）。
	// 第一次打開才建立；切到別的分頁就暫停自動更新
	var dash = null;
	function showDashboard(on) {
		if (!on) { if (dash) dash.pause(); return; }
		if (dash) { dash.resume(); return; }
		var KD = window.KuroshioDashboard;
		if (!KD) {
			$('dash-err').textContent = '讀不到 dashboard/dashboard.js（設定頁的檔案不完整？）';
			$('dash-err').hidden = false;
			return;
		}
		var get = function (url) {
			return api(url).then(function (r) {
				if (!r.ok) throw new Error(errText(r));
				return r.data;
			});
		};
		dash = KD.mount($('dash-root'), {
			adapter: KD.httpAdapter('/api/', get),
			sections: KD.ADMIN_SECTIONS,
			idPrefix: 'kd-',
			rich: true,
			toolbar: true,
			domainsMode: 'server',
			showErrors: true,
			onLog: openQlog,
			refreshMs: 15000
		});
	}

	// ---------------------------------------------------------------- 線路與服務分頁（3.8.0）
	// 跟公開頁的 /line 同一份畫面；管理 API 多給個別網站、節點、路線與今天的用量
	var line = null;
	function showLine(on) {
		if (!on) { if (line) line.pause(); return; }
		if (line) { line.resume(); return; }
		var KD = window.KuroshioDashboard;
		if (!KD || !KD.lineMount) {
			$('line-err').textContent = '讀不到 dashboard/dashboard.js（設定頁的檔案不完整？）';
			$('line-err').hidden = false;
			return;
		}
		line = KD.lineMount($('line-root'), {
			get: function (range) {
				return api('/api/linewatch?range=' + range).then(function (r) {
					if (!r.ok) throw new Error(errText(r));
					return r.data;
				});
			},
			settings: '#settings?group=linewatch',
			heading: 'h3'
		});
	}

	// ---------------------------------------------------------------- 狀態分頁
	var ROLE = { pinned: '固定', auto: '自動', fallback: '備援', chain: '串接' };
	var statusBusy = false;

	/** `f`：點下去看查詢紀錄的篩選條件（3.7.0；沒給就是一般的卡片） */
	function tile(k, v, s, f) {
		var h = f && core.qlogHash ? '#log?' + core.qlogHash(f) : '';
		return el(h ? 'a' : 'div', h ? { class: 'tile tile-log', href: h, title: '點一下看查詢紀錄' } : { class: 'tile' }, [el('div', { class: 'k', text: k }), el('div', { class: 'v', text: v }), s ? el('div', { class: 's', text: s }) : null]);
	}
	function badge(text, kind) { return el('span', { class: 'badge ' + (kind || ''), text: text }); }
	function tableRows(tbody, rows, cols) {
		clear(tbody);
		if (!rows.length) {
			tbody.appendChild(el('tr', {}, el('td', { class: 'empty', colspan: cols, text: '沒有資料' })));
			return;
		}
		rows.forEach(function (r) {
			tbody.appendChild(el('tr', {}, r.map(function (c) {
				if (c && c.nodeType) return el('td', {}, c);
				if (c && typeof c === 'object') return el('td', { class: c.cls || '' }, c.node || c.text);
				return el('td', { text: c == null ? '-' : c });
			})));
		});
	}

	function refreshStatus() {
		if (statusBusy) return;
		statusBusy = true;
		Promise.all([api('/api/status'), S.cfg && getPath(S.cfg.effective, 'acme.enabled') ? api('/api/acme') : Promise.resolve(null)])
			.then(function (res) {
				statusBusy = false;
				var r = res[0];
				if (r.status === 401) return;
				$('st-err').hidden = r.ok;
				if (!r.ok) { $('st-err').textContent = '讀取狀態失敗：' + errText(r); return; }
				renderStatus(r.data, res[1] && res[1].ok ? res[1].data : null);
				$('st-updated').textContent = '更新於 ' + fmtTime(Date.now(), 'timesec') + '（每 5 秒自動更新）';
			});
	}

	function mbOf(kb) { return kb != null ? fmtNum(Math.round(kb / 1024)) : '-'; }
	/** 記憶體控制動態決定的大小（規格 09） */
	function memSizes(z) {
		if (!z) return '';
		var out = [];
		if (z.cacheEntries != null) out.push('快取 ' + fmtNum(z.cacheEntries) + ' / ' + fmtNum(z.cacheMax) + ' 筆');
		if (z.cdnInRam != null) out.push('CDN ' + fmtNum(z.cdnInRam) + ' 筆' + (z.cdnOnDiskOnly ? '（另 ' + fmtNum(z.cdnOnDiskOnly) + ' 筆在磁碟）' : ''));
		if (z.filterListRules != null) out.push('清單 ' + fmtNum(z.filterListRules) + ' 條');
		return out.join(' · ');
	}
	/**
	 * 每日評測對照組的一行摘要（3.5.0，ui-core.js 的 controlSummary）：讀 /api/benchmark（評測結果原樣），
	 * 只在評測時間變了才重讀（狀態每 5 秒更新，評測一天一次）
	 */
	var ctlAt = null, ctlBusy = false;
	function controlLine(au) {
		var at = au ? au.generatedAt || '' : '';
		if (ctlBusy || at === ctlAt || typeof core.controlSummary !== 'function') return;
		ctlBusy = true;
		api('/api/benchmark').then(function (r) {
			ctlBusy = false;
			ctlAt = at;
			var t = r.ok && r.data ? core.controlSummary(r.data.protected) : null;
			// 評測範圍與惡意網站探測（3.5.0）
			var scope = r.ok && r.data && typeof core.benchScope === 'function' ? core.benchScope(r.data) : null;
			var p = $('st-control');
			if (!p) return;
			p.hidden = !t && !scope;
			p.textContent = [scope, t ? t + '（有過濾的大型 DNS，用來確認評測判得出過濾；永遠不選）' : null].filter(Boolean).join(' · ');
		});
	}
	function renderStatus(st, acme) {
		var s = S.session, d = (st.stats && st.stats.today) || {}, sys = st.system || {}, lat = d.latency || {};
		var ms = function (x) { return x && x.p50 != null ? x.p50 + ' / ' + (x.p95 != null ? x.p95 : '>1000') + ' ms' : '-'; };
		var routeAcc = 0, routeN = 0;
		Object.keys(d.route || {}).forEach(function (k) { routeAcc += d.route[k].acc || 0; routeN += d.route[k].n || 0; });
		var f = st.filter, per = sys.persist || {}, mem = sys.memory || {};
		// 記憶體控制（規格 09）：釋出中的項目、停用中的過濾清單（停用期間少了這些保護，要明顯）
		var shed = mem.shed || [], mb = $('st-mem');
		if (mb) {
			clear(mb);
			var sim = mem.simulated;
			mb.hidden = !(shed.length || (f && f.notice) || mem.floor || sim || mem.futile);
			if (!mb.hidden) {
				append(mb, [
					el('h3', { text: '記憶體控制' }),
					// 測試開關（3.5.0，system.testHooks）：模擬記憶體不足中，正式使用時一眼看得出來
					sim ? el('p', { class: 'msg warn', text: '測試模式：模擬系統可用記憶體只剩 ' + sim.availMB + ' MB（還有 ' + Math.ceil((sim.remainingSec || 0) / 60) + ' 分鐘，到期自動恢復）。不是測試的話請把設定的 system.testHooks 關掉。' }) : null,
					mem.protectedSuspended ? el('p', { class: 'msg err', text: '記憶體嚴重不足：連保護清單（惡意 / 反詐騙）都暫停了，只剩自訂規則；DNS 照常轉送。記憶體回來後自動恢復。' }) :
						mem.floor ? el('p', { class: 'msg err', text: '記憶體不足：只轉送 DNS（暫停 CDN 調整、快取最小）。記憶體回來後自動恢復。' }) : null,
					// 退讓於事無補（3.5.0）：缺口是其他程式造成，黑潮全部讓出也補不了
					mem.futile ? el('p', { class: 'msg warn', text: '系統可用記憶體不足是其他程式造成（缺口約 ' + fmtBytes(mem.deficitBytes) + '，黑潮自己約 ' + fmtBytes(mem.ownBytes) + '）：讓出也補不了，所以只停止長大、照樣寫出快照，不縮快取、不停用過濾清單。' }) : null,
					f && f.notice ? el('p', { class: 'msg warn', text: f.notice }) : null,
					el('p', { class: 'muted', text: '目前：' + (mem.stateLabel || mem.state || '-') + '（系統可用 ' + mbOf(mem.availKB) + ' MB / 保留 ' + mbOf(mem.reserveKB) + ' MB）' + (mem.waiting ? ' · ' + mem.waiting : '') }),
					shed.length ? el('ul', {}, shed.map(function (x) { return el('li', { text: x.label + ' ' + (x.detail || '') + '（約 ' + fmtBytes(x.freedBytes) + '，' + fmtTime(x.at) + '）' }); })) : null
				].filter(Boolean));
			}
		}
		clear($('st-tiles'));
		append($('st-tiles'), [
			tile('版本', st.version || s.version || '-', (s.mode === 'service' ? 'Windows 服務' : 'cmd 直接執行') + ' · ' + (s.os || '')),
			tile('硬體', [sys.memTotalMB ? fmtNum(sys.memTotalMB) + ' MB' : '', sys.cores ? sys.cores + ' 核' : ''].filter(Boolean).join(' · ') || '-', sys.arch || ''),
			tile('系統記憶體', mem.availKB != null ? '可用 ' + mbOf(mem.availKB) + ' MB' : (sys.memAvailableMB != null ? '可用 ' + fmtNum(sys.memAvailableMB) + ' MB' : '-'),
				'保留 ' + mbOf(mem.reserveKB) + ' MB（' + (mem.reserveAuto ? '自動' : '設定') + '）' + (mem.headroomKB != null ? ' · 保留以上 ' + mbOf(mem.headroomKB) + ' MB' : '') +
				(mem.enabled ? ' · ' + (mem.stateLabel || mem.state) + (mem.growth === false ? '（不再長大）' : '') : '') +
				(mem.psi ? ' · PSI ' + mem.psi.someAvg10 + '%' : '')),
			// system.rssKB 讀不到時（3.5.0 之前的 Windows）退回 memory.rssKB
			tile('本程式記憶體', (sys.rssKB || mem.rssKB) ? ((sys.rssKB || mem.rssKB) / 1024).toFixed(1) + ' MB' : '-', memSizes(mem.sizes)),
			tile('已執行', fmtUptime(st.stats && st.stats.uptimeSec), '今天：' + (d.date || '-')),
			tile('今天查詢', fmtNum(d.query), ['快取命中率 ' + (d.hitRate != null ? d.hitRate + '%' : '-'),
				typeof core.prefetchText === 'function' ? core.prefetchText(st.prefetch) : null].filter(Boolean).join(' · ')),
			tile('攔截', fmtNum(d.blocked), '廣告 ' + fmtNum(d.blockedAds) + ' · 遙測 ' + fmtNum(d.blockedTelemetry) + ' · 惡意 ' + fmtNum(d.blockedMalware), { result: 'blocked' }),
			tile('解析失敗', fmtNum(d.servfail), '回 SERVFAIL 的次數', { result: 'fail' }),
			tile('回應時間 p50 / p95', ms(lat.hit), '問上游 ' + ms(lat.miss)),
			tile('拉回台灣', fmtNum(routeAcc), 'CDN 連線的 ' + pct(routeAcc, routeN)),
			tile('CDN 台灣節點', fmtNum(d.cdnServed), '置換 ' + fmtNum(d.cdnRewrite) + ' · ECS ' + fmtNum(d.ecsRewrite) + ' · 跨 CDN ' + fmtNum(d.crossRewrite), { result: 'swap' }),
			tile('快取筆數', fmtNum(st.cacheEntries), '約 ' + fmtBytes(st.cacheBytes)),
			tile('過濾規則', f ? fmtNum((f.lists || 0) + (f.custom || 0)) : '未啟用', f ? '自訂 ' + fmtNum(f.custom) + (f.domains != null ? ' · ' + fmtNum(f.domains) + ' 個網域' : '') : ''),
			st.access ? tile('連線來源', ACCESS_MODE[st.access.mode] || st.access.mode || '-',
				st.access.failClosed ? '資料讀不到，公網來源暫時一律擋下' : '已拒絕 ' + fmtNum((st.access.denied || {}).total) + ' 次' + (st.access.generatedAt ? ' · 資料 ' + st.access.generatedAt : '')) : null,
			tile('磁碟寫入（今天）', per.busy ? '寫入中…' : per.bytesToday != null ? fmtBytes(per.bytesToday) : '-', (per.storage || '') + (per.effectiveIntervalMin != null ? ' · 間隔 ' + per.effectiveIntervalMin + ' 分' : '') + (per.estimatedDailyBytes != null ? ' · 預估每天 ' + fmtBytes(per.estimatedDailyBytes) : '')),
			tile('最久未存', fmtAge(per.oldestUnsavedSec), (per.maxAgeHours != null ? '上限 ' + fmtHours(per.maxAgeHours) : '') + (per.forcedByAge ? ' · 到期強制寫入 ' + fmtNum(per.forcedByAge) + ' 次' : '') +
				(per.lowSpace ? ' · 儲存空間不足（只寫核心資料）' : '')),
			per.space && per.space.reserveBytes != null ? tile('儲存空間', per.space.freeBytes != null ? '可用 ' + fmtBytes(per.space.freeBytes) : '-',
				'保留 ' + fmtBytes(per.space.reserveBytes) + '（' + (per.space.reserveAuto ? '自動' : '設定') + '）' +
				(per.space.optionalBytes ? ' · 可重建的資料 ' + fmtBytes(per.space.optionalBytes) : '') +
				(per.space.keepingOptional === false ? ' · 空間吃緊：只留核心' : '')) : null
		]);

		// 監聽
		var eff = S.cfg ? S.cfg.effective : null, ls = st.listeners || {};
		var want = function (k) { return eff ? !!getPath(eff, k) : null; };
		var row = function (name, port, on, enabledKey) {
			var b;
			if (on) b = badge('執行中', 'ok');
			else if (enabledKey && want(enabledKey)) b = badge('已設定但沒有啟動（請看日誌）', 'warn');
			else b = badge('未開啟', 'off');
			return [name, { text: port == null ? '-' : String(port), cls: 'num' }, b];
		};
		var rows = [];
		if (eff) {
			var pe = getPath(eff, 'listen.plain.enabled') !== false;
			rows.push([
				'一般 DNS（UDP / TCP）',
				{ text: String(getPath(eff, 'listen.plain.port')) + '（' + [].concat(getPath(eff, 'listen.plain.binds') || []).join('、') + '）', cls: 'num' },
				pe ? badge('執行中', 'ok') : badge('未開啟', 'off')
			]);
		}
		// 加密協議：有每個位址的結果（listenersDetail）就一個位址一列，綁定失敗時列出原因
		var detail = [].concat(st.listenersDetail || []);
		[['doh', 'listen.doh.enabled'], ['doh3', 'listen.doh.http3'], ['dot', 'listen.dot.enabled'], ['doq', 'listen.doq.enabled']].forEach(function (p) {
			var ds = detail.filter(function (x) { return x && x.proto === p[0]; });
			if (!ds.length) { rows.push(row(PROTO[p[0]], ls[p[0]], ls[p[0]] != null, p[1])); return; }
			ds.forEach(function (x) {
				rows.push([PROTO[p[0]], { text: x.port + '（' + x.bind + '）', cls: 'num' }, listenerState(x)]);
			});
		});
		rows.push(row('DDR 自動發現', null, !!ls.ddr, 'listen.ddr'));
		rows.push(['設定頁', { text: location.port || '80', cls: 'num' }, badge('執行中', 'ok')]);
		tableRows($('st-listen').tBodies[0], rows, 3);

		// 上游
		var au = st.autoUpstreams;
		$('st-up-desc').textContent = au && au.source === 'default-list' ? '自動上游來自預設名單（還沒評測，' + fmtNum(au.count) + ' 台）：第一次評測完成後換成評測結果。' :
			au ? (au.source === 'chain' ? '自動上游來自上游黑潮 ' : '自動上游來自 ') + fmtTime(au.generatedAt) + ' 的評測（' + fmtNum(au.count) + ' 台）' +
			(au.source === 'chain' ? '，是串接的共用結果。' : '。') : '還沒有每日評測結果，暫時使用固定上游與備援。';
		controlLine(au);
		tableRows($('st-up').tBodies[0], (st.upstreams || []).map(function (u) {
			var n = (u.ok || 0) + (u.fail || 0), rate = n ? u.ok / n : null, h;
			if (u.benched) h = badge('從未成功，先不用', 'warn');
			else if (u.paused) h = badge('暫停中', 'warn');
			else if (u.pathBlocked) h = badge('路徑不通，先不用', 'warn');
			else if (rate == null) h = badge('尚無查詢', 'off');
			else if (rate >= 0.9) h = badge('正常 ' + Math.round(rate * 100) + '%', 'ok');
			else if (rate >= 0.5) h = badge('不穩 ' + Math.round(rate * 100) + '%', 'warn');
			else h = badge('異常 ' + Math.round(rate * 100) + '%', 'err');
			// SERVFAIL、來不及回答另外計（3.5.0 F4；ui-core.js 的 upstreamExtra）：成功率照舊用 ok ÷ (ok + fail)
			var more = typeof core.upstreamExtra === 'function' ? core.upstreamExtra(u) : '';
			if (more) h = el('span', {}, [h, el('span', { class: 'muted', text: ' ' + more })]);
			// 選上的原因；上游所在地區放在原因旁邊（3.5.0：國別是 IP 的註冊地，標成「註冊地 GB」「鄰近（註冊地 GB）」，ui-core.js 的 regionLabel）
			var place = typeof core.regionLabel === 'function' ? core.regionLabel(u) : u.region;
			var why = [u.reason, place].filter(function (x) { return !!x; }).join(' · ');
			var role = (ROLE[u.role] || u.role) + (why ? '（' + why + '）' : '') + (u.via === 'interceptor' ? ' · 經由攔截者' : '');
			return [{ text: u.id, cls: 'mono' }, role, { text: fmtNum(u.ok), cls: 'num' }, { text: fmtNum(u.fail), cls: 'num' }, { text: u.avgMs != null ? u.avgMs + ' ms' : '-', cls: 'num' }, h];
		}), 6);

		renderChain(st.chain);

		// 憑證、最近的錯誤
		var ex = clear($('st-extra'));
		// 看不到個別裝置（3.7.0；ui-core.js 的 clientsView 決定要不要寫）
		var cv = typeof core.clientsView === 'function' ? core.clientsView(st.clients) : null;
		if (cv && (cv.status || cv.problems.length)) {
			ex.appendChild(el('h3', { text: '裝置' }));
			if (cv.status) ex.appendChild(el('p', { class: 'msg ' + (cv.warn ? 'warn' : 'info'), id: 'st-clients', text: cv.text }));
			cv.problems.forEach(function (p) { ex.appendChild(el('p', { class: 'msg warn', text: '裝置清單：' + p })); });
		}
		// 發現與資料新鮮度（3.5.0 E1、E2；ui-core.js 的 findingsView、freshnessView）：舊版核心沒有欄位時不顯示
		var finds = Array.isArray(st.findings) && typeof core.findingsView === 'function' ? core.findingsView(st.findings) : null;
		if (finds && finds.length) {
			ex.appendChild(el('h3', { text: '發現' }));
			finds.forEach(function (f) {
				ex.appendChild(el('p', { class: 'msg ' + (f.sev === 'warn' ? 'warn' : 'info') + (f.dim ? ' dim' : ''), text: f.text + '（' + f.meta + '）' }));
			});
			// 3.6.8：一鍵複製給 AI
			ex.appendChild(el('p', {}, el('button', { type: 'button', class: 'btn small', id: 'st-findings-copy', text: '複製發現（給 AI）', onclick: function () {
				copyText(['黑潮 DNS 狀態的「發現」（版本 ' + (st.version || UI_VERSION) + '，' + fmtTime(Date.now(), 'sec') + '）'].concat(finds.map(function (f) {
					return '- ' + (f.sev === 'warn' ? '[警告] ' : '') + f.text + '（' + f.meta + '）';
				})).join('\n'), '發現');
			} })));
		}
		var fresh = Array.isArray(st.freshness) && typeof core.freshnessView === 'function' ? core.freshnessView(st.freshness) : null;
		if (fresh && fresh.length) {
			ex.appendChild(el('h3', { text: '資料新鮮度' }));
			var ft = el('table', { class: 'tbl', id: 'st-freshness' }, [el('thead', {}, [el('tr', {}, ['項目', '上次成功', '狀態', '下次'].map(function (h) { return el('th', { text: h }); }))]), el('tbody')]);
			ex.appendChild(ft);
			tableRows(ft.tBodies[0], fresh.map(function (r) {
				return [r.label + (r.note ? '（' + r.note + '）' : ''), r.last, badge(r.state, r.kind === 'err' ? 'err' : r.kind), r.next];
			}), 4);
		}
		// 這條線到得了哪些台灣機房（3.5.0 E3）
		var rv = st.cdn && typeof core.reachView === 'function' ? core.reachView(st.cdn) : null;
		if (rv) {
			ex.appendChild(el('h3', { text: '線路' }));
			rv.lines.concat([rv.note, rv.unconfirmed, rv.audit].filter(Boolean)).forEach(function (l) { ex.appendChild(el('p', { class: 'msg info', text: l })); });
			if (rv.health.text) ex.appendChild(el('p', { class: 'msg info', text: rv.health.text }));
			if (rv.fuse) ex.appendChild(el('p', { class: 'msg warn', text: rv.fuse }));
		}
		// CDN 驗證節流與網域資料的磁碟用量（3.5.0 F12、F8；ui-core.js 的 paceView、cdnStoreText）：舊版核心沒有欄位時不顯示
		var pv = st.cdn && typeof core.paceView === 'function' ? core.paceView(st.cdn.pace) : null;
		var store = st.cdn && typeof core.cdnStoreText === 'function' ? core.cdnStoreText(st.cdn) : null;
		if (pv || store) {
			ex.appendChild(el('h3', { text: 'CDN 驗證與資料' }));
			if (pv) ex.appendChild(el('p', { class: 'msg ' + (pv.warn ? 'warn' : 'info'), id: 'st-cdn-pace', text: pv.text }));
			if (store) ex.appendChild(el('p', { class: 'msg info', id: 'st-cdn-store', text: store }));
		}
		// 開機預熱（3.7.0；ui-core.js 的 warmupView）：進度、速度、因為丟包／拒絕而放慢的上游
		var wv = typeof core.warmupView === 'function' ? core.warmupView(st.warmup) : null;
		if (wv) {
			ex.appendChild(el('h3', { text: '開機預熱' }));
			ex.appendChild(el('p', { class: 'msg info', id: 'st-warmup', text: wv.text }));
			wv.slowed.forEach(function (l) { ex.appendChild(el('p', { class: 'msg info', text: l })); });
		}
		// 網路路徑（3.3.6）：一般 DNS 有沒有被接走、被誰；被擋的協定；IPv6
		var np = st.network && st.network.path;
		if (np && (np.checkedAt || np.enabled === false)) {
			ex.appendChild(el('h3', { text: '網路路徑' }));
			(np.warnings || []).forEach(function (w) { ex.appendChild(el('p', { class: 'msg warn', text: w })); });
			ex.appendChild(el('p', { class: 'msg info', id: 'st-path',
				text: np.enabled === false ? '路徑檢查已關閉' : (np.summary || '') + ' · 檢查於 ' + fmtTime(np.checkedAt) }));
		}
		// 公開頁的詳細頁（3.5.3）：對外開放時預設路徑換成隨機路徑，這裡顯示完整網址，可以重新產生
		var site = st.site;
		if (site && site.detailPath) {
			ex.appendChild(el('h3', { text: '公開頁的詳細頁' }));
			var dl = site.detailUrl || site.detailPath + '/';
			ex.appendChild(el('p', { class: site.detailGuessable ? 'msg warn' : 'msg info', id: 'st-site-detail' }, [
				el('span', { text: (site.public ? '對外開放，' : '只在區網，') + '詳細頁（不出現在首頁的連結，只靠網址保護，請勿轉傳）：' }),
				el('span', { class: 'mono', text: dl }),
				el('span', { text: site.detailRandom ? '（自動產生的隨機路徑）' : site.detailGuessable ? '（路徑很容易猜到，建議改成不好猜的路徑，或改回 /detail 讓黑潮自動換成隨機路徑）' : '' })
			]));
			if (site.detailRandom) {
				var regen = actBtn('重新產生網址', '', function () {
					if (!window.confirm('重新產生後，舊的詳細頁網址立刻失效（服務會重新載入設定）。確定嗎？')) return;
					return api('/api/site/regenerate-detail', { method: 'POST' }).then(function (r) {
						if (r.status === 401) return;
						if (!r.ok) { toast('重新產生失敗：' + errText(r), true); return; }
						toast('已重新產生，重新載入設定後生效');
						return waitRestart().then(refreshStatus);
					});
				});
				regen.id = 'st-site-regen';
				ex.appendChild(el('p', {}, regen));
			}
		}
		var ac = st.access;
		if (ac && (ac.failClosed || ac.warning)) {
			ex.appendChild(el('h3', { text: '連線來源' }));
			ex.appendChild(el('p', { class: ac.failClosed ? 'msg err' : 'msg warn', id: 'st-access-warn',
				text: (ac.failClosed ? '台灣 IP 資料讀不到：公網來源暫時一律擋下（區網、好友、自訂允許照常）' : '') + (ac.warning ? (ac.failClosed ? '：' : '') + ac.warning : '') }));
		}
		if (acme && acme.enabled) {
			var c = acme.certInfo;
			ex.appendChild(el('h3', { text: '憑證' }));
			ex.appendChild(el('p', { class: c && c.daysLeft != null && c.daysLeft < 14 ? 'msg warn' : 'msg info',
				text: c ? (c.san || c.subject) + '，到期 ' + c.validTo + '（剩 ' + c.daysLeft + ' 天）' : (acme.error || '還沒有憑證') }));
		}
		var errs = (st.errors && st.errors.recent) || [];
		if (errs.length) {
			ex.appendChild(el('h3', { text: '最近的錯誤（共 ' + fmtNum(st.errors.count) + ' 次）' }));
			ex.appendChild(el('pre', { class: 'out', text: errs.slice(0, 10).map(function (e) { return fmtTime(e.at, 'sec') + '  ' + (e.msg || pretty(e)); }).join('\n') }));
		}
	}

	/**
	 * 串接模式（3.4.0）：下游角色（這台向上游黑潮拿資料）與上游角色（提供資料給下游）兩個區塊都一定顯示。
	 * 主要的句子直接用 API 給的 text / serving.text / serving.note（整理由 ui-core.js 的 chainView 做）；
	 * 沒有同意、核准這類按鈕；唯一要按的是上游黑潮的金鑰換了時的「接受新的金鑰」（3.5.3）
	 */
	function renderChain(chain) {
		var box = $('st-chain');
		if (!box) return;
		clear(box);
		if (!chain) { box.appendChild(el('p', { class: 'muted', text: '這個版本的服務沒有串接的資料。' })); return; }
		// ui-core.js 是舊的（瀏覽器快取）：至少把 API 給的那句顯示出來
		if (typeof core.chainView !== 'function') { box.appendChild(el('p', { class: 'msg info', text: chain.text || '-' })); return; }
		var v = core.chainView(chain);
		var kv = function (rows) {
			if (!rows.length) return null;
			var tb = el('tbody');
			rows.forEach(function (r) { tb.appendChild(el('tr', {}, [el('th', { text: r.label }), el('td', { text: r.value })])); });
			return el('div', { class: 'table-wrap' }, el('table', { class: 'kv' }, tb));
		};
		var grid = function (id, head, rows, empty) {
			var tb = el('tbody');
			var t = el('table', { id: id }, [el('thead', {}, el('tr', {}, head.map(function (h) { return el('th', { text: h }); }))), tb]);
			if (!rows.length) tb.appendChild(el('tr', {}, el('td', { class: 'empty', colspan: head.length, text: empty })));
			else rows.forEach(function (r) { tb.appendChild(el('tr', {}, r.map(function (c) { return el('td', { text: c }); }))); });
			return el('div', { class: 'table-wrap' }, t);
		};
		var d = v.down, u = v.up;
		// 上游黑潮的金鑰換了、等確認（3.5.3）：唯一要按的按鈕。指紋一律當文字（textContent）
		var accept = null;
		if (d.pending) {
			var fp = d.pending.fingerprint;
			accept = el('p', {}, actBtn('接受新的金鑰', 'primary', function () {
				if (!window.confirm('確定上游黑潮的新金鑰是你自己換的（重灌、換機器）嗎？\n新指紋：' + fp + '\n之前的指紋：' + d.pending.previous + '\n不確定的話請先不要接受（這段時間用自己的加密上游，什麼都不會壞），或在設定裡填 chainPin。')) return;
				return api('/api/chain/accept-key?fp=' + encodeURIComponent(fp), { method: 'POST' }).then(function (r) {
					if (r.status === 401) return;
					if (!r.ok) { toast('接受失敗：' + errText(r), true); return; }
					toast('已接受新的金鑰，重新串接中');
					return refreshStatus();
				});
			}));
			accept.firstChild.id = 'st-chain-accept';
		}
		append(box, [
			el('div', { class: 'card chain-role', id: 'st-chain-down' }, [
				el('h4', {}, ['下游角色：向上游黑潮拿資料 ', badge(d.badge.text, d.badge.kind)]),
				el('p', { class: d.warn ? 'msg warn' : 'msg info', text: d.text }),
				accept,
				kv(d.rows),
				d.objects.length ? grid('st-chain-shared', ['共用結果', '上游產生', '匯入', '狀態'], d.objects.map(function (o) { return [o.name, o.at, o.imported, o.state]; }), '') : null,
				d.skipped ? el('p', { class: 'muted', text: '略過的工作（由上游黑潮提供）：' + (d.skipped.length ? d.skipped.join('、') : '沒有，照排程自己做') }) : null
			].filter(Boolean)),
			el('div', { class: 'card chain-role', id: 'st-chain-up' }, [
				el('h4', {}, ['上游角色：提供資料給下游黑潮 ', badge(u.badge.text, u.badge.kind)]),
				el('p', { class: u.warn ? 'msg warn' : 'msg info', text: u.text }),
				u.note ? el('p', { class: 'muted', text: u.note }) : null,
				kv(u.rows),
				grid('st-chain-downstreams', ['連上來的下游（指紋）', '位址', '版本', '第一次出現', '最後出現', ''],
					u.downstreams.map(function (x) { return [x.fingerprint, x.address, x.version, x.firstSeen, x.lastSeen, x.nat]; }), '目前沒有下游連上來')
			].filter(Boolean))
		]);
	}

	/** 一個監聽位址的狀態（/api/status 的 listenersDetail） */
	function listenerState(x) {
		if (x.ok) return badge(x.proto === 'doh' ? (x.tls ? '執行中（TLS）' : '執行中（純 HTTP）') : '執行中', 'ok');
		return el('div', {}, [badge('綁定失敗', 'err'), el('div', { class: 'cell-err', text: x.error || '原因不明（請看日誌）' })]);
	}
	var PROTO = { doh: 'DoH（TCP）', doh3: 'DoH3（UDP）', dot: 'DoT（TCP）', doq: 'DoQ（UDP）' };

	// ---------------------------------------------------------------- 設定分頁
	function defOf(f) {
		var d = S.cfg ? getPath(S.cfg.defaults, f.key) : undefined;
		return d === undefined ? f.fallbackDefault : d;
	}
	function userOf(key) { return getPath(S.work, key); }
	function effOf(f) { var u = userOf(f.key); return u === undefined ? defOf(f) : u; }
	/** 兩個欄位要一起填（憑證檔與私鑰檔）：只填一個時後端會當成沒有設定 */
	function pairErrors() {
		var out = {};
		if (!S.fields) return out;
		(S.fields.groups || []).forEach(function (g) {
			groupFields(g).forEach(function (f) {
				if (!f.pairWith) return;
				var a = userOf(f.key), b = userOf(f.pairWith);
				if ((a === undefined || a === '') && b !== undefined && b !== '') out[f.key] = '這一欄也要填（憑證檔與私鑰檔要一起填）';
			});
		});
		return out;
	}
	function allErrors() {
		var out = pairErrors();
		var pe = providerErrors();
		Object.keys(pe).forEach(function (k) { out[k] = pe[k]; });
		Object.keys(S.errors).forEach(function (k) { out[k] = S.errors[k]; });
		return out;
	}
	function isDirty() {
		if (!S.cfg) return false;
		return !deepEqual(prune(S.work, S.cfg.defaults), S.orig) || S.rawDirty;
	}
	function fieldChanged(key) {
		var w = prune(S.work, S.cfg.defaults);
		return !deepEqual(getPath(w, key), getPath(S.orig, key));
	}
	function visibleGroups() {
		var pro = isPro();
		var gs = (S.fields.groups || []).filter(function (g) { return pro || !g.pro; });
		if (pro) gs = gs.concat([{ id: 'raw', title: '原始 JSON', raw: true }]);
		return gs;
	}

	function renderSettings() {
		var pro = isPro();
		document.querySelectorAll('#mode-toggle button').forEach(function (b) {
			b.setAttribute('aria-pressed', (b.getAttribute('data-mode') === 'pro') === pro ? 'true' : 'false');
		});
		$('mode-desc').textContent = pro
			? '顯示全部參數。不確定的欄位請保持空白，會使用程式內建的預設值。'
			: '只顯示常用設定，避免誤改細部參數。需要微調時切換到「專業」。';
		var un = $('cfg-unavailable');
		if (S.cfgError || !S.cfg) {
			$('cfg-body').hidden = true;
			$('savebar').hidden = true;
			un.hidden = false;
			clear(un);
			if (S.cfgError === 'uci') {
				append(un, [el('h3', { text: '設定由 LuCI 管理' }),
					el('p', { text: '這台是 OpenWrt：設定存在 UCI（/etc/config/kuroshio），請到路由器的 LuCI「服務 → 黑潮 DNS」修改。這個頁面只能查看狀態、使用工具與日誌。' })]);
			} else {
				append(un, [el('h3', { text: '讀取設定失敗' }), el('p', { class: 'msg err', text: S.cfgError || '未知錯誤' }),
					el('button', { class: 'btn', type: 'button', text: '重試', onclick: function () { loadConfig().then(renderSettings); } })]);
			}
			return;
		}
		un.hidden = true;
		$('cfg-body').hidden = false;
		$('savebar').hidden = false;
		var gs = visibleGroups();
		if (!gs.some(function (g) { return g.id === S.group; })) S.group = gs.length ? gs[0].id : null;
		renderGroupNav();
		renderGroup();
		updateSaveBar();
		refreshDesecBanner();
	}

	function renderGroupNav() {
		var nav = clear($('cfg-groups'));
		visibleGroups().forEach(function (g) {
			var changed = !g.raw && groupFields(g).some(function (f) { return fieldChanged(f.key); });
			nav.appendChild(el('button', {
				type: 'button', 'data-group': g.id, 'aria-current': g.id === S.group ? 'true' : 'false',
				onclick: function () {
					S.group = g.id;
					renderGroupNav();
					renderGroup();
					noticeVisibility();
				}
			}, [el('span', { text: g.title }), changed ? el('span', { class: 'dot', title: '有未儲存的變更' }) : null]));
		});
	}
	function groupFields(g) {
		var out = [];
		(g.sections || []).forEach(function (s) { (s.fields || []).forEach(function (f) { out.push(f); }); });
		return out;
	}

	function renderGroup() {
		var box = clear($('cfg-group'));
		S.live = [];
		S.access = null;
		var g = visibleGroups().filter(function (x) { return x.id === S.group; })[0];
		if (!g) return;
		box.appendChild(el('h3', { text: g.title }));
		if (g.raw) { renderRaw(box); return; }
		if (g.desc) box.appendChild(el('p', { class: 'desc', text: g.desc }));
		var pro = isPro();
		(g.sections || []).forEach(function (sec) {
			if (sec.pro && !pro) return;
			var fs = (sec.fields || []).filter(function (f) { return pro || !f.pro; });
			if (!fs.length && !sec.widget) return;
			var card = el('div', { class: 'card section' }, [el('h3', { text: sec.title })]);
			if (sec.widget) card.setAttribute('data-widget', sec.widget);
			if (sec.desc) card.appendChild(el('p', { class: 'desc', text: sec.desc }));
			var w = sec.widget && WIDGETS[sec.widget], placed = false;
			fs.forEach(function (f) {
				card.appendChild(renderField(f));
				if (w && sec.widgetAfter === f.key) { card.appendChild(w()); placed = true; }
			});
			if (w && !placed) card.appendChild(w());
			box.appendChild(card);
		});
		if (!pro && (g.sections || []).some(function (s) { return s.pro || (s.fields || []).some(function (f) { return f.pro; }); })) {
			box.appendChild(el('p', { class: 'muted', text: '這一類還有細部參數，切換到「專業」模式才會顯示。' }));
		}
		applyDepends();
	}

	function applyDepends() {
		document.querySelectorAll('#cfg-group .field[data-dep]').forEach(function (row) {
			var dep = JSON.parse(row.getAttribute('data-dep'));
			var v = effOf({ key: dep.key, fallbackDefault: undefined });
			row.hidden = (dep.values || []).indexOf(v) < 0;
		});
		applyProvider();
	}

	// ---------------------------------------------------------------- DNS 業者（3.6.0 P4，規格 12 第 5.2 節）
	// 業者的名稱、註冊步驟、token 欄位標題、能力不足的說明都在 ui-core.js 的 dnsProvider（三個介面同一份）；
	// 這裡只把它們套到欄位上。業者專屬的區塊（例如 P7 在設定頁直接註冊 deSEC）加在 PROVIDER_EXTRA[業者]。
	/** 能力不足時停用的欄位（DuckDNS 的多出口不停用：還是要選用哪一個出口，只寫原因） */
	var PROVIDER_CAPS = { 'ddns.httpsRecord': { what: 'httpsRecord', disable: true }, 'ddns.proxied': { what: 'proxied', disable: true },
		'ddns.interfaces': { what: 'multiIp', disable: false } };
	/** 業者專屬的區塊：PROVIDER_EXTRA[id] = function (info) → 節點（P7 的 deSEC 註冊放這裡） */
	var PROVIDER_EXTRA = {};

	// ---------------------------------------------------------------- 在設定頁註冊 deSEC（3.6.0 P7，規格 12 第 7A.4 節）
	// 表單檢查與顯示文字在 ui-core.js 的 desecForm、desecSignupView（LuCI 同一份）。從 deSEC、核心來的文字一律當純文字；
	// 驗證碼圖片只放 data:image/png;base64（只收 base64 的字元）。打開「還沒有帳號？」才跟 deSEC 拿驗證碼（不白白呼叫 deSEC）
	var DESEC_API = '/api/ddns/desec/';
	var B64 = /^[A-Za-z0-9+/=]+$/;
	PROVIDER_EXTRA.desec = function () {
		var box = el('div', { class: 'desec-signup', id: 'desec-signup' }, el('p', { class: 'muted', text: '讀取 deSEC 註冊狀態中…' }));
		var timer = null, tick = null;
		var alive = function () { return document.body.contains(box); };
		var stop = function () { clearTimeout(timer); clearInterval(tick); };
		var load = function () {
			return api(DESEC_API + 'signup').then(function (r) { draw(r.ok ? r.data : null, r.ok ? null : errText(r)); });
		};
		// 等驗證信時每 20 秒重新讀一次狀態（本機 API；核心自己照 1／10 分鐘跟 deSEC 確認）；區塊不在頁面上就停
		var schedule = function (ms) { clearTimeout(timer); timer = setTimeout(function () { if (alive()) load(); }, ms); };
		var draw = function (st, loadErr) {
			stop();
			clear(box);
			if (loadErr) { box.appendChild(el('p', { class: 'msg warn', text: '讀不到 deSEC 註冊的狀態：' + loadErr })); return; }
			var v = core.desecSignupView(st);
			box.setAttribute('data-state', v.state);
			if (v.state === 'pending') drawPending(v);
			else if (v.state === 'done') drawDone(v);
			else {
				// 註冊區塊上方的提醒（3.6.1）：deSEC 暫停新的 dedyn.io 註冊期間送出可能被拒
				if (typeof core.desecPausedNote === 'function') box.appendChild(el('p', { class: 'msg warn', id: 'desec-paused', text: core.desecPausedNote() }));
				if (v.state === 'failed') {
					box.appendChild(el('div', { class: 'msg err', id: 'desec-failed' }, [el('strong', { text: v.title }),
						v.error ? el('p', { text: v.error }) : null,
						v.reasons.length ? el('p', { text: '可能的原因：' }) : null,
						v.reasons.length ? el('ul', {}, v.reasons.map(function (x) { return el('li', { text: x }); })) : null]));
				}
				box.appendChild(signupForm(v));
			}
		};
		var drawPending = function (v) {
			var msg = el('p', { class: 'msg', id: 'desec-msg', hidden: true });
			var say = function (t, kind) { msg.textContent = t; msg.className = 'msg ' + kind; msg.hidden = false; };
			var until = Date.now() + v.checkWaitSec * 1000;
			var check = el('button', { type: 'button', class: 'btn small', id: 'desec-check' });
			var label = function () {
				var left = Math.ceil((until - Date.now()) / 1000);
				check.disabled = left > 0;
				check.textContent = '我已經點了驗證連結' + (left > 0 ? '（' + left + ' 秒後可以再按）' : '');
			};
			check.addEventListener('click', function () {
				if (check.disabled) return;
				check.disabled = true;
				say('檢查中…', 'info');
				api(DESEC_API + 'signup/check', { method: 'POST' }).then(function (r) {
					if (r.ok) {
						draw(r.data);
						// 重畫之後訊息放在新的區塊裡
						var m2 = box.querySelector('#desec-msg');
						if (m2 && r.data && r.data.state === 'pending') { m2.textContent = '還沒有完成信箱驗證：請確認點了信裡的連結（看上面「上一次檢查」）'; m2.className = 'msg warn'; m2.hidden = false; }
						return;
					}
					if (r.data && r.data.retryAfter) until = Date.now() + r.data.retryAfter * 1000;
					say('檢查失敗：' + errText(r), 'err');
					label();
				});
			});
			append(box, [el('p', { class: 'msg info', id: 'desec-pending-title', text: v.title }),
				el('ul', { class: 'desec-lines' }, v.lines.map(function (x) { return el('li', { text: x }); })),
				el('div', { class: 'tbl-actions' }, [check, actBtn('取消註冊', 'small', function () {
					if (!window.confirm('取消這次 deSEC 註冊？之後點信裡的連結也不會完成，要重新註冊。')) return;
					return api(DESEC_API + 'signup/cancel', { method: 'POST' }).then(function (r) {
						if (r.ok) draw(r.data); else say('取消失敗：' + errText(r), 'err');
					});
				})]), msg]);
			label();
			tick = setInterval(function () { if (alive()) label(); else stop(); }, 1000);
			schedule(20000);
		};
		var drawDone = function (v) {
			var msg = el('p', { class: 'msg', id: 'desec-apply-msg', hidden: true });
			append(box, [el('p', { class: 'msg ok', id: 'desec-done-title' }, [el('strong', { text: v.title })]),
				el('ul', { class: 'desec-lines' }, v.lines.map(function (x) { return el('li', { text: x }); })),
				el('div', { class: 'tbl-actions' }, [actBtn('套用', 'primary', function () { return applyDesec(msg); })]), msg]);
		};
		var signupForm = function (v) {
			var det = el('details', { id: 'desec-register', open: v.state === 'failed' ? true : null });
			var email = el('input', { type: 'email', id: 'desec-email', autocomplete: 'email', spellcheck: 'false', placeholder: 'you@example.com' });
			var name = el('input', { type: 'text', id: 'desec-name', autocomplete: 'off', spellcheck: 'false', placeholder: 'example', maxlength: '72' });
			var img = el('img', { id: 'desec-captcha', alt: '驗證碼', hidden: true });
			var capMsg = el('span', { class: 'muted', id: 'desec-captcha-msg', text: '' });
			var sol = el('input', { type: 'text', id: 'desec-solution', autocomplete: 'off', spellcheck: 'false' });
			var agree = el('input', { type: 'checkbox', id: 'desec-agree' });
			var msg = el('div', { class: 'msg', id: 'desec-msg', hidden: true });
			var submit = el('button', { type: 'button', class: 'btn primary', id: 'desec-submit', text: '送出註冊', disabled: true });
			var captchaId = null, capTimer = null, loaded = false, failed = false;
			var say = function (lines, kind) { clear(msg); [].concat(lines).forEach(function (t) { msg.appendChild(el('div', { text: t })); }); msg.className = 'msg ' + kind; msg.hidden = false; };
			// 上一次「送出失敗」的訊息：換了名稱、按了「換一張」、收起再打開表單時清掉（送出失敗後自動換驗證碼不清，原因要留著給人看）
			var clearFail = function () {
				if (!failed) return;
				failed = false;
				clear(msg);
				msg.hidden = true;
			};
			// 驗證碼：10 秒內最多一張（核心限制）；被擋時照 retryAfter 自動再拿一次
			var captcha = function () {
				clearTimeout(capTimer);
				captchaId = null;
				sol.value = '';
				capMsg.textContent = '拿驗證碼中…';
				return api(DESEC_API + 'captcha', { method: 'POST' }).then(function (r) {
					var d = r.data || {};
					if (r.ok && typeof d.image === 'string' && B64.test(d.image) && d.id) {
						captchaId = String(d.id);
						img.src = 'data:image/png;base64,' + d.image;
						img.hidden = false;
						capMsg.textContent = '';
						return;
					}
					img.hidden = true;
					capMsg.textContent = '拿不到驗證碼：' + (r.ok ? '格式不對' : errText(r));
					if (r.status === 429 && d.retryAfter && alive()) capTimer = setTimeout(function () { if (alive()) captcha(); }, d.retryAfter * 1000 + 200);
				});
			};
			det.addEventListener('toggle', function () {
				if (!det.open) return;
				clearFail();
				if (!loaded) { loaded = true; captcha(); }
			});
			name.addEventListener('input', clearFail);
			agree.addEventListener('change', function () { submit.disabled = !agree.checked; });
			submit.addEventListener('click', function () {
				if (submit.disabled) return;
				var f = core.desecForm({ email: email.value, name: name.value, solution: sol.value, agree: agree.checked });
				if (!captchaId && !f.errors.solution) f.errors.solution = '還沒有驗證碼：請按「換一張」';
				var errs = Object.keys(f.errors).map(function (k) { return f.errors[k]; });
				if (errs.length) { say(errs, 'err'); return; }
				submit.disabled = true;
				say('送出中…', 'info');
				api(DESEC_API + 'signup', { method: 'POST', body: { email: f.email, name: f.name, captchaId: captchaId, solution: sol.value.trim(), agree: true } }).then(function (r) {
					if (r.ok) { draw(r.data); return; }
					submit.disabled = !agree.checked;
					say(['送出失敗：' + errText(r)].concat(r.data && r.data.retryAfter ? ['請 ' + r.data.retryAfter + ' 秒後再試。'] : []), 'err');
					failed = true;
					// 驗證碼用過一次就失效：送出失敗一律換新的
					captcha();
				});
			});
			append(det, [el('summary', { text: v.state === 'failed' ? '重新註冊' : v.title }),
				el('p', { class: 'muted', text: '黑潮替你跟 deSEC 註冊免費的 <名稱>.dedyn.io：填 email 與想要的名稱，到信箱點驗證連結，黑潮就自己拿到 token。註冊用的密碼由黑潮產生，拿到 token 就丟掉（之後要用 deSEC 網站，用「忘記密碼」設定自己的）。已經有 deSEC 帳號的，照上面的步驟手動貼 token。' }),
				el('div', { class: 'desec-row' }, [el('label', { for: 'desec-email', text: 'email' }), email]),
				el('div', { class: 'desec-row' }, [el('label', { for: 'desec-name', text: '想要的名稱' }), el('span', { class: 'desec-name' }, [name, el('span', { class: 'mono', text: '.dedyn.io' })])]),
				el('div', { class: 'desec-row' }, [el('span', { class: 'lab', text: '驗證碼圖片' }), el('span', { class: 'desec-captcha' }, [img,
					actBtn('換一張', 'small', function () { clearFail(); return captcha(); }), capMsg])]),
				el('div', { class: 'desec-row' }, [el('label', { for: 'desec-solution', text: '驗證碼' }), sol]),
				el('label', { class: 'chk' }, [agree, el('span', {}, ['我同意 deSEC 的', el('a', { href: v.terms, target: '_blank', rel: 'noopener noreferrer', text: '使用條款' })])]),
				el('div', { class: 'tbl-actions' }, [submit]), msg]);
			return det;
		};
		load();
		return box;
	};

	/**
	 * 「套用」：跟核心拿一次 token（只有這裡會回 token），把 DNS 業者改成 deSEC、記錄名稱與綁定網域改成這個名稱、
	 * token 填進設定、打開 DDNS，照平常的方式存檔。憑證跟著 DDNS 的業者（acme.provider 空白）時，原本那一家的
	 * acme.apiToken 不再適用，一起清掉。存檔失敗（例如別的欄位有錯）時設定留在畫面上，修好再存；狀態沒變，可以再按一次
	 */
	function applyDesec(msg) {
		var say = function (t, kind) { if (msg) { msg.textContent = t; msg.className = 'msg ' + kind; msg.hidden = false; } else toast(t, kind === 'err'); };
		return api(DESEC_API + 'signup/apply', { method: 'POST' }).then(function (r) {
			var d = r.data || {};
			if (!r.ok || !d.domain || !d.token) { say('套用失敗：' + (r.ok ? '核心沒有回 token' : errText(r)), 'err'); return; }
			setPath(S.work, 'ddns.provider', 'desec');
			setPath(S.work, 'ddns.records', [String(d.domain)]);
			setPath(S.work, 'ddns.apiToken', String(d.token));
			setPath(S.work, 'ddns.enabled', true);
			setPath(S.work, 'domain', String(d.domain));
			if (!getPath(S.work, 'acme.provider')) delPath(S.work, 'acme.apiToken');
			S.errors = {};
			S.group = 'ddns';
			renderSettings();
			toast('已填進設定：DNS 業者 deSEC、' + d.domain + '，儲存中…');
			saveForm();
		});
	}
	/** 設定頁上方：註冊完成但還沒套用時醒目提示（沒套用前核心先用註冊拿到的 token，但設定裡還沒有） */
	function refreshDesecBanner() {
		var body = $('cfg-body');
		if (!body || !S.cfg) return;
		api(DESEC_API + 'signup').then(function (r) {
			var old = $('desec-done-banner');
			if (old) old.parentNode.removeChild(old);
			if (!r.ok || !r.data || r.data.state !== 'done' || typeof core.desecSignupView !== 'function') return;
			var v = core.desecSignupView(r.data), msg = el('p', { class: 'msg', hidden: true });
			body.parentNode.insertBefore(el('div', { class: 'msg ok desec-banner', id: 'desec-done-banner' }, [
				el('strong', { text: v.title + '，還沒有套用' }),
				el('p', { text: '按「套用」把 DNS 業者（deSEC）、記錄名稱、綁定網域與 token 寫進設定並儲存。' }),
				actBtn('套用', 'primary', function () { return applyDesec(msg); }), msg]), body);
		});
	}
	function provInfo(id) {
		return typeof core.dnsProvider === 'function' ? core.dnsProvider(id) : null;
	}
	/** DDNS 用的業者（編輯中的設定；沒填 = 預設 cloudflare） */
	function ddnsProviderId() { return effOf({ key: 'ddns.provider' }) || 'cloudflare'; }
	/** 憑證驗證用的業者：acme.provider 空白 = 跟 DDNS 同一家 */
	function acmeProviderId() { return effOf({ key: 'acme.provider' }) || ddnsProviderId(); }
	/** 憑證另外選了跟 DDNS 不同的業者 */
	function acmeOwnProvider() { var a = effOf({ key: 'acme.provider' }); return !!a && a !== ddnsProviderId(); }
	/** 記錄名稱的檢查：DuckDNS 一定做不到的擋下來（提示的在 applyProvider 顯示） */
	function nameHints(key) {
		if (typeof core.dnsNameHints !== 'function') return [];
		if (key === 'ddns.records') return effOf({ key: 'ddns.enabled' }) === true ? core.dnsNameHints(ddnsProviderId(), userOf('ddns.records') || [], 'ddns') : [];
		return effOf({ key: 'acme.enabled' }) === true ? core.dnsNameHints(acmeProviderId(), userOf('acme.domains') || [], 'acme') : [];
	}
	function providerErrors() {
		var out = {};
		if (!S.cfg) return out;
		['ddns.records', 'acme.domains'].forEach(function (k) {
			var b = nameHints(k).filter(function (h) { return h.block; })[0];
			if (b) out[k] = b.text;
		});
		var tok = userOf('acme.apiToken'), aid = userOf('acme.apiId');
		if (effOf({ key: 'acme.enabled' }) === true && acmeOwnProvider()) {
			var ai = provInfo(acmeProviderId());
			if (tok === undefined || tok === '') out['acme.apiToken'] = '驗證用的業者跟 DDNS 不同，要填 ' + (ai ? ai.tokenLabel : 'token');
			// Dynu（3.6.1）：Secret 之外還要 Client ID
			if (ai && ai.idLabel && (aid === undefined || String(aid).trim() === '')) out['acme.apiId'] = '驗證用的業者跟 DDNS 不同，要填 ' + ai.idLabel;
		}
		// 換了業者、token 還是原本那一家的：不能存（不然會把原本那一家的 token 送給別家）。UCI 每家分開存，設定檔只有一個欄位
		var saved = getPath(S.orig, 'ddns.provider') || getPath(S.cfg.defaults, 'ddns.provider') || 'cloudflare';
		var savedAcme = getPath(S.orig, 'acme.provider') || saved;
		[['ddns.apiToken', saved, ddnsProviderId()], ['acme.apiToken', savedAcme, acmeProviderId()]].forEach(function (x) {
			var cur = userOf(x[0]);
			if (out[x[0]] || x[1] === x[2] || cur === undefined || cur === '' || !deepEqual(cur, getPath(S.orig, x[0]))) return;
			var was = provInfo(x[1]), now = provInfo(x[2]);
			out[x[0]] = '換了業者：這一欄還是 ' + (was ? was.label : x[1]) + ' 的 token，請改填 ' + (now ? now.tokenLabel : 'token') + '（或清空）。原本那一家的 token 不會送給別家';
		});
		return out;
	}
	function fieldRow(key) { return document.querySelector('#cfg-group .field[data-key="' + key + '"]'); }
	/** 欄位標題（label 的第一個文字節點） */
	function setLabel(key, text) {
		var row = fieldRow(key), lab = row && row.querySelector('.lab');
		if (lab && lab.firstChild && lab.firstChild.nodeType === 3 && lab.firstChild.nodeValue !== text) lab.firstChild.nodeValue = text;
	}
	/** 欄位下方的一段說明（cls 區分不同用途；texts 空的就拿掉） */
	function setNote(key, cls, texts, kind) {
		var row = fieldRow(key);
		if (!row) return;
		var ctl = row.querySelector('.ctl'), box = ctl.querySelector('.' + cls);
		texts = [].concat(texts || []).filter(Boolean);
		if (!texts.length) { if (box) ctl.removeChild(box); return; }
		if (!box) {
			box = el('div', { class: cls });
			ctl.insertBefore(box, ctl.querySelector('.err-text'));
		}
		clear(box);
		texts.forEach(function (t) { box.appendChild(el('p', { class: 'msg ' + (kind || 'info'), text: t })); });
	}
	/** 業者換了、記錄改了：欄位標題、停用的選項與原因、名稱提示 */
	function applyProvider() {
		if (!S.cfg || !fieldRow('ddns.provider') && !fieldRow('acme.provider') && !fieldRow('ddns.records')) return;
		var di = provInfo(ddnsProviderId()), ai = provInfo(acmeProviderId());
		if (!di || !ai) return;
		setLabel('ddns.apiToken', di.tokenLabel);
		setLabel('acme.apiToken', acmeOwnProvider() ? ai.tokenLabel : ai.tokenLabel + '（空白 = 用 DDNS 的）');
		// Client ID（Dynu）：欄位只在選 Dynu 時顯示（fields.json 的 dependsOn），標題同 token 的規則
		if (ai.idLabel) setLabel('acme.apiId', acmeOwnProvider() ? ai.idLabel : ai.idLabel + '（空白 = 用 DDNS 的）');
		setNote('acme.provider', 'prov-now', effOf({ key: 'acme.provider' }) ? null : '目前用：' + ai.label + '（跟 DDNS 同一家）', 'info');
		var acmeZone = fieldRow('acme.zone');
		if (acmeZone) acmeZone.hidden = ai.id !== 'cloudflare';
		Object.keys(PROVIDER_CAPS).forEach(function (k) {
			var row = fieldRow(k);
			if (!row) return;
			var c = PROVIDER_CAPS[k], lim = di.limits.filter(function (l) { return l.what === c.what; })[0];
			if (c.disable) {
				row.querySelectorAll('.ctl input').forEach(function (i) { i.disabled = !!lim; });
				row.classList.toggle('disabled', !!lim);
			}
			setNote(k, 'cap-note', lim ? lim.text + (c.disable ? '（這個選項停用）' : '') : null, 'warn');
		});
		['ddns.records', 'acme.domains'].forEach(function (k) {
			setNote(k, 'name-hint', nameHints(k).filter(function (h) { return !h.block; }).map(function (h) { return h.text; }), 'warn');
		});
	}

	/** 欄位改變後：更新「已修改」標示、分類的小圓點、儲存列 */
	function changed(f, row) {
		if (row) refreshMeta(f, row);
		// 其他欄位的錯誤訊息也可能跟著變（要一起填的欄位）
		var errs = allErrors();
		document.querySelectorAll('#cfg-group .field[data-key]').forEach(function (r) {
			var et = r.querySelector('.err-text'), k = r.getAttribute('data-key');
			if (!et) return;
			et.textContent = errs[k] || '';
			et.hidden = !errs[k];
		});
		S.live.forEach(function (fn) { fn(); });
		applyDepends();
		renderGroupNav();
		updateSaveBar();
	}

	function defText(f, d) {
		if (d === undefined) return null;
		if (f.emptyLabel && (d === '' || d === null)) return f.emptyLabel;
		if (f.zeroLabel && d === 0) return f.zeroLabel;
		if (f.type === 'bool') return d ? '開啟' : '關閉';
		if (f.type === 'select' || f.type === 'choice') {
			var o = (f.options || []).filter(function (x) { return x.value === d; })[0];
			return o ? o.label : String(d);
		}
		if (f.type === 'ifaces') return [].concat(d || []).length ? [].concat(d).join('、') : '自動';
		if (f.type === 'accessGroups') return [].concat(d || []).indexOf('*') >= 0 ? '全部（含日後新增的 ISP）' : [].concat(d || []).join('、') || '一組都不勾';
		if (f.type === 'password') return d ? '（已設定）' : '空白';
		if (f.type === 'multi') return [].concat(d || []).join('、') || '無';
		if (f.type === 'list') return [].concat(d || []).length ? [].concat(d).join('、') : '無';
		if (f.type === 'table') return [].concat(d || []).length + ' 筆';
		if (d === '' || d === null) return '空白';
		return String(d);
	}

	function refreshMeta(f, row) {
		var meta = row.querySelector('.meta');
		clear(meta);
		var d = defOf(f), dt = defText(f, d);
		if (dt != null && f.type !== 'list' && f.type !== 'table') meta.appendChild(el('span', { text: '預設：' + dt }));
		if (f.type === 'list' || f.type === 'text' || f.type === 'host' || f.type === 'path' || f.type === 'password' || isNum(f)) {
			if (userOf(f.key) === undefined) meta.appendChild(el('span', { text: '空白 = 使用預設值' }));
		}
		if (fieldChanged(f.key)) meta.appendChild(el('span', { class: 'changed', text: '未儲存' }));
		if (userOf(f.key) !== undefined && !deepEqual(userOf(f.key), d)) {
			meta.appendChild(el('button', {
				type: 'button', class: 'linkbtn', text: '還原預設值',
				onclick: function () {
					delPath(S.work, f.key);
					delete S.errors[f.key];
					var nr = renderField(f);
					row.parentNode.replaceChild(nr, row);
					changed(f, nr);
				}
			}));
		}
		var et = row.querySelector('.err-text'), err = allErrors()[f.key];
		et.textContent = err || '';
		et.hidden = !err;
	}

	function isNum(f) { return f.type === 'int' || f.type === 'float' || f.type === 'port'; }

	function setValue(f, v) {
		delete S.errors[f.key];
		if (v === undefined) delPath(S.work, f.key);
		else setPath(S.work, f.key, v);
	}

	function parseNum(f, s) {
		if (f.type === 'float') {
			if (!/^-?(\d+\.?\d*|\.\d+)$/.test(s)) return { err: '請輸入數字' };
		} else if (!/^-?\d+$/.test(s)) return { err: '請輸入整數' };
		var n = Number(s);
		if (f.type === 'port') {
			var lo = f.allowZero ? 0 : 1;
			if (n < lo || n > 65535) return { err: '埠號範圍 ' + lo + '～65535' };
		}
		if (f.min != null && n < f.min) return { err: '最小 ' + f.min };
		if (f.max != null && n > f.max) return { err: '最大 ' + f.max };
		return { val: n };
	}

	var uid = 0;
	function renderField(f) {
		var id = 'f' + (++uid);
		var ctl = el('div', { class: 'ctl' });
		var row = el('div', { class: 'field' + (f.type === 'bool' || f.type === 'choice' ? ' bool' : ''), 'data-key': f.key }, [
			el('label', { class: 'lab', for: f.type === 'ifaces' || f.type === 'accessGroups' ? null : id }, [f.label, el('span', { class: 'key', text: f.key })]),
			ctl
		]);
		if (f.dependsOn) row.setAttribute('data-dep', JSON.stringify(f.dependsOn));
		var d = defOf(f), u = userOf(f.key);
		var input;

		if (f.type === 'bool') {
			input = el('input', { type: 'checkbox', id: id, checked: !!effOf(f) });
			input.addEventListener('change', function () {
				var v = input.checked;
				setValue(f, d !== undefined && v === d ? undefined : v);
				changed(f, row);
			});
			ctl.appendChild(el('label', { class: 'chk' }, [input, el('span', { text: '開啟' })]));
		} else if (f.type === 'select') {
			input = el('select', { id: id });
			var dl = defText(f, d);
			input.appendChild(el('option', { value: '', text: dl != null ? '預設（' + dl + '）' : '預設' }));
			var opts = (f.options || []).slice();
			if (u !== undefined && !opts.some(function (o) { return o.value === u; })) opts.push({ value: u, label: String(u) });
			// typed：值照 JSON 型別存（true / false / 字串），選項的 value 用 JSON 表示
			var enc = function (v) { return f.typed ? JSON.stringify(v) : v; };
			opts.forEach(function (o) { input.appendChild(el('option', { value: enc(o.value), text: o.label })); });
			input.value = u === undefined ? '' : enc(u);
			input.addEventListener('change', function () {
				setValue(f, input.value === '' ? undefined : (f.typed ? JSON.parse(input.value) : input.value));
				changed(f, row);
			});
			ctl.appendChild(input);
		} else if (f.type === 'choice') {
			// 單選：值可以是布林（例如 ddns.enabled）；選到預設值就不寫進設定檔
			var grp = el('div', { class: 'choice', role: 'radiogroup', 'aria-label': f.label });
			var curC = effOf(f);
			(f.options || []).forEach(function (o, i) {
				var r = el('input', { type: 'radio', name: id, id: i === 0 ? id : null, value: String(i), checked: o.value === curC });
				r.addEventListener('change', function () {
					if (!r.checked) return;
					setValue(f, d !== undefined && o.value === d ? undefined : o.value);
					changed(f, row);
				});
				grp.appendChild(el('label', { class: 'chk' + (o.desc ? ' has-desc' : '') }, [r, el('span', {}, [el('span', { text: o.label }),
					o.desc ? el('span', { class: 'opt-desc', text: o.desc }) : null])]));
			});
			ctl.appendChild(grp);
		} else if (f.type === 'ifaces') {
			ctl.appendChild(renderIfaces(f, row, id));
		} else if (f.type === 'accessGroups') {
			ctl.appendChild(renderAccessGroups(f, row, id));
		} else if (f.type === 'list') {
			var lines = u === undefined ? [] : [].concat(u);
			var dlist = [].concat(d || []);
			input = el('textarea', {
				id: id, rows: Math.max(3, Math.min(10, Math.max(lines.length, dlist.length) + 1)), spellcheck: 'false',
				placeholder: dlist.length ? dlist.join('\n') : (f.placeholder || '')
			});
			input.value = lines.join('\n');
			input.addEventListener('input', function () {
				var arr = input.value.split(/\r?\n/).map(function (x) { return x.trim(); }).filter(Boolean);
				input.classList.remove('invalid');
				var bad = null;
				arr = arr.map(function (x, i) {
					var c = validate(f, x);
					if (c.err && !bad) bad = '第 ' + (i + 1) + ' 行「' + x + '」：' + c.err;
					return c.err ? x : c.val;
				});
				if (bad) { S.errors[f.key] = bad; input.classList.add('invalid'); changed(f, row); return; }
				setValue(f, arr.length ? arr : undefined);
				changed(f, row);
			});
			ctl.appendChild(input);
			if (f.picker === 'addrs') ctl.appendChild(addrPicker(input));
			if (dlist.length) {
				ctl.appendChild(el('button', {
					type: 'button', class: 'linkbtn', text: '把預設值填進來再修改',
					onclick: function () {
						input.value = dlist.join('\n');
						input.dispatchEvent(new Event('input'));
						input.focus();
					}
				}));
			}
		} else if (f.type === 'multi') {
			var box = el('div', { class: 'multi', id: id });
			var cur = [].concat(effOf(f) || []);
			var opts2 = (f.options || []).slice();
			cur.forEach(function (v) { if (!opts2.some(function (o) { return o.value === v; })) opts2.push({ value: v, label: v }); });
			var boxes = opts2.map(function (o) {
				var c = el('input', { type: 'checkbox', value: o.value, checked: cur.indexOf(o.value) >= 0 });
				box.appendChild(el('label', { class: 'chk' }, [c, el('span', { text: o.label })]));
				return c;
			});
			box.addEventListener('change', function () {
				var arr = boxes.filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
				setValue(f, d !== undefined && deepEqual(arr, d) ? undefined : arr);
				changed(f, row);
			});
			ctl.appendChild(box);
		} else if (f.type === 'table') {
			ctl.appendChild(renderTable(f, row));
			row.classList.add('wide');
			row.querySelector('.lab').removeAttribute('for');
		} else {
			// 文字、數字、路徑、密碼
			var type = f.type === 'password' ? 'password' : 'text';
			var ph = d != null && d !== '' && !isObj(d) && !Array.isArray(d) ? String(d) : (f.placeholder || '');
			if (f.type === 'password') ph = d ? '（預設值已設定）' : '';
			input = el('input', {
				type: type, id: id, placeholder: ph, spellcheck: 'false', autocomplete: f.type === 'password' ? 'new-password' : 'off',
				inputmode: isNum(f) ? (f.type === 'float' ? 'decimal' : 'numeric') : null
			});
			input.value = u === undefined || u === null ? '' : (typeof u === 'object' ? JSON.stringify(u) : String(u));
			input.addEventListener('input', function () {
				var s = input.value.trim();
				input.classList.remove('invalid');
				if (s === '') { setValue(f, undefined); changed(f, row); return; }
				if (isNum(f)) {
					var p = parseNum(f, s);
					if (p.err) { S.errors[f.key] = p.err; input.classList.add('invalid'); changed(f, row); return; }
					setValue(f, p.val);
				} else {
					if (f.pattern && !new RegExp(f.pattern).test(s)) {
						S.errors[f.key] = f.patternMsg || '格式不正確';
						input.classList.add('invalid');
						changed(f, row);
						return;
					}
					if ((f.type === 'host') && /\s/.test(s)) {
						S.errors[f.key] = '不能有空白';
						input.classList.add('invalid');
						changed(f, row);
						return;
					}
					var c = validate(f, s);
					if (c.err) {
						S.errors[f.key] = c.err;
						input.classList.add('invalid');
						changed(f, row);
						return;
					}
					setValue(f, c.val);
				}
				changed(f, row);
			});
			if (f.type === 'password') {
				var wrap = el('div', { class: 'ctl-row' });
				var show = el('button', { type: 'button', class: 'btn small', text: '顯示' });
				show.addEventListener('click', function () {
					var hidden = input.type === 'password';
					input.type = hidden ? 'text' : 'password';
					show.textContent = hidden ? '隱藏' : '顯示';
				});
				wrap.classList.add('pw');
				append(wrap, [input, show]);
				ctl.appendChild(wrap);
			} else {
				ctl.appendChild(input);
			}
		}
		if (f.help) ctl.appendChild(el('div', { class: 'help', text: f.help }));
		ctl.appendChild(el('div', { class: 'err-text', hidden: true }));
		ctl.appendChild(el('div', { class: 'meta' }));
		refreshMeta(f, row);
		return row;
	}

	// ---------------------------------------------------------------- 網卡（/api/interfaces）
	var SCOPE = { public: '公網', private: '私有', cgnat: '電信商 CGNAT', linklocal: '鏈路本地', ula: '區網 IPv6', loopback: '本機' };
	/** 網卡清單（整個頁面只問一次；force = 重新讀取）。失敗時回 null */
	function loadIfaces(force) {
		if (!S.ifaces || force) {
			S.ifaces = api('/api/interfaces').then(function (r) {
				return r.ok && r.data && Array.isArray(r.data.interfaces) ? r.data.interfaces : null;
			});
		}
		return S.ifaces;
	}
	function addrNode(a) {
		return el('span', { class: 'addr' }, [
			el('span', { class: 'mono', text: a.ip }),
			badge(SCOPE[a.scope] || a.scope || '', a.scope === 'public' ? 'ok' : 'off'),
			a.temporary ? badge('暫時位址', 'warn') : null,
			a.deprecated ? badge('已停用', 'warn') : null
		]);
	}

	/** 勾選網卡（ddns.interfaces）：列出每張網卡的位址；設定裡有、但這台電腦找不到的網卡也列出來（可以取消勾選） */
	function renderIfaces(f, row, id) {
		var box = el('div', { class: 'ifaces', id: id, role: 'group', 'aria-label': f.label }, el('p', { class: 'muted', text: '讀取網卡中…' }));
		var d = defOf(f);
		var commit = function () {
			var arr = [].slice.call(box.querySelectorAll('input[type=checkbox]')).filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
			setValue(f, deepEqual(arr, d === undefined ? [] : d) ? undefined : arr);
			changed(f, row);
		};
		var draw = function (list) {
			clear(box);
			var cur = [].concat(effOf(f) || []);
			var item = function (name, body, missing) {
				var c = el('input', { type: 'checkbox', value: name, checked: cur.indexOf(name) >= 0 });
				c.addEventListener('change', commit);
				box.appendChild(el('label', { class: 'iface' + (missing ? ' missing' : '') }, [c, el('div', { class: 'iface-body' }, body)]));
			};
			if (!list) box.appendChild(el('p', { class: 'msg warn', text: '讀不到這台電腦的網卡清單（/api/interfaces）。已經設定的出口仍然列在下面。' }));
			(list || []).forEach(function (i) {
				// 迴路介面不會是對外的出口
				if ((i.addrs || []).length && i.addrs.every(function (a) { return a.scope === 'loopback'; }) && cur.indexOf(i.name) < 0) return;
				var addrs = (i.addrs || []).filter(function (a) { return a.scope !== 'linklocal' && a.scope !== 'loopback'; });
				item(i.name, [
					el('div', { class: 'iface-name' }, [el('strong', { text: i.name }), i.label && i.label !== i.name ? el('span', { class: 'muted', text: i.label }) : null,
						i.up ? null : badge('未連線', 'off')]),
					addrs.length ? el('div', { class: 'addrs' }, addrs.map(addrNode)) : el('div', { class: 'muted', text: '沒有可用的位址' })
				]);
			});
			cur.forEach(function (name) {
				if ((list || []).some(function (i) { return i.name === name; })) return;
				item(name, [el('div', { class: 'iface-name' }, [el('strong', { text: name }), badge('找不到這張網卡', 'warn')]),
					el('div', { class: 'muted', text: '名稱改了或已經移除。取消勾選就會從設定移除。' })], true);
			});
			if (!box.querySelector('input')) box.appendChild(el('p', { class: 'muted', text: '沒有找到可以當出口的網卡。' }));
			box.appendChild(el('button', { type: 'button', class: 'linkbtn', text: '重新讀取網卡', onclick: function () { loadIfaces(true).then(draw); } }));
		};
		loadIfaces().then(draw);
		return box;
	}

	// ---------------------------------------------------------------- 連線來源（/api/access，規格 08）
	var ACCESS_MODE = { taiwan: '只開放台灣', custom: '自訂 ISP', open: '全開放' };
	var ACCESS_KIND = { dot: 'DoT', doh: 'DoH', doq: 'DoQ', doh3: 'DoH3', site: '公開頁', community: '社群共享', plain: '區網 DNS' };
	/** GET /api/access（同一個分類畫面只讀一次） */
	function loadAccess() {
		if (!S.access) S.access = api('/api/access');
		return S.access;
	}

	/** 勾選開放的 ISP 群組（access.groups）：「全選」= ["*"]（之後資料新增的群組也包含）；一組都不勾 = [] */
	function renderAccessGroups(f, row, id) {
		var box = el('div', { class: 'agroups', id: id, role: 'group', 'aria-label': f.label }, el('p', { class: 'muted', text: '讀取 ISP 清單中…' }));
		var d = defOf(f), pro = isPro();
		var draw = function (r) {
			clear(box);
			var data = r.ok && isObj(r.data) ? r.data : {};
			var groups = [].concat(data.groups || []);
			var cur = [].concat(effOf(f) || []), star = cur.indexOf('*') >= 0;
			var boxes = [];
			var none = el('p', { class: 'msg warn', text: '一組都沒有勾：只剩區網、好友與允許名單可以連進來。', hidden: cur.length > 0 });
			var commit = function (arr) {
				setValue(f, d !== undefined && deepEqual(arr, d) ? undefined : arr);
				none.hidden = arr.length > 0;
				changed(f, row);
			};
			var picked = function () { return boxes.filter(function (c) { return c.checked; }).map(function (c) { return c.value; }); };
			var all = el('input', { type: 'checkbox', value: '*', checked: star });
			all.addEventListener('change', function () {
				if (all.checked) { boxes.forEach(function (c) { c.checked = true; }); commit(['*']); }
				else commit(picked());   // 取消「全選」：目前勾的照舊，只是日後新增的不再自動包含
			});
			box.appendChild(el('label', { class: 'agroup all' }, [all, el('div', { class: 'agroup-body' }, [
				el('strong', { text: '全選（含日後新增的 ISP）' }),
				el('div', { class: 'muted', text: '台灣 IP 資料更新後新加入的業者也自動開放。' })])]));
			var item = function (gid, body, missing) {
				var c = el('input', { type: 'checkbox', value: gid, checked: star || cur.indexOf(gid) >= 0 });
				c.addEventListener('change', function () { all.checked = false; commit(picked()); });
				boxes.push(c);
				box.appendChild(el('label', { class: 'agroup' + (missing ? ' missing' : '') }, [c, el('div', { class: 'agroup-body' }, body)]));
			};
			if (!r.ok) box.appendChild(el('p', { class: 'msg warn', text: '讀不到 ISP 清單（/api/access）：' + errText(r) }));
			else if (!groups.length) box.appendChild(el('p', { class: 'msg warn', text: '讀不到台灣 IP 資料，無法列出 ISP。已經設定的群組仍然列在下面。' }));
			groups.forEach(function (g) {
				var sz = g.size || {};
				var body = [el('div', { class: 'agroup-name' }, [el('strong', { text: g.name || g.id }),
					sz.v4 ? badge(fmtWan(sz.v4) + (sz.v4 >= 10000 ? '個位址' : ' 個位址'), 'off') : badge('目前沒有網段', 'warn')])];
				if (!sz.v4) body.push(el('div', { class: 'muted', text: '網段已經全部移到併購的業者（資料保留這一組，日後有網段會自動生效）。' }));
				if (pro) {
					if (g.note) body.push(el('div', { class: 'muted', text: g.note }));
					var asns = [].concat(g.asns || []).map(function (n) { return 'AS' + n; }).join('、');
					var cs = g.cidrs || {};
					// 說明裡已經列了 ASN（含持有者名稱）就不再重複
					var inNote = g.note && [].concat(g.asns || []).every(function (n) { return g.note.indexOf(String(n)) >= 0; });
					body.push(el('div', { class: 'muted mono' }, [g.id, asns && !inNote ? ' · ' + asns : '', ' · ' + fmtNum(cs.v4) + ' 個 IPv4 網段、' + fmtNum(cs.v6) + ' 個 IPv6 網段']));
				}
				item(g.id, body);
			});
			// 設定裡有、但資料裡沒有的群組（資料更新後改名或移除）：也列出來，可以取消勾選
			cur.forEach(function (gid) {
				if (gid === '*' || groups.some(function (g) { return g.id === gid; })) return;
				if (!groups.length) { item(gid, [el('div', { class: 'agroup-name' }, [el('strong', { text: gid }), badge('已勾選', 'off')])]); return; }
				item(gid, [el('div', { class: 'agroup-name' }, [el('strong', { text: gid }), badge('資料裡沒有這一組', 'warn')]),
					el('div', { class: 'muted', text: '台灣 IP 資料裡找不到，不會生效。取消勾選就會從設定移除。' })], true);
			});
			box.appendChild(none);
			box.setAttribute('data-ready', '1');
		};
		loadAccess().then(draw);
		return box;
	}

	/** 把一個網段加到允許 / 封鎖名單（編輯中的設定，還沒有儲存），重畫那個欄位 */
	function addToList(key, net) {
		var f = null;
		(S.fields.groups || []).forEach(function (g) { groupFields(g).forEach(function (x) { if (x.key === key) f = x; }); });
		if (!f) return;
		var cur = [].concat(userOf(key) || []);
		if (cur.indexOf(net) >= 0) { toast(net + ' 已經在名單裡'); return; }
		cur.push(net);
		setValue(f, cur);
		var row = document.querySelector('#cfg-group .field[data-key="' + key + '"]');
		if (row) {
			var nr = renderField(f);
			row.parentNode.replaceChild(nr, row);
			changed(f, nr);
		} else changed(f);
		toast('已把 ' + net + ' 加到' + (key === 'access.deny' ? '封鎖' : '允許') + '名單（按「儲存並套用」才會生效）');
	}

	/** 從最近查詢過的來源加一台裝置（3.7.0；編輯中的設定，還沒有儲存），重畫清單 */
	function addClient(x) {
		var f = null;
		(S.fields.groups || []).forEach(function (g) { groupFields(g).forEach(function (y) { if (y.key === 'clients') f = y; }); });
		if (!f) return;
		var cur = clone(userOf('clients') || []), ids = x.mac ? [x.ip, x.mac] : [x.ip];
		if (cur.some(function (c) { return [].concat(c.ids || []).some(function (i) { return ids.indexOf(i) >= 0; }); })) { toast(x.ip + ' 已經在裝置清單裡'); return; }
		var base = x.host || '裝置 ' + x.ip.replace(/^.*[.:]/, ''), name = base;
		for (var n = 2; cur.some(function (c) { return c.name === name; }); n++) name = base + ' ' + n;
		cur.push({ name: name, ids: ids });
		setValue(f, cur);
		var row = fieldRow('clients'), nr = row && renderField(f);
		if (row) row.parentNode.replaceChild(nr, row);
		changed(f, nr);
		toast('已把 ' + x.ip + ' 加到裝置清單，名稱可以再改（按「儲存並套用」才會生效）');
	}

	/** 「目前狀態」：模式、資料日期、資料讀不到時不擋的警告、拒絕次數、被拒絕最多的網段 */
	function accessPanel(box, a) {
		var dn = a.denied || {}, by = dn.byListener || {};
		if (a.failClosed) box.appendChild(el('p', { class: 'msg err', id: 'access-failopen', text: '台灣 IP 資料讀不到：公網來源暫時一律擋下（區網、好友、自訂允許照常）' + (a.warning ? '：' + a.warning : '。') }));
		else if (a.warning) box.appendChild(el('p', { class: 'msg warn', text: a.warning }));
		var groups = [].concat(a.groups || []);
		var on = groups.filter(function (g) { return g.enabled; });
		var modeText = ACCESS_MODE[a.mode] || a.mode || '-';
		if (a.mode === 'custom' && groups.length) modeText += '（開放 ' + on.length + ' / ' + groups.length + ' 組）';
		var rows = [
			['開放對象', modeText],
			['套用在', [].concat(a.applyTo || []).map(function (k) { return ACCESS_KIND[k] || k; }).join('、') || '（沒有，不限制）'],
			['台灣 IP 資料', a.generatedAt ? el('span', {}, [a.generatedAt + ' 的資料（' + (a.dataOrigin || '公版') + '） ', a.localUpdate ? badge('每月在本機更新', 'ok') : badge('跟著程式升級更新', 'off'), a.update && a.update.text ? ' ' + a.update.text : ''])
				: badge('讀不到', 'err')],
			['已拒絕', fmtNum(dn.total) + ' 次' + (dn.total ? '（' + Object.keys(by).filter(function (k) { return by[k]; }).map(function (k) { return (ACCESS_KIND[k] || k) + ' ' + fmtNum(by[k]); }).join('、') + '）' : '')]
		];
		if ([].concat(a.allow || []).length || [].concat(a.deny || []).length) rows.push(['自訂名單', '允許 ' + [].concat(a.allow || []).length + ' 筆、封鎖 ' + [].concat(a.deny || []).length + ' 筆']);
		if (isPro()) {
			rows.push(['資料來源', a.dataSource ? el('span', { class: 'mono', text: a.dataSource }) : '-']);
			rows.push(['記憶體', fmtBytes(a.memoryBytes) + '（' + fmtNum(a.ranges) + ' 個區間）' + (a.dataBytes != null ? '＋群組資料 ' + fmtBytes(a.dataBytes) : '')]);
		}
		box.appendChild(kvTable(rows));
		var top = [].concat(a.topDenied || []);
		box.appendChild(el('h4', { text: '被拒絕最多的網段' }));
		box.appendChild(simpleTable(['網段', '次數', ''], top.slice(0, 20).map(function (t) {
			return [{ text: t.net, cls: 'mono' }, { text: fmtNum(t.count), cls: 'num' }, el('div', { class: 'row-btns' }, [
				el('button', { type: 'button', class: 'btn small danger', text: '加入封鎖', 'aria-label': '把 ' + t.net + ' 加入封鎖名單', onclick: function () { addToList('access.deny', t.net); } }),
				el('button', { type: 'button', class: 'btn small', text: '加入允許', 'aria-label': '把 ' + t.net + ' 加入允許名單', onclick: function () { addToList('access.allow', t.net); } })])];
		}), '還沒有拒絕過任何連線'));
		if (top.length) box.appendChild(el('p', { class: 'muted', text: 'IPv4 以 /24、IPv6 以 /48 為單位統計。' }));
	}

	/** 「測試 IP」：依已套用的設定判斷一個 IP 能不能連進來 */
	function accessTest() {
		var inp = el('input', { type: 'text', id: 'access-test-ip', placeholder: '例如 168.95.1.1 或 2001:db8::1', 'aria-label': '要測試的 IP', spellcheck: 'false', autocomplete: 'off' });
		var out = el('p', { class: 'verdict', id: 'access-test-out', hidden: true });
		var show = function (text, kind) { out.textContent = text; out.className = 'verdict ' + (kind || ''); out.hidden = false; };
		var run = function () {
			var ip = inp.value.trim();
			if (!isIP(ip)) { inp.classList.add('invalid'); show('請輸入一個 IP 位址（不含前綴長度與埠號）', 'warn'); return; }
			inp.classList.remove('invalid');
			return api('/api/access?' + qs({ ip: ip })).then(function (r) {
				if (!r.ok) return show('失敗：' + errText(r), 'err');
				var x = r.data || {};
				var kinds = [].concat(x.applyTo || []).map(function (k) { return ACCESS_KIND[k] || k; }).join('、');
				show((x.allowed ? '可以連進來' : '會被擋下') + '：' + (x.reason || '-') + (kinds ? '（套用在 ' + kinds + '）' : '') +
					(isDirty() ? '。還沒儲存的變更不算在內。' : ''), x.allowed ? 'ok' : 'err');
			});
		};
		inp.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') run(); });
		return el('div', { class: 'panel access-test' }, [el('div', { class: 'ctl-row' }, [inp, actBtn('測試', 'primary', run)]), out]);
	}

	/** 清單欄位下方的「從本機位址挑選」：選了就加到清單最後一行 */
	function addrPicker(input) {
		var sel = el('select', { class: 'picker', 'aria-label': '從本機位址挑選' }, el('option', { value: '', text: '從本機位址挑選…' }));
		var add = function (ip, label) { sel.appendChild(el('option', { value: ip, text: ip + '　' + label })); };
		add('0.0.0.0', '所有 IPv4 位址');
		add('::', '所有 IPv6 位址');
		add('127.0.0.1', '只有這台電腦（IPv4）');
		add('::1', '只有這台電腦（IPv6）');
		loadIfaces().then(function (list) {
			(list || []).forEach(function (i) {
				(i.addrs || []).forEach(function (a) {
					// 鏈路本地位址要指定網卡才能綁定，後端不接受；迴路位址上面已經有了
					if (a.scope === 'linklocal' || a.scope === 'loopback') return;
					add(a.ip, (i.label || i.name) + '（' + (SCOPE[a.scope] || a.scope) + (a.temporary ? '、暫時位址' : '') + (a.deprecated ? '、已停用' : '') + (i.up ? '' : '、未連線') + '）');
				});
			});
		});
		sel.addEventListener('change', function () {
			var ip = sel.value;
			sel.value = '';
			if (!ip) return;
			var lines = input.value.split(/\r?\n/).map(function (x) { return x.trim(); }).filter(Boolean);
			if (lines.indexOf(ip) < 0) lines.push(ip);
			input.value = lines.join('\n');
			input.dispatchEvent(new Event('input'));
		});
		return sel;
	}

	// ---------------------------------------------------------------- 唯讀面板（設定分類裡的目前狀態）
	function kvTable(rows) {
		return el('div', { class: 'table-wrap' }, el('table', { class: 'kv' }, el('tbody', {}, rows.map(function (r) {
			return el('tr', {}, [el('th', { text: r[0] }), el('td', {}, r[1])]);
		}))));
	}
	function simpleTable(head, rows, emptyText) {
		var tb = el('tbody');
		tableRows(tb, rows, head.length);
		if (!rows.length && emptyText) tb.firstChild.firstChild.textContent = emptyText;
		return el('div', { class: 'table-wrap' }, el('table', {}, [el('thead', {}, el('tr', {}, head.map(function (h) { return el('th', { text: h }); }))), tb]));
	}
	/** 面板外框：先顯示「讀取中」，load() 的結果交給 draw(box, data, reload) */
	function panel(name, load, draw) {
		var box = el('div', { class: 'panel', id: 'panel-' + name }, el('p', { class: 'muted', text: '讀取中…' }));
		var run = function () {
			return load().then(function (r) {
				clear(box);
				if (!r.ok) { box.appendChild(el('p', { class: 'msg err', text: '讀取失敗：' + errText(r) })); return; }
				draw(box, r.data || {}, run);
				box.setAttribute('data-ready', '1');
			});
		};
		run();
		return box;
	}
	/** 憑證（certinfo）有沒有涵蓋這個網域（含萬用字元），跟後端 certinfo::covers 一樣（ui-core.js 的 certCovers） */
	function certCovers(info, domain) { return core.certCovers(info, domain); }
	function pathCell(p) {
		if (p == null || p === '') return el('span', { class: 'muted', text: '（沒有）' });
		return el('div', { class: 'path' }, [el('span', { class: 'mono', text: p }),
			el('button', { type: 'button', class: 'btn small copy', text: '複製', 'aria-label': '複製 ' + p, onclick: function () { copyText(String(p)); } })]);
	}

	var DDNS_ACTION = { created: '已新增', updated: '已更新', unchanged: '沒有變', deleted: '已移除', kept: '暫時保留', skip: '略過', error: '失敗' };
	var WIDGETS = {
		// 裝置（3.7.0）：看不看得到個別裝置、清單寫錯的地方、從今天查詢過的來源挑一台加入
		clients: function () {
			return panel('clients', function () { return api('/api/clients'); }, function (box, d) {
				var v = typeof core.clientsView === 'function' ? core.clientsView(d) : null;
				if (v) {
					box.appendChild(el('p', { class: 'msg ' + (v.warn ? 'warn' : 'info'), id: 'clients-visibility', text: v.text }));
					if (v.mac) box.appendChild(el('p', { class: 'msg info', text: v.mac }));
					v.problems.forEach(function (p) { box.appendChild(el('p', { class: 'msg warn', text: p })); });
				}
				box.appendChild(el('h4', { text: '今天查詢過的來源' }));
				box.appendChild(simpleTable(['IP', 'MAC', '名稱', '查詢', ''], [].concat(d.recent || []).map(function (x) {
					return [{ text: x.ip, cls: 'mono' }, { text: x.mac || '-', cls: 'mono' }, x.name || x.host || '-', { text: fmtNum(x.count), cls: 'num' },
						x.name ? badge('已在清單', 'ok') : el('button', { type: 'button', class: 'btn small', text: '加入清單', 'aria-label': '把 ' + x.ip + ' 加入裝置清單', onclick: function () { addClient(x); } })];
				}), '今天還沒有其他裝置來查詢'));
			});
		},

		// 每個加密協議實際綁定的位址
		listeners: function () {
			return panel('listeners', function () { return api('/api/status?lite=1'); }, function (box, st) {
				var rows = [].concat(st.listenersDetail || []).map(function (x) {
					return [PROTO[x.proto] || x.proto, { text: x.bind, cls: 'mono' }, { text: String(x.port), cls: 'num' }, listenerState(x)];
				});
				box.appendChild(simpleTable(['協議', '位址', '埠號', '狀態'], rows, '沒有開啟任何加密協議（DoH / DoT / DoQ）'));
			});
		},

		// 憑證目前的狀態（/api/paths 的 tls）＋跟編輯中的設定有關的提醒
		cert: function () {
			var hint = el('div', { id: 'cert-hint' });
			var live = function () {
				clear(hint);
				var acme = effOf({ key: 'acme.enabled' }) === true, c = userOf('tls.cert'), k = userOf('tls.key');
				if (acme && (c || k)) hint.appendChild(el('p', { class: 'msg warn', text: '選擇自動申請時，新憑證會寫到上面填的憑證檔與私鑰檔（會覆蓋原本的檔案）。不想被覆蓋請把這兩欄清空，憑證會放在設定資料夾。' }));
				else if (!acme && !c && !k) hint.appendChild(el('p', { class: 'msg info', text: '還沒有填憑證檔：DoH（直接對外）、DoT、DoQ 需要憑證才能啟動。只用一般 DNS 可以不填。' }));
			};
			S.live.push(live);
			live();
			var st = panel('cert', function () { return api('/api/paths'); }, function (box, p) {
				var t = p.tls || {}, info = t.info, dom = S.cfg ? getPath(S.cfg.effective, 'domain') : '';
				var src = { acme: '自動申請（內建 ACME）', manual: '自己的憑證檔（只讀取，不會覆蓋）', none: '還沒有設定憑證' }[t.source] || t.source || '-';
				var rows = [['來源', src]];
				if (t.cert) rows.push(['憑證檔', pathCell(t.cert)]);
				if (t.key) rows.push(['私鑰檔', pathCell(t.key)]);
				if (t.source !== 'none') {
					var state;
					if (!t.exists) state = badge(t.source === 'acme' ? '還沒有申請到憑證' : '找不到檔案（憑證檔或私鑰檔不存在）', 'err');
					else if (!info) state = badge('憑證檔讀不出來（不是 PEM 格式？）', 'err');
					else if (info.daysLeft < 0) state = badge('已經過期', 'err');
					else if (info.daysLeft < 14) state = badge('快到期（剩 ' + info.daysLeft + ' 天）', 'warn');
					else state = badge('有效（剩 ' + info.daysLeft + ' 天）', 'ok');
					rows.push(['狀態', state]);
				}
				if (info) {
					rows.push(['主體', info.subject || '-']);
					rows.push(['涵蓋的名稱', info.san || '（沒有 SAN）']);
					rows.push(['簽發者', info.issuer || '-']);
					rows.push(['到期', info.validTo || '-']);
					if (dom) rows.push(['綁定網域', certCovers(info, dom) ? badge('有涵蓋 ' + dom, 'ok') : badge('沒有涵蓋 ' + dom + '（用戶端會出現憑證錯誤）', 'err')]);
					else rows.push(['綁定網域', el('span', { class: 'muted', text: '還沒有填綁定網域，無法比對' })]);
				}
				box.appendChild(el('h4', { text: '目前的憑證（已儲存並套用的設定）' }));
				box.appendChild(kvTable(rows));
			});
			return el('div', {}, [hint, st]);
		},

		// DNS 業者（3.6.0）：註冊步驟與官網、要特別說明的（deSEC 整組由黑潮管理）、這家沒有的功能；業者換了就重畫
		dnsProvider: function () {
			var box = el('div', { class: 'prov-info', id: 'dns-provider-info' }), last = null;
			var draw = function () {
				var id = ddnsProviderId();
				if (id === last) return;
				last = id;
				clear(box);
				var info = provInfo(id);
				if (!info) { box.appendChild(el('p', { class: 'msg warn', text: '讀不到 shared/ui-core.js（設定頁安裝不完整？）：無法顯示業者的說明。' })); return; }
				box.setAttribute('data-provider', info.id);
				if (!info.known) { info.notes.forEach(function (n) { box.appendChild(el('p', { class: 'msg err', text: n })); }); return; }
				box.appendChild(el('h4', { text: '註冊步驟（' + info.label + '）' }));
				box.appendChild(el('ol', { class: 'prov-steps' }, info.steps.map(function (x) { return el('li', { text: x }); })));
				if (info.site) {
					box.appendChild(el('p', { class: 'muted prov-site' }, ['官網：',
						el('a', { href: info.site, target: '_blank', rel: 'noopener noreferrer', text: info.siteText || info.site })]));
				}
				info.notes.forEach(function (n) { box.appendChild(el('p', { class: 'msg info prov-note', text: n })); });
				if (info.limits.length) {
					box.appendChild(el('div', { class: 'prov-limits' }, [el('p', { text: '這家沒有的功能：' }),
						el('ul', {}, info.limits.map(function (l) { return el('li', { 'data-what': l.what, text: l.text }); }))]));
				}
				if (PROVIDER_EXTRA[info.id]) box.appendChild(PROVIDER_EXTRA[info.id](info));
			};
			S.live.push(draw);
			draw();
			return box;
		},

		// DDNS：每個出口偵測到的 IP、每筆記錄的結果
		ddns: function () {
			return panel('ddns', function () { return api('/api/ddns'); }, function (box, st, reload) {
				if (st.enabled === false) {
					box.appendChild(el('p', { class: 'msg info', text: 'DDNS 沒有啟用（固定網域）：黑潮 DNS 不會更新 DNS 記錄。' }));
					return;
				}
				var fam = function (x) { return 'IPv' + x.family; };
				if (st.error) box.appendChild(el('p', { class: 'msg warn', text: '上次更新有錯誤：' + st.error }));
				box.appendChild(el('p', { class: 'muted', text: '上次檢查：' + fmtTime(st.lastRun) }));
				// 3.6.0：業者、因為業者能力不足而略過的功能、業者限制請求頻率（核心給的文字一律當純文字）
				var v = typeof core.ddnsView === 'function' ? core.ddnsView(st) : null;
				if (v && v.provider) box.appendChild(el('p', { id: 'ddns-provider' }, ['DNS 業者：', el('strong', { text: v.provider })]));
				if (v && v.throttled) box.appendChild(el('p', { class: 'msg warn', id: 'ddns-throttled', text: v.throttled }));
				if (v && v.skipped.length) {
					box.appendChild(el('h4', { text: '略過的功能（業者不支援）' }));
					box.appendChild(el('ul', { id: 'ddns-skipped' }, v.skipped.map(function (x) {
						return el('li', {}, [el('strong', { text: x.label + '：' }), x.note]);
					})));
				}
				box.appendChild(el('h4', { text: '出口' }));
				box.appendChild(simpleTable(['出口（網卡）', '類型', '偵測到的 IP', '狀態'], [].concat(st.sources || []).map(function (x) {
					return [x.interface || '自動（預設路由）', fam(x), { text: x.ip || '-', cls: 'mono' },
						x.ok ? badge('正常', 'ok') : el('div', {}, [badge('失敗', 'err'), el('div', { class: 'cell-err', text: x.error || '' })])];
				}), '還沒有偵測結果'));
				box.appendChild(el('h4', { text: 'DNS 記錄' }));
				box.appendChild(simpleTable(['名稱', '類型', '內容', '結果'], [].concat(st.records || []).map(function (x) {
					var act = DDNS_ACTION[x.action] || x.action || '-';
					return [{ text: x.name, cls: 'mono' }, x.type, { text: x.content || x.ip || '-', cls: 'mono' },
						x.ok ? badge(act, x.action === 'kept' ? 'warn' : 'ok') : el('div', {}, [badge(act, x.action === 'skip' ? 'warn' : 'err'), el('div', { class: 'cell-err', text: x.error || '' })])];
				}), '還沒有更新過'));
				var msg = el('span', { class: 'muted' });
				box.appendChild(el('div', { class: 'tbl-actions' }, [
					actBtn('重新整理', 'small', function () { return reload(); }),
					actBtn('立即更新', 'small', function () {
						msg.textContent = '更新中…';
						return api('/api/ddns/update', { method: 'POST' }).then(function (r) {
							if (!r.ok) { msg.textContent = '失敗：' + errText(r); return; }
							return reload();
						});
					}), msg]));
			});
		},

		// 好友邀請碼：我的邀請碼（複製、QR 碼、重新產生）、貼上好友的邀請碼
		communityInvite: communityInvite,

		// 連線來源：目前狀態、被拒絕最多的網段
		access: function () { return panel('access', loadAccess, accessPanel); },
		accessTest: accessTest,

		// 自訂規則檔：位置、恢復預設自訂規則（先備份成 .bak；設定頁不編輯規則內容，用記事本編輯）
		customRules: function () {
			var file = el('span', { class: 'mono', id: 'rules-file', text: '…' });
			var msg = el('p', { class: 'msg', id: 'rules-reset-msg', hidden: true });
			api('/api/paths').then(function (r) { file.textContent = (r.ok && r.data && r.data.customRules) || '（設定裡沒有自訂規則檔）'; });
			var say = function (text, kind) { msg.textContent = text; msg.className = 'msg ' + kind; msg.hidden = false; };
			// 逐行檢查（3.7.0）：哪一行寫錯、不支援、或不會生效；開這一頁時先檢查一次
			var chk = el('div', { id: 'rules-check', hidden: true });
			var checkRules = function (quiet) {
				return api('/api/filter/rules-check').then(function (r) {
					if (!r.ok) { if (!quiet) { chk.hidden = false; chk.replaceChildren(el('p', { class: 'msg err', text: '檢查失敗：' + errText(r) })); } return; }
					var x = r.data || {}, bad = x.errors || 0, warn = x.warnings || 0;
					var kids = [];
					if (!bad && !warn) {
						if (quiet) return;
						kids.push(el('p', { class: 'msg ok', text: '沒有發現問題：' + fmtNum(x.rules || 0) + ' 條規則都有採用。' }));
					} else {
						kids.push(el('p', { class: 'msg ' + (bad ? 'err' : 'warn'), text: (bad ? fmtNum(bad) + ' 行沒有採用' : '') + (bad && warn ? '、' : '') + (warn ? fmtNum(warn) + ' 行要留意' : '') + '；其他 ' + fmtNum(x.rules || 0) + ' 條照常生效。' }));
					}
					(x.files || []).forEach(function (f) {
						if (f.error) kids.push(el('p', { class: 'msg err', text: f.file + '：' + f.error }));
						if (f.truncated) kids.push(el('p', { class: 'msg warn', text: f.file + ' 太大，只檢查前面的部分。' }));
						if (!(f.issues || []).length) return;
						kids.push(el('table', { class: 'tbl' }, [
							el('thead', {}, [el('tr', {}, ['行', '規則', '原因'].map(function (h) { return el('th', { text: h }); }))]),
							el('tbody', {}, f.issues.map(function (i) {
								return el('tr', {}, [el('td', { text: String(i.line) }), el('td', { class: 'mono', text: i.text }), el('td', { text: (i.level === 'error' ? '沒有採用：' : '') + i.message })]);
							}))
						]));
						var more = (f.errors || 0) + (f.warnings || 0) - f.issues.length;
						if (more > 0) kids.push(el('p', { class: 'muted', text: '還有 ' + fmtNum(more) + ' 筆沒有列出，先修正上面的再檢查一次。' }));
					});
					chk.hidden = false;
					chk.replaceChildren.apply(chk, kids);
				});
			};
			checkRules(true);
			return el('div', { id: 'custom-rules' }, [
				el('p', {}, ['自訂規則檔：', file]),
				el('p', { class: 'muted', text: '用記事本編輯，存檔後 3 秒內生效。想從頭來過時，可以換回這個版本附帶的預設規則。' }),
				el('div', { class: 'tbl-actions' }, [actBtn('檢查規則', 'small', function () { return checkRules(false); }), actBtn('恢復預設自訂規則', 'small danger', function () {
					if (!window.confirm('把自訂規則檔換成這個版本的預設規則？\n目前的內容會先備份成同一個資料夾的 custom-rules.txt.bak（只保留最近一次）。')) return;
					return api('/api/filter/reset-rules', { method: 'POST' }).then(function (r) {
						if (!r.ok) { say('失敗：' + errText(r), 'err'); return; }
						var x = r.data || {};
						if (x.changed === false) { say('自訂規則已經是這個版本的預設，不需要變更。', 'info'); return; }
						say('已恢復預設自訂規則' + (x.reloaded ? '，已經生效' : '（過濾沒有啟用，啟用後才會套用）') + '。'
							+ (x.backup ? '原本的內容備份在 ' + x.backup : '原本沒有自訂規則檔，不需要備份。'), 'ok');
						chk.hidden = true;
					});
				})]),
				msg, chk
			]);
		},

		// 存放位置（/api/paths）：只有路徑，沒有密鑰內容
		paths: function () {
			return panel('paths', function () { return api('/api/paths'); }, function (box, p) {
				var t = p.tls || {}, a = p.acme || {};
				var share = function () { return badge('其他服務可以讀取', 'ok'); };
				var secret = function () { return badge('含密鑰，請勿外流', 'warn'); };
				var rows = [
					['設定檔', p.configFile, '所有設定（只存跟預設值不同的欄位）。API Token 也在裡面。', [secret()]],
					['設定資料夾', p.configDir, '設定檔、登入 token、自動申請的憑證所在的資料夾。'],
					['憑證檔', t.cert, t.source === 'acme' ? '自動申請的憑證（含中繼憑證，PEM）。續期時會更新這個檔案。' : '自己的憑證檔（PEM），黑潮 DNS 只讀取。', t.cert ? [share()] : null],
					['私鑰檔', t.key, '憑證的私鑰（PEM）。其他服務要共用時，請確認只有需要的帳號讀得到。', t.key ? [share(), secret()] : null],
					['ACME 帳號', a.enabled ? a.account : null, '自動申請憑證用的帳號金鑰。', a.enabled ? [secret()] : null],
					['學習資料', p.stateDir, '評測結果、節點池、CDN 網域庫、統計。'],
					['執行期暫存', p.runtimeDir, '重新開機就可以清掉的暫存資料。'],
					['程式附帶的資料', p.shareDir, '內建名單與網頁檔，升級時更新。'],
					['自訂規則', p.customRules, '自己加的過濾規則，用記事本編輯。'],
					['評測報表', p.benchmarkDir, '每日 DNS 評測的報表。'],
					['社群金鑰', p.communityKeyDir, '好友社群的身分金鑰。', [secret()]],
					['設定頁登入 token', p.adminToken, '登入這個設定頁用的 token 檔。', [secret()]],
					['日誌檔', p.logFile, '以 Windows 服務執行、或 run 加 --log-file 時寫的日誌；用 cmd 執行時另外直接顯示在視窗裡。']
				];
				var tb = el('tbody');
				rows.forEach(function (r) {
					tb.appendChild(el('tr', {}, [
						el('th', { text: r[0] }),
						el('td', {}, [].concat(r[1] == null ? [null] : r[1]).map(pathCell)),
						el('td', { class: 'use' }, [r[2], r[3] ? el('div', { class: 'tags' }, r[3]) : null])
					]));
				});
				box.appendChild(el('div', { class: 'table-wrap' }, el('table', { class: 'paths' }, [
					el('thead', {}, el('tr', {}, ['項目', '位置', '用途'].map(function (h) { return el('th', { text: h }); }))), tb])));
				if (a.enabled && [].concat(a.domains || []).length) box.appendChild(el('p', { class: 'muted', text: '自動申請的網域：' + [].concat(a.domains).join('、') }));
			});
		}
	};

	/** 給其他檔案（community.js）用：共用小工具、掛上自己的面板（WIDGETS）、編輯不是單一欄位的設定值 */
	window.KuroshioAdmin = {
		el: el, append: append, clear: clear, api: api, qs: qs, errText: errText, toast: toast, badge: badge, actBtn: actBtn,
		fmtTime: fmtTime, fmtNum: fmtNum, copyText: copyText, isPro: isPro, widgets: WIDGETS,
		/** 編輯中的值（沒寫 = 預設值） */
		value: function (key) { return effOf({ key: key }); },
		/** 改值（undefined = 用預設值）；err = 格式錯誤訊息（有錯就不能儲存） */
		setValue: function (key, v, err) {
			var f = { key: key };
			setValue(f, v);
			if (err) S.errors[key] = err;
			changed(f, null);
		}
	};

	/**
	 * 「恢復預設清單」：比對規則在 ui-core.js 的 restorePlan（跟 LuCI 同一份）；
	 * 這裡只把 restoreSummary 給的文字組成確認區塊裡的變更清單
	 */
	function restoreSummary(ch) {
		var sum = core.restoreSummary(ch);
		if (sum.empty) return el('p', { class: 'msg info', text: sum.empty });
		return el('div', { class: 'restore-list' }, sum.blocks.map(function (b) {
			return el('div', { class: 'restore-' + b.cls }, [el('strong', { text: b.title }), el('ul', {}, b.items.map(function (x) { return el('li', { text: x }); }))]);
		}));
	}

	/** 物件陣列（訂閱清單）：每一列的欄位依 columns；不認識的屬性保留 */
	function renderTable(f, row) {
		var pro = isPro();
		// 進階欄位（pro）只在專業模式顯示；沒顯示的欄位值原樣保留
		var cols = (f.columns || []).filter(function (c) { return pro || !c.pro; });
		var d = defOf(f);
		var rows = clone(userOf(f.key) !== undefined ? userOf(f.key) : (d || [])) || [];
		var wrap = el('div');
		var tbody = el('tbody');
		var commit = function () {
			var errs = [];
			rows.forEach(function (r, i) {
				cols.forEach(function (c) {
					var v = r[c.key];
					if (c.required && (v == null || v === '')) errs.push('第 ' + (i + 1) + ' 列「' + c.label + '」不能空白');
					else if (c.type === 'list') {
						// 陣列欄位（3.7.0）：一項一項檢查
						if (c.required && !v.length) errs.push('第 ' + (i + 1) + ' 列「' + c.label + '」不能空白');
						[].concat(v || []).forEach(function (x) {
							if (c.pattern && !new RegExp(c.pattern).test(x)) errs.push('第 ' + (i + 1) + ' 列「' + x + '」：' + (c.patternMsg || '格式不正確'));
						});
					} else if (c.pattern && v && !new RegExp(c.pattern).test(v)) errs.push('第 ' + (i + 1) + ' 列：' + (c.patternMsg || '格式不正確'));
				});
			});
			if (deepEqual(rows, d)) setValue(f, undefined);
			else setValue(f, clone(rows));
			if (errs.length) S.errors[f.key] = errs.join('；');
			changed(f, row);
		};
		var draw = function () {
			clear(tbody);
			rows.forEach(function (r, i) {
				var tr = el('tr');
				cols.forEach(function (c) {
					var td = el('td', { class: c.type === 'bool' ? 'c' : '' });
					var cur = r[c.key] === undefined ? c.default : r[c.key];
					var inp;
					if (c.type === 'bool') {
						inp = el('input', { type: 'checkbox', checked: cur !== false, 'aria-label': c.label });
						inp.addEventListener('change', function () {
							if (inp.checked === c.default) delete r[c.key]; else r[c.key] = inp.checked;
							commit();
						});
					} else if (c.type === 'select') {
						inp = el('select', { 'aria-label': c.label });
						(c.options || []).forEach(function (o) { inp.appendChild(el('option', { value: String(o.value), text: o.label })); });
						if (cur && !(c.options || []).some(function (o) { return o.value === cur; })) inp.appendChild(el('option', { value: cur, text: cur }));
						inp.value = cur == null ? '' : String(cur);
						// 選項的值照原本的型別存（例如 true / false）；空白 = 不寫（用預設）
						inp.addEventListener('change', function () {
							var o = (c.options || []).filter(function (x) { return String(x.value) === inp.value; })[0];
							var v = o ? o.value : inp.value;
							if (v === '') delete r[c.key]; else r[c.key] = v;
							commit();
						});
					} else if (c.type === 'list') {
						inp = el('input', { type: 'text', class: 'url', placeholder: c.placeholder || '', 'aria-label': c.label, spellcheck: 'false' });
						inp.value = [].concat(cur || []).join(', ');
						inp.addEventListener('input', function () {
							var xs = inp.value.split(/[,，、\s]+/).filter(Boolean);
							if (xs.length || c.required) r[c.key] = xs; else delete r[c.key];
							commit();
						});
					} else {
						inp = el('input', { type: 'text', class: c.key === 'url' || c.wide ? 'url' : '', placeholder: c.placeholder || '', 'aria-label': c.label, spellcheck: 'false' });
						inp.value = cur == null ? '' : String(cur);
						inp.addEventListener('input', function () { r[c.key] = inp.value.trim(); commit(); });
					}
					td.appendChild(inp);
					tr.appendChild(td);
				});
				tr.appendChild(el('td', { class: 'c' }, el('button', {
					type: 'button', class: 'btn small danger', text: '刪除', 'aria-label': '刪除第 ' + (i + 1) + ' 列',
					onclick: function () { rows.splice(i, 1); draw(); commit(); }
				})));
				tbody.appendChild(tr);
			});
			if (!rows.length) tbody.appendChild(el('tr', {}, el('td', { class: 'empty', colspan: cols.length + 1, text: f.empty || '沒有任何清單' })));
		};
		draw();
		var head = el('tr', {}, cols.map(function (c) { return el('th', { text: c.label }); }).concat([el('th')]));
		wrap.appendChild(el('div', { class: 'table-wrap' }, el('table', { class: 'tbl-edit' }, [el('thead', {}, head), tbody])));
		wrap.appendChild(el('div', { class: 'tbl-actions' }, [
			el('button', {
				type: 'button', class: 'btn small', text: '新增一列',
				onclick: function () {
					if (f.max && rows.length >= f.max) { toast('最多 ' + f.max + ' 筆', true); return; }
					var r = {};
					cols.forEach(function (c) { if (c.type !== 'bool' && c.default !== undefined) r[c.key] = c.default; else if (c.type === 'list') { if (c.required) r[c.key] = []; } else if (c.type !== 'bool') r[c.key] = ''; });
					rows.push(r);
					draw();
					commit();
					var last = tbody.lastChild && tbody.lastChild.querySelector('input[type=text]');
					if (last) last.focus();
				}
			}),
			f.key !== 'filter.lists' ? null : el('button', {
				type: 'button', class: 'btn small', id: 'restore-lists', text: '恢復預設清單',
				title: '把訂閱清單改回這個版本的預設；自己加的清單會保留',
				onclick: function () { showRestore(); }
			})
		]));
		// 恢復預設清單：先列出會改什麼，確認後改編輯中的設定（還要按「儲存並套用」）
		var restoreBox = el('div', { class: 'card restore', id: 'restore-box', hidden: true });
		var showRestore = function () {
			var own = el('input', { type: 'checkbox', id: 'restore-own' });
			var sum = el('div', { id: 'restore-summary' });
			var plan = null;
			var okb = el('button', { type: 'button', class: 'btn primary', id: 'restore-confirm', text: '恢復預設清單' });
			var draw2 = function () {
				plan = core.restorePlan(rows, d || [], own.checked);
				clear(sum);
				sum.appendChild(restoreSummary(plan.changes));
				okb.disabled = !plan.changes.count;
			};
			own.addEventListener('change', draw2);
			okb.addEventListener('click', function () {
				// 預設清單照預設值原樣放（跟預設完全一樣時設定檔就不寫這一欄）；自己加的保留原本的物件（含不認識的屬性）
				rows = plan.result.map(function (r) { return r.def ? clone(r.raw) : r.raw; });
				restoreBox.hidden = true;
				draw();
				commit();
				toast('已改成這個版本的預設清單（' + plan.changes.count + ' 項變更），按「儲存並套用」後生效');
			});
			clear(restoreBox);
			append(restoreBox, [
				el('h4', { text: '恢復預設清單' }),
				el('p', { text: '把訂閱清單改回這個版本的預設：名稱、網址、分類、啟用狀態與順序。網址不在預設裡的清單是你自己加的，會保留並排在預設清單後面（啟用狀態不變）。' }),
				sum,
				el('label', { class: 'chk' }, [own, el('span', { text: '一併移除我自己加的清單' })]),
				el('p', { class: 'muted', text: '確定後還要按下方的「儲存並套用」才會生效。' }),
				el('div', { class: 'tbl-actions' }, [okb, el('button', { type: 'button', class: 'btn', id: 'restore-cancel', text: '取消', onclick: function () { restoreBox.hidden = true; } })])
			]);
			draw2();
			restoreBox.hidden = false;
			restoreBox.scrollIntoView({ block: 'nearest' });
		};
		wrap.appendChild(restoreBox);
		return wrap;
	}

	function renderRaw(box) {
		var file = S.cfg.file || '';
		box.appendChild(el('p', { class: 'desc', text: '直接編輯設定檔 ' + file + ' 的內容（只有跟預設值不同的欄位）。儲存時一樣會去掉跟預設值相同的欄位。完整的預設值可以在下方參考。' }));
		var card = el('div', { class: 'card section raw' });
		var ta = el('textarea', { id: 'raw-json', spellcheck: 'false', 'aria-label': '設定檔 JSON' });
		ta.value = JSON.stringify(prune(S.work, S.cfg.defaults), null, 2);
		var msg = el('p', { class: 'msg', hidden: true });
		ta.addEventListener('input', function () { S.rawDirty = true; msg.hidden = true; ta.classList.remove('invalid'); updateSaveBar(); });
		var parse = function () {
			var v;
			try { v = JSON.parse(ta.value); } catch (e) {
				ta.classList.add('invalid');
				msg.className = 'msg err';
				msg.textContent = 'JSON 格式錯誤：' + e.message;
				msg.hidden = false;
				return null;
			}
			if (!isObj(v)) {
				msg.className = 'msg err';
				msg.textContent = '設定必須是 JSON 物件（{ … }）';
				msg.hidden = false;
				return null;
			}
			return v;
		};
		append(card, [ta, msg, el('div', { class: 'tbl-actions' }, [
			el('button', {
				type: 'button', class: 'btn', text: '檢查格式並套用到表單', onclick: function () {
					var v = parse();
					if (!v) return;
					S.work = v;
					S.errors = {};
					S.rawDirty = false;
					msg.className = 'msg ok';
					msg.textContent = '格式正確，已套用到表單（還沒有儲存）。';
					msg.hidden = false;
					renderGroupNav();
					updateSaveBar();
				}
			}),
			el('button', {
				type: 'button', class: 'btn primary', id: 'raw-save', text: '儲存原始 JSON', onclick: function () {
					var v = parse();
					if (!v) return;
					S.work = v;
					S.errors = {};
					S.rawDirty = false;
					saveForm();
				}
			})
		])]);
		box.appendChild(card);
		var dcard = el('details', { class: 'card section' }, [el('summary', { text: '完整預設值（並行數依這台的 CPU 核心數換算，唯讀）' }),
			el('pre', { class: 'out', text: JSON.stringify(S.cfg.defaults, null, 2) })]);
		box.appendChild(dcard);
	}

	function updateSaveBar(msg, kind) {
		var m = $('save-msg');
		var nErr = Object.keys(allErrors()).length;
		if (msg) { m.textContent = msg; m.className = 'savebar-msg ' + (kind || ''); }
		else if (nErr) { m.textContent = '有 ' + nErr + ' 個欄位格式不正確'; m.className = 'savebar-msg err'; }
		else if (isDirty()) {
			var n = countChanges();
			m.textContent = n ? '有 ' + n + ' 項未儲存的變更' : '有未儲存的變更';
			m.className = 'savebar-msg';
		} else { m.textContent = '沒有未儲存的變更'; m.className = 'savebar-msg'; }
		$('btn-save').disabled = S.saving || !!nErr || !isDirty();
		$('btn-discard').disabled = S.saving || (!isDirty() && !nErr);
	}
	function countChanges() {
		var a = prune(S.work, S.cfg.defaults), b = S.orig, n = 0;
		(function walk(x, y) {
			var ks = {};
			Object.keys(x || {}).concat(Object.keys(y || {})).forEach(function (k) { ks[k] = 1; });
			Object.keys(ks).forEach(function (k) {
				var p = x ? x[k] : undefined, q = y ? y[k] : undefined;
				if (isObj(p) && isObj(q)) walk(p, q);
				else if (isObj(p) && q === undefined) walk(p, {});
				else if (isObj(q) && p === undefined) walk({}, q);
				else if (!deepEqual(p, q)) n++;
			});
		})(a, b);
		return n;
	}

	// ---------------------------------------------------------------- 儲存
	function saveForm() {
		if (S.saving) return;
		var rawTa = $('raw-json');
		if (S.rawDirty && rawTa) {
			// 在原始 JSON 編輯後直接按下方的「儲存並套用」：用編輯框的內容
			var v;
			try { v = JSON.parse(rawTa.value); } catch (e) { updateSaveBar('原始 JSON 格式錯誤：' + e.message, 'err'); return; }
			if (!isObj(v)) { updateSaveBar('設定必須是 JSON 物件（{ … }）', 'err'); return; }
			S.work = v;
			S.errors = {};
			S.rawDirty = false;
		}
		var nErr = Object.keys(allErrors()).length;
		if (nErr) { updateSaveBar('請先修正格式不正確的欄位', 'err'); return; }
		var body = prune(S.work, S.cfg.defaults);
		var defs = S.cfg.defaults;
		var oldPort = getPath(S.cfg.effective, 'admin.port'), newPort = getPath(body, 'admin.port');
		if (newPort === undefined) newPort = getPath(defs, 'admin.port');
		var adminOff = getPath(body, 'admin.enabled') === false;
		S.saving = true;
		updateSaveBar('儲存中…', 'busy');
		api('/api/config', { method: 'PUT', body: JSON.stringify(body, null, 2) + '\n' }).then(function (r) {
			if (r.status === 401) { S.saving = false; return; }
			if (!r.ok) {
				S.saving = false;
				if (r.status === 404) { S.cfgError = 'uci'; renderSettings(); return; }
				updateSaveBar('儲存失敗：' + errText(r), 'err');
				toast('儲存失敗：' + errText(r), true);
				return;
			}
			if (adminOff || (newPort && String(newPort) !== String(location.port || oldPort))) {
				S.saving = false;
				var url = 'http://' + location.hostname + ':' + newPort + '/';
				updateSaveBar(adminOff ? '已儲存。設定頁已關閉（admin.enabled = false），之後要改設定請直接編輯設定檔。'
					: '已儲存。設定頁改到新的埠號：' + url + '（舊網址不能再用）', 'ok');
				S.orig = body;
				S.cfg.user = clone(body);
				return;
			}
			updateSaveBar('已儲存，服務重新啟動中…', 'busy');
			waitRestart().then(function (back) {
				S.saving = false;
				if (!back) {
					updateSaveBar('服務沒有在 30 秒內回來。新設定可能有問題（例如埠號被占用），請看執行視窗或日誌檔。設定已經寫入：' + (S.cfg.file || ''), 'err');
					return;
				}
				api('/api/session', { noAuthRedirect: true }).then(function (s) {
					if (s.ok && s.data) S.session = s.data;
					if (S.session.auth && !S.session.loggedIn) { showLogin('設定已套用，請重新登入。'); return; }
					loadConfig().then(function () {
						renderSettings();
						updateSaveBar('已儲存並套用（' + fmtTime(Date.now(), 'timesec') + '）', 'ok');
						toast('設定已儲存並套用');
					});
				});
			});
		});
	}

	/** 存檔後伺服器會在程式內重新啟動（設定頁也會斷線約 1 秒）：先等它斷線，再等它回來 */
	function waitRestart() {
		var t0 = Date.now(), down = false;
		var poll = function () {
			if (Date.now() - t0 > 30000) return Promise.resolve(false);
			return fetch('/api/session', { cache: 'no-store', credentials: 'same-origin' }).then(function (r) {
				if (r.ok && (down || Date.now() - t0 > 3000)) return true;
				return sleep(300).then(poll);
			}, function () {
				down = true;
				return sleep(300).then(poll);
			});
		};
		return sleep(400).then(poll);
	}

	// ---------------------------------------------------------------- 工具分頁
	var toolsBuilt = false;
	var JOBS = { 'dns-benchmark': 'DNS 評測', 'cdn-ranges': 'CDN IP 範圍', 'cdn-scan': 'CDN 網段分類', 'cdn-pool': '台灣節點池', 'cdn-recheck': 'CDN 節點重新驗證', 'tw-ip': '台灣 IP 清單' };
	var QTYPES = ['A', 'AAAA', 'HTTPS', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'SRV'];

	function toolCard(id, title, desc, wide) {
		var out = el('pre', { class: 'out', hidden: true });
		var verdict = el('p', { class: 'verdict', hidden: true });
		var body = el('div', { class: 'ctl-row' });
		// 3.6.8：結果一鍵複製（給 AI 看：工具名稱、版本、時間、結果、詳細內容）
		var copy = el('button', { type: 'button', class: 'btn small copy-out', text: '複製結果（給 AI）', hidden: true, onclick: function () {
			var t = ['黑潮 DNS ' + title + '（版本 ' + (S.session && S.session.version || UI_VERSION) + '，' + fmtTime(Date.now(), 'sec') + '）', '結果：' + verdict.textContent];
			if (!out.hidden) t.push('詳細：', out.textContent);
			copyText(t.join('\n'), '結果');
		} });
		var card = el('div', { class: 'card tool' + (wide ? ' wide' : ''), id: 'tool-' + id }, [el('h3', { text: title }), desc ? el('p', { text: desc }) : null, body, verdict, out, copy]);
		card.show = function (text, kind, data) {
			verdict.textContent = text || '';
			verdict.className = 'verdict ' + (kind || '');
			verdict.hidden = !text;
			out.hidden = data === undefined;
			if (data !== undefined) out.textContent = pretty(data);
			copy.hidden = !text || /中…$/.test(text);
		};
		card.body = body;
		return card;
	}
	/** 按鈕：執行時停用，結果交給 done(r) */
	function actBtn(text, cls, fn) {
		var b = el('button', { type: 'button', class: 'btn ' + (cls || ''), text: text });
		b.addEventListener('click', function () {
			if (b.disabled) return;
			b.disabled = true;
			Promise.resolve(fn()).then(function () { b.disabled = false; }, function () { b.disabled = false; });
		});
		return b;
	}
	/** 好友邀請碼（社群）：邀請碼只出現在這裡，其他 API 都沒有 */
	function communityInvite() {
		var mine = el('div', { id: 'invite-mine' }, el('p', { class: 'muted', text: '讀取中…' }));
		var off = function (box) {
			box.appendChild(el('p', { class: 'msg info', text: '社群模式沒有啟用：在下方「設定」打開「啟用社群模式」並儲存後才有邀請碼。' }));
		};
		var drawMine = function (r) {
			clear(mine);
			if (r.status === 404) { off(mine); return; }
			if (!r.ok) { mine.appendChild(el('p', { class: 'msg err', text: '讀取失敗：' + errText(r) })); return; }
			var d = r.data || {};
			if (!d.ok) { mine.appendChild(el('p', { class: 'msg warn', text: d.reason || '無法產生邀請碼' })); return; }
			if (!d.ready) {
				mine.appendChild(el('p', { class: 'msg warn', id: 'invite-notready', text: '社群模式還沒就緒（' + [].concat(d.problems || []).join('；') + '）：好友暫時無法用這個邀請碼加你。' }));
			}
			mine.appendChild(el('h4', { text: '我的邀請碼' }));
			mine.appendChild(el('div', { class: 'invite-row' }, [
				d.qr ? el('div', { class: 'qr' }, el('img', { src: 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(d.qr), alt: '我的邀請碼 QR 碼', id: 'invite-qr' })) : null,
				el('div', { class: 'invite-text' }, [
					el('p', { class: 'mono invite-code', id: 'invite-code', text: d.code }),
					el('p', { class: 'muted', text: '建立於 ' + fmtTime(d.createdAt) + '　身分指紋 ' + (d.fingerprint || '-') }),
					el('div', { class: 'tbl-actions' }, [
						actBtn('複製邀請碼', 'small', function () { return copyText(d.code); }),
						actBtn('重新產生', 'small danger', function () {
							if (!window.confirm('重新產生後，舊的邀請碼立刻失效（已經加入的好友不受影響）。確定要重新產生嗎？')) return;
							return api('/api/community/invite/refresh', { method: 'POST' }).then(function (x) {
								drawMine(x);
								if (x.ok && x.data && x.data.ok) toast('已重新產生邀請碼，舊的已失效');
							});
						})
					]),
					el('p', { class: 'muted', text: '邀請碼等同好友密碼：只給想加的好友，可以重複使用；外流時按「重新產生」，舊的立刻失效。' })
				])
			]));
		};
		api('/api/community/invite').then(drawMine);

		var input = el('input', { type: 'text', id: 'invite-input', placeholder: 'KRS1.…', 'aria-label': '好友的邀請碼', spellcheck: 'false', autocomplete: 'off' });
		var result = el('div', { id: 'invite-result', 'aria-live': 'polite' });
		var join = function () {
			var code = input.value.replace(/\s+/g, '');
			clear(result);
			if (!code) { result.appendChild(el('p', { class: 'msg warn', id: 'invite-verdict', text: '請先貼上好友的邀請碼' })); return; }
			result.appendChild(el('p', { class: 'muted', text: '驗證中…（會回連對方確認身分，最多約 30 秒）' }));
			return api('/api/community/invite/use', { method: 'POST', body: { code: code } }).then(function (r) {
				clear(result);
				if (r.status === 404) { off(result); return; }
				if (!r.ok) { result.appendChild(el('p', { class: 'msg err', id: 'invite-verdict', text: '失敗：' + errText(r) })); return; }
				var d = r.data || {};
				result.appendChild(el('ol', { class: 'invite-steps' }, [].concat(d.steps || []).map(function (s) {
					return el('li', {}, [badge(s.ok ? '完成' : '失敗', s.ok ? 'ok' : 'err'), ' ', s.text]);
				})));
				if ((d.problems || []).length) result.appendChild(el('ul', { class: 'invite-problems' }, d.problems.map(function (p) { return el('li', { text: p }); })));
				var kind = d.ok ? (d.stage === 'accepted' ? 'ok' : 'info') : 'err';
				var text = d.ok ? (d.stage === 'accepted' ? '已成為好友：' + d.domain : '已送出請求，等待 ' + d.domain + ' 審核') : (d.reason || '加好友失敗');
				result.appendChild(el('p', { class: 'msg ' + kind, id: 'invite-verdict', text: text }));
				if (d.ok) input.value = '';
			});
		};
		input.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); join(); } });
		return el('div', { id: 'community-invite' }, [mine,
			el('h4', { text: '貼上好友的邀請碼' }),
			el('div', { class: 'tbl-actions invite-join' }, [input, actBtn('加好友', 'primary', join)]),
			result]);
	}

	function typeSelect() {
		var s = el('select', { 'aria-label': '查詢類型' });
		QTYPES.forEach(function (t) { s.appendChild(el('option', { value: t, text: t })); });
		return s;
	}
	function nameInput(ph, label) { return el('input', { type: 'text', placeholder: ph, 'aria-label': label, spellcheck: 'false', autocomplete: 'off' }); }

	function renderTools() {
		if (toolsBuilt) { refreshJobs(); refreshAcme(); refreshDdns(); return; }
		toolsBuilt = true;
		var box = clear($('tools'));

		// 清除快取
		var cache = toolCard('cache', '清除快取', '清掉所有 DNS 快取，下一次查詢重新問上游。');
		cache.body.appendChild(actBtn('清除快取', 'primary', function () {
			return api('/api/cache/flush', { method: 'POST' }).then(function (r) {
				r.ok ? cache.show('快取已清除', 'ok', r.data) : cache.show('失敗：' + errText(r), 'err');
			});
		}));
		box.appendChild(cache);

		// 立即儲存學習資料（Windows 沒有 SIGUSR1：這個按鈕或 kuroshio notify save）
		var pc = toolCard('persist', '立即儲存學習資料', '更新韌體或要斷電前先按一下，學到的資料會馬上寫進儲存空間');
		pc.body.appendChild(actBtn('立即儲存學習資料', 'primary', function () {
			pc.show('儲存中…', '');
			return api('/api/persist/flush', { method: 'POST' }).then(function (r) {
				if (!r.ok) return pc.show('失敗：' + errText(r), 'err');
				var x = r.data || {}, at = fmtTime(x.at, 'sec');
				pc.show(x.files ? '已儲存學習資料（' + at + '）：寫了 ' + fmtNum(x.files) + ' 份快照，共 ' + fmtBytes(x.bytes)
					: '已儲存學習資料（' + at + '）：沒有新的變動，不需要寫入', 'ok');
			});
		}));
		box.appendChild(pc);

		// 規則檢查
		var fc = toolCard('filter', '過濾規則檢查', '看一個網域會不會被擋、是哪一條規則、會回什麼。填裝置時看那一台的結果（$client、$ctag 規則）。');
		var fn = nameInput('ads.example.com', '要檢查的網域'), ft = typeSelect();
		var fd = nameInput('裝置（選填：IP 或名稱）', '用哪一台裝置問');
		var doCheck = function () {
			var n = fn.value.trim();
			if (!n) { fc.show('請輸入網域', 'warn'); return; }
			var ask = { name: n, type: ft.value };
			if (fd.value.trim()) ask.client = fd.value.trim();
			return api('/api/filter/check?' + qs(ask)).then(function (r) {
				if (!r.ok) return fc.show('失敗：' + errText(r), 'err');
				var x = r.data || {};
				var v = x.enabled === false ? '過濾沒有啟用' : x.action === 'block' ? '會被封鎖' : x.action === 'allow' ? '白名單放行' : x.action === 'rewrite' ? '會被改寫' : '沒有命中任何規則';
				var tier = x.tier ? '（' + (x.tier === 'custom' ? '自訂規則' : '訂閱清單') + '）' : '';
				var who = x.client ? '（裝置：' + (x.client.name ? x.client.name + ' ' : '') + x.client.ip + '）' : x.deviceRules ? '（有只套用在某些裝置的規則，這裡沒有算進去；要看某一台的結果請填裝置）' : '';
				fc.show(v + (x.answer ? '，回「' + x.answer + '」' : '') + (x.rule ? ' — ' + x.rule : '') + tier + who, x.action === 'block' ? 'err' : x.action === 'allow' ? 'ok' : x.action === 'rewrite' ? 'warn' : '', x);
			});
		};
		[fn, fd].forEach(function (i) { i.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') doCheck(); }); });
		append(fc.body, [fn, ft, fd, actBtn('檢查', 'primary', doCheck), actBtn('立即更新清單', '', function () {
			fc.show('下載訂閱清單中…', '');
			// API 2：背景執行，開始後每 2 秒看一次狀態，等到這一次（runId）結束（最多 5 分鐘）
			var shown = function (x) {
				fc.show('已重新下載訂閱清單' + (x && x.changed != null ? '（' + (x.changed ? '有更新' : '沒有變化') + '）' : ''), 'ok', x);
			};
			return api('/api/filter/update', { method: 'POST' }).then(function (r) {
				if (!r.ok) return fc.show('失敗：' + errText(r), 'err');
				if (!r.data || r.data.runId == null) return shown(r.data);
				var id = r.data.runId, deadline = Date.now() + 300000;
				var poll = function () {
					return new Promise(function (done) { setTimeout(done, 2000); }).then(function () {
						return api('/api/status');
					}).then(function (st) {
						var u = st.ok && st.data && st.data.filter && st.data.filter.update;
						if (u && u.runId >= id && u.state === 'idle')
							return u.error ? fc.show('失敗：' + u.error, 'err') : shown(u);
						if (Date.now() > deadline) return fc.show('更新還在背景進行，稍後再到狀態看結果', 'warn');
						return poll();
					});
				};
				return poll();
			});
		})]);
		box.appendChild(fc);

		// 追蹤
		var tc = toolCard('trace', '追蹤網域', '完整追蹤一個網域：過濾、每個上游的回答、IP 測速、快取、CDN。');
		var tn = nameInput('www.example.com', '要追蹤的網域'), tt = typeSelect();
		var doTrace = function () {
			var n = tn.value.trim();
			if (!n) { tc.show('請輸入網域', 'warn'); return; }
			tc.show('追蹤中…', '');
			return api('/api/trace?' + qs({ name: n, type: tt.value })).then(function (r) {
				if (!r.ok) return tc.show('失敗：' + errText(r), 'err');
				var ups = (r.data && r.data.upstreams) || [];
				var good = ups.filter(function (u) { return !u.error; });
				var fastest = good[0];
				var rw = r.data && r.data.rewrite;
				tc.show((rw ? '有自訂網域對應：區網的裝置拿到 ' + [].concat(rw.cname || rw.answers || []).join('、') + '；下面是沒有對應時的結果。' : '') + good.length + ' / ' + ups.length + ' 個上游有回應' + (fastest ? '，最快 ' + fastest.ms + ' ms（' + fastest.id + '）' : ''), good.length ? 'ok' : 'warn', r.data);
			});
		};
		tn.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') doTrace(); });
		// 為什麼沒換到台灣（3.5.0）：只讀，說明這個網域換或不換台灣節點、原因與驗證結果
		var doExplain = function () {
			var n = tn.value.trim();
			if (!n) { tc.show('請輸入網域', 'warn'); return; }
			return api('/api/cdn/explain?' + qs({ name: n })).then(function (r) {
				if (!r.ok) return tc.show('失敗：' + errText(r), 'err');
				tc.show((r.data && r.data.text) || '-', 'ok', r.data);
			});
		};
		append(tc.body, [tn, tt, actBtn('追蹤', 'primary', doTrace), actBtn('為什麼沒換到台灣', '', doExplain)]);
		box.appendChild(tc);

		// 排程工作
		var jc = toolCard('jobs', '排程工作', '到時間會在背景自動執行；也可以現在就跑一次。', true);
		jc.table = el('tbody');
		jc.body.appendChild(el('div', { class: 'table-wrap' }, el('table', {}, [el('thead', {}, el('tr', {}, ['工作', '排程', '下次', '上次結束', '結果', ''].map(function (h) { return el('th', { text: h }); }))), jc.table])));
		jc.body.classList.add('block');
		box.appendChild(jc);

		// 憑證
		var ac = toolCard('acme', '憑證（ACME）', '用 DNS 驗證（DDNS 的業者，或「設定 → 憑證」另外選的）向 Let’s Encrypt 申請或續期。申請約需 1～3 分鐘。');
		var force = el('input', { type: 'checkbox' });
		append(ac.body, [actBtn('立即申請', 'primary', function () {
			ac.show('啟動中…', '');
			return api('/api/acme/issue' + (force.checked ? '?force=1' : ''), { method: 'POST' }).then(function (r) {
				if (!r.ok) return ac.show('失敗：' + errText(r), 'err');
				return sleep(1500).then(function () { return pollAcme(ac, Date.now()); });
			});
		}), el('label', { class: 'chk' }, [force, el('span', { text: '還沒到期也重新申請' })])]);
		box.appendChild(ac);

		// DDNS
		var dc = toolCard('ddns', 'DDNS', '公網 IP 變了就更新 DNS 業者（Cloudflare、deSEC、DuckDNS）的記錄。');
		dc.body.appendChild(actBtn('立即更新', 'primary', function () {
			dc.show('更新中…', '');
			return api('/api/ddns/update', { method: 'POST' }).then(function (r) {
				if (!r.ok) return dc.show('失敗：' + errText(r), 'err');
				var st = r.data || {};
				var lines = (st.records || []).map(function (x) { return x.name + ' ' + x.type + ' ' + (x.ip || '') + '：' + (x.ok ? x.action : x.error); });
				dc.show(st.error ? '有錯誤：' + st.error : 'DDNS 已更新', st.error ? 'warn' : 'ok', lines.length ? lines.join('\n') + '\n\n' + pretty(st) : st);
			});
		}));
		box.appendChild(dc);

		// 查看資料
		var vc = toolCard('view', '查看資料', '讀取管理 API 的原始資料（唯讀）。功能沒有啟用時會顯示原因。', true);
		var sel = el('select', { 'aria-label': '資料' });
		[['/api/upstreams', '上游'], ['/api/routing', '今天的 CDN 路由統計'], ['/api/cdn/status', 'CDN 台灣節點狀態'], ['/api/cdn/pools', '台灣節點池'],
			['/api/cdn/summary', 'CDN 網域摘要'], ['/api/cdn/domains?limit=100', 'CDN 網域資料庫（前 100 筆）'], ['/api/community/status', '社群：我的狀態'],
			['/api/community/peers', '社群：好友'], ['/api/community/events', '社群：紀錄'], ['/api/benchmark', '每日評測結果'], ['/api/sysinfo', '硬體資訊']]
			.forEach(function (o) { sel.appendChild(el('option', { value: o[0], text: o[1] })); });
		append(vc.body, [sel, actBtn('讀取', 'primary', function () {
			return api(sel.value).then(function (r) {
				r.ok ? vc.show(sel.options[sel.selectedIndex].text, '', r.data == null ? '（沒有資料）' : r.data) : vc.show(errText(r), 'warn');
			});
		})]);
		box.appendChild(vc);

		box.appendChild(backupCard());

		refreshJobs();
		refreshAcme();
		refreshDdns();
	}

	// ---------------------------------------------------------------- 備份與分享
	/** 匯入結果（/api/backup/last-import）→ 一類一行 */
	function importLines(r) {
		var words = [['added', '新增'], ['updated', '更新'], ['kept', '保留本機'], ['skipped', '略過']];
		return (r.items || []).map(function (i) {
			var parts = words.filter(function (w) { return i[w[0]] > 0; }).map(function (w) { return w[1] + ' ' + fmtNum(i[w[0]]); });
			return (i.label || i.file) + '：' + (parts.length ? parts.join('、') : '沒有變動') +
				(i.note ? '（' + i.note + '）' : '') + (i.error ? '【錯誤：' + i.error + '】' : '');
		});
	}
	function previewText(p) {
		return (p.kindLabel || '備份') + (p.core ? '，黑潮 DNS ' + p.core : '') + (p.exportedAt ? '，' + fmtTime(p.exportedAt) + ' 匯出' : '') +
			'：' + (p.files || []).map(function (f) { return f.label + ' ' + fmtNum(f.count) + ' ' + f.unit; }).join('、');
	}
	function backupCard() {
		var bc = toolCard('backup', '備份與分享', '換電腦、重灌，或把學到的資料分享給朋友。匯入是「合併」：本機比較新的資料會留著，不會被蓋掉。', true);
		bc.insertBefore(el('ul', { class: 'notes' }, [
			el('li', {}, [el('strong', { text: '完整備份' }), '：全部學習資料、自訂規則、社群身分與好友。含私鑰，請自己保管，不要給別人。']),
			el('li', {}, [el('strong', { text: '分享給朋友' }), '：CDN 網域驗證紀錄（只有網域名稱與驗證結果，不含查詢次數與時間）、台灣節點池（匯入的一方只當候選，本機驗證通過才使用）。上游評測與黑名單由每台機器自己判定，不放進分享檔。沒有身分、金鑰、統計與自訂規則。'])
		]), bc.body);
		var file = el('input', { type: 'file', accept: '.kuroshio', 'aria-label': '選擇要匯入的 .kuroshio 檔', id: 'backup-file' });
		// 兩個入口（3.5.3）：「匯入分享資料」只收分享檔，「還原完整備份」只收完整備份；檔案不能自己選擇完整還原
		var doImport = function (mode) {
			var f = file.files && file.files[0];
			if (!f) { bc.show('請先選擇 .kuroshio 檔', 'warn'); return; }
			if (mode === 'restore' && !window.confirm('還原完整備份會改到上游評測結果、汙染 DNS 黑名單、自訂過濾規則與社群身分（本機比較新的資料保留）。\n只還原你自己匯出的完整備份；別人給的檔案請用「匯入分享資料」。確定要還原嗎？')) return;
			bc.show('上傳中…', '');
			return f.arrayBuffer().then(function (buf) {
				return api('/api/backup/import?mode=' + mode, { method: 'POST', raw: buf });
			}).then(function (r) {
				if (r.status === 401) return;
				if (!r.ok) return bc.show('匯入失敗：' + errText(r), 'err');
				var pv = r.data && r.data.preview ? previewText(r.data.preview) : '';
				var rs = r.data && r.data.preview && r.data.preview.restore;
				if (rs && rs.text) pv += '\n' + rs.text;
				bc.show('檔案沒問題，服務重新啟動並合併中…', '', pv);
				return waitRestart().then(function (back) {
					if (!back) return bc.show('服務沒有在 30 秒內回來，請看日誌。', 'err', pv);
					return api('/api/backup/last-import').then(function (x) {
						var d = x.data || {};
						if (!x.ok || d.none) return bc.show('服務已重新啟動，但沒有讀到匯入結果：' + (x.ok ? '請看日誌' : errText(x)), 'warn');
						if (d.ok === false) return bc.show('匯入失敗：' + (d.error || '部分資料寫入失敗'), 'err', importLines(d).join('\n'));
						file.value = '';
						bc.show('匯入完成（' + (d.kindLabel || '') + '）', 'ok', pv + '\n\n' + importLines(d).join('\n'));
						toast('匯入完成');
					});
				});
			});
		};
		var imp = actBtn('匯入分享資料', '', function () { return doImport('share'); });
		imp.id = 'backup-import-share';
		var rst = actBtn('還原完整備份', '', function () { return doImport('restore'); });
		rst.id = 'backup-import-restore';
		append(bc.body, [
			el('a', { class: 'btn primary', id: 'backup-full', href: '/api/backup/export?kind=full', download: '', text: '下載完整備份' }),
			el('a', { class: 'btn', id: 'backup-share', href: '/api/backup/export?kind=share', download: '', text: '下載分享檔' }),
			el('span', { class: 'sep-v', 'aria-hidden': 'true' }),
			file, imp, rst
		]);
		api('/api/backup/last-import').then(function (x) {
			var d = x.ok && x.data;
			if (d && !d.none && d.importedAt) bc.show('上次匯入：' + fmtTime(d.importedAt) + (d.ok === false ? '（失敗）' : ''), d.ok === false ? 'warn' : '', importLines(d).join('\n') || undefined);
		});
		return bc;
	}

	function refreshJobs() {
		var jc = $('tool-jobs');
		if (!jc) return;
		return api('/api/jobs').then(function (r) {
			var tb = jc.table;
			if (!r.ok || !r.data) {
				tableRows(tb, [], 6);
				jc.show(r.ok ? '排程器沒有啟動' : '讀取失敗：' + errText(r), 'warn');
				return;
			}
			var j = r.data, cfg = j.config || {}, state = j.state || {}, next = j.nextRun || {}, detail = j.detail || {};
			var running = j.running && j.running.name;
			var queue = (j.queue || []).map(function (q) { return q.name || q; });
			tableRows(tb, Object.keys(cfg).map(function (n) {
				var c = cfg[n], s = state[n] || {};
				var b = el('button', { type: 'button', class: 'btn small', 'data-job': n, text: '立即執行' });
				if (running === n || queue.indexOf(n) >= 0) b.disabled = true;
				b.addEventListener('click', function () {
					b.disabled = true;
					api('/api/jobs/run?' + qs({ name: n }), { method: 'POST' }).then(function (x) {
						if (!x.ok) jc.show('失敗：' + errText(x), 'err');
						else if (x.data && x.data.ok === false) jc.show('沒有排入：' + (x.data.error || '原因不明') + '（相關功能沒有啟用時，例如 CDN 關閉，CDN 的工作不會執行）', 'warn', x.data);
						else jc.show('已排入背景執行：' + (JOBS[n] || n), 'ok', x.data);
						setTimeout(refreshJobs, 800);
					});
				});
				var sched = (c.monthDays ? '每月 ' + [].concat(c.monthDays).join('、') + ' 日' + (c.jitterDays ? '起（每台錯開）' : '') + ' ' : '') + [].concat(c.at || []).join(', ') + (c.weekdays ? '（' + [].concat(c.weekdays).map(function (w) { return '週' + ('日一二三四五六'.charAt(+w) || w); }).join('、') + '）' : '') + (c.enabled === false ? ' 已停用' : '');
				var waiting = (j.catchUpWaiting || []).indexOf(n) >= 0;
				var provided = (j.catchUpProvided || []).indexOf(n) >= 0;
				var res = running === n ? '執行中…' : queue.indexOf(n) >= 0 ? '排隊中' : provided ? '由上游黑潮提供，暫不補跑' : waiting ? '等補跑時段（' + j.catchUpWindow + '）' : s.lastCode === 0 ? '成功' : s.lastCode == null ? '-' : '失敗（' + s.lastCode + '）';
				// 有自己進度的工作（台灣 IP 清單）：顯示進度、暫停原因、上次結果
				if (detail[n] && detail[n].text) res = detail[n].text;
				return [JOBS[n] || n, sched, fmtTime(next[n]), fmtTime(s.lastEnd), res, b];
			}), 6);
		});
	}

	function acmeText(st) {
		if (!st || st.enabled === false) return ['內建 ACME 沒有啟用：到「設定 → 憑證」打開「自動申請憑證」並儲存。', 'warn'];
		var c = st.certInfo;
		if (st.running) return ['申請中…', ''];
		if (st.error) return ['上次申請失敗：' + st.error, 'err'];
		if (c) return [(c.san || c.subject) + '，到期 ' + c.validTo + '（剩 ' + c.daysLeft + ' 天）', c.daysLeft < 14 ? 'warn' : 'ok'];
		return ['還沒有憑證', 'warn'];
	}
	function refreshAcme() {
		var ac = $('tool-acme');
		if (!ac) return;
		return api('/api/acme').then(function (r) {
			if (!r.ok) return ac.show('讀取失敗：' + errText(r), 'err');
			var t = acmeText(r.data);
			ac.show(t[0], t[1], r.data);
		});
	}
	function pollAcme(ac, t0) {
		return api('/api/acme').then(function (r) {
			if (!r.ok) return ac.show('讀取失敗：' + errText(r), 'err');
			var t = acmeText(r.data);
			ac.show(t[0], t[1], r.data);
			if (r.data && r.data.running && Date.now() - t0 < 300000) return sleep(3000).then(function () { return pollAcme(ac, t0); });
		});
	}
	function refreshDdns() {
		var dc = $('tool-ddns');
		if (!dc) return;
		return api('/api/ddns').then(function (r) {
			if (!r.ok) return dc.show('讀取失敗：' + errText(r), 'err');
			var st = r.data || {};
			if (st.enabled === false) dc.show('DDNS 沒有啟用：到「設定 → DDNS」打開並儲存。', 'warn');
			else {
				var v = typeof core.ddnsView === 'function' ? core.ddnsView(st) : null, who = v && v.provider ? '（' + v.provider + '）' : '';
				dc.show(st.error ? '上次更新有錯誤' + who + '：' + st.error : '上次更新' + who + '：' + fmtTime(st.lastRun), st.error ? 'warn' : 'ok', st);
			}
		});
	}

	// ---------------------------------------------------------------- 日誌分頁
	var logLines = [], logBusy = false;
	function refreshLog() {
		if (logBusy) return;
		logBusy = true;
		api('/api/log?lines=' + encodeURIComponent($('log-lines').value)).then(function (r) {
			logBusy = false;
			if (r.status === 401) return;
			logLines = r.ok && r.data ? (r.data.lines || []) : ['讀取失敗：' + errText(r)];
			showLog();
		});
	}
	var QLOG_RESULT = { hit: '快取', miss: '上游', blocked: '擋掉', stale: '過期資料', rewrite: '自訂對應' };
	var QLOG_TYPE = { 1: 'A', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS' };
	var qlogBusy = false, qlogAgain = false, qlogLast = null, qlogMarks = [];
	/** 開查詢紀錄，帶篩選條件（儀表板的數字點下去；3.7.0） */
	function openQlog(f) { location.hash = '#log?' + core.qlogHash(f); }
	/** 網址帶了篩選條件：填進畫面，其他條件清掉，捲到查詢紀錄 */
	function qlogApplyHash() {
		var f = core.qlogFromHash && core.qlogFromHash(location.hash);
		if (!f) return;
		$('qlog-result').value = f.result;
		$('qlog-name').value = f.name;
		$('qlog-client').value = f.client;
		['qlog-since', 'qlog-until', 'qlog-mark'].forEach(function (id) { $(id).value = ''; });
		setTimeout(function () { $('qlog').scrollIntoView(); }, 0);
	}
	function p2(n) { return (n < 10 ? '0' : '') + n; }
	function toLocalInput(ms) {
		if (!ms) return '';
		var d = new Date(ms);
		return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + 'T' + p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds());
	}
	function fromLocalInput(v) { if (!v) return ''; var t = new Date(v).getTime(); return isNaN(t) ? '' : t; }
	function qlogMarkOf(id) { for (var i = 0; i < qlogMarks.length; i++) if (String(qlogMarks[i].id) === String(id)) return qlogMarks[i]; return null; }
	/** 畫面上的篩選條件 → API 參數與 qlogText 的說明 */
	function qlogQuery(limit) {
		var q = {
			limit: limit,
			name: $('qlog-name').value.trim(),
			client: $('qlog-client').value.trim(),
			result: $('qlog-result').value,
			since: fromLocalInput($('qlog-since').value),
			until: fromLocalInput($('qlog-until').value),
			id: $('qlog-mark').value
		};
		var m = qlogMarkOf(q.id);
		var opt = {
			version: S.session && S.session.version || UI_VERSION, now: Date.now(), tz: -new Date().getTimezoneOffset(),
			since: q.since || (m ? m.from : undefined), until: q.until || (m ? m.to : undefined),
			name: q.name, client: q.client, result: q.result,
			mark: m ? { at: m.at, note: m.note } : null,
			title: m ? '黑潮 DNS 查詢紀錄：「出問題了」標記（給 AI 除錯用）' : undefined
		};
		return { path: (q.id ? '/api/querylog/mark?' : '/api/querylog?') + qs(q), opt: opt };
	}
	function qlogAll(dl) {
		var x = qlogQuery(5000);
		api(x.path).then(function (r) {
			if (!r.ok) return toast('讀取失敗：' + errText(r), true);
			var text = core.qlogText(r.data, x.opt);
			if (dl) downloadText(text, 'kuroshio-querylog-' + stamp() + '.txt');
			else copyText(text, '查詢紀錄');
		});
	}
	function qlogStateText(d) {
		if (!d.enabled) return '沒有開啟（「出問題了」標記也只收得到之後的紀錄）';
		var t = d.permanent ? '一律保留 ' + d.keepMinutes + ' 分鐘' : '暫時開啟，到 ' + fmtTime(d.until) + ' 自動關閉';
		t += '：' + (d.size || 0) + ' 筆（最多 ' + (d.capacity || 0) + ' 筆';
		if (d.shrunk) t += '，記憶體不足暫時從 ' + d.configuredCapacity + ' 筆縮小';
		t += '）';
		if (d.oldest) t += '；實際可回看到 ' + fmtTime(d.oldest, 'sec');
		if (d.dropped) t += '；忙不過來丟掉 ' + d.dropped + ' 筆';
		return t;
	}
	function refreshQlog() {
		if (qlogBusy) { qlogAgain = true; return; }
		qlogBusy = true;
		var x = qlogQuery(200);
		Promise.all([api(x.path), api('/api/querylog/marks'), api('/api/debug/keys')]).then(function (rs) {
			qlogBusy = false;
			// 等的時候條件又改了：用新的條件再查一次
			if (qlogAgain) { qlogAgain = false; return refreshQlog(); }
			var r = rs[0];
			if (r.status === 401) return;
			renderMarks(rs[1]);
			renderDebugKeys(rs[2]);
			var body = $('qlog-body');
			body.textContent = '';
			if (!r.ok) { $('qlog-state').textContent = '讀取失敗：' + errText(r); return; }
			var d = r.data || {};
			qlogLast = { data: d, opt: x.opt };
			if (!$('qlog-mark').value) $('qlog-state').textContent = qlogStateText(d);
			$('qlog-on').hidden = !!d.permanent;
			$('qlog-off').hidden = !!d.permanent || !d.enabled;
			var n = (d.entries || []).length;
			$('qlog-count').textContent = n ? '顯示最新 ' + n + ' 筆' + (d.total > n ? '（符合 ' + d.total + ' 筆；複製全部最多 5,000 筆）' : '') : '沒有符合的紀錄';
			(d.entries || []).forEach(function (e) {
				var ans = [].concat(e.answers || []).join(' ');
				var more = (e.answerCount || 0) - (e.answers || []).length;
				if (more > 0) ans += ' +' + more;
				if (e.original) ans += '（原 ' + e.original + '）';
				if (e.cname) ans += ' CNAME';
				if (e.cdnCheck && core.qlogCheck) ans += '〔' + core.qlogCheck(e.cdnCheck) + '〕';
				body.appendChild(el('tr', {}, [
					fmtTime(e.at, 'sec'), e.count ? '×' + e.count : '', e.client + (e.device ? '（' + e.device + '）' : ''), e.name, QLOG_TYPE[e.type] || String(e.type),
					(QLOG_RESULT[e.result] || e.result) + (e.rcode ? '（rcode ' + e.rcode + '）' : ''), e.ms + ' ms', ans || '-', e.source || ''
				].map(function (v) { return el('td', { text: v }); })));
			});
		});
	}
	function renderMarks(r) {
		var box = $('mark-list'), sel = $('qlog-mark'), cur = sel.value;
		box.textContent = '';
		if (!r || !r.ok) { box.appendChild(el('p', { class: 'muted', text: '讀取標記失敗：' + (r ? errText(r) : '') })); return; }
		qlogMarks = r.data.marks || [];
		while (sel.options.length > 1) sel.remove(1);
		qlogMarks.forEach(function (m) {
			sel.appendChild(el('option', { value: String(m.id), text: fmtTime(m.at, 'sec') + (m.note ? '「' + m.note + '」' : '') }));
			box.appendChild(markCard(m));
		});
		sel.value = qlogMarkOf(cur) ? cur : '';
		if (!qlogMarks.length) box.appendChild(el('p', { class: 'muted', text: '目前沒有標記（最多 ' + r.data.max + ' 個，每個最多 ' + r.data.recordsMax + ' 筆）' }));
	}
	function markCard(m) {
		var num = function (v, min, max, label) { return el('input', { type: 'number', min: min, max: max, value: String(v), 'aria-label': label, class: 'num-sm' }); };
		var before = num(m.before, 0, 120, '前幾分鐘'), after = num(m.after, 0, 120, '後幾分鐘');
		var keep = num(Math.max(1, Math.round((m.expires - m.at) / 3600000)), 1, 168, '保留幾小時');
		var note = el('input', { type: 'search', maxlength: '100', value: m.note || '', 'aria-label': '附註' });
		var grab = function (dl) {
			api('/api/querylog/mark?' + qs({ id: m.id, limit: 5000 })).then(function (r) {
				if (!r.ok) return toast('讀取失敗：' + errText(r), true);
				var text = core.qlogText(r.data, { version: S.session && S.session.version || UI_VERSION, now: Date.now(), tz: -new Date().getTimezoneOffset(), since: m.from, until: m.to, mark: { at: m.at, note: m.note }, title: '黑潮 DNS 查詢紀錄：「出問題了」標記（給 AI 除錯用）' });
				if (dl) downloadText(text, 'kuroshio-mark-' + stamp() + '.txt'); else copyText(text, '標記的紀錄');
			});
		};
		var flags = [];
		if (m.active) flags.push('收集中');
		if (m.cutByCap) flags.push('筆數上限捨棄了兩端');
		if (m.cutByMemory) flags.push('因記憶體不足縮短');
		return el('div', { class: 'card mark' }, [
			el('p', {}, [el('strong', { text: fmtTime(m.at, 'sec') + (m.note ? '「' + m.note + '」' : '') }), flags.length ? ' （' + flags.join('、') + '）' : '']),
			el('p', { class: 'muted', text: '實際涵蓋 ' + fmtTime(m.from, 'sec') + '～' + fmtTime(m.to, 'sec') + '，' + m.size + ' 筆；' + fmtTime(m.expires) + ' 自動刪除' }),
			el('div', { class: 'log-ctl' }, [
				el('button', { type: 'button', class: 'btn small', text: '看紀錄', onclick: function () { $('qlog-mark').value = String(m.id); $('qlog-since').value = ''; $('qlog-until').value = ''; refreshQlog(); } }),
				el('button', { type: 'button', class: 'btn small', text: '複製（給 AI）', onclick: function () { grab(false); } }),
				el('button', { type: 'button', class: 'btn small', text: '下載 .txt', onclick: function () { grab(true); } }),
				el('button', { type: 'button', class: 'btn small danger', text: '刪除', onclick: function () {
					if (!window.confirm('刪除這個標記？鎖住的紀錄會一起清掉。')) return;
					api('/api/querylog/mark/delete?' + qs({ id: m.id }), { method: 'POST' }).then(function (r) { toast(r.ok ? '已刪除標記' : '刪除失敗：' + errText(r), !r.ok); refreshQlog(); });
				} })
			]),
			el('div', { class: 'log-ctl' }, ['前', before, '分鐘、後', after, '分鐘，保留', keep, '小時', note,
				el('button', { type: 'button', class: 'btn small', text: '儲存', onclick: function () {
					api('/api/querylog/mark/update?' + qs({ id: m.id, before: before.value, after: after.value, keep: keep.value, note: note.value }), { method: 'POST' }).then(function (r) {
						toast(r.ok ? '已更新：涵蓋 ' + fmtTime(r.data.from, 'sec') + '～' + fmtTime(r.data.to, 'sec') + '，' + r.data.size + ' 筆' : '更新失敗：' + errText(r), !r.ok);
						refreshQlog();
					});
				} })])
		]);
	}
	function addMark() {
		api('/api/querylog/mark/add?' + qs({ note: $('mark-note').value.trim() }), { method: 'POST' }).then(function (r) {
			if (!r.ok) return toast('標記失敗：' + errText(r), true);
			$('mark-note').value = '';
			toast(r.data.warning || '已標記：鎖住 ' + r.data.size + ' 筆，之後 ' + r.data.after + ' 分鐘的也會收進來');
			refreshQlog();
		});
	}
	function renderDebugKeys(r) {
		var body = $('dkey-body');
		body.textContent = '';
		if (!r || !r.ok) { body.appendChild(el('tr', {}, [el('td', { colspan: '6', text: '讀取失敗：' + (r ? errText(r) : '') })])); return; }
		var keys = r.data.keys || [];
		if (!keys.length) body.appendChild(el('tr', {}, [el('td', { colspan: '6', class: 'muted', text: '還沒有除錯網址' })]));
		keys.forEach(function (k) {
			body.appendChild(el('tr', {}, [
				el('td', { text: k.name || '（沒有名稱）' }),
				el('td', { text: k.act ? '可以操作' : '唯讀' }),
				el('td', { text: fmtTime(k.created) }),
				el('td', { text: k.expires ? fmtTime(k.expires) + (k.expired ? '（已過期）' : '') : '無期限' }),
				el('td', { text: k.lastUsed ? fmtTime(k.lastUsed, 'sec') + (k.lastIp ? '（' + k.lastIp + '）' : '') : '-' }),
				el('td', {}, [el('button', { type: 'button', class: 'btn small danger', text: '作廢', onclick: function () {
					if (!window.confirm('作廢「' + (k.name || k.id) + '」？用這組網址的裝置會立刻打不開。')) return;
					api('/api/debug/keys/revoke?' + qs({ id: k.id }), { method: 'POST' }).then(function (x) { toast(x.ok ? '已作廢' : '作廢失敗：' + errText(x), !x.ok); refreshQlog(); });
				} })])
			]));
		});
	}
	function addDebugKey() {
		var exp = $('dkey-exp').value, q = { name: $('dkey-name').value.trim(), act: $('dkey-act').checked ? 1 : 0 };
		if (exp === 'until') {
			q.until = fromLocalInput($('dkey-until').value);
			if (!q.until || q.until <= Date.now()) return toast('到期時間要填未來的時間', true);
		} else if (exp !== '0') q.days = exp;
		api('/api/debug/keys/add?' + qs(q), { method: 'POST' }).then(function (r) {
			if (!r.ok) return toast('新增失敗：' + errText(r), true);
			var d = r.data, box = $('dkey-new');
			box.textContent = '';
			var link = d.url || d.path;
			box.appendChild(el('p', {}, [el('strong', { text: '只會顯示這一次：' }), '請現在存到手機（加入書籤或掃 QR 碼）。']));
			box.appendChild(el('p', { class: 'mono', text: link }));
			if (!d.url) box.appendChild(el('p', { class: 'msg warn', text: '找不到這台的網域或 DoH 沒開：請在前面接上「https://你的網域:DoH 對外埠號」。' }));
			if (d.qr) box.appendChild(el('img', { src: 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(d.qr), alt: '除錯網址 QR 碼', width: '180', height: '180' }));
			box.appendChild(el('p', {}, [
				el('button', { type: 'button', class: 'btn small', text: '複製網址', onclick: function () { copyText(link); } }),
				' ',
				el('button', { type: 'button', class: 'btn small', text: '我存好了', onclick: function () { box.hidden = true; box.textContent = ''; } })
			]));
			box.hidden = false;
			$('dkey-name').value = '';
			refreshQlog();
		});
	}
	function showLog() {
		var pre = $('log-pre');
		var atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
		var kw = $('log-filter').value.trim().toLowerCase();
		var ls = kw ? logLines.filter(function (l) { return String(l).toLowerCase().indexOf(kw) >= 0; }) : logLines;
		pre.textContent = ls.length ? ls.join('\n') : (kw ? '沒有符合的紀錄' : '沒有紀錄');
		if (atBottom || !pre.dataset.seen) pre.scrollTop = pre.scrollHeight;
		pre.dataset.seen = '1';
	}
})();
