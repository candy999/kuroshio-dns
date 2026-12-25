/*!
 * 黑潮 DNS 除錯頁（3.6.8）：帶金鑰的除錯網址 /debug/<金鑰>/ 的畫面。授權：GPL-3.0-or-later
 * 只呼叫同一個網址底下的 api/…（伺服器端有白名單）；不遮任何東西（除錯用）。
 * 跟 data/ 底下其他 .js 一樣不能出現 Padavan httpd 的模板標記（見 tools/check-data-assets.js）。
 */
(function () {
	'use strict';
	var core = window.KuroshioUiCore || {};
	var S = { act: false, version: '', last: null, lastOpt: null, marks: [], check: '' };

	function $(id) { return document.getElementById(id); }
	function p2(n) { return (n < 10 ? '0' : '') + n; }
	function fmt(ms, mode) { return core.fmtTime ? core.fmtTime(ms, mode || 'sec') : new Date(ms).toLocaleString(); }
	function qs(o) {
		return Object.keys(o).filter(function (k) { return o[k] !== undefined && o[k] !== null && o[k] !== ''; })
			.map(function (k) { return encodeURIComponent(k) + '=' + encodeURIComponent(o[k]); }).join('&');
	}
	function api(path, q, post) {
		var s = q ? qs(q) : '';
		return fetch('api/' + path + (s ? '?' + s : ''), { method: post ? 'POST' : 'GET', cache: 'no-store', credentials: 'omit' })
			.then(function (r) {
				return r.json().then(function (j) { return { ok: r.ok, status: r.status, data: j }; },
					function () { return { ok: false, status: r.status, data: {} }; });
			}, function () { return { ok: false, status: 0, data: { error: '連不上黑潮' } }; });
	}
	function err(r) { return (r.data && r.data.error) || ('HTTP ' + r.status); }
	var toastTimer = 0;
	function toast(msg) {
		var t = $('toast');
		t.textContent = msg;
		t.style.display = 'block';
		clearTimeout(toastTimer);
		toastTimer = setTimeout(function () { t.style.display = 'none'; }, 2500);
	}
	function el(tag, attrs, kids) {
		var e = document.createElement(tag);
		Object.keys(attrs || {}).forEach(function (k) {
			if (k === 'text') e.textContent = attrs[k];
			else if (k === 'cls') e.className = attrs[k];
			else if (k === 'on') Object.keys(attrs.on).forEach(function (ev) { e.addEventListener(ev, attrs.on[ev]); });
			else e.setAttribute(k, attrs[k]);
		});
		[].concat(kids || []).forEach(function (c) { if (c !== null && c !== undefined) e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
		return e;
	}

	// ------------------------------------------------------------ 複製與下載（剪貼簿不能用時有備援）
	function copy(text) {
		var done = function () { toast('已複製（' + text.length + ' 字）'); };
		var box = function () {
			$('copytext').value = text;
			$('copybox').style.display = 'block';
			$('copytext').focus();
			$('copytext').select();
		};
		var fallback = function () {
			var ta = el('textarea', { readonly: '' });
			ta.value = text;
			ta.style.position = 'fixed';
			ta.style.top = '-1000px';
			document.body.appendChild(ta);
			ta.select();
			var ok = false;
			try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
			document.body.removeChild(ta);
			if (ok) done(); else box();
		};
		if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, fallback);
		else fallback();
	}
	function download(text, name) {
		var a = el('a', { download: name });
		a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
		document.body.appendChild(a);
		a.click();
		setTimeout(function () { URL.revokeObjectURL(a.href); document.body.removeChild(a); }, 1000);
	}
	function stamp() { var d = new Date(); return d.getFullYear() + p2(d.getMonth() + 1) + p2(d.getDate()) + '-' + p2(d.getHours()) + p2(d.getMinutes()); }

	// ------------------------------------------------------------ 查詢紀錄
	function toInput(ms) {
		if (!ms) return '';
		var d = new Date(ms);
		return d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + 'T' + p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds());
	}
	function fromInput(v) { if (!v) return undefined; var t = new Date(v).getTime(); return isNaN(t) ? undefined : t; }
	function filters() {
		return {
			name: $('ql-name').value.trim(),
			client: $('ql-client').value.trim(),
			result: $('ql-result').value,
			since: fromInput($('ql-since').value),
			until: fromInput($('ql-until').value)
		};
	}
	function markOf(id) { for (var i = 0; i < S.marks.length; i++) if (String(S.marks[i].id) === String(id)) return S.marks[i]; return null; }
	function textOpt(f, d) {
		var m = markOf($('ql-mark').value);
		return {
			version: S.version, now: Date.now(), tz: -new Date().getTimezoneOffset(),
			since: f.since || (m ? m.from : undefined), until: f.until || (m ? m.to : undefined),
			name: f.name, client: f.client, result: f.result,
			mark: m ? { at: m.at, note: m.note } : null,
			title: m ? '黑潮 DNS 查詢紀錄：「出問題了」標記（給 AI 除錯用）' : undefined,
			oldest: d && d.oldest
		};
	}
	function fetchLog(limit) {
		var f = filters(), id = $('ql-mark').value, q = { limit: limit };
		Object.keys(f).forEach(function (k) { q[k] = f[k]; });
		if (id) q.id = id;
		return api(id ? 'querylog/mark' : 'querylog', q).then(function (r) { r.filters = f; return r; });
	}
	var RESULT = { hit: '快取', miss: '上游', blocked: '擋掉', stale: '過期資料', rewrite: '自訂對應' };
	var QTYPE = { 1: 'A', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 64: 'SVCB', 65: 'HTTPS' };
	function entryItem(e) {
		var ans = [].concat(e.answers || []).join(' ');
		var more = (e.answerCount || 0) - (e.answers || []).length;
		if (more > 0) ans += ' +' + more;
		var cls = e.result === 'blocked' ? 'bad' : (e.rcode ? 'warn' : '');
		return el('div', { cls: 'item' }, [
			el('div', {}, [el('b', { text: e.name }), ' ', el('span', { cls: 'tag ' + cls, text: (RESULT[e.result] || e.result) + (e.rcode ? '・rcode ' + e.rcode : '') }), e.cdnCheck && core.qlogCheck ? el('span', { cls: 'tag' + (e.cdnCheck === 'failed' || e.cdnCheck === 'trial' ? ' warn' : ''), text: core.qlogCheck(e.cdnCheck) }) : (e.original ? el('span', { cls: 'tag', text: 'CDN 換過' }) : null)]),
			el('div', { cls: 'muted', text: fmt(e.at) + (e.count ? '（×' + e.count + ' 至 ' + fmt(e.last, 'timesec') + '）' : '') + '｜' + e.client + (e.device ? '（' + e.device + '）' : '') + '｜' + (QTYPE[e.type] || '類型 ' + e.type) + '｜' + e.ms + ' ms｜TTL ' + e.ttl }),
			el('div', { text: '答案：' + (ans || '-') + (e.original ? '（原 ' + e.original + '）' : '') + (e.cname ? ' CNAME' : '') }),
			e.source ? el('div', { cls: 'muted', text: '上游：' + e.source }) : null
		]);
	}
	function stateText(d) {
		if (!d) return '';
		var s = d.enabled ? (d.permanent ? '一律保留 ' + d.keepMinutes + ' 分鐘' : '暫時開啟，到 ' + fmt(d.until, 'time') + ' 自動關閉') : '沒有開啟（標記也只收得到之後的）';
		if (d.enabled) s += '｜' + d.size + ' 筆（上限 ' + d.capacity + '）';
		if (d.oldest) s += '｜可回看到 ' + fmt(d.oldest);
		if (d.shrunk) s += '｜記憶體不足，已自動縮短';
		return s;
	}
	function loadLog() {
		$('ql-go').disabled = true;
		return fetchLog(200).then(function (r) {
			$('ql-go').disabled = false;
			var list = $('ql-list');
			list.textContent = '';
			if (!r.ok) { $('ql-count').textContent = '讀取失敗：' + err(r); return; }
			var d = r.data || {};
			S.last = d;
			S.lastOpt = textOpt(r.filters, d);
			if (!$('ql-mark').value) {
				$('ql-state').textContent = stateText(d);
				$('ql-on').hidden = !(S.act && !d.enabled);
			}
			var n = (d.entries || []).length;
			$('ql-count').textContent = n ? '顯示最新 ' + n + ' 筆' + (d.total > n ? '（符合 ' + d.total + ' 筆；複製「全部」最多 5,000 筆）' : '') : '沒有符合的紀錄';
			(d.entries || []).forEach(function (e) { list.appendChild(entryItem(e)); });
		});
	}
	function copyAll(dl) {
		return fetchLog(5000).then(function (r) {
			if (!r.ok) return toast('讀取失敗：' + err(r));
			var text = core.qlogText(r.data, textOpt(r.filters, r.data));
			if (dl) download(text, 'kuroshio-querylog-' + stamp() + '.txt'); else copy(text);
		});
	}

	// ------------------------------------------------------------ 標記
	function loadMarks() {
		return api('querylog/marks').then(function (r) {
			var box = $('marks'), sel = $('ql-mark'), cur = sel.value;
			box.textContent = '';
			if (!r.ok) { box.appendChild(el('p', { cls: 'muted', text: '讀取標記失敗：' + err(r) })); return; }
			S.marks = r.data.marks || [];
			while (sel.options.length > 1) sel.remove(1);
			S.marks.forEach(function (m) {
				sel.appendChild(el('option', { value: String(m.id), text: '標記 ' + fmt(m.at) + (m.note ? '「' + m.note + '」' : '') }));
				box.appendChild(markItem(m));
			});
			sel.value = markOf(cur) ? cur : '';
			if (!S.marks.length) box.appendChild(el('p', { cls: 'muted', text: '目前沒有標記（最多 ' + r.data.max + ' 個）' }));
		});
	}
	function markItem(m) {
		var before = el('input', { type: 'number', min: '0', max: '120', value: String(m.before), 'aria-label': '前幾分鐘', style: 'width:5em' });
		var after = el('input', { type: 'number', min: '0', max: '120', value: String(m.after), 'aria-label': '後幾分鐘', style: 'width:5em' });
		var keep = el('input', { type: 'number', min: '1', max: '168', value: String(Math.round((m.expires - m.at) / 3600000)), 'aria-label': '保留幾小時', style: 'width:5em' });
		var note = el('input', { type: 'text', maxlength: '100', value: m.note || '', placeholder: '附註' });
		var view = function () { $('ql-mark').value = String(m.id); $('ql-since').value = ''; $('ql-until').value = ''; loadLog(); $('ql-list').scrollIntoView(); };
		var save = function () {
			api('querylog/mark/update', { id: m.id, before: before.value, after: after.value, keep: keep.value, note: note.value }, true).then(function (r) {
				toast(r.ok ? '已更新：涵蓋 ' + fmt(r.data.from, 'timesec') + '～' + fmt(r.data.to, 'timesec') + '，' + r.data.size + ' 筆' : '更新失敗：' + err(r));
				loadMarks();
			});
		};
		var del = function () {
			if (!window.confirm('刪除這個標記？鎖住的紀錄會一起清掉。')) return;
			api('querylog/mark/delete', { id: m.id }, true).then(function (r) { toast(r.ok ? '已刪除' : '刪除失敗：' + err(r)); loadMarks(); });
		};
		var grab = function (dl) {
			api('querylog/mark', { id: m.id, limit: 5000 }).then(function (r) {
				if (!r.ok) return toast('讀取失敗：' + err(r));
				var text = core.qlogText(r.data, { version: S.version, now: Date.now(), tz: -new Date().getTimezoneOffset(), since: m.from, until: m.to, mark: { at: m.at, note: m.note }, title: '黑潮 DNS 查詢紀錄：「出問題了」標記（給 AI 除錯用）' });
				if (dl) download(text, 'kuroshio-mark-' + stamp() + '.txt'); else copy(text);
			});
		};
		var flags = [];
		if (m.active) flags.push(el('span', { cls: 'tag ok', text: '收集中' }));
		if (m.cutByCap) flags.push(el('span', { cls: 'tag warn', text: '筆數上限捨棄了兩端' }));
		if (m.cutByMemory) flags.push(el('span', { cls: 'tag warn', text: '因記憶體不足縮短' }));
		return el('div', { cls: 'item' }, [
			el('div', {}, [el('b', { text: fmt(m.at) + (m.note ? '「' + m.note + '」' : '') }), ' '].concat(flags)),
			el('div', { cls: 'muted', text: '實際涵蓋 ' + fmt(m.from, 'timesec') + '～' + fmt(m.to, 'timesec') + '｜' + m.size + ' 筆｜' + fmt(m.expires) + ' 刪除' }),
			el('div', { cls: 'row' }, [
				el('button', { type: 'button', text: '看紀錄', on: { click: view } }),
				el('button', { type: 'button', text: '複製', on: { click: function () { grab(false); } } }),
				el('button', { type: 'button', text: '下載', on: { click: function () { grab(true); } } }),
				el('button', { type: 'button', text: '刪除', on: { click: del } })
			]),
			el('div', { cls: 'row' }, [el('span', { cls: 'muted', text: '前' }), before, el('span', { cls: 'muted', text: '後' }), after, el('span', { cls: 'muted', text: '分鐘，保留' }), keep, el('span', { cls: 'muted', text: '小時' })]),
			el('div', { cls: 'row' }, [note, el('button', { type: 'button', text: '儲存', on: { click: save } })])
		]);
	}
	function addMark() {
		$('mark-add').disabled = true;
		api('querylog/mark/add', { note: $('mark-note').value.trim() }, true).then(function (r) {
			$('mark-add').disabled = false;
			if (!r.ok) return toast('標記失敗：' + err(r));
			$('mark-note').value = '';
			toast(r.data.warning || ('已標記：鎖住 ' + r.data.size + ' 筆，之後 ' + r.data.after + ' 分鐘的也會收進來'));
			loadMarks();
		});
	}

	// ------------------------------------------------------------ 網域檢查
	function checkName() {
		var n = $('ck-name').value.trim().replace(/\.$/, '').toLowerCase();
		if (!n) return;
		var now = Date.now();
		var out = $('ck-out');
		out.hidden = false;
		out.textContent = '檢查中…';
		Promise.all([
			api('filter/check', { name: n }),
			api('cdn/explain', { name: n }),
			api('filter/allow-temp'),
			api('querylog', { name: n, since: now - 3600000, limit: 50 })
		]).then(function (rs) {
			var L = ['黑潮 DNS 網域檢查（給 AI 除錯用）：' + n, '版本：' + S.version + '｜時間：' + fmt(now), ''];
			var f = rs[0].data || {};
			L.push('過濾：' + (!rs[0].ok ? '讀取失敗（' + err(rs[0]) + '）' : f.action === 'block' ? '擋掉（分類 ' + f.cat + '，規則 ' + f.rule + '）' : f.action === 'allow' ? '白名單放行（' + f.rule + '）' : f.action === 'rewrite' ? '自訂規則改寫（回「' + f.answer + '」，規則 ' + f.rule + '）' : f.enabled === false ? '過濾沒有開' : '沒有擋') + (f.deviceRules ? '；另外有只套用在某些裝置的規則，這裡沒有算進去' : ''));
			var allow = ((rs[2].data || {}).allow || []).filter(function (a) { return n === a.name || n.slice(-a.name.length - 1) === '.' + a.name; });
			L.push('暫時放行：' + (allow.length ? '到 ' + fmt(allow[0].until) + '（' + allow[0].name + '）' : '沒有'));
			var c = rs[1].data || {};
			L.push('CDN：' + (rs[1].ok ? (c.text || c.decision || '-') : '讀取失敗（' + err(rs[1]) + '）'));
			if (rs[1].ok) L.push('CDN 詳細（JSON）：' + JSON.stringify(c));
			L.push('');
			L.push(rs[3].ok ? core.qlogText(rs[3].data, { version: S.version, now: now, tz: -new Date().getTimezoneOffset(), since: now - 3600000, name: n, title: '最近 60 分鐘這個網域的查詢' }) : '查詢紀錄讀取失敗：' + err(rs[3]));
			S.check = L.join('\n');
			out.textContent = S.check;
			$('ck-acts').hidden = !S.act;
		});
	}
	function act(path, q, okMsg) {
		api(path, q, true).then(function (r) { toast(r.ok ? okMsg : '失敗：' + err(r)); if (r.ok) checkName(); });
	}

	// ------------------------------------------------------------ 狀態與日誌
	function copyJson(path, q, title) {
		api(path, q).then(function (r) {
			if (!r.ok) return toast('讀取失敗：' + err(r));
			copy(title + '（版本 ' + S.version + '，' + fmt(Date.now()) + '）\n' + JSON.stringify(r.data, null, 1));
		});
	}

	// ------------------------------------------------------------ 開始
	function quick(min) {
		$('ql-mark').value = '';
		$('ql-since').value = min ? toInput(Date.now() - min * 60000) : '';
		$('ql-until').value = '';
		loadLog();
	}
	function bind() {
		$('mark-add').addEventListener('click', addMark);
		$('ql-go').addEventListener('click', loadLog);
		$('ql-copy').addEventListener('click', function () {
			if (!S.last) return toast('先按「查詢」');
			copy(core.qlogText(S.last, S.lastOpt));
		});
		$('ql-copy-all').addEventListener('click', function () { copyAll(false); });
		$('ql-dl').addEventListener('click', function () { copyAll(true); });
		$('ql-on').addEventListener('click', function () {
			api('querylog/enable', { minutes: 60 }, true).then(function (r) { toast(r.ok ? '已開啟 60 分鐘' : '失敗：' + err(r)); loadLog(); });
		});
		$('ql-mark').addEventListener('change', loadLog);
		[].forEach.call(document.querySelectorAll('[data-min]'), function (b) {
			b.addEventListener('click', function () { quick(+b.getAttribute('data-min')); });
		});
		['ql-name', 'ql-client'].forEach(function (id) {
			$(id).addEventListener('keydown', function (e) { if (e.key === 'Enter') loadLog(); });
		});
		$('ck-go').addEventListener('click', checkName);
		$('ck-name').addEventListener('keydown', function (e) { if (e.key === 'Enter') checkName(); });
		$('ck-copy').addEventListener('click', function () { if (S.check) copy(S.check); else toast('先按「檢查」'); });
		var name = function () { return $('ck-name').value.trim(); };
		$('ck-flush').addEventListener('click', function () { act('cache/flush', { name: name() }, '已清掉快取'); });
		$('ck-never').addEventListener('click', function () { act('cdn/policy', { name: name(), policy: 'never' }, '這個網域不再換節點'); });
		$('ck-auto').addEventListener('click', function () { act('cdn/policy', { name: name(), policy: 'auto' }, '恢復自動'); });
		$('ck-allow').addEventListener('click', function () { act('filter/allow-temp', { name: name(), minutes: 30 }, '暫時放行 30 分鐘（到期自動恢復過濾）'); });
		$('ck-unallow').addEventListener('click', function () { act('filter/allow-temp', { name: name(), minutes: 0 }, '已取消暫時放行'); });
		$('st-copy').addEventListener('click', function () { copyJson('status', null, '黑潮 DNS 狀態'); });
		$('up-copy').addEventListener('click', function () { copyJson('upstreams', null, '黑潮 DNS 上游清單'); });
		$('lg-copy').addEventListener('click', function () {
			api('log', { lines: 300 }).then(function (r) {
				if (!r.ok) return toast('讀取失敗：' + err(r));
				copy('黑潮 DNS 最近日誌（版本 ' + S.version + '，' + fmt(Date.now()) + '）\n' + (r.data.lines || []).join('\n'));
			});
		});
		$('copyclose').addEventListener('click', function () { $('copybox').style.display = 'none'; });
	}
	bind();
	api('session').then(function (r) {
		if (!r.ok) { $('who').textContent = '讀取失敗：' + err(r); return; }
		S.act = !!r.data.act;
		S.version = r.data.version || '';
		$('who').textContent = '版本 ' + S.version + '｜' + (S.act ? '可以操作' : '唯讀（只能看、複製、按「出問題了」）');
		$('st-line').textContent = '複製後直接貼給 AI；內容不遮任何東西（含 IP），只貼給你信任的對象。';
		loadMarks().then(loadLog);
	});
})();
