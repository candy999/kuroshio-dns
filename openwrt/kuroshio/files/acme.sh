#!/bin/sh
# =====================================================================
#  kuroshio — Let's Encrypt 憑證（acme.sh + DNS 驗證：Cloudflare、deSEC、DuckDNS、Dynu）
#    acme.sh issue       申請 / 更新憑證，裝到 /etc/kuroshio/cert.pem、key.pem
#    acme.sh issue-bg    背景執行 issue（LuCI 用），紀錄在 /tmp/kuroshio-acme.log
#    acme.sh cron        每日續期檢查：剩下的天數少於憑證效期的 1/3 才續期（3.6.0）
#    acme.sh cron-sync   依設定加入 / 移除 crontab 的續期工作
#    acme.sh status      目前憑證資訊（JSON）
#  用 DNS 驗證，不需要開 80 / 443 埠。驗證用的業者是 tls.acme_provider，空白 = 跟 DDNS 同一家（ddns.provider）；
#  token 每家分開存：cf_account.api_token（權限：Zone → DNS → Edit、Zone → Zone → Read）、
#  dns_account.desec_token、dns_account.duckdns_token；Dynu 是 OAuth2 的 dns_account.dynu_client_id＋dynu_secret（3.6.1）。
#  DoH / DoT 會偵測憑證檔案變更，10 秒內自動換上新憑證，不用重啟。
#  測試（openwrt/tools/test-acme-sh.js）用 KUROSHIO_TEST_ROOT 把下面的路徑換到暫存目錄，正式環境不設。
# =====================================================================

R=${KUROSHIO_TEST_ROOT:-}
ACME=$R/usr/lib/acme/client/acme.sh
KUROSHIO=$R/usr/bin/kuroshio
HOME_DIR=$R/etc/kuroshio/acme
CERT=$R/etc/kuroshio/cert.pem
KEY=$R/etc/kuroshio/key.pem
LOG=$R/tmp/kuroshio-acme.log
PID=$R/var/run/kuroshio-acme.pid
CRON=$R/etc/crontabs/root
CRON_LINE="23 4 * * * /usr/libexec/kuroshio/acme.sh cron >/dev/null 2>&1 # kuroshio"

get() { uci -q get "kuroshio.$1"; }

# 驗證用的業者：tls.acme_provider，空白 = 跟 DDNS 同一家，都沒寫 = cloudflare（舊設定行為不變）
provider() {
	local p
	p=$(get tls.acme_provider)
	[ -n "$p" ] || p=$(get ddns.provider)
	echo "${p:-cloudflare}"
}

# 業者對照表（規格 12 第 6.1 節）：acme.sh 的 dnsapi 腳本、token 放的環境變數與 UCI 選項、驗證記錄要等幾秒。
# Cloudflare 的驗證記錄馬上生效，照舊讓 acme.sh 自己檢查；deSEC、DuckDNS、Dynu 要等一下才查得到（跟核心的預設一樣是 60 秒）。
# Dynu 除了 Secret 還要 Client ID（DNS_ID，放在 Dynu_ClientId）
dns_setup() {
	DNS_ID=; DNS_ID_LABEL=
	case "$1" in
	cloudflare) DNS_HOOK=dns_cf; DNS_ENV=CF_Token; DNS_LABEL='Cloudflare API Token'; DNS_NAME=Cloudflare
		DNS_TOKEN=$(get cf_account.api_token); DNS_SLEEP= ;;
	desec) DNS_HOOK=dns_desec; DNS_ENV=DEDYN_TOKEN; DNS_LABEL='deSEC Token'; DNS_NAME=deSEC
		DNS_TOKEN=$(get dns_account.desec_token); DNS_SLEEP=60 ;;
	duckdns) DNS_HOOK=dns_duckdns; DNS_ENV=DuckDNS_Token; DNS_LABEL='DuckDNS Token'; DNS_NAME=DuckDNS
		DNS_TOKEN=$(get dns_account.duckdns_token); DNS_SLEEP=60 ;;
	dynu) DNS_HOOK=dns_dynu; DNS_ENV=Dynu_Secret; DNS_LABEL='Dynu Secret'; DNS_NAME=Dynu
		DNS_TOKEN=$(get dns_account.dynu_secret); DNS_ID=$(get dns_account.dynu_client_id); DNS_ID_LABEL='Dynu Client ID'
		DNS_SLEEP=60 ;;
	*) return 1 ;;
	esac
}

# 執行 acme.sh，token 放在這家業者的環境變數（跟以前的 CF_Token="…" acme.sh 一樣：不寫進指令列，ps 看不到）
acme_run() {
	case "$DNS_ENV" in
	CF_Token) CF_Token="$DNS_TOKEN" "$ACME" "$@" ;;
	DEDYN_TOKEN)
		# <名稱>.dedyn.io 另外帶 DEDYN_NAME（較舊版的 dns_desec.sh 需要；新版自己找所屬的網域，多給無害）
		if [ -n "$DNS_DEDYN_NAME" ]; then
			DEDYN_NAME="$DNS_DEDYN_NAME" DEDYN_TOKEN="$DNS_TOKEN" "$ACME" "$@"
		else
			DEDYN_TOKEN="$DNS_TOKEN" "$ACME" "$@"
		fi ;;
	DuckDNS_Token) DuckDNS_Token="$DNS_TOKEN" "$ACME" "$@" ;;
	Dynu_Secret) Dynu_ClientId="$DNS_ID" Dynu_Secret="$DNS_TOKEN" "$ACME" "$@" ;;
	*) return 1 ;;
	esac
}

# 申請前的檢查：失敗時印出原因、回 1
precheck() { # <業者> <網域>
	local p="$1" domain="$2"
	[ -x "$ACME" ] || { echo "找不到 acme.sh，請安裝套件 acme-acmesh 與 acme-acmesh-dnsapi"; return 1; }
	[ -n "$domain" ] || { echo "沒有設定網域"; return 1; }
	dns_setup "$p" || { echo "不認識的 DNS 業者「$p」（tls.acme_provider 或 ddns.provider 要是 cloudflare、desec、duckdns、dynu）"; return 1; }
	[ -z "$DNS_ID_LABEL" ] || [ -n "$DNS_ID" ] || { echo "沒有設定 $DNS_ID_LABEL"; return 1; }
	[ -n "$DNS_TOKEN" ] || { echo "沒有設定 $DNS_LABEL"; return 1; }
	DNS_DEDYN_NAME=
	case "$p:$domain" in
	desec:*.dedyn.io) DNS_DEDYN_NAME=$(echo "$domain" | awk -F. '{ print $(NF-2) "." $(NF-1) "." $NF }') ;;
	esac
	if [ "$p" = duckdns ]; then
		case "$domain" in
		*.duckdns.org) ;;
		*) echo "DuckDNS 只能申請 duckdns.org 底下的名稱（$domain）"; return 1 ;;
		esac
	fi
	return 0
}

# 申請（force = 還沒到 acme.sh 自己記的續期時間也重新申請；續期時用）
issue() { # [force]
	local domain email server key p ecc rc force
	domain=$(get tls.domain); email=$(get tls.acme_email)
	server=$(get tls.acme_server); key=$(get tls.acme_key)
	: "${server:=letsencrypt}" "${key:=ec-256}"
	p=$(provider)
	precheck "$p" "$domain" || return 1
	mkdir -p "$HOME_DIR"
	case "$key" in ec-*) ecc=--ecc ;; *) ecc= ;; esac
	force=
	[ "$1" = force ] && force=--force

	echo "申請 $domain 的憑證（$server，金鑰 $key，$DNS_NAME DNS 驗證${DNS_SLEEP:+，驗證記錄等 $DNS_SLEEP 秒}）"
	# shellcheck disable=SC2086 # force 是刻意不加引號（空的就不帶）
	acme_run --home "$HOME_DIR" --config-home "$HOME_DIR" --issue \
		--dns "$DNS_HOOK" ${DNS_SLEEP:+--dnssleep "$DNS_SLEEP"} -d "$domain" --server "$server" --keylength "$key" \
		${email:+--accountemail "$email"} $force
	rc=$?
	# 0 = 申請成功；2 = 還沒到續期時間（照樣安裝，確保檔案存在）
	[ "$rc" = 0 ] || [ "$rc" = 2 ] || { echo "申請失敗（代碼 $rc，$DNS_NAME DNS 驗證；請確認 $DNS_LABEL 與網域）"; return "$rc"; }

	"$ACME" --home "$HOME_DIR" --config-home "$HOME_DIR" --install-cert -d "$domain" $ecc \
		--fullchain-file "$CERT" --key-file "$KEY" --reloadcmd "chmod 600 $KEY" || return 1
	echo "完成：$CERT"
	# 有了有效憑證：重新判斷要不要用 DNR 通告加密 DNS
	"$R/usr/libexec/kuroshio/takeover.sh" apply >/dev/null 2>&1
}

# 續期（3.6.0 P6）：acme.sh 記錄的驗證方式跟現在的業者一樣時 --renew --force；
# 換過業者（或 acme.sh 沒有這個網域的紀錄）時照現在的設定重新申請，不用舊的業者
renew() {
	local domain p key dir conf hook ecc
	domain=$(get tls.domain); key=$(get tls.acme_key)
	p=$(provider)
	precheck "$p" "$domain" || return 1
	case "${key:-ec-256}" in
	ec-*) dir="$HOME_DIR/${domain}_ecc"; ecc=--ecc ;;
	*) dir="$HOME_DIR/$domain"; ecc= ;;
	esac
	conf="$dir/$domain.conf"
	hook=$(sed -n "s/^Le_Webroot='\(.*\)'$/\1/p" "$conf" 2>/dev/null)
	if [ "$hook" != "$DNS_HOOK" ]; then
		echo "acme.sh 記錄的驗證方式（${hook:-沒有紀錄}）跟現在的業者（$DNS_HOOK）不同：照現在的設定重新申請"
		issue force
		return
	fi
	echo "續期 $domain 的憑證（$DNS_NAME DNS 驗證）"
	# shellcheck disable=SC2086 # ecc 是刻意不加引號（RSA 時是空的）
	acme_run --home "$HOME_DIR" --config-home "$HOME_DIR" --renew -d "$domain" --force $ecc \
		|| { echo "續期失敗（$DNS_NAME DNS 驗證；請確認 $DNS_LABEL）"; return 1; }
	# shellcheck disable=SC2086
	"$ACME" --home "$HOME_DIR" --config-home "$HOME_DIR" --install-cert -d "$domain" $ecc \
		--fullchain-file "$CERT" --key-file "$KEY" --reloadcmd "chmod 600 $KEY" || return 1
	echo "完成：$CERT"
	"$R/usr/libexec/kuroshio/takeover.sh" apply >/dev/null 2>&1
}

issue_bg() {
	if [ -f "$PID" ] && kill -0 "$(cat "$PID")" 2>/dev/null; then
		echo '{"started":false,"error":"已經在申請中"}'
		return
	fi
	# 背景程序不能繼承 stdout，否則 rpcd 會等它結束才回應
	( issue > "$LOG" 2>&1; echo "exit=$?" >> "$LOG"; rm -f "$PID" ) </dev/null >/dev/null 2>&1 &
	echo $! > "$PID"
	echo '{"started":true}'
}

# 剩幾天就續期（同核心 acme::renew_threshold）：tls.acme_renew_days 有填（> 0）照填；
# 沒填 = 效期的 1/3（無條件捨去，至少 1 天）；讀不到效期時 30 天
renew_threshold() { # <效期天數>
	local d l
	d=$(get tls.acme_renew_days)
	case "$d" in ''|*[!0-9]*|0) ;; *) echo "$d"; return ;; esac
	l=$1
	case "$l" in ''|*[!0-9]*) echo 30; return ;; esac
	[ "$l" -gt 0 ] || { echo 30; return; }
	l=$((l / 3))
	[ "$l" -ge 1 ] || l=1
	echo "$l"
}

# 憑證的 SAN（"DNS:a, DNS:b"）有沒有涵蓋這個網域（含萬用字元）
covers() { # <san> <網域>
	local s d w
	s=$(echo "$1" | tr '[:upper:]' '[:lower:]')
	d=$(echo "$2" | tr '[:upper:]' '[:lower:]')
	w="*.${d#*.}"
	case ", $s, " in
	*", dns:$d, "*|*", dns:$w, "*) return 0 ;;
	esac
	return 1
}

# 要不要續期：用 kuroshio cert-info 讀剩幾天與效期（3.6.0 P6，規格 12 第 7.2 節）。
# 回 0 = 要續期（印出原因）；1 = 還不用；2 = 讀不到憑證（印出原因，照 issue 申請）
renew_reason() {
	local info left life days san domain err
	info=$("$KUROSHIO" cert-info "$CERT" 2>/dev/null)
	left=$(printf '%s' "$info" | jsonfilter -e '@.cert.daysLeft' 2>/dev/null)
	case "$left" in
	''|*[!0-9-]*)
		err=$(printf '%s' "$info" | jsonfilter -e '@.certError' 2>/dev/null)
		echo "讀不到憑證（${err:-kuroshio cert-info 沒有回應}）"
		return 2 ;;
	esac
	life=$(printf '%s' "$info" | jsonfilter -e '@.cert.lifetimeDays' 2>/dev/null)
	days=$(renew_threshold "$life")
	if [ "$left" -lt "$days" ]; then
		echo "剩 $left 天到期（效期 ${life:-?} 天，剩不到 $days 天就續期）"
		return 0
	fi
	# 綁定網域換了：憑證沒有涵蓋就重新申請
	domain=$(get tls.domain)
	san=$(printf '%s' "$info" | jsonfilter -e '@.cert.san' 2>/dev/null)
	if [ -n "$domain" ] && ! covers "$san" "$domain"; then
		echo "憑證沒有涵蓋 $domain"
		return 0
	fi
	echo "還不用續期：剩 $left 天（效期 ${life:-?} 天，剩不到 $days 天才續期）"
	return 1
}

# 每天一次：到了才呼叫 acme.sh（沒到就不呼叫，也不跑 acme.sh 自己的 --cron：它的預設是發出後 60 天，
# 碰到 64 天的憑證只剩 4 天，太晚）
cron_renew() {
	local why rc
	[ "$(get tls.cert_mode)" = acme ] || return 0
	why=$(renew_reason)
	rc=$?
	{
		echo "$(date '+%Y-%m-%d %H:%M') 續期檢查：$why"
		case "$rc" in
		0)
			# 憑證沒有涵蓋綁定網域（網域換了）：照新網域申請；其他照 acme.sh 的紀錄續期
			case "$why" in "憑證沒有涵蓋"*) issue force ;; *) renew ;; esac
			echo "exit=$?" ;;
		2) issue; echo "exit=$?" ;;
		esac
	} >> "$LOG" 2>&1
	return 0
}

cron_sync() {
	local want=0
	[ "$(get main.enabled)" = 1 ] && [ "$(get tls.cert_mode)" = acme ] && want=1
	touch "$CRON"
	if [ "$want" = 1 ]; then
		grep -qF "# kuroshio" "$CRON" && return 0
		echo "$CRON_LINE" >> "$CRON"
	else
		grep -qF "# kuroshio" "$CRON" || return 0
		sed -i '/# kuroshio$/d' "$CRON"
	fi
	/etc/init.d/cron restart >/dev/null 2>&1
}

status() {
	local running=false
	[ -f "$PID" ] && kill -0 "$(cat "$PID")" 2>/dev/null && running=true
	local cert="$CERT"
	[ "$(get tls.cert_mode)" = manual ] && cert=$(get tls.cert)
	if [ "$running" = true ]; then
		"$KUROSHIO" cert-info "${cert:-$CERT}" --log "$LOG" --running
	else
		"$KUROSHIO" cert-info "${cert:-$CERT}" --log "$LOG"
	fi
}

case "$1" in
issue) issue ;;
issue-bg) issue_bg ;;
cron) cron_renew ;;
cron-sync) cron_sync ;;
status) status ;;
*) echo "用法：$0 issue|issue-bg|cron|cron-sync|status" >&2; exit 1 ;;
esac
