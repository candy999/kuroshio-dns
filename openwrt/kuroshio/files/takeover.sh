#!/bin/sh
# =====================================================================
#  kuroshio — DNS 接管與防火牆
#    takeover.sh apply    依 /etc/config/kuroshio 設定 dnsmasq 與防火牆
#    takeover.sh revert   還原成安裝前的 dnsmasq 設定、移除防火牆規則
#
#  接管模式（kuroshio.main.redirect）：
#    none              不動 dnsmasq，自己把裝置的 DNS 指到 路由器:dns_port
#    dnsmasq-upstream  dnsmasq 照常佔 53 埠，查詢轉給本程式（保留 DHCP 主機名稱，最安全）
#    redirect          重定向（基本）：一條防火牆規則把區網送往 53 埠的查詢轉到本程式，不分 IPv4 / IPv6、不指定目的位址
#    hijack            積極劫持：IPv4 / IPv6 分開，IPv4 導向區網 IP、IPv6 導向 ULA（有 IPv6 但沒有 ULA 就建立），
#                      DHCP 也發路由器當 DNS（IPv4 選項 6、IPv6 發 ULA）
#    exchange          本程式佔 53 埠，dnsmasq 改到 exchange_port 只負責 DHCP 與區網主機名稱
#
#  每次 apply 都先回到原始狀態再套用，切換模式不會留下舊設定；設定沒變就不重啟 dnsmasq / 防火牆。
# =====================================================================

BACKUP=/etc/kuroshio/.dnsmasq-backup
APPLIED=/etc/kuroshio/.applied      # 上次實際加進 dnsmasq 的內容，下次才能精確移除
DNSMASQ='dhcp.@dnsmasq[0]'

get() { uci -q get "kuroshio.$1"; }
# shellcheck source=lan.sh
. /usr/libexec/kuroshio/lan.sh
bool() { case "$1" in 1|on|true|yes|enabled) return 0 ;; esac; return 1; }

# 清單裡還沒有才加入，並記下來；還原時只移除自己加的（使用者原本就設定的值不會被刪掉）
add_list_once() { # add_list_once <uci 路徑> <值> <記錄名稱>
	uci -q get "$1" | tr ' ' '\n' | grep -qxF "$2" && return 0
	uci add_list "$1=$2"
	echo "$3=$2" >> "$APPLIED"
}

# 自訂網域對應（config rewrite，3.7.0）經過 dnsmasq 時要多做的事，只有 dnsmasq-upstream 模式需要：
#   rebind_domain：dnsmasq 的 rebind_protection（預設開）會丟掉上游回的內網 IP，對應的網域要放行
#   server=/網域/：dnsmasq 自己管的網域（local，預設 /lan/）不會往上游問，底下有對應的名稱要指定轉給本程式
# 最多 256 個（跟核心一樣）；用一次 uci batch 寫入，筆數多也不會叫起一堆程序
add_rewrites() { # add_rewrites <本程式的埠號>
	local names have
	names=$(uci -q show kuroshio | awk -v q="'" '
		/^kuroshio\.[^.=]+=rewrite$/ { k = $0; sub(/=rewrite$/, "", k); id[++n] = k; next }
		/^kuroshio\.[^.=]+\.(domain|enabled)=/ {
			i = index($0, "="); k = substr($0, 1, i - 1); v = tolower(substr($0, i + 1)); gsub(q, "", v)
			if (sub(/\.domain$/, "", k)) dom[k] = v; else { sub(/\.enabled$/, "", k); en[k] = v }
		}
		END {
			for (i = 1; i <= n && c < 256; i++) {
				d = dom[id[i]]; e = en[id[i]]
				# 有寫而且不是開的就是停用（跟核心讀設定的判斷一樣）
				if (e != "" && e != "1" && e != "on" && e != "yes" && e != "true") continue
				sub(/^\*\./, "", d); sub(/\.$/, "", d)
				if (d ~ /^[a-z0-9_-][a-z0-9_.-]*$/ && !(d in seen)) { seen[d] = 1; c++; print d }
			}
		}')
	[ -n "$names" ] || return 0
	have=$(uci -q get "$DNSMASQ.rebind_domain" | tr ' ' '\n')
	# 值要用引號包起來：uci batch 把沒有引號的 # 當成註解，後面的埠號會不見
	echo "$names" | awk -v q="'" -v dm="$DNSMASQ" -v port="$1" -v lcl="$(uci -q get "$DNSMASQ.local")" -v have="$have" -v out="$APPLIED" '
		BEGIN { n = split(have, a, "\n"); for (i = 1; i <= n; i++) old[a[i]] = 1; gsub(/\//, "", lcl) }
		{
			if (!($0 in old)) { print "add_list " dm ".rebind_domain=" q $0 q; print "rebind_domain=" $0 >> out }
			l = length($0) - length(lcl)
			if (lcl != "" && l > 1 && substr($0, l) == "." lcl) {
				s = "/" $0 "/127.0.0.1#" port
				print "add_list " dm ".server=" q s q; print "server=" s >> out
			}
		}' | uci -q batch
}

# dnsmasq 的單一選項改成我們要的值，並記下原本的；還原時只有「現在還是我們寫的值」才改回去
set_opt_once() { # set_opt_once <選項> <值>
	local old
	old=$(uci -q get "$DNSMASQ.$1")
	[ "$old" = "$2" ] && return 0
	uci set "$DNSMASQ.$1=$2"
	echo "opt_$1=$2|$old" >> "$APPLIED"
}

# dnsmasq 除了本程式還會把查詢轉給誰（3.7.0）：有就印出第一個，沒有就回 1。
# 附上的裝置 IP／MAC 會跟著查詢送給 dnsmasq 的每一個上游，所以有別的上游時一律不附
other_upstream() { # other_upstream <本程式的位址>
	local s f d
	for s in $(uci -q get "$DNSMASQ".server) $(uci -q get "$DNSMASQ".rev_server); do
		# /網域/位址：只看位址；沒有位址（只在本機回答）或 #（用一般上游）不算
		case "${s##*/}" in '' | '#' | "$1") ;; *) echo "$s"; return 0 ;; esac
	done
	d=$(uci -q get "$DNSMASQ".confdir)
	d=${d%%,*}
	# 沒設 confdir 時用預設的位置（空的會變成翻根目錄底下的檔案）
	: "${d:=/tmp/dnsmasq.d}"
	for f in /etc/dnsmasq.conf "$(uci -q get "$DNSMASQ".serversfile)" "$d"/* /etc/dnsmasq.d/* /tmp/dnsmasq.d/* /tmp/dnsmasq.cfg*.d/*; do
		[ -f "$f" ] || continue
		# server=/網域/（沒有位址）是在本機擋掉，不是轉送
		if grep -E '^[[:space:]]*(server|rev-server|servers-file)[[:space:]]*=' "$f" | grep -qvE '/#?[[:space:]]*$'; then echo "$f"; return 0; fi
	done
	return 1
}

# 讓 dnsmasq 把裝置的 IP 與 MAC 附在查詢裡給本程式（3.7.0；只有 dnsmasq-upstream 模式需要）。
# strip* 一定要一起設：沒有的話，裝置自己在查詢裡帶的位址會原樣通過，就能冒充別台。
# 結果寫在 $APPLIED 的 client_info，init 腳本交給本程式：1 = 有附上、off／other-dns／unsupported = 沒有附上的原因
attach_client_info() { # attach_client_info <本程式的位址>
	local why other
	if ! bool "$(get main.client_info || echo 1)"; then
		why=off
	elif ! grep -q stripsubnet /etc/init.d/dnsmasq 2>/dev/null; then
		why=unsupported
		logger -t kuroshio "這個韌體的 dnsmasq 沒有 stripsubnet 設定，沒有附上裝置資訊"
	elif other=$(other_upstream "$1"); then
		why='other-dns'
		logger -t kuroshio "dnsmasq 還有其他上游（$other）：為了不讓裝置的 IP 與 MAC 外流，沒有附上裝置資訊"
	else
		why=1
		set_opt_once addsubnet '32,128'
		set_opt_once stripsubnet 1
		set_opt_once addmac 1
		set_opt_once stripmac 1
	fi
	echo "client_info=$why" >> "$APPLIED"
}

save_backup() {
	[ -f "$BACKUP" ] && return
	mkdir -p "${BACKUP%/*}"
	{
		echo "noresolv=$(uci -q get "$DNSMASQ".noresolv)"
		echo "cachesize=$(uci -q get "$DNSMASQ".cachesize)"
		echo "port=$(uci -q get "$DNSMASQ".port)"
		echo "dns_service=$(uci -q get dhcp.lan.dns_service)"
	} > "$BACKUP"
}

restore_opt() { # restore_opt <uci 路徑> <備份欄位>
	local v
	v=$(sed -n "s/^$2=//p" "$BACKUP" 2>/dev/null)
	if [ -n "$v" ]; then uci set "$1=$v"; else uci -q delete "$1"; fi
}

# 回到安裝前的 dnsmasq 設定（只改 uci，還沒 commit）
reset_dnsmasq() {
	local k v
	# 自訂網域對應可能有上百筆：一次刪完
	[ -f "$APPLIED" ] && grep '^rebind_domain=' "$APPLIED" | sed "s/^/del_list $DNSMASQ./" | uci -q batch
	[ -f "$APPLIED" ] && while IFS='=' read -r k v; do
		case "$k" in
		server) uci -q del_list "$DNSMASQ.server=$v" ;;
		dhcp_option) uci -q del_list "dhcp.lan.dhcp_option=$v" ;;
		dhcp_dns) uci -q del_list "dhcp.lan.dns=$v" ;;
		dnr) uci -q del_list "dhcp.lan.dnr=$v" ;;
		opt_addsubnet | opt_stripsubnet | opt_addmac | opt_stripmac)
			k=${k#opt_}
			# 使用者後來自己改過的不動
			if [ "$(uci -q get "$DNSMASQ.$k")" = "${v%%|*}" ]; then
				if [ -n "${v#*|}" ]; then uci set "$DNSMASQ.$k=${v#*|}"; else uci -q delete "$DNSMASQ.$k"; fi
			fi
			;;
		esac
	done < "$APPLIED"
	rm -f "$APPLIED"
	[ -f "$BACKUP" ] || return 0
	restore_opt "$DNSMASQ".noresolv noresolv
	restore_opt "$DNSMASQ".cachesize cachesize
	restore_opt "$DNSMASQ".port port
	restore_opt dhcp.lan.dns_service dns_service
}

reset_firewall() {
	local s
	for s in kuroshio_dns kuroshio_dns6 kuroshio_doh kuroshio_dot kuroshio_doq; do
		uci -q delete "firewall.$s"
	done
}

commit_if_changed() { # commit_if_changed <config> <重啟指令…>
	local conf="$1"
	shift
	[ -n "$(uci -q changes "$conf")" ] || return 0
	uci commit "$conf"
	"$@"
}

# 下面兩個由 commit_if_changed 間接呼叫
# shellcheck disable=SC2329
restart_dhcp() {
	/etc/init.d/dnsmasq restart >/dev/null 2>&1
	/etc/init.d/odhcpd restart >/dev/null 2>&1
}

# shellcheck disable=SC2329
reload_fw() { /etc/init.d/firewall reload >/dev/null 2>&1; }

apply() {
	local mode port xport v6 ip ula lan wan
	mode=$(get main.redirect)
	port=$(get main.dns_port)
	xport=$(get main.exchange_port)
	lan=$(get main.lan_zone)
	wan=$(get main.wan_zone)
	v6=$(get main.listen_ipv6)
	ip=$(lan_ip4)
	ula=$(lan_ula6)
	: "${mode:=dnsmasq-upstream}" "${port:=5335}" "${xport:=5354}" "${lan:=lan}" "${wan:=wan}" "${v6:=1}"

	local old_mode
	old_mode=$(sed -n 's/^mode=//p' "$APPLIED" 2>/dev/null)
	save_backup
	reset_dnsmasq
	reset_firewall
	echo "mode=$mode" > "$APPLIED"
	# 從 exchange 換到其他模式：dnsmasq 要拿回 53 埠，先停掉還佔著 53 埠的舊程式（procd 隨後會用新設定啟動）
	if [ "$old_mode" = exchange ] && [ "$mode" != exchange ]; then
		ubus call service delete '{"name":"kuroshio"}' >/dev/null 2>&1
		sleep 1
	fi

	case "$mode" in
	dnsmasq-upstream)
		add_list_once "$DNSMASQ.server" "127.0.0.1#$port" server
		uci set "$DNSMASQ".noresolv='1'
		# 快取與預取交給本程式；dnsmasq 再快取一層會讓 TTL 10 的「先回快速答案」失效、統計也不準
		uci set "$DNSMASQ".cachesize='0'
		add_rewrites "$port"
		attach_client_info "127.0.0.1#$port"
		;;
	redirect)
		# 基本版：原本的單一規則，交給防火牆自己決定導向路由器的哪個位址
		uci set firewall.kuroshio_dns=redirect
		uci set firewall.kuroshio_dns.name='kuroshio: DNS 重定向'
		uci set firewall.kuroshio_dns.src="$lan"
		uci set firewall.kuroshio_dns.proto='tcp udp'
		uci set firewall.kuroshio_dns.src_dport='53'
		uci set firewall.kuroshio_dns.dest_port="$port"
		uci set firewall.kuroshio_dns.target='DNAT'
		;;
	hijack)
		# 積極劫持：區網裝置送往任何 DNS 的 53 埠查詢都轉到本程式。
		# IPv4 導向區網 IP；IPv6 導向路由器的 ULA（fd00::/8），不用 2001: 公網位址（ISP 換前綴就失效）
		if [ -n "$ip" ]; then
			uci set firewall.kuroshio_dns=redirect
			uci set firewall.kuroshio_dns.name='kuroshio: DNS 劫持 IPv4'
			uci set firewall.kuroshio_dns.family='ipv4'
			uci set firewall.kuroshio_dns.src="$lan"
			uci set firewall.kuroshio_dns.proto='tcp udp'
			uci set firewall.kuroshio_dns.src_dport='53'
			uci set firewall.kuroshio_dns.dest_ip="$ip"
			uci set firewall.kuroshio_dns.dest_port="$port"
			uci set firewall.kuroshio_dns.target='DNAT'
			add_list_once dhcp.lan.dhcp_option "6,$ip" dhcp_option
		else
			logger -t kuroshio "找不到區網 IPv4 位址，沒有建立 IPv4 DNS 劫持"
		fi
		if bool "$v6" && has_ipv6; then
			ensure_ula
			_LAN_JSON=
			ula=$(lan_ula6)
		fi
		if bool "$v6" && [ -n "$ula" ]; then
			uci set firewall.kuroshio_dns6=redirect
			uci set firewall.kuroshio_dns6.name='kuroshio: DNS 劫持 IPv6'
			uci set firewall.kuroshio_dns6.family='ipv6'
			uci set firewall.kuroshio_dns6.src="$lan"
			uci set firewall.kuroshio_dns6.proto='tcp udp'
			uci set firewall.kuroshio_dns6.src_dport='53'
			uci set firewall.kuroshio_dns6.dest_ip="$ula"
			uci set firewall.kuroshio_dns6.dest_port="$port"
			uci set firewall.kuroshio_dns6.target='DNAT'
			add_list_once dhcp.lan.dns "$ula" dhcp_dns
		fi
		;;
	exchange)
		# dnsmasq 讓出 53 埠，只負責 DHCP 與區網主機名稱（本程式把 .lan 與私有 IP 反查轉給它）；
		# noresolv 且不設上游，dnsmasq 不會把查詢再轉回來，不會形成迴圈
		uci set "$DNSMASQ".port="$xport"
		uci set "$DNSMASQ".noresolv='1'
		# dnsmasq 不在 53 埠就不會把自己當 DNS 發給裝置，要明確指定：
		# IPv4 用 DHCP 選項 6；IPv6 用 odhcpd 的 dns 清單，填路由器的 ULA（不用公網位址）
		[ -n "$ip" ] && add_list_once dhcp.lan.dhcp_option "6,$ip" dhcp_option
		if bool "$v6" && [ -n "$ula" ]; then
			add_list_once dhcp.lan.dns "$ula" dhcp_dns
		else
			# 本程式沒聽 IPv6（或沒有 ULA）：叫 odhcpd 不要發 IPv6 DNS，裝置改用 IPv4 查詢
			uci set dhcp.lan.dns_service='0'
		fi
		;;
	esac

	# WAN：讓外面的親友用 DoH / DoT / DoQ / DoH3（QUIC 走 UDP，同埠號）
	local doh_on doh_port doh_wan dot_on dot_port doq_on doq_port doh_proto=tcp dot_proto=tcp
	doh_on=$(get doh.enabled); doh_port=$(get doh.port); doh_wan=$(get doh.wan_port)
	dot_on=$(get dot.enabled); dot_port=$(get dot.port)
	doq_on=$(get doq.enabled); doq_port=$(get doq.port)
	: "${doh_port:=8443}" "${doh_wan:=443}" "${dot_port:=853}" "${doq_port:=853}"
	bool "$(get doh.http3)" && doh_proto='tcp udp'
	if bool "$doh_on" && bool "$(get doh.open_wan)"; then
		if [ "$doh_wan" = "$doh_port" ]; then
			uci set firewall.kuroshio_doh=rule
			uci set firewall.kuroshio_doh.dest_port="$doh_port"
			uci set firewall.kuroshio_doh.target='ACCEPT'
		else
			# LuCI（uhttpd）通常佔用 443，DoH 聽其他埠，由防火牆把 WAN 的 443 轉過來
			uci set firewall.kuroshio_doh=redirect
			uci set firewall.kuroshio_doh.src_dport="$doh_wan"
			uci set firewall.kuroshio_doh.dest_port="$doh_port"
			uci set firewall.kuroshio_doh.target='DNAT'
		fi
		uci set firewall.kuroshio_doh.name='kuroshio: DoH'
		uci set firewall.kuroshio_doh.src="$wan"
		uci set firewall.kuroshio_doh.proto="$doh_proto"
	fi
	# DoQ 跟 DoT 同埠號時合成一條規則；DoQ 沿用 DoT 的「開放外網」開關
	if bool "$doq_on" && [ "$doq_port" = "$dot_port" ]; then dot_proto='tcp udp'; fi
	if bool "$dot_on" && bool "$(get dot.open_wan)"; then
		uci set firewall.kuroshio_dot=rule
		uci set firewall.kuroshio_dot.name='kuroshio: DoT / DoQ'
		uci set firewall.kuroshio_dot.src="$wan"
		uci set firewall.kuroshio_dot.proto="$dot_proto"
		uci set firewall.kuroshio_dot.dest_port="$dot_port"
		uci set firewall.kuroshio_dot.target='ACCEPT'
		if bool "$doq_on" && [ "$doq_port" != "$dot_port" ]; then
			uci set firewall.kuroshio_doq=rule
			uci set firewall.kuroshio_doq.name='kuroshio: DoQ'
			uci set firewall.kuroshio_doq.src="$wan"
			uci set firewall.kuroshio_doq.proto='udp'
			uci set firewall.kuroshio_doq.dest_port="$doq_port"
			uci set firewall.kuroshio_doq.target='ACCEPT'
		fi
	fi

	apply_dnr "$ip" "$ula"

	commit_if_changed dhcp restart_dhcp
	commit_if_changed firewall reload_fw
}

# DNR（RFC 9463）：用 DHCP / RA 告訴區網裝置「這裡有加密 DNS」，裝置會自動改用 DoH / DoT / DoQ。
# 要有網域、涵蓋網域的有效憑證、而且加密監聽聽得到區網位址才會發（kuroshio dnr 判斷）；寧可不發，也不發連不上的。
#   IPv4：dnsmasq 的 DHCP 選項 162（原始位元組）
#   IPv6：odhcpd 的 list dnr（RA 與 DHCPv6；OpenWrt 25.12 起支援，舊版會忽略這個設定）
apply_dnr() { # apply_dnr <區網 IPv4> <區網 ULA>
	local lan out hex line
	bool "$(get main.dnr || echo 1)" || return 0
	lan=$(echo "$1,$2" | sed 's/^,//; s/,$//')
	[ -n "$lan" ] || return 0
	out=$(/usr/bin/kuroshio dnr --uci --lan "$lan" 2>/dev/null) || return 0
	if [ "$(echo "$out" | jsonfilter -e '@.ok')" != true ]; then
		logger -t kuroshio "DNR 沒有發：$(echo "$out" | jsonfilter -e '@.reason')"
		return 0
	fi
	hex=$(echo "$out" | jsonfilter -e '@.dhcpv4')
	[ -n "$hex" ] && add_list_once dhcp.lan.dhcp_option "162,$hex" dhcp_option
	echo "$out" | jsonfilter -e '@.odhcpd[*]' | while IFS= read -r line; do
		[ -n "$line" ] && add_list_once dhcp.lan.dnr "$line" dnr
	done
}

revert() {
	reset_dnsmasq
	reset_firewall
	commit_if_changed dhcp restart_dhcp
	commit_if_changed firewall reload_fw
}

# 裝置資訊還附著，但 dnsmasq 後來多了別的上游（使用者自己加的）：回 0，要重新套用才不會外流（3.7.1；guard.sh 每分鐘看一次）
client_info_leaks() {
	grep -qx 'client_info=1' "$APPLIED" 2>/dev/null || return 1
	local port
	port=$(get main.dns_port)
	other_upstream "127.0.0.1#${port:-5335}" >/dev/null
}

case "$1" in
apply) apply ;;
revert) revert ;;
client-info-leaks) client_info_leaks; exit $? ;;
*) echo "用法：$0 apply|revert" >&2; exit 1 ;;
esac
# 設定已經寫入；dnsmasq / 防火牆重新載入失敗不算這個腳本失敗（init 腳本才不會因此中止）
exit 0
