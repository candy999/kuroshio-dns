#!/bin/sh
# CI：在 OpenWrt rootfs 容器裡下載、安裝套件，下載斷線時自動重試（3.7.3）。
# 給 ci-luci-setup.sh、ci-smoke-kuroshio.sh 用 `.` 載入，不直接執行。
#
# 以前斷線一次整個 job 就失敗。官方下載站很慢的時候（2026-12-30：2.5 MB 要 30 秒以上，常常傳到一半斷掉），
# 整個重跑又從頭下載，還是斷在同一個大檔。這裡：
#   apk：先全部下載到快取再安裝。下載過的留著，重試只補沒下載完的；也不會裝到一半
#        （wget-ssl 換掉了 wget，libopenssl 卻沒裝好，後面全部不能下載）
#   opkg：一樣先下載到快取（--download-only）再安裝。不能只重跑安裝：依賴（acme-acmesh）下載失敗時，
#        第二次會略過依賴、把 kuroshio 裝好還回傳成功。它遇到第一個失敗就停，一次只前進一個檔，所以次數多、間隔短
# 快取放 apk 預設的位置：安裝腳本 install.sh 直接用 apk 時也會用到。
# 每次多等 15 秒，最多 6 次，還是不行就照樣失敗，不會一直打下載站。
# 失敗就換下一個下載站（官方 → 鏡像站 → 官方…；opkg 的快取跟著網址走，同一站試 3 次才換）：套件清單有 OpenWrt 的簽章，鏡像站給的內容不對會被擋下。
# 鏡像站只有正式版的套件庫，所以測試用正式版的 rootfs 容器（rust.yml 的 OPENWRT_SDK_*），不用分支的快照。
APK_CACHE=/etc/apk/cache
OPKG_CACHE=/tmp/opkg-cache
RETRY_MAX=${RETRY_MAX:-6}
RETRY_WAIT=${RETRY_WAIT:-15}
MIRRORS=${MIRRORS:-https://downloads.openwrt.org https://mirror.berlin.freifunk.net/downloads.openwrt.org https://openwrt.tetaneutral.net}

# 換到下一個下載站。用檔案記住換到第幾個：opkg_fetch 在子 shell 裡跑，變數帶不出來
next_mirror() {
	_i=$(($(cat /tmp/ci-mirror 2>/dev/null || echo 0) + 1))
	# shellcheck disable=SC2086
	set -- $MIRRORS
	[ "$_i" -lt "$#" ] || _i=0
	echo "$_i" >/tmp/ci-mirror
	shift "$_i"
	echo "換下載站：$1" >&2
	for _f in /etc/apk/repositories.d/distfeeds.list /etc/opkg/distfeeds.conf; do
		[ -f "$_f" ] && sed -i "s#https*://[^ ]*/releases/#$1/releases/#" "$_f"
	done
	return 0
}

retry() { # retry <指令…>
	_n=1
	while :; do
		if "$@"; then return 0; fi
		if [ "$_n" -ge "$RETRY_MAX" ]; then
			echo "::error::試了 $_n 次都失敗：$*"
			return 1
		fi
		echo "::warning::第 $_n 次失敗，$((_n * RETRY_WAIT)) 秒後重試：$*"
		sleep $((_n * RETRY_WAIT))
		if [ $((_n % ${MIRROR_EVERY:-1})) = 0 ]; then
			next_mirror
			# apk 的清單跟著網址走：換站之後要先抓新的一份
			if [ "$1" = apk ]; then apk_update_once || true; fi
		fi
		_n=$((_n + 1))
	done
}

# apk 的清單抓不完整時只印 WARNING，有的情況還是回傳成功：看到就當成失敗，免得後面說找不到套件
apk_update_once() {
	_log=$(apk update --cache-dir "$APK_CACHE" 2>&1) && ! echo "$_log" | grep -q '^WARNING: updating' && return 0
	echo "$_log" | grep -E '^(ERROR|WARNING)' || echo "$_log" | tail -n 3
	return 1
}

pkg_update() {
	if command -v apk >/dev/null 2>&1; then
		mkdir -p "$APK_CACHE"
		retry apk_update_once
	else
		mkdir -p "$OPKG_CACHE"
		grep -q '^option cache ' /etc/opkg.conf || echo "option cache $OPKG_CACHE" >>/etc/opkg.conf
		retry opkg update >/dev/null
	fi
}

opkg_fetch_once() { opkg --download-only install "$@" >/dev/null; }
opkg_fetch() { (
	RETRY_MAX=$((RETRY_MAX * 3))
	RETRY_WAIT=$(((RETRY_WAIT + 4) / 5))
	MIRROR_EVERY=3
	retry opkg_fetch_once "$@"
); }

pkg_add() { # pkg_add <套件或檔案…>
	if command -v apk >/dev/null 2>&1; then
		retry apk add --allow-untrusted --cache-dir "$APK_CACHE" --cache-packages --cache-predownload "$@"
	else
		opkg_fetch "$@" && opkg install "$@"
	fi
}

# 只下載不安裝：接下來要測使用者的安裝腳本（install.sh）時先呼叫，腳本裡的 apk 就直接用快取。
# 只抓這次真的要裝的（先模擬安裝問出清單）；--add-dependencies 會連系統已經有的都重抓一次（一百多個）。
pkg_fetch() { # pkg_fetch <套件檔案…>
	if ! command -v apk >/dev/null 2>&1; then
		opkg_fetch "$@"
		return
	fi
	_list=$(apk add --simulate --allow-untrusted --cache-dir "$APK_CACHE" "$@" | sed -n 's/^([ 0-9]*\/[0-9]*) Installing \([^ ]*\) .*/\1/p' | grep -v kuroshio)
	[ -n "$_list" ] || return 0
	# shellcheck disable=SC2086
	retry apk cache download --cache-dir "$APK_CACHE" $_list
}
