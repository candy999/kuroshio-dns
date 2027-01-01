#!/bin/bash
# CI：在 OpenWrt SDK 容器（ghcr.io/openwrt/sdk:<架構>-<版本>）裡把 kuroshio、luci-app-kuroshio 打包（3.6.2）。
#
# 正式版的容器已經有解開的 SDK（OpenWrt 做映像檔時下載，驗證過 GPG 簽章與 sha256），直接用。
# 以前每次都再跑一次容器裡的 setup.sh，把同一份 SDK（約 250 MB）重新下載：下載站慢的時候一個 job 要 1～2 小時，
# 還會斷線失敗（3.7.2、3.7.3）。容器裡沒有 SDK（例如 SNAPSHOT 的容器）才下載，一站不行就換下一站。
# 只用這個 repo 當 feed、不在 SDK 裡編 Rust（執行檔是 prebuilt/<ARCH>/kuroshio）。
#
# 用法（工作目錄是 repo 根目錄，掛在容器的 /feed；產物寫到 /feed/bin）：
#   docker run --rm -v "$PWD:/feed" ghcr.io/openwrt/sdk:x86_64-24.10.8 bash /feed/openwrt/tools/ci-sdk-build.sh
set -euo pipefail

PACKAGES="${PACKAGES:-kuroshio luci-app-kuroshio}"
# 下載 SDK 的順序：官方 CDN、鏡像站、再一次官方。鏡像站的檔案一樣要過 setup.sh 的 GPG 簽章與 sha256 檢查
SDK_URLS="${SDK_URLS:-https://downloads.cdn.openwrt.org https://mirror.berlin.freifunk.net/downloads.openwrt.org https://openwrt.tetaneutral.net https://downloads.openwrt.org}"
# 一站最多等幾秒（太慢也換下一站）
SDK_TIMEOUT="${SDK_TIMEOUT:-600}"

cd /builder
has_sdk() { [ -x scripts/feeds ] && [ -f Makefile ] && compgen -G 'staging_dir/toolchain-*' >/dev/null; }
if has_sdk; then
	echo "用容器裡的 SDK：${VERSION_PATH:-?} ${TARGET:-?}"
else
	for url in $SDK_URLS; do
		echo "::group::下載 SDK（$url）"
		rm -f sha256sums sha256sums.asc sha256sums_min openwrt-sdk-*
		rc=0
		UPSTREAM_URL="$url" timeout "$SDK_TIMEOUT" bash setup.sh || rc=$?
		echo "::endgroup::"
		if [ "$rc" = 0 ] && has_sdk; then break; fi
		echo "::warning::從 $url 下載 SDK 失敗（$rc），換下一站"
		sleep 5
	done
	has_sdk || { echo "::error::每一站都下載不到 SDK"; exit 1; }
fi

echo "src-link kuroshio /feed" > feeds.conf
./scripts/feeds update -a
make defconfig >/dev/null
for p in $PACKAGES; do
	./scripts/feeds install -p kuroshio -f "$p"
done
for p in $PACKAGES; do
	echo "::group::make package/$p/compile"
	make "package/$p/compile" V=s -j "$(nproc)"
	echo "::endgroup::"
done

rm -rf /feed/bin
cp -r bin /feed/bin
find /feed/bin/packages -type f \( -name '*.ipk' -o -name '*.apk' \) | sort
