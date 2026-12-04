#!/bin/bash
# CI：在 OpenWrt SDK 容器（ghcr.io/openwrt/sdk:<架構>-<版本>）裡把 kuroshio、luci-app-kuroshio 打包（3.6.2）。
#
# 以前用 openwrt/gh-action-sdk：容器裡的 setup.sh 每次從 downloads.openwrt.org 下載 SDK，被導到同一台鏡像站，
# 20 個 job 同時下載時一個要 15～30 分鐘。這裡改成從 OpenWrt 的 CDN（downloads.cdn.openwrt.org）下載，
# 其他步驟一樣：只用這個 repo 當 feed、不在 SDK 裡編 Rust（執行檔是 prebuilt/<ARCH>/kuroshio）。
#
# 用法（工作目錄是 repo 根目錄，掛在容器的 /feed；產物寫到 /feed/bin）：
#   docker run --rm -v "$PWD:/feed" ghcr.io/openwrt/sdk:x86_64-24.10.8 bash /feed/openwrt/tools/ci-sdk-build.sh
set -euo pipefail

PACKAGES="${PACKAGES:-kuroshio luci-app-kuroshio}"
export UPSTREAM_URL="${UPSTREAM_URL:-https://downloads.cdn.openwrt.org}"

cd /builder
# 正式版、SNAPSHOT 的容器都不含 SDK：setup.sh 下載（驗證 GPG 簽章與 sha256）後解開
# 網路偶爾不穩：最多試 3 次，每次先清掉上一次下載到一半的檔案
if [ -f setup.sh ]; then
	echo "::group::下載 SDK（$UPSTREAM_URL）"
	for i in 1 2 3; do
		rm -f sha256sums sha256sums.asc sha256sums_min openwrt-sdk-*
		if bash setup.sh; then break; fi
		[ "$i" -lt 3 ] || exit 1
		echo "::warning::下載 SDK 第 $i 次失敗，20 秒後重試"
		sleep 20
	done
	echo "::endgroup::"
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
