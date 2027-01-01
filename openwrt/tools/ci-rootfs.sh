# CI：拉測試用的 OpenWrt rootfs 容器（正式版，跟 SDK 同一版），名稱放在 IMG。在 runner 上用 `.` 載入，不直接執行。
#   . openwrt/tools/ci-rootfs.sh 24.10
# 先 ghcr.io，不行就 Docker Hub（同一份），各試 2 次。
case "$1" in
24.10) _ver=$OPENWRT_SDK_2410 ;;
25.12) _ver=$OPENWRT_SDK_2512 ;;
*) echo "::error::不認得的 OpenWrt 版本：$1"; exit 1 ;;
esac
export IMG=
for _img in ghcr.io/openwrt/rootfs docker.io/openwrt/rootfs ghcr.io/openwrt/rootfs docker.io/openwrt/rootfs; do
	if docker pull -q "$_img:x86_64-$_ver"; then
		IMG="$_img:x86_64-$_ver"
		break
	fi
	echo "::warning::拉不到 $_img:x86_64-$_ver，10 秒後換下一個來源"
	sleep 10
done
[ -n "$IMG" ] || { echo "::error::拉不到 OpenWrt 的 rootfs 容器"; exit 1; }
