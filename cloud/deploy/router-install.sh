#!/bin/sh
set -e
set -u
ORIGIN='@@ORIGIN@@'
TOKEN='@@TOKEN@@'
[ "$(id -u)" = 0 ] || { echo '请使用 root 执行。'; exit 1; }
[ -r /etc/openwrt_release ] && [ -x /sbin/procd ] || { echo '此安装脚本仅支持 OpenWrt / iStoreOS。'; exit 1; }
. /etc/openwrt_release
arch=${DISTRIB_ARCH:-}
case "$arch" in
 x86_64|aarch64_generic|aarch64_cortex-a53|arm_cortex-a7_neon-vfpv4|arm_cortex-a9_neon|arm_cortex-a15_neon-vfpv4|arm_cortex-a5_neon-vfpv4|mipsel_24kc) ;;
 *) case "$(uname -m)" in x86_64) arch=x86_64;;aarch64) arch=aarch64_generic;;armv7l) arch=arm_cortex-a7_neon-vfpv4;;*) echo "尚未支持此架构：$arch / $(uname -m)";exit 1;;esac;;
esac
for utility in tar sha256sum; do command -v "$utility" >/dev/null || { echo "缺少 $utility，请先用 opkg/apk 安装 tar coreutils-sha256sum 对应包。";exit 1; };done
if command -v curl >/dev/null; then
 downloader=curl
elif command -v wget >/dev/null; then
 downloader=wget
else
 echo '缺少 HTTPS 下载工具，请先安装 curl 或 wget，以及 ca-bundle。'
 exit 1
fi
download() {
 case "$1" in https://*) ;; *) echo '安装包必须通过 HTTPS 下载。'; return 1;; esac
 if [ "$downloader" = curl ]; then
  curl -fsSL --proto '=https' --proto-redir '=https' "$1" -o "$2" || { echo 'HTTPS 下载失败，请检查网络、证书信任和安装命令有效期。'; return 1; }
 else
  wget -q -O "$2" "$1" || { echo 'HTTPS 下载失败，请检查网络、证书信任和安装命令有效期。'; return 1; }
 fi
}
tmp=$(mktemp -d /tmp/valorant-install.XXXXXX)
trap 'rm -f "$tmp/package.tar.gz" "$tmp/checksums.sha256" "$tmp/collector" "$tmp/valorant-capture.init" "$tmp/zero-radar-menu.json" "$tmp/zero-radar.htm"; rmdir "$tmp" 2>/dev/null || true' EXIT
file="collector-$arch.tar.gz"
echo "识别架构：$arch，正在下载配套服务。"
download "$ORIGIN/downloads/$file?token=$TOKEN" "$tmp/package.tar.gz"
download "$ORIGIN/downloads/checksums.sha256?token=$TOKEN" "$tmp/checksums.sha256"
expected=$(awk -v name="$file" '{ sub(/\r$/, "", $2); if ($2 == name) print $1 }' "$tmp/checksums.sha256")
actual=$(sha256sum "$tmp/package.tar.gz" | awk '{print $1}')
[ -n "$expected" ] && [ "$actual" = "$expected" ] || { echo '校验失败，安装终止。';exit 1; }
tar -xzf "$tmp/package.tar.gz" -C "$tmp"
mkdir -p /usr/lib/valorant-capture /etc/valorant-capture
chmod 700 /etc/valorant-capture
if [ -x /etc/init.d/valorant-capture ]; then /etc/init.d/valorant-capture stop; fi
if [ -f /usr/lib/valorant-capture/collector ]; then cp /usr/lib/valorant-capture/collector /usr/lib/valorant-capture/collector.previous; fi
cp "$tmp/collector" /usr/lib/valorant-capture/collector
cp "$tmp/valorant-capture.init" /etc/init.d/valorant-capture
chmod 755 /usr/lib/valorant-capture/collector /etc/init.d/valorant-capture
if ! uci -q get valorant-capture.main >/dev/null; then
 touch /etc/config/valorant-capture
 uci set valorant-capture.main=settings
 uci set valorant-capture.main.device_ip=''
fi
uci set valorant-capture.main.server="$ORIGIN"
router_ip=$(uci -q get valorant-capture.main.router_ip || true)
if [ -z "$router_ip" ] && command -v ubus >/dev/null && command -v jsonfilter >/dev/null; then
	router_ip=$(ubus call network.interface.lan status 2>/dev/null | jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null || true)
fi
if [ -z "$router_ip" ]; then
	router_ip=$(uci -q get network.lan.ipaddr || true)
fi
[ -n "$router_ip" ] || { echo '无法识别 LAN 地址，请先在 OpenWrt 中配置 network.lan.ipaddr。'; exit 1; }
uci set valorant-capture.main.router_ip="$router_ip"
admin_token=$(uci -q get valorant-capture.main.admin_token || true)
if [ "${#admin_token}" -ne 48 ]; then
	seed="${ORIGIN}|${router_ip}|$$|$(date +%s 2>/dev/null || true)"
	if [ -r /dev/urandom ] && command -v head >/dev/null 2>&1; then
		raw_token=$(head -c 64 /dev/urandom 2>/dev/null | sha256sum || true)
	else
		raw_token=$(printf '%s' "$seed" | sha256sum || true)
	fi
	raw_token=${raw_token%% *}
	admin_token=$(printf '%.48s' "$raw_token")
	[ "${#admin_token}" -eq 48 ] || { echo '无法生成管理令牌，请确认 sha256sum 可用。'; exit 1; }
	uci set valorant-capture.main.admin_token="$admin_token"
fi
uci commit valorant-capture
if [ -d /usr/share/luci/menu.d ]; then
	# LuCI views live in /usr/lib/lua/luci/view on current OpenWrt; a few
	# vendor builds still use /usr/share/luci/view. Support both layouts.
	view_root=''
	if [ -d /usr/lib/lua/luci/view ]; then
		view_root=/usr/lib/lua/luci/view
	elif [ -d /usr/share/luci/view ]; then
		view_root=/usr/share/luci/view
	fi
	if [ -n "$view_root" ]; then
		mkdir -p "$view_root/zero_radar"
		cp "$tmp/zero-radar-menu.json" /usr/share/luci/menu.d/zero-radar.json
		cp "$tmp/zero-radar.htm" "$view_root/zero_radar/index.htm"
		chmod 644 /usr/share/luci/menu.d/zero-radar.json "$view_root/zero_radar/index.htm"
		rm -f /tmp/luci-indexcache /tmp/luci-modulecache
		echo "LuCI 页面已安装：服务 → Arena Radar"
	else
		echo '未检测到 LuCI 视图目录，已保留独立管理页；安装 luci-base 后重新执行本命令即可出现服务菜单。'
	fi
fi
/etc/init.d/valorant-capture enable
/etc/init.d/valorant-capture restart
admin_token=$(uci -q get valorant-capture.main.admin_token)
router_ip=$(uci -q get valorant-capture.main.router_ip)
echo '安装完成，Arena Radar 服务已启用并启动。'
echo "管理页：http://$router_ip:17990/#admin=$admin_token"
echo '已安装 LuCI 的设备可从“服务 → Arena Radar”进入。'
echo '若未自动识别路由器 LAN 地址，请执行：'
echo "uci set valorant-capture.main.router_ip='192.168.1.1'; uci commit valorant-capture"
echo '/etc/init.d/valorant-capture status'
echo 'logread -e valorant-capture'
echo '打开日志中的管理链接，选择游戏设备并输入卡密。TGCP 与战局 UDP 保持直连，仅旁路上传筛选后的副本。'
