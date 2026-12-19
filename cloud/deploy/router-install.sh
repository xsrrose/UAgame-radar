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
for utility in tar sha256sum awk tr; do command -v "$utility" >/dev/null || { echo "缺少 $utility"; exit 1; }; done
if command -v curl >/dev/null; then downloader=curl
elif command -v wget >/dev/null; then downloader=wget
else echo '请先安装 curl 或 wget，以及 ca-bundle。'; exit 1
fi
download() {
 case "$1" in https://*) ;; *) echo '安装包必须通过 HTTPS 下载。'; return 1;; esac
 if [ "$downloader" = curl ]; then
  curl -fsSL --proto '=https' --proto-redir '=https' "$1" -o "$2"
 else wget -q -O "$2" "$1"
 fi
}
tmp=$(mktemp -d /tmp/arena-radar-router.XXXXXX)
trap 'rm -f "$tmp/package.tar.gz" "$tmp/checksums.sha256" "$tmp/collector" "$tmp/arena-radar-router.init" "$tmp/arena-radar-router-menu.json" "$tmp/arena-radar-router.htm"; rmdir "$tmp" 2>/dev/null || true' EXIT
file="collector-$arch.tar.gz"
echo "识别架构：$arch，正在下载配套服务。"
download "$ORIGIN/downloads/$file?token=$TOKEN" "$tmp/package.tar.gz"
download "$ORIGIN/downloads/checksums.sha256?token=$TOKEN" "$tmp/checksums.sha256"
expected=$(awk -v name="$file" '{ sub(/\r$/, "", $2); if ($2 == name) print $1 }' "$tmp/checksums.sha256")
actual=$(sha256sum "$tmp/package.tar.gz" | awk '{print $1}')
[ -n "$expected" ] && [ "$actual" = "$expected" ] || { echo '校验失败，安装终止。'; exit 1; }
tar -xzf "$tmp/package.tar.gz" -C "$tmp"
sh -n "$tmp/arena-radar-router.init"
# Refuse to replace namespaced resources without matching ownership markers.
if [ -e /etc/init.d/arena-radar-router ] && ! grep -q '^# arena-radar-router-managed-v1$' /etc/init.d/arena-radar-router; then
 echo 'arena-radar-router 服务路径已被其他程序使用，未修改任何服务。'; exit 1
fi
if [ -e /usr/lib/arena-radar-router ] && [ ! -f /usr/lib/arena-radar-router/.arena-managed ]; then
 echo 'arena-radar-router 目录归属未知，未修改任何服务。'; exit 1
fi
if [ -e /etc/config/arena-radar-router ] && [ "$(uci -q get arena-radar-router.main.owner || true)" != arena-radar-router-v1 ]; then
 echo 'arena-radar-router 配置归属未知，未修改任何服务。'; exit 1
fi
if [ -f /usr/share/luci/menu.d/arena-radar-router.json ] && ! grep -q 'arena_radar_router/index' /usr/share/luci/menu.d/arena-radar-router.json; then
 echo 'Arena LuCI 菜单路径归属未知，安装终止。'; exit 1
fi
for root in /usr/lib/lua/luci/view /usr/share/luci/view; do
 if [ -e "$root/arena_radar_router/index.htm" ] && ! grep -q 'arena-radar-router-managed-v1' "$root/arena_radar_router/index.htm"; then
  echo 'Arena LuCI 模板路径归属未知，安装终止。'; exit 1
 fi
done
backup=/etc/arena-radar-router-backups/$(date +%Y%m%d-%H%M%S)-$$
mkdir -p "$backup"
chmod 700 /etc/arena-radar-router-backups "$backup"
backup_file() {
 [ ! -f "$1" ] || { mkdir -p "$backup/$(dirname "${1#/}")"; cp -p "$1" "$backup/${1#/}"; }
}
for path in /etc/init.d/valorant-capture /etc/config/valorant-capture /usr/lib/valorant-capture/collector /usr/lib/valorant-capture/collector.previous /usr/share/luci/menu.d/zero-radar.json /usr/lib/lua/luci/view/zero_radar/index.htm /usr/share/luci/view/zero_radar/index.htm /etc/init.d/arena-radar-router /etc/config/arena-radar-router /usr/lib/arena-radar-router/collector; do backup_file "$path"; done
# Legacy migration requires both the exact previous Arena init and its cloud origin.
old_owned=0
if [ -f /etc/init.d/valorant-capture ]; then
 old_hash=$(tr -d '\r' < /etc/init.d/valorant-capture | sha256sum | awk '{print $1}')
 old_server=$(uci -q get valorant-capture.main.server || true)
 if [ "$old_hash" = e99929beea1385923ff081d78e9ecefd5c195a5e0d4870cf1b0897ffdf930d72 ] && [ "$old_server" = "$ORIGIN" ]; then old_owned=1; fi
fi
if ! uci -q get arena-radar-router.main >/dev/null; then
 if [ "$old_owned" = 1 ]; then cp /etc/config/valorant-capture /etc/config/arena-radar-router
 else touch /etc/config/arena-radar-router; uci set arena-radar-router.main=settings; uci set arena-radar-router.main.device_ip=''
 fi
fi
uci set arena-radar-router.main.owner=arena-radar-router-v1
uci set arena-radar-router.main.server="$ORIGIN"
router_ip=$(uci -q get arena-radar-router.main.router_ip || true)
if [ -z "$router_ip" ] && command -v ubus >/dev/null && command -v jsonfilter >/dev/null; then
 router_ip=$(ubus call network.interface.lan status 2>/dev/null | jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null || true)
fi
[ -n "$router_ip" ] || router_ip=$(uci -q get network.lan.ipaddr || true)
[ -n "$router_ip" ] || { echo '无法识别 LAN 地址。'; exit 1; }
uci set arena-radar-router.main.router_ip="$router_ip"
admin_token=$(uci -q get arena-radar-router.main.admin_token || true)
if ! printf '%s' "$admin_token" | grep -Eq '^[0-9a-f]{48}$'; then
 raw_token=$(head -c 64 /dev/urandom | sha256sum)
 admin_token=$(printf '%.48s' "${raw_token%% *}")
 uci set arena-radar-router.main.admin_token="$admin_token"
fi
if [ -x /etc/init.d/arena-radar-router ]; then /etc/init.d/arena-radar-router stop; fi
port=$(uci -q get arena-radar-router.main.ui_port || true)
case "$port" in ''|*[!0-9]*) port=17992;; esac
[ "$port" -ge 17992 ] && [ "$port" -le 18020 ] || port=17992
while [ "$port" -le 18020 ]; do
 hex_port=$(printf '%04X' "$port")
 listeners=/proc/net/tcp
 [ ! -r /proc/net/tcp6 ] || listeners="$listeners /proc/net/tcp6"
 [ -r /proc/net/tcp ] || { echo '无法读取端口监听状态，安装终止。'; exit 1; }
 if ! awk -v port="$hex_port" '$4 == "0A" && substr($2,length($2)-3) == port { found=1 } END { exit !found }' $listeners; then break; fi
 port=$((port + 1))
done
[ "$port" -le 18020 ] || { echo '管理端口均已占用，未停止其他服务。'; exit 1; }
uci set arena-radar-router.main.ui_port="$port"
uci commit arena-radar-router
chmod 600 /etc/config/arena-radar-router
mkdir -p /usr/lib/arena-radar-router
touch /usr/lib/arena-radar-router/.arena-managed
cp "$tmp/collector" /usr/lib/arena-radar-router/collector.new
chmod 755 /usr/lib/arena-radar-router/collector.new
mv /usr/lib/arena-radar-router/collector.new /usr/lib/arena-radar-router/collector
cp "$tmp/arena-radar-router.init" /etc/init.d/arena-radar-router
chmod 755 /etc/init.d/arena-radar-router
if [ "$old_owned" = 1 ]; then
 /etc/init.d/valorant-capture stop
 /etc/init.d/valorant-capture disable
 echo "旧 Arena 服务已迁移，旧文件备份：$backup"
fi
if [ -d /usr/share/luci/menu.d ]; then
 view_root=''
 if [ -d /usr/lib/lua/luci/view ]; then view_root=/usr/lib/lua/luci/view
 elif [ -d /usr/share/luci/view ]; then view_root=/usr/share/luci/view
 fi
 if [ -n "$view_root" ]; then
  mkdir -p "$view_root/arena_radar_router"
  tr -d '\r' < "$tmp/arena-radar-router-menu.json" > /usr/share/luci/menu.d/arena-radar-router.json
  tr -d '\r' < "$tmp/arena-radar-router.htm" > "$view_root/arena_radar_router/index.htm"
  chmod 644 /usr/share/luci/menu.d/arena-radar-router.json "$view_root/arena_radar_router/index.htm"
  # Remove only exact legacy Arena files, never a foreign replacement.
  for root in /usr/lib/lua/luci/view /usr/share/luci/view; do
   old="$root/zero_radar/index.htm"
   if [ -f "$old" ] && [ "$(tr -d '\r' < "$old" | sha256sum | awk '{print $1}')" = 44883893e13932dc9facbd7c7ad77fd71a523fc6577be6493472ff3a14f58fdd ]; then rm -f "$old"; rmdir "$root/zero_radar" 2>/dev/null || true; fi
  done
  old=/usr/share/luci/menu.d/zero-radar.json
  if [ -f "$old" ] && [ "$(tr -d '\r' < "$old" | sha256sum | awk '{print $1}')" = c3461a7d79a46f30729ae680bea8d7d6392e459c86e3fcecc464a2302789c8c3 ]; then rm -f "$old"; fi
  for cache in /tmp/luci-indexcache /tmp/luci-modulecache /tmp/luci-indexcache.*; do [ ! -f "$cache" ] || rm -f "$cache"; done
 fi
fi
/etc/init.d/arena-radar-router enable
/etc/init.d/arena-radar-router restart
echo '安装完成：服务 → Arena Radar 路由采集'
echo "管理页：http://$router_ip:$port/#admin=$admin_token"
echo "升级前文件备份：$backup"
echo '/etc/init.d/arena-radar-router status'
echo 'logread -e arena-radar-router'
