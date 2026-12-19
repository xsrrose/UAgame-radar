$ErrorActionPreference = 'Stop'

Write-Host ''
Write-Host 'Arena Radar | 软路由安装' -ForegroundColor Magenta
Write-Host '请确认电脑可访问软路由，且软路由已启用 SSH。'
$sshCommand = Get-Command ssh.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sshCommand) {
    throw '未找到 Windows OpenSSH 客户端。请在 设置 → 可选功能 中安装 OpenSSH 客户端后，重新生成并执行命令。'
}

$parsedAddress = $null
do {
    $routerAddress = (Read-Host '软路由 IP（例如 192.168.1.1）').Trim()
    $validAddress = [Net.IPAddress]::TryParse($routerAddress, [ref]$parsedAddress)
    if (-not $validAddress) { Write-Host '请输入有效的 IPv4 或 IPv6 地址。' -ForegroundColor Yellow }
} until ($validAddress)
$routerAddress = $parsedAddress.ToString()

do {
    $routerUser = (Read-Host 'SSH 用户名 [root]').Trim()
    if (-not $routerUser) { $routerUser = 'root' }
    $validUser = $routerUser -cmatch '^[A-Za-z_][A-Za-z0-9_.-]{0,31}$'
    if (-not $validUser) { Write-Host '用户名只可包含字母、数字、下划线、点和短横线。' -ForegroundColor Yellow }
} until ($validUser)

$routerPort = 22
do {
    $portInput = (Read-Host 'SSH 端口 [22]').Trim()
    if (-not $portInput) { $portInput = '22' }
    $validPort = [int]::TryParse($portInput, [ref]$routerPort) -and $routerPort -ge 1 -and $routerPort -le 65535
    if (-not $validPort) { Write-Host '端口必须是 1 到 65535 的数字。' -ForegroundColor Yellow }
} until ($validPort)

$routerUrl = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('@@ROUTER_URL_BASE64@@'))
$quotedUrl = "'" + $routerUrl.Replace("'", "'\''") + "'"
# The generated temporary path contains no spaces; avoiding double quotes also preserves argv on Windows PowerShell 5.1.
$remoteScript = @'
set -eu
tmp=$(mktemp /tmp/arena-radar-router-bootstrap.XXXXXX)
trap 'rm -f $tmp' EXIT
if command -v curl >/dev/null 2>&1; then
  curl -fsSL --connect-timeout 15 --max-time 180 @@ROUTER_URL@@ -o $tmp
elif command -v wget >/dev/null 2>&1; then
  wget -q -O $tmp @@ROUTER_URL@@
else
  printf '%s\n' 'Install curl or wget with HTTPS CA certificates on OpenWrt first.' >&2
  exit 1
fi
test -s $tmp
sh $tmp
test -x /etc/init.d/arena-radar-router
router_ip=$(uci -q get arena-radar-router.main.router_ip || true)
if [ -z $router_ip ]; then
  printf '%s\n' 'LAN IP was not detected. Configure arena-radar-router.main.router_ip, then restart the service.' >&2
  exit 1
fi
admin_token=$(uci -q get arena-radar-router.main.admin_token || true)
router_ip=$(uci -q get arena-radar-router.main.router_ip || true)
ui_port=$(uci -q get arena-radar-router.main.ui_port || true)
[ -n $admin_token ] && [ -n $router_ip ] && [ -n $ui_port ] || {
  printf '%s\n' 'Installation is missing the management address or token.' >&2
  exit 1
}
attempt=0
while [ $attempt -lt 10 ]; do
  if wget -q -O /dev/null http://$router_ip:$ui_port/ 2>/dev/null || curl -fsS --max-time 2 http://$router_ip:$ui_port/ -o /dev/null 2>/dev/null; then
    printf '\n%s\n' 'Management service started. Keep this private link; select your game device and log in with your card.'
    printf 'http://%s:%s/#admin=%s\n' $router_ip $ui_port $admin_token
    exit 0
  fi
  attempt=$((attempt + 1))
  sleep 1
done
printf '%s\n' 'Installed, but the management service did not answer within 10 seconds. Check: /etc/init.d/arena-radar-router status; logread -e arena-radar-router' >&2
exit 1
'@
$remoteScript = $remoteScript.Replace('@@ROUTER_URL@@', $quotedUrl).Replace("`r", '')
Write-Host ''
Write-Host '首次连接请核对 SSH 主机指纹。随后在 password 提示中输入密码；输入时不显示字符。'
Write-Host '密码仅交给 SSH 连接软路由，不会提交给雷达服务器。'
Write-Host '连接后将自动识别架构、校验安装包并启动管理服务；抓包仍需卡密登录。'
& $sshCommand.Source -tt -o StrictHostKeyChecking=ask -o BatchMode=no -o ConnectTimeout=15 -o PreferredAuthentications=keyboard-interactive,password -o PubkeyAuthentication=no -p $routerPort -l $routerUser -- $routerAddress $remoteScript
$sshExit = $LASTEXITCODE
if ($sshExit -ne 0) {
    throw "SSH 或安装失败（退出码 $sshExit）。查看上方错误；命令过期请在控制台重新生成。"
}
Write-Host '安装完成，请打开上方管理链接，选择设备并登录卡密。' -ForegroundColor Green
