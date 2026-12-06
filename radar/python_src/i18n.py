"""Shared Chinese/English interface and application-message catalog."""

import re
import time
from tkinter import ttk, messagebox

TEXT = {
    '语言 / Language': '语言 / Language',
    'RadarServer 一键部署 · v3.0 内置完整项目': 'RadarServer Deployment · Complete Bundle',
    'RadarServer · 内置项目部署 v3.0': 'RadarServer · Linux Deployment',
    '3.0 · 内置完整项目与运行组件': '3.0 · Complete Project and Runtime Bundle',
    'RadarServer · Windows 本机完整版 · 托盘运行': 'RadarServer · Windows Local · System Tray',
    'RadarServer · 本机完整版 / 托盘运行': 'RadarServer · Windows Local / System Tray',
    'RadarServer · 准备中': 'RadarServer · Preparing',
    '服务器 IP': 'Server IP',
    'SSH 端口': 'SSH port',
    'Web 端口': 'Web port',
    'WS 端口': 'WS port',
    '服务器用户名': 'Username',
    '服务器密码': 'Password',
    '一键部署': 'Deploy',
    '保存配置': 'Save settings',
    '检查环境': 'Check environment',
    '启动服务': 'Start service',
    '停止服务': 'Stop service',
    '打开网页': 'Open website',
    '退出并停止': 'Stop and exit',
    '显示窗口': 'Show window',
    '开机自启': 'Start at login',
    '退出（停止服务）': 'Exit (stop service)',
    '开机自启（登录 Windows 后静默启动）': 'Start automatically at Windows login (silent)',
    '已内置完整 RadarServer 项目，无需选择项目目录。': 'The complete RadarServer project is included. No project folder is required.',
    '完整项目与 Node.js 已内置，无需选择目录或联网下载。': 'Complete project and Node.js included. No folder selection or downloads required.',
    '部署或关闭时自动保存配置，密码不保存。\n需要 root 或可使用当前密码 sudo 的用户；首次连接需核对 SSH 指纹。': 'Settings are saved when deploying or closing; passwords are never saved.\nUse root or a sudo-capable account. Verify the SSH fingerprint on first connection.',
    '关闭窗口会隐藏到托盘，服务继续运行。\n右键托盘可显示窗口、打开网页、启动/停止服务或退出。': 'Closing this window hides it to the tray; the service keeps running.\nRight-click the tray icon to show the window, open the website, start/stop, or exit.',
    '正在部署': 'Deploying',
    '保存失败': 'Save failed',
    '输入有误': 'Invalid input',
    '未启动': 'Not running',
    '首次连接：核对服务器指纹': 'First connection: verify SSH fingerprint',
    '\n\n请与服务器 SSH 指纹核对，确认信任此服务器？': '\n\nCompare this fingerprint with your server. Trust this server?',
    '请与服务器 SSH 指纹核对，确认信任此服务器？': 'Compare this fingerprint with your server. Trust this server?',
    '请等待部署结束后关闭窗口，避免中断更新。': 'Wait until deployment finishes before closing this window.',
    '请先启动服务': 'Start the service first.',
    '请填写用户名和密码': 'Enter a username and password.',
    '端口必须在 1–65535 之间': 'Ports must be between 1 and 65535.',
    'SSH、Web、WS 端口不能相同': 'SSH, Web, and WS ports must be different.',
    'Web 和 WS 端口不能相同': 'Web and WS ports must be different.',
    '配置文件格式无效': 'Invalid settings file format.',
    '服务器配置已保存，下次打开自动填充（密码不保存）。': 'Settings saved. They will be filled in next time (password excluded).',
    '开始部署：文件核对 → 增量上传 → 直接启动 Node.js → 自动验证': 'Starting: verify files → upload changes → start Node.js → run checks',
    '连接 SSH …': 'Connecting over SSH …',
    '上传前核对服务器已存在文件（SHA256） …': 'Checking existing server files (SHA256) before upload …',
    '仅打包缺失或变化的文件 …': 'Packaging only missing or changed files …',
    '远端文件全部一致：跳过项目文件上传': 'All remote files match: skipping project upload.',
    '远端已有相同压缩包，SHA256 校验通过，跳过上传': 'Matching archive already exists; SHA256 verified. Skipping upload.',
    '检查服务器已有运行组件，缺失组件由本工具离线上传 …': 'Checking server runtimes; missing components will be uploaded from the offline bundle …',
    '离线安装/复用 Node.js，发布 systemd 服务并执行健康检查 …': 'Installing/reusing offline Node.js, publishing the systemd service, and running checks …',
    '内置项目文件清单不完整，已取消部署；请检查缓存路径或磁盘权限': 'The bundled project file list is incomplete. Deployment cancelled; check cache paths and permissions.',
    '发送端请使用此次 IP 和 WS 端口生成分享链接。': 'Use this server IP and WS port on the sender to generate sharing links.',
    '请查看上方日志': 'See the log above.',
    '已取消服务器身份确认': 'Server identity verification cancelled.',
    '离线组件文件名无效': 'Invalid offline component filename.',
    '公网首页内容异常': 'Unexpected public home page content.',
    '公网首页缺少前端资源': 'The public home page has no frontend assets.',
    'WS 握手响应异常': 'Unexpected WS handshake response.',
    'WS 握手失败': 'WS handshake failed.',
    'WS 握手签名不匹配': 'WS handshake signature mismatch.',
    'WS 消息连接提前关闭': 'The WS connection closed before a message was received.',
    'WS 中继帧异常': 'Unexpected WS relay frame.',
    'WS 中继数据不匹配': 'WS relay data mismatch.',
    '本工具支持 64 位 Windows（x64）': 'This application requires 64-bit Windows (x64).',
    '本工具启动的服务已经在运行': 'The service started by this application is already running.',
    '本工具的服务当前未运行': 'The service is not currently running.',
    '服务已在运行，请先停止服务再检查或修改启动参数': 'The service is running. Stop it before checking or changing startup options.',
    '系统和项目文件检查通过': 'System and project file checks passed.',
    'Web / WS 端口可用': 'Web and WS ports are available.',
    '环境检查完成，可以启动': 'Environment check complete. Ready to start.',
    '从内置离线包准备 Node.js，无需联网 …': 'Preparing Node.js from the offline bundle. No internet connection required …',
    '内置 Node.js 组件校验失败': 'Bundled Node.js verification failed.',
    '内置组件包含无效路径': 'The bundled component contains an invalid path.',
    '内置 Node.js 无法加载项目原生模块': 'Bundled Node.js could not load the native project module.',
    '服务已停止': 'Service stopped.',
    '停止服务失败': 'Failed to stop the service.',
    '进程身份已变化，已取消停止操作': 'The process identity changed. Stop cancelled.',
    '已关闭开机自启': 'Start at login disabled.',
    '已启用开机自启（登录后静默驻留托盘）': 'Start at login enabled (silent system tray mode).',
    '已识别运行中的本机服务。': 'An existing local service was detected.',
    '当前操作尚未完成，请稍后从托盘退出。': 'An operation is still in progress. Exit from the tray when it finishes.',
    '服务操作失败，请查看窗口日志。': 'A service operation failed. See the window log.',
    '托盘正在初始化，准备完成后会隐藏窗口。': 'The tray is initializing. The window will hide when it is ready.',
    '托盘不可用，窗口保持打开；可先停止服务。': 'The system tray is unavailable. The window will stay open; you can stop the service first.',
    '窗口已隐藏到托盘，服务继续运行。右键托盘可显示窗口或退出。': 'The window is hidden to the tray; the service keeps running. Right-click the tray icon to show the window or exit.',
    '系统托盘意外停止': 'The system tray stopped unexpectedly.',
    '当前未运行': 'Not running',
    '运行中': 'Running',
    '未运行': 'Stopped',
    '准备中': 'Preparing',
    '开机自启设置失败': 'Startup settings failed',
    '内置 RadarServer 项目已就绪，复用本地缓存': 'Bundled RadarServer project ready; reusing the local cache.',
    '首次准备或修复内置项目，正在校验完整压缩包 …': 'Preparing or repairing the bundled project; verifying the full archive …',
    '正在等待另一个工具完成内置项目准备 …': 'Waiting for another instance to finish preparing the bundled project …',
    '内置 RadarServer 项目压缩包损坏': 'The bundled RadarServer archive is corrupted.',
    '内置项目清单校验失败': 'Bundled project manifest verification failed.',
    '内置项目包含无效路径': 'The bundled project contains an invalid path.',
    '内置项目压缩包包含无效文件': 'The bundled project archive contains an invalid file.',
    '内置项目压缩包名称无效': 'Invalid bundled project archive name.',
    '内置项目文件长度校验失败': 'Bundled project file size verification failed.',
    '内置项目文件不完整': 'The bundled project is incomplete.',
    '项目缓存路径越界': 'The project cache path is outside the allowed directory.',
    '项目缓存清理路径越界': 'The cache cleanup path is outside the allowed directory.',
    '仅支持 Ubuntu / Debian': 'Only Ubuntu / Debian are supported.',
    '仅支持 x64 / ARM64': 'Only x64 / ARM64 are supported.',
    '服务器未运行 systemd，无法创建开机自启服务': 'The server is not running systemd. Automatic service startup cannot be configured.',
    '已有非本工具创建的 radarserver.service；已保留，请先更名或迁移': 'An unmanaged radarserver.service already exists. It was preserved; rename or migrate it first.',
    '/opt/radarserver/current 已存在且不是本工具的版本链接；请先迁移该目录': '/opt/radarserver/current is not a managed release link. Migrate that directory first.',
    '已有部署任务运行中': 'Another deployment is already running.',
    '离线运行组件清单不完整': 'The offline runtime manifest is incomplete.',
    '离线运行组件清单无效': 'The offline runtime manifest is invalid.',
    '服务器已有可用的 Node.js，跳过组件上传和安装': 'Compatible Node.js already exists. Skipping component upload and installation.',
    '服务器已有全部离线组件，跳过组件上传': 'All offline components already exist on the server. Skipping upload.',
    '离线组件复制校验失败': 'Offline component copy verification failed.',
    '无效的离线 Node.js 组件文件名': 'Invalid offline Node.js archive name.',
    '原生模块需要较新 GLIBC；为本服务准备独立兼容库，保留系统库不变 …': 'The native module requires a newer GLIBC. Preparing private compatibility libraries without changing system libraries …',
    '兼容库缺少动态加载器': 'The compatibility libraries have no dynamic loader.',
    '上传包文件长度不匹配': 'Uploaded archive file size mismatch.',
    '上传路径越界': 'The upload path is outside the allowed directory.',
    '压缩包 SHA256 校验失败': 'Archive SHA256 verification failed.',
    '压缩包 SHA256 校验通过，应用增量文件 …': 'Archive SHA256 verified. Applying changed files …',
    '文件、端口及服务配置均未变化，跳过重复上传和服务重启': 'Files, ports, and service settings are unchanged. Skipping repeated upload and service restart.',
    'Node.js 服务已启动，开机自启已启用': 'The Node.js service is running and enabled at boot.',
    '部署失败，恢复上一版本 …': 'Deployment failed. Restoring the previous release …',
    '上一版本已恢复，Web / WS 检查通过': 'Previous release restored; Web / WS checks passed.',
    '上一版本恢复后检查未通过，请检查服务日志': 'Checks failed after restoring the previous release. See the service log.',
    '部署完成': 'Deployment complete.',
    '未知原因': 'Unknown cause',
    '服务器需要系统 Python 3.10+；工具不会在线下载组件': 'The server requires Python 3.10+. This tool does not download components online.',
    '首页内容异常': 'Unexpected home page content.',
    '首页缺少构建资源': 'The home page has no built assets.',
    '健康检查超时': 'Health check timed out.',
    'WS 连接失败': 'WS connection failed.',
    'WS 数据不匹配': 'WS data mismatch.',
    'WS 中继失败': 'WS relay failed.',
    '语言已保存，下次打开自动恢复。': 'Language saved and will be restored next time.',
    '语言设置保存失败：': 'Failed to save the language setting: ',
}

PREFIX = {
    'RadarDeploy ': 'RadarDeploy ',
    '语言设置保存失败：': 'Failed to save the language setting: ',
    '失败：': 'Failed: ',
    '无法保存服务器配置：': 'Could not save server settings: ',
    '无法读取已保存配置，使用默认值：': 'Could not read saved settings; using defaults: ',
    '无法取得部署锁：': 'Could not acquire the deployment lock: ',
    '无法安全配置端口，源文件格式已变化：': 'Could not safely configure the port; source format changed: ',
    '项目文件缺失：': 'Missing project file: ',
    '项目包含符号链接：': 'The project contains a symbolic link: ',
    '本地离线组件缺失或损坏：': 'Missing or damaged offline component: ',
    '离线组件包不支持服务器架构：': 'Offline components do not support this server architecture: ',
    '打包时源文件发生变化，请重试：': 'A source file changed while packaging; retry: ',
    '本地内置运行组件校验通过：': 'Bundled runtime verification passed: ',
    '上传内置运行组件：': 'Uploading bundled runtime component: ',
    '临时目录未清理：': 'Temporary directory was not cleaned up: ',
    '远程命令失败：': 'Remote command failed: ',
    '已计算本地文件 SHA256：': 'Local file SHA256 hashes calculated: ',
    '增量打包 ': 'Packaging changed files ',
    '系统 Node.js 兼容：': 'Compatible system Node.js: ',
    '内置 Node.js 兼容：': 'Compatible bundled Node.js: ',
    '启动进程失败，请查看日志：': 'Failed to start the process. See the log: ',
    '服务进程提前退出：': 'The service process exited early: ',
    '服务健康检查失败：': 'Service health check failed: ',
    '日志：': 'Log: ',
    '无法停止服务，错误代码：': 'Could not stop the service; error code: ',
    '保存开机自启设置失败：': 'Failed to save startup settings: ',
    '托盘初始化失败：': 'System tray initialization failed: ',
    '托盘状态更新失败：': 'Failed to update the tray status: ',
    '配置保存失败：': 'Failed to save settings: ',
    '内置项目文件 SHA256 校验失败：': 'Bundled project file SHA256 verification failed: ',
    '旧缓存暂时被占用，已保留：': 'The old cache is in use and was preserved: ',
    '服务器缺少离线组件：': 'Missing server offline components: ',
    '复用已校验的离线组件：': 'Reusing verified offline component: ',
    '离线组件 SHA256 校验通过：': 'Offline component SHA256 verified: ',
    '离线组件缺失或校验失败：': 'Offline component is missing or failed verification: ',
    'Node.js 已安装：': 'Node.js installed: ',
    'Node.js 原生模块加载失败：': 'Node.js native module load failed: ',
    '兼容库验证失败：': 'Compatibility library verification failed: ',
    '独立运行时验证通过：': 'Private runtime verification passed: ',
    '复用 Node.js ': 'Reusing Node.js ',
    '上传包包含无效文件：': 'Uploaded archive contains an invalid file: ',
    '上传文件 SHA256 校验失败：': 'Uploaded file SHA256 verification failed: ',
    '发布前文件校验失败：': 'Pre-release file verification failed: ',
    'Web / WS 检查失败：': 'Web / WS checks failed: ',
    'Web 地址：': 'Web URL: ',
    'WS 端口：': 'WS port: ',
}

TEMPLATES = [
    ('本地清单完成：%s 个文件，%.1f MB', 'Local manifest ready: {0} files, {1} MB'),
    ('上传 %.1f%% · %.1f / %.1f MB · %.1f MB/s', 'Upload {0}% · {1} / {2} MB · {3} MB/s'),
    ('断点已校验，从 %.1f / %.1f MB 继续上传', 'Resume point verified; continuing from {0} / {1} MB'),
    ('公网验证通过：Web 首页、%s 个 JS/CSS 资源、WS 握手和真实消息转发', 'Public checks passed: home page, {0} JS/CSS assets, WS handshake and message relay'),
    ('服务端验证已通过，公网验证未通过：%s；请检查云安全组/防火墙', 'Server checks passed, but public checks failed: {0}. Check cloud security groups/firewalls.'),
    ('本次复用 %s 个文件，上传 %.1f MB。', 'Reused {0} files; uploaded {1} MB.'),
    ('本次运行组件上传 %.1f MB；服务器无需联网下载 Node.js。', 'Runtime upload: {0} MB. No server-side Node.js download required.'),
    ('启动成功：http://127.0.0.1:%s', 'Service started: http://127.0.0.1:{0}'),
    ('端口 %s 已被占用，请更换端口或关闭占用程序', 'Port {0} is in use. Choose another port or close the other application.'),
    ('运行中 · Web %s / WS %s · PID %s', 'Running · Web {0} / WS {1} · PID {2}'),
    ('准备内置项目：%s/%s', 'Preparing bundled project: {0}/{1}'),
    ('核对内置项目缓存：%s/%s', 'Checking bundled project cache: {0}/{1}'),
    ('完整 RadarServer 项目已准备：%s 个文件', 'Complete RadarServer project ready: {0} files'),
    ('项目缓存所在磁盘空间不足，需要约 %.1f GB 可用空间', 'Insufficient project cache disk space; approximately {0} GB free is required.'),
    ('已核对 %s/%s 个文件', 'Verified {0}/{1} files'),
    ('核对完成：复用 %s 个文件，需要上传 %s 个文件（%.1f MB）', 'Verification complete: reuse {0} files; upload {1} files ({2} MB)'),
    ('端口 %s 已被其他程序占用；请更换端口或先迁移原服务', 'Port {0} is used by another application. Choose a different port or migrate the existing service.'),
    ('发布前校验 %s/%s', 'Pre-release verification: {0}/{1}'),
    ('服务启动验证 %s/12 尚未通过：%s', 'Service startup check {0}/12 has not passed: {1}'),
    ('Web 首页、%s 个前端资源、WS 握手及消息中继检查通过', 'Checks passed: home page, {0} frontend assets, WS handshake and message relay'),
]

def compile_template(source):
    pieces = []
    offset = 0
    for match in re.finditer(r'%%|%(?:\.\d+)?[sdif]', source):
        pieces.append(re.escape(source[offset:match.start()]))
        pieces.append('%' if match.group() == '%%' else '(.*?)')
        offset = match.end()
    pieces.append(re.escape(source[offset:]))
    return re.compile(''.join(pieces), re.S)


PATTERNS = [(compile_template(source), target) for source, target in TEMPLATES]
PREFIXES = sorted(PREFIX.items(), key=lambda item: len(item[0]), reverse=True)


def translate(message, language='zh'):
    text = str(message)
    if language != 'en':
        return text
    if text in TEXT:
        return TEXT[text]
    for pattern, target in PATTERNS:
        match = pattern.fullmatch(text)
        if match:
            return target.format(*(translate(group, language) for group in match.groups()))
    if '\n' in text:
        return '\n'.join(translate(line, language) for line in text.split('\n'))
    for source, target in PREFIXES:
        if text.startswith(source):
            return target + translate(text[len(source):], language)
    suffix = '；请使用含完整组件包的新版工具重试'
    if text.endswith(suffix):
        return text[:-len(suffix)] + '; retry with the current tool containing the complete offline bundle.'
    return text


class TranslatedUI:
    def init_language(self, language='zh'):
        self.language = language if language in ('zh', 'en') else 'zh'
        self.text_widgets = []
        self.log_records = []

    def t(self, text):
        return translate(text, self.language)

    def localized_widget(self, kind, parent, text, **options):
        widget = kind(parent, text=self.t(text), **options)
        self.text_widgets.append((widget, text))
        return widget

    def ui_label(self, parent, text=None, **options):
        if text is None:
            return ttk.Label(parent, **options)
        return self.localized_widget(ttk.Label, parent, text, **options)

    def ui_button(self, parent, text, **options):
        return self.localized_widget(ttk.Button, parent, text, **options)

    def ui_checkbutton(self, parent, text, **options):
        return self.localized_widget(ttk.Checkbutton, parent, text, **options)

    def language_picker(self, parent, row, column=2):
        self.language_choice = ttk.Combobox(parent, values=('简体中文', 'English'), state='readonly', width=12)
        self.language_choice.current(1 if self.language == 'en' else 0)
        self.language_choice.grid(row=row, column=column, sticky='e', padx=4, pady=4)
        self.language_choice.bind(
            '<<ComboboxSelected>>',
            lambda event: self.change_language('en' if self.language_choice.current() == 1 else 'zh'),
        )

    def refresh_language(self):
        self.title(self.t(self.title_text))
        for widget, text in self.text_widgets:
            widget.configure(text=self.t(text))
        if hasattr(self, 'language_choice'):
            self.language_choice.current(1 if self.language == 'en' else 0)
        self.render_logs()

    def append_log(self, text, timestamp=False):
        prefix = time.strftime('%H:%M:%S') + ' ' if timestamp else ''
        self.log_records.append((prefix, text))
        self.output.configure(state='normal')
        self.output.insert('end', prefix + self.t(text) + '\n')
        self.output.see('end')
        self.output.configure(state='disabled')

    def render_logs(self):
        if not hasattr(self, 'output'):
            return
        self.output.configure(state='normal')
        self.output.delete('1.0', 'end')
        self.output.insert('end', ''.join(prefix + self.t(text) + '\n' for prefix, text in self.log_records))
        self.output.see('end')
        self.output.configure(state='disabled')

    def showinfo(self, title, message):
        return messagebox.showinfo(self.t(title), self.t(message))

    def showerror(self, title, message):
        return messagebox.showerror(self.t(title), self.t(message))

    def askyesno(self, title, message):
        return messagebox.askyesno(self.t(title), self.t(message))
