"""Direct Node.js/systemd deployment with verified incremental uploads."""
import gzip, hashlib, io, ipaddress, json, os, queue, re, secrets, shlex, socket, struct, sys, tarfile, tempfile, threading, time
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox
from project_bundle import ensure_project, metadata as project_metadata
from i18n import TranslatedUI
import paramiko

BASE = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
RESOURCE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
VERSION = "3.0 · 内置完整项目与运行组件"
SETTINGS_PATH = Path.home() / ".radar-deploy" / "settings.json"
SETTINGS_FIELDS = ("host", "ssh", "web", "ws", "user")


def load_settings(path):
    if not path.exists():
        return {}
    values = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(values, dict):
        raise ValueError("配置文件格式无效")
    return {key: values[key] for key in SETTINGS_FIELDS + ("language",) if isinstance(values.get(key), str)}


def save_settings(path, values):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {key: str(values[key]).strip() for key in SETTINGS_FIELDS + ("language",) if key in values}
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(data, stream, ensure_ascii=False, indent=2)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


HEALTH = r"""
const http=require('http'),crypto=require('crypto');
const interfaces=Object.values(require('os').networkInterfaces()).flat().filter(x=>x.family==='IPv4');
const host=process.env.CHECK_HOST||(interfaces.some(x=>x.address==='127.0.0.1')?'127.0.0.1':interfaces.find(x=>!x.internal)?.address||'127.0.0.1'),web=Number(process.env.WEB_PORT),ws=Number(process.env.WS_PORT);
const timer=setTimeout(()=>{console.error('健康检查超时');process.exit(1)},10000);
function get(path,method='GET'){return new Promise((resolve,reject)=>{
 const r=http.request({host,port:web,path,method},res=>{let data='';res.on('data',b=>data+=b);res.on('end',()=>res.statusCode===200?resolve(data):reject(Error(path+' HTTP '+res.statusCode)))});r.on('error',reject);r.end();
})}
(async()=>{
 const html=await get('/');if(!html.includes('<html'))throw Error('首页内容异常');
 const assets=[...html.matchAll(/(?:src|href)=["'](\/[^"']+\.(?:js|css)(?:\?[^"']*)?)["']/g)].map(x=>x[1]);
 if(!assets.length)throw Error('首页缺少构建资源');for(const asset of assets)await get(asset,'HEAD');
 const token='deploy-'+crypto.randomBytes(12).toString('hex'),ipv=host.includes(':')?'['+host+']':host;
 const receiver=new WebSocket('ws://'+ipv+':'+ws+'/token?token='+token),sender=new WebSocket('ws://'+ipv+':'+ws+'/server?token='+token);
 const opened=s=>new Promise((resolve,reject)=>{s.onopen=resolve;s.onerror=()=>reject(Error('WS 连接失败'))});
 await Promise.all([opened(receiver),opened(sender)]);
 const value='radar-check-'+token;
 const received=new Promise((resolve,reject)=>{receiver.onmessage=e=>e.data===value?resolve():reject(Error('WS 数据不匹配'));receiver.onerror=()=>reject(Error('WS 中继失败'))});
 sender.send(value);await received;receiver.close();sender.close();clearTimeout(timer);
 console.log('Web 首页、'+assets.length+' 个前端资源、WS 握手及消息中继检查通过');process.exit(0);
})().catch(e=>{console.error(e.message);process.exit(1)});
"""


def validate(v):
    ipaddress.ip_address(v["host"])
    for k in ("ssh", "web", "ws"):
        v[k] = int(v[k])
        if not 1 <= v[k] <= 65535:
            raise ValueError("端口必须在 1–65535 之间")
    if len({v[k] for k in ("ssh", "web", "ws")}) != 3:
        raise ValueError("SSH、Web、WS 端口不能相同")
    if not (v["user"] and v["password"]):
        raise ValueError("请填写用户名和密码")
    for name in ("ABServerV5.js", "static-files.js", "www/index.html", "node_modules/uWebSockets.js/uws_linux_x64_127.node", "node_modules/uWebSockets.js/uws_linux_arm64_127.node"):
        if v.get("source") and not (Path(v["source"]) / name).is_file():
            raise ValueError("项目文件缺失：" + name)
    return v


def file_sha(path, limit=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while limit is None or limit > 0:
            b = f.read(1048576 if limit is None else min(limit, 1048576))
            if not b:
                break
            h.update(b)
            if limit is not None:
                limit -= len(b)
    return h.hexdigest()


def runtime_bundle(machine, directory=None):
    directory = Path(directory) if directory is not None else RESOURCE / "runtime-bundle"
    metadata = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    files = metadata["architectures"].get(machine)
    if not files:
        raise ValueError("离线组件包不支持服务器架构：" + machine)
    result = []
    for entry in files:
        name = entry["name"]
        if Path(name).name != name:
            raise ValueError("离线组件文件名无效")
        path = directory / name
        if not path.is_file() or path.stat().st_size != entry["size"] or file_sha(path) != entry["sha256"]:
            raise ValueError("本地离线组件缺失或损坏：" + name)
        result.append({key: entry[key] for key in ("kind", "name", "size", "sha256")})
    return result


def server_bytes(root):
    text = (root / "ABServerV5.js").read_text(encoding="utf-8-sig")
    for name, env, default in (("WebListenPort", "WEB_PORT", 27416), ("ListenPort", "WS_PORT", 27316)):
        text, n = re.subn(r"\bconst\s+" + name + r"\s*=\s*\d+\s*;", f"const {name}=Number(process.env.{env} || {default});", text)
        if n != 1:
            raise ValueError("无法安全配置端口，源文件格式已变化：" + name)
    return text.encode()


def build_manifest(source, log):
    root = Path(source)
    generated = {"ABServerV5.js": server_bytes(root), "deploy-health.js": HEALTH.encode()}
    entries = {}
    for name in ("package.json", "static-files.js", "node_modules", "www"):
        path = root / name
        files = sorted(path.rglob("*")) if path.is_dir() else [path]
        for item in files:
            if item.is_symlink():
                raise ValueError("项目包含符号链接：" + str(item))
            if not item.is_file():
                continue
            rel = item.relative_to(root).as_posix()
            entries[rel] = {"size": item.stat().st_size, "sha256": file_sha(item)}
            if len(entries) % 1000 == 0:
                log(f"已计算本地文件 SHA256：{len(entries)}")
    for name, data in generated.items():
        entries[name] = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    entries = dict(sorted(entries.items()))
    digest = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    log("本地清单完成：%s 个文件，%.1f MB" % (len(entries), sum(x["size"] for x in entries.values()) / 1048576))
    return entries, generated, digest


def package_delta(source, output, needed, entries, generated, log):
    root = Path(source)
    with open(output, "wb") as raw, gzip.GzipFile(fileobj=raw, filename="", mode="wb", compresslevel=1, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            for i, name in enumerate(sorted(needed), 1):
                info = tarfile.TarInfo(name)
                info.size = entries[name]["size"]
                info.mode = 0o644
                info.mtime = 0
                if name in generated:
                    data = io.BytesIO(generated[name])
                else:
                    if file_sha(root / name) != entries[name]["sha256"]:
                        raise RuntimeError("打包时源文件发生变化，请重试：" + name)
                    data = open(root / name, "rb")
                with data:
                    tar.addfile(info, data)
                if i % 1000 == 0:
                    log(f"增量打包 {i}/{len(needed)}")
    return file_sha(output)


def upload_verified(sftp, archive, remote_path, info, log):
    total = archive.stat().st_size
    digest = file_sha(archive)
    complete = info.get("complete", {})
    if complete.get("size") == total and complete.get("sha256") == digest:
        log("远端已有相同压缩包，SHA256 校验通过，跳过上传")
        return 0
    partial = info.get("partial", {})
    offset = partial.get("size", 0)
    if not (0 < offset <= total) or file_sha(archive, offset) != partial.get("sha256"):
        offset = 0
    if offset:
        log("断点已校验，从 %.1f / %.1f MB 继续上传" % (offset / 1048576, total / 1048576))
    started = time.monotonic()
    last = 0
    done = offset
    with open(archive, "rb") as source, sftp.file(remote_path + ".part", "r+b" if offset else "wb") as target:
        source.seek(offset)
        target.seek(offset)
        target.set_pipelined(True)
        while True:
            chunk = source.read(1048576)
            if not chunk:
                break
            target.write(chunk)
            done += len(chunk)
            now = time.monotonic()
            if now - last >= 3 or done == total:
                log("上传 %.1f%% · %.1f / %.1f MB · %.1f MB/s" % (done / total * 100, done / 1048576, total / 1048576, (done - offset) / max(now - started, 0.01) / 1048576))
                last = now
    sftp.posix_rename(remote_path + ".part", remote_path)
    return total - offset


class HostPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self, approve, known):
        self.approve, self.known = approve, known

    def missing_host_key(self, client, hostname, key):
        import base64
        fp = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        if not self.approve(hostname + "\nSHA256:" + fp):
            raise RuntimeError("已取消服务器身份确认")
        client.get_host_keys().add(hostname, key.get_name(), key)
        client.save_host_keys(str(self.known))


def external_check(host, web, ws, log):
    import http.client as http_client
    import base64

    def http(path, method="GET"):
        conn = http_client.HTTPConnection(host, web, timeout=12)
        try:
            conn.request(method, path)
            r = conn.getresponse()
            data = r.read()
            if r.status != 200:
                raise RuntimeError(f"{path} HTTP {r.status}")
            return data
        finally:
            conn.close()

    html = http("/").decode("utf-8")
    if "<html" not in html:
        raise RuntimeError("公网首页内容异常")
    assets = re.findall(r"""(?:src|href)=["'](/[^"']+\.(?:js|css)(?:\?[^"']*)?)["']""", html)
    if not assets:
        raise RuntimeError("公网首页缺少前端资源")
    for path in assets:
        http(path, "HEAD")
    token = "deploy-" + secrets.token_hex(12)
    sockets = []

    def connect(path):
        sock = socket.create_connection((host, ws), timeout=12)
        sockets.append(sock)
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        authority = ("[" + host + "]" if ":" in host else host) + ":" + str(ws)
        sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (path, authority, key)).encode())
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = sock.recv(4096)
            if not chunk or len(response) > 65536:
                raise RuntimeError("WS 握手响应异常")
            response += chunk
        if not response.startswith(b"HTTP/1.1 101 "):
            raise RuntimeError("WS 握手失败")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        headers = {line.split(b":", 1)[0].lower(): line.split(b":", 1)[1].strip() for line in response.split(b"\r\n")[1:] if b":" in line}
        if headers.get(b"sec-websocket-accept") != accept:
            raise RuntimeError("WS 握手签名不匹配")
        return sock, response.split(b"\r\n\r\n", 1)[1]

    try:
        receiver, buffered = connect("/token?token=" + token)
        sender, _ = connect("/server?token=" + token)
        message = ("radar-" + token).encode()
        mask = secrets.token_bytes(4)
        sender.sendall(bytes([129, 128 | len(message)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(message)))

        def read(n):
            nonlocal buffered
            while len(buffered) < n:
                data = receiver.recv(4096)
                if not data:
                    raise RuntimeError("WS 消息连接提前关闭")
                buffered += data
            result, buffered = buffered[:n], buffered[n:]
            return result

        header = read(2)
        if header[0] != 129 or header[1] & 128:
            raise RuntimeError("WS 中继帧异常")
        length = header[1] & 127
        if length == 126:
            length = struct.unpack("!H", read(2))[0]
        if length == 127 or read(length) != message:
            raise RuntimeError("WS 中继数据不匹配")
    finally:
        for sock in sockets:
            sock.close()
    log("公网验证通过：Web 首页、%s 个 JS/CSS 资源、WS 握手和真实消息转发" % len(assets))


def deploy(v, log, approve):
    client = paramiko.SSHClient()
    known = Path.home() / ".radar-deploy" / "known_hosts"
    known.parent.mkdir(exist_ok=True)
    if known.exists():
        client.load_host_keys(str(known))
    client.set_missing_host_key_policy(HostPolicy(approve, known))
    remote = None
    lock_stream = None
    prefix = "" if v["user"] == "root" else "sudo -S -p '' "

    def open_command(command, elevated=False, close_input=True):
        channel = client.get_transport().open_session(timeout=30)
        channel.set_combine_stderr(True)
        channel.exec_command((prefix if elevated else "") + command)
        stdin = channel.makefile_stdin("wb")
        if elevated and prefix:
            stdin.write((v["password"] + "\n").encode())
            stdin.flush()
        if close_input:
            channel.shutdown_write()
        return stdin, channel.makefile("rb"), channel

    def run(command, elevated=False, capture=False):
        _, stdout, channel = open_command(command, elevated)
        lines = []
        for raw in stdout:
            line = raw.decode("utf-8", errors="replace").rstrip()
            if capture:
                lines.append(line)
            else:
                log(line.replace(v["password"], "******"))
        if channel.recv_exit_status():
            raise RuntimeError("远程命令失败：" + ("\n".join(lines[-5:]) if capture else "请查看上方日志"))
        return "\n".join(lines)

    try:
        v = dict(v)
        log("RadarDeploy " + VERSION)
        log("连接 SSH …")
        client.connect(v["host"], port=v["ssh"], username=v["user"], password=v["password"], look_for_keys=False, allow_agent=False, timeout=20, auth_timeout=30, banner_timeout=30)
        client.get_transport().set_keepalive(20)
        bootstrap = "set -e\ncommand -v python3 >/dev/null || { echo '服务器需要系统 Python 3.10+；工具不会在线下载组件'; exit 1; }\npython3 -c 'import sys; assert sys.version_info >= (3,10), \"Requires Python 3.10+ (Ubuntu 22.04+ / Debian 12+)\"'"
        run("bash -c " + shlex.quote(bootstrap), elevated=True)
        remote = "/tmp/radar-deploy-" + time.strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(3)
        sftp = client.open_sftp()
        sftp.mkdir(remote, mode=0o700)
        sftp.put(str(RESOURCE / "remote_agent.py"), remote + "/agent.py")
        agent = "python3 " + shlex.quote(remote + "/agent.py")
        lock_stream, lock_out, lock_channel = open_command(agent + " lock", elevated=True, close_input=False)
        line = lock_out.readline().decode().strip()
        if line != "LOCKED":
            raise RuntimeError("无法取得部署锁：" + line)
        machine = run("python3 -c 'import platform; print(platform.machine())'", capture=True).strip()
        components = runtime_bundle(machine)
        v["source"] = str(ensure_project(log))
        log("本地内置运行组件校验通过：" + machine)
        entries, generated, digest = build_manifest(v["source"], log)
        original_files = project_metadata()[1]["files"]
        expected = {name for name in original_files if name in ("package.json", "static-files.js") or name.startswith(("node_modules/", "www/"))} | {"ABServerV5.js", "deploy-health.js"}
        if set(entries) != expected:
            raise RuntimeError("内置项目文件清单不完整，已取消部署；请检查缓存路径或磁盘权限")
        request = {"files": entries, "project": digest, "web": v["web"], "ws": v["ws"], "runtime": components}
        request_path = remote + "/request.json"

        def save_request():
            with sftp.file(request_path, "w") as stream:
                stream.write(json.dumps(request, ensure_ascii=True))

        save_request()
        log("上传前核对服务器已存在文件（SHA256） …")
        run(agent + " prepare " + shlex.quote(request_path), elevated=True)
        with sftp.file(remote + "/plan.json", "r") as stream:
            plan = json.load(stream)

        def upload_asset(archive, digest, filename):
            home = sftp.normalize(".")
            cache = home + "/.radar-deploy/uploads"
            for directory in (home + "/.radar-deploy", cache):
                try:
                    sftp.mkdir(directory, mode=0o700)
                except OSError:
                    if not __import__("stat").S_ISDIR(sftp.stat(directory).st_mode):
                        raise
            payload_path = cache + "/" + (digest + ".tar.gz" if filename == "project.tar.gz" else digest + "-" + filename)
            info = json.loads(run(agent + " upload-info " + shlex.quote(payload_path), capture=True))
            sent = upload_verified(sftp, archive, payload_path, info, log)
            return payload_path, sent

        uploaded = 0
        if plan["needed"]:
            with tempfile.TemporaryDirectory(prefix="radar-deploy-") as temp:
                archive = Path(temp) / "delta.tar.gz"
                log("仅打包缺失或变化的文件 …")
                payload_sha = package_delta(v["source"], archive, plan["needed"], entries, generated, log)
                payload_path, uploaded = upload_asset(archive, payload_sha, "project.tar.gz")
                request["payload"] = {"path": payload_path, "sha256": payload_sha}
                save_request()
        else:
            log("远端文件全部一致：跳过项目文件上传")
        log("检查服务器已有运行组件，缺失组件由本工具离线上传 …")
        run(agent + " runtime-plan " + shlex.quote(request_path), elevated=True)
        with sftp.file(remote + "/runtime-plan.json", "r") as stream:
            component_plan = json.load(stream)
        runtime_uploaded = 0
        for component in components:
            if component["kind"] in component_plan["needed"]:
                log("上传内置运行组件：" + component["name"])
                path, sent = upload_asset(RESOURCE / "runtime-bundle" / component["name"], component["sha256"], component["name"])
                component["path"] = path
                runtime_uploaded += sent
        save_request()
        log("离线安装/复用 Node.js，发布 systemd 服务并执行健康检查 …")
        run(agent + " finish " + shlex.quote(request_path), elevated=True)
        host = "[" + v["host"] + "]" if ":" in v["host"] else v["host"]
        log("Web 地址：http://%s:%s\nWS 端口：%s" % (host, v["web"], v["ws"]))
        external_ok = True
        try:
            external_check(v["host"], v["web"], v["ws"], log)
        except Exception as error:
            external_ok = False
            log("服务端验证已通过，公网验证未通过：%s；请检查云安全组/防火墙" % error)
        log("本次复用 %s 个文件，上传 %.1f MB。" % (plan["reused"], uploaded / 1048576))
        log("发送端请使用此次 IP 和 WS 端口生成分享链接。")
        log("本次运行组件上传 %.1f MB；服务器无需联网下载 Node.js。" % (runtime_uploaded / 1048576))
        return {"reused": plan["reused"], "changed": len(plan["needed"]), "uploaded_bytes": uploaded, "runtime_uploaded_bytes": runtime_uploaded, "external_ok": external_ok}
    finally:
        if lock_stream is not None:
            try:
                lock_stream.channel.shutdown_write()
                lock_stream.close()
            except Exception:
                pass
        if remote and client.get_transport() and client.get_transport().is_active():
            try:
                run("rm -rf -- " + shlex.quote(remote), elevated=True)
            except Exception:
                log("临时目录未清理：" + remote)
        client.close()


class App(tk.Tk, TranslatedUI):
    def __init__(self, settings_path=None):
        super().__init__()
        self.init_language()
        self.settings_path = Path(settings_path) if settings_path is not None else SETTINGS_PATH
        self.title_text = "RadarServer 一键部署 · v3.0 内置完整项目"
        self.title(self.t(self.title_text))
        self.geometry("800x680")
        self.events = queue.Queue()
        self.busy = False
        self.log_stream = None
        try:
            saved = load_settings(self.settings_path)
        except (OSError, ValueError) as error:
            saved = {}
            self.log("无法读取已保存配置，使用默认值：" + str(error))
        self.language = saved.get("language", "zh") if saved.get("language", "zh") in ("zh", "en") else "zh"
        self.protocol("WM_DELETE_WINDOW", self.close)
        frame = ttk.Frame(self, padding=18)
        frame.pack(fill="both", expand=True)
        self.ui_label(frame, text="RadarServer · 内置项目部署 v3.0", font=("Microsoft YaHei UI", 16, "bold")).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 16))
        self.language_picker(frame, 0)
        self.fields = {}
        rows = [
            ("host", "服务器 IP", ""),
            ("ssh", "SSH 端口", "22"),
            ("web", "Web 端口", "27416"),
            ("ws", "WS 端口", "27316"),
            ("user", "服务器用户名", "root"),
            ("password", "服务器密码", ""),
        ]
        for i, (key, label, default) in enumerate(rows, 1):
            self.ui_label(frame, text=label).grid(row=i, column=0, sticky="w", pady=5)
            var = tk.StringVar(value=saved.get(key, default) if key in SETTINGS_FIELDS else default)
            self.fields[key] = var
            ttk.Entry(frame, textvariable=var, show="●" if key == "password" else "").grid(row=i, column=1, sticky="ew", padx=10, pady=5)
        self.ui_label(frame, text="已内置完整 RadarServer 项目，无需选择项目目录。").grid(row=7, column=0, columnspan=3, sticky="w", pady=8)
        self.button = self.ui_button(frame, text="一键部署", command=self.start)
        self.button.grid(row=8, column=1, sticky="ew", padx=10, pady=12)
        self.ui_button(frame, text="保存配置", command=self.save_config).grid(row=8, column=2)
        self.ui_label(frame, text="部署或关闭时自动保存配置，密码不保存。\n需要 root 或可使用当前密码 sudo 的用户；首次连接需核对 SSH 指纹。").grid(row=9, column=0, columnspan=3, sticky="w")
        self.output = tk.Text(frame, height=16, wrap="word", state="disabled", font=("Consolas", 10))
        self.output.grid(row=10, column=0, columnspan=3, sticky="nsew", pady=(10, 0))
        scroll = ttk.Scrollbar(frame, command=self.output.yview)
        scroll.grid(row=10, column=3, sticky="ns")
        self.output.configure(yscrollcommand=scroll.set)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(10, weight=1)
        self.refresh_language()
        self.poll_handle = self.after(100, self.poll)

    def change_language(self, language):
        self.language = language if language in ("zh", "en") else "zh"
        self.refresh_language()
        self.save_config(quiet=True)

    def destroy(self):
        if hasattr(self, "poll_handle"):
            self.after_cancel(self.poll_handle)
        if self.log_stream:
            self.log_stream.close()
            self.log_stream = None
        super().destroy()

    def close(self):
        if self.busy:
            self.showinfo("正在部署", "请等待部署结束后关闭窗口，避免中断更新。")
            return
        if self.save_config(quiet=True):
            self.destroy()

    def save_config(self, quiet=False):
        try:
            save_settings(self.settings_path, dict({key: self.fields[key].get() for key in SETTINGS_FIELDS}, language=self.language))
        except OSError as error:
            self.showerror("保存失败", "无法保存服务器配置：" + str(error))
            return False
        if not quiet:
            self.log("服务器配置已保存，下次打开自动填充（密码不保存）。")
        return True

    def log(self, text):
        self.events.put(("log", text))

    def approve(self, text):
        event = threading.Event()
        result = []
        self.events.put(("trust", (text, event, result)))
        event.wait()
        return result[0]

    def start(self):
        try:
            v = validate({k: x.get() if k == "password" else x.get().strip() for k, x in self.fields.items()})
        except Exception as e:
            self.showerror("输入有误", str(e))
            return
        if not self.save_config(quiet=True):
            return
        self.busy = True
        self.button.configure(state="disabled")
        try:
            log_dir = BASE / "logs"
            log_dir.mkdir(exist_ok=True)
            self.log_stream = (log_dir / ("deploy-" + time.strftime("%Y%m%d-%H%M%S") + ".log")).open("w", encoding="utf-8")
        except OSError:
            self.log_stream = None
        self.log("开始部署：文件核对 → 增量上传 → 直接启动 Node.js → 自动验证")

        def worker():
            try:
                deploy(v, self.log, self.approve)
            except Exception as e:
                self.log("失败：" + str(e).replace(v["password"], "******"))
            finally:
                v["password"] = ""
                self.events.put(("done", None))

        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        try:
            while True:
                kind, data = self.events.get_nowait()
                if kind == "log":
                    if self.log_stream:
                        self.log_stream.write(time.strftime("%H:%M:%S") + " " + self.t(data) + "\n")
                        self.log_stream.flush()
                    self.append_log(data)
                elif kind == "trust":
                    text, event, result = data
                    result.append(self.askyesno("首次连接：核对服务器指纹", text + "\n\n请与服务器 SSH 指纹核对，确认信任此服务器？"))
                    event.set()
                elif kind == "done":
                    self.busy = False
                    self.button.configure(state="normal")
                    self.fields["password"].set("")
                    if self.log_stream:
                        self.log_stream.close()
                        self.log_stream = None
        except queue.Empty:
            pass
        self.poll_handle = self.after(100, self.poll)


def verify_language(output):
    import tempfile, re
    from unittest.mock import patch
    with tempfile.TemporaryDirectory(prefix="radar-language-") as temp:
        path = Path(temp) / "settings.json"
        app = App(path)
        app.withdraw()
        app.update()
        values = {"host": "192.0.2.123", "ssh": "2222", "web": "8080", "ws": "8081", "user": "deploy"}
        for key, value in values.items():
            app.fields[key].set(value)
        app.fields["password"].set("not-saved")
        app.append_log("Web 地址：http://192.0.2.123:8080\nWS 端口：8081")
        app.append_log("已计算本地文件 SHA256：22276")
        try:
            app.change_language("en")
            assert app.button.cget("text") == "Deploy"
            assert "WS port: 8081" in app.output.get("1.0", "end")
            assert "ws://" not in app.output.get("1.0", "end")
            assert all(not re.search("[\u4e00-\u9fff]", widget.cget("text")) for widget, source in app.text_widgets)
            assert all(app.fields[key].get() == value for key, value in values.items())
            with patch("i18n.messagebox.showerror") as dialog:
                app.showerror("输入有误", "端口必须在 1–65535 之间")
                dialog.assert_called_once_with("Invalid input", "Ports must be between 1 and 65535.")
            app.change_language("zh")
            assert app.button.cget("text") == "一键部署"
            assert "WS 端口：8081" in app.output.get("1.0", "end")
            app.change_language("en")
        finally:
            app.destroy()
        settings = json.loads(path.read_text(encoding="utf-8"))
        assert settings["language"] == "en" and "password" not in settings and "source" not in settings
        restored = App(path)
        restored.withdraw()
        restored.update()
        try:
            assert restored.language == "en" and restored.button.cget("text") == "Deploy" and restored.fields["password"].get() == ""
        finally:
            restored.destroy()
        Path(output).write_text(json.dumps({"languages": ["zh", "en"], "live_ui": True, "historical_logs": True, "dialogs": True, "settings_persisted": True, "ports_unchanged": True, "password_not_saved": True}), encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--verify-language":
        try:
            verify_language(sys.argv[2])
        except Exception:
            import traceback
            Path(sys.argv[2]).write_text(json.dumps({"error": traceback.format_exc()}), encoding="utf-8")
            raise SystemExit(1)
    elif len(sys.argv) == 3 and sys.argv[1] == "--self-test":
        project = ensure_project()
        assert all((project / name).is_file() for name in project_metadata()[1]["files"])
        app = App()
        app.withdraw()
        app.update()
        result = {
            "version": VERSION,
            "fields": list(app.fields),
            "agent_bundled": (RESOURCE / "remote_agent.py").is_file(),
            "paramiko": paramiko.__version__,
            "runtime_architectures": {machine: len(runtime_bundle(machine)) for machine in ("x86_64", "aarch64")},
            "bundled_project_files": project_metadata()[1]["file_count"],
            "bundled_project_cache": str(project),
        }
        app.destroy()
        Path(sys.argv[2]).write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    else:
        App().mainloop()
