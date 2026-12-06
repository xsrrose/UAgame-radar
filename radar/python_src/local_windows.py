"""Windows local-only RadarServer launcher; no SSH or server credentials."""

import ctypes
import json
import os
import platform
import queue
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
import zipfile
from pathlib import Path
from ctypes import wintypes
import tkinter as tk
from tkinter import ttk, messagebox
from project_bundle import ensure_project, metadata as project_metadata
from windows_desktop import LoginStartup, SingleInstance, SystemTray
from i18n import TranslatedUI
from deploy import HEALTH, server_bytes, external_check, file_sha

BASE = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
RESOURCE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
DATA = Path.home() / ".radar-local"
CREATE_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def identity(pid):
    if os.name != "nt":
        return None
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE, *([ctypes.POINTER(wintypes.FILETIME)] * 4)]
    kernel.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return None
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        if not kernel.GetProcessTimes(handle, *[ctypes.byref(x) for x in times]):
            return None
        size = wintypes.DWORD(32768)
        image = ctypes.create_unicode_buffer(size.value)
        if not kernel.QueryFullProcessImageNameW(handle, 0, image, ctypes.byref(size)):
            return None
        return {
            "created": (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime,
            "exe": os.path.normcase(image.value),
        }
    finally:
        kernel.CloseHandle(handle)


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + "." + secrets.token_hex(4) + ".tmp")
    try:
        temp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def read_json(path, default):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else default
    except (OSError, ValueError):
        return default


class LocalManager:
    def __init__(self, data=DATA):
        self.data = Path(data)
        self.state_path = self.data / "process.json"
        self.settings_path = self.data / "settings.json"
        self.child = None

    def active(self):
        state = read_json(self.state_path, {})
        if state and identity(state.get("pid", 0)) == state.get("identity") and state.get("identity"):
            return state
        return None

    def save(self, values):
        previous = read_json(self.settings_path, {})
        settings = {k: str(values[k]).strip() for k in ("web", "ws")}
        settings["autostart"] = bool(values.get("autostart", previous.get("autostart", True)))
        language = values.get("language", previous.get("language", "zh"))
        settings["language"] = language if language in ("zh", "en") else "zh"
        atomic_json(self.settings_path, settings)

    def values(self, values):
        if os.name != "nt" or platform.machine().upper() not in ("AMD64", "X86_64"):
            raise ValueError("本工具支持 64 位 Windows（x64）")
        v = {k: str(values[k]).strip() for k in ("source", "web", "ws")}
        for key in ("web", "ws"):
            v[key] = int(v[key])
            if not 1 <= v[key] <= 65535:
                raise ValueError("端口必须在 1–65535 之间")
        if v["web"] == v["ws"]:
            raise ValueError("Web 和 WS 端口不能相同")
        root = Path(v["source"]).resolve()
        v["source"] = str(root)
        for name in (
            "ABServerV5.js",
            "static-files.js",
            "www/index.html",
            "node_modules/uWebSockets.js/package.json",
            "node_modules/uWebSockets.js/uws_win32_x64_127.node",
        ):
            if not (root / name).is_file():
                raise ValueError("项目文件缺失：" + name)
        server_bytes(root)
        return v

    def probe(self, node, source):
        try:
            result = subprocess.run(
                [str(node), "-e", "require('uWebSockets.js');console.log(process.version)"],
                cwd=source,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
                creationflags=CREATE_FLAGS,
            )
            return result.stdout.strip() if result.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def node(self, source, log):
        system = shutil.which("node")
        if system:
            version = self.probe(system, source)
            if version:
                log("系统 Node.js 兼容：" + version)
                return str(Path(system).resolve())
        metadata = json.loads((RESOURCE / "runtime-bundle/windows-manifest.json").read_text(encoding="utf-8"))
        archive = RESOURCE / "runtime-bundle" / metadata["name"]
        if archive.stat().st_size != metadata["size"] or file_sha(archive) != metadata["sha256"]:
            raise RuntimeError("内置 Node.js 组件校验失败")
        directory = self.data / "runtimes"
        target = directory / metadata["name"].removesuffix(".zip") / "node.exe"
        if not (target.is_file() and self.probe(target, source)):
            log("从内置离线包准备 Node.js，无需联网 …")
            directory.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(archive) as package:
                for item in package.infolist():
                    if not (directory / item.filename).resolve().is_relative_to(directory.resolve()):
                        raise RuntimeError("内置组件包含无效路径")
                package.extractall(directory)
        version = self.probe(target, source)
        if not version:
            raise RuntimeError("内置 Node.js 无法加载项目原生模块")
        log("内置 Node.js 兼容：" + version)
        return str(target)

    def check(self, values, log):
        if self.active():
            raise RuntimeError("服务已在运行，请先停止服务再检查或修改启动参数")
        values = dict(values, source=str(ensure_project(log)))
        v = self.values(values)
        self.save(v)
        log("系统和项目文件检查通过")
        state = self.active()
        if state:
            raise RuntimeError("服务已在运行，请先停止服务再检查或修改启动参数")
        for port in (v["web"], v["ws"]):
            with socket.socket() as sock:
                try:
                    sock.bind(("0.0.0.0", port))
                except OSError:
                    raise ValueError("端口 %s 已被占用，请更换端口或关闭占用程序" % port)
        log("Web / WS 端口可用")
        node = self.node(v["source"], log)
        log("环境检查完成，可以启动")
        return v, node

    def start(self, values, log):
        if self.active():
            raise RuntimeError("本工具启动的服务已经在运行")
        v, node = self.check(values, log)
        session = self.data / "sessions" / secrets.token_hex(8)
        session.mkdir(parents=True)
        source = server_bytes(Path(v["source"])).decode("utf-8")
        filename = str(Path(v["source"]) / "ABServerV5.js")
        wrapper = (
            "const Module=require('module'),path=require('path');const filename="
            + json.dumps(filename)
            + ";const m=new Module(filename,module);m.filename=filename;"
            "m.paths=Module._nodeModulePaths(path.dirname(filename));m._compile("
            + json.dumps(source)
            + ",filename);\n"
        )
        launcher = session / "launch.cjs"
        launcher.write_text(wrapper, encoding="utf-8")
        health = session / "health.cjs"
        health.write_text(HEALTH, encoding="utf-8")
        logfile = session / "server.log"
        env = dict(os.environ, WEB_PORT=str(v["web"]), WS_PORT=str(v["ws"]))
        with logfile.open("ab", buffering=0) as output:
            child = subprocess.Popen(
                [node, str(launcher)],
                cwd=v["source"],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                creationflags=CREATE_FLAGS | subprocess.CREATE_NEW_PROCESS_GROUP,
                close_fds=True,
            )
        self.child = child
        state = {
            "pid": child.pid,
            "identity": identity(child.pid),
            "node": node,
            "source": v["source"],
            "web": v["web"],
            "ws": v["ws"],
            "log": str(logfile),
        }
        if not state["identity"]:
            child.terminate()
            child.wait(timeout=10)
            raise RuntimeError("启动进程失败，请查看日志：" + str(logfile))
        atomic_json(self.state_path, state)
        try:
            result = None
            for _ in range(5):
                if child.poll() is not None:
                    raise RuntimeError(
                        "服务进程提前退出：" + logfile.read_text(encoding="utf-8", errors="replace")[-2000:]
                    )
                time.sleep(0.3)
                result = subprocess.run(
                    [node, str(health)],
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=15,
                    creationflags=CREATE_FLAGS,
                )
                if result.returncode == 0:
                    break
            else:
                raise RuntimeError("服务健康检查失败：" + result.stderr.strip())
            log(result.stdout.strip())
            log("启动成功：http://127.0.0.1:%s" % v["web"])
            log("日志：" + str(logfile))
            return state
        except BaseException:
            self.stop(log)
            raise

    def stop(self, log):
        state = self.active()
        if not state:
            self.state_path.unlink(missing_ok=True)
            log("本工具的服务当前未运行")
            return
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(0x101001, False, state["pid"])
        if not handle:
            raise RuntimeError("无法停止服务，错误代码：" + str(ctypes.get_last_error()))
        try:
            if identity(state["pid"]) != state["identity"]:
                raise RuntimeError("进程身份已变化，已取消停止操作")
            if not kernel.TerminateProcess(handle, 0):
                raise RuntimeError("停止服务失败")
            kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            kernel.WaitForSingleObject(handle, 10000)
        finally:
            kernel.CloseHandle(handle)
        if self.child is not None:
            self.child.wait(timeout=10)
            self.child = None
        self.state_path.unlink(missing_ok=True)
        log("服务已停止")


class LocalApp(tk.Tk, TranslatedUI):
    def __init__(
        self,
        auto_start=True,
        start_hidden=False,
        manager=None,
        startup=None,
        instance=None,
        tray_enabled=True,
        configure_startup=True,
    ):
        super().__init__()
        self.init_language()
        self.closed = False
        self.exiting = False
        self.start_hidden = start_hidden
        self.pending_hide = start_hidden
        self.tray = None
        self.instance = instance
        self.auto_timer = None
        self.login_timer = None
        self.timer = None
        if start_hidden:
            self.withdraw()
        self.title_text = "RadarServer · Windows 本机完整版 · 托盘运行"
        self.title(self.t(self.title_text))
        self.geometry("800x610")
        self.manager = manager or LocalManager()
        self.startup = startup or LoginStartup()
        self.events = queue.Queue()
        self.busy = False
        self.notified_hidden = False
        saved = read_json(self.manager.settings_path, {})
        self.language = saved.get("language", "zh") if saved.get("language", "zh") in ("zh", "en") else "zh"
        frame = ttk.Frame(self, padding=18)
        frame.pack(fill="both", expand=True)
        self.ui_label(
            frame,
            text="RadarServer · 本机完整版 / 托盘运行",
            font=("Microsoft YaHei UI", 16, "bold"),
        ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 18))
        self.language_picker(frame, 0)
        self.fields = {}
        for row, (key, label, default) in enumerate(
            [("web", "Web 端口", "27416"), ("ws", "WS 端口", "27316")],
            1,
        ):
            self.ui_label(frame, text=label).grid(row=row, column=0, sticky="w", pady=6)
            var = tk.StringVar(value=saved.get(key, default))
            self.fields[key] = var
            ttk.Entry(frame, textvariable=var).grid(row=row, column=1, sticky="ew", padx=12, pady=6)
        self.ui_label(
            frame,
            text="完整项目与 Node.js 已内置，无需选择目录或联网下载。",
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=8)
        bar = ttk.Frame(frame)
        bar.grid(row=4, column=0, columnspan=3, sticky="ew", pady=14)
        self.buttons = []
        for label, action in (
            ("检查环境", lambda: self.work("check")),
            ("启动服务", lambda: self.work("start")),
            ("停止服务", lambda: self.work("stop")),
            ("打开网页", self.open_page),
            ("退出并停止", self.request_exit),
        ):
            button = self.ui_button(bar, text=label, command=action)
            button.pack(side="left", padx=(0, 12))
            self.buttons.append(button)
        self.startup_var = tk.BooleanVar(value=bool(saved.get("autostart", True)))
        self.ui_checkbutton(
            frame,
            text="开机自启（登录 Windows 后静默启动）",
            variable=self.startup_var,
            command=self.toggle_startup,
        ).grid(row=5, column=0, columnspan=3, sticky="w", pady=6)
        self.ui_label(
            frame,
            text="关闭窗口会隐藏到托盘，服务继续运行。\n右键托盘可显示窗口、打开网页、启动/停止服务或退出。",
        ).grid(row=6, column=0, columnspan=3, sticky="w")
        self.status = tk.StringVar()
        self.ui_label(frame, textvariable=self.status).grid(row=7, column=0, columnspan=3, sticky="w", pady=10)
        self.output = tk.Text(frame, state="disabled", wrap="word", height=15)
        self.output.grid(row=8, column=0, columnspan=3, sticky="nsew")
        scroll = ttk.Scrollbar(frame, command=self.output.yview)
        scroll.grid(row=8, column=3, sticky="ns")
        self.output.configure(yscrollcommand=scroll.set)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(8, weight=1)
        self.protocol("WM_DELETE_WINDOW", self.close)
        if tray_enabled:
            try:
                self.tray = SystemTray(self.events, language=self.language)
            except Exception as error:
                self.log("托盘初始化失败：" + str(error))
                self.show_window()
        elif start_hidden:
            self.show_window()
        self.refresh_language()
        self.timer = self.after(100, self.poll)
        if configure_startup:
            self.login_timer = self.after(0, lambda: self.set_startup(bool(self.startup_var.get()), quiet=True))
        if auto_start:
            self.auto_timer = self.after(200, self.autostart)

    def change_language(self, language):
        self.language = language if language in ("zh", "en") else "zh"
        self.refresh_language()
        try:
            self.manager.save(dict(self.values(), language=self.language))
        except OSError as error:
            self.log("语言设置保存失败：" + str(error))
        self.sync_tray(self.update_status())

    def values(self):
        return {key: var.get() for key, var in self.fields.items()}

    def set_startup(self, enabled, quiet=False):
        try:
            before = self.startup.current()
            self.startup.set(enabled)
            try:
                self.manager.save(dict(self.values(), autostart=enabled))
            except BaseException:
                self.startup.restore(before)
                raise
        except Exception as error:
            try:
                actual = self.startup.enabled()
            except OSError:
                actual = False
            self.startup_var.set(actual)
            self.log("保存开机自启设置失败：" + str(error))
            self.show_window()
            if not quiet:
                self.showerror("开机自启设置失败", str(error))
            return False
        self.startup_var.set(enabled)
        if not quiet:
            self.log("已启用开机自启（登录后静默驻留托盘）" if enabled else "已关闭开机自启")
        self.sync_tray()
        return True

    def toggle_startup(self):
        self.set_startup(bool(self.startup_var.get()))

    def autostart(self):
        if self.manager.active():
            self.log("已识别运行中的本机服务。")
            if not self.start_hidden:
                self.open_page()
            return
        self.work("start", open_when_ready=not self.start_hidden)

    def log(self, text):
        self.events.put(text)

    def work(self, action, open_when_ready=False, exit_when_done=False):
        if self.busy:
            return
        self.busy = True
        values = self.values()
        for button in self.buttons:
            button.configure(state="disabled")
        self.sync_tray()

        def worker():
            try:
                if action == "stop":
                    self.manager.stop(self.log)
                else:
                    getattr(self.manager, action)(values, self.log)
                    if open_when_ready:
                        self.events.put(("open-page",))
                if exit_when_done:
                    self.events.put(("exit-ready",))
            except Exception as error:
                self.events.put(("failure", action, str(error)))
            finally:
                self.events.put(None)

        threading.Thread(target=worker, daemon=True).start()

    def open_page(self):
        state = self.manager.active()
        if not state:
            self.showinfo("未启动", "请先启动服务")
            return
        webbrowser.open("http://127.0.0.1:" + str(state["web"]))

    def show_window(self):
        self.pending_hide = False
        self.deiconify()
        self.lift()
        try:
            self.focus_force()
        except tk.TclError:
            pass

    def update_status(self):
        state = self.manager.active()
        self.status.set(
            self.t(
                f"运行中 · Web {state['web']!s} / WS {state['ws']!s} · PID {state['pid']!s}"
                if state
                else "当前未运行"
            )
        )
        return state

    def sync_tray(self, state=None):
        if self.tray:
            try:
                self.tray.update(
                    bool(self.manager.active() if state is None else state),
                    self.busy,
                    bool(self.startup_var.get()),
                    language=self.language,
                )
            except Exception as error:
                self.log("托盘状态更新失败：" + str(error))

    def tray_action(self, action):
        if action == "show":
            self.show_window()
        elif action == "open":
            self.open_page()
        elif action in ("start", "stop"):
            self.work(action)
        elif action == "toggle-startup":
            self.set_startup(not self.startup_var.get())
        elif action == "exit":
            self.request_exit()

    def request_exit(self):
        if self.busy:
            self.log("当前操作尚未完成，请稍后从托盘退出。")
            return
        try:
            self.manager.save(self.values())
        except OSError as error:
            self.log("配置保存失败：" + str(error))
            self.show_window()
            return
        self.exiting = True
        self.work("stop", exit_when_done=True)

    def poll(self):
        if self.closed:
            return
        if self.instance and self.instance.consume_show():
            self.show_window()
        try:
            while True:
                text = self.events.get_nowait()
                if isinstance(text, tuple):
                    if text[0] == "open-page":
                        self.open_page()
                    elif text[0] == "exit-ready":
                        self.destroy()
                        return
                    elif text[0] == "tray":
                        self.tray_action(text[1])
                    elif text[0] == "failure":
                        self.exiting = False
                        self.log("失败：" + text[2])
                        self.show_window()
                        if self.tray:
                            self.tray.notify("服务操作失败，请查看窗口日志。")
                    elif text[0] in ("tray-ready", "tray-error"):
                        if len(text) > 1 and text[1]:
                            self.log("托盘初始化失败：" + str(text[1]))
                            self.show_window()
                        elif self.pending_hide and self.tray and self.tray.available:
                            self.withdraw()
                elif text is None:
                    self.busy = False
                    for button in self.buttons:
                        button.configure(state="normal")
                else:
                    self.append_log(text, timestamp=True)
        except queue.Empty:
            pass
        state = self.update_status()
        self.sync_tray(state)
        self.timer = self.after(200, self.poll)

    def close(self):
        try:
            self.manager.save(self.values())
        except OSError as error:
            self.log("配置保存失败：" + str(error))
        if self.tray and self.tray.failure is None:
            self.pending_hide = True
            if self.tray.available:
                self.withdraw()
                if not self.notified_hidden:
                    self.tray.notify("窗口已隐藏到托盘，服务继续运行。右键托盘可显示窗口或退出。")
                    self.notified_hidden = True
                return
            self.log("托盘正在初始化，准备完成后会隐藏窗口。")
            return
        self.log("托盘不可用，窗口保持打开；可先停止服务。")
        self.show_window()

    def destroy(self):
        if self.closed:
            return
        self.closed = True
        for token in (self.timer, self.auto_timer, self.login_timer):
            if token:
                try:
                    self.after_cancel(token)
                except tk.TclError:
                    pass
        if self.tray:
            self.tray.stop()
        super().destroy()


def verify_local(output, test_tray=False):
    import tempfile
    import winreg
    from unittest.mock import patch

    test_key = "Software\\RadarLocalTests\\" + secrets.token_hex(12)
    startup = LoginStartup(key=test_key)
    guard = SingleInstance(name="Local\\RadarLocalTest." + secrets.token_hex(12))
    assert guard.acquire()
    with tempfile.TemporaryDirectory(prefix="radar-bundled-test-") as temp:
        manager = LocalManager(Path(temp) / "data")
        app = LocalApp(
            auto_start=False,
            start_hidden=test_tray,
            manager=manager,
            startup=startup,
            instance=guard,
            tray_enabled=test_tray,
            configure_startup=False,
        )
        app.withdraw()
        app.update()
        notifications = []
        if app.tray:
            app.tray.notify = lambda message: notifications.append(message)
        ports = []
        reservations = []
        for _ in range(2):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
            reservations.append(sock)
        for sock in reservations:
            sock.close()
        for key, port in zip(("web", "ws"), ports):
            app.fields[key].set(str(port))
        opened = []
        state = None

        def pump(until, timeout=120):
            deadline = time.monotonic() + timeout
            while not until() and time.monotonic() < deadline:
                if app.closed:
                    break
                app.update()
                time.sleep(0.03)
            assert until(), app.output.get("1.0", "end") if not app.closed else "Unexpected window destruction"

        try:
            with patch.object(shutil, "which", return_value=None), patch.object(
                webbrowser, "open", side_effect=lambda url: opened.append(url)
            ):
                if test_tray:
                    pump(lambda: app.tray.ready.is_set(), 10)
                    assert app.tray.available, str(app.tray.failure)
                    assert app.set_startup(True, quiet=True)
                    assert startup.enabled() and startup.current().endswith("--startup")
                    manager.save(app.values())
                    assert read_json(manager.settings_path, {})["autostart"] is True
                    assert app.set_startup(False, quiet=True) and startup.current() is None
                app.autostart()
                pump(lambda: not app.busy)
                state = manager.active()
                if not state:
                    raise RuntimeError(app.output.get("1.0", "end"))
                external_check("127.0.0.1", *ports, lambda _: None)
                import http.client
                import hashlib

                metadata = project_metadata()[1]
                deep = max((name for name in metadata["files"] if name.startswith("www/")), key=len)
                connection = http.client.HTTPConnection("127.0.0.1", ports[0], timeout=15)
                try:
                    connection.request("GET", "/" + deep[4:])
                    response = connection.getresponse()
                    body = response.read()
                    assert response.status == 200 and hashlib.sha256(body).hexdigest() == metadata["files"][deep]["sha256"]
                finally:
                    connection.close()
                assert set(app.fields) == {"web", "ws"}
                original_ports = app.values()
                app.append_log("WS 端口：" + str(ports[1]), timestamp=True)
                app.change_language("en")
                app.update()
                import re

                assert all(not re.search(r"[\u4e00-\u9fff]", widget.cget("text")) for widget, source in app.text_widgets)
                assert "WS port: " + str(ports[1]) in app.output.get("1.0", "end")
                assert app.values() == original_ports and manager.active()["pid"] == state["pid"]
                assert read_json(manager.settings_path, {})["language"] == "en"
                if test_tray:
                    assert "Show window" in [entry.text for entry in app.tray.icon.menu.items]
                    assert "Running" in app.tray.icon.title
                app.change_language("zh")
                app.update()
                if test_tray:
                    assert "显示窗口" in [entry.text for entry in app.tray.icon.menu.items]
                app.change_language("en")
                app.update()
                assert manager.active()["pid"] == state["pid"]
                value = {
                    "bundled_project_files": metadata["file_count"],
                    "source": state["source"],
                    "node": state["node"],
                    "automatic_start": True,
                    "web_and_ws": True,
                    "deep_map_asset": True,
                    "project_directory_required": False,
                    "language_switching": True,
                    "language_does_not_restart_service": True,
                    "languages": ["zh", "en"],
                }
                if test_tray:
                    assert opened == [], opened
                    assert app.state() == "withdrawn"
                    app.show_window()
                    app.update()
                    app.close()
                    app.update()
                    assert app.state() == "withdrawn" and manager.active()["pid"] == state["pid"]
                    external_check("127.0.0.1", *ports, lambda _: None)
                    app.tray.send("show")
                    pump(lambda: app.state() != "withdrawn", 5)
                    app.tray.send("open")
                    pump(lambda: len(opened) == 1, 5)
                    app.close()
                    app.update()
                    second = SingleInstance(name=guard.name)
                    try:
                        assert not second.acquire(show=True)
                    finally:
                        second.close()
                    pump(lambda: app.state() != "withdrawn", 5)
                    assert manager.active()["pid"] == state["pid"]
                    app.tray.send("stop")
                    pump(lambda: not manager.active() and not app.busy, 20)
                    assert app.tray.available
                    app.tray.send("start")
                    pump(lambda: bool(manager.active()) and not app.busy)
                    external_check("127.0.0.1", *ports, lambda _: None)
                    tray = app.tray
                    app.tray.send("exit")
                    pump(lambda: app.closed, 20)
                    assert manager.active() is None and not tray.available and not tray.thread.is_alive()
                    value.update(
                        {
                            "tray_visible": True,
                            "close_hides_window": True,
                            "background_service_survives_close": True,
                            "tray_restore_open_stop_start_exit": True,
                            "login_startup_registry_roundtrip": True,
                            "silent_login_no_browser": True,
                            "single_instance_restore": True,
                            "full_exit_stops_service": True,
                        }
                    )
                else:
                    assert opened == ["http://127.0.0.1:" + str(ports[0])]
                    app.destroy()
                    reopened = LocalManager(manager.data)
                    assert reopened.active()["pid"] == state["pid"]
                    reopened.stop(lambda _: None)
                    assert reopened.active() is None
                    if manager.child is not None:
                        manager.child.wait(timeout=10)
                    value["reopen_stop"] = True
                restored = LocalApp(
                    auto_start=False,
                    manager=LocalManager(manager.data),
                    startup=startup,
                    tray_enabled=False,
                    configure_startup=False,
                )
                restored.withdraw()
                restored.update()
                try:
                    assert restored.language == "en" and "Windows Local" in restored.title()
                finally:
                    restored.destroy()
                value["language_persisted"] = True
                if test_tray:
                    value["tray_languages"] = True
                Path(output).write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        finally:
            manager.stop(lambda _: None)
            if manager.child is not None:
                manager.child.wait(timeout=10)
            app.destroy()
            guard.close()
            startup.set(False)
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, test_key)
            except FileNotFoundError:
                pass


def main():
    if len(sys.argv) == 3 and sys.argv[1] in ("--verify-local", "--verify-tray", "--self-test"):
        try:
            if sys.argv[1] != "--self-test":
                verify_local(sys.argv[2], test_tray=sys.argv[1] == "--verify-tray")
            else:
                app = LocalApp(auto_start=False, tray_enabled=False, configure_startup=False)
                app.withdraw()
                app.update()
                app.destroy()
                meta = json.loads((RESOURCE / "runtime-bundle/windows-manifest.json").read_text(encoding="utf-8"))
                assert file_sha(RESOURCE / "runtime-bundle" / meta["name"]) == meta["sha256"]
                Path(sys.argv[2]).write_text(
                    json.dumps(
                        {
                            "windows_local": True,
                            "runtime": meta["name"],
                            "fields": ["web", "ws"],
                            "bundled_project_files": project_metadata()[1]["file_count"],
                            "tray_and_login_startup": True,
                        }
                    ),
                    encoding="utf-8",
                )
        except Exception:
            import traceback

            Path(sys.argv[2]).write_text(
                json.dumps({"error": traceback.format_exc()}, ensure_ascii=False),
                encoding="utf-8",
            )
            raise SystemExit(1)
        return
    hidden = "--startup" in sys.argv[1:]
    instance = SingleInstance()
    try:
        if not instance.acquire(show=not hidden):
            return
        app = LocalApp(start_hidden=hidden, instance=instance)
        try:
            app.mainloop()
        finally:
            app.destroy()
    finally:
        instance.close()


if __name__ == "__main__":
    main()
