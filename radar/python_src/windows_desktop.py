"""Windows login startup, single-instance signalling, and system tray integration."""

import ctypes
import hashlib
import os
import queue
import subprocess
import sys
import threading
import time
import winreg
from pathlib import Path
from ctypes import wintypes
from i18n import translate

RUN_KEY = r'Software\Microsoft\Windows\CurrentVersion\Run'
RUN_VALUE = 'RadarServerLocal'


class LoginStartup:
    def __init__(self, key=RUN_KEY, value=RUN_VALUE):
        self.key, self.value = key, value

    def command(self):
        if getattr(sys, 'frozen', False):
            args = [str(Path(sys.executable).resolve()), '--startup']
        else:
            python = Path(sys.executable)
            pythonw = python.with_name('pythonw.exe')
            args = [
                str(pythonw if pythonw.exists() else python),
                str(Path(__file__).with_name('local_windows.py').resolve()),
                '--startup',
            ]
        return subprocess.list2cmdline(args)

    def current(self):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.key) as key:
                return winreg.QueryValueEx(key, self.value)[0]
        except FileNotFoundError:
            return None

    def enabled(self):
        return self.current() == self.command()

    def restore(self, command):
        if command is None:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.key, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.DeleteValue(key, self.value)
            except FileNotFoundError:
                return
            return
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, self.key, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, self.value, 0, winreg.REG_SZ, command)

    def set(self, enabled):
        self.restore(self.command() if enabled else None)


class SingleInstance:
    def __init__(self, name=None):
        digest = hashlib.sha256(str(Path.home()).encode()).hexdigest()[:20]
        self.name = name or 'Local\\RadarLocal.' + digest
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.kernel.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        self.kernel.CreateMutexW.restype = wintypes.HANDLE
        self.kernel.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
        self.kernel.CreateEventW.restype = wintypes.HANDLE
        self.kernel.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
        self.kernel.OpenEventW.restype = wintypes.HANDLE
        self.kernel.SetEvent.argtypes = [wintypes.HANDLE]
        self.kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self.kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        self.mutex = None
        self.event = None
        self.primary = False

    def acquire(self, show=True):
        ctypes.set_last_error(0)
        self.mutex = self.kernel.CreateMutexW(None, False, self.name)
        error = ctypes.get_last_error()
        if not self.mutex:
            raise ctypes.WinError(error)
        self.primary = error != 183
        if self.primary:
            self.event = self.kernel.CreateEventW(None, False, False, self.name + '.show')
            if not self.event:
                error = ctypes.get_last_error()
                self.close()
                raise ctypes.WinError(error)
        elif show:
            for _ in range(20):
                event = self.kernel.OpenEventW(2, False, self.name + '.show')
                if event:
                    try:
                        self.kernel.SetEvent(event)
                    finally:
                        self.kernel.CloseHandle(event)
                    break
                time.sleep(0.05)
        return self.primary

    def consume_show(self):
        return bool(self.event and self.kernel.WaitForSingleObject(self.event, 0) == 0)

    def close(self):
        for name in ('event', 'mutex'):
            handle = getattr(self, name)
            if handle:
                self.kernel.CloseHandle(handle)
                setattr(self, name, None)


class SystemTray:
    def __init__(self, events, language='zh'):
        import pystray
        from PIL import Image, ImageDraw

        self.language = language
        self.events = events
        self.ready = threading.Event()
        self.failure = None
        self.stopping = False
        self.snapshot = {'running': False, 'busy': False, 'startup': False}
        image = Image.new('RGBA', (64, 64), (13, 25, 34, 255))
        draw = ImageDraw.Draw(image)
        for radius in (10, 20, 28):
            draw.ellipse((32 - radius, 32 - radius, 32 + radius, 32 + radius), outline=(50, 210, 145), width=2)
        draw.line((32, 32, 53, 12), fill=(145, 255, 205), width=4)
        draw.ellipse((39, 20, 46, 27), fill=(200, 255, 220))
        item = pystray.MenuItem

        def text(source):
            return lambda entry: translate(source, self.language)

        self.icon = pystray.Icon(
            'RadarServerLocal',
            image,
            translate('RadarServer · 准备中', self.language),
            pystray.Menu(
                item(text('显示窗口'), lambda icon, entry: self.send('show'), default=True),
                item(
                    text('打开网页'),
                    lambda icon, entry: self.send('open'),
                    enabled=lambda entry: self.snapshot['running'],
                ),
                item(
                    text('启动服务'),
                    lambda icon, entry: self.send('start'),
                    enabled=lambda entry: not self.snapshot['running'] and not self.snapshot['busy'],
                ),
                item(
                    text('停止服务'),
                    lambda icon, entry: self.send('stop'),
                    enabled=lambda entry: self.snapshot['running'] and not self.snapshot['busy'],
                ),
                pystray.Menu.SEPARATOR,
                item(
                    text('开机自启'),
                    lambda icon, entry: self.send('toggle-startup'),
                    checked=lambda entry: self.snapshot['startup'],
                ),
                pystray.Menu.SEPARATOR,
                item(
                    text('退出（停止服务）'),
                    lambda icon, entry: self.send('exit'),
                    enabled=lambda entry: not self.snapshot['busy'],
                ),
            ),
        )
        self.thread = threading.Thread(target=self.run, name='RadarLocalTray', daemon=True)
        self.thread.start()

    def send(self, action):
        self.events.put(('tray', action))

    def run(self):
        def setup(icon):
            try:
                if not self.stopping:
                    icon.visible = True
                else:
                    icon.stop()
            except Exception as error:
                self.failure = error
                icon.stop()
            finally:
                self.ready.set()
                self.events.put(('tray-ready', self.failure))

        try:
            self.icon.run(setup=setup)
        except Exception as error:
            self.failure = error
            self.ready.set()
            self.events.put(('tray-error', str(error)))
        finally:
            if not self.stopping and self.failure is None:
                self.failure = RuntimeError('系统托盘意外停止')
                self.events.put(('tray-error', str(self.failure)))

    @property
    def available(self):
        return self.ready.is_set() and self.failure is None and self.icon.visible and not self.stopping

    def update(self, running, busy, startup, language=None):
        if language in ('zh', 'en'):
            self.language = language
        value = {
            'running': bool(running),
            'busy': bool(busy),
            'startup': bool(startup),
            'language': self.language,
        }
        title = 'RadarServer · ' + translate('运行中' if running else '未运行', self.language)
        if value != self.snapshot or self.icon.title != title:
            self.snapshot = value
            if self.available:
                self.icon.title = title
                self.icon.update_menu()

    def notify(self, message):
        if self.available:
            try:
                self.icon.notify(translate(message, self.language), 'RadarServer')
            except Exception:
                pass

    def stop(self):
        if self.stopping:
            return
        self.stopping = True
        try:
            self.icon.stop()
        finally:
            if self.thread is not threading.current_thread():
                self.thread.join(timeout=2)
