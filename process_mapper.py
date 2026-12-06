"""
Windows 进程与 TCP/UDP 连接映射模块（纯 ctypes，零第三方依赖）。

通过调用 Windows 原生 API：
- kernel32.dll: CreateToolhelp32Snapshot / Process32FirstW / Process32NextW 枚举运行中进程
- iphlpapi.dll: GetExtendedTcpTable / GetExtendedUdpTable 获取 IPv4/IPv6 的 TCP/UDP 端口与 PID 归属
"""

from __future__ import annotations

import ctypes
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


# Windows API 常量
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_INSUFFICIENT_BUFFER = 122
NO_ERROR = 0

AF_INET = 2
AF_INET6 = 23

TCP_TABLE_OWNER_PID_ALL = 5
UDP_TABLE_OWNER_PID = 1


class ProcessEntry32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class MibTcpRowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("dwState", ctypes.c_uint32),
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwRemoteAddr", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


class MibTcp6RowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
        ("dwState", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


class MibUdpRowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


class MibUdp6RowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str

    @property
    def display_name(self) -> str:
        return f"{self.name} (PID {self.pid})"


def _ntohs_port(raw_port: int) -> int:
    return socket.ntohs(raw_port & 0xFFFF)


def _ipv4_from_dword(addr: int) -> str:
    return socket.inet_ntop(socket.AF_INET, struct.pack("<I", addr))


def _ipv6_from_bytes(addr_arr: ctypes.Array) -> str:
    return socket.inet_ntop(socket.AF_INET6, bytes(addr_arr))


def list_running_processes() -> List[ProcessInfo]:
    """枚举当前系统所有运行中的进程。"""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ProcessEntry32W)]
    kernel32.Process32FirstW.restype = ctypes.c_int
    kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ProcessEntry32W)]
    kernel32.Process32NextW.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE or not snap:
        return []

    procs: List[ProcessInfo] = []
    try:
        entry = ProcessEntry32W()
        entry.dwSize = ctypes.sizeof(ProcessEntry32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            procs.append(ProcessInfo(pid=int(entry.th32ProcessID), name=entry.szExeFile))
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)

    procs.sort(key=lambda p: (p.name.lower(), p.pid))
    return procs


def _fetch_tcp_table(
    iphlpapi: ctypes.WinDLL, family: int
) -> List[Tuple[str, int, str, int, int]]:
    """返回 [(local_ip, local_port, remote_ip, remote_port, pid), ...]。"""
    size = ctypes.c_uint32(0)
    rc = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
    if rc != ERROR_INSUFFICIENT_BUFFER or size.value == 0:
        return []

    buf = (ctypes.c_ubyte * (size.value + 4096))()
    size.value = len(buf)
    rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, family, TCP_TABLE_OWNER_PID_ALL, 0)
    if rc != NO_ERROR:
        return []

    num_entries = struct.unpack_from("<I", bytes(buf[:4]), 0)[0]
    row_cls = MibTcpRowOwnerPid if family == AF_INET else MibTcp6RowOwnerPid
    row_size = ctypes.sizeof(row_cls)
    base_addr = ctypes.addressof(buf) + 4

    rows: List[Tuple[str, int, str, int, int]] = []
    max_entries = (len(buf) - 4) // row_size
    for i in range(min(num_entries, max_entries)):
        row = row_cls.from_address(base_addr + i * row_size)
        if family == AF_INET:
            local_ip = _ipv4_from_dword(row.dwLocalAddr)
            remote_ip = _ipv4_from_dword(row.dwRemoteAddr)
        else:
            local_ip = _ipv6_from_bytes(row.ucLocalAddr)
            remote_ip = _ipv6_from_bytes(row.ucRemoteAddr)
        local_port = _ntohs_port(row.dwLocalPort)
        remote_port = _ntohs_port(row.dwRemotePort)
        rows.append((local_ip, local_port, remote_ip, remote_port, int(row.dwOwningPid)))
    return rows


def _fetch_udp_table(
    iphlpapi: ctypes.WinDLL, family: int
) -> List[Tuple[str, int, int]]:
    """返回 [(local_ip, local_port, pid), ...]。"""
    size = ctypes.c_uint32(0)
    rc = iphlpapi.GetExtendedUdpTable(None, ctypes.byref(size), False, family, UDP_TABLE_OWNER_PID, 0)
    if rc != ERROR_INSUFFICIENT_BUFFER or size.value == 0:
        return []

    buf = (ctypes.c_ubyte * (size.value + 4096))()
    size.value = len(buf)
    rc = iphlpapi.GetExtendedUdpTable(buf, ctypes.byref(size), False, family, UDP_TABLE_OWNER_PID, 0)
    if rc != NO_ERROR:
        return []

    num_entries = struct.unpack_from("<I", bytes(buf[:4]), 0)[0]
    row_cls = MibUdpRowOwnerPid if family == AF_INET else MibUdp6RowOwnerPid
    row_size = ctypes.sizeof(row_cls)
    base_addr = ctypes.addressof(buf) + 4

    rows: List[Tuple[str, int, int]] = []
    max_entries = (len(buf) - 4) // row_size
    for i in range(min(num_entries, max_entries)):
        row = row_cls.from_address(base_addr + i * row_size)
        if family == AF_INET:
            local_ip = _ipv4_from_dword(row.dwLocalAddr)
        else:
            local_ip = _ipv6_from_bytes(row.ucLocalAddr)
        local_port = _ntohs_port(row.dwLocalPort)
        rows.append((local_ip, local_port, int(row.dwOwningPid)))
    return rows


class ProcessSocketMapper:
    """
    维护 TCP/UDP 连接 -> (PID, 进程名) 的线程安全缓存映射。

    支持：
    - 定期刷新系统连接表与进程表
    - 未命中时按冷却时间即时刷新，捕获短连接
    - 已关闭连接保留短暂 TTL，保证 FIN/RST 尾包仍能归属到原进程
    """

    def __init__(
        self,
        refresh_interval: float = 0.4,
        miss_cooldown: float = 0.12,
        stale_ttl: float = 10.0,
    ) -> None:
        self._refresh_interval = refresh_interval
        self._miss_cooldown = miss_cooldown
        self._stale_ttl = stale_ttl
        self._lock = threading.Lock()
        self._last_refresh = 0.0

        self._iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        self._iphlpapi.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_int,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_uint32,
        ]
        self._iphlpapi.GetExtendedTcpTable.restype = ctypes.c_uint32

        self._iphlpapi.GetExtendedUdpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_int,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_uint32,
        ]
        self._iphlpapi.GetExtendedUdpTable.restype = ctypes.c_uint32

        self._pid_names: Dict[int, str] = {}
        # TCP 四元组 -> (pid, last_seen_monotonic)
        self._tcp_4tuple: Dict[Tuple[str, int, str, int], Tuple[int, float]] = {}
        # TCP 本地端点 (ip, port) -> (pid, last_seen)
        self._tcp_local: Dict[Tuple[str, int], Tuple[int, float]] = {}
        # UDP 本地端点 (ip, port) -> (pid, last_seen)
        self._udp_local: Dict[Tuple[str, int], Tuple[int, float]] = {}

        self.refresh(force=True)

    def refresh(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_refresh) < self._refresh_interval:
            return

        procs = list_running_processes()
        pid_names = {p.pid: p.name for p in procs}
        pid_names.setdefault(0, "System Idle Process")
        pid_names.setdefault(4, "System")

        tcp_rows = _fetch_tcp_table(self._iphlpapi, AF_INET) + _fetch_tcp_table(
            self._iphlpapi, AF_INET6
        )
        udp_rows = _fetch_udp_table(self._iphlpapi, AF_INET) + _fetch_udp_table(
            self._iphlpapi, AF_INET6
        )

        cutoff = now - self._stale_ttl
        with self._lock:
            self._pid_names = pid_names
            # 清理过期的旧记录
            self._tcp_4tuple = {k: v for k, v in self._tcp_4tuple.items() if v[1] >= cutoff}
            self._tcp_local = {k: v for k, v in self._tcp_local.items() if v[1] >= cutoff}
            self._udp_local = {k: v for k, v in self._udp_local.items() if v[1] >= cutoff}

            for lip, lport, rip, rport, pid in tcp_rows:
                self._tcp_local[(lip, lport)] = (pid, now)
                if rport != 0:
                    self._tcp_4tuple[(lip, lport, rip, rport)] = (pid, now)

            for lip, lport, pid in udp_rows:
                self._udp_local[(lip, lport)] = (pid, now)

            self._last_refresh = now

    def _lookup_unlocked(
        self, protocol: str, src_ip: str, src_port: int, dst_ip: str, dst_port: int
    ) -> Optional[Tuple[int, str]]:
        pid: Optional[int] = None
        if protocol == "TCP":
            hit = (
                self._tcp_4tuple.get((src_ip, src_port, dst_ip, dst_port))
                or self._tcp_4tuple.get((dst_ip, dst_port, src_ip, src_port))
                or self._tcp_local.get((src_ip, src_port))
                or self._tcp_local.get((dst_ip, dst_port))
                or self._tcp_local.get(("0.0.0.0", src_port))
                or self._tcp_local.get(("0.0.0.0", dst_port))
                or self._tcp_local.get(("::", src_port))
                or self._tcp_local.get(("::", dst_port))
            )
            if hit is not None:
                pid = hit[0]
        elif protocol == "UDP":
            hit = (
                self._udp_local.get((src_ip, src_port))
                or self._udp_local.get((dst_ip, dst_port))
                or self._udp_local.get(("0.0.0.0", src_port))
                or self._udp_local.get(("0.0.0.0", dst_port))
                or self._udp_local.get(("::", src_port))
                or self._udp_local.get(("::", dst_port))
            )
            if hit is not None:
                pid = hit[0]

        if pid is None:
            return None
        return pid, self._pid_names.get(pid, f"PID:{pid}")

    def lookup(
        self, protocol: str, src_ip: str, src_port: int, dst_ip: str, dst_port: int
    ) -> Optional[Tuple[int, str]]:
        """根据数据包五元组查找所属进程，返回 (pid, process_name) 或 None。"""
        now = time.monotonic()
        if (now - self._last_refresh) >= self._refresh_interval:
            self.refresh(force=True)

        with self._lock:
            result = self._lookup_unlocked(protocol, src_ip, src_port, dst_ip, dst_port)
        if result is not None:
            return result

        # 未命中时按冷却间隔即时刷新一次，尽可能捕获新建立的连接
        if (time.monotonic() - self._last_refresh) >= self._miss_cooldown:
            self.refresh(force=True)
            with self._lock:
                return self._lookup_unlocked(protocol, src_ip, src_port, dst_ip, dst_port)
        return None


def parse_process_filter(text: str) -> Tuple[Optional[int], Optional[str]]:
    """
    解析进程过滤条件。

    支持格式：
    - "" / "全部进程" -> (None, None)
    - "1234" -> (1234, None)
    - "chrome.exe (PID 1234)" -> (1234, None)
    - "chrome" / "python.exe" -> (None, "chrome")  (按进程名不区分大小写包含匹配)
    """
    cleaned = text.strip()
    if not cleaned or cleaned == "全部进程":
        return None, None
    if cleaned.isdigit():
        return int(cleaned), None
    if "(PID " in cleaned and cleaned.endswith(")"):
        pid_part = cleaned.rsplit("(PID ", 1)[1][:-1].strip()
        if pid_part.isdigit():
            return int(pid_part), None
    return None, cleaned.lower()


def matches_process_filter(
    pid: Optional[int],
    process_name: str,
    target_pid: Optional[int],
    target_name_lower: Optional[str],
) -> bool:
    """判断数据包的进程归属是否匹配目标进程过滤条件。"""
    if target_pid is None and target_name_lower is None:
        return True
    if target_pid is not None:
        return pid == target_pid
    if target_name_lower is not None:
        return bool(process_name) and target_name_lower in process_name.lower()
    return True
