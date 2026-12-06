"""
Npcap (wpcap.dll) ctypes 绑定模块。

直接使用 Windows 下的 Npcap 原生库进行网卡枚举、BPF 过滤与实时抓包，
无需额外安装第三方依赖。
"""

from __future__ import annotations

import ctypes
import os
import socket
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


# 常量定义
PCAP_ERRBUF_SIZE = 256
PCAP_NETMASK_UNKNOWN = 0xFFFFFFFF

# 常见数据链路层类型 (DLT)
DLT_NULL = 0        # BSD / Npcap Loopback
DLT_EN10MB = 1      # Ethernet (10Mb/100Mb/1Gb/...)
DLT_RAW = 12        # Raw IP
DLT_RAW_ALT = 101   # Raw IP (libpcap)
DLT_LINUX_SLL = 113

AF_INET = 2
AF_INET6 = 23


class NpcapError(RuntimeError):
    """Npcap 加载或调用错误。"""


class TimeVal(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_long),
        ("tv_usec", ctypes.c_long),
    ]


class PcapPktHdr(ctypes.Structure):
    _fields_ = [
        ("ts", TimeVal),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


class PcapStat(ctypes.Structure):
    _fields_ = [
        ("ps_recv", ctypes.c_uint32),
        ("ps_drop", ctypes.c_uint32),
        ("ps_ifdrop", ctypes.c_uint32),
    ]


class BpfProgram(ctypes.Structure):
    _fields_ = [
        ("bf_len", ctypes.c_uint32),
        ("bf_insns", ctypes.c_void_p),
    ]


class SockAddr(ctypes.Structure):
    _fields_ = [
        ("sa_family", ctypes.c_uint16),
        ("sa_data", ctypes.c_char * 14),
    ]


class SockAddrIn(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_uint16),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", ctypes.c_char * 8),
    ]


class SockAddrIn6(ctypes.Structure):
    _fields_ = [
        ("sin6_family", ctypes.c_uint16),
        ("sin6_port", ctypes.c_uint16),
        ("sin6_flowinfo", ctypes.c_uint32),
        ("sin6_addr", ctypes.c_ubyte * 16),
        ("sin6_scope_id", ctypes.c_uint32),
    ]


class PcapAddr(ctypes.Structure):
    pass


PcapAddr._fields_ = [
    ("next", ctypes.POINTER(PcapAddr)),
    ("addr", ctypes.POINTER(SockAddr)),
    ("netmask", ctypes.POINTER(SockAddr)),
    ("broadaddr", ctypes.POINTER(SockAddr)),
    ("dstaddr", ctypes.POINTER(SockAddr)),
]


class PcapIf(ctypes.Structure):
    pass


PcapIf._fields_ = [
    ("next", ctypes.POINTER(PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.POINTER(PcapAddr)),
    ("flags", ctypes.c_uint32),
]


@dataclass
class NetworkInterface:
    """网卡信息。"""

    name: str
    description: str
    ipv4_addrs: List[str] = field(default_factory=list)
    ipv6_addrs: List[str] = field(default_factory=list)
    flags: int = 0

    @property
    def display_name(self) -> str:
        desc = self.description or self.name
        addrs = self.ipv4_addrs or self.ipv6_addrs
        if addrs:
            return f"{desc} [{', '.join(addrs[:2])}]"
        return f"{desc} [无IP]"


def _decode_cstr(raw: Optional[bytes]) -> str:
    if not raw:
        return ""
    for enc in ("utf-8", "gbk", "mbcs", "latin-1"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", errors="replace")


def _extract_ip(sa_ptr: ctypes.POINTER(SockAddr)) -> Tuple[Optional[str], Optional[str]]:
    if not sa_ptr:
        return None, None
    family = sa_ptr.contents.sa_family
    if family == AF_INET:
        sin = ctypes.cast(sa_ptr, ctypes.POINTER(SockAddrIn)).contents
        ip_bytes = bytes(sin.sin_addr)
        return "ipv4", socket.inet_ntop(socket.AF_INET, ip_bytes)
    if family == AF_INET6:
        sin6 = ctypes.cast(sa_ptr, ctypes.POINTER(SockAddrIn6)).contents
        ip_bytes = bytes(sin6.sin6_addr)
        return "ipv6", socket.inet_ntop(socket.AF_INET6, ip_bytes)
    return None, None


class NpcapLibrary:
    """封装 wpcap.dll 的加载与底层 API 调用。"""

    _dll_dir_handles: List[object] = []

    def __init__(self) -> None:
        self._lib = self._load_wpcap()
        self._configure_signatures()

    @classmethod
    def _load_wpcap(cls) -> ctypes.CDLL:
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        npcap_dirs = [
            os.path.join(system_root, "System32", "Npcap"),
            os.path.join(system_root, "SysWOW64", "Npcap"),
        ]
        for d in npcap_dirs:
            dll_path = os.path.join(d, "wpcap.dll")
            if os.path.isfile(dll_path):
                if hasattr(os, "add_dll_directory"):
                    try:
                        cls._dll_dir_handles.append(os.add_dll_directory(d))
                    except OSError:
                        pass
                try:
                    return ctypes.CDLL(dll_path)
                except OSError as exc:
                    raise NpcapError(f"无法加载 {dll_path}: {exc}") from exc

        # 回退到系统默认搜索路径 (如已安装 WinPcap 兼容模式)
        try:
            return ctypes.CDLL("wpcap.dll")
        except OSError as exc:
            raise NpcapError(
                "未检测到 Npcap (wpcap.dll)。请先从 https://npcap.com/ 下载并安装 Npcap，"
                "安装时建议勾选 'Install Npcap in WinPcap API-compatible Mode'。"
            ) from exc

    def _configure_signatures(self) -> None:
        lib = self._lib

        lib.pcap_findalldevs.argtypes = [
            ctypes.POINTER(ctypes.POINTER(PcapIf)),
            ctypes.c_char_p,
        ]
        lib.pcap_findalldevs.restype = ctypes.c_int

        lib.pcap_freealldevs.argtypes = [ctypes.POINTER(PcapIf)]
        lib.pcap_freealldevs.restype = None

        lib.pcap_open_live.argtypes = [
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_char_p,
        ]
        lib.pcap_open_live.restype = ctypes.c_void_p

        lib.pcap_close.argtypes = [ctypes.c_void_p]
        lib.pcap_close.restype = None

        lib.pcap_compile.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(BpfProgram),
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_uint32,
        ]
        lib.pcap_compile.restype = ctypes.c_int

        lib.pcap_setfilter.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(BpfProgram),
        ]
        lib.pcap_setfilter.restype = ctypes.c_int

        lib.pcap_freecode.argtypes = [ctypes.POINTER(BpfProgram)]
        lib.pcap_freecode.restype = None

        lib.pcap_next_ex.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(PcapPktHdr)),
            ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
        ]
        lib.pcap_next_ex.restype = ctypes.c_int

        lib.pcap_datalink.argtypes = [ctypes.c_void_p]
        lib.pcap_datalink.restype = ctypes.c_int

        lib.pcap_stats.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(PcapStat),
        ]
        lib.pcap_stats.restype = ctypes.c_int

        lib.pcap_geterr.argtypes = [ctypes.c_void_p]
        lib.pcap_geterr.restype = ctypes.c_char_p

        lib.pcap_lib_version.argtypes = []
        lib.pcap_lib_version.restype = ctypes.c_char_p

    @property
    def version(self) -> str:
        return _decode_cstr(self._lib.pcap_lib_version())

    def list_interfaces(self) -> List[NetworkInterface]:
        alldevs = ctypes.POINTER(PcapIf)()
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        rc = self._lib.pcap_findalldevs(ctypes.byref(alldevs), errbuf)
        if rc == -1:
            raise NpcapError(f"枚举网卡失败: {_decode_cstr(errbuf.value)}")

        interfaces: List[NetworkInterface] = []
        try:
            cur = alldevs
            while cur:
                dev = cur.contents
                ipv4s: List[str] = []
                ipv6s: List[str] = []
                addr_ptr = dev.addresses
                while addr_ptr:
                    kind, ip_str = _extract_ip(addr_ptr.contents.addr)
                    if kind == "ipv4" and ip_str:
                        ipv4s.append(ip_str)
                    elif kind == "ipv6" and ip_str:
                        ipv6s.append(ip_str)
                    addr_ptr = addr_ptr.contents.next

                interfaces.append(
                    NetworkInterface(
                        name=_decode_cstr(dev.name),
                        description=_decode_cstr(dev.description),
                        ipv4_addrs=ipv4s,
                        ipv6_addrs=ipv6s,
                        flags=dev.flags,
                    )
                )
                cur = dev.next
        finally:
            if alldevs:
                self._lib.pcap_freealldevs(alldevs)

        return interfaces

    def open_live(
        self,
        device_name: str,
        snaplen: int = 65535,
        promisc: bool = True,
        timeout_ms: int = 200,
        bpf_filter: str = "tcp or udp",
    ) -> "NpcapSession":
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        handle = self._lib.pcap_open_live(
            device_name.encode("utf-8"),
            snaplen,
            1 if promisc else 0,
            timeout_ms,
            errbuf,
        )
        if not handle:
            raise NpcapError(
                f"打开网卡失败 ({device_name}): {_decode_cstr(errbuf.value)}。"
                "请确认已以管理员权限运行或 Npcap 允许非管理员抓包。"
            )

        session = NpcapSession(self._lib, handle)
        if bpf_filter:
            try:
                session.set_filter(bpf_filter)
            except NpcapError:
                session.close()
                raise
        return session


class NpcapSession:
    """单次网卡抓包会话。"""

    def __init__(self, lib: ctypes.CDLL, handle: ctypes.c_void_p) -> None:
        self._lib = lib
        self._handle = handle
        self._closed = False
        self.datalink: int = int(self._lib.pcap_datalink(self._handle))

    def set_filter(self, expression: str) -> None:
        if self._closed:
            raise NpcapError("抓包会话已关闭")
        prog = BpfProgram()
        rc = self._lib.pcap_compile(
            self._handle,
            ctypes.byref(prog),
            expression.encode("utf-8"),
            1,  # optimize
            PCAP_NETMASK_UNKNOWN,
        )
        if rc == -1:
            err = _decode_cstr(self._lib.pcap_geterr(self._handle))
            raise NpcapError(f"编译 BPF 过滤规则 '{expression}' 失败: {err}")
        try:
            rc = self._lib.pcap_setfilter(self._handle, ctypes.byref(prog))
            if rc == -1:
                err = _decode_cstr(self._lib.pcap_geterr(self._handle))
                raise NpcapError(f"设置 BPF 过滤规则 '{expression}' 失败: {err}")
        finally:
            self._lib.pcap_freecode(ctypes.byref(prog))

    def next_packet(self) -> Optional[Tuple[float, int, bytes]]:
        """
        读取下一个数据包。

        返回:
            (timestamp, wire_len, raw_bytes) 或超时时返回 None。
        异常:
            NpcapError: 发生读取错误。
        """
        if self._closed:
            return None
        header_ptr = ctypes.POINTER(PcapPktHdr)()
        data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
        rc = self._lib.pcap_next_ex(
            self._handle,
            ctypes.byref(header_ptr),
            ctypes.byref(data_ptr),
        )
        if rc == 1:
            hdr = header_ptr.contents
            ts = hdr.ts.tv_sec + hdr.ts.tv_usec / 1_000_000.0
            raw = ctypes.string_at(data_ptr, hdr.caplen)
            return ts, int(hdr.len), raw
        if rc == 0:
            return None
        if rc == -2:
            return None
        err = _decode_cstr(self._lib.pcap_geterr(self._handle))
        raise NpcapError(f"抓包读取错误: {err}")

    def get_stats(self) -> Tuple[int, int, int]:
        """返回 Npcap 内核统计 (received, dropped, if_dropped)。"""
        if self._closed:
            return 0, 0, 0
        stat = PcapStat()
        rc = self._lib.pcap_stats(self._handle, ctypes.byref(stat))
        if rc != 0:
            return 0, 0, 0
        return int(stat.ps_recv), int(stat.ps_drop), int(stat.ps_ifdrop)

    def close(self) -> None:
        if not self._closed and self._handle:
            self._closed = True
            self._lib.pcap_close(self._handle)
            self._handle = None
