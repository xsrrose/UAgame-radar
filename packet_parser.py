"""
网络数据包解析模块。

支持：
- 链路层：Ethernet II (含 802.1Q / QinQ VLAN)、Npcap Loopback (DLT_NULL)、Raw IP (DLT_RAW)、Linux SLL
- 网络层：IPv4 (含可选项)、IPv6 (含常见扩展头)
- 传输层：TCP (标志位、序列号、确认号、窗口、负载)、UDP (长度、校验和、负载)
- 辅助功能：Hex+ASCII 转储、标准 libpcap (.pcap) 文件导出
"""

from __future__ import annotations

import datetime
import socket
import struct
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

from npcap_binding import DLT_EN10MB, DLT_LINUX_SLL, DLT_NULL, DLT_RAW, DLT_RAW_ALT


ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
ETH_P_VLAN = 0x8100
ETH_P_QINQ = 0x88A8

IPPROTO_TCP = 6
IPPROTO_UDP = 17

# IPv6 扩展头 Next Header 值
IPV6_EXT_HEADERS = {0, 43, 44, 60}

TCP_FLAG_NAMES = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)


@dataclass
class ParsedPacket:
    """解析后的 TCP/UDP 数据包结构。"""

    index: int
    timestamp: float
    wire_len: int
    datalink: int
    protocol: str          # "TCP" 或 "UDP"
    ip_version: int        # 4 或 6
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    ttl: int
    src_mac: str
    dst_mac: str
    # TCP 专属字段
    tcp_flags: int = 0
    tcp_flags_str: str = ""
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_window: int = 0
    # UDP 专属字段
    udp_len: int = 0
    # 负载与原始字节
    payload: bytes = b""
    raw_data: bytes = b""
    # 进程归属（Windows iphlpapi 映射）
    pid: Optional[int] = None
    process_name: str = ""
    # TLS 元数据与解密明文
    tls_info: str = ""
    tls_sni: str = ""
    tls_plaintext: bytes = b""

    @property
    def process_display(self) -> str:
        if self.pid is None:
            return "-"
        if self.process_name:
            return f"{self.process_name} ({self.pid})"
        return f"PID:{self.pid}"

    @property
    def time_str(self) -> str:
        dt = datetime.datetime.fromtimestamp(self.timestamp)
        return dt.strftime("%H:%M:%S.%f")[:-3]

    @property
    def src_endpoint(self) -> str:
        if self.ip_version == 6:
            return f"[{self.src_ip}]:{self.src_port}"
        return f"{self.src_ip}:{self.src_port}"

    @property
    def dst_endpoint(self) -> str:
        if self.ip_version == 6:
            return f"[{self.dst_ip}]:{self.dst_port}"
        return f"{self.dst_ip}:{self.dst_port}"

    @property
    def info(self) -> str:
        if self.tls_plaintext:
            sni_tag = f"[{self.tls_sni}] " if self.tls_sni else ""
            preview = payload_preview(self.tls_plaintext, max_chars=72)
            return f"[TLS明文 {len(self.tls_plaintext)}B] {sni_tag}{preview}"
        if self.tls_info:
            return self.tls_info

        if self.protocol == "TCP":
            flags = f"[{self.tcp_flags_str}]" if self.tcp_flags_str else "[]"
            base = (
                f"{flags} Seq={self.tcp_seq} Ack={self.tcp_ack} "
                f"Win={self.tcp_window} Len={len(self.payload)}"
            )
        else:
            base = f"Len={len(self.payload)} (UDP总长={self.udp_len})"

        preview = payload_preview(self.payload, max_chars=48)
        if preview:
            return f"{base} | {preview}"
        return base

    def format_detail(self) -> str:
        lines = [
            f"=== 数据包 #{self.index} ===",
            f"捕获时间: {datetime.datetime.fromtimestamp(self.timestamp).strftime('%Y-%m-%d %H:%M:%S.%f')}",
            f"所属进程: {self.process_display}",
            f"帧长度  : 捕获 {len(self.raw_data)} 字节 / 线上 {self.wire_len} 字节 (DLT={self.datalink})",
        ]
        if self.src_mac or self.dst_mac:
            lines.append(f"链路层  : {self.src_mac} -> {self.dst_mac}")
        lines.append(
            f"网络层  : IPv{self.ip_version}  {self.src_ip} -> {self.dst_ip}  (TTL/HopLimit={self.ttl})"
        )
        if self.protocol == "TCP":
            lines.append(
                f"传输层  : TCP  {self.src_port} -> {self.dst_port}  "
                f"Flags=[{self.tcp_flags_str}] (0x{self.tcp_flags:02x})  "
                f"Seq={self.tcp_seq}  Ack={self.tcp_ack}  Win={self.tcp_window}"
            )
        else:
            lines.append(
                f"传输层  : UDP  {self.src_port} -> {self.dst_port}  "
                f"UDP长度={self.udp_len}  负载长度={len(self.payload)}"
            )
        lines.append(f"负载大小: {len(self.payload)} 字节")
        if self.tls_info or self.tls_sni:
            sni_part = f" (SNI={self.tls_sni})" if self.tls_sni else ""
            lines.append(f"TLS 状态: {self.tls_info}{sni_part}")
        if self.tls_plaintext:
            lines.append("")
            lines.append(f"--- TLS 解密明文 ({len(self.tls_plaintext)} 字节 / UTF-8 文本) ---")
            decoded = self.tls_plaintext[:8192].decode("utf-8", errors="replace")
            lines.append(decoded)
            if len(self.tls_plaintext) > 8192:
                lines.append(f"... (已截断，共 {len(self.tls_plaintext)} 字节)")
            lines.append("")
            lines.append("--- TLS 解密明文十六进制 (Hex / ASCII) ---")
            lines.append(format_hex_dump(self.tls_plaintext))
        elif self.payload:
            lines.append("")
            lines.append("--- 负载文本预览 ---")
            lines.append(payload_preview(self.payload, max_chars=256))
        lines.append("")
        lines.append("--- 原始帧十六进制 (Hex / ASCII) ---")
        lines.append(format_hex_dump(self.raw_data))
        return "\n".join(lines)


def _format_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _format_tcp_flags(flags: int) -> str:
    return ",".join(name for bit, name in TCP_FLAG_NAMES if flags & bit)


def payload_preview(payload: bytes, max_chars: int = 64) -> str:
    if not payload:
        return ""
    sample = payload[:max_chars]
    chars = []
    for b in sample:
        if 32 <= b <= 126:
            chars.append(chr(b))
        elif b in (9, 10, 13):
            chars.append(" ")
        else:
            chars.append(".")
    text = "".join(chars).strip()
    if len(payload) > max_chars:
        text += "..."
    return text


def format_hex_dump(data: bytes, width: int = 16, max_bytes: int = 4096) -> str:
    """将二进制数据格式化为类似 Wireshark 的十六进制 + ASCII 视图。"""
    truncated = len(data) > max_bytes
    view = data[:max_bytes]
    lines: List[str] = []
    for offset in range(0, len(view), width):
        chunk = view[offset : offset + width]
        hex_left = " ".join(f"{b:02x}" for b in chunk[:8])
        hex_right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{hex_left:<23}  {hex_right:<23}"
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part}  |{ascii_part}|")
    if truncated:
        lines.append(f"... (已截断，共 {len(data)} 字节)")
    return "\n".join(lines)


def _strip_link_layer(
    raw: bytes, datalink: int
) -> Optional[Tuple[int, int, str, str]]:
    """
    剥离链路层头部，返回 (ethertype, offset, src_mac, dst_mac)。
    ethertype 为 ETH_P_IP 或 ETH_P_IPV6。
    """
    if datalink == DLT_EN10MB:
        if len(raw) < 14:
            return None
        dst_mac = _format_mac(raw[0:6])
        src_mac = _format_mac(raw[6:12])
        ethertype = struct.unpack("!H", raw[12:14])[0]
        offset = 14
        # 支持多层 VLAN 标签 (802.1Q / QinQ)
        while ethertype in (ETH_P_VLAN, ETH_P_QINQ):
            if len(raw) < offset + 4:
                return None
            ethertype = struct.unpack("!H", raw[offset + 2 : offset + 4])[0]
            offset += 4
        return ethertype, offset, src_mac, dst_mac

    if datalink == DLT_NULL:
        if len(raw) < 4:
            return None
        # Windows Npcap Loopback 使用主机字节序 (little-endian) 的 AF_INET / AF_INET6
        family = struct.unpack("<I", raw[0:4])[0]
        if family == 2:
            return ETH_P_IP, 4, "", ""
        if family in (23, 24, 28, 30):
            return ETH_P_IPV6, 4, "", ""
        # 兼容大端
        family_be = struct.unpack("!I", raw[0:4])[0]
        if family_be == 2:
            return ETH_P_IP, 4, "", ""
        if family_be in (23, 24, 28, 30):
            return ETH_P_IPV6, 4, "", ""
        return None

    if datalink in (DLT_RAW, DLT_RAW_ALT):
        if len(raw) < 1:
            return None
        ver = raw[0] >> 4
        if ver == 4:
            return ETH_P_IP, 0, "", ""
        if ver == 6:
            return ETH_P_IPV6, 0, "", ""
        return None

    if datalink == DLT_LINUX_SLL:
        if len(raw) < 16:
            return None
        ethertype = struct.unpack("!H", raw[14:16])[0]
        return ethertype, 16, "", ""

    return None


def _parse_ipv4(
    raw: bytes, offset: int
) -> Optional[Tuple[int, str, str, int, int, int]]:
    """返回 (ip_proto, src_ip, dst_ip, ttl, l4_offset, l4_end)。"""
    if len(raw) < offset + 20:
        return None
    ver_ihl = raw[offset]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(raw) < offset + ihl:
        return None
    total_len = struct.unpack("!H", raw[offset + 2 : offset + 4])[0]
    ttl = raw[offset + 8]
    proto = raw[offset + 9]
    src_ip = socket.inet_ntop(socket.AF_INET, raw[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntop(socket.AF_INET, raw[offset + 16 : offset + 20])
    l4_offset = offset + ihl
    l4_end = min(len(raw), offset + total_len) if total_len >= ihl else len(raw)
    return proto, src_ip, dst_ip, ttl, l4_offset, l4_end


def _parse_ipv6(
    raw: bytes, offset: int
) -> Optional[Tuple[int, str, str, int, int, int]]:
    """返回 (next_header, src_ip, dst_ip, hop_limit, l4_offset, l4_end)。"""
    if len(raw) < offset + 40:
        return None
    if (raw[offset] >> 4) != 6:
        return None
    payload_len = struct.unpack("!H", raw[offset + 4 : offset + 6])[0]
    next_hdr = raw[offset + 6]
    hop_limit = raw[offset + 7]
    src_ip = socket.inet_ntop(socket.AF_INET6, raw[offset + 8 : offset + 24])
    dst_ip = socket.inet_ntop(socket.AF_INET6, raw[offset + 24 : offset + 40])
    pos = offset + 40
    end = min(len(raw), pos + payload_len) if payload_len > 0 else len(raw)

    # 跳过常见 IPv6 扩展头
    while next_hdr in IPV6_EXT_HEADERS:
        if next_hdr == 44:  # Fragment Header 固定 8 字节
            if pos + 8 > end:
                return None
            next_hdr = raw[pos]
            pos += 8
        else:
            if pos + 2 > end:
                return None
            next_hdr = raw[pos]
            ext_len = (raw[pos + 1] + 1) * 8
            if pos + ext_len > end:
                return None
            pos += ext_len

    return next_hdr, src_ip, dst_ip, hop_limit, pos, end


def parse_packet(
    raw: bytes,
    timestamp: float,
    wire_len: int,
    datalink: int,
    index: int = 0,
) -> Optional[ParsedPacket]:
    """解析单个原始数据包，仅返回 TCP 或 UDP 数据包，其余返回 None。"""
    link = _strip_link_layer(raw, datalink)
    if link is None:
        return None
    ethertype, l3_offset, src_mac, dst_mac = link

    if ethertype == ETH_P_IP:
        ip_version = 4
        ip_info = _parse_ipv4(raw, l3_offset)
    elif ethertype == ETH_P_IPV6:
        ip_version = 6
        ip_info = _parse_ipv6(raw, l3_offset)
    else:
        return None

    if ip_info is None:
        return None

    proto, src_ip, dst_ip, ttl, l4_offset, l4_end = ip_info

    if proto == IPPROTO_TCP:
        if l4_end - l4_offset < 20:
            return None
        src_port, dst_port, seq, ack, offset_flags, window = struct.unpack(
            "!HHIIHH", raw[l4_offset : l4_offset + 16]
        )
        data_offset = ((offset_flags >> 12) & 0x0F) * 4
        if data_offset < 20 or l4_offset + data_offset > l4_end:
            data_offset = min(max(data_offset, 20), l4_end - l4_offset)
        flags = offset_flags & 0xFF
        payload = raw[l4_offset + data_offset : l4_end]
        return ParsedPacket(
            index=index,
            timestamp=timestamp,
            wire_len=wire_len,
            datalink=datalink,
            protocol="TCP",
            ip_version=ip_version,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            ttl=ttl,
            src_mac=src_mac,
            dst_mac=dst_mac,
            tcp_flags=flags,
            tcp_flags_str=_format_tcp_flags(flags),
            tcp_seq=seq,
            tcp_ack=ack,
            tcp_window=window,
            payload=payload,
            raw_data=raw,
        )

    if proto == IPPROTO_UDP:
        if l4_end - l4_offset < 8:
            return None
        src_port, dst_port, udp_len, _checksum = struct.unpack(
            "!HHHH", raw[l4_offset : l4_offset + 8]
        )
        payload_end = min(l4_end, l4_offset + udp_len) if udp_len >= 8 else l4_end
        payload = raw[l4_offset + 8 : payload_end]
        return ParsedPacket(
            index=index,
            timestamp=timestamp,
            wire_len=wire_len,
            datalink=datalink,
            protocol="UDP",
            ip_version=ip_version,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            ttl=ttl,
            src_mac=src_mac,
            dst_mac=dst_mac,
            udp_len=udp_len,
            payload=payload,
            raw_data=raw,
        )

    return None


def write_pcap_file(filepath: str, packets: Iterable[ParsedPacket], datalink: int = DLT_EN10MB) -> int:
    """将捕获的数据包导出为标准 Wireshark 兼容的 .pcap 文件，返回导出数量。"""
    count = 0
    pkt_list = list(packets)
    if pkt_list:
        datalink = pkt_list[0].datalink
    with open(filepath, "wb") as f:
        # Global Header (24 bytes): magic, v2.4, tz, sigfigs, snaplen, network
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, datalink))
        for pkt in pkt_list:
            sec = int(pkt.timestamp)
            usec = int((pkt.timestamp - sec) * 1_000_000)
            caplen = len(pkt.raw_data)
            f.write(struct.pack("<IIII", sec, usec, caplen, pkt.wire_len))
            f.write(pkt.raw_data)
            count += 1
    return count
