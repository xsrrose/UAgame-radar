"""
Npcap 网卡抓包工具入口（支持图形界面与命令行模式）。

用法：
    python main.py                              # 启动图形界面 (默认)
    python main.py --list                       # 列出所有可用 Npcap 网卡
    python main.py --cli -i 0                   # 命令行抓包（第 0 块网卡，全部 TCP/UDP）
    python main.py --cli -i 0 --port 443,53     # 仅查看经过 443 / 53 端口的包
    python main.py --cli -i 0 --proto tcp --out dump.pcap
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections import Counter
from typing import Dict, List, Optional, Tuple

from npcap_binding import NpcapError, NpcapLibrary
from packet_parser import ParsedPacket, parse_packet, write_pcap_file
from process_mapper import (
    ProcessSocketMapper,
    list_running_processes,
    matches_process_filter,
)
from sniffer_gui import format_bytes, parse_port_filter, run_gui
from tls_decryptor import TlsStreamDecryptor
from tls_mitm_proxy import LocalCAManager, TlsMitmProxy


def run_cli_list_processes() -> int:
    procs = list_running_processes()
    print(f"当前运行中的进程共 {len(procs)} 个:\n")
    print(f"  {'PID':>8}  进程名")
    print("  " + "-" * 40)
    for p in procs:
        if p.pid > 0:
            print(f"  {p.pid:>8}  {p.name}")
    return 0


def run_cli_list() -> int:
    try:
        npcap = NpcapLibrary()
        interfaces = npcap.list_interfaces()
    except NpcapError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1

    print(f"Npcap 版本: {npcap.version}")
    print(f"共检测到 {len(interfaces)} 块网卡:\n")
    for idx, iface in enumerate(interfaces):
        print(f"  [{idx}] {iface.display_name}")
        print(f"      设备名: {iface.name}")
    return 0


def run_cli_capture(
    iface_index: Optional[int],
    proto: str,
    port_expr: str,
    target_pid: Optional[int],
    target_process: Optional[str],
    keylog_path: Optional[str],
    tls_plain_only: bool,
    promisc: bool,
    count_limit: int,
    out_pcap: Optional[str],
) -> int:
    try:
        port_filter = parse_port_filter(port_expr) if port_expr else None
    except ValueError as exc:
        print(f"[错误] 端口过滤参数无效: {exc}", file=sys.stderr)
        return 1

    try:
        npcap = NpcapLibrary()
        interfaces = npcap.list_interfaces()
    except NpcapError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1

    if not interfaces:
        print("[错误] 未检测到可用网卡。", file=sys.stderr)
        return 1

    if iface_index is None:
        print("可用网卡列表:")
        for idx, iface in enumerate(interfaces):
            print(f"  [{idx}] {iface.display_name}")
        try:
            raw_choice = input("\n请输入要抓包的网卡编号: ").strip()
            iface_index = int(raw_choice)
        except (ValueError, EOFError, KeyboardInterrupt):
            print("\n已取消。")
            return 1

    if iface_index < 0 or iface_index >= len(interfaces):
        print(f"[错误] 网卡编号超出范围 (0 ~ {len(interfaces) - 1})。", file=sys.stderr)
        return 1

    iface = interfaces[iface_index]
    bpf_map = {"all": "tcp or udp", "tcp": "tcp", "udp": "udp"}
    bpf = bpf_map[proto]

    try:
        session = npcap.open_live(
            device_name=iface.name,
            snaplen=65535,
            promisc=promisc,
            timeout_ms=200,
            bpf_filter=bpf,
        )
    except NpcapError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1

    proc_mapper = ProcessSocketMapper()
    effective_keylog = keylog_path or os.environ.get("SSLKEYLOGFILE") or None
    tls_decryptor = TlsStreamDecryptor(effective_keylog)
    target_proc_lower = target_process.strip().lower() if target_process else None
    proc_desc = (
        f"PID={target_pid}"
        if target_pid is not None
        else (f"名称含 '{target_process}'" if target_proc_lower else "全部")
    )

    print(f"正在抓包: [{iface_index}] {iface.display_name}")
    print(
        f"协议过滤: {bpf} | 端口过滤: {port_expr or '全部'} | 目标进程: {proc_desc} "
        f"| TLS KeyLog: {effective_keylog or '未配置'} | 按 Ctrl+C 停止\n"
    )
    print(
        f"{'序号':>6}  {'时间':<12}  {'协议':<4}  {'所属进程':<22}  "
        f"{'源地址:端口':<22}  {'目标地址:端口':<22}  {'长度':>5}  详情"
    )
    print("-" * 132)

    total = 0
    tcp_cnt = 0
    udp_cnt = 0
    total_bytes = 0
    port_counts: Counter[Tuple[str, int]] = Counter()
    port_bytes: Dict[Tuple[str, int], int] = {}
    captured: List[ParsedPacket] = []

    try:
        while True:
            item = session.next_packet()
            if item is None:
                continue
            ts, wire_len, raw = item
            pkt = parse_packet(raw, ts, wire_len, session.datalink, index=total + 1)
            if pkt is None:
                continue
            proc_info = proc_mapper.lookup(
                pkt.protocol, pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port
            )
            if proc_info is not None:
                pkt.pid, pkt.process_name = proc_info

            if pkt.protocol == "TCP" and pkt.payload:
                tls_res = tls_decryptor.process_tcp_packet(
                    pkt.src_ip,
                    pkt.src_port,
                    pkt.dst_ip,
                    pkt.dst_port,
                    pkt.tcp_seq,
                    pkt.payload,
                )
                if tls_res is not None:
                    pkt.tls_info = tls_res.info
                    pkt.tls_sni = tls_res.sni
                    pkt.tls_plaintext = tls_res.plaintext

            if not matches_process_filter(
                pkt.pid, pkt.process_name, target_pid, target_proc_lower
            ):
                continue

            if tls_plain_only and not pkt.tls_plaintext:
                continue

            if port_filter is not None:
                if pkt.src_port not in port_filter and pkt.dst_port not in port_filter:
                    continue

            total += 1
            total_bytes += pkt.wire_len
            if pkt.protocol == "TCP":
                tcp_cnt += 1
            else:
                udp_cnt += 1

            for p in {pkt.src_port, pkt.dst_port}:
                key = (pkt.protocol, p)
                port_counts[key] += 1
                port_bytes[key] = port_bytes.get(key, 0) + pkt.wire_len

            if out_pcap:
                captured.append(pkt)

            print(
                f"{pkt.index:>6}  {pkt.time_str:<12}  {pkt.protocol:<4}  "
                f"{pkt.process_display:<22}  {pkt.src_endpoint:<22}  {pkt.dst_endpoint:<22}  "
                f"{pkt.wire_len:>5}  {pkt.info}"
            )
            if pkt.tls_plaintext:
                text_body = pkt.tls_plaintext[:1024].decode("utf-8", errors="replace").strip()
                if text_body:
                    print(f"        ↳ [TLS明文] {text_body}")

            if count_limit > 0 and total >= count_limit:
                break
    except KeyboardInterrupt:
        print("\n已停止抓包。")
    except NpcapError as exc:
        print(f"\n[抓包异常] {exc}", file=sys.stderr)
    finally:
        recv, drop, _ = session.get_stats()
        session.close()

    print("\n" + "=" * 60)
    print(f"总抓包数: {total} (TCP: {tcp_cnt}, UDP: {udp_cnt}) | 总流量: {format_bytes(total_bytes)}")
    print(f"Npcap 内核统计: 接收={recv}, 丢包={drop}")
    if port_counts:
        print("\n各端口经过包数 Top 15:")
        for (p_proto, p_num), cnt in port_counts.most_common(15):
            print(f"  {p_proto:<3} 端口 {p_num:<5} -> {cnt:>6} 包  ({format_bytes(port_bytes[(p_proto, p_num)])})")

    if out_pcap and captured:
        written = write_pcap_file(out_pcap, captured)
        print(f"\n已导出 {written} 个数据包到 {out_pcap}")

    return 0


def run_cli_mitm(
    mitm_port: int,
    target_pid: Optional[int],
    target_process: Optional[str],
) -> int:
    ca_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs")
    ca_manager = LocalCAManager(ca_dir)
    proc_mapper = ProcessSocketMapper()
    target_proc_lower = target_process.strip().lower() if target_process else None

    def on_packet(pkt: ParsedPacket) -> None:
        if not matches_process_filter(pkt.pid, pkt.process_name, target_pid, target_proc_lower):
            return
        print(
            f"[{pkt.index:>5}] {pkt.time_str} {pkt.process_display:<20} "
            f"{pkt.src_endpoint} -> {pkt.dst_endpoint} ({pkt.tls_sni}) {pkt.wire_len}B"
        )
        text = pkt.tls_plaintext[:1024].decode("utf-8", errors="replace").strip()
        if text:
            print(f"        ↳ {text}\n")

    proxy = TlsMitmProxy(
        ca_manager=ca_manager,
        on_packet=on_packet,
        process_resolver=proc_mapper.lookup,
        listen_host="127.0.0.1",
        listen_port=mitm_port,
    )
    actual_port = proxy.start()
    print(f"自建 CA 证书路径: {ca_manager.ca_cert_path}")
    print(f"TLS 中间人代理已启动: 127.0.0.1:{actual_port}")
    print("请信任 CA 证书并将浏览器/目标程序代理设为上述地址，按 Ctrl+C 停止。\n")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n已停止 MITM 代理。")
    finally:
        proxy.stop()
        ca_manager.cleanup()
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="基于 Npcap 的 TCP/UDP 网卡抓包工具")
    parser.add_argument("--list", action="store_true", help="列出本机所有可用 Npcap 网卡并退出")
    parser.add_argument("--list-processes", action="store_true", help="列出当前运行中的进程及 PID 并退出")
    parser.add_argument("--cli", action="store_true", help="使用命令行模式运行（默认启动图形界面）")
    parser.add_argument("-i", "--interface", type=int, default=None, help="命令行模式指定的网卡编号")
    parser.add_argument(
        "--proto",
        choices=("all", "tcp", "udp"),
        default="all",
        help="抓包协议过滤 (默认 all: TCP+UDP)",
    )
    parser.add_argument(
        "--port",
        default="",
        help="按端口号过滤，支持逗号与区间，例如 '443' 或 '80,443,8000-8010'",
    )
    parser.add_argument("--pid", type=int, default=None, help="仅捕获指定 PID 进程的流量")
    parser.add_argument(
        "--process",
        default=None,
        help="仅捕获指定进程名的流量（支持模糊匹配，如 chrome 或 python.exe）",
    )
    parser.add_argument(
        "--keylog",
        default=None,
        help="SSLKEYLOGFILE 路径，用于被动解密 TCP TLS 1.2/1.3 明文（默认读取环境变量 SSLKEYLOGFILE）",
    )
    parser.add_argument(
        "--tls-plain-only",
        action="store_true",
        help="仅输出已解密出 TLS 明文的数据包",
    )
    parser.add_argument(
        "--mitm",
        action="store_true",
        help="命令行模式直接启动自建 CA 证书 TLS 中间人代理抓包",
    )
    parser.add_argument(
        "--mitm-port",
        type=int,
        default=8888,
        help="TLS 中间人代理监听端口 (默认 8888)",
    )
    parser.add_argument("--no-promisc", action="store_true", help="关闭混杂模式")
    parser.add_argument("-c", "--count", type=int, default=0, help="抓满指定包数后自动停止 (0=无限)")
    parser.add_argument("--out", default=None, help="将抓到的包导出为标准 .pcap 文件")
    return parser


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()

    if args.list:
        return run_cli_list()
    if args.list_processes:
        return run_cli_list_processes()
    if args.mitm:
        return run_cli_mitm(
            mitm_port=args.mitm_port,
            target_pid=args.pid,
            target_process=args.process,
        )
    if args.cli:
        return run_cli_capture(
            iface_index=args.interface,
            proto=args.proto,
            port_expr=args.port,
            target_pid=args.pid,
            target_process=args.process,
            keylog_path=args.keylog,
            tls_plain_only=args.tls_plain_only,
            promisc=not args.no_promisc,
            count_limit=args.count,
            out_pcap=args.out,
        )

    run_gui()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
