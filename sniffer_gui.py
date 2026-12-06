"""
Npcap TCP/UDP 抓包工具图形界面 (Tkinter)。

功能：
- 下拉选择本机 Npcap 网卡（支持刷新与混杂模式）
- 实时统计总抓包数、TCP/UDP 包数、活跃端口数、总字节数、实时速率与内核丢包数
- 左侧“端口列表”实时汇总每个端口经过的包数与字节数，点击任意端口即可查看经过该端口的每一个数据包
- 支持按协议（TCP+UDP / 仅TCP / 仅UDP）及端口号（如 443 或 80,443）过滤
- 点击数据包查看详细头部解析与十六进制/ASCII 转储
- 支持导出标准 .pcap 文件（可用 Wireshark 打开）
"""

from __future__ import annotations

import os
import queue
import subprocess
import threading
import time
import tkinter as tk
from collections import deque
from dataclasses import dataclass
from tkinter import filedialog, messagebox, ttk
from typing import Deque, Dict, List, Optional, Set, Tuple

from npcap_binding import NetworkInterface, NpcapError, NpcapLibrary, NpcapSession
from packet_parser import ParsedPacket, parse_packet, write_pcap_file
from process_mapper import (
    ProcessInfo,
    ProcessSocketMapper,
    list_running_processes,
    matches_process_filter,
    parse_process_filter,
)
from tls_decryptor import TlsStreamDecryptor
from tls_mitm_proxy import LocalCAManager, TlsMitmProxy


MAX_STORED_PACKETS = 50_000
MAX_TREE_ROWS = 5_000


@dataclass
class PortStat:
    protocol: str
    port: int
    packets: int = 0
    bytes_total: int = 0


def format_bytes(num: int) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    val = float(num)
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num} B"


def parse_port_filter(text: str) -> Optional[Set[int]]:
    """解析端口过滤文本，例如 '443' 或 '80, 443, 53' 或 '8000-8010'。"""
    cleaned = text.strip()
    if not cleaned:
        return None
    ports: Set[int] = set()
    for part in cleaned.replace("，", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            pieces = part.split("-", 1)
            start, end = int(pieces[0].strip()), int(pieces[1].strip())
            if not (0 <= start <= 65535 and 0 <= end <= 65535 and start <= end):
                raise ValueError(f"无效端口范围: {part}")
            if end - start > 10000:
                raise ValueError(f"端口范围过大: {part}")
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if not (0 <= p <= 65535):
                raise ValueError(f"端口号超出范围 (0-65535): {p}")
            ports.add(p)
    return ports or None


def filter_process_list(processes: List[ProcessInfo], keyword: str) -> List[ProcessInfo]:
    """按进程名或 PID 关键字筛选进程列表（不区分大小写）。"""
    kw = keyword.strip().lower()
    active = [p for p in processes if p.pid > 0]
    if not kw:
        return active
    return [p for p in active if kw in p.name.lower() or kw in str(p.pid)]


class SnifferApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Npcap 网卡抓包工具 (TCP / UDP 端口流量监控)")
        self.root.geometry("1280x780")
        self.root.minsize(980, 620)

        self.npcap: Optional[NpcapLibrary] = None
        self.interfaces: List[NetworkInterface] = []
        self.processes: List[ProcessInfo] = []
        self._proc_mapper = ProcessSocketMapper()
        self._tls_decryptor = TlsStreamDecryptor(os.environ.get("SSLKEYLOGFILE") or None)
        self._ca_manager = LocalCAManager(os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs"))
        self._mitm_proxy: Optional[TlsMitmProxy] = None
        self._seq_lock = threading.Lock()
        self._pkt_seq = 0

        # 抓包运行状态
        self._capture_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._session_lock = threading.Lock()
        self._session: Optional[NpcapSession] = None
        self._pkt_queue: "queue.Queue[ParsedPacket]" = queue.Queue(maxsize=20_000)
        self._capture_error: Optional[str] = None
        self._running = False

        # 数据存储与统计
        self._packets: Deque[ParsedPacket] = deque(maxlen=MAX_STORED_PACKETS)
        self._packet_by_id: Dict[int, ParsedPacket] = {}
        self._port_stats: Dict[Tuple[str, int], PortStat] = {}
        self._selected_port_key: Optional[Tuple[str, int]] = None  # None = 全部端口
        self._port_filter_set: Optional[Set[int]] = None
        self._target_pid: Optional[int] = None
        self._target_proc_name: Optional[str] = None
        # 供抓包线程直接读取的不可变二元组 (target_pid, target_name_lower)，实现抓包阶段直接只抓该进程
        self._capture_process_target: Tuple[Optional[int], Optional[str]] = (None, None)

        self._total_count = 0
        self._tcp_count = 0
        self._udp_count = 0
        self._tls_plain_count = 0
        self._total_bytes = 0
        self._displayed_count = 0
        self._last_rate_time = time.monotonic()
        self._last_rate_count = 0
        self._current_pps = 0.0
        self._last_port_refresh = 0.0

        # Tk 变量
        self.iface_var = tk.StringVar()
        self.proto_var = tk.StringVar(value="TCP + UDP")
        self.port_filter_var = tk.StringVar()
        self.proc_search_var = tk.StringVar()
        self.process_filter_var = tk.StringVar(value="全部进程")
        self.proc_match_hint_var = tk.StringVar(value="")
        self.mitm_port_var = tk.StringVar(value="8888")
        self.mitm_status_var = tk.StringVar(
            value="未启动（启动后将代理设为 127.0.0.1:8888 即可抓 HTTPS/TLS 明文）"
        )
        self.tls_plain_only_var = tk.BooleanVar(value=False)
        self.promisc_var = tk.BooleanVar(value=True)
        self.autoscroll_var = tk.BooleanVar(value=True)

        self.status_var = tk.StringVar(value="就绪")
        self.stats_total_var = tk.StringVar(value="总抓包数: 0")
        self.stats_tcp_var = tk.StringVar(value="TCP: 0")
        self.stats_udp_var = tk.StringVar(value="UDP: 0")
        self.stats_tls_var = tk.StringVar(value="TLS明文: 0")
        self.stats_ports_var = tk.StringVar(value="活跃端口: 0")
        self.stats_bytes_var = tk.StringVar(value="总流量: 0 B")
        self.stats_rate_var = tk.StringVar(value="速率: 0 pkt/s")
        self.stats_kernel_var = tk.StringVar(value="内核接收/丢包: 0 / 0")
        self.active_filter_label_var = tk.StringVar(value="当前查看: 全部端口")

        self._build_ui()
        self._refresh_processes()
        self._init_npcap()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._ui_tick)

    def _build_ui(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass

        # 1. 顶部控制栏
        top_frame = ttk.Frame(self.root, padding=(10, 8, 10, 4))
        top_frame.pack(fill=tk.X)

        ttk.Label(top_frame, text="选择网卡:").pack(side=tk.LEFT)
        self.iface_combo = ttk.Combobox(
            top_frame,
            textvariable=self.iface_var,
            state="readonly",
            width=48,
        )
        self.iface_combo.pack(side=tk.LEFT, padx=(4, 6), fill=tk.X, expand=True)

        self.refresh_btn = ttk.Button(top_frame, text="刷新网卡", command=self._refresh_interfaces)
        self.refresh_btn.pack(side=tk.LEFT, padx=(0, 10))

        ttk.Label(top_frame, text="协议:").pack(side=tk.LEFT)
        self.proto_combo = ttk.Combobox(
            top_frame,
            textvariable=self.proto_var,
            values=("TCP + UDP", "仅 TCP", "仅 UDP"),
            state="readonly",
            width=11,
        )
        self.proto_combo.pack(side=tk.LEFT, padx=(4, 10))
        self.proto_combo.bind("<<ComboboxSelected>>", lambda _e: self._rebuild_packet_tree())

        ttk.Label(top_frame, text="端口过滤:").pack(side=tk.LEFT)
        self.port_entry = ttk.Entry(top_frame, textvariable=self.port_filter_var, width=14)
        self.port_entry.pack(side=tk.LEFT, padx=(4, 4))
        self.port_entry.bind("<Return>", lambda _e: self._apply_filters())

        ttk.Button(top_frame, text="应用", width=6, command=self._apply_filters).pack(
            side=tk.LEFT, padx=(0, 4)
        )

        # 第二行：进程搜索筛选 + 指定抓包进程（抓包阶段直接只抓该进程）
        proc_frame = ttk.Frame(self.root, padding=(10, 2, 10, 4))
        proc_frame.pack(fill=tk.X)

        ttk.Label(proc_frame, text="搜索进程:").pack(side=tk.LEFT)
        self.proc_search_entry = ttk.Entry(
            proc_frame,
            textvariable=self.proc_search_var,
            width=18,
        )
        self.proc_search_entry.pack(side=tk.LEFT, padx=(4, 8))
        self.proc_search_var.trace_add("write", lambda *_args: self._on_process_search_change())

        ttk.Label(proc_frame, text="抓包进程:").pack(side=tk.LEFT)
        self.proc_combo = ttk.Combobox(
            proc_frame,
            textvariable=self.process_filter_var,
            state="normal",
            width=32,
        )
        self.proc_combo.pack(side=tk.LEFT, padx=(4, 6))
        self.proc_combo.bind("<<ComboboxSelected>>", lambda _e: self._apply_process_target())
        self.proc_combo.bind("<Return>", lambda _e: self._apply_process_target())

        ttk.Button(proc_frame, text="刷新进程", command=self._refresh_processes).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(proc_frame, text="设为抓包目标", command=self._apply_process_target).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(proc_frame, text="抓全部进程", command=self._reset_process_filter).pack(
            side=tk.LEFT, padx=(0, 8)
        )
        ttk.Label(
            proc_frame,
            textvariable=self.proc_match_hint_var,
            foreground="#0b5394",
        ).pack(side=tk.LEFT)

        # 第三行：自建证书 TLS 中间人代理 (MITM)
        tls_frame = ttk.Frame(self.root, padding=(10, 2, 10, 4))
        tls_frame.pack(fill=tk.X)

        ttk.Label(tls_frame, text="TLS 中间人代理 (自建CA):").pack(side=tk.LEFT)
        ttk.Label(tls_frame, text="端口:").pack(side=tk.LEFT, padx=(6, 2))
        self.mitm_port_entry = ttk.Entry(tls_frame, textvariable=self.mitm_port_var, width=7)
        self.mitm_port_entry.pack(side=tk.LEFT, padx=(0, 6))

        self.mitm_start_btn = ttk.Button(
            tls_frame, text="▶ 启动 MITM 代理", command=self.start_mitm_proxy
        )
        self.mitm_start_btn.pack(side=tk.LEFT, padx=(0, 4))

        self.mitm_stop_btn = ttk.Button(
            tls_frame,
            text="■ 停止代理",
            command=self.stop_mitm_proxy,
            state=tk.DISABLED,
        )
        self.mitm_stop_btn.pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(tls_frame, text="安装 CA 证书", command=self._install_ca_cert).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        ttk.Button(tls_frame, text="打开 CA 目录", command=self._open_ca_dir).pack(
            side=tk.LEFT, padx=(0, 8)
        )
        ttk.Checkbutton(
            tls_frame,
            text="仅看 TLS 明文",
            variable=self.tls_plain_only_var,
            command=self._rebuild_packet_tree,
        ).pack(side=tk.LEFT, padx=(0, 8))

        ttk.Label(
            tls_frame,
            textvariable=self.mitm_status_var,
            foreground="#0b5394",
        ).pack(side=tk.LEFT)

        # 第四行操作按钮
        btn_frame = ttk.Frame(self.root, padding=(10, 2, 10, 6))
        btn_frame.pack(fill=tk.X)

        self.start_btn = ttk.Button(btn_frame, text="▶ 开始抓包", command=self.start_capture)
        self.start_btn.pack(side=tk.LEFT, padx=(0, 6))

        self.stop_btn = ttk.Button(
            btn_frame, text="■ 停止抓包", command=self.stop_capture, state=tk.DISABLED
        )
        self.stop_btn.pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(btn_frame, text="清空数据", command=self.clear_data).pack(
            side=tk.LEFT, padx=(0, 6)
        )
        ttk.Button(btn_frame, text="导出 PCAP", command=self.export_pcap).pack(
            side=tk.LEFT, padx=(0, 14)
        )

        ttk.Checkbutton(btn_frame, text="混杂模式", variable=self.promisc_var).pack(
            side=tk.LEFT, padx=(0, 10)
        )
        ttk.Checkbutton(btn_frame, text="自动滚动", variable=self.autoscroll_var).pack(
            side=tk.LEFT, padx=(0, 10)
        )

        ttk.Label(
            btn_frame,
            textvariable=self.active_filter_label_var,
            foreground="#0b5394",
            font=("Microsoft YaHei UI", 9, "bold"),
        ).pack(side=tk.RIGHT)

        # 2. 实时统计栏
        stats_frame = ttk.LabelFrame(self.root, text="实时抓包统计", padding=(10, 4))
        stats_frame.pack(fill=tk.X, padx=10, pady=(0, 6))

        for var in (
            self.stats_total_var,
            self.stats_tcp_var,
            self.stats_udp_var,
            self.stats_tls_var,
            self.stats_ports_var,
            self.stats_bytes_var,
            self.stats_rate_var,
            self.stats_kernel_var,
        ):
            ttk.Label(
                stats_frame,
                textvariable=var,
                font=("Microsoft YaHei UI", 9, "bold"),
            ).pack(side=tk.LEFT, padx=(0, 18))

        # 3. 主内容区（左右分栏）
        main_pane = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        main_pane.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 6))

        # 左侧：端口列表
        port_frame = ttk.LabelFrame(main_pane, text="端口流量统计（点击查看该端口经过的包）", padding=4)
        main_pane.add(port_frame, weight=1)

        port_cols = ("proto", "port", "count", "bytes")
        self.port_tree = ttk.Treeview(
            port_frame,
            columns=port_cols,
            show="headings",
            selectmode="browse",
        )
        self.port_tree.heading("proto", text="协议")
        self.port_tree.heading("port", text="端口")
        self.port_tree.heading("count", text="经过包数")
        self.port_tree.heading("bytes", text="流量")
        self.port_tree.column("proto", width=56, anchor=tk.CENTER)
        self.port_tree.column("port", width=74, anchor=tk.E)
        self.port_tree.column("count", width=80, anchor=tk.E)
        self.port_tree.column("bytes", width=88, anchor=tk.E)

        port_scroll = ttk.Scrollbar(port_frame, orient=tk.VERTICAL, command=self.port_tree.yview)
        self.port_tree.configure(yscrollcommand=port_scroll.set)
        self.port_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        port_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.port_tree.bind("<<TreeviewSelect>>", self._on_port_select)

        # 右侧：上下分栏（包列表 + 包详情）
        right_pane = ttk.PanedWindow(main_pane, orient=tk.VERTICAL)
        main_pane.add(right_pane, weight=3)

        pkt_frame = ttk.LabelFrame(right_pane, text="经过的数据包列表", padding=4)
        right_pane.add(pkt_frame, weight=3)

        pkt_cols = ("no", "time", "proto", "process", "src", "dst", "length", "info")
        self.pkt_tree = ttk.Treeview(
            pkt_frame,
            columns=pkt_cols,
            show="headings",
            selectmode="browse",
        )
        self.pkt_tree.heading("no", text="序号")
        self.pkt_tree.heading("time", text="时间")
        self.pkt_tree.heading("proto", text="协议")
        self.pkt_tree.heading("process", text="所属进程")
        self.pkt_tree.heading("src", text="源地址:端口")
        self.pkt_tree.heading("dst", text="目标地址:端口")
        self.pkt_tree.heading("length", text="长度")
        self.pkt_tree.heading("info", text="详情 / 标志位 / 负载预览")

        self.pkt_tree.column("no", width=56, anchor=tk.E)
        self.pkt_tree.column("time", width=90, anchor=tk.CENTER)
        self.pkt_tree.column("proto", width=48, anchor=tk.CENTER)
        self.pkt_tree.column("process", width=155, anchor=tk.W)
        self.pkt_tree.column("src", width=175, anchor=tk.W)
        self.pkt_tree.column("dst", width=175, anchor=tk.W)
        self.pkt_tree.column("length", width=58, anchor=tk.E)
        self.pkt_tree.column("info", width=310, anchor=tk.W)

        self.pkt_tree.tag_configure("TCP", background="#f0f7ff")
        self.pkt_tree.tag_configure("UDP", background="#f3fbf1")
        self.pkt_tree.tag_configure("TLS_PLAIN", background="#fff8dc")

        pkt_scroll_y = ttk.Scrollbar(pkt_frame, orient=tk.VERTICAL, command=self.pkt_tree.yview)
        pkt_scroll_x = ttk.Scrollbar(pkt_frame, orient=tk.HORIZONTAL, command=self.pkt_tree.xview)
        self.pkt_tree.configure(yscrollcommand=pkt_scroll_y.set, xscrollcommand=pkt_scroll_x.set)

        self.pkt_tree.grid(row=0, column=0, sticky="nsew")
        pkt_scroll_y.grid(row=0, column=1, sticky="ns")
        pkt_scroll_x.grid(row=1, column=0, sticky="ew")
        pkt_frame.rowconfigure(0, weight=1)
        pkt_frame.columnconfigure(0, weight=1)

        self.pkt_tree.bind("<<TreeviewSelect>>", self._on_packet_select)

        detail_frame = ttk.LabelFrame(right_pane, text="数据包详情与十六进制视图", padding=4)
        right_pane.add(detail_frame, weight=2)

        self.detail_text = tk.Text(
            detail_frame,
            wrap=tk.NONE,
            font=("Consolas", 9),
            state=tk.DISABLED,
            height=12,
        )
        detail_scroll_y = ttk.Scrollbar(
            detail_frame, orient=tk.VERTICAL, command=self.detail_text.yview
        )
        detail_scroll_x = ttk.Scrollbar(
            detail_frame, orient=tk.HORIZONTAL, command=self.detail_text.xview
        )
        self.detail_text.configure(
            yscrollcommand=detail_scroll_y.set, xscrollcommand=detail_scroll_x.set
        )
        self.detail_text.grid(row=0, column=0, sticky="nsew")
        detail_scroll_y.grid(row=0, column=1, sticky="ns")
        detail_scroll_x.grid(row=1, column=0, sticky="ew")
        detail_frame.rowconfigure(0, weight=1)
        detail_frame.columnconfigure(0, weight=1)

        # 4. 底部状态栏
        status_bar = ttk.Label(
            self.root,
            textvariable=self.status_var,
            relief=tk.SUNKEN,
            anchor=tk.W,
            padding=(8, 2),
        )
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)

        # 初始化左侧“全部端口”节点
        self._refresh_port_tree()

    def _init_npcap(self) -> None:
        try:
            self.npcap = NpcapLibrary()
            self.status_var.set(f"已加载 Npcap: {self.npcap.version}")
            self._refresh_interfaces()
        except NpcapError as exc:
            self.npcap = None
            self.status_var.set(f"未检测到 Npcap: {exc}")
            self.start_btn.configure(state=tk.DISABLED)
            messagebox.showwarning(
                "未检测到 Npcap",
                f"{exc}\n\n安装完成后请点击“刷新网卡”或重新启动本程序。",
            )

    def _refresh_processes(self) -> None:
        self.processes = list_running_processes()
        self._proc_mapper.refresh(force=True)
        self._update_process_combo_values(auto_select_first=False)

    def _on_process_search_change(self) -> None:
        self._update_process_combo_values(auto_select_first=True)

    def _update_process_combo_values(self, auto_select_first: bool = False) -> None:
        kw = self.proc_search_var.get()
        matched = filter_process_list(self.processes, kw)
        total_active = sum(1 for p in self.processes if p.pid > 0)
        values = ["全部进程"] + [p.display_name for p in matched]
        self.proc_combo["values"] = values

        if kw.strip():
            self.proc_match_hint_var.set(f"匹配 {len(matched)}/{total_active} 个进程（选定后仅抓该进程）")
            if auto_select_first and matched:
                self.process_filter_var.set(matched[0].display_name)
                self._apply_process_target(silent=True)
        else:
            self.proc_match_hint_var.set(f"共 {total_active} 个进程（选定后仅抓该进程）")
            if not self.process_filter_var.get().strip():
                self.process_filter_var.set("全部进程")

    def _apply_process_target(self, silent: bool = False) -> None:
        pid, proc_name = parse_process_filter(self.process_filter_var.get())
        self._target_pid = pid
        self._target_proc_name = proc_name
        self._capture_process_target = (pid, proc_name)
        self._recompute_port_stats()
        self._update_filter_label()
        self._refresh_port_tree()
        self._rebuild_packet_tree()
        if not silent:
            if pid is not None:
                self.status_var.set(f"抓包目标已锁定为进程 PID={pid}（仅抓取该进程的包）")
            elif proc_name is not None:
                self.status_var.set(f"抓包目标已锁定为进程名含 '{proc_name}'（仅抓取匹配进程的包）")
            else:
                self.status_var.set("抓包目标已切换为：全部进程")

    def _reset_process_filter(self) -> None:
        self.proc_search_var.set("")
        self.process_filter_var.set("全部进程")
        self._apply_process_target()

    def _next_packet_seq(self) -> int:
        with self._seq_lock:
            self._pkt_seq += 1
            return self._pkt_seq

    def _enqueue_packet(self, pkt: ParsedPacket) -> None:
        try:
            self._pkt_queue.put_nowait(pkt)
        except queue.Full:
            try:
                self._pkt_queue.get_nowait()
                self._pkt_queue.put_nowait(pkt)
            except queue.Empty:
                pass

    def _on_mitm_packet(self, pkt: ParsedPacket) -> None:
        target_pid, target_name = self._capture_process_target
        if not matches_process_filter(pkt.pid, pkt.process_name, target_pid, target_name):
            return
        pkt.index = self._next_packet_seq()
        self._enqueue_packet(pkt)

    def start_mitm_proxy(self) -> None:
        if self._mitm_proxy is not None and self._mitm_proxy.is_running:
            return
        try:
            port = int(self.mitm_port_var.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showwarning("端口无效", "请输入 1~65535 之间的有效代理端口号。")
            return

        # 同步当前目标进程
        self._target_pid, self._target_proc_name = parse_process_filter(
            self.process_filter_var.get()
        )
        self._capture_process_target = (self._target_pid, self._target_proc_name)

        proxy = TlsMitmProxy(
            ca_manager=self._ca_manager,
            on_packet=self._on_mitm_packet,
            process_resolver=self._proc_mapper.lookup,
            listen_host="127.0.0.1",
            listen_port=port,
        )
        try:
            actual_port = proxy.start()
        except OSError as exc:
            messagebox.showerror("启动 MITM 代理失败", f"无法监听 127.0.0.1:{port}: {exc}")
            return

        self._mitm_proxy = proxy
        self.mitm_start_btn.configure(state=tk.DISABLED)
        self.mitm_stop_btn.configure(state=tk.NORMAL)
        self.mitm_port_entry.configure(state=tk.DISABLED)
        self.mitm_status_var.set(f"运行中: 127.0.0.1:{actual_port}（请设置代理为此地址）")
        self.status_var.set(
            f"TLS 中间人代理已启动于 127.0.0.1:{actual_port} | CA 证书: {self._ca_manager.ca_cert_path}"
        )

    def stop_mitm_proxy(self) -> None:
        if self._mitm_proxy is not None:
            self._mitm_proxy.stop()
            self._mitm_proxy = None
        self.mitm_start_btn.configure(state=tk.NORMAL)
        self.mitm_stop_btn.configure(state=tk.DISABLED)
        self.mitm_port_entry.configure(state=tk.NORMAL)
        self.mitm_status_var.set("已停止（启动后将代理设为 127.0.0.1:8888 即可抓 HTTPS/TLS 明文）")

    def _open_ca_dir(self) -> None:
        ca_path, _ = self._ca_manager.ensure_ca()
        try:
            os.startfile(os.path.dirname(ca_path))
        except OSError:
            messagebox.showinfo("自建 CA 证书位置", f"CA 证书路径:\n{ca_path}")

    def _install_ca_cert(self) -> None:
        ca_path, _ = self._ca_manager.ensure_ca()
        if not messagebox.askyesno(
            "安装自建 Root CA 证书",
            f"将调用 Windows 官方 certutil 工具把自建 CA 证书安装到当前用户的“受信任的根证书颁发机构”：\n\n"
            f"{ca_path}\n\n"
            "安装时 Windows 会弹出安全确认窗口，点击“是”即可让浏览器与本机应用信任该代理证书。\n是否继续？",
        ):
            return
        try:
            res = subprocess.run(
                ["certutil", "-user", "-addstore", "Root", ca_path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if res.returncode == 0:
                messagebox.showinfo("安装成功", "自建 CA 证书已成功安装到当前用户受信任根证书存储！")
            else:
                messagebox.showwarning(
                    "安装未完成",
                    f"certutil 返回码 {res.returncode}:\n{res.stdout}\n{res.stderr}",
                )
        except Exception as exc:
            messagebox.showerror("安装失败", f"调用 certutil 失败: {exc}\n你也可以手动双击打开 {ca_path} 安装。")

    def _refresh_interfaces(self) -> None:
        if self.npcap is None:
            try:
                self.npcap = NpcapLibrary()
                self.start_btn.configure(state=tk.NORMAL)
            except NpcapError as exc:
                messagebox.showerror("Npcap 加载失败", str(exc))
                return

        try:
            self.interfaces = self.npcap.list_interfaces()
        except NpcapError as exc:
            messagebox.showerror("枚举网卡失败", str(exc))
            return

        display_list = [f"[{i}] {iface.display_name}" for i, iface in enumerate(self.interfaces)]
        self.iface_combo["values"] = display_list
        if display_list:
            # 优先选中第一个带 IPv4 地址的非回环网卡
            preferred = 0
            for idx, iface in enumerate(self.interfaces):
                if iface.ipv4_addrs and not all(ip.startswith("127.") for ip in iface.ipv4_addrs):
                    preferred = idx
                    break
            self.iface_combo.current(preferred)
            self.status_var.set(
                f"已加载 {len(self.interfaces)} 块网卡 | {self.npcap.version}"
            )
        else:
            self.iface_var.set("")
            self.status_var.set("未发现可用网卡（请确认已以管理员权限运行）")

    def _build_bpf_filter(self) -> str:
        proto = self.proto_var.get()
        if proto == "仅 TCP":
            return "tcp"
        if proto == "仅 UDP":
            return "udp"
        return "tcp or udp"

    def start_capture(self) -> None:
        if self._running:
            return
        if self.npcap is None:
            messagebox.showerror("错误", "未加载 Npcap，无法开始抓包。")
            return
        idx = self.iface_combo.current()
        if idx < 0 or idx >= len(self.interfaces):
            messagebox.showwarning("提示", "请先选择一个网卡。")
            return

        iface = self.interfaces[idx]
        bpf_expr = self._build_bpf_filter()

        try:
            session = self.npcap.open_live(
                device_name=iface.name,
                snaplen=65535,
                promisc=self.promisc_var.get(),
                timeout_ms=200,
                bpf_filter=bpf_expr,
            )
        except NpcapError as exc:
            messagebox.showerror("启动抓包失败", str(exc))
            return

        # 启动前同步一次当前选定的抓包目标进程
        self._target_pid, self._target_proc_name = parse_process_filter(
            self.process_filter_var.get()
        )
        self._capture_process_target = (self._target_pid, self._target_proc_name)
        self._update_filter_label()

        with self._session_lock:
            self._session = session

        self._stop_event.clear()
        self._capture_error = None
        self._running = True

        self.start_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        self.iface_combo.configure(state=tk.DISABLED)
        self.refresh_btn.configure(state=tk.DISABLED)

        proc_mode = (
            f"仅进程 PID={self._target_pid}"
            if self._target_pid is not None
            else (f"仅进程 '{self._target_proc_name}'" if self._target_proc_name else "全部进程")
        )
        self.status_var.set(
            f"正在抓包: {iface.display_name} | 过滤: {bpf_expr} | {proc_mode} | DLT={session.datalink}"
        )

        self._capture_thread = threading.Thread(
            target=self._capture_loop,
            args=(session,),
            name="NpcapCaptureThread",
            daemon=True,
        )
        self._capture_thread.start()

    def _capture_loop(self, session: NpcapSession) -> None:
        datalink = session.datalink
        try:
            while not self._stop_event.is_set():
                item = session.next_packet()
                if item is None:
                    continue
                ts, wire_len, raw = item
                pkt = parse_packet(raw, ts, wire_len, datalink, index=0)
                if pkt is None:
                    continue
                proc = self._proc_mapper.lookup(
                    pkt.protocol, pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port
                )
                if proc is not None:
                    pkt.pid, pkt.process_name = proc

                # 若已指定目标进程，则在抓包阶段直接丢弃其他进程的包（不入队、不计入统计、不解 TLS）
                target_pid, target_name = self._capture_process_target
                if not matches_process_filter(pkt.pid, pkt.process_name, target_pid, target_name):
                    continue

                if pkt.protocol == "TCP" and pkt.payload:
                    tls_res = self._tls_decryptor.process_tcp_packet(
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
                pkt.index = self._next_packet_seq()
                self._enqueue_packet(pkt)
        except NpcapError as exc:
            self._capture_error = str(exc)
        finally:
            with self._session_lock:
                session.close()
                if self._session is session:
                    self._session = None

    def stop_capture(self) -> None:
        if not self._running:
            return
        self._stop_event.set()
        if self._capture_thread and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=1.5)
        self._running = False
        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)
        self.iface_combo.configure(state="readonly")
        self.refresh_btn.configure(state=tk.NORMAL)
        self.status_var.set(f"已停止抓包 | 共捕获 {self._total_count} 个 TCP/UDP 包")

    def clear_data(self) -> None:
        self._packets.clear()
        self._packet_by_id.clear()
        self._port_stats.clear()
        self._tls_decryptor.clear()
        self._selected_port_key = None
        self._total_count = 0
        self._tcp_count = 0
        self._udp_count = 0
        self._tls_plain_count = 0
        self._total_bytes = 0
        self._displayed_count = 0
        self._last_rate_count = 0
        self._current_pps = 0.0

        while not self._pkt_queue.empty():
            try:
                self._pkt_queue.get_nowait()
            except queue.Empty:
                break

        self.pkt_tree.delete(*self.pkt_tree.get_children())
        self._set_detail_text("")
        self._update_filter_label()
        self._refresh_port_tree()
        self._update_stats_labels()

    def export_pcap(self) -> None:
        matched = [p for p in self._packets if self._matches_filter(p)]
        if not matched:
            messagebox.showinfo("提示", "当前没有可导出的数据包。")
            return
        filepath = filedialog.asksaveasfilename(
            title="导出为 PCAP 文件",
            defaultextension=".pcap",
            filetypes=[("Wireshark PCAP 文件", "*.pcap"), ("所有文件", "*.*")],
        )
        if not filepath:
            return
        try:
            written = write_pcap_file(filepath, matched)
            messagebox.showinfo("导出成功", f"已导出 {written} 个数据包到:\n{filepath}")
        except OSError as exc:
            messagebox.showerror("导出失败", str(exc))

    def _apply_filters(self) -> None:
        try:
            self._port_filter_set = parse_port_filter(self.port_filter_var.get())
        except ValueError as exc:
            messagebox.showwarning("端口过滤格式错误", str(exc))
            return
        self._apply_process_target(silent=True)

    def _matches_process(self, pkt: ParsedPacket) -> bool:
        return matches_process_filter(
            pkt.pid, pkt.process_name, self._target_pid, self._target_proc_name
        )

    def _matches_filter(self, pkt: ParsedPacket) -> bool:
        proto_choice = self.proto_var.get()
        if proto_choice == "仅 TCP" and pkt.protocol != "TCP":
            return False
        if proto_choice == "仅 UDP" and pkt.protocol != "UDP":
            return False

        if not self._matches_process(pkt):
            return False

        if self.tls_plain_only_var.get() and not pkt.tls_plaintext:
            return False

        if self._selected_port_key is not None:
            sel_proto, sel_port = self._selected_port_key
            if pkt.protocol != sel_proto:
                return False
            if pkt.src_port != sel_port and pkt.dst_port != sel_port:
                return False

        if self._port_filter_set is not None:
            if pkt.src_port not in self._port_filter_set and pkt.dst_port not in self._port_filter_set:
                return False

        return True

    def _update_filter_label(self) -> None:
        parts: List[str] = []
        if self._target_pid is not None:
            parts.append(f"进程 PID={self._target_pid}")
        elif self._target_proc_name is not None:
            parts.append(f"进程含 '{self._target_proc_name}'")
        else:
            parts.append("全部进程")

        if self._selected_port_key is not None:
            p_proto, p_num = self._selected_port_key
            parts.append(f"端口 {p_proto}/{p_num}")
        else:
            parts.append("全部端口")

        if self._port_filter_set is not None:
            sample = sorted(self._port_filter_set)[:6]
            suffix = "..." if len(self._port_filter_set) > 6 else ""
            parts.append(f"过滤端口={','.join(map(str, sample))}{suffix}")
        self.active_filter_label_var.set("当前查看: " + " | ".join(parts))

    def _add_packet_to_port_stats(self, pkt: ParsedPacket) -> None:
        for port in {pkt.src_port, pkt.dst_port}:
            key = (pkt.protocol, port)
            stat = self._port_stats.get(key)
            if stat is None:
                stat = PortStat(protocol=pkt.protocol, port=port)
                self._port_stats[key] = stat
            stat.packets += 1
            stat.bytes_total += pkt.wire_len

    def _recompute_port_stats(self) -> None:
        self._port_stats.clear()
        for pkt in self._packets:
            if self._matches_process(pkt):
                self._add_packet_to_port_stats(pkt)

    def _record_packet(self, pkt: ParsedPacket) -> None:
        if len(self._packets) == self._packets.maxlen:
            oldest = self._packets[0]
            self._packet_by_id.pop(oldest.index, None)
        self._packets.append(pkt)
        self._packet_by_id[pkt.index] = pkt

        self._total_count += 1
        self._total_bytes += pkt.wire_len
        if pkt.protocol == "TCP":
            self._tcp_count += 1
        elif pkt.protocol == "UDP":
            self._udp_count += 1
        if pkt.tls_plaintext:
            self._tls_plain_count += 1

        if self._matches_process(pkt):
            self._add_packet_to_port_stats(pkt)

    def _insert_packet_row(self, pkt: ParsedPacket) -> None:
        children = self.pkt_tree.get_children()
        if len(children) >= MAX_TREE_ROWS:
            self.pkt_tree.delete(children[0])
        iid = str(pkt.index)
        row_tag = "TLS_PLAIN" if pkt.tls_plaintext else pkt.protocol
        self.pkt_tree.insert(
            "",
            tk.END,
            iid=iid,
            values=(
                pkt.index,
                pkt.time_str,
                pkt.protocol,
                pkt.process_display,
                pkt.src_endpoint,
                pkt.dst_endpoint,
                pkt.wire_len,
                pkt.info,
            ),
            tags=(row_tag,),
        )
        self._displayed_count += 1

    def _rebuild_packet_tree(self) -> None:
        self.pkt_tree.delete(*self.pkt_tree.get_children())
        self._displayed_count = 0
        matched = [p for p in self._packets if self._matches_filter(p)]
        # 仅渲染最新的 MAX_TREE_ROWS 条，保证切换端口瞬时响应
        for pkt in matched[-MAX_TREE_ROWS:]:
            self._insert_packet_row(pkt)
        if self.autoscroll_var.get():
            children = self.pkt_tree.get_children()
            if children:
                self.pkt_tree.see(children[-1])
        self._update_stats_labels()

    def _refresh_port_tree(self) -> None:
        prev_selected = self.port_tree.selection()
        selected_iid = prev_selected[0] if prev_selected else "ALL"

        self.port_tree.delete(*self.port_tree.get_children())
        if self._target_pid is None and self._target_proc_name is None:
            all_cnt = self._total_count
            all_bytes = self._total_bytes
        else:
            matched_proc = [p for p in self._packets if self._matches_process(p)]
            all_cnt = len(matched_proc)
            all_bytes = sum(p.wire_len for p in matched_proc)

        self.port_tree.insert(
            "",
            tk.END,
            iid="ALL",
            values=("ALL", "全部端口", all_cnt, format_bytes(all_bytes)),
        )

        sorted_stats = sorted(
            self._port_stats.values(),
            key=lambda s: (s.packets, s.bytes_total),
            reverse=True,
        )
        for stat in sorted_stats[:500]:
            iid = f"{stat.protocol}:{stat.port}"
            self.port_tree.insert(
                "",
                tk.END,
                iid=iid,
                values=(stat.protocol, stat.port, stat.packets, format_bytes(stat.bytes_total)),
            )

        if self.port_tree.exists(selected_iid):
            self.port_tree.selection_set(selected_iid)

    def _on_port_select(self, _event: object) -> None:
        sel = self.port_tree.selection()
        if not sel:
            return
        iid = sel[0]
        if iid == "ALL":
            new_key = None
        else:
            proto, port_str = iid.split(":", 1)
            new_key = (proto, int(port_str))
        if new_key != self._selected_port_key:
            self._selected_port_key = new_key
            self._update_filter_label()
            self._rebuild_packet_tree()

    def _on_packet_select(self, _event: object) -> None:
        sel = self.pkt_tree.selection()
        if not sel:
            return
        try:
            pkt_id = int(sel[0])
        except ValueError:
            return
        pkt = self._packet_by_id.get(pkt_id)
        if pkt is not None:
            self._set_detail_text(pkt.format_detail())

    def _set_detail_text(self, text: str) -> None:
        self.detail_text.configure(state=tk.NORMAL)
        self.detail_text.delete("1.0", tk.END)
        self.detail_text.insert("1.0", text)
        self.detail_text.configure(state=tk.DISABLED)

    def _update_stats_labels(self) -> None:
        self.stats_total_var.set(f"总抓包数: {self._total_count} (当前显示: {self._displayed_count})")
        self.stats_tcp_var.set(f"TCP: {self._tcp_count}")
        self.stats_udp_var.set(f"UDP: {self._udp_count}")
        self.stats_tls_var.set(f"TLS明文: {self._tls_plain_count}")
        self.stats_ports_var.set(f"活跃端口: {len(self._port_stats)}")
        self.stats_bytes_var.set(f"总流量: {format_bytes(self._total_bytes)}")
        self.stats_rate_var.set(f"速率: {self._current_pps:.1f} pkt/s")

        with self._session_lock:
            if self._session is not None:
                recv, drop, _ = self._session.get_stats()
                self.stats_kernel_var.set(f"内核接收/丢包: {recv} / {drop}")

    def _ui_tick(self) -> None:
        # 检查后台线程是否报错
        if self._capture_error:
            err = self._capture_error
            self._capture_error = None
            self.stop_capture()
            messagebox.showerror("抓包中断", err)

        # 批量消费数据包队列
        added = 0
        last_inserted_iid: Optional[str] = None
        for _ in range(300):
            try:
                pkt = self._pkt_queue.get_nowait()
            except queue.Empty:
                break
            self._record_packet(pkt)
            added += 1
            if self._matches_filter(pkt):
                self._insert_packet_row(pkt)
                last_inserted_iid = str(pkt.index)

        if last_inserted_iid and self.autoscroll_var.get():
            self.pkt_tree.see(last_inserted_iid)

        now = time.monotonic()
        elapsed = now - self._last_rate_time
        if elapsed >= 1.0:
            self._current_pps = (self._total_count - self._last_rate_count) / elapsed
            self._last_rate_count = self._total_count
            self._last_rate_time = now

        if added > 0 or (now - self._last_port_refresh >= 0.8 and self._running):
            if now - self._last_port_refresh >= 0.5:
                self._refresh_port_tree()
                self._last_port_refresh = now
            self._update_stats_labels()
        elif self._running:
            self._update_stats_labels()

        self.root.after(100, self._ui_tick)

    def _on_close(self) -> None:
        self.stop_capture()
        self.stop_mitm_proxy()
        self._ca_manager.cleanup()
        self.root.destroy()


def run_gui() -> None:
    root = tk.Tk()
    SnifferApp(root)
    root.mainloop()
