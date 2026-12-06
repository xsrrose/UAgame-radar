"""纯标准库模拟雷达测试数据推送脚本（用于测试 2D/3D 网页雷达渲染与汉化界面）。"""

import argparse
import base64
import hashlib
import math
import os
import socket
import struct
import sys
import time


# ---------- Protobuf Wire Encoder ----------
def _varint(n: int) -> bytes:
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def f_uint32(field: int, val: int) -> bytes:
    if not val:
        return b""
    return _varint((field << 3) | 0) + _varint(val)


def f_bool(field: int, val: bool) -> bytes:
    return f_uint32(field, 1 if val else 0)


def f_float(field: int, val: float) -> bytes:
    if val == 0.0:
        return b""
    return _varint((field << 3) | 5) + struct.pack("<f", val)


def f_bytes(field: int, val: bytes) -> bytes:
    if not val:
        return b""
    return _varint((field << 3) | 2) + _varint(len(val)) + val


def f_str(field: int, val: str) -> bytes:
    return f_bytes(field, val.encode("utf-8"))


def encode_player(
    x, y, z, yaw, name,
    hp=100.0, team=1, dist=0, weapon="M4A1",
    aim=False, ai=False, boss=False,
    helmet_lv=4, armor_lv=4,
    helmet_hp=45.0, armor_hp=65.0,
    max_helmet_hp=45.0, max_armor_hp=65.0,
    kills=0, pid=1,
) -> bytes:
    return b"".join([
        f_float(1, x),
        f_float(2, y),
        f_float(3, z),
        f_float(4, yaw),
        f_str(5, name),
        f_uint32(6, 1),          # st (state)
        f_float(7, hp),          # h
        f_uint32(8, team),       # t
        f_uint32(9, dist),       # d
        f_str(10, weapon),       # w
        f_bool(11, aim),         # aim
        f_uint32(13, 4),         # al (ammo level)
        f_uint32(14, 30),        # an (ammo count)
        f_uint32(15, 30),        # am (ammo max)
        f_uint32(16, kills),     # kill
        f_bool(17, ai),          # ai
        f_bool(18, boss),        # bs
        f_uint32(19, helmet_lv), # hl
        f_uint32(20, armor_lv),  # bl
        f_float(21, helmet_hp),  # hh
        f_float(22, armor_hp),   # bh
        f_float(23, max_helmet_hp),
        f_float(24, max_armor_hp),
        f_uint32(28, pid),       # id
    ])


def encode_child(level: int, name: str, value: int) -> bytes:
    return b"".join([
        f_uint32(1, level),
        f_str(2, name),
        f_uint32(3, value),
    ])


def encode_container(x, y, z, name, dist, opened, ctype, cid, children) -> bytes:
    parts = [
        f_float(1, x),
        f_float(2, y),
        f_float(3, z),
        f_str(4, name),
        f_uint32(5, dist),
        f_bool(6, opened),
        f_uint32(7, ctype),
        f_uint32(8, cid),
    ]
    for ch in children:
        parts.append(f_bytes(9, ch))
    return b"".join(parts)


def encode_item(x, y, z, level, name, value, dist, iid) -> bytes:
    return b"".join([
        f_float(1, x),
        f_float(2, y),
        f_float(3, z),
        f_uint32(4, level),
        f_str(5, name),
        f_uint32(6, value),
        f_uint32(7, dist),
        f_uint32(8, iid),
    ])


def encode_exit(x, y, z, name, status_text, state, etype, dist, eid) -> bytes:
    return b"".join([
        f_float(1, x),
        f_float(2, y),
        f_float(3, z),
        f_str(4, name),
        f_str(5, status_text),
        f_uint32(6, state),
        f_uint32(7, etype),
        f_uint32(8, dist),
        f_uint32(9, eid),
    ])


def build_test_frame(t: float, map_name: str) -> bytes:
    # 围绕地图中心 (0, 0) 生成动态测试目标（单位：厘米）
    r_local = 1500.0
    lx = math.cos(t * 0.4) * r_local
    ly = math.sin(t * 0.4) * r_local
    lyaw = (math.degrees(t * 0.4) + 90.0) % 360.0

    loc = encode_player(
        lx, ly, 200.0, lyaw, "本机测试玩家",
        hp=95.0, team=1, dist=0, weapon="HK416",
        helmet_lv=5, armor_lv=5, kills=2, pid=1001,
    )

    teammates = [
        encode_player(
            lx - 800.0, ly + 600.0, 200.0, (lyaw + 30) % 360, "队友_Alpha",
            hp=82.0, team=1, dist=10, weapon="AK-74N",
            helmet_lv=4, armor_lv=4, kills=1, pid=1002,
        ),
    ]

    enemies = [
        encode_player(
            math.cos(-t * 0.5) * 4500.0, math.sin(-t * 0.5) * 4500.0, 200.0,
            (math.degrees(-t * 0.5) - 90) % 360, "敌方玩家_01",
            hp=100.0, team=2, dist=48, weapon="FAL",
            aim=True, helmet_lv=5, armor_lv=6, kills=3, pid=2001,
        ),
        encode_player(
            3200.0 + math.sin(t * 0.7) * 1200.0, -2400.0, 200.0,
            (t * 40) % 360, "游荡者_AI",
            hp=65.0, team=99, dist=35, weapon="AKS-74U",
            ai=True, helmet_lv=2, armor_lv=3, pid=3001,
        ),
        encode_player(
            -3800.0, 2900.0 + math.cos(t * 0.6) * 900.0, 200.0,
            (t * 25) % 360, "男团首领_阿贾克斯",
            hp=150.0, team=98, dist=52, weapon="MP5",
            boss=True, helmet_lv=4, armor_lv=4, pid=4001,
        ),
    ]

    containers = [
        encode_container(
            1800.0, 1200.0, 200.0, "电子保险箱", 22, False, 1, 5001,
            [
                encode_child(6, "机密文件", 5000000),
                encode_child(5, "金狮雕像", 450000),
            ],
        ),
        encode_container(
            -1500.0, -1800.0, 200.0, "武器箱", 28, True, 2, 5002,
            [encode_child(4, "高倍瞄准镜", 45000)],
        ),
    ]

    items = [
        encode_item(900.0, -1100.0, 2.0, 6, "机密文件", 5000000, 18, 5),
        encode_item(-1100.0, 900.0, 2.0, 6, "古董茶壶", 1500000, 16, 5),
    ]

    exits = [
        encode_exit(8500.0, -6500.0, 200.0, "人工湖撤离点", "开放", 1, 1, 110, 7001),
    ]

    parts = [
        f_uint32(1, 1),          # s (status/flag)
        f_str(2, map_name),      # m (mapName)
        f_bytes(3, loc),         # loc
    ]
    for p in teammates:
        parts.append(f_bytes(4, p))
    for p in enemies:
        parts.append(f_bytes(5, p))
    for c in containers:
        parts.append(f_bytes(6, c))
    for it in items:
        parts.append(f_bytes(7, it))
    for ex in exits:
        parts.append(f_bytes(8, ex))
    return b"".join(parts)


# ---------- Minimal RFC 6455 WebSocket Client ----------
def ws_connect(host: str, port: int, path: str) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(req.encode("ascii"))
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("WebSocket 握手失败：连接被关闭")
        resp += chunk
    if b"101" not in resp.split(b"\r\n", 1)[0]:
        raise RuntimeError(f"WebSocket 握手失败：{resp.decode('utf-8', 'replace')}")
    return sock


def ws_send_binary(sock: socket.socket, payload: bytes) -> None:
    mask = os.urandom(4)
    n = len(payload)
    header = bytearray([0x82])  # FIN + Binary frame
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def make_web_url(host: str, web_port: int, ws_port: int, token: str) -> str:
    octets = [int(x) for x in host.split(".")]
    raw = bytes(octets + [(ws_port >> 8) & 0xFF, ws_port & 0xFF])
    b64 = base64.urlsafe_b64encode(raw).decode("ascii")
    return f"http://{host}:{web_port}/?{b64}&{token}"


def main():
    parser = argparse.ArgumentParser(description="模拟雷达测试数据推送工具")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--web-port", type=int, default=27416)
    parser.add_argument("--ws-port", type=int, default=27316)
    parser.add_argument("--token", default="test123")
    parser.add_argument(
        "--map",
        default="Farmland_715_Main",
        choices=[
            "Farmland_715_Main",
            "Terminal_Main",
            "TVStation_Main",
            "Armory_Main",
            "Valley_715_Main",
            "Lake_Main",
        ],
    )
    parser.add_argument("--fps", type=float, default=10.0)
    parser.add_argument("--frames", type=int, default=0, help="0 表示持续推送直到 Ctrl+C")
    args = parser.parse_args()

    url = make_web_url(args.host, args.web_port, args.ws_port, args.token)
    print(f"请在浏览器打开测试地址：\n  {url}\n")
    print(f"正在连接 ws://{args.host}:{args.ws_port}/server?token={args.token} (地图: {args.map}) ...")
    sock = ws_connect(args.host, args.ws_port, f"/server?token={args.token}")
    print("连接成功！开始推送模拟雷达数据（按 Ctrl+C 停止）...")
    t0 = time.monotonic()
    sent = 0
    interval = 1.0 / max(args.fps, 1.0)
    try:
        while True:
            frame = build_test_frame(time.monotonic() - t0, args.map)
            ws_send_binary(sock, frame)
            sent += 1
            if args.frames and sent >= args.frames:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n已停止推送，共发送 {sent} 帧。")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
