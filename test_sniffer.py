"""单元测试：验证 Npcap 结构体布局、TCP/UDP 解析、端口过滤与 PCAP 导出。"""

from __future__ import annotations

import ctypes
import datetime
import os
import socket
import ssl
import struct
import tempfile
import threading
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from npcap_binding import (
    DLT_EN10MB,
    DLT_NULL,
    DLT_RAW,
    PcapPktHdr,
    PcapStat,
    SockAddrIn,
    SockAddrIn6,
    TimeVal,
)
from packet_parser import format_hex_dump, parse_packet, write_pcap_file
from process_mapper import (
    ProcessInfo,
    ProcessSocketMapper,
    list_running_processes,
    matches_process_filter,
    parse_process_filter,
)
from sniffer_gui import filter_process_list, format_bytes, parse_port_filter
from tls_decryptor import TlsStreamDecryptor
from tls_mitm_proxy import LocalCAManager, TlsMitmProxy


def build_eth(src_mac: bytes, dst_mac: bytes, ethertype: int) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ethertype)


def build_ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64) -> bytes:
    total_len = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        0x4000,
        ttl,
        proto,
        0,
        socket.inet_pton(socket.AF_INET, src),
        socket.inet_pton(socket.AF_INET, dst),
    )
    return hdr + payload


def build_ipv6(src: str, dst: str, next_hdr: int, payload: bytes, hop_limit: int = 64) -> bytes:
    hdr = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        len(payload),
        next_hdr,
        hop_limit,
        socket.inet_pton(socket.AF_INET6, src),
        socket.inet_pton(socket.AF_INET6, dst),
    )
    return hdr + payload


def build_tcp(
    src_port: int,
    dst_port: int,
    seq: int = 100,
    ack: int = 200,
    flags: int = 0x18,  # PSH + ACK
    window: int = 65535,
    payload: bytes = b"GET / HTTP/1.1\r\n",
) -> bytes:
    offset_flags = (5 << 12) | flags
    hdr = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        seq,
        ack,
        offset_flags,
        window,
        0,
        0,
    )
    return hdr + payload


def build_udp(src_port: int, dst_port: int, payload: bytes = b"hello-udp") -> bytes:
    udp_len = 8 + len(payload)
    hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    return hdr + payload


class TestNpcapStructs(unittest.TestCase):
    def test_windows_struct_sizes(self) -> None:
        self.assertEqual(ctypes.sizeof(TimeVal), 8)
        self.assertEqual(ctypes.sizeof(PcapPktHdr), 16)
        self.assertEqual(ctypes.sizeof(PcapStat), 12)
        self.assertEqual(ctypes.sizeof(SockAddrIn), 16)
        self.assertEqual(ctypes.sizeof(SockAddrIn6), 28)


class TestPacketParser(unittest.TestCase):
    def test_ethernet_ipv4_tcp(self) -> None:
        tcp = build_tcp(54321, 443, seq=10, ack=20, flags=0x18, payload=b"ClientHello")
        ip = build_ipv4("192.168.1.10", "93.184.216.34", 6, tcp)
        frame = build_eth(b"\xaa\xbb\xcc\xdd\xee\xff", b"\x11\x22\x33\x44\x55\x66", 0x0800) + ip

        pkt = parse_packet(frame, 1700000000.123456, len(frame), DLT_EN10MB, index=1)
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt.protocol, "TCP")
        self.assertEqual(pkt.ip_version, 4)
        self.assertEqual(pkt.src_ip, "192.168.1.10")
        self.assertEqual(pkt.dst_ip, "93.184.216.34")
        self.assertEqual(pkt.src_port, 54321)
        self.assertEqual(pkt.dst_port, 443)
        self.assertEqual(pkt.tcp_flags_str, "PSH,ACK")
        self.assertEqual(pkt.payload, b"ClientHello")
        self.assertIn("192.168.1.10", pkt.format_detail())

    def test_vlan_ipv4_udp(self) -> None:
        udp = build_udp(55000, 53, payload=b"\x12\x34dns-query")
        ip = build_ipv4("10.0.0.5", "8.8.8.8", 17, udp)
        vlan_tag = struct.pack("!HH", 0x0064, 0x0800)
        frame = build_eth(b"\x01\x02\x03\x04\x05\x06", b"\x06\x05\x04\x03\x02\x01", 0x8100) + vlan_tag + ip

        pkt = parse_packet(frame, 1700000001.5, len(frame), DLT_EN10MB, index=2)
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt.protocol, "UDP")
        self.assertEqual(pkt.src_port, 55000)
        self.assertEqual(pkt.dst_port, 53)
        self.assertEqual(pkt.payload, b"\x12\x34dns-query")

    def test_npcap_loopback_tcp(self) -> None:
        tcp = build_tcp(12345, 8080, flags=0x02, payload=b"")
        ip = build_ipv4("127.0.0.1", "127.0.0.1", 6, tcp)
        frame = struct.pack("<I", 2) + ip

        pkt = parse_packet(frame, 1700000002.0, len(frame), DLT_NULL, index=3)
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt.protocol, "TCP")
        self.assertEqual(pkt.src_port, 12345)
        self.assertEqual(pkt.dst_port, 8080)
        self.assertEqual(pkt.tcp_flags_str, "SYN")

    def test_raw_ipv6_udp(self) -> None:
        udp = build_udp(40000, 443, payload=b"QUIC-packet")
        ip6 = build_ipv6("2001:db8::1", "2001:db8::2", 17, udp)

        pkt = parse_packet(ip6, 1700000003.25, len(ip6), DLT_RAW, index=4)
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt.protocol, "UDP")
        self.assertEqual(pkt.ip_version, 6)
        self.assertEqual(pkt.src_endpoint, "[2001:db8::1]:40000")
        self.assertEqual(pkt.dst_endpoint, "[2001:db8::2]:443")
        self.assertEqual(pkt.payload, b"QUIC-packet")

    def test_ignore_non_tcp_udp(self) -> None:
        icmp = build_ipv4("192.168.1.1", "192.168.1.2", 1, b"\x08\x00\x00\x00\x00\x01\x00\x01")
        frame = build_eth(b"\xaa" * 6, b"\xbb" * 6, 0x0800) + icmp
        self.assertIsNone(parse_packet(frame, 1700000004.0, len(frame), DLT_EN10MB))

    def test_pcap_export_and_hex_dump(self) -> None:
        udp = build_udp(1000, 2000, payload=b"ABCDEF")
        ip = build_ipv4("1.1.1.1", "2.2.2.2", 17, udp)
        frame = build_eth(b"\x01" * 6, b"\x02" * 6, 0x0800) + ip
        pkt = parse_packet(frame, 1700000005.5, len(frame), DLT_EN10MB, index=1)
        assert pkt is not None

        dump = format_hex_dump(frame)
        self.assertIn("0000", dump)
        self.assertIn("ABCDEF", dump)

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "test.pcap")
            count = write_pcap_file(out_path, [pkt])
            self.assertEqual(count, 1)
            with open(out_path, "rb") as f:
                data = f.read()
            self.assertEqual(len(data), 24 + 16 + len(frame))
            magic, v_maj, v_min, _, _, snaplen, network = struct.unpack("<IHHiIII", data[:24])
            self.assertEqual(magic, 0xA1B2C3D4)
            self.assertEqual((v_maj, v_min), (2, 4))
            self.assertEqual(snaplen, 65535)
            self.assertEqual(network, DLT_EN10MB)


class TestHelpers(unittest.TestCase):
    def test_parse_port_filter(self) -> None:
        self.assertIsNone(parse_port_filter(""))
        self.assertEqual(parse_port_filter("443"), {443})
        self.assertEqual(parse_port_filter("80, 443，53"), {53, 80, 443})
        self.assertEqual(parse_port_filter("8000-8002,443"), {443, 8000, 8001, 8002})
        with self.assertRaises(ValueError):
            parse_port_filter("70000")
        with self.assertRaises(ValueError):
            parse_port_filter("9000-8000")

    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(2048), "2.0 KB")


class TestProcessMapper(unittest.TestCase):
    def test_parse_and_match_process_filter(self) -> None:
        self.assertEqual(parse_process_filter(""), (None, None))
        self.assertEqual(parse_process_filter("全部进程"), (None, None))
        self.assertEqual(parse_process_filter("1234"), (1234, None))
        self.assertEqual(parse_process_filter("chrome.exe (PID 4567)"), (4567, None))
        self.assertEqual(parse_process_filter("Chrome"), (None, "chrome"))

        self.assertTrue(matches_process_filter(4567, "chrome.exe", 4567, None))
        self.assertFalse(matches_process_filter(1111, "chrome.exe", 4567, None))
        self.assertTrue(matches_process_filter(4567, "chrome.exe", None, "chrome"))
        self.assertFalse(matches_process_filter(4567, "python.exe", None, "chrome"))

    def test_list_running_processes_contains_self(self) -> None:
        procs = list_running_processes()
        pids = {p.pid for p in procs}
        self.assertIn(os.getpid(), pids)

    def test_filter_process_list(self) -> None:
        sample = [
            ProcessInfo(pid=0, name="System Idle Process"),
            ProcessInfo(pid=1024, name="chrome.exe"),
            ProcessInfo(pid=2048, name="python.exe"),
            ProcessInfo(pid=3096, name="Code.exe"),
        ]
        self.assertEqual(len(filter_process_list(sample, "")), 3)
        self.assertEqual([p.pid for p in filter_process_list(sample, "CHR")], [1024])
        self.assertEqual([p.pid for p in filter_process_list(sample, "2048")], [2048])
        self.assertEqual(filter_process_list(sample, "not-exist"), [])

    def test_live_tcp_and_udp_socket_lookup(self) -> None:
        my_pid = os.getpid()
        mapper = ProcessSocketMapper()

        # 绑定临时本地 TCP 与 UDP 端口并验证 iphlpapi 映射能精确命中当前进程
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_sock, socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM
        ) as udp_sock:
            tcp_sock.bind(("127.0.0.1", 0))
            tcp_sock.listen(1)
            tcp_port = tcp_sock.getsockname()[1]

            udp_sock.bind(("127.0.0.1", 0))
            udp_port = udp_sock.getsockname()[1]

            mapper.refresh(force=True)
            tcp_res = mapper.lookup("TCP", "127.0.0.1", tcp_port, "127.0.0.1", 55555)
            udp_res = mapper.lookup("UDP", "127.0.0.1", udp_port, "8.8.8.8", 53)

            self.assertIsNotNone(tcp_res)
            self.assertIsNotNone(udp_res)
            assert tcp_res is not None and udp_res is not None
            self.assertEqual(tcp_res[0], my_pid)
            self.assertEqual(udp_res[0], my_pid)
            self.assertIn("python", tcp_res[1].lower())
            self.assertIn("python", udp_res[1].lower())


def _create_self_signed_cert(tmpdir: str) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "demo.local.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(tmpdir, "cert.pem")
    key_path = os.path.join(tmpdir, "key.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


class TestTlsDecryptor(unittest.TestCase):
    def _run_tls_handshake_and_decrypt(self, tls_version: ssl.TLSVersion) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cert_path, key_path = _create_self_signed_cert(tmpdir)
            keylog_path = os.path.join(tmpdir, "sslkeys.log")

            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.minimum_version = tls_version
            srv_ctx.maximum_version = tls_version
            srv_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

            cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            cli_ctx.minimum_version = tls_version
            cli_ctx.maximum_version = tls_version
            cli_ctx.check_hostname = False
            cli_ctx.verify_mode = ssl.CERT_NONE
            cli_ctx.keylog_filename = keylog_path

            c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
            s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
            client = cli_ctx.wrap_bio(c_in, c_out, server_side=False, server_hostname="demo.local.test")
            server = srv_ctx.wrap_bio(s_in, s_out, server_side=True)

            decryptor = TlsStreamDecryptor(keylog_path)
            c_seq = 1000
            s_seq = 5000
            decrypted_c2s = bytearray()
            decrypted_s2c = bytearray()
            seen_sni = ""

            def pump_wire() -> None:
                nonlocal c_seq, s_seq, seen_sni
                data = c_out.read()
                if data:
                    res = decryptor.process_tcp_packet(
                        "10.0.0.1", 50000, "10.0.0.2", 443, c_seq, data
                    )
                    c_seq += len(data)
                    if res:
                        if res.sni:
                            seen_sni = res.sni
                        decrypted_c2s.extend(res.plaintext)
                    s_in.write(data)

                data = s_out.read()
                if data:
                    res = decryptor.process_tcp_packet(
                        "10.0.0.2", 443, "10.0.0.1", 50000, s_seq, data
                    )
                    s_seq += len(data)
                    if res:
                        if res.sni:
                            seen_sni = res.sni
                        decrypted_s2c.extend(res.plaintext)
                    c_in.write(data)

            # 完成真实 OpenSSL TLS 握手
            for _ in range(16):
                c_done = s_done = False
                try:
                    client.do_handshake()
                    c_done = True
                except ssl.SSLWantReadError:
                    pass
                pump_wire()
                try:
                    server.do_handshake()
                    s_done = True
                except ssl.SSLWantReadError:
                    pass
                pump_wire()
                if c_done and s_done:
                    break

            req_plain = b"GET /secret?k=123 HTTP/1.1\r\nHost: demo.local.test\r\n\r\n"
            resp_plain = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello-world"

            client.write(req_plain)
            pump_wire()
            self.assertEqual(server.read(4096), req_plain)

            server.write(resp_plain)
            pump_wire()
            self.assertEqual(client.read(4096), resp_plain)

            self.assertEqual(seen_sni, "demo.local.test")
            self.assertEqual(bytes(decrypted_c2s), req_plain)
            self.assertEqual(bytes(decrypted_s2c), resp_plain)
            cli_ctx.keylog_filename = None

    def test_real_openssl_tls13_decryption(self) -> None:
        self._run_tls_handshake_and_decrypt(ssl.TLSVersion.TLSv1_3)

    def test_real_openssl_tls12_decryption(self) -> None:
        self._run_tls_handshake_and_decrypt(ssl.TLSVersion.TLSv1_2)


class TestTlsMitmProxy(unittest.TestCase):
    def test_end_to_end_https_mitm_with_self_signed_ca(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            srv_cert, srv_key = _create_self_signed_cert(tmpdir)
            ca_dir = os.path.join(tmpdir, "ca")
            ca_mgr = LocalCAManager(ca_dir)

            # 1. 启动本地真实 HTTPS 测试服务端
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=srv_cert, keyfile=srv_key)
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(5)
            srv_port = srv_sock.getsockname()[1]

            def run_https_server() -> None:
                try:
                    conn, _ = srv_sock.accept()
                    with srv_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                        req = tls_conn.recv(4096)
                        if req:
                            tls_conn.sendall(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\nmitm-plaintext-ok"
                            )
                finally:
                    srv_sock.close()

            srv_thread = threading.Thread(target=run_https_server, daemon=True)
            srv_thread.start()

            # 2. 启动自建 CA 的本地 MITM 代理
            captured_plaintexts: list[bytes] = []
            proxy = TlsMitmProxy(
                ca_manager=ca_mgr,
                on_packet=lambda pkt: captured_plaintexts.append(pkt.tls_plaintext),
                listen_host="127.0.0.1",
                listen_port=0,
                verify_upstream=False,
            )
            proxy_port = proxy.start()

            try:
                # 3. 客户端通过 HTTP CONNECT 连接 MITM 代理，并严格使用自建 Root CA 校验证书
                raw = socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0)
                raw.sendall(f"CONNECT 127.0.0.1:{srv_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
                connect_resp = raw.recv(4096)
                self.assertIn(b"200 Connection Established", connect_resp)

                cli_ctx = ssl.create_default_context(cafile=ca_mgr.ca_cert_path)
                with cli_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls_cli:
                    tls_cli.sendall(b"GET /mitm-test HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    resp = tls_cli.recv(4096)
                    self.assertIn(b"mitm-plaintext-ok", resp)

                srv_thread.join(timeout=3.0)
            finally:
                proxy.stop()
                ca_mgr.cleanup()

            combined = b"".join(captured_plaintexts)
            self.assertIn(b"GET /mitm-test HTTP/1.1", combined)
            self.assertIn(b"mitm-plaintext-ok", combined)


if __name__ == "__main__":
    unittest.main()
