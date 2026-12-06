"""
自建 Root CA 证书与本地 TLS 中间人代理（MITM Debugging Proxy）模块。

工作原理（与 Fiddler / Charles / mitmproxy 相同）：
1. 在本地 certs/ 目录自动生成并持久化自建 Root CA 证书 (ca.crt / ca.key)。
2. 用户信任该 CA 证书后，将系统/浏览器/目标程序代理设为 127.0.0.1:<port>。
3. 代理收到 HTTPS CONNECT 请求时，使用自建 Root CA 为目标域名动态签发叶证书，
   与客户端建立本地 TLS 连接，同时与上游目标服务器建立真实 TLS 连接。
4. 双向转发数据并将解密后的明文实时回调给抓包器展示。
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import select
import socket
import ssl
import tempfile
import threading
import time
from typing import Callable, Dict, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from npcap_binding import DLT_NULL
from packet_parser import ParsedPacket


class LocalCAManager:
    """自建 Root CA 与按域名动态签发叶证书管理器。"""

    def __init__(self, cert_dir: str = "certs") -> None:
        self.cert_dir = os.path.abspath(cert_dir)
        self.ca_cert_path = os.path.join(self.cert_dir, "ca.crt")
        self.ca_key_path = os.path.join(self.cert_dir, "ca.key")
        self._lock = threading.Lock()
        self._leaf_cache: Dict[str, ssl.SSLContext] = {}
        self._temp_dir = tempfile.TemporaryDirectory(prefix="anqv_mitm_certs_")

        self._ca_cert: Optional[x509.Certificate] = None
        self._ca_key: Optional[rsa.RSAPrivateKey] = None
        self.ensure_ca()

    def ensure_ca(self) -> Tuple[str, str]:
        """若 CA 证书不存在则自动生成，否则直接加载。"""
        os.makedirs(self.cert_dir, exist_ok=True)
        if os.path.isfile(self.ca_cert_path) and os.path.isfile(self.ca_key_path):
            with open(self.ca_cert_path, "rb") as f:
                self._ca_cert = x509.load_pem_x509_certificate(f.read())
            with open(self.ca_key_path, "rb") as f:
                self._ca_key = serialization.load_pem_private_key(f.read(), password=None)
            return self.ca_cert_path, self.ca_key_path

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Anqv Local Sniffer"),
                x509.NameAttribute(NameOID.COMMON_NAME, "Anqv Local Debugging Root CA"),
            ]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False
            )
            .sign(key, hashes.SHA256())
        )

        with open(self.ca_cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(self.ca_key_path, "wb") as f:
            f.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )

        self._ca_cert = cert
        self._ca_key = key
        return self.ca_cert_path, self.ca_key_path

    def get_server_ssl_context(self, host: str) -> ssl.SSLContext:
        """为指定域名或 IP 动态签发并缓存服务端 SSLContext。"""
        host_key = host.strip().lower()
        with self._lock:
            cached = self._leaf_cache.get(host_key)
            if cached is not None:
                return cached

            assert self._ca_cert is not None and self._ca_key is not None
            leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            now = datetime.datetime.now(datetime.timezone.utc)

            san_entries = []
            try:
                ip_obj = ipaddress.ip_address(host_key)
                san_entries.append(x509.IPAddress(ip_obj))
            except ValueError:
                san_entries.append(x509.DNSName(host_key))

            cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host_key[:64])]))
                .issuer_name(self._ca_cert.subject)
                .public_key(leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=365))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=True,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=False,
                        crl_sign=False,
                        encipher_only=False,
                        decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(
                    x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
                )
                .add_extension(
                    x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
                    critical=False,
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()),
                    critical=False,
                )
                .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
                .sign(self._ca_key, hashes.SHA256())
            )

            safe_name = "".join(c if c.isalnum() or c in ".-_" else "_" for c in host_key)[:64]
            cert_file = os.path.join(self._temp_dir.name, f"{safe_name}_{len(self._leaf_cache)}.crt")
            key_file = os.path.join(self._temp_dir.name, f"{safe_name}_{len(self._leaf_cache)}.key")
            with open(cert_file, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))
                f.write(self._ca_cert.public_bytes(serialization.Encoding.PEM))
            with open(key_file, "wb") as f:
                f.write(
                    leaf_key.private_bytes(
                        serialization.Encoding.PEM,
                        serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption(),
                    )
                )

            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
            self._leaf_cache[host_key] = ctx
            return ctx

    def cleanup(self) -> None:
        try:
            self._temp_dir.cleanup()
        except Exception:
            pass


PacketCallback = Callable[[ParsedPacket], None]
ProcessResolver = Callable[[str, str, int, str, int], Optional[Tuple[int, str]]]


class TlsMitmProxy:
    """本地 HTTP / HTTPS(TLS) 中间人明文抓包代理服务器。"""

    def __init__(
        self,
        ca_manager: LocalCAManager,
        on_packet: PacketCallback,
        process_resolver: Optional[ProcessResolver] = None,
        listen_host: str = "127.0.0.1",
        listen_port: int = 8888,
        verify_upstream: bool = True,
        upstream_cafile: Optional[str] = None,
    ) -> None:
        self.ca_manager = ca_manager
        self.on_packet = on_packet
        self.process_resolver = process_resolver
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.verify_upstream = verify_upstream
        self.upstream_cafile = upstream_cafile

        self._server_sock: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self._accept_thread: Optional[threading.Thread] = None
        self._seq_lock = threading.Lock()
        self._seq_counter = 0

    @property
    def is_running(self) -> bool:
        return self._server_sock is not None and not self._stop_event.is_set()

    def start(self) -> int:
        """启动代理监听，返回实际监听端口。"""
        if self.is_running:
            return self.listen_port
        self._stop_event.clear()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.listen_host, self.listen_port))
        srv.listen(128)
        srv.settimeout(0.5)
        self.listen_port = srv.getsockname()[1]
        self._server_sock = srv

        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name="TlsMitmProxyAccept",
            daemon=True,
        )
        self._accept_thread.start()
        return self.listen_port

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._accept_thread and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=1.5)

    def _next_index(self) -> int:
        with self._seq_lock:
            self._seq_counter += 1
            return self._seq_counter

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            srv = self._server_sock
            if srv is None:
                break
            try:
                client_sock, client_addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(
                target=self._handle_client,
                args=(client_sock, client_addr),
                daemon=True,
            )
            t.start()

    def _emit_plaintext_packet(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        host: str,
        data: bytes,
        direction_tag: str,
        pid: Optional[int],
        proc_name: str,
    ) -> None:
        pkt = ParsedPacket(
            index=self._next_index(),
            timestamp=time.time(),
            wire_len=len(data),
            datalink=DLT_NULL,
            protocol="TCP",
            ip_version=4,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            ttl=64,
            src_mac="",
            dst_mac="",
            payload=data,
            raw_data=data,
            pid=pid,
            process_name=proc_name,
            tls_info=f"MITM {direction_tag} ({len(data)}B)",
            tls_sni=host,
            tls_plaintext=data,
        )
        self.on_packet(pkt)

    @staticmethod
    def _recv_http_header(sock: socket.socket) -> bytes:
        buf = bytearray()
        sock.settimeout(10.0)
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    def _build_upstream_ssl_context(self) -> ssl.SSLContext:
        if self.verify_upstream:
            ctx = ssl.create_default_context(cafile=self.upstream_cafile)
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _handle_client(self, client_sock: socket.socket, client_addr: Tuple[str, int]) -> None:
        client_ip, client_port = client_addr[0], client_addr[1]
        pid: Optional[int] = None
        proc_name = ""
        if self.process_resolver is not None:
            resolved = self.process_resolver(
                "TCP", client_ip, client_port, self.listen_host, self.listen_port
            )
            if resolved is not None:
                pid, proc_name = resolved

        try:
            header_bytes = self._recv_http_header(client_sock)
            if not header_bytes:
                return
            first_line = header_bytes.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            parts = first_line.split()
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]

            if method == "CONNECT":
                self._handle_connect(
                    client_sock, client_ip, client_port, target, pid, proc_name
                )
            else:
                self._handle_plain_http(
                    client_sock, client_ip, client_port, header_bytes, pid, proc_name
                )
        except Exception:
            pass
        finally:
            try:
                client_sock.close()
            except OSError:
                pass

    def _handle_connect(
        self,
        client_sock: socket.socket,
        client_ip: str,
        client_port: int,
        target: str,
        pid: Optional[int],
        proc_name: str,
    ) -> None:
        if ":" in target:
            host, port_str = target.rsplit(":", 1)
            port = int(port_str)
        else:
            host, port = target, 443
        host = host.strip("[]")

        # 1. 连接上游目标服务器并完成 TLS 握手
        raw_upstream = socket.create_connection((host, port), timeout=10.0)
        upstream_ip = raw_upstream.getpeername()[0]
        upstream_ctx = self._build_upstream_ssl_context()
        upstream_tls = upstream_ctx.wrap_socket(raw_upstream, server_hostname=host)

        # 2. 回复客户端 200 Connection Established
        client_tls: Optional[ssl.SSLSocket] = None
        try:
            client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

            # 3. 使用自建 Root CA 动态签发该域名的叶证书并与客户端完成 TLS 握手
            server_ctx = self.ca_manager.get_server_ssl_context(host)
            client_tls = server_ctx.wrap_socket(client_sock, server_side=True)

            # 4. 双向明文转发与抓包记录
            self._relay_bidirectional(
                client_tls,
                upstream_tls,
                client_ip,
                client_port,
                upstream_ip,
                port,
                host,
                pid,
                proc_name,
            )
        finally:
            for s in (client_tls, upstream_tls):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def _handle_plain_http(
        self,
        client_sock: socket.socket,
        client_ip: str,
        client_port: int,
        initial_data: bytes,
        pid: Optional[int],
        proc_name: str,
    ) -> None:
        # 从 Host 头提取目标地址
        host = ""
        port = 80
        for line in initial_data.split(b"\r\n")[1:]:
            if not line:
                break
            if line.lower().startswith(b"host:"):
                val = line.split(b":", 1)[1].strip().decode("latin-1", errors="ignore")
                if ":" in val:
                    host, p_str = val.rsplit(":", 1)
                    port = int(p_str)
                else:
                    host = val
                break
        if not host:
            return

        upstream = socket.create_connection((host, port), timeout=10.0)
        upstream_ip = upstream.getpeername()[0]
        try:
            self._emit_plaintext_packet(
                client_ip, client_port, upstream_ip, port, host, initial_data, "HTTP请求", pid, proc_name
            )
            upstream.sendall(initial_data)
            self._relay_bidirectional(
                client_sock, upstream, client_ip, client_port, upstream_ip, port, host, pid, proc_name
            )
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _relay_bidirectional(
        self,
        client_sock: socket.socket,
        upstream_sock: socket.socket,
        client_ip: str,
        client_port: int,
        upstream_ip: str,
        upstream_port: int,
        host: str,
        pid: Optional[int],
        proc_name: str,
    ) -> None:
        client_sock.settimeout(1.0)
        upstream_sock.settimeout(1.0)
        sockets = [client_sock, upstream_sock]
        while not self._stop_event.is_set():
            try:
                readable, _, _ = select.select(sockets, [], [], 0.5)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            for sock in readable:
                try:
                    data = sock.recv(16384)
                except (ssl.SSLWantReadError, socket.timeout):
                    continue
                except OSError:
                    return
                if not data:
                    return
                if sock is client_sock:
                    self._emit_plaintext_packet(
                        client_ip,
                        client_port,
                        upstream_ip,
                        upstream_port,
                        host,
                        data,
                        "客户端->服务器",
                        pid,
                        proc_name,
                    )
                    upstream_sock.sendall(data)
                else:
                    self._emit_plaintext_packet(
                        upstream_ip,
                        upstream_port,
                        client_ip,
                        client_port,
                        host,
                        data,
                        "服务器->客户端",
                        pid,
                        proc_name,
                    )
                    client_sock.sendall(data)
