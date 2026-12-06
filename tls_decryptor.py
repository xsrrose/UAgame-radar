"""
TCP TLS 1.2 / 1.3 协议解析与明文解密模块（基于标准 SSLKEYLOGFILE）。

支持：
- TCP 流重组（按序列号处理分片与重传）
- TLS 握手元数据提取（SNI 域名、TLS 版本、协商加密套件）
- 基于标准 NSS Key Log (SSLKEYLOGFILE) 的被动明文解密：
  * TLS 1.3: AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305
  * TLS 1.2: AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 / AES-128-CBC / AES-256-CBC
- 实时监听 KeyLog 文件增量更新，捕获抓包期间新建的 TLS 连接
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover
    CRYPTO_AVAILABLE = False


# TLS 记录层 ContentType
TLS_CHANGE_CIPHER_SPEC = 0x14
TLS_ALERT = 0x15
TLS_HANDSHAKE = 0x16
TLS_APPLICATION_DATA = 0x17

# TLS 握手消息类型
HS_CLIENT_HELLO = 0x01
HS_SERVER_HELLO = 0x02

# (name, mode, key_len, iv_len, mac_len, hash_name)
# mode: "gcm" | "chacha" | "cbc"
CIPHER_SUITES: Dict[int, Tuple[str, str, int, int, int, str]] = {
    # TLS 1.3
    0x1301: ("TLS_AES_128_GCM_SHA256", "gcm", 16, 12, 0, "sha256"),
    0x1302: ("TLS_AES_256_GCM_SHA384", "gcm", 32, 12, 0, "sha384"),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", "chacha", 32, 12, 0, "sha256"),
    # TLS 1.2 AEAD
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "gcm", 16, 4, 0, "sha256"),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "gcm", 32, 4, 0, "sha384"),
    0xC02B: ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "gcm", 16, 4, 0, "sha256"),
    0xC02C: ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "gcm", 32, 4, 0, "sha384"),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", "gcm", 16, 4, 0, "sha256"),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", "gcm", 32, 4, 0, "sha384"),
    0xCCA8: ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "chacha", 32, 12, 0, "sha256"),
    0xCCA9: ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "chacha", 32, 12, 0, "sha256"),
    # TLS 1.2 CBC
    0xC013: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "cbc", 16, 16, 20, "sha256"),
    0xC014: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "cbc", 32, 16, 20, "sha256"),
    0xC027: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "cbc", 16, 16, 32, "sha256"),
    0xC028: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "cbc", 32, 16, 48, "sha384"),
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", "cbc", 16, 16, 20, "sha256"),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", "cbc", 32, 16, 20, "sha256"),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", "cbc", 16, 16, 32, "sha256"),
    0x003D: ("TLS_RSA_WITH_AES_256_CBC_SHA256", "cbc", 32, 16, 32, "sha256"),
}


def _hkdf_expand(prk: bytes, info: bytes, length: int, hash_name: str) -> bytes:
    digest = getattr(hashlib, hash_name)
    hash_len = digest().digest_size
    n = (length + hash_len - 1) // hash_len
    okm = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), digest).digest()
        okm.extend(t)
    return bytes(okm[:length])


def _hkdf_expand_label(
    secret: bytes, label: bytes, context: bytes, length: int, hash_name: str
) -> bytes:
    full_label = b"tls13 " + label
    hkdf_label = (
        struct.pack("!H", length)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return _hkdf_expand(secret, hkdf_label, length, hash_name)


def _tls12_prf(secret: bytes, label: bytes, seed: bytes, length: int, hash_name: str) -> bytes:
    digest = getattr(hashlib, hash_name)
    full_seed = label + seed
    out = bytearray()
    a = full_seed
    while len(out) < length:
        a = hmac.new(secret, a, digest).digest()
        out.extend(hmac.new(secret, a + full_seed, digest).digest())
    return bytes(out[:length])


def _xor_nonce(iv: bytes, seq_num: int) -> bytes:
    seq_bytes = seq_num.to_bytes(len(iv), "big")
    return bytes(a ^ b for a, b in zip(iv, seq_bytes))


class KeyLogStore:
    """线程安全的 SSLKEYLOGFILE 读取与增量缓存器。"""

    def __init__(self, filepath: Optional[str] = None) -> None:
        self._lock = threading.Lock()
        self._filepath: Optional[str] = filepath or None
        self._mtime: float = -1.0
        self._size: int = -1
        # client_random_bytes -> {label: secret_bytes}
        self._secrets: Dict[bytes, Dict[str, bytes]] = {}
        if self._filepath:
            self.reload(force=True)

    @property
    def filepath(self) -> Optional[str]:
        return self._filepath

    def set_filepath(self, filepath: Optional[str]) -> None:
        with self._lock:
            self._filepath = filepath.strip() if filepath and filepath.strip() else None
            self._mtime = -1.0
            self._size = -1
            self._secrets.clear()
        if self._filepath:
            self.reload(force=True)

    def reload(self, force: bool = False) -> None:
        path = self._filepath
        if not path or not os.path.isfile(path):
            return
        try:
            st = os.stat(path)
        except OSError:
            return
        if not force and st.st_mtime == self._mtime and st.st_size == self._size:
            return

        parsed: Dict[bytes, Dict[str, bytes]] = {}
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split()
                    if len(parts) != 3:
                        continue
                    label, cr_hex, secret_hex = parts
                    try:
                        cr = bytes.fromhex(cr_hex)
                        sec = bytes.fromhex(secret_hex)
                    except ValueError:
                        continue
                    parsed.setdefault(cr, {})[label] = sec
        except OSError:
            return

        with self._lock:
            self._secrets = parsed
            self._mtime = st.st_mtime
            self._size = st.st_size

    def get_secret(self, client_random: bytes, label: str) -> Optional[bytes]:
        self.reload()
        with self._lock:
            entry = self._secrets.get(client_random)
            if not entry:
                return None
            return entry.get(label)

    @property
    def entry_count(self) -> int:
        self.reload()
        with self._lock:
            return len(self._secrets)


@dataclass
class _DirectionCipher:
    mode: str
    key: bytes
    iv: bytes
    mac_len: int = 0
    seq_num: int = 0
    is_tls13: bool = False

    def decrypt(self, content_type: int, version: int, payload: bytes) -> Optional[Tuple[int, bytes]]:
        """
        解密单条 TLS 记录。
        返回 (inner_content_type, plaintext) 或失败返回 None。
        """
        if not CRYPTO_AVAILABLE:
            return None

        if self.is_tls13:
            nonce = _xor_nonce(self.iv, self.seq_num)
            aad = struct.pack("!BHH", content_type, version, len(payload))
            try:
                if self.mode == "gcm":
                    plain = AESGCM(self.key).decrypt(nonce, payload, aad)
                elif self.mode == "chacha":
                    plain = ChaCha20Poly1305(self.key).decrypt(nonce, payload, aad)
                else:
                    return None
            except Exception:
                return None
            self.seq_num += 1
            # 去除 TLS 1.3 尾部零填充，最后一个非零字节是内层 ContentType
            stripped = plain.rstrip(b"\x00")
            if not stripped:
                return None
            inner_type = stripped[-1]
            return inner_type, stripped[:-1]

        # TLS 1.2
        if self.mode == "gcm":
            if len(payload) < 8 + 16:
                return None
            explicit_nonce = payload[:8]
            ciphertext = payload[8:]
            nonce = self.iv + explicit_nonce
            pt_len = len(ciphertext) - 16
            aad = struct.pack("!QBHH", self.seq_num, content_type, version, pt_len)
            try:
                plain = AESGCM(self.key).decrypt(nonce, ciphertext, aad)
            except Exception:
                return None
            self.seq_num += 1
            return content_type, plain

        if self.mode == "chacha":
            if len(payload) < 16:
                return None
            nonce = _xor_nonce(self.iv, self.seq_num)
            pt_len = len(payload) - 16
            aad = struct.pack("!QBHH", self.seq_num, content_type, version, pt_len)
            try:
                plain = ChaCha20Poly1305(self.key).decrypt(nonce, payload, aad)
            except Exception:
                return None
            self.seq_num += 1
            return content_type, plain

        if self.mode == "cbc":
            if len(payload) < 32 or (len(payload) % 16) != 0:
                return None
            record_iv = payload[:16]
            ciphertext = payload[16:]
            try:
                decryptor = Cipher(algorithms.AES(self.key), modes.CBC(record_iv)).decryptor()
                padded = decryptor.update(ciphertext) + decryptor.finalize()
            except Exception:
                return None
            pad_len = padded[-1]
            if pad_len + 1 + self.mac_len > len(padded):
                return None
            plain = padded[: len(padded) - pad_len - 1 - self.mac_len]
            self.seq_num += 1
            return content_type, plain

        return None


@dataclass
class _DirectionStream:
    buffer: bytearray = field(default_factory=bytearray)
    last_seq: Optional[int] = None
    last_len: int = 0
    encrypted: bool = False
    hs_cipher: Optional[_DirectionCipher] = None
    app_cipher: Optional[_DirectionCipher] = None
    using_app_cipher: bool = False


@dataclass
class _TlsFlowState:
    client_ep: Optional[Tuple[str, int]] = None
    client_random: Optional[bytes] = None
    server_random: Optional[bytes] = None
    cipher_suite: Optional[int] = None
    tls_version: Optional[int] = None  # 0x0303 (1.2) 或 0x0304 (1.3)
    sni: str = ""
    keys_derived: bool = False
    c2s: _DirectionStream = field(default_factory=_DirectionStream)
    s2c: _DirectionStream = field(default_factory=_DirectionStream)


@dataclass
class TlsInspectResult:
    info: str = ""
    sni: str = ""
    plaintext: bytes = b""


def _parse_client_hello(body: bytes) -> Tuple[Optional[bytes], str]:
    """解析 ClientHello，返回 (client_random, sni)。"""
    if len(body) < 38:
        return None, ""
    client_random = body[2:34]
    pos = 34
    if pos >= len(body):
        return client_random, ""
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 2 > len(body):
        return client_random, ""
    cs_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > len(body):
        return client_random, ""
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return client_random, ""
    ext_total = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    ext_end = min(len(body), pos + ext_total)

    sni = ""
    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", body[pos : pos + 4])
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:
            # server_name extension
            name_type = body[pos + 2]
            name_len = struct.unpack("!H", body[pos + 3 : pos + 5])[0]
            if name_type == 0 and pos + 5 + name_len <= ext_end:
                sni = body[pos + 5 : pos + 5 + name_len].decode("ascii", errors="ignore")
        pos += ext_len

    return client_random, sni


def _parse_server_hello(body: bytes) -> Tuple[Optional[bytes], Optional[int], int]:
    """解析 ServerHello，返回 (server_random, cipher_suite, negotiated_version)。"""
    if len(body) < 38:
        return None, None, 0x0303
    legacy_ver = struct.unpack("!H", body[0:2])[0]
    server_random = body[2:34]
    pos = 34
    if pos >= len(body):
        return server_random, None, legacy_ver
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 3 > len(body):
        return server_random, None, legacy_ver
    cipher_suite = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 3  # cipher_suite (2) + compression (1)

    negotiated = legacy_ver
    if pos + 2 <= len(body):
        ext_total = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
        ext_end = min(len(body), pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", body[pos : pos + 4])
            pos += 4
            if pos + ext_len > ext_end:
                break
            if ext_type == 0x002B and ext_len == 2:
                negotiated = struct.unpack("!H", body[pos : pos + 2])[0]
            pos += ext_len

    return server_random, cipher_suite, negotiated


class TlsStreamDecryptor:
    """管理所有 TCP 流的 TLS 握手状态与明文解密。"""

    MAX_FLOWS = 4096
    MAX_STREAM_BUF = 256 * 1024

    def __init__(self, keylog_path: Optional[str] = None) -> None:
        self.keylog = KeyLogStore(keylog_path)
        self._lock = threading.Lock()
        self._flows: Dict[Tuple[Tuple[str, int], Tuple[str, int]], _TlsFlowState] = {}

    def set_keylog_path(self, path: Optional[str]) -> None:
        self.keylog.set_filepath(path)

    def clear(self) -> None:
        with self._lock:
            self._flows.clear()

    def _canonical_key(
        self, src_ip: str, src_port: int, dst_ip: str, dst_port: int
    ) -> Tuple[Tuple[str, int], Tuple[str, int]]:
        a = (src_ip, src_port)
        b = (dst_ip, dst_port)
        return (a, b) if a <= b else (b, a)

    def _try_derive_keys(self, flow: _TlsFlowState) -> bool:
        if flow.keys_derived:
            return True
        if not flow.client_random or flow.cipher_suite is None or flow.tls_version is None:
            return False
        suite_info = CIPHER_SUITES.get(flow.cipher_suite)
        if not suite_info:
            return False
        _name, mode, key_len, iv_len, mac_len, hash_name = suite_info

        if flow.tls_version >= 0x0304:
            c_app = self.keylog.get_secret(flow.client_random, "CLIENT_TRAFFIC_SECRET_0")
            s_app = self.keylog.get_secret(flow.client_random, "SERVER_TRAFFIC_SECRET_0")
            c_hs = self.keylog.get_secret(flow.client_random, "CLIENT_HANDSHAKE_TRAFFIC_SECRET")
            s_hs = self.keylog.get_secret(flow.client_random, "SERVER_HANDSHAKE_TRAFFIC_SECRET")
            if not (c_app or s_app):
                return False

            if c_hs:
                flow.c2s.hs_cipher = _DirectionCipher(
                    mode=mode,
                    key=_hkdf_expand_label(c_hs, b"key", b"", key_len, hash_name),
                    iv=_hkdf_expand_label(c_hs, b"iv", b"", iv_len, hash_name),
                    is_tls13=True,
                )
            if s_hs:
                flow.s2c.hs_cipher = _DirectionCipher(
                    mode=mode,
                    key=_hkdf_expand_label(s_hs, b"key", b"", key_len, hash_name),
                    iv=_hkdf_expand_label(s_hs, b"iv", b"", iv_len, hash_name),
                    is_tls13=True,
                )
            if c_app:
                flow.c2s.app_cipher = _DirectionCipher(
                    mode=mode,
                    key=_hkdf_expand_label(c_app, b"key", b"", key_len, hash_name),
                    iv=_hkdf_expand_label(c_app, b"iv", b"", iv_len, hash_name),
                    is_tls13=True,
                )
            if s_app:
                flow.s2c.app_cipher = _DirectionCipher(
                    mode=mode,
                    key=_hkdf_expand_label(s_app, b"key", b"", key_len, hash_name),
                    iv=_hkdf_expand_label(s_app, b"iv", b"", iv_len, hash_name),
                    is_tls13=True,
                )
            flow.keys_derived = True
            return True

        # TLS 1.2
        if not flow.server_random:
            return False
        master = self.keylog.get_secret(flow.client_random, "CLIENT_RANDOM")
        if not master:
            return False

        # RFC 5246 key_block = client_MAC + server_MAC + client_key + server_key + client_IV + server_IV
        need = 2 * (mac_len + key_len + iv_len)
        key_block = _tls12_prf(
            master, b"key expansion", flow.server_random + flow.client_random, need, hash_name
        )
        pos = 2 * mac_len
        c_key = key_block[pos : pos + key_len]
        pos += key_len
        s_key = key_block[pos : pos + key_len]
        pos += key_len
        c_iv = key_block[pos : pos + iv_len]
        pos += iv_len
        s_iv = key_block[pos : pos + iv_len]

        flow.c2s.app_cipher = _DirectionCipher(
            mode=mode, key=c_key, iv=c_iv, mac_len=mac_len, is_tls13=False
        )
        flow.s2c.app_cipher = _DirectionCipher(
            mode=mode, key=s_key, iv=s_iv, mac_len=mac_len, is_tls13=False
        )
        flow.keys_derived = True
        return True

    def process_tcp_packet(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        tcp_seq: int,
        payload: bytes,
    ) -> Optional[TlsInspectResult]:
        if not payload:
            return None

        key = self._canonical_key(src_ip, src_port, dst_ip, dst_port)
        src_ep = (src_ip, src_port)

        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                # 仅在看到有效 TLS 记录头时才开始跟踪流，避免非 TLS 流量占用内存
                if not self._looks_like_tls_start(payload):
                    return None
                if len(self._flows) >= self.MAX_FLOWS:
                    oldest_key = next(iter(self._flows))
                    del self._flows[oldest_key]
                flow = _TlsFlowState(client_ep=src_ep)
                self._flows[key] = flow

            if flow.client_ep is None:
                flow.client_ep = src_ep
            direction = flow.c2s if src_ep == flow.client_ep else flow.s2c

            # 简单过滤完全重复的 TCP 重传包
            if direction.last_seq == tcp_seq and direction.last_len == len(payload):
                return None
            direction.last_seq = tcp_seq
            direction.last_len = len(payload)

            if len(direction.buffer) + len(payload) > self.MAX_STREAM_BUF:
                direction.buffer.clear()
            direction.buffer.extend(payload)

            return self._consume_records(flow, direction, src_ep)

    @staticmethod
    def _looks_like_tls_start(payload: bytes) -> bool:
        if len(payload) < 6:
            return False
        rec_type = payload[0]
        ver_major = payload[1]
        ver_minor = payload[2]
        if rec_type == TLS_HANDSHAKE and ver_major == 3 and ver_minor in (0, 1, 2, 3, 4):
            hs_type = payload[5]
            return hs_type in (HS_CLIENT_HELLO, HS_SERVER_HELLO)
        return False

    def _consume_records(
        self,
        flow: _TlsFlowState,
        direction: _DirectionStream,
        src_ep: Tuple[str, int],
    ) -> Optional[TlsInspectResult]:
        buf = direction.buffer
        infos: List[str] = []
        plaintexts: List[bytes] = []

        while len(buf) >= 5:
            rec_type = buf[0]
            ver = struct.unpack("!H", buf[1:3])[0]
            rec_len = struct.unpack("!H", buf[3:5])[0]
            if rec_type not in (
                TLS_CHANGE_CIPHER_SPEC,
                TLS_ALERT,
                TLS_HANDSHAKE,
                TLS_APPLICATION_DATA,
            ) or rec_len > 18432:
                buf.clear()
                break
            if len(buf) < 5 + rec_len:
                break

            rec_payload = bytes(buf[5 : 5 + rec_len])
            del buf[: 5 + rec_len]

            if rec_type == TLS_HANDSHAKE and not direction.encrypted:
                if len(rec_payload) >= 4:
                    hs_type = rec_payload[0]
                    hs_len = int.from_bytes(rec_payload[1:4], "big")
                    hs_body = rec_payload[4 : 4 + hs_len]
                    if hs_type == HS_CLIENT_HELLO:
                        flow.client_ep = src_ep
                        cr, sni = _parse_client_hello(hs_body)
                        if cr:
                            flow.client_random = cr
                        if sni:
                            flow.sni = sni
                        sni_part = f" SNI={flow.sni}" if flow.sni else ""
                        infos.append(f"TLS ClientHello{sni_part}")
                    elif hs_type == HS_SERVER_HELLO:
                        sr, cs, negotiated = _parse_server_hello(hs_body)
                        if sr:
                            flow.server_random = sr
                        if cs is not None:
                            flow.cipher_suite = cs
                        flow.tls_version = negotiated
                        ver_str = "TLSv1.3" if negotiated >= 0x0304 else "TLSv1.2"
                        cs_name = CIPHER_SUITES.get(cs or 0, (f"0x{(cs or 0):04x}",))[0]
                        infos.append(f"{ver_str} ServerHello [{cs_name}]")

            elif rec_type in (TLS_HANDSHAKE, TLS_ALERT) and direction.encrypted:
                # TLS 1.2 ChangeCipherSpec 后的加密 Finished / Alert 同样消耗 seq_num
                self._try_derive_keys(flow)
                self._decrypt_record(flow, direction, rec_type, ver, rec_payload)
                label = "加密握手(Finished)" if rec_type == TLS_HANDSHAKE else "加密Alert"
                infos.append(f"TLSv1.2 {label}")

            elif rec_type == TLS_CHANGE_CIPHER_SPEC:
                if flow.tls_version is None or flow.tls_version < 0x0304:
                    direction.encrypted = True
                infos.append("TLS ChangeCipherSpec")

            elif rec_type == TLS_APPLICATION_DATA:
                ver_str = (
                    "TLSv1.3"
                    if (flow.tls_version and flow.tls_version >= 0x0304)
                    else "TLSv1.2"
                )
                self._try_derive_keys(flow)
                decrypted = self._decrypt_record(flow, direction, rec_type, ver, rec_payload)
                if decrypted is not None:
                    inner_type, pt = decrypted
                    if inner_type == TLS_APPLICATION_DATA:
                        plaintexts.append(pt)
                        infos.append(f"{ver_str} 明文 ({len(pt)}B)")
                    elif inner_type == TLS_HANDSHAKE:
                        infos.append(f"{ver_str} 加密握手 ({len(pt)}B)")
                    elif inner_type == TLS_ALERT:
                        infos.append(f"{ver_str} Alert")
                else:
                    infos.append(f"{ver_str} 加密数据 ({rec_len}B)")

        if not infos and not plaintexts:
            return None
        return TlsInspectResult(
            info=" ; ".join(infos),
            sni=flow.sni,
            plaintext=b"".join(plaintexts),
        )

    @staticmethod
    def _decrypt_record(
        flow: _TlsFlowState,
        direction: _DirectionStream,
        rec_type: int,
        ver: int,
        rec_payload: bytes,
    ) -> Optional[Tuple[int, bytes]]:
        if not flow.keys_derived:
            return None

        # TLS 1.3：握手阶段使用 hs_cipher，切换到应用数据后使用 app_cipher
        if flow.tls_version and flow.tls_version >= 0x0304:
            if direction.using_app_cipher and direction.app_cipher is not None:
                return direction.app_cipher.decrypt(rec_type, ver, rec_payload)

            if direction.hs_cipher is not None:
                res = direction.hs_cipher.decrypt(rec_type, ver, rec_payload)
                if res is not None:
                    return res

            if direction.app_cipher is not None:
                res = direction.app_cipher.decrypt(rec_type, ver, rec_payload)
                if res is not None:
                    direction.using_app_cipher = True
                    return res
            return None

        # TLS 1.2
        if direction.app_cipher is not None:
            return direction.app_cipher.decrypt(rec_type, ver, rec_payload)
        return None
