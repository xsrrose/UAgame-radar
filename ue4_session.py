#!/usr/bin/env python3
"""Discover the match key in TGCP and authenticate UE4 UDP datagrams.

The 0x4013 allocation is decrypted with the 16-byte Lobby key from 0x1002.
Its nested allocation message carries the 32-character AesKeyStr.  The UDP
AES-256-GCM key is SHA-256(KEY_SALT || AesKeyStr).  Neither the Lobby key,
AesKeyStr nor the derived key is printed by this tool.

JSONL packet_index values are one-based capture frame numbers, matching
Wireshark and the upstream replay reports.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from Crypto.Cipher import AES

from udp_protocol import (
    CapturePacket,
    LobbyFrame,
    ProtocolError,
    TlvField,
    decode_lobby_capture,
    parse_ipv4_transport,
    parse_tlv,
    read_capture,
)


KEY_SALT = bytes.fromhex(
    "9e377cb24ae16d0f5bc8932e71a4d618"
    "3f82e9550cb76a1d48f0ab237e94d10a"
)
IV_BITS = 96
TAG_BITS = 128
ENCRYPTED_OVERHEAD_BITS = 1 + IV_BITS + TAG_BITS


class SessionError(ValueError):
    pass


@dataclass(frozen=True)
class AesKeyMaterial:
    host: str
    port: int
    gid: int
    frame_index: int
    packet_index: int
    aes_key_str: str = field(repr=False)

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.aes_key_str.encode("ascii")).hexdigest()[:16]

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "gid": self.gid,
            "frameIndex": self.frame_index,
            "packetIndex": self.packet_index,
            "aesKeyStrSha256Prefix": self.fingerprint,
        }


@dataclass(frozen=True)
class DecryptedDatagram:
    packet_index: int
    direction: str
    handler_bit_offset: int
    prefix: bytes = field(repr=False)
    plaintext: bytes = field(repr=False)
    plaintext_bits: int

    def to_jsonl_row(self) -> dict[str, Any]:
        return {
            "packet_index": self.packet_index + 1,
            "direction": self.direction,
            "handler_bit_offset": self.handler_bit_offset,
            "prefix_hex": self.prefix.hex(),
            "plaintext_bits": self.plaintext_bits,
            "plaintext_hex": self.plaintext.hex(),
        }


@dataclass(frozen=True)
class DecryptedSession:
    material: AesKeyMaterial
    total_packets: int
    unmatched_packets: int
    datagrams: tuple[DecryptedDatagram, ...]

    @property
    def by_direction(self) -> dict[str, int]:
        counts = {"c2s": 0, "s2c": 0}
        for item in self.datagrams:
            counts[item.direction] += 1
        return counts

    def safe_summary(self) -> dict[str, Any]:
        return {
            "source": "TGCP allocation",
            "material": self.material.to_safe_dict(),
            "udpPackets": self.total_packets,
            "authenticated": len(self.datagrams),
            "unmatchedOrPlain": self.unmatched_packets,
            "authenticatedByDirection": self.by_direction,
        }


def derive_udp_key(aes_key_str: str) -> bytes:
    """Derive the 32-byte UDP key without exposing it to callers' logs."""
    try:
        raw = aes_key_str.encode("ascii")
    except UnicodeEncodeError as exc:
        raise SessionError("AesKeyStr must be ASCII") from exc
    if len(raw) != 32:
        raise SessionError("AesKeyStr must contain exactly 32 ASCII characters")
    return hashlib.sha256(KEY_SALT + raw).digest()


def _select_fields(
    fields: Iterable[TlvField],
    wanted: dict[int, int],
) -> dict[int, Any] | None:
    selected: dict[int, Any] = {}
    for item in fields:
        if item.field_number not in wanted:
            continue
        if (
            item.field_number in selected
            or item.wire_type != wanted[item.field_number]
        ):
            return None
        selected[item.field_number] = item.value
    return selected


def _material_from_payload(
    frame_index: int,
    packet_index: int,
    payload: bytes,
) -> AesKeyMaterial | None:
    """Parse the verified 0x080001A1 allocation envelope."""
    try:
        outer = list(parse_tlv(payload))
    except ProtocolError:
        return None
    if not any(
        item.field_number == 1
        and item.wire_type == 2
        and item.value == b""
        for item in outer
    ):
        return None
    allocations = [
        item.value
        for item in outer
        if item.field_number in (2, 4)
        and item.wire_type == 2
        and isinstance(item.value, bytes)
    ]
    for allocation in allocations:
        try:
            inner = list(parse_tlv(allocation))
        except ProtocolError:
            continue
        selected = _select_fields(inner, {2: 2, 3: 0, 4: 0, 5: 2})
        if selected is None:
            continue
        host_raw = selected.get(2)
        port = selected.get(3)
        gid = selected.get(4)
        key_raw = selected.get(5)
        if not (
            isinstance(host_raw, bytes)
            and isinstance(port, int)
            and isinstance(gid, int)
            and isinstance(key_raw, bytes)
            and 0 < port <= 0xFFFF
        ):
            continue
        try:
            host = host_raw.decode("ascii")
            aes_key_str = key_raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        if (
            host
            and len(aes_key_str) == 32
            and all(char.isascii() and char.isalnum() for char in aes_key_str)
        ):
            return AesKeyMaterial(
                host=host,
                port=port,
                gid=gid,
                frame_index=frame_index,
                packet_index=packet_index,
                aes_key_str=aes_key_str,
            )
    return None


def extract_key_materials(
    frames: Iterable[LobbyFrame],
) -> list[AesKeyMaterial]:
    unique: dict[tuple[int, str], AesKeyMaterial] = {}
    for frame in frames:
        for record in frame.records:
            if record.message_id != 0x080001A1:
                continue
            material = _material_from_payload(
                frame.frame_index,
                frame.first_packet,
                record.payload,
            )
            if material is not None:
                unique[(material.port, material.aes_key_str)] = material
    return list(unique.values())


def terminated_bit_count(data: bytes) -> int:
    if not data or data[-1] == 0:
        raise SessionError("UE bit stream is missing its termination bit")
    return (len(data) - 1) * 8 + data[-1].bit_length() - 1


def strip_termination_bit(data: bytes) -> tuple[bytes, int]:
    bit_count = terminated_bit_count(data)
    output = bytearray(data[: (bit_count + 7) // 8])
    if bit_count & 7:
        output[-1] &= (1 << (bit_count & 7)) - 1
    return bytes(output), bit_count


def read_bit_range(data: bytes, start: int, count: int) -> bytes:
    if start < 0 or count < 0 or start + count > len(data) * 8:
        raise SessionError("bit range is outside the packet")
    output = bytearray((count + 7) // 8)
    for index in range(count):
        source = start + index
        if data[source // 8] & (1 << (source & 7)):
            output[index // 8] |= 1 << (index & 7)
    return bytes(output)


def _decrypt_at_offset(data: bytes, key: bytes, offset: int) -> tuple[bytes, int]:
    packet_bits = terminated_bit_count(data)
    encrypted_bits = packet_bits - offset
    if encrypted_bits < ENCRYPTED_OVERHEAD_BITS:
        raise SessionError("packet is too short for an encrypted handler payload")
    ciphertext_bits = encrypted_bits - ENCRYPTED_OVERHEAD_BITS
    if ciphertext_bits % 8:
        raise SessionError("AES-GCM ciphertext is not byte aligned")
    if not data[offset // 8] & (1 << (offset & 7)):
        raise SessionError("handler encryption flag is not set")
    iv = read_bit_range(data, offset + 1, IV_BITS)
    tag = read_bit_range(data, offset + 1 + IV_BITS, TAG_BITS)
    ciphertext = read_bit_range(
        data,
        offset + ENCRYPTED_OVERHEAD_BITS,
        ciphertext_bits,
    )
    try:
        plain = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=16).decrypt_and_verify(
            ciphertext,
            tag,
        )
    except ValueError as exc:
        raise SessionError("AES-256-GCM tag authentication failed") from exc
    return strip_termination_bit(plain)


def _candidate_offsets(direction: str, max_offset: int = 128) -> Iterable[int]:
    preferred = (1, 65) if direction == "s2c" else (65, 1)
    yielded = set(preferred)
    yield from preferred
    for offset in range(max_offset):
        if offset not in yielded:
            yield offset


def decrypt_udp_datagram(
    data: bytes,
    key: bytes,
    direction: str,
    packet_index: int,
    *,
    max_offset: int = 128,
) -> DecryptedDatagram | None:
    if direction not in ("c2s", "s2c"):
        raise SessionError("direction must be c2s or s2c")
    if len(key) != 32:
        raise SessionError("UDP AES-GCM requires a 32-byte key")
    try:
        packet_bits = terminated_bit_count(data)
    except SessionError:
        return None
    for offset in _candidate_offsets(direction, min(max_offset, packet_bits)):
        try:
            plaintext, plaintext_bits = _decrypt_at_offset(data, key, offset)
        except SessionError:
            continue
        return DecryptedDatagram(
            packet_index=packet_index,
            direction=direction,
            handler_bit_offset=offset,
            prefix=read_bit_range(data, 0, offset),
            plaintext=plaintext,
            plaintext_bits=plaintext_bits,
        )
    return None


def _udp_datagrams(
    packets: Iterable[CapturePacket],
    port: int,
) -> tuple[int, list[tuple[CapturePacket, str]]]:
    total = 0
    rows: list[tuple[CapturePacket, str]] = []
    for packet in packets:
        try:
            transport = parse_ipv4_transport(packet.link_type, packet.data)
        except ProtocolError:
            continue
        if transport.protocol != 17 or port not in (
            transport.src_port,
            transport.dst_port,
        ):
            continue
        total += 1
        direction = "c2s" if transport.dst_port == port else "s2c"
        rows.append((packet, direction))
    return total, rows


def decrypt_session(
    capture: str | Path,
    material: AesKeyMaterial,
    packets: list[CapturePacket] | None = None,
) -> DecryptedSession:
    packets = list(read_capture(Path(capture))) if packets is None else packets
    key = derive_udp_key(material.aes_key_str)
    total, rows = _udp_datagrams(packets, material.port)
    decrypted: list[DecryptedDatagram] = []
    for packet, direction in rows:
        try:
            transport = parse_ipv4_transport(packet.link_type, packet.data)
        except ProtocolError:
            continue
        item = decrypt_udp_datagram(
            transport.payload,
            key,
            direction,
            packet.index,
        )
        if item is not None:
            decrypted.append(item)
    return DecryptedSession(
        material=material,
        total_packets=total,
        unmatched_packets=total - len(decrypted),
        datagrams=tuple(decrypted),
    )


def discover_capture_session(
    capture: str | Path,
    *,
    lobby_port: int = 28062,
) -> tuple[DecryptedSession, dict[str, Any]]:
    """Decrypt Lobby, recover AesKeyStr, and select the authenticated UDP match."""
    path = Path(capture)
    packets = list(read_capture(path))
    frames, lobby_stats = decode_lobby_capture(packets, lobby_port)
    materials = extract_key_materials(frames)
    if not materials:
        raise SessionError("no validated TGCP allocation AesKeyStr was found")
    candidates: list[DecryptedSession] = []
    for material in materials:
        session = decrypt_session(path, material, packets)
        if session.datagrams:
            candidates.append(session)
    if not candidates:
        raise SessionError("no candidate session authenticated any UDP datagrams")
    candidates.sort(key=lambda item: len(item.datagrams), reverse=True)
    if (
        len(candidates) > 1
        and len(candidates[0].datagrams) == len(candidates[1].datagrams)
    ):
        raise SessionError(
            "multiple candidate sessions authenticated the same number of datagrams"
        )
    return candidates[0], lobby_stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--lobby-port", type=int, default=28062)
    parser.add_argument("--output-jsonl", type=Path)
    args = parser.parse_args(argv)
    try:
        session, lobby_stats = discover_capture_session(
            args.capture,
            lobby_port=args.lobby_port,
        )
        if args.output_jsonl is not None:
            args.output_jsonl.parent.mkdir(parents=True, exist_ok=True)
            with args.output_jsonl.open("w", encoding="utf-8", newline="\n") as handle:
                for item in session.datagrams:
                    handle.write(
                        json.dumps(
                            item.to_jsonl_row(),
                            ensure_ascii=False,
                            separators=(",", ":"),
                        )
                    )
                    handle.write("\n")
        summary = {
            "capture": str(args.capture),
            "captureSha256": hashlib.sha256(args.capture.read_bytes()).hexdigest(),
            "lobby": lobby_stats,
            "session": session.safe_summary(),
        }
        if args.output_jsonl is not None:
            summary["outputJsonl"] = str(args.output_jsonl)
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        json.dump(summary, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0
    except (OSError, ProtocolError, SessionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
