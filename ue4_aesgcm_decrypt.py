"""Decrypt UE4 AESGCMHandlerComponent payloads from a classic PCAP capture."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sys
from typing import Iterable

from Crypto.Cipher import AES

from tgcp_kind2_decrypt import (
    AesKeyMaterial,
    aes_key_material_candidate,
    decrypt_sessions,
    read_pcap,
)


KEY_SALT = bytes.fromhex(
    "9e377cb24ae16d0f5bc8932e71a4d618"
    "3f82e9550cb76a1d48f0ab237e94d10a"
)
IV_BITS = 96
TAG_BITS = 128
ENCRYPTED_OVERHEAD_BITS = 1 + IV_BITS + TAG_BITS


@dataclass(frozen=True)
class DecryptedDatagram:
    packet_index: int
    direction: str
    handler_bit_offset: int
    prefix: bytes
    iv: bytes
    plaintext: bytes
    plaintext_bits: int


@dataclass(frozen=True)
class SessionCandidate:
    port: int
    aes_key_str: str
    source: str


def derive_key(aes_key_str: str) -> bytes:
    try:
        raw = aes_key_str.encode("ascii")
    except UnicodeEncodeError as error:
        raise ValueError("AesKeyStr must contain ASCII characters") from error
    if len(raw) != 32:
        raise ValueError("AesKeyStr must contain exactly 32 ASCII characters")
    return hashlib.sha256(KEY_SALT + raw).digest()


def terminated_bit_count(data: bytes) -> int:
    """Return the UE bit count encoded by the highest set bit in the last byte."""
    if not data or data[-1] == 0:
        raise ValueError("UE bit stream is missing its termination bit")
    return (len(data) - 1) * 8 + data[-1].bit_length() - 1


def strip_termination_bit(data: bytes) -> tuple[bytes, int]:
    bit_count = terminated_bit_count(data)
    output = bytearray(data[: (bit_count + 7) // 8])
    if bit_count & 7:
        output[-1] &= (1 << (bit_count & 7)) - 1
    return bytes(output), bit_count


def read_bits(data: bytes, start: int, count: int) -> bytes:
    if start < 0 or count < 0 or start + count > len(data) * 8:
        raise ValueError("requested bit range is outside the packet")
    output = bytearray((count + 7) // 8)
    for index in range(count):
        source_bit = start + index
        if data[source_bit // 8] & (1 << (source_bit & 7)):
            output[index // 8] |= 1 << (index & 7)
    return bytes(output)


def decrypt_at_offset(data: bytes, key: bytes, offset: int) -> tuple[bytes, int, bytes]:
    packet_bits = terminated_bit_count(data)
    encrypted_bits = packet_bits - offset
    if encrypted_bits < ENCRYPTED_OVERHEAD_BITS:
        raise ValueError("packet is too short for an encrypted AES-GCM payload")
    ciphertext_bits = encrypted_bits - ENCRYPTED_OVERHEAD_BITS
    if ciphertext_bits % 8:
        raise ValueError("AES-GCM ciphertext is not byte aligned")
    if not (data[offset // 8] & (1 << (offset & 7))):
        raise ValueError("packet handler encryption flag is not set")

    iv = read_bits(data, offset + 1, IV_BITS)
    tag = read_bits(data, offset + 1 + IV_BITS, TAG_BITS)
    ciphertext = read_bits(data, offset + ENCRYPTED_OVERHEAD_BITS, ciphertext_bits)
    plain = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=16).decrypt_and_verify(
        ciphertext, tag
    )
    plaintext, plaintext_bits = strip_termination_bit(plain)
    return plaintext, plaintext_bits, iv


def candidate_offsets(direction: str, max_offset: int = 128) -> Iterable[int]:
    preferred = (1, 65) if direction == "s2c" else (65, 1)
    yielded = set(preferred)
    yield from preferred
    for offset in range(max_offset):
        if offset not in yielded:
            yield offset


def decrypt_datagram(
    data: bytes,
    key: bytes,
    direction: str,
    packet_index: int = 0,
    max_offset: int = 128,
) -> DecryptedDatagram | None:
    try:
        packet_bits = terminated_bit_count(data)
    except ValueError:
        return None
    for offset in candidate_offsets(direction, min(max_offset, packet_bits)):
        try:
            plaintext, plaintext_bits, iv = decrypt_at_offset(data, key, offset)
        except ValueError:
            continue
        return DecryptedDatagram(
            packet_index,
            direction,
            offset,
            read_bits(data, 0, offset),
            iv,
            plaintext,
            plaintext_bits,
        )
    return None


def decrypt_capture(path: Path, port: int, key: bytes):
    encrypted = []
    unmatched = 0
    total = 0
    for packet in read_pcap(path):
        if packet.protocol != "UDP" or port not in (packet.src_port, packet.dst_port):
            continue
        total += 1
        direction = "c2s" if packet.dst_port == port else "s2c"
        item = decrypt_datagram(packet.payload, key, direction, packet.index)
        if item is None:
            unmatched += 1
        else:
            encrypted.append(item)
    return total, unmatched, encrypted


def discover_key_materials(path: Path, tgcp_port: int) -> list[AesKeyMaterial]:
    materials: dict[tuple[int, str], AesKeyMaterial] = {}
    for _flow, _key, _client_frames, _server_frames, decrypted in decrypt_sessions(
        path, tgcp_port
    ):
        for item in decrypted:
            material = aes_key_material_candidate(item.frame, item.plain)
            if material is not None:
                materials[(material.port, material.aes_key_str)] = material
    return list(materials.values())


def build_session_candidates(
    materials: Iterable[AesKeyMaterial],
    port: int | None,
    aes_key_str: str | None,
) -> list[SessionCandidate]:
    candidates: dict[tuple[int, str], SessionCandidate] = {}
    for material in materials:
        candidate_port = port if port is not None else material.port
        candidate_key = aes_key_str if aes_key_str is not None else material.aes_key_str
        candidate = SessionCandidate(candidate_port, candidate_key, "TGCP allocation")
        candidates[(candidate.port, candidate.aes_key_str)] = candidate
    if port is not None and aes_key_str is not None:
        candidate = SessionCandidate(port, aes_key_str, "command line")
        candidates[(port, aes_key_str)] = candidate
    return list(candidates.values())


def select_authenticated_session(
    path: Path, candidates: Iterable[SessionCandidate]
) -> tuple[SessionCandidate, bytes, int, int, list[DecryptedDatagram]]:
    authenticated = []
    for candidate in candidates:
        key = derive_key(candidate.aes_key_str)
        total, unmatched, decrypted = decrypt_capture(path, candidate.port, key)
        if decrypted:
            authenticated.append((candidate, key, total, unmatched, decrypted))
    if not authenticated:
        raise RuntimeError("no candidate session authenticated any UDP datagrams")
    authenticated.sort(key=lambda result: len(result[4]), reverse=True)
    if len(authenticated) > 1 and len(authenticated[0][4]) == len(authenticated[1][4]):
        raise RuntimeError("multiple candidate sessions authenticated the same number of datagrams")
    return authenticated[0]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Decrypt UE4 AESGCMHandlerComponent datagrams in a PCAP"
    )
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--port", type=int, help="override the allocated UDP port")
    parser.add_argument("--aes-key-str", help="override the TGCP-provided 32-byte key string")
    parser.add_argument(
        "--tgcp-port",
        type=int,
        default=28062,
        help="TGCP TCP port used for automatic key discovery (default: 28062)",
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--show-derived-key", action="store_true")
    args = parser.parse_args()

    materials = (
        []
        if args.port is not None and args.aes_key_str is not None
        else discover_key_materials(args.pcap, args.tgcp_port)
    )
    candidates = build_session_candidates(materials, args.port, args.aes_key_str)
    if not candidates:
        if args.port is None or args.aes_key_str is None:
            raise RuntimeError(
                "no validated TGCP allocation was found; provide both --port and --aes-key-str"
            )
    candidate, key, total, unmatched, decrypted = select_authenticated_session(
        args.pcap, candidates
    )
    print(
        f"Selected UDP session: port={candidate.port} source={candidate.source} "
        f"AesKeyStr_sha256[:16]={hashlib.sha256(candidate.aes_key_str.encode('ascii')).hexdigest()[:16]}"
    )
    if args.show_derived_key:
        print(f"AES-256 key: {key.hex()}")
    print(
        f"UDP packets={total} authenticated={len(decrypted)} "
        f"unmatched_or_plain={unmatched}"
    )
    by_direction = {direction: 0 for direction in ("c2s", "s2c")}
    for item in decrypted:
        by_direction[item.direction] += 1
    print(f"Authenticated by direction: c2s={by_direction['c2s']} s2c={by_direction['s2c']}")

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8") as handle:
            for item in decrypted:
                handle.write(
                    json.dumps(
                        {
                            "packet_index": item.packet_index,
                            "direction": item.direction,
                            "handler_bit_offset": item.handler_bit_offset,
                            "prefix_hex": item.prefix.hex(),
                            "iv_hex": item.iv.hex(),
                            "plaintext_bits": item.plaintext_bits,
                            "plaintext_hex": item.plaintext.hex(),
                        },
                        separators=(",", ":"),
                    )
                    + "\n"
                )
        print(f"Wrote {len(decrypted)} decrypted datagrams to {args.output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
