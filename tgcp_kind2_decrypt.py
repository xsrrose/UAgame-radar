"""Decrypt TGCP kind-0x02 TCP sessions from a classic PCAP capture.

This TGCP variant carries its 16-byte AES key in the ServerHello extension.
Encrypted bodies use AES-128-CBC with IV 00..0f and a native ``tsf4g`` trailer.
The tool is read-only and writes decrypted records only when --output is used.
"""

from __future__ import annotations

import argparse
import base64
from collections import defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Iterable

from Crypto.Cipher import AES

from packet_parser import ParsedPacket, parse_packet


TGCP_PREFIX = b"3f"
TGCP_FIXED_HEADER = 21
TGCP_CLIENT_HELLO = 0x1001
TGCP_SERVER_HELLO = 0x1002
TGCP_BUSINESS = 0x4013
NATIVE_IV = bytes(range(16))
NATIVE_MARKER = b"tsf4g"
MAX_FRAME = 16 * 1024 * 1024
INSPECTION_LIMIT = 4 * 1024 * 1024
BUSINESS_HEADER_SIZE = 40
BUSINESS_MARKER = b"\xab\xab"


@dataclass(frozen=True)
class TgcpFrame:
    direction: str
    command: int
    sequence: int
    header: bytes
    body: bytes

    @property
    def extension(self) -> bytes:
        return self.header[TGCP_FIXED_HEADER:]


@dataclass(frozen=True)
class DecryptedFrame:
    frame: TgcpFrame
    plain: bytes


@dataclass(frozen=True)
class AesKeyMaterial:
    host: str
    port: int
    gid: int
    aes_key_str: str
    sequence: int


def native_padding_length(size: int) -> int:
    remainder = size & 15
    return 16 - remainder if remainder <= 10 else 32 - remainder


def unpad_native(padded: bytes) -> bytes:
    if len(padded) < 16 or len(padded) % 16:
        raise ValueError("TGCP padded body must be a nonempty multiple of 16 bytes")
    if padded[-6:-1] != NATIVE_MARKER:
        raise ValueError("TGCP body does not end with the tsf4g marker")
    count = padded[-1]
    plain_size = len(padded) - count
    if plain_size <= 0 or count != native_padding_length(plain_size):
        raise ValueError("TGCP native padding length is invalid")
    return padded[:plain_size]


def decrypt_body(key: bytes, ciphertext: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("TGCP kind-0x02 key must contain 16 bytes")
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("TGCP ciphertext must be a nonempty multiple of 16 bytes")
    return unpad_native(AES.new(key, AES.MODE_CBC, NATIVE_IV).decrypt(ciphertext))


def server_hello_key(frame: TgcpFrame) -> bytes:
    if frame.command != TGCP_SERVER_HELLO:
        raise ValueError("expected a TGCP ServerHello")
    extension = frame.extension
    if len(extension) < 18 or extension[0] != 2 or extension[1] != 16:
        raise ValueError("ServerHello is not the supported kind-0x02 format")
    key = extension[2:18]
    # The observed protocol uses a printable 16-byte token. Keeping this strict
    # prevents arbitrary extensions from being mistaken for key material.
    if any(value < 0x21 or value > 0x7E for value in key):
        raise ValueError("kind-0x02 ServerHello key is not printable ASCII")
    return key


def parse_tgcp_stream(data: bytes, direction: str) -> list[TgcpFrame]:
    frames: list[TgcpFrame] = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < TGCP_FIXED_HEADER:
            raise ValueError(f"truncated TGCP header at stream offset {offset}")
        if data[offset:offset + 2] != TGCP_PREFIX:
            raise ValueError(f"TGCP magic mismatch at stream offset {offset}")
        command = struct.unpack_from(">H", data, offset + 6)[0]
        sequence = struct.unpack_from(">I", data, offset + 9)[0]
        header_length, body_length = struct.unpack_from(">II", data, offset + 13)
        total = header_length + body_length
        if not TGCP_FIXED_HEADER <= header_length <= 65536 or total > MAX_FRAME:
            raise ValueError(f"invalid TGCP frame length at stream offset {offset}")
        if offset + total > len(data):
            raise ValueError(f"truncated TGCP body at stream offset {offset}")
        header = data[offset:offset + header_length]
        body = data[offset + header_length:offset + total]
        frames.append(TgcpFrame(direction, command, sequence, header, body))
        offset += total
    return frames


def _pcap_byte_order(magic: bytes) -> tuple[str, float]:
    if magic == b"\xd4\xc3\xb2\xa1":
        return "<", 1_000_000.0
    if magic == b"\xa1\xb2\xc3\xd4":
        return ">", 1_000_000.0
    if magic == b"\x4d\x3c\xb2\xa1":
        return "<", 1_000_000_000.0
    if magic == b"\xa1\xb2\x3c\x4d":
        return ">", 1_000_000_000.0
    raise ValueError("input is not a classic PCAP file")


def read_pcap(path: Path) -> Iterable[ParsedPacket]:
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError("truncated PCAP global header")
    byte_order, subsecond_scale = _pcap_byte_order(data[:4])
    link_type = struct.unpack_from(byte_order + "I", data, 20)[0]
    offset = 24
    index = 0
    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError("truncated PCAP packet header")
        seconds, subseconds, captured, wire = struct.unpack_from(
            byte_order + "IIII", data, offset
        )
        offset += 16
        if captured > len(data) - offset:
            raise ValueError("truncated PCAP packet data")
        raw = data[offset:offset + captured]
        offset += captured
        index += 1
        packet = parse_packet(
            raw,
            seconds + subseconds / subsecond_scale,
            wire,
            link_type,
            index=index,
        )
        if packet is not None:
            yield packet


def reassemble_segments(segments: list[tuple[int, bytes]]) -> bytes:
    if not segments:
        return b""
    segments.sort(key=lambda item: item[0])
    output = bytearray()
    next_sequence = segments[0][0]
    for sequence, payload in segments:
        if sequence > next_sequence:
            raise ValueError(f"TCP stream has a {sequence - next_sequence}-byte gap")
        overlap = max(0, next_sequence - sequence)
        if overlap < len(payload):
            output.extend(payload[overlap:])
            next_sequence = sequence + len(payload)
    return bytes(output)


def capture_streams(path: Path, port: int | None = None):
    flows: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = defaultdict(list)
    for packet in read_pcap(path):
        if packet.protocol != "TCP" or not packet.payload:
            continue
        if port is not None and port not in (packet.src_port, packet.dst_port):
            continue
        key = (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)
        flows[key].append((packet.tcp_seq, packet.payload))
    return {key: reassemble_segments(value) for key, value in flows.items()}


def decrypt_sessions(path: Path, port: int | None = None, supplied_key: bytes | None = None):
    streams = capture_streams(path, port)
    sessions = []
    used: set[tuple[str, int, str, int]] = set()
    for upstream, client_data in streams.items():
        if upstream in used or not client_data.startswith(TGCP_PREFIX):
            continue
        if supplied_key is not None and port is not None and upstream[3] != port:
            continue
        client_frames = parse_tgcp_stream(client_data, "c2s")
        if not client_frames or (supplied_key is None and client_frames[0].command != TGCP_CLIENT_HELLO):
            continue
        reverse = (upstream[2], upstream[3], upstream[0], upstream[1])
        server_data = streams.get(reverse)
        if not server_data:
            continue
        server_frames = parse_tgcp_stream(server_data, "s2c")
        if not server_frames:
            continue
        key = supplied_key if supplied_key is not None else server_hello_key(server_frames[0])
        decrypted: list[DecryptedFrame] = []
        for frame in client_frames + server_frames:
            if not frame.body:
                continue
            plain = decrypt_body(key, frame.body)
            decrypted.append(DecryptedFrame(frame, plain))
        sessions.append((upstream, key, client_frames, server_frames, decrypted))
        used.update((upstream, reverse))
    return sessions


def decode_lz4_block(data: bytes, limit: int = INSPECTION_LIMIT) -> bytes:
    if not data or len(data) > limit:
        raise ValueError("invalid raw LZ4 input size")
    output = bytearray()
    position = 0

    def extended_length(value: int) -> int:
        nonlocal position
        if value == 15:
            while True:
                if position >= len(data):
                    raise ValueError("truncated raw LZ4 length")
                byte = data[position]
                position += 1
                value += byte
                if value > limit:
                    raise ValueError("raw LZ4 output exceeds limit")
                if byte != 255:
                    break
        return value

    while position < len(data):
        token = data[position]
        position += 1
        literal_count = extended_length(token >> 4)
        if position + literal_count > len(data) or len(output) + literal_count > limit:
            raise ValueError("raw LZ4 literal exceeds bounds")
        output.extend(data[position:position + literal_count])
        position += literal_count
        if position == len(data):
            return bytes(output)
        if position + 2 > len(data):
            raise ValueError("truncated raw LZ4 match offset")
        distance = int.from_bytes(data[position:position + 2], "little")
        position += 2
        match_count = extended_length(token & 15) + 4
        if not 0 < distance <= len(output) or len(output) + match_count > limit:
            raise ValueError("raw LZ4 match exceeds bounds")
        for _ in range(match_count):
            output.append(output[-distance])
    return bytes(output)


def business_variants(frame: TgcpFrame, plain: bytes) -> list[tuple[str, bytes]]:
    """Return the wire business payload and any header-declared LZ4 expansion."""
    variants = [("plain", plain)]
    header = frame.header
    if (
        frame.command != TGCP_BUSINESS
        or len(header) < 25
        or header[21] != 1
        or header[23] != 0
        or header[24] != 0
    ):
        return variants
    compressed = plain
    if frame.direction == "c2s":
        if len(plain) < 4 or int.from_bytes(plain[:4], "big") != frame.sequence:
            return variants
        compressed = plain[4:]
    try:
        expanded = decode_lz4_block(compressed)
    except ValueError:
        return variants
    if expanded != plain:
        variants.append(("lz4", expanded))
    return variants


def _protobuf_varint(data: bytes, position: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if position >= len(data):
            raise ValueError("truncated protobuf varint")
        byte = data[position]
        position += 1
        if shift == 63 and byte > 1:
            raise ValueError("protobuf varint exceeds uint64")
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, position
    raise ValueError("oversized protobuf varint")


def _protobuf_fields(data: bytes):
    if len(data) > INSPECTION_LIMIT:
        raise ValueError("protobuf message exceeds inspection limit")
    position = 0
    while position < len(data):
        tag, position = _protobuf_varint(data, position)
        number, wire_type = tag >> 3, tag & 7
        if not 0 < number < (1 << 29):
            raise ValueError("invalid protobuf field number")
        if wire_type == 0:
            value, position = _protobuf_varint(data, position)
        elif wire_type in (1, 2, 5):
            size = 8 if wire_type == 1 else 4
            if wire_type == 2:
                size, position = _protobuf_varint(data, position)
            if size > len(data) - position:
                raise ValueError("truncated protobuf field")
            value = data[position:position + size]
            position += size
        else:
            raise ValueError("unsupported protobuf wire type")
        yield number, wire_type, value


def _pick_fields(data: bytes, wanted: dict[int, int]) -> dict[int, object]:
    selected: dict[int, object] = {}
    for number, wire_type, value in _protobuf_fields(data):
        if number not in wanted:
            continue
        if number in selected or wire_type != wanted[number]:
            raise ValueError("duplicate or mistyped protobuf field")
        selected[number] = value
    return selected


def business_payload(data: bytes) -> bytes:
    if len(data) < BUSINESS_HEADER_SIZE:
        raise ValueError("business frame is shorter than its fixed header")
    payload_size = int.from_bytes(data[:4], "big")
    if payload_size != len(data) - BUSINESS_HEADER_SIZE or data[38:40] != BUSINESS_MARKER:
        raise ValueError("business frame header is invalid")
    return data[BUSINESS_HEADER_SIZE:]


def aes_key_material_candidate(frame: TgcpFrame, plain: bytes) -> AesKeyMaterial | None:
    """Extract the battle-allocation AesKeyStr from a decrypted 0x4013 body."""
    if frame.direction != "s2c" or frame.command != TGCP_BUSINESS:
        return None
    for _variant_name, data in business_variants(frame, plain):
        try:
            payload = business_payload(data)
            envelope = list(_protobuf_fields(payload))
            if not any(
                number == 1 and wire_type == 2 and value == b""
                for number, wire_type, value in envelope
            ):
                continue
            # Allocation moved from envelope field 2 to field 4 in newer builds.
            messages = (
                value
                for number, wire_type, value in envelope
                if number in (2, 4) and wire_type == 2
            )
            for message in messages:
                selected = _pick_fields(message, {2: 2, 3: 0, 4: 0, 5: 2})
                host_value = selected.get(2)
                port_value = selected.get(3)
                gid_value = selected.get(4)
                key_value = selected.get(5)
                if (
                    not isinstance(host_value, bytes)
                    or not isinstance(port_value, int)
                    or not isinstance(gid_value, int)
                    or not isinstance(key_value, bytes)
                ):
                    continue
                host = host_value.decode("ascii")
                aes_key_str = key_value.decode("ascii")
                if not host or not 0 < port_value <= 65535 or len(aes_key_str) != 32:
                    continue
                if any(not (char.isascii() and char.isalnum()) for char in aes_key_str):
                    continue
                return AesKeyMaterial(host, port_value, gid_value, aes_key_str, frame.sequence)
        except (KeyError, UnicodeError, ValueError):
            continue
    return None


def parse_key(value: str) -> bytes:
    text = value.strip()
    candidate = text[2:] if text.lower().startswith("0x") else text
    if len(candidate) == 32 and all(char in "0123456789abcdefABCDEF" for char in candidate):
        return bytes.fromhex(candidate)
    try:
        encoded = text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise argparse.ArgumentTypeError("key must be 16 ASCII bytes or 32 hexadecimal digits") from exc
    if len(encoded) != 16:
        raise argparse.ArgumentTypeError("key must be 16 ASCII bytes or 32 hexadecimal digits")
    return encoded


def frame_record(item: DecryptedFrame) -> dict[str, object]:
    frame = item.frame
    return {
        "direction": frame.direction,
        "command": f"0x{frame.command:04x}",
        "sequence": frame.sequence,
        "header_length": len(frame.header),
        "ciphertext_length": len(frame.body),
        "plaintext_length": len(item.plain),
        "plaintext_base64": base64.b64encode(item.plain).decode("ascii"),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Decrypt TGCP kind-0x02 sessions in a PCAP")
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--port", type=int, default=28062)
    parser.add_argument("--output", type=Path, help="write decrypted frames as JSON Lines")
    parser.add_argument("--key", type=parse_key, help="use a known 16-byte ASCII or 32-digit hex key")
    parser.add_argument("--show-key", action="store_true", help="print the 16-byte wire key")
    parser.add_argument(
        "--show-aes-key",
        action="store_true",
        help="print AesKeyStr values from validated match-entry messages",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    sessions = decrypt_sessions(args.pcap, args.port, args.key)
    if not sessions:
        detail = "matching TGCP flow" if args.key is not None else "complete TGCP kind-0x02 session"
        raise RuntimeError(f"no {detail} was found")
    records: list[dict[str, object]] = []
    aes_materials: dict[str, AesKeyMaterial] = {}
    for index, (flow, key, client_frames, server_frames, decrypted) in enumerate(sessions, 1):
        print(
            f"Session {index}: {flow[0]}:{flow[1]} -> {flow[2]}:{flow[3]} | "
            f"frames c2s={len(client_frames)} s2c={len(server_frames)} decrypted={len(decrypted)}"
        )
        if args.show_key:
            print(f"  AES-128 key: {key.hex()} ({key.decode('ascii')})")
        command_counts: dict[str, int] = defaultdict(int)
        for item in decrypted:
            command_counts[f"{item.frame.direction}:0x{item.frame.command:04x}"] += 1
            if item.frame.command == TGCP_BUSINESS:
                material = aes_key_material_candidate(item.frame, item.plain)
                if material is not None:
                    fingerprint = hashlib.sha256(material.aes_key_str.encode("ascii")).hexdigest()[:16]
                    aes_materials[fingerprint] = material
            record = frame_record(item)
            record["session"] = index
            records.append(record)
        print("  Commands: " + ", ".join(f"{name}={count}" for name, count in sorted(command_counts.items())))
    print(f"Validated AesKeyStr values: {len(aes_materials)}")
    for fingerprint, material in aes_materials.items():
        print(
            f"  AesKeyStr sha256[:16]={fingerprint} sequence={material.sequence} "
            f"endpoint={material.host}:{material.port} gid={material.gid}"
        )
        if args.show_aes_key:
            print(f"  AesKeyStr: {material.aes_key_str}")
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8", newline="\n") as handle:
            for record in records:
                handle.write(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n")
        print(f"Wrote {len(records)} decrypted frames to {args.output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
