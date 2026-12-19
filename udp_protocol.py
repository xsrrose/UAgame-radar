#!/usr/bin/env python3
"""Offline parser for the UDP and lobby wire formats in Ez_ABINetanalyze.

The tool never captures traffic, contacts the key service, or reads another
process. The caller supplies a capture and the 32-byte session key.
"""

from __future__ import annotations

import argparse
import collections
import ipaddress
import json
import os
import re
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

from Crypto.Cipher import AES


LOBBY_CBC_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
LOBBY_CBC_MAGIC = b"tsf4g"
LOBBY_FRAME_MAGIC = b"\x33\x66\x00\x0b\x00\x0b"
LOBBY_DEFAULT_PORT = 28062
EXTENDED_FRAME_MAGICS = (b"\xF4\x02\x00\x00", b"\xF8\x02\x00\x00")
MAX_WIRE_PAYLOAD = 0x100000
MAX_TLV_FIELDS = 0x1001


class ProtocolError(ValueError):
    pass


class FramingError(ProtocolError):
    pass


class AuthenticationError(ProtocolError):
    pass


class TlvParseError(ProtocolError):
    def __init__(self, message: str, fields: Iterable["TlvField"]) -> None:
        super().__init__(message)
        self.fields = tuple(fields)


@dataclass(frozen=True)
class IPv4Transport:
    link_type: int
    protocol: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    payload: bytes
    tcp_seq: int | None = None


@dataclass(frozen=True)
class CapturePacket:
    index: int
    link_type: int
    data: bytes
    timestamp_ns: int | None = None
    interface_id: int | None = None


@dataclass(frozen=True)
class TlvField:
    field_number: int
    wire_type: int
    value: int | bytes
    offset: int


@dataclass(frozen=True)
class WireRecord:
    message_id: int
    payload: bytes
    offset: int
    resource: dict[str, Any] | None = None
    resource_error: str | None = None
    resource_error_fields: tuple[TlvField, ...] = ()


@dataclass(frozen=True)
class DecryptedDatagram:
    packet_index: int
    byte_offset: int
    transport: IPv4Transport
    plaintext: bytes
    records: tuple[WireRecord, ...]


@dataclass(frozen=True)
class TcpSegment:
    packet_index: int
    timestamp_ns: int | None
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    seq: int
    flags: int
    payload: bytes


@dataclass(frozen=True)
class LobbyFrame:
    frame_index: int
    first_packet: int
    stream_offset: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    message_type: int
    prefix_length: int | None
    plaintext: bytes | None
    records: tuple[WireRecord, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class PcapngInterface:
    link_type: int
    snap_length: int
    timestamp_binary: bool
    timestamp_exponent: int
    timestamp_offset_seconds: int


def parse_ipv4_transport(link_type: int, packet: bytes) -> IPv4Transport:
    """Mirror FUN_14017d860 and return the transport payload."""
    if link_type in (0, 0x6C):
        # The sample skips the four-byte loopback address-family preamble.
        if len(packet) < 0x18:
            raise ProtocolError("loopback packet shorter than 24 bytes")
        offset = 4
    elif link_type in (0x0C, 0x65, 0xE4):
        offset = 0
    elif link_type == 1:
        if len(packet) < 14:
            raise ProtocolError("truncated Ethernet header")
        offset = 14
        ether_type = int.from_bytes(packet[12:14], "big")
        while ether_type in (0x8100, 0x88A8, 0x9100):
            offset += 4
            if len(packet) < offset:
                raise ProtocolError("truncated VLAN header")
            ether_type = int.from_bytes(packet[offset - 2:offset], "big")
        if ether_type != 0x0800:
            raise ProtocolError(f"not IPv4 Ethernet, etherType={ether_type:#06x}")
    elif link_type == 0x71:
        if len(packet) < 16:
            raise ProtocolError("truncated Linux cooked header")
        if int.from_bytes(packet[14:16], "big") != 0x0800:
            raise ProtocolError("not IPv4 Linux cooked packet")
        offset = 16
    else:
        raise ProtocolError(f"unsupported link type: {link_type:#x}")

    if len(packet) - offset < 20:
        raise ProtocolError("truncated IPv4 header")
    ip = packet[offset:]
    version = ip[0] >> 4
    ihl = (ip[0] & 0x0F) * 4
    total_length = int.from_bytes(ip[2:4], "big")
    protocol = ip[9]
    if version != 4 or ihl < 20 or ihl > len(ip):
        raise ProtocolError("invalid IPv4 header")
    if (ip[6] & 0x3F) != 0 or ip[7] != 0:
        raise ProtocolError("fragmented IPv4 packet is rejected")
    if protocol not in (6, 17):
        raise ProtocolError(f"unsupported IPv4 protocol {protocol}")

    effective_length = (
        total_length if ihl <= total_length <= len(ip) else len(ip)
    )
    l4 = ip[ihl:effective_length]
    if len(l4) < 8:
        raise ProtocolError("truncated transport header")
    src_port = int.from_bytes(l4[0:2], "big")
    dst_port = int.from_bytes(l4[2:4], "big")
    tcp_seq: int | None = None
    if protocol == 17:
        declared_length = int.from_bytes(l4[4:6], "big")
        available = len(l4) - 8
        payload_length = (
            min(available, declared_length - 8)
            if declared_length > 7
            else available
        )
        payload_offset = 8
    else:
        if len(l4) < 20:
            raise ProtocolError("truncated TCP header")
        payload_offset = (l4[12] >> 4) * 4
        if payload_offset < 20 or payload_offset > len(l4):
            raise ProtocolError("invalid TCP data offset")
        tcp_seq = int.from_bytes(l4[4:8], "big")
        payload_length = len(l4) - payload_offset

    return IPv4Transport(
        link_type=link_type,
        protocol=protocol,
        src_ip=str(ipaddress.IPv4Address(ip[12:16])),
        dst_ip=str(ipaddress.IPv4Address(ip[16:20])),
        src_port=src_port,
        dst_port=dst_port,
        payload=l4[payload_offset:payload_offset + payload_length],
        tcp_seq=tcp_seq,
    )


def _ipv4_offset(link_type: int, packet: bytes) -> int:
    if link_type in (0, 0x6C):
        if len(packet) < 0x18:
            raise ProtocolError("loopback packet shorter than 24 bytes")
        return 4
    if link_type in (0x0C, 0x65, 0xE4):
        return 0
    if link_type == 1:
        if len(packet) < 14:
            raise ProtocolError("truncated Ethernet header")
        offset = 14
        ether_type = int.from_bytes(packet[12:14], "big")
        while ether_type in (0x8100, 0x88A8, 0x9100):
            offset += 4
            if len(packet) < offset:
                raise ProtocolError("truncated VLAN header")
            ether_type = int.from_bytes(packet[offset - 2:offset], "big")
        if ether_type != 0x0800:
            raise ProtocolError(f"not IPv4 Ethernet, etherType={ether_type:#06x}")
        return offset
    if link_type == 0x71:
        if len(packet) < 16:
            raise ProtocolError("truncated Linux cooked header")
        if int.from_bytes(packet[14:16], "big") != 0x0800:
            raise ProtocolError("not IPv4 Linux cooked packet")
        return 16
    raise ProtocolError(f"unsupported link type: {link_type:#x}")


def unshift_wire_payload(packet_payload: bytes, byte_offset: int = 0) -> bytes:
    """Undo the sample's two-bit packing from offset 0 or 8."""
    if byte_offset not in (0, 8):
        raise FramingError("byte offset must be 0 or 8")
    if len(packet_payload) <= byte_offset + 1:
        raise FramingError("payload too short for bit unpacking")
    source = packet_payload[byte_offset:]
    if not source[0] & 0x02:
        raise FramingError("packed payload marker bit is not set")
    output_length = len(source) - 1
    if output_length < 28:
        raise FramingError("GCM envelope shorter than 28 bytes")
    return bytes(
        ((source[index] >> 2) | (source[index + 1] << 6)) & 0xFF
        for index in range(output_length)
    )


def shift_wire_payload(envelope: bytes) -> bytes:
    """Inverse of unshift_wire_payload for tests and fixtures."""
    if not envelope:
        raise ProtocolError("cannot pack an empty envelope")
    packed = bytearray(len(envelope) + 1)
    packed[0] = ((envelope[0] & 0x3F) << 2) | 0x02
    for index in range(1, len(envelope)):
        packed[index] = (
            ((envelope[index] & 0x3F) << 2) | (envelope[index - 1] >> 6)
        )
    packed[-1] = envelope[-1] >> 6
    return bytes(packed)


def decrypt_gcm_envelope(envelope: bytes, key: bytes) -> bytes:
    """Authenticate and decrypt IV(12) | TAG(16) | ciphertext."""
    if len(key) != 32:
        raise ProtocolError("UDP AES-GCM requires a 32-byte key")
    if len(envelope) < 28:
        raise ProtocolError("GCM envelope shorter than IV and tag")
    iv = envelope[:12]
    tag = envelope[12:28]
    ciphertext = envelope[28:]
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=16)
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise AuthenticationError("UDP AES-GCM authentication failed") from exc


def try_decrypt_udp_payload(
    packet_payload: bytes,
    key: bytes,
    byte_offset: int | None = None,
) -> tuple[int, bytes]:
    if len(key) != 32:
        raise ProtocolError("UDP AES-GCM requires a 32-byte key")
    if byte_offset not in (None, 0, 8):
        raise FramingError("byte offset must be 0, 8, or None")
    offsets = (byte_offset,) if byte_offset is not None else (0, 8)
    errors: list[str] = []
    successes: list[tuple[int, bytes]] = []
    authentication_attempted = False
    for offset in offsets:
        try:
            envelope = unshift_wire_payload(packet_payload, offset)
            try:
                plaintext = decrypt_gcm_envelope(envelope, key)
            except AuthenticationError as exc:
                authentication_attempted = True
                errors.append(f"offset {offset}: {exc}")
            else:
                successes.append((offset, plaintext))
        except ProtocolError as exc:
            errors.append(f"offset {offset}: {exc}")
    if len(successes) == 1:
        return successes[0]
    if len(successes) > 1:
        raise ProtocolError("both UDP byte offsets passed AES-GCM authentication")
    message = "; ".join(errors)
    if authentication_attempted:
        raise AuthenticationError(message)
    raise FramingError(message)


def decrypt_lobby_4013(ciphertext: bytes, key: bytes) -> bytes:
    """Decrypt a 0x4013 fragment using the recovered AES-128-CBC framing."""
    if len(key) != 16:
        raise ProtocolError("lobby 0x4013 AES-CBC requires a 16-byte key")
    if not ciphertext or len(ciphertext) % 16:
        raise ProtocolError("lobby ciphertext is not block-aligned")
    cipher = AES.new(key, AES.MODE_CBC, iv=LOBBY_CBC_IV)
    padded = cipher.decrypt(ciphertext)
    if len(padded) < 16:
        raise ProtocolError("lobby plaintext too short")
    if padded[-6:-1] != LOBBY_CBC_MAGIC:
        raise ProtocolError("lobby plaintext magic tsf4g is missing")
    trim_length = padded[-1]
    body_length = len(padded) - trim_length
    if not 6 <= trim_length <= 21 or body_length <= 0:
        raise ProtocolError("invalid lobby trailing trim length")
    remainder = body_length % 16
    expected_trim = 16 - remainder if remainder <= 10 else 32 - remainder
    if trim_length != expected_trim:
        raise ProtocolError("invalid lobby trailing alignment")
    return padded[:body_length]


def parse_lobby_message(payload: bytes) -> dict[str, Any]:
    if len(payload) <= 7:
        raise ProtocolError("lobby frame is too short")
    message_type = int.from_bytes(payload[6:8], "big")
    if message_type == 0x1002:
        if len(payload) < 0x27 or payload[8] != 1 or payload[0x16] != 0x10:
            raise ProtocolError("invalid lobby 0x1002 key frame")
        return {
            "message_type": message_type,
            "key": payload[0x17:0x27],
        }
    if message_type == 0x4013:
        if len(payload) < 0x11:
            raise ProtocolError("truncated lobby 0x4013 frame")
        prefix_length = int.from_bytes(payload[0x0D:0x11], "big")
        if prefix_length < 0x15 or prefix_length >= len(payload):
            raise ProtocolError("invalid lobby 0x4013 prefix length")
        ciphertext = payload[prefix_length:]
        if not ciphertext or len(ciphertext) % 16:
            raise ProtocolError("lobby 0x4013 ciphertext is not block-aligned")
        return {
            "message_type": message_type,
            "prefix_length": prefix_length,
            "ciphertext": ciphertext,
        }
    return {"message_type": message_type}


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for index in range(10):
        if offset >= len(data):
            raise ProtocolError("truncated varint")
        byte = data[offset]
        offset += 1
        if index == 9 and byte > 1:
            raise ProtocolError("varint exceeds 64 bits")
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
    raise ProtocolError("varint is too long")


def parse_tlv(data: bytes) -> list[TlvField]:
    """Parse the protobuf-style subset implemented by FUN_140132cf0."""
    fields: list[TlvField] = []
    offset = 0
    try:
        while offset < len(data) and len(fields) < MAX_TLV_FIELDS:
            field_offset = offset
            key, offset = _read_varint(data, offset)
            field_number = key >> 3
            wire_type = key & 7
            if field_number == 0 or field_number > 0x1FFFFFFF:
                raise ProtocolError("invalid TLV field number")
            if wire_type == 0:
                value, offset = _read_varint(data, offset)
            elif wire_type == 1:
                if offset + 8 > len(data):
                    raise ProtocolError("truncated fixed64 TLV field")
                value = int.from_bytes(data[offset:offset + 8], "little")
                offset += 8
            elif wire_type == 2:
                length, offset = _read_varint(data, offset)
                if offset + length > len(data):
                    raise ProtocolError("truncated length-delimited TLV field")
                value = data[offset:offset + length]
                offset += length
            elif wire_type == 5:
                if offset + 4 > len(data):
                    raise ProtocolError("truncated fixed32 TLV field")
                value = int.from_bytes(data[offset:offset + 4], "little")
                offset += 4
            else:
                raise ProtocolError(f"unsupported TLV wire type {wire_type}")
            fields.append(TlvField(field_number, wire_type, value, field_offset))
    except ProtocolError as exc:
        raise TlvParseError(str(exc), fields) from exc
    return fields


def _json_tlv_field(field: TlvField) -> dict[str, Any]:
    value: Any = field.value.hex() if isinstance(field.value, bytes) else field.value
    return {
        "field": field.field_number,
        "wire_type": field.wire_type,
        "value": value,
        "offset": field.offset,
    }


def _decode_wire_text(value: bytes) -> str | None:
    """Mirror the UTF-16 trim/validation path used by 0x140132930/0x140133b00."""
    try:
        text = value.decode("utf-8", "strict").strip(" \x00")
    except UnicodeDecodeError:
        return None
    if not 2 <= len(text) <= 32:
        return None
    if text.isdigit():
        return None
    for character in text:
        codepoint = ord(character)
        cjk = 0x4E00 <= codepoint <= 0x9FFF
        if not cjk and not (character.isalnum() or character in "_-|"):
            return None
    if " " in text:
        return None
    return text


def _decode_text_blob(value: bytes) -> str | None:
    """Return a printable UTF-8 string when a length-delimited field is text."""
    try:
        text = value.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None
    if not text or any(
        not (character.isprintable() or character in "\r\n\t") for character in text
    ):
        return None
    return text


def _decoded_tlv_value(field: TlvField, depth: int) -> dict[str, Any]:
    value = field.value
    if isinstance(value, int):
        return {"encoding": "integer", "value": value}
    if not isinstance(value, bytes):
        return {"encoding": "unknown", "value": value}
    if depth < 5 and len(value) >= 2:
        try:
            nested = parse_tlv(value)
        except TlvParseError:
            nested = None
        if nested is not None:
            return {
                "encoding": "protobuf_tlv",
                "value": [
                    _decoded_tlv_field(child, depth + 1) for child in nested
                ],
            }
    text = _decode_text_blob(value)
    if text is not None:
        return {"encoding": "utf8", "value": text}
    return {"encoding": "bytes", "value": value.hex(), "bytes": len(value)}


def _decoded_tlv_field(field: TlvField, depth: int = 0) -> dict[str, Any]:
    return {
        "field": field.field_number,
        "wire_type": field.wire_type,
        "offset": field.offset,
        **_decoded_tlv_value(field, depth),
    }


def _decode_8100001(payload: bytes) -> dict[str, Any] | None:
    try:
        fields = parse_tlv(payload)
    except TlvParseError:
        return None
    selected = fields
    for field in fields:
        if (
            field.field_number == 1
            and field.wire_type == 2
            and isinstance(field.value, bytes)
        ):
            try:
                nested = parse_tlv(field.value)
            except TlvParseError:
                break
            selected = nested
            break
    text: str | None = None
    numeric: int | None = None
    for field in selected:
        if (
            text is None
            and field.field_number == 2
            and field.wire_type == 2
            and isinstance(field.value, bytes)
        ):
            text = _decode_wire_text(field.value)
        elif field.field_number == 1 and field.wire_type == 0:
            numeric = int(field.value)
    if text is None and numeric is None:
        return None
    return {"kind": "text_numeric", "text": text, "numeric": numeric}


def _decode_8100003(payload: bytes) -> dict[str, Any] | None:
    """Mirror the length-prefixed text scanner at 0x1401337a0."""
    first_text: str | None = None
    for offset in range(len(payload)):
        length = payload[offset]
        if not 2 <= length <= 48 or offset + 1 + length > len(payload):
            continue
        text = _decode_wire_text(payload[offset + 1:offset + 1 + length])
        if text is None:
            continue
        if first_text is None:
            first_text = text
        after = offset + 1 + length
        limit = min(len(payload), after + 24)
        for cursor in range(after, limit):
            digits_length = payload[cursor]
            if not 8 <= digits_length <= 24:
                continue
            end = cursor + 1 + digits_length
            if end > len(payload):
                continue
            digits = payload[cursor + 1:end]
            if all(0x30 <= byte <= 0x39 for byte in digits):
                return {
                    "kind": "text_numeric",
                    "text": text,
                    "numeric": int(digits),
                    "string_offset": offset,
                    "numeric_offset": cursor,
                }
    if first_text is not None:
        return {"kind": "text", "text": first_text, "numeric": None}
    return None


def decode_message_payload(
    message_id: int, payload: bytes
) -> dict[str, Any]:
    """Decode the post-wire-record body using recovered and generic schemas."""
    decoded: dict[str, Any] = {"encoding": "opaque"}
    try:
        fields = parse_tlv(payload)
    except TlvParseError as exc:
        if exc.fields:
            decoded["fields"] = [
                _decoded_tlv_field(field) for field in exc.fields
            ]
        decoded["parse_error"] = str(exc)
    else:
        decoded = {
            "encoding": "protobuf_tlv",
            "fields": [_decoded_tlv_field(field) for field in fields],
        }

    specialized = None
    if message_id == 0x08100001:
        specialized = _decode_8100001(payload)
    elif message_id == 0x08100003:
        specialized = _decode_8100003(payload)
    if specialized is not None:
        decoded["decoded"] = specialized
    return decoded


def decode_resource_message(message_id: int, payload: bytes) -> dict[str, Any] | None:
    """Decode the nested resource-bearing messages handled by FUN_140130080."""
    outer_field = {0x080001A1: 4, 0x080001A7: 2}.get(message_id)
    if outer_field is None:
        return None
    try:
        outer = parse_tlv(payload)
    except TlvParseError as exc:
        raise TlvParseError(f"outer TLV: {exc}", exc.fields) from exc
    envelope = next(
        (
            field.value
            for field in outer
            if field.field_number == outer_field
            and field.wire_type == 2
            and isinstance(field.value, bytes)
        ),
        None,
    )
    if envelope is None:
        return {
            "message_id": message_id,
            "outer_field": outer_field,
            "outer_fields": [_json_tlv_field(field) for field in outer],
            "inner_fields": [],
            "resource_path": None,
            "identifier": None,
            "numeric_id": None,
            "numeric_id_present": False,
        }

    try:
        inner = parse_tlv(envelope)
    except TlvParseError as exc:
        raise TlvParseError(f"inner TLV: {exc}", exc.fields) from exc
    resource_path: str | None = None
    identifier: str | None = None
    numeric_id: int | None = None
    numeric_id_present = False
    identifier_field = next(
        (
            field
            for field in inner
            if field.field_number == 5
            and field.wire_type == 2
            and isinstance(field.value, bytes)
        ),
        None,
    )
    if (
        identifier_field is not None
        and len(identifier_field.value) == 0x20
        and all(0x20 <= byte <= 0x7E for byte in identifier_field.value)
    ):
        identifier = identifier_field.value.decode("ascii")
        path_field = next(
            (
                field
                for field in inner
                if field.field_number == 2
                and field.wire_type == 2
                and isinstance(field.value, bytes)
            ),
            None,
        )
        if path_field is not None:
            sanitized = bytes(
                byte if byte < 0x80 else 0x3F for byte in path_field.value
            )
            resource_path = sanitized.decode("ascii", "replace")
        numeric_field = next(
            (
                field
                for field in inner
                if field.field_number == 3 and field.wire_type == 0
            ),
            None,
        )
        if numeric_field is not None:
            numeric_id = int(numeric_field.value) & 0xFFFFFFFF
            numeric_id_present = True
    return {
        "message_id": message_id,
        "outer_field": outer_field,
        "outer_fields": [_json_tlv_field(field) for field in outer],
        "inner_fields": [_json_tlv_field(field) for field in inner],
        "resource_path": resource_path,
        "identifier": identifier,
        "numeric_id": numeric_id,
        "numeric_id_present": numeric_id_present,
    }


def scan_wire_records(data: bytes, max_records: int = 8) -> list[WireRecord]:
    if not 0 <= max_records <= 8:
        raise ProtocolError("max_records must be between 0 and 8")
    records: list[WireRecord] = []
    offset = 0
    while len(records) < max_records and offset + 0x28 <= len(data):
        length = int.from_bytes(data[offset:offset + 4], "big")
        message_id = int.from_bytes(data[offset + 4:offset + 8], "big")
        if (
            1 <= length <= MAX_WIRE_PAYLOAD
            and data[offset + 0x26:offset + 0x28] == b"\xAB\xAB"
            and offset + 0x28 + length <= len(data)
        ):
            payload = data[offset + 0x28:offset + 0x28 + length]
            resource: dict[str, Any] | None = None
            resource_error: str | None = None
            resource_error_fields: tuple[TlvField, ...] = ()
            try:
                resource = decode_resource_message(message_id, payload)
            except ProtocolError as exc:
                resource_error = str(exc)
                if isinstance(exc, TlvParseError):
                    resource_error_fields = exc.fields
            records.append(
                WireRecord(
                    message_id,
                    payload,
                    offset,
                    resource,
                    resource_error,
                    resource_error_fields,
                )
            )
            offset += 0x28 + length
        else:
            offset += 1
    return records


def classify_descriptor(resource: dict[str, Any] | None) -> str | None:
    """Separate the game's DS allocation from item/container descriptors."""
    if resource is None or resource.get("resource_path") is None:
        return None
    path = resource.get("resource_path")
    numeric_id = resource.get("numeric_id")
    identifier = resource.get("identifier")
    if (
        isinstance(path, str)
        and "." in path
        and re.fullmatch(r"[A-Za-z0-9.-]+", path)
        and isinstance(numeric_id, int)
        and 1 <= numeric_id <= 0xFFFF
        and isinstance(identifier, str)
        and len(identifier) == 0x20
    ):
        return "ds_allocation"
    return "resource_descriptor"


def _parse_tcp_segment(packet: CapturePacket) -> TcpSegment | None:
    transport = parse_ipv4_transport(packet.link_type, packet.data)
    if transport.protocol != 6:
        return None
    offset = _ipv4_offset(packet.link_type, packet.data)
    ip = packet.data[offset:]
    ihl = (ip[0] & 0x0F) * 4
    total_length = int.from_bytes(ip[2:4], "big")
    effective_length = (
        total_length if ihl <= total_length <= len(ip) else len(ip)
    )
    tcp = ip[ihl:effective_length]
    data_offset = (tcp[12] >> 4) * 4
    if data_offset < 20 or data_offset > len(tcp):
        raise ProtocolError("invalid TCP data offset")
    payload = tcp[data_offset:]
    if payload != transport.payload:
        raise ProtocolError("TCP payload parser mismatch")
    return TcpSegment(
        packet_index=packet.index,
        timestamp_ns=packet.timestamp_ns,
        src_ip=transport.src_ip,
        dst_ip=transport.dst_ip,
        src_port=transport.src_port,
        dst_port=transport.dst_port,
        seq=transport.tcp_seq or 0,
        flags=tcp[13],
        payload=payload,
    )


def _reassemble_tcp_stream(
    segments: list[TcpSegment],
) -> tuple[bytes, list[tuple[int, int, int]]]:
    syn = next((segment for segment in segments if segment.flags & 0x02), None)
    if syn is not None:
        base = (syn.seq + 1) & 0xFFFFFFFF
    elif segments:
        base = min(segment.seq for segment in segments)
    else:
        return b"", []

    items: list[tuple[int, int, bytes]] = []
    for segment in segments:
        if not segment.payload:
            continue
        relative = (segment.seq - base) & 0xFFFFFFFF
        if relative >= 0x80000000:
            relative -= 0x100000000
        payload = segment.payload
        if relative < 0:
            payload = payload[-relative:]
            relative = 0
        if payload:
            items.append((relative, segment.packet_index, payload))

    output = bytearray()
    packet_ranges: list[tuple[int, int, int]] = []
    for relative, packet_index, payload in sorted(
        items, key=lambda item: (item[0], -len(item[2]))
    ):
        if relative > len(output):
            raise ProtocolError(
                f"TCP gap at {len(output)}..{relative} in lobby stream"
            )
        overlap = max(0, min(len(output), relative + len(payload)) - relative)
        if overlap:
            if output[relative:relative + overlap] != payload[:overlap]:
                raise ProtocolError(
                    f"conflicting TCP retransmit at {relative} in lobby stream"
                )
            if overlap == len(payload):
                continue
        start = len(output)
        suffix = payload[overlap:]
        output.extend(suffix)
        packet_ranges.append((start, len(output), packet_index))
    return bytes(output), packet_ranges


def _packet_at_stream_offset(
    ranges: list[tuple[int, int, int]], offset: int
) -> int:
    for start, end, packet_index in ranges:
        if start <= offset < end:
            return packet_index
    return ranges[-1][2] if ranges else 0


def decode_lobby_capture(
    packets: Iterable[CapturePacket],
    lobby_port: int = LOBBY_DEFAULT_PORT,
) -> tuple[list[LobbyFrame], dict[str, Any]]:
    """Recover Lobby 0x1002, decrypt 0x4013, and scan embedded wire records."""
    if not 1 <= lobby_port <= 0xFFFF:
        raise ProtocolError("lobby port must be in the range 1..65535")
    streams: dict[
        tuple[str, int, str, int], list[TcpSegment]
    ] = collections.defaultdict(list)
    stats: dict[str, Any] = {
        "packets": 0,
        "parseErrors": 0,
        "lobbyTcpPackets": 0,
        "streams": 0,
        "reassemblyErrors": 0,
        "frames": 0,
        "messageTypes": {},
        "keyFrames": 0,
        "fragmentFrames": 0,
        "preKeyFrames": 0,
        "cbcDecrypted": 0,
        "cbcFailures": 0,
        "plaintextBytes": 0,
        "plaintextRecords": 0,
        "descriptorMessages": 0,
        "dsAllocations": 0,
        "resourceDescriptors": 0,
        "descriptorParseErrors": 0,
        "framesWithoutRecords": 0,
        "extendedHeaderFrames": 0,
    }
    type_counts: collections.Counter[int] = collections.Counter()

    for packet in packets:
        stats["packets"] += 1
        try:
            segment = _parse_tcp_segment(packet)
        except ProtocolError:
            stats["parseErrors"] += 1
            continue
        if segment is None:
            continue
        if lobby_port not in (segment.src_port, segment.dst_port):
            continue
        stats["lobbyTcpPackets"] += 1
        streams[
            (segment.src_ip, segment.src_port, segment.dst_ip, segment.dst_port)
        ].append(segment)

    raw_frames: list[dict[str, Any]] = []
    for direction, segments in streams.items():
        stats["streams"] += 1
        try:
            stream, ranges = _reassemble_tcp_stream(segments)
        except ProtocolError:
            stats["reassemblyErrors"] += 1
            continue
        positions: list[int] = []
        cursor = 0
        while True:
            position = stream.find(LOBBY_FRAME_MAGIC, cursor)
            if position < 0:
                break
            positions.append(position)
            cursor = position + 1
        positions.append(len(stream))
        for position, end in zip(positions, positions[1:]):
            payload = stream[position:end]
            try:
                parsed = parse_lobby_message(payload)
            except ProtocolError:
                continue
            raw_frames.append(
                {
                    "packet": _packet_at_stream_offset(ranges, position),
                    "offset": position,
                    "direction": direction,
                    **parsed,
                }
            )

    raw_frames.sort(
        key=lambda item: (
            item["packet"],
            item["offset"],
            item["direction"],
        )
    )
    stats["frames"] = len(raw_frames)

    key: bytes | None = None
    pending: list[dict[str, Any]] = []
    decoded: list[LobbyFrame] = []

    def decrypt_frame(item: dict[str, Any]) -> None:
        nonlocal key
        direction = item["direction"]
        assert key is not None
        try:
            plaintext = decrypt_lobby_4013(item["ciphertext"], key)
        except ProtocolError as exc:
            decoded.append(
                LobbyFrame(
                    frame_index=len(decoded),
                    first_packet=item["packet"],
                    stream_offset=item["offset"],
                    src_ip=direction[0],
                    src_port=direction[1],
                    dst_ip=direction[2],
                    dst_port=direction[3],
                    message_type=item["message_type"],
                    prefix_length=item.get("prefix_length"),
                    plaintext=None,
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
            stats["cbcFailures"] += 1
            return
        records = tuple(scan_wire_records(plaintext))
        stats["cbcDecrypted"] += 1
        stats["plaintextBytes"] += len(plaintext)
        stats["plaintextRecords"] += len(records)
        if not records:
            stats["framesWithoutRecords"] += 1
        if plaintext[:4] in EXTENDED_FRAME_MAGICS:
            stats["extendedHeaderFrames"] += 1
        for record in records:
            if record.resource_error is not None:
                stats["descriptorParseErrors"] += 1
            descriptor_kind = classify_descriptor(record.resource)
            if descriptor_kind == "ds_allocation":
                stats["descriptorMessages"] += 1
                stats["dsAllocations"] += 1
            elif descriptor_kind == "resource_descriptor":
                stats["descriptorMessages"] += 1
                stats["resourceDescriptors"] += 1
        decoded.append(
            LobbyFrame(
                frame_index=len(decoded),
                first_packet=item["packet"],
                stream_offset=item["offset"],
                src_ip=direction[0],
                src_port=direction[1],
                dst_ip=direction[2],
                dst_port=direction[3],
                message_type=item["message_type"],
                prefix_length=item.get("prefix_length"),
                plaintext=plaintext,
                records=records,
            )
        )

    for item in raw_frames:
        message_type = item["message_type"]
        type_counts[message_type] += 1
        if message_type == 0x1002:
            stats["keyFrames"] += 1
            key = item["key"]
            for pending_item in pending:
                decrypt_frame(pending_item)
            pending.clear()
        elif message_type == 0x4013:
            stats["fragmentFrames"] += 1
            if key is None:
                stats["preKeyFrames"] += 1
                pending.append(item)
            else:
                decrypt_frame(item)

    stats["messageTypes"] = {
        f"{message_type:#06x}": count
        for message_type, count in sorted(type_counts.items())
    }
    return decoded, stats


def _pcap_classic_packets(data: bytes) -> Iterator[CapturePacket]:
    if len(data) < 24:
        raise ProtocolError("truncated classic PCAP header")
    magic = data[:4]
    if magic == b"\xD4\xC3\xB2\xA1":
        endian = "<"
        timestamp_scale = 1000
    elif magic == b"\xA1\xB2\xC3\xD4":
        endian = ">"
        timestamp_scale = 1000
    elif magic == b"\x4D\x3C\xB2\xA1":
        endian = "<"
        timestamp_scale = 1
    elif magic == b"\xA1\xB2\x3C\x4D":
        endian = ">"
        timestamp_scale = 1
    else:
        raise ProtocolError("unknown classic PCAP magic")
    link_type = struct.unpack_from(endian + "I", data, 20)[0] & 0xFFFF
    offset = 24
    index = 0
    while offset + 16 <= len(data):
        ts_sec, ts_fraction, captured, _original = struct.unpack_from(
            endian + "IIII", data, offset
        )
        offset += 16
        if offset + captured > len(data):
            raise ProtocolError("truncated classic PCAP packet")
        packet = data[offset:offset + captured]
        offset += captured
        yield CapturePacket(
            index=index,
            link_type=link_type,
            data=packet,
            timestamp_ns=ts_sec * 1_000_000_000 + ts_fraction * timestamp_scale,
        )
        index += 1
    if offset != len(data):
        raise ProtocolError(
            f"truncated classic PCAP record header: {len(data) - offset} trailing bytes"
        )


def _parse_pcapng_interface(block: bytes, endian: str) -> PcapngInterface:
    link_type = struct.unpack_from(endian + "H", block, 8)[0]
    snap_length = struct.unpack_from(endian + "I", block, 12)[0]
    timestamp_binary = False
    timestamp_exponent = 6
    timestamp_offset_seconds = 0
    cursor = 16
    options_end = len(block) - 4
    while cursor < options_end:
        if cursor + 4 > options_end:
            raise ProtocolError("truncated PCAPNG interface option header")
        option_code, option_length = struct.unpack_from(endian + "HH", block, cursor)
        cursor += 4
        padded_length = (option_length + 3) & ~3
        if cursor + padded_length > options_end:
            raise ProtocolError("truncated PCAPNG interface option")
        value = block[cursor:cursor + option_length]
        cursor += padded_length
        if option_code == 0:
            if option_length != 0:
                raise ProtocolError("invalid PCAPNG end-of-options field")
            break
        if option_code == 9:
            if option_length != 1:
                raise ProtocolError("invalid PCAPNG if_tsresol option")
            timestamp_binary = bool(value[0] & 0x80)
            timestamp_exponent = value[0] & 0x7F
            if timestamp_exponent > 63:
                raise ProtocolError("PCAPNG timestamp exponent is too large")
        elif option_code == 14:
            if option_length != 8:
                raise ProtocolError("invalid PCAPNG if_tsoffset option")
            timestamp_offset_seconds = int.from_bytes(
                value, "little" if endian == "<" else "big", signed=True
            )
    return PcapngInterface(
        link_type=link_type,
        snap_length=snap_length,
        timestamp_binary=timestamp_binary,
        timestamp_exponent=timestamp_exponent,
        timestamp_offset_seconds=timestamp_offset_seconds,
    )


def _pcapng_timestamp_ns(ticks: int, interface: PcapngInterface) -> int:
    if interface.timestamp_binary:
        numerator = ticks * 1_000_000_000
        delta_ns = numerator // (1 << interface.timestamp_exponent)
    else:
        exponent = interface.timestamp_exponent
        if exponent <= 9:
            delta_ns = ticks * (10 ** (9 - exponent))
        else:
            delta_ns = ticks // (10 ** (exponent - 9))
    return delta_ns + interface.timestamp_offset_seconds * 1_000_000_000


def _pcapng_packets(data: bytes) -> Iterator[CapturePacket]:
    offset = 0
    endian = "<"
    interfaces: list[PcapngInterface] = []
    packet_index = 0
    while offset < len(data):
        if offset + 12 > len(data):
            raise ProtocolError("truncated PCAPNG block header")
        block_type_raw = data[offset:offset + 4]
        if block_type_raw == b"\x0A\x0D\x0D\x0A":
            bom = data[offset + 8:offset + 12]
            if bom == b"\x4D\x3C\x2B\x1A":
                endian = "<"
            elif bom == b"\x1A\x2B\x3C\x4D":
                endian = ">"
            else:
                raise ProtocolError("unknown PCAPNG byte-order magic")
            interfaces = []
        elif offset == 0:
            raise ProtocolError("PCAPNG must begin with a section header")

        block_type = int.from_bytes(block_type_raw, "little" if endian == "<" else "big")
        total_length = struct.unpack_from(endian + "I", data, offset + 4)[0]
        if total_length < 12 or total_length & 3 or offset + total_length > len(data):
            raise ProtocolError("invalid PCAPNG block length")
        block = data[offset:offset + total_length]
        if struct.unpack_from(endian + "I", block, len(block) - 4)[0] != total_length:
            raise ProtocolError("PCAPNG trailing block length mismatch")

        if block_type == 0x0A0D0D0A and len(block) < 28:
            raise ProtocolError("truncated PCAPNG section header block")
        if block_type == 1:
            if len(block) < 20:
                raise ProtocolError("truncated PCAPNG interface block")
            interfaces.append(_parse_pcapng_interface(block, endian))
        elif block_type == 6:
            if len(block) < 32:
                raise ProtocolError("truncated PCAPNG enhanced packet block")
            interface_id, ts_high, ts_low, captured, _original = struct.unpack_from(
                endian + "IIIII", block, 8
            )
            if interface_id >= len(interfaces):
                raise ProtocolError("PCAPNG packet references missing interface")
            interface = interfaces[interface_id]
            padded_captured = (captured + 3) & ~3
            if captured > interface.snap_length and interface.snap_length:
                raise ProtocolError("PCAPNG packet exceeds interface snap length")
            if 28 + padded_captured > len(block) - 4:
                raise ProtocolError("PCAPNG packet data exceeds block")
            packet = block[28:28 + captured]
            yield CapturePacket(
                index=packet_index,
                link_type=interface.link_type,
                data=packet,
                timestamp_ns=_pcapng_timestamp_ns(
                    (ts_high << 32) | ts_low, interface
                ),
                interface_id=interface_id,
            )
            packet_index += 1
        elif block_type == 2:
            if len(block) < 32:
                raise ProtocolError("truncated PCAPNG packet block")
            interface_id, _drops, ts_high, ts_low, captured, _original = (
                struct.unpack_from(endian + "HHIIII", block, 8)
            )
            if interface_id >= len(interfaces):
                raise ProtocolError("PCAPNG packet references missing interface")
            interface = interfaces[interface_id]
            padded_captured = (captured + 3) & ~3
            if captured > interface.snap_length and interface.snap_length:
                raise ProtocolError("PCAPNG packet exceeds interface snap length")
            if 28 + padded_captured > len(block) - 4:
                raise ProtocolError("PCAPNG packet data exceeds block")
            yield CapturePacket(
                index=packet_index,
                link_type=interface.link_type,
                data=block[28:28 + captured],
                timestamp_ns=_pcapng_timestamp_ns(
                    (ts_high << 32) | ts_low, interface
                ),
                interface_id=interface_id,
            )
            packet_index += 1
        elif block_type == 3:
            if len(block) < 16:
                raise ProtocolError("truncated PCAPNG simple packet block")
            original = struct.unpack_from(endian + "I", block, 8)[0]
            if not interfaces:
                raise ProtocolError("PCAPNG packet references missing interface")
            interface = interfaces[0]
            captured = (
                min(original, interface.snap_length)
                if interface.snap_length
                else original
            )
            padded_captured = (captured + 3) & ~3
            if 12 + padded_captured != len(block) - 4:
                raise ProtocolError("PCAPNG simple packet data exceeds block")
            yield CapturePacket(
                index=packet_index,
                link_type=interface.link_type,
                data=block[12:12 + captured],
                interface_id=0,
            )
            packet_index += 1
        offset += total_length


def read_capture(path: str | Path) -> list[CapturePacket]:
    data = Path(path).read_bytes()
    if len(data) < 4:
        raise ProtocolError("capture file is too short")
    if data[:4] == b"\x0A\x0D\x0D\x0A":
        return list(_pcapng_packets(data))
    return list(_pcap_classic_packets(data))


def decode_capture(
    packets: Iterable[CapturePacket],
    key: bytes,
    session_port: int,
    byte_offset: int | None = None,
) -> tuple[list[DecryptedDatagram], dict[str, int]]:
    if len(key) != 32:
        raise ProtocolError("UDP AES-GCM requires a 32-byte key")
    if not 1 <= session_port <= 65535:
        raise ProtocolError("session port must be in the range 1..65535")
    if byte_offset not in (None, 0, 8):
        raise ProtocolError("byte offset must be 0, 8, or None")
    results: list[DecryptedDatagram] = []
    stats = {
        "packets": 0,
        "parseErrors": 0,
        "udpPackets": 0,
        "portMatches": 0,
        "authenticated": 0,
        "authFailures": 0,
        "framingErrors": 0,
        "plaintextRecords": 0,
        "resourceMessages": 0,
        "resourceParseErrors": 0,
    }
    for packet in packets:
        stats["packets"] += 1
        try:
            transport = parse_ipv4_transport(packet.link_type, packet.data)
        except ProtocolError:
            stats["parseErrors"] += 1
            continue
        if transport.protocol != 17:
            continue
        stats["udpPackets"] += 1
        if session_port not in (transport.src_port, transport.dst_port):
            continue
        stats["portMatches"] += 1
        try:
            selected_offset, plaintext = try_decrypt_udp_payload(
                transport.payload, key, byte_offset
            )
        except AuthenticationError:
            stats["authFailures"] += 1
            continue
        except FramingError:
            stats["framingErrors"] += 1
            continue
        except ProtocolError:
            stats["authFailures"] += 1
            continue
        stats["authenticated"] += 1
        records = scan_wire_records(plaintext)
        stats["plaintextRecords"] += len(records)
        stats["resourceMessages"] += sum(
            record.resource is not None for record in records
        )
        stats["resourceParseErrors"] += sum(
            record.resource_error is not None for record in records
        )
        results.append(
            DecryptedDatagram(
                packet_index=packet.index,
                byte_offset=selected_offset,
                transport=transport,
                plaintext=plaintext,
                records=tuple(records),
            )
        )
    return results, stats


def _identity_key(kind: str, result: dict[str, Any]) -> tuple[Any, ...]:
    if kind == "item":
        item_id = int(result.get("itemId", 0))
        if item_id > 0:
            return ("itemId", item_id)
        return (
            "placeholder",
            json.dumps(
                result,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ),
        )
    return (
        "container",
        int(result.get("boxId", -1)),
        int(result.get("radarBoxId", -1)),
    )


def resolve_resource(
    resource: dict[str, Any], mapper: Any, kind: str
) -> dict[str, Any]:
    """Resolve all supplied anchors and refuse conflicting identities."""
    resolver = mapper.resolve_item if kind == "item" else mapper.resolve_container
    candidates: list[tuple[str, str | int]] = []
    if resource.get("resource_path"):
        candidates.append(("resource_path", resource["resource_path"]))
    if resource.get("numeric_id") is not None:
        candidates.append(("numeric_id", int(resource["numeric_id"])))
    opaque_fields: list[dict[str, Any]] = []
    if resource.get("identifier"):
        opaque_fields.append(
            {
                "source_field": "identifier",
                "value": resource["identifier"],
                "reason": "opaque identifier is retained for correlation only",
            }
        )

    attempts: list[dict[str, Any]] = []
    matched: list[tuple[str, Any]] = []
    ambiguous: list[tuple[str, Any]] = []
    for field, query in candidates:
        resolution = resolver(query)
        attempt = {
            "source_field": field,
            **resolution.to_dict(),
        }
        attempts.append(attempt)
        if resolution.status == "matched" and resolution.result is not None:
            matched.append((field, resolution))
        elif resolution.status == "ambiguous":
            ambiguous.append((field, resolution))

    unique_identities: dict[tuple[Any, ...], tuple[str, Any]] = {}
    for field, resolution in matched:
        key = _identity_key(kind, resolution.result)
        unique_identities.setdefault(key, (field, resolution))

    if len(unique_identities) > 1:
        merged_matches = [
            asdict(match)
            for _, resolution in unique_identities.values()
            for match in resolution.matches
        ]
        return {
            "status": "conflict",
            "source_field": None,
            "source_fields": [field for field, _ in matched],
            "query": None,
            "result": None,
            "matches": merged_matches,
            "attempts": attempts,
            "opaque_fields": opaque_fields,
        }
    if ambiguous:
        field, resolution = ambiguous[0]
        return {
            "status": "ambiguous",
            "source_field": field,
            "source_fields": (
                [field for field, _ in matched]
                + [field for field, _ in ambiguous]
            ),
            "query": resolution.query,
            "result": None,
            "matches": [asdict(match) for match in resolution.matches],
            "attempts": attempts,
            "opaque_fields": opaque_fields,
        }
    if unique_identities:
        field, resolution = next(iter(unique_identities.values()))
        return {
            "status": "matched",
            "source_field": field,
            "source_fields": [field for field, _ in matched],
            "query": resolution.query,
            "result": resolution.result,
            "matches": [asdict(match) for match in resolution.matches],
            "attempts": attempts,
            "opaque_fields": opaque_fields,
        }
    return {
        "status": "missing",
        "source_field": None,
        "source_fields": [],
        "query": attempts[0]["query"] if attempts else None,
        "result": None,
        "matches": [],
        "attempts": attempts,
        "opaque_fields": opaque_fields,
    }


def load_resource_mapper(resource_dir: str | Path | None = None) -> Any:
    try:
        from .resource_mapping import ResourceMapper
    except ImportError:
        from resource_mapping import ResourceMapper

    directory = (
        Path(resource_dir)
        if resource_dir is not None
        else Path(__file__).resolve().parent / "evidence" / "ez-resources"
    )
    missing = [
        name
        for name in ("BaseItem.json", "BaseContainer.json")
        if not (directory / name).is_file()
    ]
    if missing:
        raise ProtocolError(
            f"resource directory is missing {', '.join(missing)}: {directory}"
        )
    try:
        return ResourceMapper.from_directory(directory)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"failed to load resource mapping: {exc}") from exc


def _record_to_json(
    record: WireRecord,
    resolve_resources: bool = False,
    mapper: Any | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "offset": record.offset,
        "message_id": f"{record.message_id:#010x}",
        "payload_bytes": len(record.payload),
        "payload_hex": record.payload.hex(),
        "payload": decode_message_payload(
            record.message_id, record.payload
        ),
    }
    if record.resource_error is not None:
        data["resource_error"] = record.resource_error
        if record.resource_error_fields:
            data["resource_error_fields"] = [
                _json_tlv_field(field) for field in record.resource_error_fields
            ]
    if record.resource is not None:
        data["resource"] = record.resource
        descriptor_kind = classify_descriptor(record.resource)
        if descriptor_kind is not None:
            data["descriptor_kind"] = descriptor_kind
        if resolve_resources and descriptor_kind != "ds_allocation":
            if mapper is None:
                mapper = load_resource_mapper()
            data["item_resolution"] = resolve_resource(
                record.resource, mapper, "item"
            )
            data["container_resolution"] = resolve_resource(
                record.resource, mapper, "container"
            )
    return data


def decode_extended_frame(plaintext: bytes) -> dict[str, Any] | None:
    """Expose the observed f4/f8 envelope without claiming unknown fields."""
    if len(plaintext) < 12 or plaintext[:4] not in EXTENDED_FRAME_MAGICS:
        return None
    marker = plaintext.find(b"\xAB\xAB", 10)
    if marker < 0:
        return None
    message_id = int.from_bytes(plaintext[6:10], "big")
    body = plaintext[marker + 2:]
    return {
        "encoding": "extended_f4_f8",
        "magic": plaintext[:4].hex(),
        "declared_size": int.from_bytes(plaintext[4:6], "big"),
        "message_id": f"{message_id:#010x}",
        "header_bytes": marker + 2,
        "header_hex": plaintext[:marker + 2].hex(),
        "body_bytes": len(body),
        "body": {
            "encoding": "unresolved",
            "bytes": len(body),
            "hex": body.hex(),
        },
    }


def _lobby_frame_to_json(
    frame: LobbyFrame,
    resolve_resources: bool = False,
    mapper: Any | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "frame": frame.frame_index,
        "packet": frame.first_packet,
        "stream_offset": frame.stream_offset,
        "src": f"{frame.src_ip}:{frame.src_port}",
        "dst": f"{frame.dst_ip}:{frame.dst_port}",
        "message_type": f"{frame.message_type:#06x}",
    }
    if frame.prefix_length is not None:
        data["prefix_length"] = frame.prefix_length
    if frame.error is not None:
        data["error"] = frame.error
        return data
    assert frame.plaintext is not None
    data["plaintext_bytes"] = len(frame.plaintext)
    data["plaintext_hex"] = frame.plaintext.hex()
    data["records"] = [
        _record_to_json(record, resolve_resources, mapper)
        for record in frame.records
    ]
    if not frame.records:
        extended = decode_extended_frame(frame.plaintext)
        if extended is not None:
            data["extended"] = extended
    return data


def _self_test() -> None:
    key = bytes(range(32))
    iv = bytes(range(12))
    resource_path = (
        "/Game/InBattle/Blueprints/Inventory/Items/LootItems/"
        "408150018/408150018"
    ).encode("ascii")
    identifier = b"0123456789abcdef0123456789abcdef"
    inner = (
        bytes([0x12, len(resource_path)]) + resource_path
        + bytes([0x18, 0x81, 0x80, 0x80, 0x80, 0x01])
        + bytes([0x2A, 0x20]) + identifier
    )
    outer = b"\x22" + bytes([len(inner)]) + inner
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=16)
    ciphertext, tag = cipher.encrypt_and_digest(outer)
    envelope = iv + tag + ciphertext
    packed = shift_wire_payload(envelope)
    assert unshift_wire_payload(packed) == envelope
    assert decrypt_gcm_envelope(envelope, key) == outer
    message = (
        len(outer).to_bytes(4, "big")
        + (0x080001A1).to_bytes(4, "big")
        + bytes(0x1E)
        + b"\xAB\xAB"
        + outer
    )
    records = scan_wire_records(b"junk" + message)
    assert len(records) == 1
    assert records[0].resource is not None
    assert records[0].resource["resource_path"] == resource_path.decode()
    assert records[0].resource["identifier"] == identifier.decode()

    # Ethernet + IPv4 + UDP fixture.
    udp = (40000).to_bytes(2, "big") + (30000).to_bytes(2, "big")
    udp += (len(packed) + 8).to_bytes(2, "big") + b"\0\0" + packed
    ip = b"\x45\0" + (20 + len(udp)).to_bytes(2, "big")
    ip += b"\0\1\0\0\x40\x11\0\0" + b"\x0a\0\0\1\x0a\0\0\2" + udp
    eth = bytes(12) + b"\x08\x00" + ip
    parsed = parse_ipv4_transport(1, eth)
    assert parsed.protocol == 17 and parsed.dst_port == 30000
    decoded, stats = decode_capture(
        [CapturePacket(0, 1, eth)], key, session_port=30000
    )
    assert len(decoded) == 1 and stats["authenticated"] == 1

    # VLAN offset and classic PCAP reader.
    vlan = bytes(12) + b"\x81\x00\x12\x34\x08\x00" + ip
    assert parse_ipv4_transport(1, vlan).payload == packed
    pcap = b"\xD4\xC3\xB2\xA1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    pcap += struct.pack("<IIII", 1, 2, len(eth), len(eth)) + eth
    capture_path = Path(os.environ.get("TEMP", ".")) / "eznet_udp_selftest.pcap"
    capture_path.write_bytes(pcap)
    try:
        assert len(read_capture(capture_path)) == 1
    finally:
        capture_path.unlink(missing_ok=True)
    print("self-test: ok")


def _key_from_args(args: argparse.Namespace) -> bytes:
    if getattr(args, "key_hex", None):
        text = args.key_hex.strip()
        try:
            key = bytes.fromhex(text)
        except ValueError as exc:
            raise ProtocolError("--key-hex is not valid hexadecimal") from exc
    elif getattr(args, "key_file", None):
        raw = Path(args.key_file).read_bytes()
        stripped = raw.strip()
        if len(stripped) == 64 and all(
            byte in b"0123456789abcdefABCDEF" for byte in stripped
        ):
            key = bytes.fromhex(stripped.decode("ascii"))
        else:
            key = raw
    else:
        text = os.environ.get("EZNET_UDP_KEY_HEX", "").strip()
        if not text:
            raise ProtocolError("supply --key-hex, --key-file, or EZNET_UDP_KEY_HEX")
        try:
            key = bytes.fromhex(text)
        except ValueError as exc:
            raise ProtocolError("EZNET_UDP_KEY_HEX is not valid hexadecimal") from exc
    if len(key) != 32:
        raise ProtocolError(f"session key must be 32 bytes, got {len(key)}")
    return key


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("self-test")

    parse_packet = sub.add_parser("parse-packet")
    parse_packet.add_argument("--link-type", type=lambda value: int(value, 0), default=1)
    parse_packet.add_argument("packet", type=Path)

    decrypt = sub.add_parser("decrypt-packet")
    decrypt.add_argument("payload", type=Path)
    decrypt.add_argument("--byte-offset", type=int, choices=(0, 8), default=0)
    decrypt.add_argument("--key-hex")
    decrypt.add_argument("--key-file")

    capture = sub.add_parser("capture")
    capture.add_argument("pcap", type=Path)
    capture.add_argument("--port", type=int, required=True)
    capture.add_argument("--key-hex")
    capture.add_argument("--key-file")
    capture.add_argument("--output-jsonl", type=Path)
    capture.add_argument("--resolve-resources", action="store_true")
    capture.add_argument("--resource-dir", type=Path)
    capture.add_argument("--byte-offset", type=int, choices=(0, 8))

    tlv = sub.add_parser("tlv")
    tlv.add_argument("--message-id", type=lambda value: int(value, 0), required=True)
    tlv.add_argument("payload")

    scan = sub.add_parser("scan-records")
    scan.add_argument("plaintext", type=Path)

    lobby = sub.add_parser("lobby-cbc")
    lobby.add_argument("ciphertext", type=Path)
    lobby.add_argument("--key-hex", required=True)

    lobby_capture = sub.add_parser("lobby-capture")
    lobby_capture.add_argument("pcap", type=Path)
    lobby_capture.add_argument("--port", type=int, default=LOBBY_DEFAULT_PORT)
    lobby_capture.add_argument("--output-jsonl", type=Path)
    lobby_capture.add_argument("--resolve-resources", action="store_true")
    lobby_capture.add_argument("--resource-dir", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "self-test":
            _self_test()
        elif args.command == "parse-packet":
            result = parse_ipv4_transport(args.link_type, args.packet.read_bytes())
            output = asdict(result)
            output["payload_hex"] = output.pop("payload").hex()
            print(json.dumps(output, ensure_ascii=False, indent=2))
        elif args.command == "decrypt-packet":
            key = _key_from_args(args)
            envelope = unshift_wire_payload(args.payload.read_bytes(), args.byte_offset)
            print(decrypt_gcm_envelope(envelope, key).hex())
        elif args.command == "capture":
            key = _key_from_args(args)
            if not 1 <= args.port <= 65535:
                raise ProtocolError("--port must be in the range 1..65535")
            mapper = (
                load_resource_mapper(args.resource_dir)
                if args.resolve_resources
                else None
            )
            decoded, stats = decode_capture(
                read_capture(args.pcap),
                key,
                args.port,
                args.byte_offset,
            )
            if args.output_jsonl:
                with args.output_jsonl.open("w", encoding="utf-8", newline="\n") as output:
                    for datagram in decoded:
                        row = {
                            "packet": datagram.packet_index,
                            "byte_offset": datagram.byte_offset,
                            "src": f"{datagram.transport.src_ip}:{datagram.transport.src_port}",
                            "dst": f"{datagram.transport.dst_ip}:{datagram.transport.dst_port}",
                            "plaintext_bytes": len(datagram.plaintext),
                            "records": [
                                _record_to_json(
                                    record,
                                    args.resolve_resources,
                                    mapper,
                                )
                                for record in datagram.records
                            ],
                        }
                        output.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
                        output.write("\n")
            print(json.dumps(stats, indent=2))
        elif args.command == "tlv":
            payload_path = Path(args.payload)
            payload = (
                bytes.fromhex(payload_path.read_text(encoding="ascii").strip())
                if payload_path.is_file()
                else bytes.fromhex(args.payload)
            )
            print(
                json.dumps(
                    decode_resource_message(args.message_id, payload),
                    ensure_ascii=False,
                    indent=2,
                )
            )
        elif args.command == "scan-records":
            records = scan_wire_records(args.plaintext.read_bytes())
            print(json.dumps([_record_to_json(record) for record in records], indent=2))
        elif args.command == "lobby-cbc":
            try:
                key = bytes.fromhex(args.key_hex.strip())
            except ValueError as exc:
                raise ProtocolError("--key-hex is not valid hexadecimal") from exc
            print(decrypt_lobby_4013(args.ciphertext.read_bytes(), key).hex())
        elif args.command == "lobby-capture":
            if not 1 <= args.port <= 65535:
                raise ProtocolError("--port must be in the range 1..65535")
            mapper = (
                load_resource_mapper(args.resource_dir)
                if args.resolve_resources
                else None
            )
            frames, stats = decode_lobby_capture(
                read_capture(args.pcap), args.port
            )
            if args.output_jsonl:
                with args.output_jsonl.open(
                    "w", encoding="utf-8", newline="\n"
                ) as output:
                    for frame in frames:
                        output.write(
                            json.dumps(
                                _lobby_frame_to_json(
                                    frame,
                                    args.resolve_resources,
                                    mapper,
                                ),
                                ensure_ascii=False,
                                separators=(",", ":"),
                            )
                        )
                        output.write("\n")
            print(json.dumps(stats, ensure_ascii=False, indent=2))
    except (OSError, ProtocolError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
