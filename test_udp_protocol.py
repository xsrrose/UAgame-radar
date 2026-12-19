from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from Crypto.Cipher import AES

from udp_protocol import (
    AuthenticationError,
    CapturePacket,
    FramingError,
    LOBBY_CBC_IV,
    LOBBY_FRAME_MAGIC,
    ProtocolError,
    TlvParseError,
    classify_descriptor,
    decrypt_gcm_envelope,
    decrypt_lobby_4013,
    decode_capture,
    decode_extended_frame,
    decode_lobby_capture,
    decode_message_payload,
    decode_resource_message,
    load_resource_mapper,
    parse_ipv4_transport,
    parse_lobby_message,
    parse_tlv,
    read_capture,
    resolve_resource,
    scan_wire_records,
    shift_wire_payload,
    try_decrypt_udp_payload,
    unshift_wire_payload,
)
from resource_mapping import Match, Resolution


WORKSPACE = Path(__file__).resolve().parent
RECOVERED = Path(__file__).resolve().parent
RESOURCES = WORKSPACE / "evidence" / "ez-resources"
SCRIPT = RECOVERED / "udp_protocol.py"

KEY = bytes(range(32))
IV = bytes(range(12))
VALID_IDENTIFIER = b"0123456789abcdef0123456789abcdef"
ITEM_ID = 408150018
ITEM_PATH = (
    "/Game/InBattle/Blueprints/Inventory/Items/LootItems/"
    "408150018/408150018"
)
M4_PATH = (
    "/Game/InBattle/Blueprints/Weapons/WeaponBase/MainWeapon/M4A1/"
    "BP_Weapon_M4A1_Uam"
)


def _varint(value: int) -> bytes:
    if value < 0:
        raise ValueError("varint must be non-negative")
    output = bytearray()
    while value > 0x7F:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


def _tlv_varint(field_number: int, value: int) -> bytes:
    return _varint(field_number << 3) + _varint(value)


def _tlv_bytes(field_number: int, value: bytes) -> bytes:
    return _varint((field_number << 3) | 2) + _varint(len(value)) + value


def _resource_payload(
    message_id: int = 0x080001A1,
    *,
    path: bytes | None = None,
    numeric_id: int | None = None,
    identifier: bytes | None = None,
    inner_override: bytes | None = None,
) -> bytes:
    if inner_override is not None:
        inner = inner_override
    else:
        fields: list[bytes] = []
        if path is not None:
            fields.append(_tlv_bytes(2, path))
        if numeric_id is not None:
            fields.append(_tlv_varint(3, numeric_id))
        if identifier is not None:
            fields.append(_tlv_bytes(5, identifier))
        inner = b"".join(fields)
    outer_field = 4 if message_id == 0x080001A1 else 2
    return _tlv_bytes(outer_field, inner)


def _wire_record(
    message_id: int,
    payload: bytes,
    *,
    reserved: bytes = b"",
    marker: bytes = b"\xAB\xAB",
    declared_length: int | None = None,
) -> bytes:
    length = len(payload) if declared_length is None else declared_length
    body = reserved.ljust(0x1E, b"\0")[:0x1E]
    return (
        length.to_bytes(4, "big")
        + message_id.to_bytes(4, "big")
        + body
        + marker
        + payload
    )


def _gcm_envelope(plaintext: bytes, *, key: bytes = KEY, iv: bytes = IV) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=16)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return iv + tag + ciphertext


def _ipv4(
    payload: bytes,
    *,
    protocol: int = 17,
    ihl_words: int = 5,
    flags_fragment: int = 0,
    total_length: int | None = None,
    version: int = 4,
) -> bytes:
    if ihl_words < 5:
        raise ValueError("ihl_words must be at least 5")
    options = bytes(ihl_words * 4 - 20)
    header_length = ihl_words * 4
    length = header_length + len(payload) if total_length is None else total_length
    flags_fragment_bytes = struct.pack(">H", flags_fragment)
    header = (
        bytes([(version << 4) | ihl_words, 0])
        + length.to_bytes(2, "big")
        + b"\x12\x34"
        + flags_fragment_bytes
        + bytes([64, protocol])
        + b"\0\0"
        + b"\x0a\x00\x00\x01"
        + b"\x0a\x00\x00\x02"
        + options
    )
    return header + payload


def _udp(
    payload: bytes,
    *,
    src_port: int = 40000,
    dst_port: int = 30000,
    declared_length: int | None = None,
) -> bytes:
    length = 8 + len(payload) if declared_length is None else declared_length
    return (
        src_port.to_bytes(2, "big")
        + dst_port.to_bytes(2, "big")
        + length.to_bytes(2, "big")
        + b"\0\0"
        + payload
    )


def _tcp(payload: bytes, *, data_offset_words: int = 5) -> bytes:
    offset = data_offset_words * 4
    header = bytearray(max(20, offset))
    header[0:2] = (40000).to_bytes(2, "big")
    header[2:4] = (28062).to_bytes(2, "big")
    header[4:8] = (0x12345678).to_bytes(4, "big")
    header[12] = data_offset_words << 4
    return bytes(header) + payload


def _ethernet(ip: bytes, vlan_tags: list[tuple[int, int]] | None = None) -> bytes:
    header = bytearray(12) + b"\x08\x00"
    if vlan_tags:
        header = bytearray(12)
        for tpid, tci in vlan_tags:
            header += struct.pack(">HH", tpid, tci)
        header += b"\x08\x00"
    return bytes(header) + ip


def _classic_pcap(
    packets: list[tuple[bytes, int, int]],
    *,
    link_type: int = 1,
    big_endian: bool = False,
    nanosecond: bool = False,
) -> bytes:
    endian = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    output = bytearray(struct.pack(endian + "I", magic))
    output += struct.pack(endian + "HHIIII", 2, 4, 0, 0, 65535, link_type)
    for packet, seconds, fraction in packets:
        output += struct.pack(
            endian + "IIII", seconds, fraction, len(packet), len(packet)
        )
        output += packet
    return bytes(output)


def _pcapng_block(block_type: int, body: bytes, endian: str) -> bytes:
    if len(body) % 4:
        raise ValueError("PCAPNG block body must be 4-byte aligned")
    total_length = 12 + len(body)
    return (
        struct.pack(endian + "II", block_type, total_length)
        + body
        + struct.pack(endian + "I", total_length)
    )


def _pcapng_shb(endian: str) -> bytes:
    body = (
        struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
        + struct.pack(endian + "HH", 0, 0)
    )
    return _pcapng_block(0x0A0D0D0A, body, endian)


def _pcapng_idb(
    endian: str,
    *,
    link_type: int = 1,
    snap_length: int = 65535,
    tsresol: int | None = None,
    tsoffset: int | None = None,
) -> bytes:
    options = bytearray()
    if tsresol is not None:
        options += struct.pack(endian + "HH", 9, 1)
        options += bytes([tsresol, 0, 0, 0])
    if tsoffset is not None:
        options += struct.pack(endian + "HH", 14, 8)
        options += struct.pack(endian + "q", tsoffset)
    if options:
        options += struct.pack(endian + "HH", 0, 0)
    body = struct.pack(endian + "HHI", link_type, 0, snap_length) + bytes(options)
    return _pcapng_block(1, body, endian)


def _pcapng_epb(
    endian: str,
    packet: bytes,
    *,
    interface_id: int = 0,
    timestamp: int = 0,
    original_length: int | None = None,
) -> bytes:
    padded = packet + bytes((-len(packet)) % 4)
    original = len(packet) if original_length is None else original_length
    body = struct.pack(
        endian + "IIIII",
        interface_id,
        timestamp >> 32,
        timestamp & 0xFFFFFFFF,
        len(packet),
        original,
    )
    body += padded
    return _pcapng_block(6, body, endian)


def _pcapng_pb(
    endian: str,
    packet: bytes,
    *,
    interface_id: int = 0,
    timestamp: int = 0,
    original_length: int | None = None,
) -> bytes:
    padded = packet + bytes((-len(packet)) % 4)
    original = len(packet) if original_length is None else original_length
    body = struct.pack(
        endian + "HHIIII",
        interface_id,
        0,
        timestamp >> 32,
        timestamp & 0xFFFFFFFF,
        len(packet),
        original,
    )
    body += padded
    return _pcapng_block(2, body, endian)


def _pcapng_spb(endian: str, packet: bytes, original_length: int | None = None) -> bytes:
    padded = packet + bytes((-len(packet)) % 4)
    original = len(packet) if original_length is None else original_length
    return _pcapng_block(3, struct.pack(endian + "I", original) + padded, endian)


class TransportParsingTests(unittest.TestCase):
    def test_raw_loopback_and_linux_cooked_link_types(self) -> None:
        udp = _udp(b"payload")
        ip = _ipv4(udp)

        self.assertEqual(parse_ipv4_transport(12, ip).payload, b"payload")
        self.assertEqual(parse_ipv4_transport(101, ip).payload, b"payload")
        self.assertEqual(parse_ipv4_transport(228, ip).payload, b"payload")
        for link_type in (0, 0x6C):
            loopback = b"\x02\x00\x00\x00" + ip
            self.assertEqual(
                parse_ipv4_transport(link_type, loopback).protocol, 17
            )

        cooked = b"\0" * 14 + b"\x08\x00" + ip
        self.assertEqual(parse_ipv4_transport(0x71, cooked).dst_port, 30000)
        with self.assertRaises(ProtocolError):
            parse_ipv4_transport(999, ip)

    def test_ethernet_vlan_and_stacked_vlan(self) -> None:
        udp = _udp(b"vlan-payload")
        ip = _ipv4(udp)
        single = _ethernet(ip, [(0x8100, 0x1234)])
        stacked = _ethernet(ip, [(0x88A8, 1), (0x8100, 2)])
        self.assertEqual(parse_ipv4_transport(1, single).payload, b"vlan-payload")
        self.assertEqual(parse_ipv4_transport(1, stacked).payload, b"vlan-payload")
        with self.assertRaises(ProtocolError):
            parse_ipv4_transport(1, bytes(12) + b"\x81\x00\x12")

    def test_ipv4_options_trimming_and_source_length_fallback(self) -> None:
        udp = _udp(b"abc")
        ip = _ipv4(udp, ihl_words=6)
        eth = _ethernet(ip + b"\x00" * 8)
        parsed = parse_ipv4_transport(1, eth)
        self.assertEqual(parsed.payload, b"abc")

        self.assertEqual(
            parse_ipv4_transport(12, _ipv4(udp, total_length=0xFFFF)).payload,
            b"abc",
        )
        self.assertEqual(
            parse_ipv4_transport(12, _ipv4(udp, total_length=10)).payload,
            b"abc",
        )
        with self.assertRaisesRegex(ProtocolError, "fragmented"):
            parse_ipv4_transport(12, _ipv4(udp, flags_fragment=0x2000))
        with self.assertRaisesRegex(ProtocolError, "invalid IPv4 header"):
            parse_ipv4_transport(12, _ipv4(udp, version=6))

    def test_udp_length_rules_and_tcp_sequence(self) -> None:
        ip = _ipv4(_udp(b"abcdef", declared_length=12))
        self.assertEqual(parse_ipv4_transport(12, ip).payload, b"abcd")
        for declared_length in (0, 7):
            malformed = _ipv4(_udp(b"data", declared_length=declared_length))
            self.assertEqual(
                parse_ipv4_transport(12, malformed).payload,
                b"data",
            )

        tcp = _tcp(b"hello", data_offset_words=6)
        parsed = parse_ipv4_transport(12, _ipv4(tcp, protocol=6))
        self.assertEqual((parsed.protocol, parsed.tcp_seq), (6, 0x12345678))
        self.assertEqual(parsed.payload, b"hello")
        with self.assertRaisesRegex(ProtocolError, "TCP data offset"):
            parse_ipv4_transport(12, _ipv4(_tcp(b"x", data_offset_words=4), protocol=6))


class CryptoTests(unittest.TestCase):
    def test_bit_pack_round_trip_marker_and_offsets(self) -> None:
        plaintext = b"authenticated plaintext"
        envelope = _gcm_envelope(plaintext)
        packed = shift_wire_payload(envelope)
        self.assertTrue(packed[0] & 0x02)
        self.assertEqual(unshift_wire_payload(packed), envelope)
        self.assertEqual(decrypt_gcm_envelope(envelope, KEY), plaintext)

        offset = try_decrypt_udp_payload(b"\0" * 8 + packed, KEY)
        self.assertEqual(offset, (8, plaintext))
        with self.assertRaises(FramingError):
            try_decrypt_udp_payload(b"\0" * 8 + packed, KEY, byte_offset=0)
        with self.assertRaisesRegex(ProtocolError, "marker"):
            unshift_wire_payload(b"\0" + packed)
        with self.assertRaisesRegex(ProtocolError, "byte offset"):
            unshift_wire_payload(packed, 4)

    def test_gcm_rejects_wrong_tag_key_and_length(self) -> None:
        envelope = bytearray(_gcm_envelope(b"secret"))
        envelope[12] ^= 0x80
        with self.assertRaisesRegex(AuthenticationError, "authentication failed"):
            decrypt_gcm_envelope(bytes(envelope), KEY)
        with self.assertRaisesRegex(ProtocolError, "32-byte key"):
            decrypt_gcm_envelope(_gcm_envelope(b"x"), KEY[:-1])
        with self.assertRaisesRegex(ProtocolError, "shorter than"):
            decrypt_gcm_envelope(b"x" * 27, KEY)

    def test_lobby_cbc_tsf4g_trim_semantics(self) -> None:
        def encrypt(plaintext: bytes) -> bytes:
            return AES.new(KEY[:16], AES.MODE_CBC, iv=LOBBY_CBC_IV).encrypt(
                plaintext
            )

        body = b"A" * 26
        self.assertEqual(
            decrypt_lobby_4013(encrypt(body + b"tsf4g\x06"), KEY[:16]),
            body,
        )

        body_16 = b"B" * 16
        self.assertEqual(
            decrypt_lobby_4013(
                encrypt(body_16 + b"X" * 10 + b"tsf4g\x10"),
                KEY[:16],
            ),
            body_16,
        )
        for trim, body_length in ((17, 15), (21, 11)):
            with self.subTest(trim=trim):
                body_long = bytes([ord("B") + trim % 3]) * body_length
                trailing = (
                    b"X" * (trim - 6)
                    + b"tsf4g"
                    + bytes([trim])
                )
                self.assertEqual(
                    decrypt_lobby_4013(
                        encrypt(body_long + trailing),
                        KEY[:16],
                    ),
                    body_long,
                )

        standard_pkcs7 = b"A" * 21 + b"tsf4g" + b"\x06" * 6
        with self.assertRaisesRegex(ProtocolError, "magic"):
            decrypt_lobby_4013(encrypt(standard_pkcs7), KEY[:16])

        for trim in (0, 5, 22):
            with self.subTest(trim=trim):
                with self.assertRaisesRegex(ProtocolError, "trailing"):
                    decrypt_lobby_4013(
                        encrypt(b"A" * 26 + b"tsf4g" + bytes([trim])),
                        KEY[:16],
                    )
        with self.assertRaisesRegex(ProtocolError, "magic"):
            decrypt_lobby_4013(encrypt(b"A" * 26 + b"xxxxx\x06"), KEY[:16])

    def test_lobby_message_parsers(self) -> None:
        hey_frame = bytearray(0x27)
        hey_frame[6:8] = (0x1002).to_bytes(2, "big")
        hey_frame[8] = 1
        hey_frame[0x16] = 0x10
        hey_frame[0x17:0x27] = KEY[:16]
        parsed_key = parse_lobby_message(bytes(hey_frame))
        self.assertEqual(parsed_key["key"], KEY[:16])

        ciphertext = b"C" * 32
        frag_frame = bytearray(
            b"\0" * 0x0D + (0x15).to_bytes(4, "big") + b"\0" * 4 + ciphertext
        )
        frag_frame[6:8] = (0x4013).to_bytes(2, "big")
        parsed_frag = parse_lobby_message(frag_frame)
        self.assertEqual(parsed_frag["prefix_length"], 0x15)
        self.assertEqual(parsed_frag["ciphertext"], ciphertext)
        with self.assertRaisesRegex(ProtocolError, "block-aligned"):
            parse_lobby_message(frag_frame + b"x")


class DecodedPayloadTests(unittest.TestCase):
    def test_generic_tlv_recurses_and_decodes_utf8(self) -> None:
        nested = _tlv_varint(1, 42) + _tlv_bytes(2, b"name")
        payload = _tlv_bytes(1, nested) + _tlv_bytes(3, "枪支".encode("utf-8"))
        decoded = decode_message_payload(0x08000123, payload)
        self.assertEqual(decoded["encoding"], "protobuf_tlv")
        self.assertEqual(decoded["fields"][0]["encoding"], "protobuf_tlv")
        self.assertEqual(
            decoded["fields"][0]["value"][0],
            {
                "field": 1,
                "wire_type": 0,
                "offset": 0,
                "encoding": "integer",
                "value": 42,
            },
        )
        self.assertEqual(decoded["fields"][1]["value"], "枪支")

    def test_08100001_extracts_nested_text_and_numeric(self) -> None:
        nested = (
            _tlv_varint(1, 17293822637896610845)
            + _tlv_bytes(2, b"player-7")
        )
        payload = _tlv_bytes(1, nested)
        decoded = decode_message_payload(0x08100001, payload)
        self.assertEqual(
            decoded["decoded"],
            {
                "kind": "text_numeric",
                "text": "player-7",
                "numeric": 17293822637896610845,
            },
        )

    def test_08100003_length_prefixed_scanner(self) -> None:
        payload = (
            b"\0\1"
            + b"\x04abcd"
            + b"\x00\x00"
            + b"\x09123456789"
            + b"\x00"
        )
        decoded = decode_message_payload(0x08100003, payload)
        self.assertEqual(decoded["decoded"]["text"], "abcd")
        self.assertEqual(decoded["decoded"]["numeric"], 123456789)
        self.assertEqual(decoded["decoded"]["string_offset"], 2)

        digit_only = ((0x8100003), b"\x08" + b"12345678")
        self.assertIsNone(
            decode_message_payload(*digit_only).get("decoded")
        )
        punctuation = _tlv_bytes(1, _tlv_bytes(2, b"player+7"))
        self.assertIsNone(
            decode_message_payload(0x08100001, punctuation).get("decoded")
        )

    def test_extended_frame_exposes_envelope_without_guessing_fields(self) -> None:
        body = b"\x08\x96\x01"
        plaintext = (
            b"\xF4\x02\x00\x00"
            + (300).to_bytes(2, "big")
            + (0x08000001).to_bytes(4, "big")
            + b"\xF0\x00\x00\x10"
            + b"\xAB\xAB"
            + body
        )
        envelope = decode_extended_frame(plaintext)
        self.assertEqual(envelope["magic"], "f4020000")
        self.assertEqual(envelope["declared_size"], 300)
        self.assertEqual(envelope["message_id"], "0x08000001")
        self.assertEqual(envelope["body_bytes"], len(body))
        self.assertEqual(envelope["body"]["encoding"], "unresolved")
        self.assertEqual(envelope["body"]["hex"], body.hex())
        self.assertIsNone(decode_extended_frame(b"\0" * 16))


class TlvAndRecordTests(unittest.TestCase):
    def test_tlv_wire_types_and_malformed_inputs(self) -> None:
        data = (
            _tlv_varint(1, 150)
            + _varint((2 << 3) | 1)
            + b"\x01\x02\x03\x04\x05\x06\x07\x08"
            + _tlv_bytes(3, b"abc")
            + _varint((4 << 3) | 5)
            + b"\x09\x0a\x0b\x0c"
        )
        fields = parse_tlv(data)
        self.assertEqual([field.field_number for field in fields], [1, 2, 3, 4])
        self.assertEqual(fields[0].value, 150)
        self.assertEqual(fields[2].value, b"abc")
        with self.assertRaises(ProtocolError):
            parse_tlv(b"\x00\x01")
        with self.assertRaisesRegex(ProtocolError, "exceeds 64 bits"):
            parse_tlv(_varint(1 << 3) + b"\x80" * 9 + b"\x02")
        with self.assertRaises(ProtocolError):
            parse_tlv(_tlv_bytes(1, b"abc")[:-1])

        partial = _tlv_bytes(2, b"kept") + _varint((3 << 3) | 7)
        with self.assertRaises(TlvParseError) as caught:
            parse_tlv(partial)
        self.assertEqual(caught.exception.fields[0].value, b"kept")

        one_field = _tlv_varint(1, 1)
        self.assertEqual(len(parse_tlv(one_field * 4097)), 4097)
        self.assertEqual(len(parse_tlv(one_field * 4098)), 4097)

    def test_resource_message_fields_for_both_message_ids(self) -> None:
        identifier = b"0123456789abcdef0123456789abcdef"
        for message_id in (0x080001A1, 0x080001A7):
            payload = _resource_payload(
                message_id,
                path=ITEM_PATH.encode(),
                numeric_id=0x1_00000000 | ITEM_ID,
                identifier=identifier,
            )
            decoded = decode_resource_message(message_id, payload)
            self.assertEqual(decoded["resource_path"], ITEM_PATH)
            self.assertEqual(decoded["numeric_id"], ITEM_ID)
            self.assertTrue(decoded["numeric_id_present"])
            self.assertEqual(decoded["identifier"], identifier.decode())

        non_python_ascii = b"/Game/Test/\xFF"
        sanitized = decode_resource_message(
            0x080001A1,
            _resource_payload(
                path=non_python_ascii,
                identifier=VALID_IDENTIFIER,
            ),
        )
        self.assertEqual(sanitized["resource_path"], "/Game/Test/?")
        bad_identifier = decode_resource_message(
            0x080001A1, _resource_payload(identifier=b"x" * 31)
        )
        self.assertIsNone(bad_identifier["identifier"])
        first_invalid_then_valid = decode_resource_message(
            0x080001A1,
            _resource_payload(
                inner_override=(
                    _tlv_bytes(5, b"\x00" * 32)
                    + _tlv_bytes(5, b"valid-second-identifier-00000000")
                )
            ),
        )
        self.assertIsNone(first_invalid_then_valid["identifier"])
        self.assertIsNone(bad_identifier["numeric_id"])
        self.assertFalse(bad_identifier["numeric_id_present"])

        missing_identifier = decode_resource_message(
            0x080001A1,
            _resource_payload(path=b"/Game/Missing", numeric_id=123),
        )
        self.assertIsNone(missing_identifier["resource_path"])
        self.assertIsNone(missing_identifier["numeric_id"])
        self.assertIsNone(missing_identifier["identifier"])

        invalid_then_valid_fields = decode_resource_message(
            0x080001A1,
            _resource_payload(
                inner_override=(
                    _tlv_bytes(5, b"x" * 31)
                    + _tlv_bytes(5, VALID_IDENTIFIER)
                    + _tlv_bytes(2, b"/Game/ShouldNotExtract")
                    + _tlv_varint(3, 123)
                )
            ),
        )
        self.assertIsNone(invalid_then_valid_fields["resource_path"])
        self.assertIsNone(invalid_then_valid_fields["numeric_id"])
        self.assertIsNone(invalid_then_valid_fields["identifier"])

        non_printable_then_fields = decode_resource_message(
            0x080001A1,
            _resource_payload(
                inner_override=(
                    _tlv_bytes(5, b"\x00" * 32)
                    + _tlv_bytes(2, b"/Game/ShouldNotExtract")
                    + _tlv_varint(3, 456)
                )
            ),
        )
        self.assertIsNone(non_printable_then_fields["resource_path"])
        self.assertIsNone(non_printable_then_fields["numeric_id"])
        self.assertIsNone(non_printable_then_fields["identifier"])
        self.assertIsNone(decode_resource_message(0x1234, b""))

    def test_record_scanner_boundaries_and_resource_errors(self) -> None:
        good_payload = _resource_payload(
            path=ITEM_PATH.encode(),
            numeric_id=ITEM_ID,
            identifier=VALID_IDENTIFIER,
        )
        good = _wire_record(0x080001A1, good_payload)
        unknown = _wire_record(0x080001AA, b"unknown")
        malformed = _wire_record(0x080001A1, b"\x80")
        partial_inner = _tlv_bytes(2, b"/Game/Partial") + _varint((3 << 3) | 7)
        partial = _wire_record(
            0x080001A1,
            _resource_payload(inner_override=partial_inner),
        )
        records = scan_wire_records(
            b"junk" + good + unknown + malformed + partial
        )
        self.assertEqual(len(records), 4)
        self.assertEqual(records[0].offset, 4)
        self.assertEqual(records[0].resource["resource_path"], ITEM_PATH)
        self.assertIsNone(records[1].resource)
        self.assertIsNotNone(records[2].resource_error)
        self.assertEqual(records[3].resource_error_fields[0].value, b"/Game/Partial")
        self.assertEqual(len(scan_wire_records(good + good, max_records=1)), 1)
        with self.assertRaisesRegex(ProtocolError, "between 0 and 8"):
            scan_wire_records(good, max_records=9)

        truncated_header = _wire_record(0x080001AA, b"payload")[:-10]
        self.assertEqual(scan_wire_records(truncated_header), [])
        bad_marker = _wire_record(0x080001AA, b"payload", marker=b"\0\0")
        self.assertEqual(scan_wire_records(bad_marker), [])


class CaptureReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _write(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_classic_pcap_little_big_and_nanosecond_magic(self) -> None:
        packet = b"\x01\x02\x03"
        little = _classic_pcap([(packet, 1, 2)], link_type=12)
        parsed = read_capture(self._write("little.pcap", little))
        self.assertEqual(parsed[0].timestamp_ns, 1_000_002_000)
        self.assertEqual(parsed[0].link_type, 12)

        big = _classic_pcap([(packet, 3, 4)], big_endian=True)
        parsed_big = read_capture(self._write("big.pcap", big))
        self.assertEqual(parsed_big[0].timestamp_ns, 3_000_004_000)

        nano = _classic_pcap([(packet, 5, 6)], nanosecond=True)
        parsed_nano = read_capture(self._write("nano.pcap", nano))
        self.assertEqual(parsed_nano[0].timestamp_ns, 5_000_000_006)

        truncated = little[:-1]
        with self.assertRaisesRegex(ProtocolError, "truncated classic PCAP packet"):
            read_capture(self._write("truncated.pcap", truncated))
        with self.assertRaisesRegex(ProtocolError, "truncated classic PCAP record"):
            read_capture(self._write("tail.pcap", little + b"\0\0"))

    def test_pcapng_little_endian_options_and_interfaces(self) -> None:
        raw_packet = _ipv4(_udp(b"one"))
        ethernet_packet = _ethernet(_ipv4(_udp(b"two")))
        data = _pcapng_shb("<")
        data += _pcapng_idb(
            "<",
            link_type=1,
            tsresol=9,
            tsoffset=2,
        )
        data += _pcapng_idb("<", link_type=12, tsresol=0x84)
        data += _pcapng_epb(
            "<", ethernet_packet, interface_id=0, timestamp=3
        )
        data += _pcapng_epb(
            "<", raw_packet, interface_id=1, timestamp=4
        )
        data += _pcapng_pb(
            "<", raw_packet, interface_id=1, timestamp=5
        )
        packets = read_capture(self._write("little.pcapng", data))
        self.assertEqual(len(packets), 3)
        self.assertEqual(packets[0].interface_id, 0)
        self.assertEqual(packets[0].timestamp_ns, 2_000_000_003)
        self.assertEqual(packets[1].interface_id, 1)
        self.assertEqual(packets[1].link_type, 12)
        self.assertEqual(packets[1].timestamp_ns, 250_000_000)
        self.assertEqual(packets[2].timestamp_ns, 312_500_000)

    def test_pcapng_big_endian_simple_packet_and_errors(self) -> None:
        raw_packet = _ipv4(_udp(b"packet"))
        data = _pcapng_shb(">")
        data += _pcapng_idb(">", link_type=12)
        data += _pcapng_spb(">", raw_packet)
        packets = read_capture(self._write("big.pcapng", data))
        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0].link_type, 12)
        self.assertEqual(packets[0].data, raw_packet)

        bad_trailer = bytearray(data)
        bad_trailer[-1] ^= 1
        with self.assertRaisesRegex(ProtocolError, "trailing block length"):
            read_capture(self._write("bad-trailer.pcapng", bytes(bad_trailer)))

        no_interface = _pcapng_shb("<") + _pcapng_epb("<", raw_packet)
        with self.assertRaisesRegex(ProtocolError, "missing interface"):
            read_capture(self._write("no-interface.pcapng", no_interface))

        short_shb = _pcapng_block(
            0x0A0D0D0A,
            struct.pack("<I", 0x1A2B3C4D),
            "<",
        )
        with self.assertRaisesRegex(ProtocolError, "section header"):
            read_capture(self._write("short-shb.pcapng", short_shb))

        unaligned = (
            _pcapng_shb("<")
            + b"\x01\0\0\0\r\0\0\0"
            + b"\0" * 13
        )
        with self.assertRaisesRegex(ProtocolError, "invalid PCAPNG block length"):
            read_capture(self._write("unaligned.pcapng", unaligned))

        extra_spb_body = (
            struct.pack("<I", len(raw_packet))
            + raw_packet
            + bytes((-len(raw_packet)) % 4)
            + b"\0" * 4
        )
        extra_spb = (
            _pcapng_shb("<")
            + _pcapng_idb("<", link_type=12)
            + _pcapng_block(3, extra_spb_body, "<")
        )
        with self.assertRaisesRegex(ProtocolError, "simple packet data"):
            read_capture(self._write("extra-spb.pcapng", extra_spb))


class LobbyCaptureTests(unittest.TestCase):
    @staticmethod
    def _tcp_packet(
        seq: int,
        payload: bytes,
        *,
        src_port: int,
        dst_port: int,
    ) -> bytes:
        header = bytearray(20)
        header[0:2] = src_port.to_bytes(2, "big")
        header[2:4] = dst_port.to_bytes(2, "big")
        header[4:8] = seq.to_bytes(4, "big")
        header[12] = 5 << 4
        header[13] = 0x18
        header[14:16] = (0xFFFF).to_bytes(2, "big")
        return _ethernet(_ipv4(bytes(header) + payload, protocol=6))

    @staticmethod
    def _key_frame(key: bytes) -> bytes:
        frame = bytearray(0x27)
        frame[:6] = LOBBY_FRAME_MAGIC
        frame[6:8] = (0x1002).to_bytes(2, "big")
        frame[8] = 1
        frame[0x16] = 0x10
        frame[0x17:0x27] = key
        return bytes(frame)

    @staticmethod
    def _fragment_frame(key: bytes, body: bytes) -> bytes:
        remainder = len(body) % 16
        trim = 16 - remainder if remainder <= 10 else 32 - remainder
        if trim == 0:
            trim = 16
        trailing = b"X" * (trim - 6) + b"tsf4g" + bytes([trim])
        ciphertext = AES.new(
            key, AES.MODE_CBC, iv=LOBBY_CBC_IV
        ).encrypt(body + trailing)
        prefix_length = 0x15
        frame = bytearray(prefix_length + len(ciphertext))
        frame[:6] = LOBBY_FRAME_MAGIC
        frame[6:8] = (0x4013).to_bytes(2, "big")
        frame[0x0D:0x11] = prefix_length.to_bytes(4, "big")
        frame[prefix_length:] = ciphertext
        return bytes(frame)

    def test_lobby_capture_caches_prekey_and_classifies_descriptors(self) -> None:
        key = KEY[:16]
        ds_body = _wire_record(
            0x080001A1,
            _resource_payload(
                path=b"ds-nj-prod01.ca.qq.com",
                numeric_id=32548,
                identifier=VALID_IDENTIFIER,
            ),
        )
        resource_body = _wire_record(
            0x080001A1,
            _resource_payload(
                path=ITEM_PATH.encode(),
                numeric_id=ITEM_ID,
                identifier=VALID_IDENTIFIER,
            ),
        )

        before_key = self._fragment_frame(key, ds_body)
        key_frame = self._key_frame(key)
        after_key = self._fragment_frame(key, resource_body)
        packets = [
            CapturePacket(
                0,
                1,
                self._tcp_packet(
                    1000,
                    before_key,
                    src_port=28062,
                    dst_port=50000,
                ),
            ),
            CapturePacket(
                1,
                1,
                self._tcp_packet(
                    5000,
                    key_frame,
                    src_port=50000,
                    dst_port=28062,
                ),
            ),
            CapturePacket(
                2,
                1,
                self._tcp_packet(
                    1000 + len(before_key),
                    after_key,
                    src_port=28062,
                    dst_port=50000,
                ),
            ),
        ]

        frames, stats = decode_lobby_capture(packets, 28062)
        self.assertEqual(stats["frames"], 3)
        self.assertEqual(stats["keyFrames"], 1)
        self.assertEqual(stats["fragmentFrames"], 2)
        self.assertEqual(stats["preKeyFrames"], 1)
        self.assertEqual(stats["cbcDecrypted"], 2)
        self.assertEqual(stats["cbcFailures"], 0)
        self.assertEqual(stats["dsAllocations"], 1)
        self.assertEqual(stats["resourceDescriptors"], 1)
        paths = [
            record.resource["resource_path"]
            for frame in frames
            for record in frame.records
            if record.resource is not None
        ]
        self.assertEqual(paths, ["ds-nj-prod01.ca.qq.com", ITEM_PATH])
        self.assertEqual(
            classify_descriptor(frames[0].records[0].resource),
            "ds_allocation",
        )
        self.assertEqual(
            classify_descriptor(frames[-1].records[0].resource),
            "resource_descriptor",
        )

    def test_lobby_capture_cli_skips_ds_allocation_mapping(self) -> None:
        key = KEY[:16]
        ds_frame = self._fragment_frame(
            key,
            _wire_record(
                0x080001A1,
                _resource_payload(
                    path=b"ds-nj-prod01.ca.qq.com",
                    numeric_id=32548,
                    identifier=VALID_IDENTIFIER,
                ),
            ),
        )
        item_frame = self._fragment_frame(
            key,
            _wire_record(
                0x080001A1,
                _resource_payload(
                    path=ITEM_PATH.encode(),
                    numeric_id=ITEM_ID,
                    identifier=VALID_IDENTIFIER,
                ),
            ),
        )
        key_frame = self._key_frame(key)
        packets = [
            (
                self._tcp_packet(
                    1000,
                    ds_frame,
                    src_port=28062,
                    dst_port=50000,
                ),
                1,
                0,
            ),
            (
                self._tcp_packet(
                    5000,
                    key_frame,
                    src_port=50000,
                    dst_port=28062,
                ),
                2,
                0,
            ),
            (
                self._tcp_packet(
                    1000 + len(ds_frame),
                    item_frame,
                    src_port=28062,
                    dst_port=50000,
                ),
                3,
                0,
            ),
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = root / "lobby.pcap"
            output = root / "lobby.jsonl"
            capture.write_bytes(_classic_pcap(packets))
            completed = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "lobby-capture",
                    str(capture),
                    "--output-jsonl",
                    str(output),
                    "--resolve-resources",
                    "--resource-dir",
                    str(RESOURCES),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            stats = json.loads(completed.stdout)
            self.assertEqual(stats["cbcDecrypted"], 2)
            rows = [
                json.loads(line)
                for line in output.read_text(encoding="utf-8").splitlines()
            ]
            ds_record = next(
                record
                for row in rows
                for record in row.get("records", [])
                if record.get("descriptor_kind") == "ds_allocation"
            )
            item_record = next(
                record
                for row in rows
                for record in row.get("records", [])
                if record.get("descriptor_kind") == "resource_descriptor"
            )
            self.assertNotIn("item_resolution", ds_record)
            self.assertEqual(
                item_record["item_resolution"]["status"], "matched"
            )
            self.assertEqual(
                item_record["item_resolution"]["result"]["itemId"], ITEM_ID
            )
            self.assertNotIn(key.hex(), completed.stdout)
            self.assertNotIn(key.hex(), output.read_text(encoding="utf-8"))


class CaptureDecodeAndMappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mapper = load_resource_mapper(RESOURCES)

    def _frame_for_plaintext(
        self,
        plaintext: bytes,
        *,
        iv: bytes = IV,
        src_port: int = 40000,
        dst_port: int = 30000,
        prefix: bytes = b"",
    ) -> bytes:
        packed = shift_wire_payload(_gcm_envelope(plaintext, iv=iv))
        return _ethernet(
            _ipv4(_udp(prefix + packed, src_port=src_port, dst_port=dst_port))
        )

    def test_decode_capture_counts_auth_and_resource_errors(self) -> None:
        good_payload = _resource_payload(
            path=ITEM_PATH.encode(),
            numeric_id=ITEM_ID,
            identifier=VALID_IDENTIFIER,
        )
        good_plaintext = _wire_record(0x080001A1, good_payload)
        good = self._frame_for_plaintext(good_plaintext)

        wrong_frame = bytearray(self._frame_for_plaintext(good_plaintext))
        wrong_frame[-10] ^= 0x40
        wrong = bytes(wrong_frame)

        malformed_plaintext = _wire_record(0x080001A1, b"\x80")
        malformed = self._frame_for_plaintext(
            malformed_plaintext,
            iv=b"\x01" + IV[1:],
        )
        other_port = self._frame_for_plaintext(
            good_plaintext,
            iv=b"\x02" + IV[1:],
            dst_port=30001,
        )
        short_frame = _ethernet(_ipv4(_udp(b"\x00")))
        decoded, stats = decode_capture(
            [
                CapturePacket(0, 1, good),
                CapturePacket(1, 1, wrong),
                CapturePacket(2, 1, malformed),
                CapturePacket(3, 1, other_port),
                CapturePacket(4, 1, b"not ethernet"),
                CapturePacket(5, 1, short_frame),
            ],
            KEY,
            30000,
        )
        self.assertEqual(len(decoded), 2)
        self.assertEqual(stats["authenticated"], 2)
        self.assertEqual(stats["authFailures"], 1)
        self.assertEqual(stats["plaintextRecords"], 2)
        self.assertEqual(stats["resourceMessages"], 1)
        self.assertEqual(stats["resourceParseErrors"], 1)
        self.assertEqual(stats["parseErrors"], 1)
        self.assertEqual(stats["framingErrors"], 1)

    def test_byte_offset_can_be_pinned_to_direction(self) -> None:
        plaintext = _wire_record(0x080001AA, b"offset-eight")
        frame = self._frame_for_plaintext(plaintext, prefix=b"\0" * 8)
        auto_decoded, auto_stats = decode_capture(
            [CapturePacket(0, 1, frame)], KEY, 30000
        )
        self.assertEqual(len(auto_decoded), 1)
        self.assertEqual(auto_decoded[0].byte_offset, 8)
        self.assertEqual(auto_stats["authenticated"], 1)
        pinned_decoded, pinned_stats = decode_capture(
            [CapturePacket(0, 1, frame)], KEY, 30000, byte_offset=0
        )
        self.assertEqual(pinned_decoded, [])
        self.assertEqual(pinned_stats["authenticated"], 0)
        self.assertEqual(pinned_stats["framingErrors"], 1)

    def test_resource_resolution_uses_all_anchors_and_refuses_conflicts(self) -> None:
        resource = _resource_payload(
            path=ITEM_PATH.encode(),
            numeric_id=ITEM_ID,
            identifier=VALID_IDENTIFIER,
        )
        decoded = decode_resource_message(0x080001A1, resource)
        resolved = resolve_resource(decoded, self.mapper, "item")
        self.assertEqual(resolved["status"], "matched")
        self.assertEqual(resolved["result"]["itemId"], ITEM_ID)
        self.assertEqual(
            resolved["source_fields"], ["resource_path", "numeric_id"]
        )

        numeric_only = decode_resource_message(
            0x080001A7,
            _resource_payload(
                0x080001A7,
                numeric_id=ITEM_ID,
                identifier=VALID_IDENTIFIER,
            ),
        )
        resolved_numeric = resolve_resource(numeric_only, self.mapper, "item")
        self.assertEqual(resolved_numeric["status"], "matched")
        self.assertEqual(resolved_numeric["source_field"], "numeric_id")

        safe_path = (
            "/Game/InBattle/Blueprints/Loot/InventoryStore/Inventory/"
            "012SafeBox/Inventory_012SafeBox"
        )
        container_anchors = {
            "resource_path": safe_path,
            "numeric_id": 1,
            "identifier": None,
        }
        resolved_container = resolve_resource(
            container_anchors, self.mapper, "container"
        )
        self.assertEqual(resolved_container["status"], "matched")
        self.assertEqual(
            resolved_container["source_fields"],
            ["resource_path", "numeric_id"],
        )

        conflict = decode_resource_message(
            0x080001A1,
            _resource_payload(
                path=M4_PATH.encode(),
                numeric_id=101010001,
                identifier=VALID_IDENTIFIER,
            ),
        )
        resolved_conflict = resolve_resource(conflict, self.mapper, "item")
        self.assertEqual(resolved_conflict["status"], "conflict")
        self.assertIsNone(resolved_conflict["result"])

        identifier = {
            "resource_path": None,
            "numeric_id": None,
            "identifier": "m4a1rifle",
        }
        resolved_identifier = resolve_resource(identifier, self.mapper, "item")
        self.assertEqual(resolved_identifier["status"], "missing")
        self.assertEqual(
            resolved_identifier["opaque_fields"][0]["source_field"],
            "identifier",
        )

        numeric_looking_identifier = {
            "resource_path": None,
            "numeric_id": None,
            "identifier": "xxxxxxxx101010001yyyyyyyyyyyyyyy",
        }
        self.assertEqual(
            resolve_resource(
                numeric_looking_identifier, self.mapper, "item"
            )["status"],
            "missing",
        )

        class AmbiguousMapper:
            def resolve_item(self, query: str) -> Resolution:
                if query == "confirmed":
                    matched = Match("item", {"itemId": 1}, "test")
                    return Resolution("matched", query, {"itemId": 1}, (matched,))
                matches = (
                    Match("item", {"itemId": 1}, "ambiguous"),
                    Match("item", {"itemId": 2}, "ambiguous"),
                )
                return Resolution("ambiguous", query, None, matches)

        resolved_ambiguous = resolve_resource(
            {
                "resource_path": "confirmed",
                "numeric_id": 2,
                "identifier": None,
            },
            AmbiguousMapper(),
            "item",
        )
        self.assertEqual(resolved_ambiguous["status"], "ambiguous")
        self.assertEqual(
            resolved_ambiguous["source_fields"],
            ["resource_path", "numeric_id"],
        )

    def test_cli_capture_resolves_records_end_to_end(self) -> None:
        plaintext = _wire_record(
            0x080001A1,
            _resource_payload(
                path=ITEM_PATH.encode(),
                numeric_id=ITEM_ID,
                identifier=VALID_IDENTIFIER,
            ),
        )
        frame = self._frame_for_plaintext(plaintext)
        pcap = _classic_pcap([(frame, 10, 20)], link_type=1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pcap_path = root / "fixture.pcap"
            key_path = root / "session.key"
            output_path = root / "records.jsonl"
            pcap_path.write_bytes(pcap)
            key_path.write_text(KEY.hex() + "\n", encoding="ascii")
            completed = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "capture",
                    str(pcap_path),
                    "--port",
                    "30000",
                    "--key-file",
                    str(key_path),
                    "--output-jsonl",
                    str(output_path),
                    "--resolve-resources",
                    "--resource-dir",
                    str(RESOURCES),
                ],
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            stats = json.loads(completed.stdout)
            self.assertEqual(stats["authenticated"], 1)
            rows = [
                json.loads(line)
                for line in output_path.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(rows), 1)
            record = rows[0]["records"][0]
            self.assertEqual(record["resource"]["resource_path"], ITEM_PATH)
            self.assertEqual(
                record["item_resolution"]["result"]["itemId"], ITEM_ID
            )
            self.assertEqual(record["item_resolution"]["status"], "matched")

            failed_output = root / "failed.jsonl"
            failed = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "capture",
                    str(pcap_path),
                    "--port",
                    "30000",
                    "--key-file",
                    str(key_path),
                    "--output-jsonl",
                    str(failed_output),
                    "--resolve-resources",
                    "--resource-dir",
                    str(root / "missing-resources"),
                ],
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(failed.returncode, 1)
            self.assertIn("BaseItem.json", failed.stderr)
            self.assertFalse(failed_output.exists())


class InputIntegrityTests(unittest.TestCase):
    def test_original_inputs_remain_unchanged(self) -> None:
        expected = {
            RESOURCES / "BaseItem.Bin": (
                "ab8eed3c5d6d793421eb3b65e93e0c7b19fecc577abd46d8164066580f5c7237"
            ),
            RESOURCES / "BaseContainer.Bin": (
                "d2dfb6fb4eb2f28b4c9d3537804476bd0e3b0fd9d5c89c01c79156e40ba95be4"
            ),
        }
        for path, digest in expected.items():
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, path)
        original_exe = WORKSPACE / "Ez_ABINetanalyze.exe"
        if original_exe.exists():
            self.assertEqual(
                hashlib.sha256(original_exe.read_bytes()).hexdigest(),
                "9037281364a1923c0de5c8454766f00b9ff3d33826d6e37c2300e9778887ab24",
            )


if __name__ == "__main__":
    unittest.main()
