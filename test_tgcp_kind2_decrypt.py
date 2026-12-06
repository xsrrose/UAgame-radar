import base64
import struct
import unittest

from Crypto.Cipher import AES

from tgcp_kind2_decrypt import (
    NATIVE_IV,
    aes_key_material_candidate,
    business_payload,
    business_variants,
    decode_lz4_block,
    decrypt_body,
    native_padding_length,
    parse_key,
    parse_tgcp_stream,
    server_hello_key,
)


KEY = b"aNnytJzqtvgv4jqn"


def encrypt_native(plain: bytes) -> bytes:
    count = native_padding_length(len(plain))
    padded = plain + bytes(count - 6) + b"tsf4g" + bytes([count])
    return AES.new(KEY, AES.MODE_CBC, NATIVE_IV).encrypt(padded)


def frame(command: int, extension: bytes, body: bytes) -> bytes:
    header = bytearray(21 + len(extension))
    header[:6] = b"3f\x00\x0b\x00\x0b"
    struct.pack_into(">H", header, 6, command)
    struct.pack_into(">I", header, 9, 1)
    struct.pack_into(">II", header, 13, len(header), len(body))
    header[21:] = extension
    return bytes(header) + body


def protobuf_varint(value: int) -> bytes:
    output = bytearray()
    while value >= 0x80:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


def protobuf_field(number: int, value: int | bytes) -> bytes:
    if isinstance(value, int):
        return protobuf_varint(number << 3) + protobuf_varint(value)
    return protobuf_varint((number << 3) | 2) + protobuf_varint(len(value)) + value


def literal_lz4(data: bytes) -> bytes:
    prefix = bytearray([min(len(data), 15) << 4])
    remaining = len(data) - 15
    while remaining >= 255:
        prefix.append(255)
        remaining -= 255
    if len(data) >= 15:
        prefix.append(max(0, remaining))
    return bytes(prefix) + data


class TgcpKind2Tests(unittest.TestCase):
    def test_extracts_server_hello_key_and_decrypts_body(self):
        wire = frame(0x1002, b"\x02\x10" + KEY + b"\x01\x00\x00\x04" + bytes(5), encrypt_native(b"\0\0\0"))
        parsed = parse_tgcp_stream(wire, "s2c")[0]
        self.assertEqual(server_hello_key(parsed), KEY)
        self.assertEqual(decrypt_body(KEY, parsed.body), b"\0\0\0")

    def test_rejects_wrong_key_by_native_marker(self):
        ciphertext = encrypt_native(b"business payload")
        with self.assertRaises(ValueError):
            decrypt_body(bytes(16), ciphertext)

    def test_extracts_battle_allocation_aes_key_str(self):
        aes_key_str = b"vssOLtDxQB0t3E7W7zQ3id65HgzZnDGH"
        allocation = b"".join(
            (
                protobuf_field(2, b"ds.example.test"),
                protobuf_field(3, 43044),
                protobuf_field(4, 123456789),
                protobuf_field(5, aes_key_str),
            )
        )
        payload = protobuf_field(1, b"") + protobuf_field(2, allocation)
        plain = len(payload).to_bytes(4, "big") + bytes(34) + b"\xab\xab" + payload
        parsed = parse_tgcp_stream(frame(0x4013, b"\x00\x00\x00\x00", encrypt_native(b"ignored")), "s2c")[0]
        material = aes_key_material_candidate(parsed, plain)
        self.assertIsNotNone(material)
        self.assertEqual(material.aes_key_str, aes_key_str.decode("ascii"))
        self.assertEqual(material.host, "ds.example.test")
        self.assertEqual(material.port, 43044)
        self.assertEqual(material.gid, 123456789)
        self.assertEqual(business_payload(plain), payload)

    def test_extracts_new_battle_allocation_envelope(self):
        aes_key_str = b"JK1BUjeSGEXRlka6obTtaOF7MolCa066"
        allocation = b"".join(
            (
                protobuf_field(2, b"ds-nj-prod01.ca.qq.com"),
                protobuf_field(3, 32548),
                protobuf_field(4, 6397349717658829),
                protobuf_field(5, aes_key_str),
            )
        )
        payload = b"".join(
            (
                protobuf_field(1, b""),
                protobuf_field(2, 89263490879254080),
                protobuf_field(3, 2),
                protobuf_field(4, allocation),
                protobuf_field(5, 1011102003),
            )
        )
        plain = len(payload).to_bytes(4, "big") + bytes(34) + b"\xab\xab" + payload
        parsed = parse_tgcp_stream(
            frame(0x4013, b"\x00\x00\x00\x00", encrypt_native(b"ignored")), "s2c"
        )[0]
        material = aes_key_material_candidate(parsed, plain)
        self.assertIsNotNone(material)
        self.assertEqual(material.aes_key_str, aes_key_str.decode("ascii"))
        self.assertEqual(material.host, "ds-nj-prod01.ca.qq.com")
        self.assertEqual(material.port, 32548)
        self.assertEqual(material.gid, 6397349717658829)

    def test_upstream_lz4_strips_sequence_prefix(self):
        extension = b"\x01\x00\x00\x00"
        parsed = parse_tgcp_stream(frame(0x4013, extension, encrypt_native(b"ignored")), "c2s")[0]
        compressed = literal_lz4(b"business")
        self.assertEqual(business_variants(parsed, struct.pack(">I", parsed.sequence) + compressed)[-1], ("lz4", b"business"))

    def test_accepts_ascii_and_hex_explicit_keys(self):
        self.assertEqual(parse_key(KEY.decode("ascii")), KEY)
        self.assertEqual(parse_key(KEY.hex()), KEY)
        self.assertEqual(parse_key("0x" + KEY.hex()), KEY)


if __name__ == "__main__":
    unittest.main()
