import hashlib
import json
import sys
import unittest
from pathlib import Path

from Crypto.Cipher import AES

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ue4_session import (
    AesKeyMaterial,
    DecryptedDatagram,
    DecryptedSession,
    KEY_SALT,
    SessionError,
    _material_from_payload,
    decrypt_udp_datagram,
    derive_udp_key,
)


def varint(value):
    output = bytearray()
    while value >= 0x80:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


def tlv(field, wire_type, value):
    if wire_type == 0:
        payload = varint(value)
    elif wire_type == 2:
        payload = bytes(value)
        return varint((field << 3) | 2) + varint(len(payload)) + payload
    else:
        raise ValueError("unsupported wire type")
    return varint((field << 3) | 0) + payload


def pack_bits(bits):
    output = bytearray((len(bits) + 7) // 8)
    for index, bit in enumerate(bits):
        if bit:
            output[index // 8] |= 1 << (index % 8)
    return bytes(output)


def add_bytes_lsb(bits, data):
    for byte in data:
        for shift in range(8):
            bits.append((byte >> shift) & 1)


class Ue4SessionTests(unittest.TestCase):
    def test_kdf_known_vector(self):
        key = derive_udp_key("A" * 32)
        self.assertEqual(
            key.hex(),
            "05828e4b9aa279c21e1445d76d539c3c"
            "322b3f39da2743e119293256018e2937",
        )
        self.assertEqual(KEY_SALT.hex(), "9e377cb24ae16d0f5bc8932e71a4d618"
                                          "3f82e9550cb76a1d48f0ab237e94d10a")
        with self.assertRaises(SessionError):
            derive_udp_key("short")

    def test_allocation_key_material_extraction(self):
        key_text = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
        inner = b"".join([
            tlv(2, 2, b"ds.example.test"),
            tlv(3, 0, 34533),
            tlv(4, 0, 6548389748844139),
            tlv(5, 2, key_text.encode("ascii")),
        ])
        envelope = tlv(1, 2, b"") + tlv(2, 2, inner)
        material = _material_from_payload(7, 99, envelope)
        self.assertIsNotNone(material)
        assert material is not None
        self.assertEqual(
            (material.host, material.port, material.gid, material.frame_index,
             material.packet_index),
            ("ds.example.test", 34533, 6548389748844139, 7, 99),
        )
        self.assertEqual(material.aes_key_str, key_text)
        self.assertEqual(
            material.fingerprint,
            hashlib.sha256(key_text.encode("ascii")).hexdigest()[:16],
        )

    def test_authenticated_handler_round_trip_and_one_based_frame(self):
        key_text = "Z" * 32
        key = derive_udp_key(key_text)
        plaintext = b"actor-state-payload"
        nonce = bytes(range(12))
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext + b"\x01")

        bits = [0, 1]  # one prefix flag bit, then the encrypted handler bit
        add_bytes_lsb(bits, nonce)
        add_bytes_lsb(bits, tag)
        add_bytes_lsb(bits, ciphertext)
        bits.append(1)  # UE bitstream termination bit
        datagram = decrypt_udp_datagram(pack_bits(bits), key, "s2c", 0)
        self.assertIsNotNone(datagram)
        assert datagram is not None
        self.assertEqual(datagram.handler_bit_offset, 1)
        self.assertEqual(datagram.plaintext, plaintext)
        self.assertEqual(datagram.plaintext_bits, len(plaintext) * 8)
        row = datagram.to_jsonl_row()
        self.assertEqual(row["packet_index"], 1)
        encoded_row = json.dumps(row)
        self.assertNotIn(key_text, encoded_row)
        self.assertNotIn(key.hex(), encoded_row)

    def test_bad_gcm_tag_is_not_accepted(self):
        key = derive_udp_key("Q" * 32)
        nonce = bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(b"do-not-accept")
        bad_tag = bytes([tag[0] ^ 1]) + tag[1:]
        bits = [0, 1]
        add_bytes_lsb(bits, nonce)
        add_bytes_lsb(bits, bad_tag)
        add_bytes_lsb(bits, ciphertext)
        bits.append(1)
        self.assertIsNone(
            decrypt_udp_datagram(pack_bits(bits), key, "s2c", 0, max_offset=1)
        )

    def test_safe_summary_never_serializes_key_material(self):
        key_text = "M" * 32
        material = AesKeyMaterial(
            host="ds.example.test",
            port=34533,
            gid=1,
            frame_index=10,
            packet_index=11,
            aes_key_str=key_text,
        )
        session = DecryptedSession(
            material=material,
            total_packets=1,
            unmatched_packets=1,
            datagrams=(),
        )
        summary = json.dumps(session.safe_summary())
        self.assertNotIn(key_text, summary)
        self.assertNotIn(derive_udp_key(key_text).hex(), summary)
        self.assertIn(material.fingerprint, summary)


if __name__ == "__main__":
    unittest.main()
