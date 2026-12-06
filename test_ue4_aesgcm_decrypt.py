import unittest

from Crypto.Cipher import AES

from ue4_aesgcm_decrypt import (
    build_session_candidates,
    derive_key,
    decrypt_datagram,
    read_bits,
    strip_termination_bit,
)
from tgcp_kind2_decrypt import AesKeyMaterial


def append_bits(target: list[int], data: bytes, count: int) -> None:
    for index in range(count):
        target.append((data[index // 8] >> (index & 7)) & 1)


def encode_bits(bits: list[int]) -> bytes:
    output = bytearray((len(bits) + 1 + 7) // 8)
    for index, value in enumerate(bits):
        output[index // 8] |= value << (index & 7)
    output[len(bits) // 8] |= 1 << (len(bits) & 7)
    return bytes(output)


class Ue4AesGcmTests(unittest.TestCase):
    def test_derives_observed_session_key(self):
        self.assertEqual(
            derive_key("vssOLtDxQB0t3E7W7zQ3id65HgzZnDGH").hex(),
            "656a9c5f52efb5361ff560e242e85b11f1cc7d221b5937ab83696ecc78c06848",
        )

    def test_strips_ue_termination_bit(self):
        self.assertEqual(strip_termination_bit(b"\x35\x08"), (b"\x35\x00", 11))

    def test_decrypts_bit_aligned_handler_payload(self):
        key = derive_key("vssOLtDxQB0t3E7W7zQ3id65HgzZnDGH")
        iv = bytes(range(12))
        plain_bits = [1, 0, 1, 1, 0, 1, 0, 0, 1, 1, 1]
        terminated_plain = encode_bits(plain_bits)
        cipher = AES.new(key, AES.MODE_GCM, nonce=iv, mac_len=16)
        ciphertext, tag = cipher.encrypt_and_digest(terminated_plain)

        prefix = bytes.fromhex("0123456789abcdef")
        packet_bits: list[int] = []
        append_bits(packet_bits, prefix, 64)
        packet_bits.append(1)
        append_bits(packet_bits, iv, 96)
        append_bits(packet_bits, tag, 128)
        append_bits(packet_bits, ciphertext, len(ciphertext) * 8)
        packet = encode_bits(packet_bits)

        result = decrypt_datagram(packet, key, "c2s")
        self.assertIsNotNone(result)
        self.assertEqual(result.handler_bit_offset, 64)
        self.assertEqual(result.prefix, prefix)
        self.assertEqual(result.iv, iv)
        self.assertEqual(result.plaintext_bits, len(plain_bits))
        self.assertEqual(result.plaintext, b"\x2d\x07")

    def test_builds_automatic_and_explicit_session_candidates(self):
        material = AesKeyMaterial(
            "ds.example.test",
            43044,
            123456789,
            "vssOLtDxQB0t3E7W7zQ3id65HgzZnDGH",
            87,
        )
        automatic = build_session_candidates([material], None, None)
        self.assertEqual(len(automatic), 1)
        self.assertEqual(automatic[0].port, 43044)
        self.assertEqual(automatic[0].source, "TGCP allocation")

        port_override = build_session_candidates([material], 12041, None)
        self.assertEqual(len(port_override), 1)
        self.assertEqual(port_override[0].port, 12041)
        self.assertEqual(port_override[0].aes_key_str, material.aes_key_str)

        explicit = build_session_candidates([], 12041, "A" * 32)
        self.assertEqual(len(explicit), 1)
        self.assertEqual(explicit[0].aes_key_str, "A" * 32)
        self.assertEqual(explicit[0].source, "command line")


if __name__ == "__main__":
    unittest.main()
