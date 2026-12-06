import unittest

from codeguard_aes_scan import AES_SBOX, deduplicate, key_schedule_candidates, scan_chunk


class AesScannerTests(unittest.TestCase):
    def test_finds_sbox_and_explicit_aes256_string(self):
        data = b"prefix" + AES_SBOX + b"EVP_aes_256_gcm" + b"suffix"
        findings = scan_chunk(data, 0x140001000, ".rdata")
        self.assertTrue(any(item.detail == "AES S-box" for item in findings))
        self.assertTrue(any("aes_256" in item.detail for item in findings))

    def test_finds_aesni_round_and_keygen(self):
        data = b"\x66\x0f\x38\xdc\xc1" + b"\x90" * 8 + b"\x66\x0f\x3a\xdf\xc0\x01"
        findings = scan_chunk(data, 0x180000000, ".text")
        self.assertTrue(any(item.detail == "AESENC" for item in findings))
        self.assertTrue(any("rcon=0x01" in item.detail for item in findings))

    def test_key_schedule_candidate_requires_dense_rcons(self):
        data = b"".join(
            b"\x66\x0f\x3a\xdf\xc0" + bytes([rcon]) + b"\x90" * 8
            for rcon in (1, 2, 4, 8, 0x10, 0x20, 0x40)
        )
        findings = deduplicate(scan_chunk(data, 0x1000, ".text"))
        candidates = key_schedule_candidates(findings)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0][2], [1, 2, 4, 8, 0x10, 0x20, 0x40])


if __name__ == "__main__":
    unittest.main()
