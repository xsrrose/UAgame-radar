import unittest

from uagame_match_probe import shifted_find


class MatchProbeTests(unittest.TestCase):
    def test_finds_unaligned_utf16_name(self):
        needle = "高手卡尔525704".encode("utf-16-le")
        prefix_bits = 3
        value = int.from_bytes(needle, "little") << prefix_bits
        data = value.to_bytes((len(needle) * 8 + prefix_bits + 7) // 8, "little")
        self.assertEqual(shifted_find(data, needle), prefix_bits)


if __name__ == "__main__":
    unittest.main()
