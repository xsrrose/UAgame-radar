import unittest

from uagame_exports import read_exports
from uagame_udp_probe import BitReader


class BitWriter:
    def __init__(self):
        self.bits = []

    def value(self, value, count):
        self.bits.extend((value >> i) & 1 for i in range(count))

    def packed(self, value):
        while True:
            part = value & 0x7f
            value >>= 7
            self.value((part << 1) | int(value != 0), 8)
            if not value:
                break

    def string(self, text):
        encoded = text.encode("utf-8") + b"\0"
        self.value(len(encoded), 32)
        for byte in encoded:
            self.value(byte, 8)

    def bytes(self):
        result = bytearray((len(self.bits) + 7) // 8)
        for i, bit in enumerate(self.bits):
            result[i // 8] |= bit << (i & 7)
        return bytes(result)


class ExportTests(unittest.TestCase):
    def test_reads_nested_path_and_checksum(self):
        writer = BitWriter()
        writer.value(0, 1)  # no NetField export
        writer.value(1, 32)
        writer.packed(12)
        writer.value(5, 8)  # path + checksum
        writer.packed(3)  # outer object
        writer.value(0, 8)  # outer flags
        writer.value(8, 8)  # FString path mode
        writer.string("/Game/Test")
        writer.value(0x12345678, 32)

        roots, entries = read_exports(BitReader(writer.bytes(), len(writer.bits)))
        self.assertEqual(roots, [12])
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[-1].outer, 3)
        self.assertEqual(entries[-1].path, "/Game/Test")
        self.assertEqual(entries[-1].checksum, 0x12345678)


if __name__ == "__main__":
    unittest.main()
