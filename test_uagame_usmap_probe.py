import struct
import unittest

import zstandard

from uagame_usmap_probe import UsmapError, read_enum_table


def build_usmap(*, compression=3):
    names = [
        "ECharacterType", "None", "PMC", "AI_SCAV", "ActorComponent",
        "TestComponent", "Enabled", "Members", "MemberType",
    ]
    body = bytearray(struct.pack("<I", len(names)))
    for name in names:
        encoded = name.encode()
        body += struct.pack("<H", len(encoded)) + encoded
    body += struct.pack("<I", 1)
    body += struct.pack("<IH", 0, 3)
    for value, name_index in ((0, 1), (1, 2), (3, 3)):
        body += struct.pack("<QI", value, name_index)
    body += struct.pack("<I", 2)
    body += struct.pack("<IIHH", 4, 0xFFFFFFFF, 0, 0)
    body += struct.pack("<IIHH", 5, 4, 2, 2)
    body += struct.pack("<HBI", 0, 1, 6) + struct.pack("<B", 1)
    body += struct.pack("<HBI", 1, 1, 7)
    body += struct.pack("<BBBI", 8, 26, 0, 8)

    compressed = (
        zstandard.ZstdCompressor().compress(bytes(body))
        if compression == 3
        else bytes(body)
    )
    return (
        struct.pack("<HBI", 0x30C4, 4, 0)
        + struct.pack("<BII", compression, len(compressed), len(body))
        + compressed
    )


class UsmapProbeTests(unittest.TestCase):
    def test_reads_explicit_enum_values_from_zstandard_body(self):
        result = read_enum_table(build_usmap())
        self.assertEqual(result["version"], 4)
        self.assertEqual(result["name_count"], 9)
        self.assertEqual(
            result["enums"]["ECharacterType"],
            {0: "None", 1: "PMC", 3: "AI_SCAV"},
        )
        self.assertEqual(result["struct_count"], 2)
        component = result["structs"]["TestComponent"]
        self.assertEqual(component["super"], "ActorComponent")
        self.assertEqual(component["properties"][0]["property_type"]["type"], "BoolProperty")
        self.assertEqual(
            component["properties"][1]["property_type"],
            {
                "type": "ArrayProperty",
                "inner": {"type": "EnumProperty", "inner": {"type": "ByteProperty"}, "enum": "MemberType"},
            },
        )

    def test_reads_uncompressed_body(self):
        result = read_enum_table(build_usmap(compression=0))
        self.assertEqual(result["compression"], 0)

    def test_rejects_bad_magic(self):
        data = bytearray(build_usmap())
        data[0:2] = b"xx"
        with self.assertRaisesRegex(UsmapError, "magic"):
            read_enum_table(bytes(data))

    def test_rejects_trailing_file_data(self):
        with self.assertRaisesRegex(UsmapError, "trailing"):
            read_enum_table(build_usmap() + b"x")


if __name__ == "__main__":
    unittest.main()
