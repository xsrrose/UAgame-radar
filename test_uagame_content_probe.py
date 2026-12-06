import unittest

from uagame_content_probe import (
    read_content_blocks,
    read_object_reference_rep_payload,
    shifted_find,
    read_actor_channel_open_extension,
)
from uagame_udp_probe import BitReader


class BitWriter:
    def __init__(self):
        self.bits = []

    def value(self, value, count):
        self.bits.extend((value >> index) & 1 for index in range(count))

    def packed(self, value):
        while True:
            part = value & 0x7F
            value >>= 7
            self.value((part << 1) | int(bool(value)), 8)
            if not value:
                break

    def payload(self, raw, bit_count=None):
        bit_count = len(raw) * 8 if bit_count is None else bit_count
        for index in range(bit_count):
            self.bits.append((raw[index // 8] >> (index & 7)) & 1)

    def bytes(self):
        result = bytearray((len(self.bits) + 7) // 8)
        for index, bit in enumerate(self.bits):
            result[index // 8] |= bit << (index & 7)
        return bytes(result)


class ContentBlockTests(unittest.TestCase):
    def test_client_subobject_has_no_creation_or_stable_name_fields(self):
        writer = BitWriter()
        writer.value(0, 1)
        writer.value(0, 1)
        writer.packed(42)
        writer.packed(3)
        writer.value(5, 3)
        result = read_content_blocks(BitReader(writer.bytes(), len(writer.bits)), direction='c2s')
        self.assertEqual(result[0]['object_guid'], 42)
        self.assertEqual(result[0]['payload_bits'], 3)
        self.assertEqual(result[0]['payload_hex'], '05')
        self.assertIsNone(result[0]['stably_named'])
        self.assertIsNone(result[0]['class_guid'])

    def test_controller_open_extension_is_signature_gated(self):
        reader = BitReader(bytes([3, 0]), 16)
        self.assertEqual(read_actor_channel_open_extension(reader, 115494, 0xE0484A73),
                         {"net_player_index": 3, "actor_open_extension_bits": 8})
        self.assertEqual(reader.position, 8)
        self.assertEqual(read_actor_channel_open_extension(reader, 115494, 0), {})
        self.assertEqual(reader.position, 8)

    def test_reads_actor_and_subobject_blocks(self):
        writer = BitWriter()
        writer.value(1, 1)  # actor has RepLayout
        writer.value(1, 1)
        writer.packed(16)
        writer.payload(bytes([20, 0]))  # checksum bit 0, handle 5, terminator

        writer.value(0, 1)  # subobject without RepLayout
        writer.value(0, 1)
        writer.packed(24)  # object GUID 24
        writer.value(1, 1)  # stably named
        writer.packed(3)
        writer.payload(bytes([5]), 3)

        blocks = read_content_blocks(BitReader(writer.bytes(), len(writer.bits)))
        self.assertEqual(len(blocks), 2)
        self.assertTrue(blocks[0]["is_actor"])
        self.assertFalse(blocks[0]["property_checksum_enabled"])
        self.assertEqual(blocks[0]["first_rep_handle"], 5)
        self.assertEqual(blocks[0]["payload_bits"], 16)
        self.assertFalse(blocks[1]["is_actor"])
        self.assertEqual(blocks[1]["object_guid"], 24)
        self.assertTrue(blocks[1]["stably_named"])
        self.assertEqual(blocks[1]["payload_bits"], 3)

    def test_reads_dynamic_subobject_delete_without_payload_length(self):
        writer = BitWriter()
        writer.value(0, 1)
        writer.value(0, 1)
        writer.packed(42)
        writer.value(0, 1)  # dynamic subobject
        writer.packed(0)  # invalid class GUID means delete

        blocks = read_content_blocks(BitReader(writer.bytes(), len(writer.bits)))
        self.assertEqual(len(blocks), 1)
        self.assertTrue(blocks[0]["deleted"])
        self.assertEqual(blocks[0]["object_guid"], 42)
        self.assertEqual(blocks[0]["payload_bits"], 0)

    def test_finds_unaligned_bytes_inside_bounded_payload(self):
        writer = BitWriter()
        writer.value(5, 3)
        writer.payload(b"abc")
        writer.value(0, 2)
        data = writer.bytes()
        self.assertEqual(shifted_find(data, len(writer.bits), b"abc"), 3)
        self.assertIsNone(shifted_find(data, len(writer.bits), b"abcd"))

    def test_decodes_captured_team_component_object_reference(self):
        result = read_object_reference_rep_payload(
            bytes.fromhex("0c12050000"), 33
        )
        self.assertFalse(result["property_checksum_enabled"])
        self.assertEqual(result["handle"], 3)
        self.assertEqual(result["object_guid"], 196)
        self.assertEqual(result["terminator"], 0)
        self.assertEqual(result["consumed_bits"], 33)


if __name__ == "__main__":
    unittest.main()
