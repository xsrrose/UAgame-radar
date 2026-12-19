from __future__ import annotations

import struct
import unittest

from repl_parser import _write_truncated
from replication_content import ObjectReference
from replication_layout import (
    LayoutError,
    LayoutSchemaRegistry,
    decode_rep_layout,
)
from replication_position import BitWriter


class FixtureWriter(BitWriter):
    def packed(self, value: int) -> None:
        while True:
            part = value & 0x7F
            value >>= 7
            self.write_bits((part << 1) | int(bool(value)), 8)
            if not value:
                return

    def serialize_int(self, value: int, maximum: int) -> None:
        current = 0
        mask = 1
        while current + mask < maximum:
            present = bool(value & mask)
            self.write_bits(int(present), 1)
            if present:
                current |= mask
            mask <<= 1

    def packed_vector(
        self,
        values: tuple[float, float, float],
        *,
        maximum: int,
        scale: float,
    ) -> None:
        scaled = [round(value * scale) for value in values]
        precision = max(0, max(abs(value) for value in scaled).bit_length())
        self.serialize_int(precision, maximum)
        bias = 1 << (precision + 1)
        for value in scaled:
            _write_truncated(self, value + bias, bias * 2)


def schema_document() -> dict:
    return {
        "format": 1,
        "schemas": [
            {
                "class_name": "FixtureCharacter",
                "class_path": "/Game/Test/BP_FixtureCharacter",
                "short_name_index": 115597,
                "checksum": "0xB72C3311",
                "fields": [
                    {"handle": 1, "name": "bHidden", "kind": "BoolProperty"},
                    {
                        "handle": 2,
                        "name": "Health",
                        "kind": "IntProperty",
                        "semantic": "health",
                    },
                    {
                        "handle": 3,
                        "name": "ReplicatedMovement",
                        "kind": "movement",
                        "semantic": "movement",
                    },
                    {
                        "handle": 4,
                        "name": "PlayerNamePrivate",
                        "kind": "StrProperty",
                        "semantic": "name",
                    },
                ],
            }
        ],
    }


class RepLayoutDecoderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = LayoutSchemaRegistry.from_document(schema_document())
        self.schema = self.registry.resolve(
            ObjectReference(
                guid=7,
                flags=5,
                start_bit=0,
                end_bit=0,
                short_name_index=115597,
                checksum=0xB72C3311,
            ),
            "/Game/Test/BP_FixtureCharacter",
        )
        assert self.schema is not None

    def _actor_payload(self) -> tuple[bytes, int]:
        writer = FixtureWriter()
        writer.write_bits(0, 1)  # property checksums disabled
        writer.packed(1)
        writer.write_bits(1, 1)
        writer.packed(2)
        writer.write_bits(87, 32)
        writer.packed(3)
        writer.write_bits(2, 2)  # RepPhysics
        writer.packed_vector((1.2, 3.4, 5.6), maximum=30, scale=100.0)
        for angle in (10.0, 20.0, 30.0):
            writer.write_bits(1, 1)
            writer.write_bits(round(angle * 256.0 / 360.0), 8)
        writer.packed_vector((0.0, 0.0, 0.0), maximum=24, scale=100.0)
        writer.packed_vector((0.0, 0.0, 0.0), maximum=24, scale=100.0)
        writer.packed(4)
        name = "Alice".encode("utf-8") + b"\0"
        writer.write_bits(len(name), 32)
        for byte in name:
            writer.write_bits(byte, 8)
        writer.packed(0)
        return writer.to_bytes(), len(writer.bits)

    def test_decodes_actor_fields_and_standard_movement(self) -> None:
        payload, bits = self._actor_payload()
        decoded = decode_rep_layout(payload, bits, self.schema)
        self.assertFalse(decoded.property_checksum_enabled)
        values = {item.name: item.value for item in decoded.fields}
        self.assertTrue(values["bHidden"])
        self.assertEqual(values["Health"], 87)
        self.assertEqual(values["PlayerNamePrivate"], "Alice")
        movement = values["ReplicatedMovement"]
        for actual, expected in zip(movement["location_cm"], (1.2, 3.4, 5.6)):
            self.assertAlmostEqual(actual, expected, places=6)
        self.assertAlmostEqual(movement["heading"], 19.6875, places=6)
        self.assertTrue(movement["rep_physics"])
        self.assertEqual(decoded.consumed_bits, bits)

    def test_schema_selection_is_exact(self) -> None:
        self.assertIsNone(
            self.registry.resolve(
                ObjectReference(
                    guid=7,
                    flags=5,
                    start_bit=0,
                    end_bit=0,
                    short_name_index=115597,
                    checksum=0,
                ),
                "/Game/Test/BP_FixtureCharacter",
            )
        )
        self.assertIs(
            self.registry.resolve(None, "/Game/Test/BP_FixtureCharacter"),
            self.schema,
        )

    def test_checksum_enabled_payload_is_rejected(self) -> None:
        payload, bits = self._actor_payload()
        payload = bytes([payload[0] | 1]) + payload[1:]
        with self.assertRaisesRegex(LayoutError, "checksum"):
            decode_rep_layout(payload, bits, self.schema)

    def test_missing_handle_and_trailing_bits_are_rejected(self) -> None:
        writer = FixtureWriter()
        writer.write_bits(0, 1)
        writer.packed(99)
        writer.packed(0)
        with self.assertRaisesRegex(LayoutError, "missing handle 99"):
            decode_rep_layout(writer.to_bytes(), len(writer.bits), self.schema)

        writer = FixtureWriter()
        writer.write_bits(0, 1)
        writer.packed(0)
        writer.write_bits(1, 1)
        with self.assertRaisesRegex(LayoutError, "trailing"):
            decode_rep_layout(writer.to_bytes(), len(writer.bits), self.schema)

    def test_array_updates_merge_previous_entries(self) -> None:
        registry = LayoutSchemaRegistry.from_document(
            {
                "format": 1,
                "schemas": [
                    {
                        "class_name": "ArrayFixture",
                        "class_path": "/Game/Test/ArrayFixture",
                        "fields": [
                            {
                                "handle": 1,
                                "name": "Items",
                                "kind": "array",
                                "fields": [
                                    {"name": "Count", "kind": "IntProperty"},
                                    {"name": "Label", "kind": "StrProperty"},
                                ],
                            }
                        ],
                    }
                ],
            }
        )
        schema = registry.resolve(None, "/Game/Test/ArrayFixture")
        assert schema is not None
        writer = FixtureWriter()
        writer.write_bits(0, 1)
        writer.packed(1)
        writer.write_bits(2, 16)  # two entries
        writer.packed(4)  # entry 1, second field
        label = b"x\0"
        writer.write_bits(len(label), 32)
        for byte in label:
            writer.write_bits(byte, 8)
        writer.packed(0)  # end array handles
        writer.packed(0)  # end outer RepLayout handles
        decoded = decode_rep_layout(
            writer.to_bytes(),
            len(writer.bits),
            schema,
            previous={"Items": [{"Count": 5, "Label": "a"}, {"Count": 9}]},
        )
        entries = decoded.fields[0].value
        self.assertEqual(entries[0]["Count"], 5)
        self.assertEqual(entries[0]["Label"], "a")
        self.assertEqual(entries[1]["Count"], 9)
        self.assertEqual(entries[1]["Label"], "x")

    def test_float_enum_object_and_name_fields(self) -> None:
        registry = LayoutSchemaRegistry.from_document(
            {
                "format": 1,
                "schemas": [
                    {
                        "class_name": "PrimitiveFixture",
                        "class_path": "/Game/Test/PrimitiveFixture",
                        "fields": [
                            {"handle": 1, "name": "Ratio", "kind": "FloatProperty"},
                            {
                                "handle": 2,
                                "name": "Mode",
                                "kind": "enum",
                                "bits": 2,
                                "values": {"0": "None", "1": "A", "2": "B"},
                            },
                            {
                                "handle": 3,
                                "name": "Owner",
                                "kind": "ObjectProperty",
                            },
                            {"handle": 4, "name": "Socket", "kind": "NameProperty"},
                        ],
                    }
                ],
            }
        )
        schema = registry.resolve(None, "/Game/Test/PrimitiveFixture")
        assert schema is not None
        writer = FixtureWriter()
        writer.write_bits(0, 1)
        writer.packed(1)
        writer.write_bits(
            int.from_bytes(struct.pack("<f", 1.25), "little"), 32
        )
        writer.packed(2)
        writer.write_bits(2, 2)
        writer.packed(3)
        writer.packed(196)
        writer.packed(4)
        writer.write_bits(1, 1)
        writer.packed(7)
        writer.packed(0)
        decoded = decode_rep_layout(
            writer.to_bytes(), len(writer.bits), schema
        )
        values = {field.name: field.value for field in decoded.fields}
        self.assertEqual(values["Ratio"], 1.25)
        self.assertEqual(values["Mode"], 2)
        self.assertEqual(values["Owner"]["guid"], 196)
        self.assertEqual(values["Socket"]["index"], 7)


if __name__ == "__main__":
    unittest.main()
