import math
import struct
import unittest

from ezdata_schema import (
    EzdataError,
    RadarTransformConfig,
    decode_ez,
    decode_frames,
    encode_ez,
    radar_view,
    world_to_radar,
)
from replication_position import (
    BitWriter,
    _write_truncated,
    decode_position_bits,
    encode_position_bits,
)


class EzdataSchemaTests(unittest.TestCase):
    def test_decode_full_radar_message(self) -> None:
        source = {
            "s": 42,
            "m": "Lake_Main",
            "loc": {
                "x": 10.5,
                "y": -3.25,
                "z": 1.75,
                "e": 123.0,
                "n": "本地玩家",
                "st": 1,
                "h": 100.0,
                "w": "Weapon#M4",
                "id": 9001,
            },
            "f": [
                {
                    "x": 11.0,
                    "y": -3.0,
                    "z": 2.0,
                    "e": 91.0,
                    "n": "队友",
                    "id": 9002,
                }
            ],
            "em": [
                {
                    "x": 20.0,
                    "y": 5.0,
                    "z": 3.0,
                    "e": 270.0,
                    "n": "敌人",
                    "aim": True,
                    "ai": True,
                    "id": 9003,
                }
            ],
            "c": [
                {
                    "x": 15.0,
                    "y": 6.0,
                    "z": 1.0,
                    "n": "Safe",
                    "d": 7,
                    "o": True,
                    "t": 3,
                    "id": 314,
                    "ci": [
                        {"l": 4, "n": "Valuable", "v": 500000},
                        {"l": 1, "n": "Cash", "v": 20000},
                    ],
                }
            ],
            "i": [
                {
                    "x": 16.0,
                    "y": 6.5,
                    "z": 0.5,
                    "l": 2,
                    "n": "Medical",
                    "v": 12000,
                    "d": 9,
                    "id": 408150018,
                }
            ],
            "e": [
                {
                    "x": 30.0,
                    "y": 40.0,
                    "z": 0.0,
                    "n": "Exit",
                    "p": "P1",
                    "s": 1,
                    "t": 2,
                    "d": 3,
                    "id": 22,
                }
            ],
            "p": [
                {
                    "x": 22.0,
                    "y": 5.0,
                    "z": 1.5,
                    "n": "Grenade",
                    "d": 4,
                    "t": 2.5,
                    "f": 3.5,
                    "id": 7,
                }
            ],
        }
        encoded = encode_ez(source)
        decoded = decode_ez(encoded)
        self.assertEqual(decoded["s"], 42)
        self.assertEqual(decoded["m"], "Lake_Main")
        self.assertEqual(decoded["loc"]["n"], "本地玩家")
        self.assertAlmostEqual(decoded["em"][0]["x"], 20.0)
        self.assertTrue(decoded["em"][0]["aim"])
        self.assertEqual(decoded["c"][0]["ci"][1]["n"], "Cash")
        self.assertEqual(decoded["i"][0]["id"], 408150018)
        self.assertEqual(decoded["e"][0]["p"], "P1")
        self.assertAlmostEqual(decoded["p"][0]["t"], 2.5)

        view = radar_view(decoded)
        self.assertEqual(
            [player["group"] for player in view["players"]],
            ["local", "friendly", "enemy"],
        )
        self.assertEqual(view["containers"][0]["id"], 314)
        self.assertEqual(view["items"][0]["id"], 408150018)

    def test_unknown_fields_are_preserved_without_blocking_known_fields(self) -> None:
        # field 100 (varint), field 2 string, field 101 fixed32
        unknown_key = (100 << 3) | 0
        payload = (
            b"\x08\x07"
            + encode_varint_for_test(unknown_key)
            + b"\x96\x01"
            + b"\x12\x04Lake"
            + encode_varint_for_test((101 << 3) | 5)
            + b"\x01\x02\x03\x04"
        )
        decoded = decode_ez(payload)
        self.assertEqual(decoded["s"], 7)
        self.assertEqual(decoded["m"], "Lake")
        self.assertEqual(len(decoded["_unknown_fields"]), 2)

    def test_rejects_truncation_and_known_wrong_wire_type(self) -> None:
        with self.assertRaisesRegex(EzdataError, "truncated"):
            decode_ez(b"\x12\x05abc")
        with self.assertRaisesRegex(EzdataError, "truncated"):
            decode_ez(b"\x0d\x00\x00")
        # A known field with another valid wire type is retained as unknown.
        decoded = decode_ez(b"\x10\x01")
        self.assertIn("_unknown_fields", decoded)

    def test_length_prefixed_frames(self) -> None:
        first = encode_ez({"s": 1, "m": "A"})
        second = encode_ez({"s": 2, "m": "B"})
        framed = (
            encode_varint_for_test(len(first))
            + first
            + encode_varint_for_test(len(second))
            + second
        )
        rows = decode_frames(framed, "varint")
        self.assertEqual([row["message"]["s"] for row in rows], [1, 2])
        self.assertEqual(rows[0]["size"], 1 + len(first))

    def test_world_to_radar_matches_recovered_control_flow(self) -> None:
        x, y, z, heading = world_to_radar("Other", (1234.0, -500.0, 250.0), 30.0)
        self.assertEqual((x, y, z, heading), (12.34, -5.0, 2.5, 30.0))
        x, y, z, heading = world_to_radar(
            "Lake_Main", (1234.0, -500.0, 250.0), 120.0
        )
        self.assertEqual((x, y, z, heading), (12.34, -5.0, 2.5, 30.0))
        x, y, z, heading = world_to_radar(
            "TVStation_Main", (1234.0, -500.0, 250.0), 30.0
        )
        self.assertEqual((x, y, z, heading), (12.34, -5.0, 2.5, 120.0))

        calibrated = RadarTransformConfig(
            calibration_enabled=True,
            x_scale=2.0,
            x_offset=10.0,
            y_scale=3.0,
            y_offset=-4.0,
        )
        self.assertEqual(
            world_to_radar(
                "Lake_Main", (1000.0, 2000.0, 300.0), 0.0, calibrated
            ),
            (50.0, 26.0, 3.0, -90.0),
        )
        self.assertEqual(
            world_to_radar(
                "Other", (1000.0, 2000.0, 300.0), 0.0, calibrated
            ),
            (30.0, 56.0, 3.0, 0.0),
        )
        bypass = RadarTransformConfig(bypass_scale=True)
        self.assertEqual(
            world_to_radar("Other", (10.0, 20.0, 300.0), 0.0, bypass),
            (10.0, 20.0, 3.0, 0.0),
        )


class PositionBitstreamTests(unittest.TestCase):
    def test_raw_position_and_rotation_fixture(self) -> None:
        data = encode_position_bits(
            position=(123.5, -45.25, 3.0),
            rotation=(10.0, 20.0, 90.0),
            raw_position=True,
        )
        decoded = decode_position_bits(data)
        self.assertTrue(decoded["has_position"])
        self.assertEqual(decoded["position"], [123.5, -45.25, 3.0])
        for actual, expected in zip(decoded["rotation"], (10.0, 20.0, 90.0)):
            self.assertAlmostEqual(actual, expected, places=2)
        self.assertAlmostEqual(decoded["heading"], 20.0, places=2)

    def test_quantized_position_triplet(self) -> None:
        data = encode_position_bits(
            position=(1.2, -0.8, 0.3),
            rotation=(0.0, 180.0, 0.0),
        )
        decoded = decode_position_bits(data)
        for actual, expected in zip(decoded["position"], (1.2, -0.8, 0.3)):
            self.assertAlmostEqual(actual, expected, places=6)
        self.assertAlmostEqual(decoded["heading"], 180.0, places=4)

    def test_bit_reader_is_lsb_first_and_reports_truncation(self) -> None:
        from replication_position import BitReader, BitstreamError

        reader = BitReader(bytes([0b10110010]))
        self.assertEqual(reader.read_bits(3), 0b010)
        self.assertEqual(reader.read_bits(5), 0b10110)
        with self.assertRaisesRegex(BitstreamError, "truncated"):
            reader.read_bits(1)

    def test_truncated_unsigned_roundtrip(self) -> None:
        for limit in (24, 32, 64):
            with self.subTest(limit=limit):
                for value in range(limit):
                    writer = BitWriter()
                    _write_truncated(writer, value, limit)
                    from replication_position import BitReader, _read_truncated

                    reader = BitReader(writer.to_bytes())
                    self.assertEqual(_read_truncated(reader, limit), value)


def encode_varint_for_test(value: int) -> bytes:
    output = bytearray()
    while value >= 0x80:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


if __name__ == "__main__":
    unittest.main()
