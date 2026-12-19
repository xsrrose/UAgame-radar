from __future__ import annotations

import unittest

from repl_parser import (
    _write_truncated,
    encode_packed_rep_movement_fixture,
    encode_root_stream_fixture,
    write_varint_bits,
)
from replication_layout import LayoutSchemaRegistry
from replication_packets import decode_packet
from replication_pipeline import ReplicationPipeline
from replication_position import BitReader
from state_projection import StateEvent


class FixtureWriter:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def value(self, value: int, count: int) -> None:
        self.bits.extend((value >> index) & 1 for index in range(count))

    def write_bits(self, value: int, count: int) -> None:
        self.value(value, count)

    def bit(self, value: int) -> None:
        self.value(value, 1)

    def packed(self, value: int) -> None:
        while True:
            part = value & 0x7F
            value >>= 7
            self.value((part << 1) | int(bool(value)), 8)
            if not value:
                break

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

    def serialize_int(self, value: int, maximum: int) -> None:
        current = 0
        mask = 1
        while current + mask < maximum:
            present = bool(value & mask)
            self.value(int(present), 1)
            if present:
                current |= mask
            mask <<= 1

    def string(self, text: str) -> None:
        raw = text.encode("utf-8") + b"\0"
        self.value(len(raw), 32)
        for byte in raw:
            self.value(byte, 8)

    def bytes(self) -> bytes:
        output = bytearray((len(self.bits) + 7) // 8)
        for index, bit in enumerate(self.bits):
            output[index >> 3] |= bit << (index & 7)
        return bytes(output)


class ReplicationPipelineTests(unittest.TestCase):
    CHARACTER_PATH = (
        "/Game/InBattle/Blueprints/AI/AICharacter/BP_UamAICharacter"
    )

    def _open_character_packet(
        self, *, content_bits: list[int] | None = None
    ) -> bytes:
        payload = FixtureWriter()
        # Export layout 0 with archetype GUID 2 carrying an inline class path.
        payload.value(0, 1)
        payload.value(1, 32)
        payload.packed(2)
        payload.value(5, 8)  # outer + inline path + checksum
        payload.packed(3)
        payload.value(0, 8)
        payload.value(8, 8)
        payload.string(
            "/Game/InBattle/Blueprints/AI/AICharacter/BP_UamAICharacter"
        )
        payload.value(0x11223344, 32)

        # Dynamic actor spawn on the same bunch.
        payload.packed(4)
        payload.packed(2)
        payload.packed(0)
        payload.value(1, 1)
        payload.value(1, 1)
        payload.serialize_int(1, 24)
        payload.value(5, 3)
        payload.value(6, 3)
        payload.value(7, 3)
        payload.value(1, 1)
        payload.value(0, 1)
        payload.value(1, 1)
        payload.value(90 * 65536 // 360, 16)
        payload.value(0, 1)
        payload.value(0, 1)
        payload.value(0, 1)
        if content_bits is not None:
            payload.value(1, 1)  # actor has RepLayout
            payload.value(1, 1)  # actor block
            payload.packed(len(content_bits))
            payload.bits.extend(content_bits)

        packet = FixtureWriter()
        packed = (10 << 4) | (20 << 18)
        packet.value(packed, 32)
        packet.value(0, 32)
        packet.bit(0)  # packet info gate
        packet.bit(1)  # control
        packet.bit(1)  # open
        packet.bit(0)  # close
        packet.bit(0)  # replication paused
        packet.bit(0)  # unreliable
        packet.packed(1)
        packet.bit(1)  # has exports
        packet.bit(0)  # must map
        packet.bit(0)  # partial
        packet.bit(1)  # hardcoded channel name
        packet.packed(1)
        packet.serialize_int(len(payload.bits), 1024 * 8)
        packet.bits.extend(payload.bits)
        packet.bit(1)  # inner termination
        return packet.bytes()

    def _schema_registry(self) -> LayoutSchemaRegistry:
        return LayoutSchemaRegistry.from_document(
            {
                "format": 1,
                "schemas": [
                    {
                        "class_name": "FixtureCharacter",
                        "class_path": self.CHARACTER_PATH,
                        "fields": [
                            {
                                "handle": 1,
                                "name": "bHidden",
                                "kind": "BoolProperty",
                            },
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
        )

    def _content_layout_bits(self) -> list[int]:
        content = FixtureWriter()
        content.value(0, 1)  # property checksums disabled
        content.packed(1)
        content.value(1, 1)
        content.packed(2)
        content.value(75, 32)
        content.packed(3)
        content.value(0, 2)  # movement flags
        content.packed_vector((1.2, 3.4, 5.6), maximum=30, scale=100.0)
        for angle in (10.0, 45.0, 30.0):
            content.value(1, 1)
            content.value(round(angle * 256.0 / 360.0), 8)
        content.packed_vector((0.0, 0.0, 0.0), maximum=24, scale=100.0)
        content.packed(4)
        content.string("Alice")
        content.packed(0)
        return content.bits

    def test_open_export_spawn_becomes_character_state(self) -> None:
        raw = self._open_character_packet()
        packet = decode_packet(raw, bit_length=len(raw) * 8, direction="s2c")
        self.assertTrue(packet.tiled)
        pipeline = ReplicationPipeline()
        pipeline.ingest_packet(packet, direction="s2c", timestamp_ms=1234)
        self.assertEqual(pipeline.diagnostics.spawns, 1)
        self.assertEqual(pipeline.diagnostics.spawns_with_transform, 1)
        entity = pipeline.state.entities[4]
        self.assertEqual(entity.kind.value, "character")
        self.assertEqual(
            entity.class_path,
            "/Game/InBattle/Blueprints/AI/AICharacter/BP_UamAICharacter",
        )
        self.assertEqual(entity.position, (0.1, 0.2, 0.3))
        self.assertAlmostEqual(entity.heading, 90.0, places=4)
        result = pipeline.build_ezdata("Lake_Main")
        self.assertEqual(result.ezdata["em"][0]["ai"], True)
        self.assertEqual(result.ezdata["em"][0]["x"], 0.001)

    def test_unresolved_content_remains_explicit_diagnostic(self) -> None:
        pipeline = ReplicationPipeline()
        payload = FixtureWriter()
        payload.value(1, 1)  # RepLayout
        payload.value(1, 1)  # actor
        payload.packed(8)
        payload.value(0b101, 3)
        packet = FixtureWriter()
        packet.value(0, 32)
        packet.value(0, 32)
        packet.value(0, 1)
        packet.value(0, 1)  # control
        packet.value(0, 1)  # paused
        packet.value(0, 1)  # unreliable
        packet.packed(2)
        packet.value(0, 1)
        packet.value(0, 1)
        packet.value(0, 1)
        packet.serialize_int(len(payload.bits), 1024 * 8)
        packet.bits.extend(payload.bits)
        packet.value(1, 1)
        raw = packet.bytes()
        parsed = decode_packet(raw, bit_length=len(raw) * 8, direction="s2c")
        pipeline.ingest_packet(parsed)
        self.assertTrue(pipeline.diagnostics.errors)
        self.assertEqual(
            pipeline.diagnostics.errors[0]["error"],
            "content bunch has no open-channel binding",
        )

    def test_content_schema_projects_actor_state(self) -> None:
        raw = self._open_character_packet(
            content_bits=self._content_layout_bits()
        )
        packet = decode_packet(
            raw, bit_length=len(raw) * 8, direction="s2c"
        )
        pipeline = ReplicationPipeline(schemas=self._schema_registry())
        pipeline.ingest_packet(packet, direction="s2c", timestamp_ms=1234)
        self.assertEqual(pipeline.diagnostics.rep_layout_blocks, 1)
        self.assertEqual(pipeline.diagnostics.decoded_rep_layout_blocks, 1)
        self.assertEqual(pipeline.diagnostics.layout_fields, 4)
        self.assertEqual(pipeline.diagnostics.raw_rep_layout_blocks, 0)
        entity = pipeline.state.entities[4]
        self.assertEqual(entity.health, 75.0)
        self.assertEqual(entity.name, "Alice")
        for actual, expected in zip(
            entity.position or (), (1.2, 3.4, 5.6)
        ):
            self.assertAlmostEqual(actual, expected, places=5)
        self.assertAlmostEqual(entity.heading or 0.0, 45.0, places=5)
        result = pipeline.build_ezdata("Lake_Main", local_entity_id=4)
        self.assertEqual(result.ezdata["loc"]["n"], "Alice")
        self.assertEqual(result.ezdata["loc"]["h"], 75)

    def test_unmatched_content_schema_stays_raw_and_is_not_guessed(self) -> None:
        raw = self._open_character_packet(content_bits=[0])
        packet = decode_packet(
            raw, bit_length=len(raw) * 8, direction="s2c"
        )
        pipeline = ReplicationPipeline(schemas=self._schema_registry())
        # Resolve only an unrelated exact path by mutating the declared path.
        schema = pipeline.schemas.by_path.pop(self.CHARACTER_PATH)  # type: ignore[union-attr]
        pipeline.schemas.by_path["/Game/Other/Character"] = schema  # type: ignore[union-attr]
        pipeline.ingest_packet(packet, direction="s2c", timestamp_ms=1234)
        self.assertEqual(pipeline.diagnostics.rep_layout_blocks, 1)
        self.assertEqual(pipeline.diagnostics.decoded_rep_layout_blocks, 0)
        self.assertEqual(pipeline.diagnostics.raw_rep_layout_blocks, 1)
        self.assertIsNone(pipeline.state.entities[4].name)

    def test_tagged_root_movement_reaches_ezdata(self) -> None:
        movement, movement_bits = encode_packed_rep_movement_fixture(
            (10.0, 20.0, 30.0), (0.0, 90.0, 0.0)
        )
        property_writer = FixtureWriter()
        _write_truncated(property_writer, 0x52, 0x67)
        write_varint_bits(property_writer, movement_bits)
        movement_reader = BitReader(movement, 0, movement_bits)
        for _ in range(movement_bits):
            property_writer.bit(movement_reader.read_bits(1))
        value = property_writer.bytes()
        stream = encode_root_stream_fixture(
            tag_a=0,
            tag_b=1,
            path_text=None,
            value=value,
            value_bit_length=len(property_writer.bits),
        )
        stream_bits = len(stream) * 8
        # Trim the fixture's unused high padding bits through a bit writer.
        # encode_root_stream_fixture pads the final byte; parse_root_stream
        # treats a zero tail as padding, so whole-byte bounds are exact enough
        # for this record.
        pipeline = ReplicationPipeline()
        pipeline.state.apply(
            StateEvent(
                kind="spawn",
                entity_id=8,
                object_path=self.CHARACTER_PATH,
                class_path=self.CHARACTER_PATH,
            )
        )
        records = pipeline.ingest_tagged_stream(
            stream,
            actor_id=8,
            class_path=self.CHARACTER_PATH,
            bit_length=stream_bits,
            timestamp_ms=55,
        )
        self.assertEqual(len(records), 1)
        self.assertIsNotNone(records[0].movement)
        self.assertEqual(pipeline.diagnostics.tagged_records, 1)
        self.assertEqual(pipeline.diagnostics.movement_records, 1)
        entity = pipeline.state.entities[8]
        for actual, expected in zip(
            entity.position or (), (10.0, 20.0, 30.0)
        ):
            self.assertAlmostEqual(actual, expected, places=5)
        result = pipeline.build_ezdata("Lake_Main", local_entity_id=8)
        self.assertEqual(result.ezdata["loc"]["id"], 8)


if __name__ == "__main__":
    unittest.main()
