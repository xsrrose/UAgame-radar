from __future__ import annotations

import unittest
from types import SimpleNamespace

from replication_content import (
    Reassembler,
    read_content_blocks,
    read_exports,
    read_object_reference_rep_payload,
    read_spawn_prefix,
)
from replication_packets import PacketBitReader, ReplicationBunch, ReplicationPacket


class FixtureWriter:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def value(self, value: int, count: int) -> None:
        self.bits.extend((value >> index) & 1 for index in range(count))

    def packed(self, value: int) -> None:
        while True:
            part = value & 0x7F
            value >>= 7
            self.value((part << 1) | int(bool(value)), 8)
            if not value:
                break

    def string(self, text: str) -> None:
        encoded = text.encode("utf-8") + b"\0"
        self.value(len(encoded), 32)
        for byte in encoded:
            self.value(byte, 8)

    def serialize_int(self, value: int, maximum: int) -> None:
        current = 0
        mask = 1
        while current + mask < maximum:
            present = bool(value & mask)
            self.value(int(present), 1)
            if present:
                current |= mask
            mask <<= 1

    def payload(self, raw: bytes, bit_count: int | None = None) -> None:
        count = len(raw) * 8 if bit_count is None else bit_count
        for index in range(count):
            self.value((raw[index >> 3] >> (index & 7)) & 1, 1)

    def bytes(self) -> bytes:
        result = bytearray((len(self.bits) + 7) // 8)
        for index, bit in enumerate(self.bits):
            result[index >> 3] |= bit << (index & 7)
        return bytes(result)


class ExportAndContentTests(unittest.TestCase):
    def test_reads_nested_path_and_checksum(self) -> None:
        writer = FixtureWriter()
        writer.value(0, 1)
        writer.value(1, 32)
        writer.packed(12)
        writer.value(5, 8)
        writer.packed(3)
        writer.value(0, 8)
        writer.value(8, 8)
        writer.string("/Game/Test")
        writer.value(0x12345678, 32)
        roots, entries = read_exports(
            PacketBitReader(writer.bytes(), len(writer.bits))
        )
        self.assertEqual(roots, [12])
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[-1].outer, 3)
        self.assertEqual(entries[-1].path, "/Game/Test")
        self.assertEqual(entries[-1].checksum, 0x12345678)

    def test_client_subobject_has_no_creation_fields(self) -> None:
        writer = FixtureWriter()
        writer.value(0, 1)
        writer.value(0, 1)
        writer.packed(42)
        writer.packed(3)
        writer.value(5, 3)
        result = read_content_blocks(
            PacketBitReader(writer.bytes(), len(writer.bits)),
            direction="c2s",
        )
        self.assertEqual(result[0].object_guid, 42)
        self.assertEqual(result[0].payload_bits, 3)
        self.assertEqual(result[0].payload, b"\x05")
        self.assertIsNone(result[0].stably_named)
        self.assertIsNone(result[0].class_guid)

    def test_reads_actor_and_subobject_blocks(self) -> None:
        writer = FixtureWriter()
        writer.value(1, 1)
        writer.value(1, 1)
        writer.packed(16)
        writer.payload(bytes([20, 0]))
        writer.value(0, 1)
        writer.value(0, 1)
        writer.packed(24)
        writer.value(1, 1)
        writer.packed(3)
        writer.payload(bytes([5]), 3)
        blocks = read_content_blocks(
            PacketBitReader(writer.bytes(), len(writer.bits))
        )
        self.assertEqual(len(blocks), 2)
        self.assertTrue(blocks[0].is_actor)
        self.assertFalse(blocks[0].property_checksum_enabled)
        self.assertEqual(blocks[0].first_rep_handle, 5)
        self.assertEqual(blocks[0].payload_bits, 16)
        self.assertEqual(blocks[1].object_guid, 24)
        self.assertTrue(blocks[1].stably_named)
        self.assertEqual(blocks[1].payload_bits, 3)

    def test_dynamic_subobject_delete_has_no_payload(self) -> None:
        writer = FixtureWriter()
        writer.value(0, 1)
        writer.value(0, 1)
        writer.packed(42)
        writer.value(0, 1)
        writer.packed(0)
        block = read_content_blocks(
            PacketBitReader(writer.bytes(), len(writer.bits))
        )[0]
        self.assertTrue(block.deleted)
        self.assertEqual(block.payload_bits, 0)

    def test_captured_team_component_object_reference(self) -> None:
        result = read_object_reference_rep_payload(
            bytes.fromhex("0c12050000"), 33
        )
        self.assertFalse(result["propertyChecksumEnabled"])
        self.assertEqual(result["handle"], 3)
        self.assertEqual(result["objectGuid"], 196)
        self.assertEqual(result["terminator"], 0)
        self.assertEqual(result["consumedBits"], 33)


class SpawnAndReassemblyTests(unittest.TestCase):
    def test_parses_quantized_spawn_transform(self) -> None:
        writer = FixtureWriter()
        writer.packed(4)
        writer.packed(101)
        writer.packed(201)
        writer.value(1, 1)
        writer.value(1, 1)
        writer.serialize_int(1, 24)
        writer.value(5, 3)
        writer.value(6, 3)
        writer.value(7, 3)
        writer.value(1, 1)
        writer.value(0, 1)
        writer.value(1, 1)
        writer.value(90 * 65536 // 360, 16)
        writer.value(0, 1)
        writer.value(0, 1)
        writer.value(0, 1)
        result = read_spawn_prefix(
            PacketBitReader(writer.bytes(), len(writer.bits))
        )
        self.assertEqual(result.actor_guid, 4)
        self.assertEqual(result.archetype_guid, 101)
        self.assertEqual(result.level_guid, 201)
        for actual, expected in zip(result.location, (0.1, 0.2, 0.3)):
            self.assertAlmostEqual(actual, expected, places=6)
        self.assertAlmostEqual(result.rotation[1], 90.0, places=4)
        self.assertEqual(result.scale, (1.0, 1.0, 1.0))
        self.assertEqual(result.velocity, (0.0, 0.0, 0.0))
        self.assertEqual(result.end_bit, len(writer.bits))

    def test_parses_static_actor_without_transform(self) -> None:
        writer = FixtureWriter()
        writer.packed(3)
        result = read_spawn_prefix(
            PacketBitReader(writer.bytes(), len(writer.bits))
        )
        self.assertFalse(result.dynamic)
        self.assertIsNone(result.location)

    def _packet(self, sequence: int) -> ReplicationPacket:
        return ReplicationPacket(
            plaintext_bits=0,
            notify_packed=0,
            history_count=0,
            ack_sequence=0,
            packet_sequence=sequence,
            history_words=[],
            body_start_bit=64,
            inner_termination_bit=64,
            packet_info_gate=0,
            packet_info_code=None,
            packet_info_has_byte=0,
            packet_info_byte=None,
            packet_info_bits=0,
            bunches=[],
            consumed_bits=0,
            tiled=True,
        )

    def _bunch(
        self,
        *,
        initial: bool = False,
        final: bool = False,
        reliable: bool = False,
        reliable_sequence: int | None = None,
    ) -> ReplicationBunch:
        return ReplicationBunch(
            index=0,
            start_bit=0,
            end_bit=8,
            control=0,
            open=0,
            close=0,
            close_reason=None,
            replication_paused=0,
            reliable=int(reliable),
            channel=2,
            channel_raw=[],
            has_exports=0,
            has_must_map=0,
            partial=1,
            partial_initial=int(initial),
            partial_final=int(final),
            reliable_sequence=reliable_sequence,
            channel_name=None,
            payload_bits=8,
            payload_start_bit=0,
            payload=b"\xab",
        )

    def test_unreliable_partial_chain_across_packet_wrap(self) -> None:
        assembler = Reassembler()
        self.assertIsNone(
            assembler.feed(
                self._packet(16383), "s2c", 0, self._bunch(initial=True)
            )
        )
        result = assembler.feed(
            self._packet(0), "s2c", 0, self._bunch(final=True)
        )
        self.assertIsNotNone(result)
        self.assertEqual(result.bits, 16)
        self.assertEqual(result.value, b"\xab\xab")

    def test_partial_gap_and_reliability_mismatch_clear_chain(self) -> None:
        assembler = Reassembler()
        assembler.feed(self._packet(10), "s2c", 0, self._bunch(initial=True))
        self.assertIsNone(
            assembler.feed(self._packet(12), "s2c", 0, self._bunch(final=True))
        )
        self.assertEqual(assembler.stats["sequence_gap"], 1)

        assembler.feed(self._packet(10), "s2c", 0, self._bunch(initial=True))
        self.assertIsNone(
            assembler.feed(
                self._packet(11),
                "s2c",
                0,
                self._bunch(
                    final=True,
                    reliable=True,
                    reliable_sequence=1,
                ),
            )
        )
        self.assertEqual(assembler.stats["reliability_mismatch"], 1)

    def test_reliable_uses_bunch_sequence(self) -> None:
        assembler = Reassembler()
        assembler.feed(
            self._packet(1),
            "s2c",
            0,
            self._bunch(
                initial=True,
                reliable=True,
                reliable_sequence=1023,
            ),
        )
        result = assembler.feed(
            self._packet(50),
            "s2c",
            0,
            self._bunch(
                final=True,
                reliable=True,
                reliable_sequence=0,
            ),
        )
        self.assertIsNotNone(result)


if __name__ == "__main__":
    unittest.main()
