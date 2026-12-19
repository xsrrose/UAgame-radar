from __future__ import annotations

import unittest

from repl_parser import (
    PathResolver,
    ReplicationError,
    _write_truncated,
    decode_packed_rep_movement,
    decode_property_value,
    encode_packed_rep_movement_fixture,
    encode_root_stream_fixture,
    encode_tagged_path_path,
    parse_root_stream,
    read_bits_bytes,
    read_inline_string,
    read_varint_bits,
    write_varint_bits,
)
from replication_position import BitReader, BitWriter


class LowLevelReplicationTests(unittest.TestCase):
    def test_replication_varint_round_trip(self) -> None:
        for value in (0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0xFFFFFFFF):
            with self.subTest(value=value):
                writer = BitWriter()
                write_varint_bits(writer, value)
                self.assertEqual(read_varint_bits(BitReader(writer.to_bytes())), value)

    def test_replication_varint_rejects_sixth_group(self) -> None:
        writer = BitWriter()
        for _ in range(5):
            writer.write_bits(0xFF, 8)
        with self.assertRaisesRegex(ReplicationError, "exceeds 32"):
            read_varint_bits(BitReader(writer.to_bytes()))

    def test_bit_payload_reader_keeps_partial_byte_low_bits(self) -> None:
        writer = BitWriter()
        writer.write_bits(0b101, 3)
        writer.write_bits(0b1101, 4)
        reader = BitReader(writer.to_bytes(), 0, 7)
        self.assertEqual(read_bits_bytes(reader, 7), bytes([0b01101101]))

    def test_inline_narrow_and_wide_strings(self) -> None:
        for text, wide in (("BP_Player", False), ("本地玩家", True)):
            writer = BitWriter()
            if wide:
                encoded = text.encode("utf-16le")
                count = len(encoded) // 2
                writer.write_bits((-count) & 0xFFFFFFFF, 32)
            else:
                encoded = text.encode("utf-8")
                writer.write_bits(len(encoded), 32)
            writer.write_bytes(encoded)
            self.assertEqual(read_inline_string(BitReader(writer.to_bytes())), text)

    def test_inline_string_rejects_excessive_length(self) -> None:
        writer = BitWriter()
        writer.write_bits(0x10000, 32)
        with self.assertRaisesRegex(ReplicationError, "too long"):
            read_inline_string(BitReader(writer.to_bytes()))

    def test_inline_path_expression_registers_sequential_id(self) -> None:
        data = encode_tagged_path_path("/Game/Test/BP_UamCharacter")
        resolver = PathResolver()
        parsed = resolver.parse_path(BitReader(data))
        self.assertEqual(parsed.text, "/Game/Test/BP_UamCharacter")
        self.assertFalse(parsed.opaque)
        self.assertEqual(resolver.lookup(parsed.id), parsed.text)
        self.assertEqual(resolver.next_id, 2)

    def test_path_resolver_can_append_registered_segment(self) -> None:
        resolver = PathResolver()
        prefix = resolver.parse_path(BitReader(encode_tagged_path_path("/Game/Test")))
        self.assertEqual(prefix.text, "/Game/Test")
        self.assertEqual(resolver.next_id, 2)


class MovementAndRootStreamTests(unittest.TestCase):
    def test_packed_movement_uses_property_record_scale(self) -> None:
        payload, bits = encode_packed_rep_movement_fixture(
            (12.34, -5.67, 1.23), (10.0, 20.0, 90.0)
        )
        decoded = decode_packed_rep_movement(payload, bits)
        for actual, expected in zip(decoded.position, (12.34, -5.67, 1.23)):
            self.assertAlmostEqual(actual, expected, places=6)
        self.assertAlmostEqual(decoded.rotation[0], 9.84375, places=6)
        self.assertAlmostEqual(decoded.heading, 19.6875, places=6)
        self.assertTrue(decoded.valid_for_application)

    def test_packed_movement_honors_rotation_presence_bits(self) -> None:
        payload, bits = encode_packed_rep_movement_fixture(
            (1.0, 2.0, 3.0),
            (0.0, 0.0, 0.0),
            rotation_present=(False, False, False),
        )
        decoded = decode_packed_rep_movement(payload, bits)
        self.assertEqual(decoded.rotation, (0.0, 0.0, 0.0))
        self.assertTrue(decoded.valid_for_application)
        self.assertLess(decoded.bits_consumed, 80)

    def test_packed_movement_rep_physics_flag_consumes_extra_vector(self) -> None:
        payload, bits = encode_packed_rep_movement_fixture(
            (1.0, 2.0, 3.0),
            (4.0, 5.0, 6.0),
            flags=2,
        )
        decoded = decode_packed_rep_movement(payload, bits)
        self.assertTrue(decoded.valid_for_application)
        self.assertEqual(decoded.flags, 2)
        self.assertEqual(len(decoded.extra_vectors), 2)

    def test_packed_movement_rejects_short_payload(self) -> None:
        with self.assertRaisesRegex(ReplicationError, "too short"):
            decode_packed_rep_movement(b"\0" * 8, 64)

    def _movement_property(self) -> tuple[bytes, int]:
        movement, movement_bits = encode_packed_rep_movement_fixture(
            (123.45, -67.89, 5.5), (0.0, 0.0, 45.0)
        )
        writer = BitWriter()
        _write_truncated(writer, 0x52, 0x67)
        write_varint_bits(writer, movement_bits)
        reader = BitReader(movement, 0, movement_bits)
        while reader.remaining:
            writer.write_bits(reader.read_bits(1), 1)
        return writer.to_bytes(), len(writer.bits)

    def test_root_stream_decodes_character_movement_record(self) -> None:
        value, value_bits = self._movement_property()
        stream = encode_root_stream_fixture(
            tag_a=0,
            tag_b=1,
            path_text=None,
            value=value,
            value_bit_length=value_bits,
        )
        records = parse_root_stream(
            stream,
            class_path="/Game/InBattle/Blueprints/AI/AICharacter/BP_UamAICharacter",
        )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].semantic_kind, "movement")
        self.assertIsNotNone(records[0].movement)
        self.assertAlmostEqual(records[0].movement.position[0], 123.45, places=5)

    def test_root_stream_decodes_inline_semantic_path(self) -> None:
        stream = encode_root_stream_fixture(
            tag_a=1,
            tag_b=0,
            path_text="/Game/Blueprints/CharacterDeath",
            value=b"\0",
            value_bit_length=1,
        )
        records = parse_root_stream(stream)
        self.assertEqual(records[0].path_a_text, "/Game/Blueprints/CharacterDeath")
        self.assertEqual(records[0].semantic_kind, "character_death")
        self.assertEqual(records[0].handler, "class_specialized")
        self.assertIsNone(records[0].value)
        self.assertEqual(records[0].value_raw_hex, "00")

    def test_movement_branch_requires_character_class_and_keeps_raw(self) -> None:
        value, value_bits = self._movement_property()
        stream = encode_root_stream_fixture(
            tag_a=0,
            tag_b=1,
            path_text=None,
            value=value,
            value_bit_length=value_bits,
        )
        unresolved = parse_root_stream(stream, class_path="/Game/Inventory/Item")
        self.assertEqual(
            unresolved[0].handler, "ignored_without_character_class"
        )
        self.assertIsNone(unresolved[0].value)
        self.assertEqual(unresolved[0].value_bit_length, value_bits)
        character = parse_root_stream(stream, class_path="/Game/Character/BP_AICharacter")
        self.assertEqual(character[0].handler, "character_movement_property")
        self.assertIsNotNone(character[0].movement)
        state = parse_root_stream(
            stream, class_path="/Game/Class/SGPlayerState"
        )
        self.assertEqual(
            state[0].handler, "ignored_without_character_class"
        )
        self.assertIsNone(state[0].movement)

    def test_state_branch_is_not_misread_as_property_envelope(self) -> None:
        stream = encode_root_stream_fixture(
            tag_a=1,
            tag_b=1,
            path_text=None,
            value=b"\xff",
            value_bit_length=8,
        )
        record = parse_root_stream(stream, class_path="/Game/Character/BP_AICharacter")[0]
        self.assertEqual(record.branch, "11")
        self.assertEqual(record.handler, "class_state")
        self.assertEqual(record.semantic_kind, "character")
        self.assertIsNone(record.value)
        self.assertEqual(record.value_raw_hex, "ff")

    def test_path_link_branch_preserves_payload_without_interpreting_it(self) -> None:
        stream = encode_root_stream_fixture(
            tag_a=0,
            tag_b=0,
            path_text="/Game/Character/BP_AICharacter",
            value=b"\xab\xcd",
            value_bit_length=16,
        )
        record = parse_root_stream(stream)[0]
        self.assertEqual(record.branch, "00")
        self.assertEqual(record.handler, "path_link")
        self.assertEqual(record.value_raw_hex, "abcd")
        self.assertIsNone(record.value)

    def test_path_link_alias_resolves_for_later_references(self) -> None:
        writer = BitWriter()
        writer.write_bits(0, 1)
        writer.write_bits(0, 1)
        first = encode_tagged_path_path("/Game/Raw/ShortName")
        second = encode_tagged_path_path("/Game/Class/FullPath")
        first_reader = BitReader(first)
        while first_reader.remaining:
            writer.write_bits(first_reader.read_bits(1), 1)
        writer.write_bits(0, 1)
        second_reader = BitReader(second)
        while second_reader.remaining:
            writer.write_bits(second_reader.read_bits(1), 1)
        write_varint_bits(writer, 8)
        writer.write_bits(0xAB, 8)
        resolver = PathResolver()
        record = parse_root_stream(
            writer.to_bytes(),
            bit_length=len(writer.bits),
            resolver=resolver,
        )[0]
        self.assertTrue(record.path_link_defined)
        self.assertEqual(
            resolver.lookup(record.path_a.id),
            "/Game/Class/FullPath",
        )

    def test_unknown_property_keeps_exact_value(self) -> None:
        writer = BitWriter()
        _write_truncated(writer, 7, 0x67)
        write_varint_bits(writer, 3)
        writer.write_bits(0b101, 3)
        value = writer.to_bytes()
        decoded = decode_property_value(value, len(writer.bits))
        self.assertEqual(decoded.raw_hex, value.hex())
        self.assertEqual(decoded.bit_length, len(writer.bits))
        self.assertEqual(decoded.fields[0]["handle"], 7)
        self.assertEqual(decoded.fields[0]["nested_bit_length"], 3)

    def test_truncated_root_record_raises(self) -> None:
        stream = encode_root_stream_fixture(
            tag_a=0,
            tag_b=1,
            path_text=None,
            value=b"\x01",
            value_bit_length=8,
        )
        with self.assertRaises((ReplicationError, ValueError)):
            parse_root_stream(stream[:-1], bit_length=len(stream) * 8 - 8)

    def test_trailing_zero_padding_is_not_a_record(self) -> None:
        value, value_bits = self._movement_property()
        base = encode_root_stream_fixture(
            tag_a=0,
            tag_b=1,
            path_text=None,
            value=value,
            value_bit_length=value_bits,
        )
        padded = base + b"\0"
        records = parse_root_stream(
            padded,
            bit_length=(len(base) * 8) + 5,
            class_path="/Game/Character",
        )
        self.assertEqual(len(records), 1)


if __name__ == "__main__":
    unittest.main()
