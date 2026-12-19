from __future__ import annotations

import unittest

from replication_packets import (
    PacketBitReader,
    PacketBitstreamError,
    decode_packet,
    highest_set_bit,
)


class FixtureWriter:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def bit(self, value: int) -> None:
        self.bits.append(value & 1)

    def value(self, value: int, count: int) -> None:
        for index in range(count):
            self.bit(value >> index)

    def packed_lsb(self, value: int) -> None:
        while True:
            more = int(value >= 0x80)
            encoded = ((value & 0x7F) << 1) | more
            self.value(encoded, 8)
            value >>= 7
            if not value:
                return

    def serialize_int(self, value: int, maximum: int) -> None:
        current = 0
        mask = 1
        while current + mask < maximum:
            present = bool(value & mask)
            self.bit(present)
            if present:
                current |= mask
            mask <<= 1

    def bytes(self) -> bytes:
        output = bytearray((len(self.bits) + 7) // 8)
        for index, bit in enumerate(self.bits):
            output[index >> 3] |= bit << (index & 7)
        return bytes(output)


class ReplicationPacketTests(unittest.TestCase):
    def test_upstream_captured_s2c_extended_header(self) -> None:
        data = bytes.fromhex("e0076ecc0f000000a74f11")
        packet = decode_packet(data, bit_length=85, direction="s2c")
        self.assertTrue(packet.tiled)
        self.assertEqual(packet.packet_info_bits, 20)
        self.assertEqual(packet.bunches, [])

    def test_upstream_captured_c2s_bunch_and_payload(self) -> None:
        data = bytes.fromhex("a031fb811f000000834c00f8f15f00051080841e0004")
        packet = decode_packet(data, bit_length=171, direction="c2s")
        self.assertTrue(packet.tiled)
        self.assertEqual(packet.packet_info_bits, 12)
        self.assertEqual(len(packet.bunches), 1)
        self.assertEqual(packet.bunches[0].payload.hex(), "0420a10700")

    def test_tiles_notify_info_and_standard_bunch(self) -> None:
        writer = FixtureWriter()
        packed = (6058 << 4) | (7740 << 18)
        writer.value(packed, 32)
        writer.value(0, 32)
        writer.bit(1)
        writer.serialize_int(7, 1024)
        writer.bit(1)
        writer.value(23, 8)
        writer.bit(0)  # control
        writer.bit(0)  # replication paused
        writer.bit(0)  # unreliable
        writer.packed_lsb(123)
        writer.bit(0)  # exports
        writer.bit(0)  # must map
        writer.bit(0)  # partial
        payload_value = 0x155
        writer.serialize_int(10, 1024 * 8)
        writer.value(payload_value, 10)
        writer.bit(1)  # inner termination
        packet = decode_packet(
            writer.bytes(),
            bit_length=len(writer.bits),
            direction="s2c",
        )
        self.assertTrue(packet.tiled)
        self.assertEqual(packet.packet_info_bits, 20)
        self.assertEqual(packet.packet_info_code, 7)
        self.assertEqual(packet.packet_info_byte, 23)
        self.assertEqual(len(packet.bunches), 1)
        self.assertEqual(packet.bunches[0].channel, 123)
        self.assertEqual(packet.bunches[0].payload_bits, 10)
        self.assertEqual(packet.bunches[0].payload, b"\x55\x01")

    def test_tiles_ack_only_packet(self) -> None:
        writer = FixtureWriter()
        writer.value(1 << 18, 32)
        writer.value(0, 32)
        writer.bit(0)
        writer.bit(1)
        packet = decode_packet(
            writer.bytes(),
            bit_length=len(writer.bits),
            direction="c2s",
        )
        self.assertTrue(packet.tiled)
        self.assertEqual(packet.bunches, [])

    def test_reliable_open_bunch_reads_name_and_sequence(self) -> None:
        writer = FixtureWriter()
        writer.value(0, 32)
        writer.value(0, 32)
        writer.bit(0)  # info
        writer.bit(1)  # control
        writer.bit(1)  # open
        writer.bit(0)  # close
        writer.bit(0)  # paused
        writer.bit(1)  # reliable
        writer.packed_lsb(1)
        writer.bit(0)
        writer.bit(0)
        writer.bit(0)
        writer.serialize_int(42, 1024)
        name = b"Channel\0"
        writer.bit(0)  # dynamic FName rather than a hardcoded name index
        writer.value(len(name), 32)
        for byte in name:
            writer.value(byte, 8)
        writer.value(0, 32)
        writer.serialize_int(3, 1024 * 8)
        writer.value(0b101, 3)
        writer.bit(1)
        packet = decode_packet(
            writer.bytes(),
            bit_length=len(writer.bits),
            direction="c2s",
        )
        bunch = packet.bunches[0]
        self.assertTrue(packet.tiled)
        self.assertEqual(bunch.open, 1)
        self.assertEqual(bunch.reliable, 1)
        self.assertEqual(bunch.reliable_sequence, 42)
        self.assertEqual(bunch.channel_name.text, "Channel")
        self.assertEqual(bunch.payload_bits, 3)

    def test_missing_termination_and_bad_channel_fail(self) -> None:
        with self.assertRaisesRegex(PacketBitstreamError, "termination"):
            highest_set_bit(b"\0\0", 16)
        writer = FixtureWriter()
        writer.value(0, 32)
        writer.value(0, 32)
        writer.bit(0)
        writer.bit(0)
        writer.bit(0)
        writer.bit(0)
        writer.packed_lsb(32767)
        writer.bit(0)
        writer.bit(0)
        writer.bit(0)
        writer.serialize_int(0, 1024 * 8)
        writer.bit(1)
        with self.assertRaisesRegex(PacketBitstreamError, "MaxChannelSize"):
            decode_packet(
                writer.bytes(),
                bit_length=len(writer.bits),
                direction="c2s",
            )

    def test_bit_reader_reports_truncation(self) -> None:
        reader = PacketBitReader(b"\x01")
        self.assertEqual(reader.bits(1), 1)
        with self.assertRaisesRegex(PacketBitstreamError, "remaining"):
            reader.bits(8)


if __name__ == "__main__":
    unittest.main()
