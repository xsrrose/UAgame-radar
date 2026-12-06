import unittest

from uagame_udp_probe import probe_packet


class BitWriter:
    def __init__(self):
        self.bits = []

    def bit(self, value):
        self.bits.append(value & 1)

    def value(self, value, count):
        for index in range(count):
            self.bit(value >> index)

    def packed_lsb(self, value):
        while True:
            encoded = ((value & 0x7F) << 1) | int(value >= 0x80)
            self.value(encoded, 8)
            value >>= 7
            if not value:
                return

    def serialize_int(self, value, maximum):
        current = 0
        mask = 1
        while current + mask < maximum:
            present = bool(value & mask)
            self.bit(present)
            if present:
                current |= mask
            mask <<= 1

    def bytes(self):
        out = bytearray((len(self.bits) + 7) // 8)
        for index, value in enumerate(self.bits):
            out[index // 8] |= value << (index & 7)
        return bytes(out)


class UAGameProbeTests(unittest.TestCase):
    def test_captured_extended_headers_in_both_directions(self):
        fixtures = [
            ("s2c", 85, "e0076ecc0f000000a74f11", 20, 0),
            ("c2s", 171, "a031fb811f000000834c00f8f15f00051080841e0004", 12, 1),
        ]
        for direction, bits, payload, header_bits, bunch_count in fixtures:
            with self.subTest(direction=direction):
                result = probe_packet({"packet_index": 1, "direction": direction,
                                       "plaintext_bits": bits, "plaintext_hex": payload})
                self.assertTrue(result.tiled, result.error)
                self.assertEqual(result.packet_info_bits, header_bits)
                self.assertEqual(len(result.bunches), bunch_count)
                if direction == "c2s":
                    self.assertEqual(result.bunches[0].payload_hex, "0420a10700")

    def test_tiles_notify_packet_info_and_standard_bunch(self):
        writer = BitWriter()
        packed = (6058 << 4) | (7740 << 18)
        writer.value(packed, 32)
        writer.value(0, 32)
        writer.bit(1)  # extended PacketInfo is present
        writer.value(7, 8)  # server frame time
        writer.value(23, 8)  # remote rate
        writer.value(0, 3)  # remaining extended PacketInfo bits
        writer.bit(0)  # control
        writer.bit(0)  # replication paused
        writer.bit(0)  # unreliable
        writer.packed_lsb(123)
        writer.bit(0)  # exports
        writer.bit(0)  # must map
        writer.bit(0)  # partial
        payload = 0x155
        writer.serialize_int(10, 1024 * 8)
        writer.value(payload, 10)
        writer.bit(1)  # inner termination
        row = {
            "packet_index": 1,
            "direction": "s2c",
            "plaintext_bits": len(writer.bits),
            "plaintext_hex": writer.bytes().hex(),
        }
        result = probe_packet(row)
        self.assertTrue(result.tiled, result.error)
        self.assertEqual(result.packet_info_bits, 20)
        self.assertEqual(result.frame_time_byte, 7)
        self.assertEqual(result.remote_rate_byte, 23)
        self.assertEqual(len(result.bunches), 1)
        self.assertEqual(result.bunches[0].channel, 123)
        self.assertEqual(result.bunches[0].payload_bits, 10)

    def test_tiles_ack_only_packet(self):
        writer = BitWriter()
        writer.value((1 << 18), 32)
        writer.value(0, 32)
        writer.bit(0)
        writer.bit(1)
        row = {
            "packet_index": 2,
            "direction": "c2s",
            "plaintext_bits": len(writer.bits),
            "plaintext_hex": writer.bytes().hex(),
        }
        result = probe_packet(row)
        self.assertTrue(result.tiled, result.error)
        self.assertEqual(result.bunches, [])


if __name__ == "__main__":
    unittest.main()
