import unittest
from types import SimpleNamespace

from uagame_actor_probe import Reassembler, spawn_prefix
from uagame_udp_probe import Bunch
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

    def serialize_int(self, value, maximum):
        current = 0
        mask = 1
        while current + mask < maximum:
            present = bool(value & mask)
            self.value(int(present), 1)
            if present:
                current |= mask
            mask <<= 1

    def bytes(self):
        result = bytearray((len(self.bits) + 7) // 8)
        for i, bit in enumerate(self.bits):
            result[i // 8] |= bit << (i & 7)
        return bytes(result)


class SpawnPrefixTests(unittest.TestCase):
    def test_parses_quantized_spawn_transform(self):
        writer = BitWriter()
        writer.packed(4)  # dynamic actor
        writer.packed(101)
        writer.packed(201)
        writer.value(1, 1)  # location present
        writer.value(1, 1)  # quantized
        writer.serialize_int(1, 24)  # three bits per component
        writer.value(5, 3)  # bias 4 => 0.1
        writer.value(6, 3)
        writer.value(7, 3)
        writer.value(1, 1)  # rotation present
        writer.value(0, 1)
        writer.value(1, 1)
        writer.value(90 * 65536 // 360, 16)
        writer.value(0, 1)
        writer.value(0, 1)  # default scale
        writer.value(0, 1)  # default velocity

        result = spawn_prefix(BitReader(writer.bytes(), len(writer.bits)))
        self.assertEqual(result["actor_guid"], 4)
        self.assertEqual(result["archetype_guid"], 101)
        self.assertEqual(result["level_guid"], 201)
        self.assertEqual(result["location"], [0.1, 0.2, 0.3])
        self.assertAlmostEqual(result["rotation"][1], 90)
        self.assertEqual(result["scale"], [1, 1, 1])
        self.assertEqual(result["velocity"], [0, 0, 0])
        self.assertEqual(result["end_bit"], len(writer.bits))

    def test_parses_static_actor_without_spawn_transform(self):
        writer = BitWriter()
        writer.packed(3)
        result = spawn_prefix(BitReader(writer.bytes(), len(writer.bits)))
        self.assertEqual(result["actor_guid"], 3)
        self.assertFalse(result["dynamic"])
        self.assertNotIn("location", result)


class ReassemblerTests(unittest.TestCase):
    def feed(self, assembler, seq, *, initial=False, final=False, reliable=False, rseq=None):
        packet = SimpleNamespace(direction="s2c", packet_index=seq + 1,
                                 packet_sequence=seq, body_start_bit=64)
        bunch = Bunch(start_bit=0, channel=2, partial=1, partial_initial=int(initial),
                      partial_final=int(final), reliable=int(reliable),
                      reliable_sequence=rseq, payload_hex="ab", payload_bits=8)
        return assembler.feed(packet, 0, bunch)

    def test_unreliable_same_packet_and_consecutive_packet(self):
        assembler = Reassembler()
        self.assertIsNone(self.feed(assembler, 10, initial=True))
        self.assertIsNone(self.feed(assembler, 10))
        result = self.feed(assembler, 11, final=True)
        self.assertEqual((result["bits"], result["value"]), (24, 0xABABAB))

    def test_unreliable_wrap(self):
        assembler = Reassembler()
        self.feed(assembler, 16383, initial=True)
        self.assertIsNotNone(self.feed(assembler, 0, final=True))

    def test_gap_and_reliability_mismatch_reject_chain(self):
        for kwargs, counter in (({}, "sequence_gap"), ({"reliable": True, "rseq": 1}, "reliability_mismatch")):
            assembler = Reassembler()
            self.feed(assembler, 10, initial=True)
            self.assertIsNone(self.feed(assembler, 12, final=True, **kwargs))
            self.assertEqual(assembler.stats[counter], 1)
            self.assertFalse(assembler.pending)

    def test_reliable_uses_bunch_sequence_not_packet_sequence(self):
        assembler = Reassembler()
        self.feed(assembler, 1, initial=True, reliable=True, rseq=1023)
        self.assertIsNotNone(self.feed(assembler, 50, final=True, reliable=True, rseq=0))


if __name__ == "__main__":
    unittest.main()
