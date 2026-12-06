import unittest

from test_uagame_actor_probe import BitWriter
from uagame_helmet_switch import decode_switch
from uagame_replay_fields import read_value
from uagame_udp_probe import BitReader, BitError


class HelmetSwitchTests(unittest.TestCase):
    def test_captured_array_does_not_invent_thermal_state_or_tag(self):
        result = decode_switch(bytes.fromhex('0c020004f24ec000020000'), 87)
        self.assertGreater(result['candidate_count'], 1)
        self.assertIsNone(result['thermal_headwear_active'])
        self.assertNotIn('value.TacticTagIndex', result['state']['TacticalInvStateInfos'][0])
        self.assertFalse(result['state']['TacticalInvStateInfos'][0]['value.bSwitchStateOn'])
        with self.assertRaises(BitError):
            decode_switch(bytes.fromhex('0c020004f24ec000020000'), 86)

    def test_explicit_headwear_enum_and_max(self):
        for mode, expected in ((0, False), (1, True), (2, False), (3, None)):
            writer = BitWriter()
            writer.value(0, 1)
            writer.packed(4)
            writer.value(mode, 2)
            writer.packed(0)
            result = decode_switch(writer.bytes(), len(writer.bits))
            self.assertEqual(result['thermal_headwear_active'], expected)
            self.assertEqual(result['headwear_type'], mode)

    def test_tag_segment_continuation(self):
        for value in (3, 953):
            writer = BitWriter()
            writer.value(value & 7, 3)
            writer.value(value > 7, 1)
            if value > 7:
                writer.value(value >> 3, 7)
            reader = BitReader(writer.bytes(), len(writer.bits))
            self.assertEqual(read_value(reader, {'kind': 'gameplay_tag_index', 'first_bits': 3, 'total_bits': 10}), value)
            self.assertEqual(reader.remaining(), 0)
