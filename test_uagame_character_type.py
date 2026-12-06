import unittest
import struct

from test_uagame_actor_probe import BitWriter
from uagame_character_type import classify_character_type, read_character_type_prefix
from uagame_udp_probe import BitError


class CharacterTypeTests(unittest.TestCase):
    @staticmethod
    def movement_payload(location=(100, -200, 300), physics=False):
        w = BitWriter()
        w.value(0, 1)
        w.packed(6)
        w.value(2 if physics else 0, 2)
        def vector(values, maximum):
            width = max(abs(v).bit_length() for v in values) + 1
            width = max(width, 2)
            w.serialize_int(width - 2, maximum)
            for value in values:
                w.value(value + (1 << (width - 1)), width)
        vector(location, 30)
        w.value(0, 1)
        w.value(1, 1)
        w.value(64, 8)
        w.value(0, 1)
        vector((5, -6, 0), 24)
        if physics:
            vector((1, 2, 3), 24)
        w.packed(0)
        return w.bytes(), len(w.bits)

    def test_movement_units_rotation_and_optional_physics(self):
        for physics in (False, True):
            data, bits = self.movement_payload(physics=physics)
            state = read_character_type_prefix(data, bits)["state"]
            self.assertEqual(state["location_cm"], [1, -2, 3])
            self.assertEqual(state["yaw_degrees"], 90)
            self.assertEqual(state["velocity_cm_s"], [5, -6, 0])
            self.assertEqual("angular_velocity_degrees_s" in state, physics)
            with self.assertRaises(BitError):
                read_character_type_prefix(data, bits - 1)

    def test_large_position_uses_netquantize100_width(self):
        data, bits = self.movement_payload((100000000, -100000000, 0))
        state = read_character_type_prefix(data, bits)["state"]
        self.assertEqual(state["location_cm"], [1000000, -1000000, 0])

    def test_sparse_crouch_and_view_angles(self):
        w = BitWriter()
        w.value(0, 1)
        w.packed(30)
        w.value(5, 8)
        w.packed(31)
        w.value(1, 1)
        w.packed(49)
        w.value(int.from_bytes(struct.pack('<f', 42.5), 'little'), 32)
        w.packed(0)
        state = read_character_type_prefix(w.bytes(), len(w.bits))["state"]
        self.assertEqual(state, {"movement_mode_raw": 5, "is_crouched": True,
                                 "view_yaw_degrees": 42.5})
        self.assertNotIn("location_cm", state)

    def test_captured_local_pmc(self):
        decoded = read_character_type_prefix(bytes.fromhex(
            "14d420e0d8230244048184c02cdc083c29fdc87a0000"), 169)
        self.assertEqual(decoded["character_type_value"], 1)
        self.assertFalse(decoded["is_ai"])
        self.assertEqual(decoded["payload_bit"], 101)

    def test_packed_view_halfwords_and_later_float_override(self):
        w = BitWriter()
        w.value(0, 1)
        w.packed(47)
        w.value((16384 << 16) | 49152, 32)
        w.packed(49)
        w.value(int.from_bytes(struct.pack('<f', 42.5), 'little'), 32)
        w.packed(0)
        result = read_character_type_prefix(w.bytes(), len(w.bits))
        self.assertEqual(result['changes'][0]['decoded'], {
            'view_pitch_degrees': 270, 'view_yaw_degrees': 90})
        self.assertEqual(result['state'], {
            'view_pitch_degrees': 270, 'view_yaw_degrees': 42.5})
        with self.assertRaises(BitError):
            read_character_type_prefix(w.bytes(), len(w.bits) - 1)

    def test_captured_ai_scav_after_movement(self):
        decoded = read_character_type_prefix(bytes.fromhex(
            "146280566574a192f1a1b6682da06a241170ec114440924460f23207e29227c06cd4045b6e49047a0181eae964c4d8400a000000605a7dfb0000000000c03a8161d603000000009b56fffffffff6ebb0ec04e4f26cab11000000"), 717)
        self.assertEqual(decoded["character_type_value"], 3)
        self.assertTrue(decoded["is_ai"])
        self.assertEqual(decoded["payload_bit"], 261)

    def test_all_enum_classes_and_unknown(self):
        for value in (1, 2):
            self.assertFalse(classify_character_type(value)["is_ai"])
        for value in range(3, 13):
            self.assertTrue(classify_character_type(value)["is_ai"])
        for value in (0, 13, 255, None):
            self.assertIsNone(classify_character_type(value)["is_ai"])

    def test_type_delta_and_bounds(self):
        for value in (1, 2, 3, 5, 7):
            w = BitWriter()
            w.value(0, 1)
            w.packed(51)
            w.value(value, 4)
            w.packed(0)
            decoded = read_character_type_prefix(w.bytes(), len(w.bits))
            self.assertEqual(decoded["character_type_value"], value)
            with self.assertRaises(BitError):
                read_character_type_prefix(w.bytes(), len(w.bits) - 1)
