import unittest

from uagame_inventory_state import build_report, decode_grid
from test_uagame_actor_probe import BitWriter
from uagame_udp_probe import BitError


class InventoryStateTests(unittest.TestCase):
    @staticmethod
    def export(packet=1, owner=10, checksum=0xC8A57D26):
        return {"packet_index": packet, "entries": [{"guid": 20, "outer": owner,
                "path_source": "short_name_index", "short_name_index": 17656,
                "checksum": checksum}]}

    @staticmethod
    def row(packet=2, detached=False, **fields):
        w = BitWriter()
        w.value(0, 1)
        w.packed(3)
        w.packed(0 if detached else 100)
        w.packed(4)
        w.packed(0)
        w.packed(15)
        w.value(98 if detached else 23, 7)
        w.packed(0)
        return {"packet_index": packet, "actor_guid": 10,
                "blocks": [{"object_guid": 20, "has_rep_layout": True,
                            "payload_hex": w.bytes().hex(), "payload_bits": len(w.bits)}],
                **fields}

    def test_future_signature_and_wrong_owner_rejected(self):
        for export in (self.export(packet=3), self.export(owner=99), self.export(checksum=0)):
            with self.subTest(export=export):
                self.assertEqual(build_report([export], [self.row()])["events"], [])

    def test_ordered_detachment(self):
        report = build_report([self.export()], [self.row(3, True), self.row()])
        self.assertEqual(report["errors"], [])
        self.assertTrue(report["events"][1]["detached_from_character"])
        self.assertEqual(report["events"][1]["previous_owner_actor"], 100)

    def test_lifecycle_and_decode_failure_clear_previous_owner(self):
        for middle in (self.row(3, open=True, blocks=[]),
                       self.row(3, close=True, blocks=[]),
                       self.row(3, status="error", blocks=[]),
                       self.row(3, blocks=[{"object_guid": 20, "deleted": True}]),
                       self.row(3, blocks=[{"object_guid": 20, "has_rep_layout": True,
                                           "payload_hex": "ff", "payload_bits": 8}])):
            with self.subTest(middle=middle):
                report = build_report([self.export()], [self.row(), middle, self.row(4, True)])
                event = report["events"][-1]
                self.assertIsNone(event["previous_owner_actor"])
                self.assertFalse(event["detached_from_character"])
                self.assertTrue(any(e['packet_index'] == 3 and e['actor_guid'] == 10
                                    for e in report['lifecycle']))

    def test_signature_reexport_clears_state(self):
        exports = [self.export(), self.export(3, owner=99), self.export(4)]
        report = build_report(exports, [self.row(), self.row(3), self.row(5, True)])
        self.assertEqual(len(report["events"]), 2)
        self.assertIsNone(report["events"][-1]["previous_owner_actor"])
        self.assertTrue(any(e['reason'] == 'object_rebound' for e in report['lifecycle']))

    def test_magazine_owner_and_parent(self):
        data = bytes.fromhex("0c2240100a881472100000009010000000a000000000b000000000c000000000d000000000e010000000f0088848020000000000000000")
        state = decode_grid(data, 434)["state"]
        self.assertEqual((state["owner_actor"], state["parent_actor"], state["parent_type"]), (2056, 4354, 1))
        self.assertEqual(state["attach_position"], 1)

    def test_helmet_slot_is_not_grid_size_or_level(self):
        data = bytes.fromhex("0c224018040000001c040000002004000000240400000028000000002c000000003c0c22920000000000000000")
        state = decode_grid(data, 360)["state"]
        self.assertEqual(state["attach_position"], 6)
        self.assertEqual(state["grid_rows"], 2)
        self.assertNotIn("armor_level", state)

    def test_capture_pocket_to_no_owner(self):
        pocket = bytes.fromhex("0c224010c28d14c408000000d010000000e008000000f0b888ec0a0000000000009000980000000000")
        drop = bytes.fromhex("0c00100014c000000000d000000000e0f8fffffff7108b28110000000000000000")
        before = decode_grid(pocket, 322)["state"]
        after = decode_grid(drop, 258, before)["state"]
        self.assertEqual((before["owner_actor"], before["attach_position"]), (2056, 23))
        self.assertEqual((after["owner_actor"], after["parent_actor"], after["attach_position"]), (0, 0, 98))
        self.assertEqual(before["owner_actor"], 2056)

    def test_truncated_and_unknown_fields_rejected(self):
        with self.assertRaises(BitError):
            decode_grid(bytes.fromhex("0c2240"), 24)
        with self.assertRaises(BitError):
            decode_grid(bytes.fromhex("540000"), 17)
