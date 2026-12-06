import unittest

from test_uagame_actor_probe import BitWriter
from uagame_inventory_drop import DROP_SIGNATURE, build_report, decode_drop
from uagame_udp_probe import BitError


THROW = "0c803f4b44c38caf486e69ff7e11d42fde8c47cc408dce7d6c8918803f4b44c38caf486e69ff7e1dca40dd8c677d408dae07868924520400000058c428e30d8f9ffd06cbc8ca020300"
SETTLED = "0c803f4b44c38caf486e69ff7e11d42fde8c47cc408dce7d6c89189a88506abfe64f6b2cc6957e1dc44ce18c8b96408dee7d6c8924520800000058000000000000000000000000600000"


class InventoryDropTests(unittest.TestCase):
    def test_captured_throw_and_settled_transform(self):
        thrown = decode_drop(bytes.fromhex(THROW), 578)["state"]
        settled = decode_drop(bytes.fromhex(SETTLED), 587)["state"]
        self.assertTrue(thrown["should_drop"])
        self.assertEqual(thrown["drop_count"], 1)
        self.assertNotIn("with_physics", thrown)
        self.assertEqual(settled["drop_count"], 2)
        self.assertEqual(settled["momentum"], [0, 0, 0])
        self.assertFalse(settled["with_physics"])
        for value, expected in zip(settled["drop_location"], [-15401.6, 20517.6, 1458.0]):
            self.assertAlmostEqual(value, expected, delta=0.05)

    def test_strict_bounds_and_enum(self):
        with self.assertRaises(BitError):
            decode_drop(bytes.fromhex(SETTLED), 586)
        with self.assertRaises(BitError):
            decode_drop(bytes.fromhex(SETTLED), 588)
        w = BitWriter()
        w.value(0, 1)
        w.packed(13)
        w.value(3, 2)
        w.packed(0)
        with self.assertRaises(BitError):
            decode_drop(w.bytes(), len(w.bits))

    def test_drop_requires_ownerless_evidence(self):
        short, checksum = DROP_SIGNATURE
        exports = [{"packet_index": 1, "entries": [
            {"guid": 20, "outer": 10, "path_source": "short_name_index",
             "short_name_index": short, "checksum": checksum}]}]
        rows = [{"packet_index": 2, "actor_guid": 10, "blocks": [
            {"object_guid": 20, "has_rep_layout": True,
             "payload_hex": THROW, "payload_bits": 578}]}]
        self.assertEqual(build_report(exports, rows, [])["events"][0]["ground_state"], "unresolved")
        grid = {"packet_index": 2, "actor_guid": 10,
                "state": {"owner_actor": 0, "parent_actor": 0, "attach_position": 98}}
        event = build_report(exports, rows, [grid])["events"][0]
        self.assertEqual(event["ground_state"], "ownerless_drop_observed")
        grid["packet_index"] = 3
        self.assertEqual(build_report(exports, rows, [grid])["events"][0]["ground_state"], "unresolved")
        grid["packet_index"] = 1
        grid["state"]["owner_actor"] = 42
        self.assertEqual(build_report(exports, rows, [grid])["events"][0]["ground_state"], "owned_inventory")
        lifecycle = [{'actor_guid': 10, 'packet_index': 2, 'event_order': 1}]
        self.assertEqual(build_report(exports, rows, [grid], lifecycle)['events'][0]['ground_state'], 'unresolved')


if __name__ == "__main__":
    unittest.main()
