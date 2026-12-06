import unittest

from test_uagame_actor_probe import BitWriter
from uagame_inventory_common import COMMON_SIGNATURE, build_report, decode_common
from uagame_udp_probe import BitError


class InventoryCommonTests(unittest.TestCase):
    def test_captured_helmet_and_body_armor(self):
        helmet = decode_common(bytes.fromhex("140000f486180000f4860000"), 89)
        self.assertEqual(helmet["state"], {"durability": 250.0, "durability_max": 250.0})
        armor = decode_common(bytes.fromhex("1400005e870000"), 49)
        self.assertEqual(armor["state"], {"durability": 350.0})
        self.assertNotIn("armor_level", armor["state"])
        self.assertNotIn("rarity", armor["state"])

    def test_delta_preserves_only_observed_baseline(self):
        value = decode_common(bytes.fromhex("1400005e870000"), 49,
                              {"durability_max": 400.0})
        self.assertEqual(value["state"]["durability_max"], 400.0)
        self.assertEqual(value["state"]["durability"], 350.0)

    def test_tail_is_explicit_and_truncation_rejected(self):
        w = BitWriter()
        w.value(0, 1)
        w.packed(8)
        w.value(7, 3)
        value = decode_common(w.bytes(), len(w.bits))
        self.assertEqual(value["state"], {})
        self.assertEqual(value["opaque_tail_bits"], 3)
        with self.assertRaises(BitError):
            decode_common(bytes.fromhex("1400005e870000"), 48)

    def test_invalid_floats_and_unordered_handles(self):
        for bits in (0x7FC00000, 0x7F800000, 0xBF800000):
            w = BitWriter()
            w.value(0, 1)
            w.packed(5)
            w.value(bits, 32)
            w.packed(0)
            with self.assertRaises(BitError):
                decode_common(w.bytes(), len(w.bits))
        w = BitWriter()
        w.value(0, 1)
        for _ in range(2):
            w.packed(3)
            w.value(1, 32)
        w.packed(0)
        with self.assertRaises(BitError):
            decode_common(w.bytes(), len(w.bits))

    def test_chronology_owner_checksum_and_reopen(self):
        short, checksum = COMMON_SIGNATURE
        exports = [{"packet_index": 2, "entries": [
            {"guid": 20, "outer": 10, "path_source": "short_name_index",
             "short_name_index": short, "checksum": checksum}]}]
        def row(packet, payload="140000f486180000f4860000", bits=89, **extra):
            return {"packet_index": packet, "actor_guid": 10,
                    "blocks": [{"object_guid": 20, "has_rep_layout": True,
                                "payload_hex": payload, "payload_bits": bits}], **extra}
        report = build_report(exports, [row(1), row(2),
            row(3, "1400005e870000", 49, open=True)])
        self.assertEqual(len(report["events"]), 2)
        self.assertNotIn("durability_max", report["events"][-1]["state"])
        exports[0]["entries"][0]["outer"] = 99
        self.assertEqual(build_report(exports, [row(2)])["events"], [])
        exports[0]["entries"][0].update(outer=10, checksum=0)
        self.assertEqual(build_report(exports, [row(2)])["events"], [])


if __name__ == "__main__":
    unittest.main()
