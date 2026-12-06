import unittest

from test_uagame_actor_probe import BitWriter
from uagame_ammo import build_report, decode_ammo_prefix
from uagame_udp_probe import BitError


INITIAL = "0c020004b013161800000000080e0000000010a4d0210204220040a083f68d000200009e20000000c0e0000000002114040000"
UPDATE = "0c0200080c00000000100011006060000000000000"


def array_payload(length, changes):
    writer = BitWriter()
    writer.value(0, 1)
    writer.packed(3)
    writer.value(length, 16)
    for handle, value in changes:
        writer.packed(handle)
        writer.value(value, 64 if handle % 2 else 32)
    writer.packed(0)
    return writer.bytes(), len(writer.bits)


class AmmoTests(unittest.TestCase):
    def test_reopen_does_not_reuse_prior_baseline(self):
        exports = [{"packet_index": 1, "entries": [{"guid": 20, "outer": 10, "path_source": "short_name_index",
                                 "short_name_index": 111779, "checksum": 0x48765633}]}]
        def row(packet, payload, bits, opened):
            return {"actor_guid": 10, "packet_index": packet, "open": opened,
                    "blocks": [{"object_guid": 20, "has_rep_layout": True,
                                "first_rep_handle": 3, "payload_hex": payload,
                                "payload_bits": bits, "payload_start_bit": 0}]}
        report = build_report(exports, [row(1, INITIAL, 406, True),
                                        row(2, UPDATE, 164, True)])
        self.assertFalse(report["events"][1]["complete_baseline"])
        self.assertIsNone(report["events"][1]["previous_total_rounds"])

    def test_future_export_and_owner_mismatch_are_not_used(self):
        entry = {'guid': 20, 'outer': 10, 'path_source': 'short_name_index',
                 'short_name_index': 111779, 'checksum': 0x48765633}
        row = {'actor_guid': 10, 'packet_index': 1, 'blocks': [{
            'object_guid': 20, 'has_rep_layout': True, 'first_rep_handle': 3,
            'payload_hex': INITIAL, 'payload_bits': 406, 'payload_start_bit': 0}]}
        self.assertEqual(build_report([{'packet_index': 2, 'entries': [entry]}], [row])['events'], [])
        entry['outer'] = 11
        self.assertEqual(build_report([{'packet_index': 1, 'entries': [entry]}], [row])['events'], [])

    def test_captured_seven_to_six_preserves_id(self):
        initial = decode_ammo_prefix(bytes.fromhex(INITIAL), 406)
        self.assertEqual(initial["entries"], [{"bullet_item_id": 202050008, "stack_count": 7}])
        self.assertEqual(initial["consumed_prefix_bits"], 145)
        update = decode_ammo_prefix(bytes.fromhex(UPDATE), 164, initial["entries"])
        self.assertEqual(update["entries"], [{"bullet_item_id": 202050008, "stack_count": 6}])
        self.assertEqual(update["opaque_tail_bits"], 91)
        self.assertEqual(initial["entries"][0]["stack_count"], 7)

    def test_missing_baseline_does_not_invent_item(self):
        result = decode_ammo_prefix(bytes.fromhex(UPDATE), 164)
        self.assertFalse(result["complete_baseline"])
        self.assertIsNone(result["entries"][0]["bullet_item_id"])
        self.assertEqual(result["total_rounds"], 6)

    def test_multi_entry_shrink_and_grow(self):
        initial = decode_ammo_prefix(*array_payload(2, [(1, 101), (2, 4), (3, 102), (4, 8)]))
        update = decode_ammo_prefix(*array_payload(2, [(4, 7)]), initial["entries"])
        self.assertEqual(update["total_rounds"], 11)
        shrink = decode_ammo_prefix(*array_payload(1, []), update["entries"])
        grow = decode_ammo_prefix(*array_payload(2, []), shrink["entries"])
        self.assertIsNone(grow["entries"][1]["bullet_item_id"])
        self.assertIsNone(grow["total_rounds"])
        self.assertEqual(decode_ammo_prefix(*array_payload(0, []))["total_rounds"], 0)

    def test_rejects_bad_handles_negative_count_and_checksums(self):
        for changes in ([(3, 1)], [(2, 1), (2, 2)], [(2, -1)]):
            with self.assertRaises(BitError):
                decode_ammo_prefix(*array_payload(1, changes))
        data, bits = array_payload(0, [])
        with self.assertRaises(BitError):
            decode_ammo_prefix(bytes([data[0] | 1]) + data[1:], bits)

    def test_truncation_does_not_mutate_baseline(self):
        initial = [{"bullet_item_id": 100, "stack_count": 7}]
        data, bits = array_payload(1, [(2, 6)])
        with self.assertRaises(BitError):
            decode_ammo_prefix(data, bits - 1, initial)
        self.assertEqual(initial[0]["stack_count"], 7)
