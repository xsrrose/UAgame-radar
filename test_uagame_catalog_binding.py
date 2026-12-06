import unittest

from test_uagame_actor_probe import BitWriter
from uagame_catalog_binding import (
    bind_observations, decode_zone, inventory_identities, messages_at,
)
from uagame_udp_probe import BitError


def varint(value):
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def scalar(number, value):
    return varint(number << 3) + varint(value)


def nested(number, value):
    return varint((number << 3) | 2) + varint(len(value)) + value


class CatalogBindingTests(unittest.TestCase):
    def test_captured_weapon_inst_id(self):
        decoded = decode_zone(bytes.fromhex("0c52090000523678000000"), 81)
        self.assertEqual(decoded["state"]["inst_id"], 16918361510249641)
        with self.assertRaises(BitError):
            decode_zone(bytes.fromhex("0c52090000523678000000"), 80)

    def test_captured_identity_shape_and_repeated_path(self):
        identity = scalar(1, 101060001) + scalar(2, 16918361510249641) + scalar(3, 1)
        payload = nested(2, nested(1, nested(1, identity)))
        found = inventory_identities(payload, {101060001})
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["inst_id"], 16918361510249641)
        self.assertEqual(len(messages_at(payload + payload, (2, 1, 1))), 2)
        self.assertEqual(inventory_identities(payload, {9}), [])
        self.assertEqual(inventory_identities(payload, {101060001}, ()), [])
        self.assertEqual(inventory_identities(payload, {101060001}, ((5, 1),)), [])

    def test_duplicate_fields_and_arbitrary_paths_rejected(self):
        identity = scalar(1, 101060001) + scalar(2, 16918361510249641) + scalar(3, 1)
        malformed = nested(2, nested(1, nested(1, identity + scalar(1, 101060001))))
        self.assertEqual(inventory_identities(malformed, {101060001}), [])
        self.assertEqual(inventory_identities(nested(99, identity), {101060001}), [])

    def test_repetition_conflict_and_unknown_catalog_fields(self):
        identity = {"inst_id": 16918361510249641, "item_id": 101060001, "sequence": 115}
        event = {"actor_guid": 4354, "component_object_guid": 4380,
                 "packet_index": 3658, "state": {"inst_id": identity["inst_id"]}}
        catalog = {101060001: [{"name": "M870", "quality": 2}]}
        self.assertEqual(bind_observations([identity, identity], [event], catalog)["bindings"], [])
        repeated = [identity, {**identity, "sequence": 116}]
        bound = bind_observations(repeated, [event, event], catalog)["bindings"]
        self.assertEqual(len(bound), 1)
        self.assertEqual(bound[0]["item_id"], 101060001)
        self.assertIsNone(bound[0]["armor_level"])
        conflict = repeated + [{**identity, "item_id": 101010018, "sequence": 117}]
        report = bind_observations(conflict, [event], catalog)
        self.assertEqual(report["bindings"], [])
        self.assertEqual(report["unresolved_instances"][0]["reason"], "conflicting_catalog_ids")

    def test_sparse_zone_state_and_invalid_handles(self):
        w = BitWriter()
        w.value(0, 1)
        w.packed(4)
        w.value(1, 1)
        w.packed(0)
        state = decode_zone(w.bytes(), len(w.bits), {"inst_id": 55})["state"]
        self.assertEqual(state, {"inst_id": 55, "is_black_loot": True})
        w = BitWriter()
        w.value(0, 1)
        w.packed(8)
        with self.assertRaises(BitError):
            decode_zone(w.bytes(), len(w.bits))


if __name__ == "__main__":
    unittest.main()
