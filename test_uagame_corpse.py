import unittest

from test_uagame_actor_probe import BitWriter
from uagame_corpse import corpse_owner_type, decode_corpse_prefix
from uagame_entity_classification import build_report
from uagame_udp_probe import BitError


def type_payload(value):
    writer = BitWriter()
    writer.value(0, 1)
    writer.packed(3)
    writer.value(value, 4)
    writer.packed(0)
    return writer.bytes(), len(writer.bits)


class CorpseTests(unittest.TestCase):
    def test_explicit_types_and_unknown(self):
        for value in range(13):
            data, bits = type_payload(value)
            decoded = decode_corpse_prefix(data, bits)
            expected = "player_corpse" if value in (1, 2) else "ai_corpse" if value else "unresolved_dead_character_type"
            self.assertEqual(corpse_owner_type(decoded["state"]), expected)
        self.assertEqual(corpse_owner_type({}), "unresolved_dead_character_type")

    def test_bounds_and_invalid_enum(self):
        data, bits = type_payload(1)
        with self.assertRaises(BitError):
            decode_corpse_prefix(data, bits - 1)
        data, bits = type_payload(13)
        with self.assertRaises(BitError):
            decode_corpse_prefix(data, bits)

    def test_integration_empty_does_not_mean_pmc_and_reopen_resets(self):
        exports = [{"packet_index": 1, "entries": [{"guid": 20, "outer": 10,
                    "path_source": "short_name_index", "short_name_index": 116581,
                    "checksum": 0xFB9F3724}]}]
        data, bits = type_payload(3)
        rows = [{"packet_index": 2, "actor_guid": 10, "archetype_guid": 99,
                 "blocks": [{"object_guid": 20, "has_rep_layout": True,
                             "payload_hex": data.hex(), "payload_bits": bits}]}]
        actor = build_report(exports, rows)["probable_corpse_box_family"]["actors"][0]
        self.assertEqual(actor["box_owner_type"], "ai_corpse")
        rows.append({"packet_index": 3, "actor_guid": 10, "archetype_guid": 99, "open": True,
                     "blocks": [{"object_guid": 20, "payload_bits": 0, "payload_hex": ""}]})
        actor = build_report(exports, rows)["probable_corpse_box_family"]["actors"][0]
        self.assertEqual(actor["classification"], "corpse_container")
        self.assertEqual(actor["box_owner_type"], "unresolved_dead_character_type")
        self.assertEqual(actor["empty_component_blocks"], 1)
        self.assertEqual(actor["type_status"], "not_observed_no_default_inferred")


if __name__ == "__main__":
    unittest.main()
