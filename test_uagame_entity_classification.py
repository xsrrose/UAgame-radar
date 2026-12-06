import unittest

from uagame_entity_classification import build_report
from test_uagame_actor_probe import BitWriter
import test_uagame_character_type as character_test_helpers


class EntityClassificationTests(unittest.TestCase):
    def test_physics_transition_removes_angular_velocity(self):
        rows = []
        for packet, physics in ((2, True), (3, False)):
            data, bits = character_test_helpers.CharacterTypeTests.movement_payload(physics=physics)
            rows.append(self.type_row(packet=packet, blocks=[{
                "is_actor": True, "has_rep_layout": True,
                "payload_hex": data.hex(), "payload_bits": bits}]))
        events = build_report([self.type_export()], rows)["character_state_events"]
        self.assertIn("angular_velocity_degrees_s", events[0]["state"])
        self.assertNotIn("angular_velocity_degrees_s", events[1]["state"])
        self.assertNotIn("angular_velocity_degrees_s", events[1]["field_packets"])

    def test_invalid_payload_or_content_clears_sparse_state(self):
        data, bits = character_test_helpers.CharacterTypeTests.movement_payload()
        first = self.type_row(blocks=[{"is_actor": True, "has_rep_layout": True,
            "payload_hex": data.hex(), "payload_bits": bits}])
        for bad in (self.type_row(packet=3, status="error", blocks=[]),
                    self.type_row(packet=3, blocks=[{"is_actor": True,
                        "has_rep_layout": True, "payload_hex": "ff", "payload_bits": 8}])):
            with self.subTest(bad=bad):
                report = build_report([self.type_export()], [first, bad])
                actor = report["remote_character_family"]["characters"][0]
                self.assertEqual(actor["replicated_state"], {})
                self.assertEqual(actor["state_field_packets"], {})

    def test_movement_event_provenance_close_and_reopen(self):
        data, bits = character_test_helpers.CharacterTypeTests.movement_payload()
        first = self.type_row(packet=2, open=True, blocks=[{
            "is_actor": True, "has_rep_layout": True,
            "payload_hex": data.hex(), "payload_bits": bits}])
        w = BitWriter()
        w.value(0, 1)
        w.packed(31)
        w.value(1, 1)
        w.packed(0)
        delta = self.type_row(packet=3, close=True, blocks=[{
            "is_actor": True, "has_rep_layout": True,
            "payload_hex": w.bytes().hex(), "payload_bits": len(w.bits)}])
        report = build_report([self.type_export()], [first, delta])
        events = report["character_state_events"]
        self.assertEqual(events[1]["state"]["location_cm"], [1, -2, 3])
        self.assertEqual(events[1]["field_packets"]["location_cm"], 2)
        self.assertEqual(events[1]["field_packets"]["is_crouched"], 3)
        actor = report["remote_character_family"]["characters"][0]
        self.assertTrue(actor["channel_closed"])
        reopened = {**delta, "packet_index": 4, "open": True, "close": False}
        report = build_report([self.type_export()], [first, delta, reopened])
        self.assertNotIn("location_cm", report["character_state_events"][-1]["state"])

    @staticmethod
    def type_row(packet=2, value=3, **fields):
        w = BitWriter()
        w.value(0, 1)
        w.packed(51)
        w.value(value, 4)
        w.packed(0)
        return {"packet_index": packet, "actor_guid": 10,
                "archetype_guid": 999, "archetype_short_name_index": 113266,
                "blocks": [{"is_actor": True, "has_rep_layout": True,
                            "payload_bits": len(w.bits), "payload_hex": w.bytes().hex()}],
                **fields}

    @staticmethod
    def type_export(packet=1, checksum=0x10E31882):
        return {"packet_index": packet, "entries": [
            {"guid": 999, "path_source": "short_name_index",
             "short_name_index": 113266, "checksum": checksum}]}

    def test_enum_overrides_component_heuristic_and_guid_is_not_hardcoded(self):
        export = self.type_export()
        export["entries"].append({"guid": 21, "outer": 10,
                                  "path_source": "string", "path": "SGCharacterAIWeaponTrace"})
        report = build_report([export], [self.type_row(value=1)])
        actor = report["remote_character_family"]["characters"][0]
        self.assertFalse(actor["is_ai"])
        self.assertEqual(actor["character_type"], "PMC")
        self.assertIsNone(actor["is_local_team"])

    def test_future_exports_cannot_classify_earlier_payloads(self):
        export = self.type_export(packet=3)
        export["entries"].append({"guid": 21, "outer": 10,
                                  "path_source": "string", "path": "SGCharacterAIWeaponTrace"})
        report = build_report([export], [self.type_row()])
        actor = report["remote_character_family"]["characters"][0]
        self.assertIsNone(actor["is_ai"])
        self.assertFalse(actor["ai_family_evidence"]["has_sg_character_ai_weapon_trace"])

    def test_checksum_guard_and_reopen_clear_previous_type(self):
        wrong = build_report([self.type_export(checksum=0)], [self.type_row()])
        self.assertEqual(wrong["remote_character_family"]["unknown_type_count"], 1)
        reopened = build_report([self.type_export()], [self.type_row(),
            self.type_row(packet=3, open=True, blocks=[])])
        self.assertEqual(reopened["remote_character_family"]["unknown_type_count"], 1)

    def test_reexport_removes_stale_component_owner(self):
        exports = [{"packet_index": 1, "entries": [
            {"guid": 20, "outer": 10, "path_source": "short_name_index",
             "short_name_index": 111810, "checksum": 0xB5ACA90B}]},
            {"packet_index": 2, "entries": [
                {"guid": 20, "outer": 99, "path_source": "string", "path": "other"}]}]
        row = self.type_row(packet=3, blocks=[{"object_guid": 20,
                                              "payload_bits": 33, "payload_hex": "0c12050000"}])
        report = build_report(exports, [row])
        self.assertEqual(report["remote_character_family"]["team_reference_decoded_count"], 0)

    def test_rebind_or_delete_invalidates_observed_team(self):
        export = {'packet_index': 1, 'entries': [{'guid': 20, 'outer': 10,
            'path_source': 'short_name_index', 'short_name_index': 111810,
            'checksum': 0xB5ACA90B}]}
        first = self.type_row(packet=2, blocks=[{'object_guid': 20,
            'has_rep_layout': True, 'payload_bits': 33, 'payload_hex': '0c12050000'}])
        rebound = {'packet_index': 3, 'entries': [{**export['entries'][0], 'outer': 99}]}
        report = build_report([export, rebound], [first, self.type_row(packet=3, blocks=[])])
        self.assertIsNone(report['remote_character_family']['characters'][0]['team_actor_guid'])
        deleted = self.type_row(packet=3, blocks=[{'object_guid': 20, 'deleted': True}])
        report = build_report([export], [first, deleted])
        self.assertIsNone(report['remote_character_family']['characters'][0]['team_actor_guid'])

    def test_malformed_team_is_reported_not_used_as_enemy(self):
        exports = [{"packet_index": 1, "entries": [
            {"guid": 20, "outer": 10, "path_source": "short_name_index",
             "short_name_index": 111810, "checksum": 0xB5ACA90B}]}]
        row = self.type_row(blocks=[{"object_guid": 20,
                                    "payload_bits": 8, "payload_hex": "ff"}])
        report = build_report(exports, [row], local_team_actor_guid=196)
        self.assertEqual(len(report["errors"]), 1)
        self.assertIsNone(report["remote_character_family"]["characters"][0]["is_local_team"])

    def test_decodes_team_and_keeps_corpse_owner_type_unresolved(self):
        export_rows = [
            {
                "packet_index": 1,
                "entries": [
                    {
                        "guid": 20,
                        "outer": 10,
                        "path_source": "short_name_index",
                        "short_name_index": 111810,
                        "checksum": 0xB5ACA90B,
                    },
                    {
                        "guid": 21,
                        "outer": 10,
                        "path_source": "string",
                        "path": "SGCharacterAIWeaponTrace",
                    },
                    {
                        "guid": 31,
                        "outer": 30,
                        "path_source": "short_name_index",
                        "short_name_index": 116581,
                        "checksum": 0xFB9F3724,
                    },
                ],
            }
        ]
        content_rows = [
            {
                "packet_index": 2,
                "actor_guid": 10,
                "archetype_guid": 266425,
                "archetype_short_name_index": 113266,
                "location": [0.0, 0.0, 0.0],
                "blocks": [
                    {
                        "object_guid": 20,
                        "payload_bits": 33,
                        "payload_hex": "0c12050000",
                    }
                ],
            },
            {
                "packet_index": 3,
                "actor_guid": 30,
                "archetype_guid": 270581,
                "archetype_short_name_index": 116586,
                "location": [3.0, 4.0, 0.0],
                "blocks": [
                    {
                        "is_actor": True,
                        "has_rep_layout": True,
                        "first_rep_handle": 5,
                        "payload_bits": 133,
                        "payload_hex": "00" * 17,
                    },
                    {"object_guid": 31, "payload_bits": 0, "payload_hex": ""},
                ],
            },
        ]

        report = build_report(export_rows, content_rows, local_team_actor_guid=196)
        family = report["remote_character_family"]
        self.assertEqual(family["team_reference_decoded_count"], 1)
        self.assertEqual(family["probable_ai_count"], 1)
        self.assertEqual(family["local_team_match_count"], 1)
        self.assertEqual(report["team_groups"], {"196": [10]})
        corpse = report["probable_corpse_box_family"]["actors"][0]
        self.assertEqual(corpse["box_owner_type"], "unresolved_dead_character_type")
        self.assertEqual(
            corpse["nearest_remote_character_spawn"]["spawn_location_distance_cm"],
            5.0,
        )

    def test_does_not_infer_ai_without_named_component(self):
        report = build_report(
            [],
            [
                {
                    "packet_index": 1,
                    "actor_guid": 10,
                    "archetype_guid": 266425,
                    "archetype_short_name_index": 113266,
                    "location": [0, 0, 0],
                    "blocks": [],
                }
            ],
        )
        actor = report["remote_character_family"]["characters"][0]
        self.assertEqual(actor["classification"], "remote_character_type_unresolved")


if __name__ == "__main__":
    unittest.main()
