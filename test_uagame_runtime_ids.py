import unittest

from uagame_runtime_ids import build_report


class RuntimeIdTests(unittest.TestCase):
    def test_separates_surface_pool_and_ground_candidates(self):
        export_rows = [
            {
                "entries": [
                    {"guid": 101, "path_source": "short_name_index", "short_name_index": 111779, "checksum": 0x48765633},
                    {"guid": 102, "path_source": "short_name_index", "short_name_index": 17660, "checksum": 0x90FF4FB5},
                    {"guid": 103, "path_source": "short_name_index", "short_name_index": 17660, "checksum": 0x90FF4FB5},
                    {"guid": 104, "path_source": "short_name_index", "short_name_index": 111779, "checksum": 0x48765633},
                ]
            }
        ]
        content_rows = [
            {
                "packet_index": 1,
                "actor_guid": 10,
                "archetype_guid": 1000,
                "archetype_short_name_index": 2000,
                "location": [1, 2, 3],
                "blocks": [
                    {"object_guid": 101, "payload_bits": 10, "first_rep_handle": 3},
                    {"object_guid": 102, "payload_bits": 10, "first_rep_handle": 4},
                ],
            },
            {
                "packet_index": 2,
                "actor_guid": 20,
                "archetype_guid": 1001,
                "archetype_short_name_index": 2001,
                "location": [4, 5, 6],
                "blocks": [{"object_guid": 103, "payload_bits": 10, "first_rep_handle": 4}],
            },
            {
                "packet_index": 3,
                "actor_guid": 30,
                "archetype_guid": 1002,
                "archetype_short_name_index": 2002,
                "location": [7, 8, -9200],
                "blocks": [{"object_guid": 104, "payload_bits": 10, "first_rep_handle": 3}],
            },
        ]
        report = build_report(export_rows, content_rows)
        self.assertEqual(report["inventory_item_info_candidates"]["surface_count"], 1)
        self.assertEqual(report["inventory_item_info_candidates"]["object_pool_count"], 1)
        self.assertEqual(report["ground_item_candidates"]["broad_surface_count"], 2)
        self.assertEqual(
            [item["actor_guid"] for item in report["ground_item_candidates"]["items"]],
            [10, 20],
        )
        self.assertEqual(report["frontend_contract"]["container_type"]["2"], "AI corpse box")
        self.assertIsNone(report['known_runtime_ids']['local_team_actor_guid'])
        self.assertIsNone(report['known_runtime_ids']['local_player_state_actor_guid'])


if __name__ == "__main__":
    unittest.main()
