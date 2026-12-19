import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ezdata_schema import decode_ez, decode_frames, encode_ez
from radar_ezdata_bridge import (
    T7_HEADWEAR_ID,
    load_replay,
    project_frame,
    select_packets,
    write_frames,
)


class FakeReplay:
    def __init__(self, frames, events=None, start=1, end=3):
        self.frames = frames
        self.events = events or []
        self.start = start
        self.end = end

    def frame(self, packet):
        return self.frames[packet]


def player(actor_guid, *, local=False, ai=False, teammate=None, position=(100, 200, 300)):
    return {
        "id": actor_guid,
        "local": local,
        "ai": ai,
        "teammate": teammate,
        "boss": False,
        "name": f"actor-{actor_guid}",
        "position": list(position),
        "yaw": 90.0,
        "distance": 7,
        "team_actor_guid": 42,
        "team_index": 1,
        "weapon": "M870",
        "ammo": 6,
        "aim": False,
    }


class RadarEzdataBridgeTests(unittest.TestCase):
    def test_player_and_ground_projection_preserves_field_semantics(self):
        local = player(2056, local=True, teammate=True)
        local.update({
            "hp": 445.0,
            "hp_ratio": 0.5,
            "helmet": {
                "armor_level": 3,
                "raw_durability": 249.5,
                "raw_durability_max": 250.0,
            },
            "body_armor": {
                "armor_level": 2,
                "raw_durability": 300.0,
                "raw_durability_max": None,
            },
            "thermal_devices": [
                {"catalog_id": T7_HEADWEAR_ID, "thermal_attachment": {"parent_slot": "helmet"}},
                {"catalog_id": 201030208, "thermal_device_type": "scope",
                 "thermal_attachment": {"parent_slot": "primary"}},
            ],
        })
        frame = {
            "packet": 10,
            "seconds": 1.5,
            "map": "Farmland_715_Main",
            "players": [
                local,
                player(10, teammate=True),
                player(20, ai=True),
                player(30, teammate=False),
                player(40, teammate=None),
            ],
            "ground_items": [{
                "actor_guid": 6242,
                "catalog_id": 408050027,
                "persistent_instance_id": 16918362047119374,
                "identity_status": "catalog_id_resolved",
                "identity_source": "validated_pak_blueprint_item_id",
                "item": {
                    "id": 5, "x": 100, "y": 200, "z": 300,
                    "n": "descender", "l": 4, "v": 13701, "d": 12,
                },
            }],
            "corpses": [],
            "containers": [],
        }
        replay = FakeReplay({10: frame})
        projected = project_frame(replay, 10)
        ez = projected.ezdata

        self.assertEqual((ez["s"], ez["m"]), (10, "Farmland_715_Main"))
        self.assertEqual(ez["loc"]["x"], 1.0)
        self.assertEqual(ez["loc"]["y"], 2.0)
        self.assertEqual(ez["loc"]["z"], 3.0)
        self.assertEqual(ez["loc"]["e"], 90.0)
        self.assertEqual(ez["loc"]["h"], 0.5)
        self.assertEqual(ez["loc"]["t"], 42)
        self.assertNotIn("st", ez["loc"])
        self.assertNotIn("team_index", ez["loc"])
        self.assertEqual(ez["loc"]["an"], 6)
        self.assertEqual(ez["loc"]["hl"], 3)
        self.assertEqual(ez["loc"]["bl"], 2)
        self.assertEqual(ez["loc"]["mhh"], 250.0)
        self.assertNotIn("mbh", ez["loc"])
        self.assertIs(ez["loc"]["t7"], True)
        self.assertIs(ez["loc"]["tm"], True)
        self.assertEqual([x["id"] for x in ez["f"]], [10])
        self.assertEqual([x["id"] for x in ez["em"]], [20, 30])
        self.assertEqual(projected.diagnostics["unclassified"], 1)
        self.assertEqual(projected.details["unclassified_players"][0]["actor_guid"], 40)

        self.assertEqual(ez["i"][0]["id"], 5)
        self.assertEqual(ez["i"][0]["n"], "descender")
        self.assertEqual(ez["i"][0]["l"], 4)
        self.assertEqual(ez["i"][0]["v"], 13701)
        self.assertNotIn("catalog_id", ez["i"][0])
        self.assertEqual(projected.details["ground_item_identity"][0]["catalog_id"], 408050027)
        raw = encode_ez(ez)
        self.assertEqual(encode_ez(decode_ez(raw)), raw)

    def test_unverified_or_missing_fields_stay_missing(self):
        broken = player(10, local=True, teammate=True, position=(float("nan"), 2, 3))
        missing_ratio = player(20, ai=True)
        missing_ratio.pop("hp_ratio", None)
        missing_ratio["hp"] = 100.0
        missing_ratio["distance"] = None
        missing_ratio["team_actor_guid"] = 0x1_0000_0000
        frame = {
            "packet": 2,
            "seconds": 0.2,
            "map": "Lake_Main",
            "players": [broken, missing_ratio],
            "ground_items": [{
                "actor_guid": 9,
                "catalog_id": None,
                "item": {"id": 5, "x": "bad", "y": 2, "z": 3, "n": "unknown"},
            }],
            "corpses": [],
            "containers": [],
        }
        projected = project_frame(FakeReplay({2: frame}), 2)
        self.assertNotIn("loc", projected.ezdata)
        self.assertEqual(projected.diagnostics["invalid_player_position"], 1)
        enemy = projected.ezdata["em"][0]
        self.assertNotIn("h", enemy)
        self.assertNotIn("d", enemy)
        self.assertNotIn("t", enemy)
        self.assertNotIn("st", enemy)
        self.assertEqual(projected.ezdata["i"], [])
        self.assertEqual(projected.diagnostics["invalid_ground_item_position"], 1)

    def test_packet_selection_and_varint_stream_round_trip(self):
        frames = {}
        for packet in (1, 2, 3):
            frames[packet] = {
                "packet": packet,
                "seconds": float(packet),
                "map": "Farmland_715_Main",
                "players": [player(10, local=True, teammate=True, position=(packet, 0, 0))],
                "ground_items": [],
                "corpses": [],
                "containers": [],
            }
        replay = FakeReplay(frames, events=[(1, 0, "spawn", {}), (3, 0, "position", {}),
                                           (3, 1, "health", {})])
        self.assertEqual(select_packets(replay), [1, 3])
        self.assertEqual(select_packets(replay, [2, 2]), [2])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            manifest = write_frames(
                replay,
                [1, 2, 3],
                output,
                timing_source="synthetic_packet_index",
                raw_packets={2},
            )
            decoded = decode_frames(
                (output / "ezdata.ezstream").read_bytes(), "varint"
            )
            self.assertEqual([row["message"]["s"] for row in decoded], [1, 2, 3])
            self.assertTrue((output / "snapshots" / "ezdata-2.ez").exists())
            self.assertEqual(manifest["frameCount"], 3)
            self.assertEqual(manifest["timingSource"], "synthetic_packet_index")
            rows = [
                json.loads(line)
                for line in (output / "frames.jsonl").read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual([row["packet"] for row in rows], [1, 2, 3])

    def test_udp_only_report_uses_synthetic_packet_times(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            udp_path = root / "udp.jsonl"
            udp_path.write_text(
                "\n".join(json.dumps({"packet_index": packet}) for packet in (1, 2)) + "\n",
                encoding="utf-8",
            )
            (root / "summary.json").write_text(
                json.dumps({"source": str(udp_path)}), encoding="utf-8"
            )
            (root / "identity.json").write_text(json.dumps({
                "links": [{
                    "actor_guid": 10,
                    "is_local": True,
                    "name": "local",
                    "team_actor_guid": None,
                    "team_index": None,
                    "team_membership_verified": False,
                    "packet_index": 1,
                }],
                "active_links": [],
            }), encoding="utf-8")
            (root / "entities.json").write_text(json.dumps({
                "remote_character_family": {
                    "characters": [{
                        "actor_guid": 10,
                        "spawn_packet_index": 1,
                        "location": [0, 0, 0],
                    }],
                },
                "probable_corpse_box_family": {"actors": []},
            }), encoding="utf-8")
            empty = {"events": []}
            for name in (
                "character-state", "local-movement", "ammo", "inventory",
                "inventory-common", "helmet-switch",
            ):
                (root / f"{name}.json").write_text(json.dumps(empty), encoding="utf-8")
            (root / "equipment.json").write_text(json.dumps({
                "events": [], "armor_list_events": [],
                "thermal_state_events": [], "thermal_attachment_events": [],
            }), encoding="utf-8")
            (root / "observations.json").write_text(json.dumps({
                "health_events": [], "character_events": [],
                "weapon_selection_events": [], "aiming_events": [],
                "posture_events": [], "inventory_membership_events": [],
                "weapon_fire_events": [],
            }), encoding="utf-8")
            (root / "extended-state.json").write_text(json.dumps({
                "events": [], "lifecycle": [],
            }), encoding="utf-8")
            (root / "ground-items.json").write_text(json.dumps({
                "events": [], "removals": [], "ownership_history": [],
                "lifecycle": {"inventory": [], "drop": [], "source": []},
            }), encoding="utf-8")
            (root / "catalog-bindings.json").write_text(json.dumps({
                "bindings": [], "catalog_source": None,
            }), encoding="utf-8")
            replay, timing = load_replay(root)
            self.assertEqual(timing, "synthetic_packet_index")
            frame = replay.frame(1)
            self.assertEqual(frame["seconds"], 0.0)
            self.assertEqual(frame["players"][0]["id"], 10)


if __name__ == "__main__":
    unittest.main()
