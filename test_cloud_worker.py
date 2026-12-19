from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent


def _load_worker():
    path = ROOT / "cloud" / "server" / "worker.py"
    spec = importlib.util.spec_from_file_location("arena_cloud_worker", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class CloudWorkerTests(unittest.TestCase):
    def test_build_gives_each_report_builder_a_fresh_jsonl_iterator(self) -> None:
        worker = _load_worker()
        sys.path.insert(0, str(ROOT))
        with tempfile.TemporaryDirectory() as directory:
            room = worker.ArenaRoom(
                ROOT,
                ROOT / "evidence" / "items.json",
                None,
            )
            room.udp_rows = [{
                "packet_index": 1,
                "direction": "s2c",
                "handler_bit_offset": 0,
                "prefix_hex": "",
                "plaintext_bits": 0,
                "plaintext_hex": "",
            }]
            room.packet_times = {1: 1.0}
            room.material = type("Material", (), {"port": 34533})()
            calls = []
            consumed = []

            def fresh(path):
                calls.append(Path(path).name)
                return iter([{"path": Path(path).name}])

            def builder(label, result):
                def run(*args, **_kwargs):
                    rows = [sum(1 for _ in a) for a in args if hasattr(a, "__next__")]
                    consumed.append((label, rows))
                    if any(count == 0 for count in rows):
                        raise AssertionError(f"{label} received exhausted rows")
                    return result

                return run

            documents_seen = {}

            class FakeReplay:
                def __init__(self, *, documents, times, catalog):
                    documents_seen.update(documents)

                def frame(self, _packet):
                    return {"status": "LIVE"}

            patches = [
                patch("uagame_runtime_ids.load_jsonl", side_effect=fresh),
                patch("uagame_exports.replay", side_effect=lambda *_a: None),
                patch("uagame_content_probe.replay", side_effect=lambda *_a: None),
                patch("uagame_client_content.replay", side_effect=lambda *_a: None),
                patch("uagame_client_movement.build_report",
                      side_effect=builder("movement", {"events": []})),
                patch("uagame_ammo.build_report",
                      side_effect=builder("ammo", {"events": []})),
                patch("uagame_inventory_state.build_report",
                      side_effect=builder("inventory", {"events": [], "lifecycle": []})),
                patch("uagame_helmet_switch.build_report",
                      side_effect=builder("helmet", {"events": []})),
                patch("uagame_inventory_common.build_report",
                      side_effect=builder("common", {"events": []})),
                patch("uagame_inventory_drop.build_report",
                      side_effect=builder("drop", {"events": [], "lifecycle": []})),
                patch("uagame_extended_state.build_report",
                      side_effect=builder("extended", {"events": [], "lifecycle": []})),
                patch("uagame_extended_state.identity_report",
                      return_value={"links": [{"is_local": True, "team_membership_verified": False}]}),
                patch("uagame_entity_classification.build_report",
                      side_effect=builder("entities", {
                          "character_state_events": [],
                          "character_state_qualification": {},
                          "remote_character_family": {},
                      })),
                patch("uagame_observations.build_report", return_value={}),
                patch("uagame_equipment.build_report", return_value={}),
                patch("uagame_ground_items.build_report", return_value={"events": []}),
                patch("uagame_state_replay.join_ammo_ownership", return_value=[]),
                patch("uagame_radar_replay.Replay", FakeReplay),
            ]
            for context in patches:
                context.start()
            try:
                result = room.build()
            finally:
                for context in reversed(patches):
                    context.stop()
            self.assertEqual(result["status"], "LIVE")
            self.assertGreaterEqual(len(calls), 10)
            self.assertTrue(consumed)
            self.assertEqual(documents_seen["identity"]["links"][0]["is_local"], True)
            self.assertGreaterEqual(documents_seen["catalog-bindings"]["bindings"].__len__(), 0)


if __name__ == "__main__":
    unittest.main()
