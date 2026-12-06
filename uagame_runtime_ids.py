"""Build an ID-only runtime inventory report from UAGame replay artifacts.

The report deliberately does not resolve asset display names. Runtime objects
are identified by Actor/Object NetGUIDs plus exported short-name/checksum pairs.
Candidate sets remain qualified until their UE component classes and fields are
bound to the wire RepLayout.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
from typing import Iterable


INVENTORY_ITEM_INFO_SHORT_NAME = 111779
INVENTORY_ITEM_INFO_CHECKSUM = 0x48765633
DROP_CANDIDATE_SHORT_NAME = 17660
DROP_CANDIDATE_CHECKSUM = 0x90FF4FB5


def load_jsonl(path: Path) -> Iterable[dict]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def exported_signatures(rows: Iterable[dict]) -> dict[int, dict]:
    signatures = {}
    for row in rows:
        for entry in row.get("entries", []):
            if entry.get("path_source"):
                signatures[entry["guid"]] = {
                    "object_guid": entry["guid"],
                    "short_name_index": entry.get("short_name_index"),
                    "checksum": entry.get("checksum"),
                }
    return signatures


def collect_runtime_actors(rows: Iterable[dict], signatures: dict[int, dict]) -> dict[int, dict]:
    actors: dict[int, dict] = {}
    components: dict[int, dict[int, dict]] = defaultdict(dict)
    first_packet: dict[int, int] = {}

    for row in rows:
        actor_guid = row.get("actor_guid")
        if actor_guid is None:
            continue
        first_packet.setdefault(actor_guid, row["packet_index"])
        if row.get("location") is not None:
            actors.setdefault(
                actor_guid,
                {
                    "actor_guid": actor_guid,
                    "archetype_guid": row.get("archetype_guid"),
                    "archetype_short_name_index": row.get("archetype_short_name_index"),
                    "location": row["location"],
                    "spawn_packet_index": row["packet_index"],
                },
            )
        for block in row.get("blocks", []):
            object_guid = block.get("object_guid")
            signature = signatures.get(object_guid)
            if not signature:
                continue
            components[actor_guid][signature["short_name_index"]] = {
                **signature,
                "payload_bits": block.get("payload_bits"),
                "first_rep_handle": block.get("first_rep_handle"),
            }

    for actor_guid, actor in actors.items():
        actor["spawn_packet_index"] = first_packet[actor_guid]
        actor["components"] = components.get(actor_guid, {})
    return actors


def _candidate_record(actor: dict, component: dict, *, status: str) -> dict:
    return {
        "actor_guid": actor["actor_guid"],
        "archetype_guid": actor.get("archetype_guid"),
        "archetype_short_name_index": actor.get("archetype_short_name_index"),
        "component_object_guid": component["object_guid"],
        "location": actor["location"],
        "spawn_packet_index": actor["spawn_packet_index"],
        "status": status,
    }


def build_report(export_rows: Iterable[dict], content_rows: Iterable[dict]) -> dict:
    signatures = exported_signatures(export_rows)
    actors = collect_runtime_actors(content_rows, signatures)
    inventory_surface = []
    inventory_pool = []
    ground_broad = []

    for actor in actors.values():
        components = actor["components"]
        inventory_info = components.get(INVENTORY_ITEM_INFO_SHORT_NAME)
        drop = components.get(DROP_CANDIDATE_SHORT_NAME)
        surface = actor["location"][2] >= -1000
        if inventory_info and inventory_info.get("checksum") == INVENTORY_ITEM_INFO_CHECKSUM:
            record = _candidate_record(
                actor,
                inventory_info,
                status="surface_candidate" if surface else "object_pool",
            )
            record["drop_component_object_guid"] = (
                drop["object_guid"] if drop else None
            )
            (inventory_surface if surface else inventory_pool).append(record)
        if surface and drop and drop.get("checksum") == DROP_CANDIDATE_CHECKSUM:
            ground_broad.append(
                _candidate_record(actor, drop, status="broad_surface_candidate")
            )

    key = lambda item: (item["spawn_packet_index"], item["actor_guid"])
    inventory_surface.sort(key=key)
    inventory_pool.sort(key=key)
    ground_broad.sort(key=key)
    return {
        "schema_version": 1,
        "identity_policy": "ID-only; no asset display-name resolution required",
        "frontend_contract": {
            "top_level": {
                "3": "loc local player",
                "4": "fList friendly/local-side players",
                "5": "emList enemies and AI",
                "6": "cList containers and corpse boxes",
                "7": "iList ground items",
            },
            "player_flags": {
                "17_ai": "true means AI",
                "18_bs": "true means boss",
                "27_tm": "frontend thermal marker; team membership comes from fList versus emList",
                "28_id": "runtime identifier",
            },
            "container_type": {
                "1": "static/normal container",
                "2": "AI corpse box",
                "3": "player corpse box",
            },
            "qualification": "confirmed from generated protobuf reader and renderer branches",
        },
        "wire_signatures": {
            "inventory_item_info_candidate": {
                "schema_correction": "legacy key: ammunition container, not ground inventory",
                "short_name_index": INVENTORY_ITEM_INFO_SHORT_NAME,
                "checksum": f"0x{INVENTORY_ITEM_INFO_CHECKSUM:08x}",
            },
            "inventory_drop_candidate": {
                "schema_correction": "legacy broad inventory marker, not verified DropTransformInfo; use uagame_inventory_drop.py",
                "short_name_index": DROP_CANDIDATE_SHORT_NAME,
                "checksum": f"0x{DROP_CANDIDATE_CHECKSUM:08x}",
            },
        },
        "known_runtime_ids": {
            "local_player_state_actor_guid": None,
            "local_pawn_actor_guid": None,
            "local_team_component_object_guid": None,
            "local_team_actor_guid": None,
            "static_container_actor_guids": [],
            "qualification": "Session IDs must come from identity.json; no historical capture defaults.",
        },
        "inventory_item_info_candidates": {
            "surface_count": len(inventory_surface),
            "object_pool_count": len(inventory_pool),
            "surface": inventory_surface,
            "object_pool": inventory_pool,
            "classification": "ammunition containers; legacy key, not ground items or corpse boxes; use uagame_ammo.py for array deltas",
        },
        "ground_item_candidates": {
            "broad_surface_count": len(ground_broad),
            "items": ground_broad,
            "classification": "legacy broad surface set, NOT verified drops; marker 17660 is not the decoded drop component; use drops.json for transform and ownership evidence",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exports", type=Path, required=True)
    parser.add_argument("--content", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = build_report(load_jsonl(args.exports), load_jsonl(args.content))
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "surface_inventory_item_info_candidates": report["inventory_item_info_candidates"]["surface_count"],
                "pooled_inventory_item_info_candidates": report["inventory_item_info_candidates"]["object_pool_count"],
                "broad_ground_candidates": report["ground_item_candidates"]["broad_surface_count"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
