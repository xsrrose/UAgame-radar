"""Recover catalog item IDs from stable UAGame RepLayout payload shapes.

This intentionally accepts only explicitly allow-listed catalog IDs and only
emits a mapping when the same structural rule is repeated by multiple actors.
It is not a general arbitrary-bit scanner.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
from typing import Iterable


GROUND_ITEM_COMPONENT_SHORT_NAME = 118136
GROUND_ITEM_COMPONENT_CHECKSUM = 0x1CA83229
GROUND_ITEM_FIRST_HANDLE = 13
GROUND_ITEM_PAYLOAD_BITS = 261
GROUND_ITEM_ID_BIT_OFFSET = 33
GROUND_ITEM_ID_BITS = 32
INVENTORY_ITEM_INFO_SHORT_NAME = 111779
INVENTORY_ITEM_INFO_CHECKSUM = 0x48765633
INVENTORY_ITEM_FIRST_HANDLE = 3
INVENTORY_ITEM_PAYLOAD_SHAPES = {382, 397, 406, 563}
INVENTORY_ITEM_ID_BIT_OFFSET = 33


def load_jsonl(path: Path) -> Iterable[dict]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def exported_signatures(rows: Iterable[dict]) -> dict[int, tuple[int | None, int | None]]:
    signatures = {}
    for row in rows:
        for entry in row.get("entries", []):
            if entry.get("path_source"):
                signatures[entry["guid"]] = (
                    entry.get("short_name_index"),
                    entry.get("checksum"),
                )
    return signatures


def read_little_endian_bits(payload_hex: str, offset: int, width: int) -> int:
    payload = bytes.fromhex(payload_hex)
    if offset < 0 or width <= 0 or offset + width > len(payload) * 8:
        raise ValueError("bit field falls outside payload")
    value = 0
    for index in range(width):
        source_bit = offset + index
        value |= ((payload[source_bit // 8] >> (source_bit % 8)) & 1) << index
    return value


def catalog_ids(document: object) -> set[int]:
    if isinstance(document, list):
        rows = document
    elif isinstance(document, dict) and isinstance(document.get("items"), list):
        rows = document["items"]
    elif isinstance(document, dict) and isinstance(document.get("rows"), list):
        rows = document["rows"]
    else:
        raise ValueError("catalog must be an item list or an object with an items/rows list")
    return {
        int(row["id"])
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("id"), (int, str))
    }


def recover_ground_item_ids(
    export_rows: Iterable[dict],
    content_rows: Iterable[dict],
    allowed_item_ids: set[int],
    *,
    minimum_repetitions: int = 2,
) -> dict:
    signatures = exported_signatures(export_rows)
    candidates = []
    inventory_candidates = []

    for row in content_rows:
        if row.get("location") is None:
            continue
        for block in row.get("blocks", []):
            signature = signatures.get(block.get("object_guid"))
            if (
                row["location"][2] >= -1000
                and
                signature
                == (INVENTORY_ITEM_INFO_SHORT_NAME, INVENTORY_ITEM_INFO_CHECKSUM)
                and block.get("first_rep_handle") == INVENTORY_ITEM_FIRST_HANDLE
                and block.get("payload_bits") in INVENTORY_ITEM_PAYLOAD_SHAPES
            ):
                item_id = read_little_endian_bits(
                    block["payload_hex"], INVENTORY_ITEM_ID_BIT_OFFSET, 32
                )
                if item_id in allowed_item_ids:
                    inventory_candidates.append(
                        {
                            "actor_guid": row["actor_guid"],
                            "archetype_guid": row.get("archetype_guid"),
                            "archetype_short_name_index": row.get("archetype_short_name_index"),
                            "component_object_guid": block["object_guid"],
                            "item_id": item_id,
                            "location": row["location"],
                            "packet_index": row["packet_index"],
                            "bit_offset": INVENTORY_ITEM_ID_BIT_OFFSET,
                            "payload_bits": block["payload_bits"],
                            "first_rep_handle": block["first_rep_handle"],
                        }
                    )
            if signature != (
                GROUND_ITEM_COMPONENT_SHORT_NAME,
                GROUND_ITEM_COMPONENT_CHECKSUM,
            ):
                continue
            if block.get("first_rep_handle") != GROUND_ITEM_FIRST_HANDLE:
                continue
            if block.get("payload_bits") != GROUND_ITEM_PAYLOAD_BITS:
                continue
            item_id = read_little_endian_bits(
                block["payload_hex"],
                GROUND_ITEM_ID_BIT_OFFSET,
                GROUND_ITEM_ID_BITS,
            )
            if item_id not in allowed_item_ids:
                continue
            candidates.append(
                {
                    "actor_guid": row["actor_guid"],
                    "archetype_guid": row.get("archetype_guid"),
                    "archetype_short_name_index": row.get("archetype_short_name_index"),
                    "component_object_guid": block["object_guid"],
                    "item_id": item_id,
                    "location": row["location"],
                    "packet_index": row["packet_index"],
                    "bit_offset": GROUND_ITEM_ID_BIT_OFFSET,
                    "payload_bits": block["payload_bits"],
                    "first_rep_handle": block["first_rep_handle"],
                    "payload_hex": block["payload_hex"],
                }
            )

    groups: dict[tuple, list[dict]] = defaultdict(list)
    for candidate in candidates:
        key = (
            candidate["archetype_guid"],
            candidate["archetype_short_name_index"],
            candidate["item_id"],
            candidate["payload_bits"],
            candidate["first_rep_handle"],
            candidate["bit_offset"],
            candidate["payload_hex"],
        )
        groups[key].append(candidate)

    confirmed = []
    for group in groups.values():
        actor_count = len({item["actor_guid"] for item in group})
        if actor_count < minimum_repetitions:
            continue
        for item in group:
            item = dict(item)
            item["repeated_actor_count"] = actor_count
            item["confidence"] = "confirmed_repeated_structure"
            confirmed.append(item)

    confirmed.sort(key=lambda item: (item["packet_index"], item["actor_guid"]))

    confirmed_inventory = []
    inventory_actor_count = len(
        {item["actor_guid"] for item in inventory_candidates}
    )
    if inventory_actor_count >= minimum_repetitions:
        for item in inventory_candidates:
            item = dict(item)
            item["rule_actor_count"] = inventory_actor_count
            item["confidence"] = "legacy_bullet_id_prefix_requires_array_decode"
            item["schema_correction"] = "BulletItemID in ammunition container; not a ground item ID"
            confirmed_inventory.append(item)
    confirmed_inventory.sort(
        key=lambda item: (item["packet_index"], item["actor_guid"])
    )

    return {
        "schema_version": 1,
        "method": "stable RepLayout component signature and fixed bit field",
        "component_signature": {
            "short_name_index": GROUND_ITEM_COMPONENT_SHORT_NAME,
            "checksum": f"0x{GROUND_ITEM_COMPONENT_CHECKSUM:08X}",
            "first_rep_handle": GROUND_ITEM_FIRST_HANDLE,
            "payload_bits": GROUND_ITEM_PAYLOAD_BITS,
            "item_id_bit_offset": GROUND_ITEM_ID_BIT_OFFSET,
            "item_id_bits": GROUND_ITEM_ID_BITS,
            "minimum_distinct_actors": minimum_repetitions,
        },
        "confirmed_count": len(confirmed),
        "confirmed": confirmed,
        "surface_inventory_rule": {
            "short_name_index": INVENTORY_ITEM_INFO_SHORT_NAME,
            "checksum": f"0x{INVENTORY_ITEM_INFO_CHECKSUM:08X}",
            "first_rep_handle": INVENTORY_ITEM_FIRST_HANDLE,
            "accepted_payload_bits": sorted(INVENTORY_ITEM_PAYLOAD_SHAPES),
            "item_id_bit_offset": INVENTORY_ITEM_ID_BIT_OFFSET,
            "item_id_bits": 32,
            "minimum_distinct_actors_for_component_rule": minimum_repetitions,
            "validated_distinct_actors": inventory_actor_count,
            "qualification": "legacy fixed-offset BulletItemID extraction; use uagame_ammo.py for uint64 array deltas and uagame_inventory_state.py for ownership; these are not ground-item actors",
        },
        "surface_inventory_id_count": len(confirmed_inventory),
        "surface_inventory_ids": confirmed_inventory,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exports", type=Path, required=True)
    parser.add_argument("--content", type=Path, required=True)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--allow-id", type=int, action="append", default=[])
    parser.add_argument("--minimum-repetitions", type=int, default=2)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    allowed = set(args.allow_id)
    if args.catalog:
        catalog_bytes = args.catalog.read_bytes()
        catalog_document = json.loads(catalog_bytes.decode("utf-8"))
        catalog_item_ids = catalog_ids(catalog_document)
        allowed.update(catalog_item_ids)
    if not allowed:
        parser.error("provide --catalog and/or at least one --allow-id")

    report = recover_ground_item_ids(
        load_jsonl(args.exports),
        load_jsonl(args.content),
        allowed,
        minimum_repetitions=args.minimum_repetitions,
    )
    report["catalog_validation"] = {
        "allowed_id_count": len(allowed),
        "source": str(args.catalog) if args.catalog else "explicit --allow-id",
    }
    if args.catalog:
        report["catalog_validation"].update(
            catalog_id_count=len(catalog_item_ids),
            catalog_sha256=hashlib.sha256(catalog_bytes).hexdigest().upper(),
        )
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "confirmed_ground_items": report["confirmed_count"],
                "confirmed_surface_inventory_ids": report["surface_inventory_id_count"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
