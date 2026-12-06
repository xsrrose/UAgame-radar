"""Replay the bounded InventoryGridInfo schema observed in this game build."""

import argparse
import json
from pathlib import Path

from uagame_exports import read_object
from uagame_runtime_ids import load_jsonl
from uagame_inventory_common import replay_component
from uagame_udp_probe import BitError, BitReader


GRID_SIGNATURE = (17656, 0xC8A57D26)
FIELDS = {
    3: ("owner_actor", "object"), 4: ("parent_actor", "object"),
    5: ("parent_type", 2),
    6: ("grid_rows", "int"), 7: ("grid_columns", "int"),
    8: ("current_grid_rows", "int"), 9: ("current_grid_columns", "int"),
    10: ("start_grid_row", "int"), 11: ("start_grid_column", "int"),
    12: ("grid_row", "int"), 13: ("grid_column", "int"),
    14: ("container_index", "int"), 15: ("attach_position", 7),
    16: ("grid_is_rotated", 1), 17: ("server_frame_counter", 64),
    18: ("locked_by_character", "object"), 19: ("lock_types", "array"),
    20: ("is_rotated", 1),
}
SLOTS = {1: "primary", 2: "secondary", 3: "pistol", 6: "helmet",
         7: "body_armor", 10: "chest_rig", 19: "face_cover", 23: "pocket", 98: "no_owner"}


def decode_grid(data, bit_count, previous=None):
    reader = BitReader(data, bit_count)
    if reader.bit():
        raise BitError("property checksums are not supported by this schema")
    state = dict(previous or {})
    changes = []
    last = 0
    while True:
        handle = reader.packed_int("lsb")[0]
        if not handle:
            break
        if handle <= last or handle not in FIELDS:
            raise BitError(f"unsupported or unordered grid handle {handle}")
        last = handle
        name, kind = FIELDS[handle]
        start = reader.position
        if kind == "object":
            value = read_object(reader, [], exporting=False)
        elif kind == "int":
            value = reader.int32()
        elif kind == "array":
            length = reader.bits(16)
            if length > 1024:
                raise BitError("lock array exceeds supported bound")
            old = state.get(name, [])
            value = old[:length] + [None] * max(0, length - len(old))
            inner_last = 0
            while True:
                inner = reader.packed_int("lsb")[0]
                if not inner:
                    break
                if inner <= inner_last or inner > length:
                    raise BitError("invalid lock array inner handle")
                inner_last = inner
                value[inner - 1] = reader.bits(2)
        else:
            value = reader.bits(kind)
        state[name] = value
        changes.append({"handle": handle, "field": name, "value": value,
                        "payload_bit": start, "width": reader.position - start})
    if reader.remaining():
        raise BitError(f"grid payload has {reader.remaining()} trailing bits")
    return {"state": state, "changes": changes}


def build_report(exports, content):
    content = sorted(content, key=lambda row: row["packet_index"])
    actors = {}
    for row in content:
        actor = row.get("actor_guid")
        if actor is None:
            continue
        if row.get("open"):
            actors.pop(actor, None)
        if row.get("status", "parsed") != "parsed":
            continue
        if row.get("location") is not None:
            actors[actor] = {"actor_guid": actor,
                             "archetype_guid": row.get("archetype_guid"),
                             "archetype_short_name_index": row.get("archetype_short_name_index"),
                             "last_spawn_location": row["location"],
                             "location_packet_index": row["packet_index"]}

    def decode_event(data, bit_count, previous):
        decoded = decode_grid(data, bit_count, previous)
        state = decoded["state"]
        detached = (previous is not None and previous.get("owner_actor") not in (None, 0)
                    and state.get("owner_actor") == 0
                    and state.get("parent_actor") == 0
                    and state.get("attach_position") == 98)
        return {**decoded, "slot": SLOTS.get(state.get("attach_position")),
                "detached_from_character": detached,
                "previous_owner_actor": previous.get("owner_actor") if previous else None}

    report = replay_component(exports, content, signature=GRID_SIGNATURE, decode=decode_event)
    report.update({"qualification": "InventoryGridInfo wire state; packet-ordered signatures and component owner validation; no asset ID, rarity or armor level inferred",
                   "actors": list(actors.values())})
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exports", type=Path, required=True)
    parser.add_argument("--content", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = build_report(load_jsonl(args.exports), load_jsonl(args.content))
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"events": len(report["events"]), "errors": len(report["errors"]),
                      "detach_events": [{k: e[k] for k in ("packet_index", "actor_guid", "previous_owner_actor")}
                                        for e in report["events"] if e["detached_from_character"]]}))


if __name__ == "__main__":
    main()
