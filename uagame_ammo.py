"""Decode the observed ContainDataListForRep prefix, retaining sparse deltas.

The signature is build-specific. Other replicated properties following this
array remain opaque; successful prefix decoding is not full-block validation.
"""

import argparse
import json
from pathlib import Path

from uagame_runtime_ids import load_jsonl
from uagame_udp_probe import BitError, BitReader


AMMO_SIGNATURE = (111779, 0x48765633)


def decode_ammo_prefix(data, bit_count, previous=None):
    reader = BitReader(data, bit_count)
    if reader.bit():
        raise BitError("property checksums are not supported by this schema")
    if reader.packed_int("lsb")[0] != 3:
        raise BitError("expected ContainDataListForRep handle 3")
    length = reader.bits(16)
    if length > 1024:
        raise BitError("ammunition array exceeds supported bound")
    # Copy before applying: a truncated or malformed update must be atomic.
    entries = [dict(previous[i]) if previous and i < len(previous) else
               {"bullet_item_id": None, "stack_count": None}
               for i in range(length)]
    changes = []
    last_handle = 0
    while True:
        handle = reader.packed_int("lsb")[0]
        if not handle:
            break
        if handle <= last_handle or handle > length * 2:
            raise BitError(f"invalid ammunition array inner handle {handle}")
        last_handle = handle
        index, field = divmod(handle - 1, 2)
        start = reader.position
        name = "bullet_item_id" if field == 0 else "stack_count"
        value = reader.bits(64) if field == 0 else reader.int32()
        if field == 1 and value < 0:
            raise BitError("negative ammunition stack count")
        changes.append({"index": index, "field": name, "value": value,
                        "payload_bit": start, "width": 64 if field == 0 else 32})
        entries[index][name] = value
    complete = all(e["bullet_item_id"] is not None and e["stack_count"] is not None
                   for e in entries)
    return {"entries": entries, "changes": changes, "complete_baseline": complete,
            "total_rounds": sum(e["stack_count"] for e in entries)
            if all(e["stack_count"] is not None for e in entries) else None,
            "consumed_prefix_bits": reader.position,
            "opaque_tail_bits": reader.remaining()}


def build_report(exports, content):
    exports = sorted(exports, key=lambda row: row['packet_index'])
    signatures = {}
    cursor = 0
    states = {}
    events = []
    errors = []
    skipped = 0
    for row in sorted(content, key=lambda row: row['packet_index']):
        while cursor < len(exports) and exports[cursor]['packet_index'] <= row['packet_index']:
            for entry in exports[cursor].get('entries', []):
                if not entry.get('path_source'):
                    continue
                obj = entry['guid']
                identity = (entry.get('outer'), entry.get('short_name_index'), entry.get('checksum'))
                if signatures.get(obj) != identity:
                    states = {k: v for k, v in states.items() if k[1] != obj}
                signatures[obj] = identity
            cursor += 1
        actor = row.get("actor_guid")
        if row.get("open") or row.get('status', 'parsed') != 'parsed':
            states = {key: value for key, value in states.items() if key[0] != actor}
        if row.get('status', 'parsed') != 'parsed':
            continue
        for block in row.get("blocks", []):
            obj = block.get("object_guid")
            key = (actor, obj)
            if block.get("deleted"):
                states.pop(key, None)
                continue
            if signatures.get(obj) != (actor, *AMMO_SIGNATURE):
                continue
            if not block.get("has_rep_layout"):
                continue
            if block.get("first_rep_handle") != 3:
                skipped += 1
                # A lower handle could conceal an array update we cannot read.
                if (block.get("first_rep_handle") or 0) < 3:
                    states.pop(key, None)
                continue
            provenance = {"packet_index": row["packet_index"], "actor_guid": actor,
                          "component_object_guid": obj,
                          "logical_payload_start_bit": block["payload_start_bit"],
                          "sources": row.get("sources", [])}
            previous = states.get(key)
            try:
                decoded = decode_ammo_prefix(bytes.fromhex(block["payload_hex"]),
                                             block["payload_bits"], previous)
            except (BitError, ValueError) as exc:
                states.pop(key, None)
                errors.append({**provenance, "error": str(exc)})
                continue
            states[key] = decoded["entries"]
            before = (sum(e["stack_count"] for e in previous)
                      if previous is not None and
                      all(e["stack_count"] is not None for e in previous) else None)
            events.append({**provenance, **decoded, "previous_total_rounds": before,
                           "round_delta": decoded["total_rounds"] - before
                           if before is not None and decoded["total_rounds"] is not None
                           else None})
        if row.get("close"):
            states = {key: value for key, value in states.items() if key[0] != actor}
    return {"schema_version": 1,
            "schema": "ContainDataListForRep: TArray<FBulletContainerInfo>",
            "signature": {"short_name_index": AMMO_SIGNATURE[0],
                          "checksum": hex(AMMO_SIGNATURE[1])},
            "qualification": "wire array prefix only; local ownership and capacity not inferred",
            "events": events, "errors": errors, "other_property_blocks": skipped}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exports", type=Path, required=True)
    parser.add_argument("--content", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = build_report(load_jsonl(args.exports), load_jsonl(args.content))
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(json.dumps({"events": len(report["events"]), "errors": report["errors"],
                      "changes": [{k: e[k] for k in ("packet_index", "actor_guid",
                                   "previous_total_rounds", "total_rounds", "round_delta")}
                                  for e in report["events"] if e["round_delta"]]}))


if __name__ == "__main__":
    main()
