"""Decode the observed common-inventory prefix, without asset-default guesses."""

import math
import struct

from uagame_udp_probe import BitError, BitReader


COMMON_SIGNATURE = (17651, 0x4FEA5B77)
FIELDS = {
    1: ("replicates", "bool"), 2: ("is_active", "bool"),
    3: ("max_total_count", "int"), 4: ("total_count", "int"),
    5: ("durability", "float"), 6: ("durability_max", "float"),
    7: ("fs_break_list", "int"),
}


def decode_common(data, bit_count, previous=None):
    reader = BitReader(data, bit_count)
    if reader.bit():
        raise BitError("common-inventory property checksums are unsupported")
    state = dict(previous or {})
    changes = []
    last = 0
    while True:
        handle = reader.packed_int("lsb")[0]
        if not handle:
            if reader.remaining():
                raise BitError("trailing bits after common-inventory terminator")
            return {"state": state, "changes": changes, "opaque_tail_bits": 0}
        if handle <= last:
            raise BitError("unordered common-inventory handle")
        if handle not in FIELDS:
            return {"state": state, "changes": changes,
                    "next_rep_handle": handle, "opaque_tail_bits": reader.remaining()}
        last = handle
        name, kind = FIELDS[handle]
        start = reader.position
        if kind == "bool":
            value = bool(reader.bit())
        elif kind == "int":
            value = reader.int32()
        else:
            value = struct.unpack("<f", reader.bits(32).to_bytes(4, "little"))[0]
            if not math.isfinite(value) or value < 0:
                raise BitError("invalid common-inventory durability")
        if name in ("max_total_count", "total_count") and value < 0:
            raise BitError("negative common-inventory count")
        state[name] = value
        changes.append({"handle": handle, "field": name, "value": value,
                        "payload_bit": start, "width": reader.position - start})


def replay_component(exports, content, *, signature, decode):
    exports = sorted(exports, key=lambda row: row["packet_index"])
    cursor = 0
    signatures = {}
    states = {}
    events = []
    errors = []
    lifecycle = []

    def invalidate(actor, packet, reason, obj=None):
        lifecycle.append({'packet_index': packet, 'actor_guid': actor,
                          'component_object_guid': obj, 'reason': reason,
                          'event_order': len(events)})
    for row in sorted(content, key=lambda row: row["packet_index"]):
        while cursor < len(exports) and exports[cursor]["packet_index"] <= row["packet_index"]:
            for entry in exports[cursor].get("entries", []):
                if not entry.get("path_source"):
                    continue
                obj = entry["guid"]
                identity = (entry.get("outer"), entry.get("short_name_index"), entry.get("checksum"))
                if signatures.get(obj) != identity:
                    for old_actor, old_obj in states:
                        if old_obj == obj:
                            invalidate(old_actor, exports[cursor]['packet_index'], 'object_rebound', obj)
                    states = {k: v for k, v in states.items() if k[1] != obj}
                signatures[obj] = identity
            cursor += 1
        actor = row.get("actor_guid")
        if actor is None:
            continue
        if row.get("open") or row.get("status", "parsed") != "parsed":
            invalidate(actor, row['packet_index'], 'open' if row.get('open') else 'content_error')
            states = {k: v for k, v in states.items() if k[0] != actor}
        if row.get("status", "parsed") != "parsed":
            continue
        for block in row.get("blocks", []):
            obj = block.get("object_guid")
            key = (actor, obj)
            if block.get("deleted"):
                invalidate(actor, row['packet_index'], 'object_deleted', obj)
                states.pop(key, None)
                continue
            if (signatures.get(obj) != (actor, *signature)
                    or not block.get("has_rep_layout") or not block.get("payload_bits")):
                continue
            provenance = {"packet_index": row["packet_index"], "actor_guid": actor,
                          "component_object_guid": obj,
                          "logical_payload_start_bit": block.get("payload_start_bit"),
                          "sources": row.get("sources", [])}
            try:
                decoded = decode(bytes.fromhex(block["payload_hex"]),
                                 block["payload_bits"], states.get(key))
            except ValueError as exc:
                invalidate(actor, row['packet_index'], 'decode_error', obj)
                states.pop(key, None)
                errors.append({**provenance, "error": str(exc)})
                continue
            states[key] = decoded["state"]
            events.append({**provenance, **decoded})
        if row.get("close"):
            invalidate(actor, row['packet_index'], 'close')
            states = {k: v for k, v in states.items() if k[0] != actor}
    return {"schema_version": 2, "events": events, "errors": errors, "lifecycle": lifecycle}


def build_report(exports, content):
    report = replay_component(exports, content, signature=COMMON_SIGNATURE, decode=decode_common)
    report["qualification"] = "raw wire durability/count prefix; no UI scaling, rarity, armor level or absent defaults inferred; tail may be opaque"
    return report
