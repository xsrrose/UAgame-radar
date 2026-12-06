"""Decode SGInventoryDropComponent; distinguish drop evidence from ownership."""

import math
import struct

from uagame_inventory_common import replay_component
from uagame_ownership import preceding_ownership
from uagame_udp_probe import BitError, BitReader


DROP_SIGNATURE = (108315, 0x3058E8D7)
FIELDS = {
    1: ("replicates", "bool"), 2: ("is_active", "bool"),
    3: ("fallback_rotation_xyz", "quat"), 4: ("fallback_location", "vector"),
    5: ("fallback_scale", "vector"),
    6: ("drop_rotation_xyz", "quat"), 7: ("drop_location", "vector"),
    8: ("drop_scale", "vector"), 9: ("should_drop", "bool"),
    10: ("drop_count", "int"), 11: ("momentum", "vector"),
    12: ("with_physics", "bool"), 13: ("drop_type", "enum"),
}


def decode_drop(data, bit_count, previous=None):
    reader = BitReader(data, bit_count)
    if reader.bit():
        raise BitError("drop property checksums are unsupported")
    state = dict(previous or {})
    changes = []
    last = 0
    while True:
        handle = reader.packed_int("lsb")[0]
        if not handle:
            break
        if handle <= last or handle not in FIELDS:
            raise BitError(f"unsupported or unordered drop handle {handle}")
        last = handle
        name, kind = FIELDS[handle]
        start = reader.position
        if kind in ("vector", "quat"):
            # FVector uses raw float triples here; FQuat transmits normalized XYZ.
            value = [struct.unpack("<f", reader.bits(32).to_bytes(4, "little"))[0]
                     for _ in range(3)]
            if not all(math.isfinite(v) for v in value):
                raise BitError("non-finite drop transform")
            if kind == "quat" and sum(v * v for v in value) > 1.0001:
                raise BitError("invalid normalized drop quaternion")
        elif kind == "bool":
            value = bool(reader.bit())
        elif kind == "int":
            value = reader.int32()
        else:
            value = reader.bits(2)
            if value > 2:
                raise BitError("invalid EInventoryDropType")
        state[name] = value
        changes.append({"handle": handle, "field": name, "value": value,
                        "payload_bit": start, "width": reader.position - start})
    if reader.remaining():
        raise BitError("trailing bits after drop terminator")
    return {"state": state, "changes": changes}


def build_report(exports, content, grid_events, grid_lifecycle=()):
    report = replay_component(exports, content, signature=DROP_SIGNATURE, decode=decode_drop)
    for event, grid in preceding_ownership(report['events'],
                                          {'events': grid_events, 'lifecycle': grid_lifecycle}):
        state = event["state"]
        ownership = grid["state"] if grid else {}
        ownerless = (ownership.get("owner_actor") == 0
                     and ownership.get("parent_actor") == 0
                     and ownership.get("attach_position") == 98)
        has_drop = state.get("should_drop") is True and "drop_location" in state
        event["ground_state"] = (
            "ownerless_drop_observed" if has_drop and ownerless else
            "owned_inventory" if ownership.get("owner_actor") not in (None, 0) else
            "unresolved")
        event["ownership_packet_index"] = grid["packet_index"] if grid else None
        event["owner_actor"] = ownership.get("owner_actor")
        event["parent_actor"] = ownership.get("parent_actor")
    report["qualification"] = (
        "observed drop transform in cm plus latest preceding grid state within its lifetime; not a current visibility list; "
        "drop_count is raw DropTransformInfo.Count, not established item quantity; asset ID and rarity remain unresolved")
    return report
