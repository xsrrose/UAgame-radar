"""Decode the SGCharacter RepLayout prefix through CachedCharacterType.

Handles follow the SDK inheritance order. Native-net-serialized FVector and
FRotator consume one handle; FRepRootMotionMontage expands into twelve handles.
Only the two captured archetype signatures are enabled for this build.
"""

import math
import struct

from uagame_exports import read_object
from uagame_udp_probe import BitError, BitReader, read_fname


CHARACTER_SIGNATURES = {(113266, 0x10E31882), (115597, 0xB72C3311)}
CHARACTER_TYPES = {
    0: "None", 1: "PMC", 2: "SCAV", 3: "AI_SCAV", 4: "AI_SCAV_BOSS",
    5: "AI_PMC", 6: "AI_ELIT", 7: "BOSS", 8: "AI_SCAV_Follower",
    9: "AI_Animal", 10: "AI_Zombie_Normal", 11: "AI_Zombie_ELIT",
    12: "AI_Zombie_BOSS",
}


def unpack_view_info(value):
    # OnRep_PlayerViewInfo, captured build RVA 0x1215ACC.
    return {"view_pitch_degrees": (value & 0xFFFF) * 360.0 / 65536,
            "view_yaw_degrees": (value >> 16) * 360.0 / 65536}


def classify_character_type(value):
    name = CHARACTER_TYPES.get(value)
    if value in (1, 2):
        return {"character_type": name, "is_ai": False, "is_boss": False,
                "classification": "player"}
    if value in range(3, 13):
        return {"character_type": name, "is_ai": True,
                "is_boss": value in (4, 7, 12), "classification": "ai"}
    return {"character_type": name, "is_ai": None, "is_boss": None,
            "classification": "unknown"}


def packed_vector(reader, maximum=24):
    width = reader.serialize_int(maximum) + 2
    bias = 1 << (width - 1)
    return [reader.bits(width) - bias for _ in range(3)]


def read_movement(reader):
    flags = reader.bits(2)
    location = [value / 100.0 for value in packed_vector(reader, 30)]
    rotation = [reader.bits(8) * 360.0 / 256 if reader.bit() else 0.0 for _ in range(3)]
    velocity = packed_vector(reader)
    result = {"location_cm": location, "rotation_degrees": rotation,
              "yaw_degrees": rotation[1], "velocity_cm_s": velocity,
              "simulated_physics_sleep": bool(flags & 1), "rep_physics": bool(flags & 2)}
    if flags & 2:
        result["angular_velocity_degrees_s"] = packed_vector(reader)
    return result


def read_character_type_prefix(data, bit_count):
    reader = BitReader(data, bit_count)
    if reader.bit():
        raise BitError("character property checksums are not supported")
    last = 0
    references = {}
    state = {}
    changes = []
    while True:
        handle = reader.packed_int("lsb")[0]
        if not handle:
            if reader.remaining():
                raise BitError("trailing bits after character RepLayout terminator")
            return {"type_observed": False, "references": references,
                    "state": state, "changes": changes}
        if handle <= last:
            raise BitError("unordered character RepLayout handle")
        last = handle
        if handle > 51:
            return {"type_observed": False, "references": references,
                    "state": state, "changes": changes,
                    "opaque_tail_bits": reader.remaining()}
        start = reader.position
        if handle == 51:
            value = reader.bits(4)
            if value not in CHARACTER_TYPES:
                raise BitError(f"invalid ECharacterType {value}")
            # Validate the next handle without interpreting unrelated tail data.
            next_handle = reader.packed_int("lsb")[0]
            if next_handle and next_handle <= handle:
                raise BitError("unordered handle after CachedCharacterType")
            if not next_handle and reader.remaining():
                raise BitError("trailing bits after character RepLayout terminator")
            return {"type_observed": True, "character_type_value": value,
                    **classify_character_type(value), "payload_bit": start,
                    "width": 4, "rep_handle": handle, "references": references,
                    "state": state, "changes": changes,
                    "opaque_tail_bits": reader.remaining(),
                    "next_rep_handle": next_handle}
        if handle in (1, 2, 3, 4, 23, 24, 25, 31, 32, 35, 42, 43):
            value = bool(reader.bit())
            if handle == 31:
                state["is_crouched"] = value
                changes.append({"handle": handle, "field": "is_crouched", "value": value,
                                "payload_bit": start, "width": 1})
        elif handle in (7, 12, 13, 15, 17, 18, 19, 26, 36, 40):
            value = read_object(reader, [], exporting=False)
            if handle in (13, 17, 18):
                references[{13: "owner", 17: "player_state", 18: "controller"}[handle]] = value
        elif handle in (5, 14, 50):
            reader.bits(2)
        elif handle in (16, 30):
            value = reader.bits(8)
            if handle == 30:
                state["movement_mode_raw"] = value
                changes.append({"handle": handle, "field": "movement_mode_raw", "value": value,
                                "payload_bit": start, "width": 8})
        elif handle in (27, 28, 29, 33, 34, 37, 47, 48, 49):
            value = reader.bits(32)
            if handle == 47:
                view = unpack_view_info(value)
                state.update(view)
                changes.append({"handle": handle, "field": "packed_view_info",
                                "value": value, "decoded": view,
                                "payload_bit": start, "width": 32})
            if handle in (48, 49):
                value = struct.unpack("<f", value.to_bytes(4, "little"))[0]
                if not math.isfinite(value):
                    raise BitError("non-finite player view angle")
                name = "view_pitch_degrees" if handle == 48 else "view_yaw_degrees"
                state[name] = value
                changes.append({"handle": handle, "field": name, "value": value,
                                "payload_bit": start, "width": 32})
        elif handle in (11, 20, 41):
            read_fname(reader, "lsb")
        elif handle in (8, 9, 21, 38, 45, 46):
            packed_vector(reader)
        elif handle in (10, 22, 39):
            for _ in range(3):
                if reader.bit():
                    reader.bits(16)
        elif handle == 6:
            movement = read_movement(reader)
            state.update(movement)
            changes.append({"handle": handle, "field": "replicated_movement", "value": movement,
                            "payload_bit": start, "width": reader.position - start})
        else:
            raise BitError(f"unsupported character prefix handle {handle}")
