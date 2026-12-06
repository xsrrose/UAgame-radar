"""Decode the verified CorpseContainer prefix without inventing asset defaults."""

from uagame_character_type import CHARACTER_TYPES, classify_character_type
from uagame_udp_probe import BitError, BitReader


CORPSE_SIGNATURE = (116581, 0xFB9F3724)


def decode_corpse_prefix(data, bit_count, previous=None):
    reader = BitReader(data, bit_count)
    if reader.bit():
        raise BitError("corpse property checksums are unsupported")
    state = dict(previous or {})
    changes = []
    fields = {1: ("replicates", 1), 2: ("is_active", 1),
              3: ("dead_character_type", 4), 4: ("dead_character_gid", 64),
              5: ("dead_character_team_id", 32), 6: ("killer_character_gid", 64),
              7: ("killer_character_type", 4)}
    last = 0
    while True:
        handle = reader.packed_int("lsb")[0]
        if not handle:
            if reader.remaining():
                raise BitError("trailing bits after corpse terminator")
            return {"state": state, "changes": changes, "opaque_tail_bits": 0}
        if handle <= last:
            raise BitError("unordered corpse handle")
        if handle not in fields:
            return {"state": state, "changes": changes, "next_rep_handle": handle,
                    "opaque_tail_bits": reader.remaining()}
        last = handle
        name, width = fields[handle]
        start = reader.position
        value = reader.int32() if width == 32 else reader.bits(width)
        if width == 1:
            value = bool(value)
        if width == 4 and value not in CHARACTER_TYPES:
            raise BitError("invalid corpse ECharacterType")
        if handle == 6 and value >= (1 << 63):
            value -= 1 << 64
        state[name] = value
        changes.append({"handle": handle, "field": name, "value": value,
                        "payload_bit": start, "width": width})


def corpse_owner_type(state):
    classification = classify_character_type(state.get("dead_character_type"))
    if classification["is_ai"] is True:
        return "ai_corpse"
    if classification["is_ai"] is False:
        return "player_corpse"
    return "unresolved_dead_character_type"
