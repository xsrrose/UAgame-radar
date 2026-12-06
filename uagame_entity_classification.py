"""Classify replicated character teams and probable corpse-box actors.

Exports are applied in packet order; future signatures cannot classify earlier
payloads. Reopened actor channels start a fresh classification observation.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
from typing import Iterable

from uagame_content_probe import read_object_reference_rep_payload
from uagame_character_type import CHARACTER_SIGNATURES, read_character_type_prefix
from uagame_corpse import CORPSE_SIGNATURE, corpse_owner_type, decode_corpse_prefix
from uagame_replay_fields import decode_fields


REMOTE_CHARACTER_ARCHETYPE_GUID = 266425
REMOTE_CHARACTER_ARCHETYPE_SHORT_NAME = 113266
TEAM_COMPONENT_SHORT_NAME = 111810
TEAM_COMPONENT_CHECKSUM = 0xB5ACA90B
AI_WEAPON_TRACE_PATH = "SGCharacterAIWeaponTrace"

PROBABLE_CORPSE_ARCHETYPE_GUID = 270581
PROBABLE_CORPSE_ARCHETYPE_SHORT_NAME = 116586
CORPSE_UNIQUE_COMPONENT_SHORT_NAME, CORPSE_UNIQUE_COMPONENT_CHECKSUM = CORPSE_SIGNATURE


def load_jsonl(path: Path) -> Iterable[dict]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def _export_evidence(rows: Iterable[dict], evidence: dict | None = None) -> dict:
    if evidence is None:
        evidence = {name: defaultdict(dict) for name in (
            "team_components", "ai_trace_components", "corpse_components")}
        evidence["owners"] = {}
    team_components = evidence["team_components"]
    ai_trace_components = evidence["ai_trace_components"]
    corpse_components = evidence["corpse_components"]

    for row in rows:
        packet_index = row.get("packet_index")
        for entry in row.get("entries", []):
            actor_guid = entry.get("outer")
            object_guid = entry.get("guid")
            if not entry.get("path_source"):
                continue
            previous_owner = evidence["owners"].pop(object_guid, None)
            for components in (team_components, ai_trace_components, corpse_components):
                components.get(previous_owner, {}).pop(object_guid, None)
            if not actor_guid or not object_guid:
                continue
            evidence["owners"][object_guid] = actor_guid
            if (
                entry.get("short_name_index") == TEAM_COMPONENT_SHORT_NAME
                and entry.get("checksum") == TEAM_COMPONENT_CHECKSUM
            ):
                team_components[actor_guid][object_guid] = {
                    "component_object_guid": object_guid,
                    "export_packet_index": packet_index,
                }
            if entry.get("path") == AI_WEAPON_TRACE_PATH:
                ai_trace_components[actor_guid][object_guid] = (
                    {
                        "component_object_guid": object_guid,
                        "export_packet_index": packet_index,
                        "path": AI_WEAPON_TRACE_PATH,
                    }
                )
            if (
                entry.get("short_name_index") == CORPSE_UNIQUE_COMPONENT_SHORT_NAME
                and entry.get("checksum") == CORPSE_UNIQUE_COMPONENT_CHECKSUM
            ):
                corpse_components[actor_guid][object_guid] = {
                    "component_object_guid": object_guid,
                    "export_packet_index": packet_index,
                }

    return evidence


def _distance(left: list[float], right: list[float]) -> float:
    return math.sqrt(sum((a - b) ** 2 for a, b in zip(left, right)))


def build_report(
    export_rows: Iterable[dict],
    content_rows: Iterable[dict],
    *,
    local_team_actor_guid: int | None = None,
) -> dict:
    export_rows = sorted(export_rows, key=lambda row: row["packet_index"])
    signatures = {}
    export_cursor = 0
    evidence = _export_evidence([])
    from uagame_extended_state import load_schemas
    schemas = load_schemas()
    deaths = {}
    team_components = evidence["team_components"]
    ai_trace_components = evidence["ai_trace_components"]
    corpse_components = evidence["corpse_components"]

    characters: dict[int, dict] = {}
    corpses: dict[int, dict] = {}
    errors = []
    character_events = []

    for row in sorted(content_rows, key=lambda row: row["packet_index"]):
        while (export_cursor < len(export_rows)
               and export_rows[export_cursor]["packet_index"] <= row["packet_index"]):
            export = export_rows[export_cursor]
            for entry in export.get("entries", []):
                if entry.get("path_source"):
                    signatures[entry["guid"]] = entry
            _export_evidence([export], evidence)
            export_cursor += 1
        actor_guid = row.get("actor_guid")
        if actor_guid is None:
            continue
        if row.get("status", "parsed") != "parsed":
            deaths.pop(actor_guid, None)
            if actor_guid in corpses:
                corpses[actor_guid]['owner_link'] = None
                corpses[actor_guid]['actor_state'] = {}
                corpses[actor_guid]['corpse_state'] = {}
            if actor_guid in characters:
                character = characters[actor_guid]
                character["replicated_state"] = {}
                character["state_field_packets"] = {}
                character["character_type_value"] = None
                character["character_type_evidence"] = None
                character["team_actor_guid"] = None
                character["team_decode_packet_index"] = None
            continue
        if row.get("open"):
            deaths.pop(actor_guid, None)
            characters.pop(actor_guid, None)
            corpses.pop(actor_guid, None)
        archetype_guid = row.get("archetype_guid")
        archetype_signature = signatures.get(archetype_guid, {})
        signature = (archetype_signature.get("short_name_index"),
                     archetype_signature.get("checksum"))
        # A session NetGUID is not an asset identity. Short names remain build-specific.
        is_character = (signature in CHARACTER_SIGNATURES or
                        row.get("archetype_short_name_index") == REMOTE_CHARACTER_ARCHETYPE_SHORT_NAME)
        if is_character:
            character = characters.setdefault(
                actor_guid,
                {
                    "actor_guid": actor_guid,
                    "archetype_guid": archetype_guid,
                    "archetype_short_name_index": row.get(
                        "archetype_short_name_index"
                    ),
                    "spawn_packet_index": row.get("packet_index"),
                    "location": row.get("location"),
                    "team_component_object_guid": None,
                    "team_actor_guid": None,
                    "team_decode_packet_index": None,
                    "character_type_value": None,
                    "character_type_evidence": None,
                    "replicated_state": {},
                    "state_field_packets": {},
                    "channel_open_packet_index": row["packet_index"],
                    "channel_closed": False,
                },
            )
            if row.get("location") is not None:
                character["location"] = row["location"]
                character["spawn_packet_index"] = min(
                    character["spawn_packet_index"], row["packet_index"]
                )
            character["ai_family_evidence"] = {
                "has_sg_character_ai_weapon_trace": bool(ai_trace_components.get(actor_guid)),
                "component_object_guids": sorted(ai_trace_components.get(actor_guid, {})),
            }
            for block in row.get("blocks", []):
                if (signature in CHARACTER_SIGNATURES and block.get("is_actor")
                        and block.get("has_rep_layout") and block.get("payload_bits")):
                    try:
                        decoded_type = read_character_type_prefix(
                            bytes.fromhex(block["payload_hex"]), block["payload_bits"])
                        delta = decoded_type["state"]
                        if delta:
                            # Movement updates replace the optional angular-velocity field too.
                            if "rep_physics" in delta and not delta["rep_physics"]:
                                character["replicated_state"].pop("angular_velocity_degrees_s", None)
                                character["state_field_packets"].pop("angular_velocity_degrees_s", None)
                            character["replicated_state"].update(delta)
                            character["state_field_packets"].update({name: row["packet_index"] for name in delta})
                            character_events.append({"actor_guid": actor_guid,
                                "packet_index": row["packet_index"],
                                "channel_open_packet_index": character["channel_open_packet_index"],
                                "state": dict(character["replicated_state"]),
                                "changes": decoded_type["changes"],
                                "field_packets": dict(character["state_field_packets"]),
                                "logical_payload_start_bit": block.get("payload_start_bit"),
                                "sources": row.get("sources", [])})
                        if decoded_type["type_observed"]:
                            character["character_type_value"] = decoded_type["character_type_value"]
                            character["character_type_evidence"] = {
                                **decoded_type, "packet_index": row["packet_index"],
                                "logical_payload_start_bit": block.get("payload_start_bit"),
                                "sources": row.get("sources", []),
                                "qualification": "SDK-ordered RepLayout prefix; tail not fully decoded",
                            }
                    except ValueError as exc:
                        character["replicated_state"] = {}
                        character["state_field_packets"] = {}
                        character["character_type_value"] = None
                        character["character_type_evidence"] = None
                        errors.append({"packet_index": row["packet_index"], "actor_guid": actor_guid,
                                       "schema": "character_type", "error": str(exc)})
                object_guid = block.get("object_guid")
                death_identity = signatures.get(object_guid, {})
                if (death_identity.get('outer') == actor_guid and
                        (death_identity.get('short_name_index'), death_identity.get('checksum'))
                        == (111801, 0x418C8E52)):
                    if block.get('deleted'):
                        deaths.pop(actor_guid, None)
                    elif block.get('has_rep_layout') and block.get('payload_bits'):
                        try:
                            decoded = decode_fields(bytes.fromhex(block['payload_hex']),
                                block['payload_bits'], schemas['SGCharacterDeathComponent'],
                                deaths.get(actor_guid, {}).get('state'))
                            deaths[actor_guid] = {**decoded, 'packet_index': row['packet_index'],
                                'component_object_guid': object_guid,
                                'component_identity': dict(death_identity)}
                        except ValueError as exc:
                            deaths.pop(actor_guid, None)
                            errors.append({'packet_index': row['packet_index'], 'actor_guid': actor_guid,
                                           'schema': 'death', 'error': str(exc)})
                if block.get('deleted') and object_guid == character.get('team_component_object_guid'):
                    character['team_actor_guid'] = None
                    character['team_decode_packet_index'] = None
                    character['team_component_object_guid'] = None
                    continue
                if object_guid not in team_components.get(actor_guid, {}):
                    continue
                if not block.get("payload_bits") or block.get("has_rep_layout") is False:
                    continue
                try:
                    decoded = read_object_reference_rep_payload(
                        bytes.fromhex(block["payload_hex"]), block["payload_bits"])
                    if decoded["property_checksum_enabled"] or decoded["handle"] != 3:
                        raise ValueError("unexpected team reference schema")
                except ValueError as exc:
                    character["team_actor_guid"] = None
                    errors.append({"packet_index": row["packet_index"], "actor_guid": actor_guid,
                                   "schema": "team", "error": str(exc)})
                    continue
                character["team_component_object_guid"] = object_guid
                character["team_actor_guid"] = decoded["object_guid"]
                character["team_decode_packet_index"] = row["packet_index"]
            if row.get("close"):
                character["channel_closed"] = True
                character["channel_close_packet_index"] = row["packet_index"]

        if (row.get("archetype_short_name_index") == PROBABLE_CORPSE_ARCHETYPE_SHORT_NAME
                or corpse_components.get(actor_guid)):
            corpse = corpses.setdefault(
                actor_guid,
                {
                    "actor_guid": actor_guid,
                    "archetype_guid": archetype_guid,
                    "archetype_short_name_index": row.get(
                        "archetype_short_name_index"
                    ),
                    "spawn_packet_index": row.get("packet_index"),
                    "location": row.get("location"),
                    "unique_component_object_guid": None,
                    "actor_rep_payload": None,
                    "corpse_state": {},
                    "corpse_evidence": [],
                    "empty_component_blocks": 0,
                    "actor_state": {},
                    "owner_link": None,
                },
            )
            if row.get("location") is not None:
                corpse["location"] = row["location"]
            for block in row.get("blocks", []):
                object_guid = block.get("object_guid")
                if object_guid in corpse_components.get(actor_guid, {}):
                    corpse["unique_component_object_guid"] = object_guid
                    if block.get("deleted"):
                        corpse["corpse_state"] = {}
                        corpse['owner_link'] = None
                    elif not block.get("payload_bits"):
                        corpse["empty_component_blocks"] += 1
                    elif block.get("has_rep_layout"):
                        try:
                            decoded = decode_corpse_prefix(bytes.fromhex(block["payload_hex"]),
                                                           block["payload_bits"], corpse["corpse_state"])
                            corpse["corpse_state"] = decoded["state"]
                            corpse["corpse_evidence"].append({**decoded, "packet_index": row["packet_index"],
                                "logical_payload_start_bit": block.get("payload_start_bit")})
                        except ValueError as exc:
                            corpse["corpse_state"] = {}
                            errors.append({"packet_index": row["packet_index"], "actor_guid": actor_guid,
                                           "schema": "corpse", "error": str(exc)})
                if block.get("is_actor") and block.get("has_rep_layout"):
                    corpse["actor_rep_payload"] = {
                        "first_rep_handle": block.get("first_rep_handle"),
                        "payload_bits": block.get("payload_bits"),
                        "payload_hex": block.get("payload_hex"),
                    }
                    if block.get('payload_bits') and corpse_components.get(actor_guid):
                        try:
                            decoded = decode_fields(bytes.fromhex(block['payload_hex']),
                                block['payload_bits'], schemas['SGInventory'],
                                corpse['actor_state'], prefix=True)
                            corpse['actor_state'] = decoded['state']
                            if any(c['field'] == 'Owner' for c in decoded['changes']):
                                corpse['owner_link'] = None
                            owner = decoded['state'].get('Owner')
                            victim = characters.get(owner, {})
                            death = deaths.get(owner, {})
                            valid_death = (death.get('state', {}).get('DeathInfo.bIsDead') is True
                                and signatures.get(death.get('component_object_guid')) == death.get('component_identity'))
                            if valid_death and victim.get('character_type_evidence'):
                                corpse['owner_link'] = {
                                    'actor_guid': owner, 'packet_index': row['packet_index'],
                                    'death_packet_index': death['packet_index'],
                                    'character_type_packet_index': victim['character_type_evidence']['packet_index'],
                                    'dead_character_type': victim['character_type_value'],
                                    'channel_open_packet_index': victim['channel_open_packet_index'],
                                    'source': 'corpse Actor.Owner + explicit DeathInfo.bIsDead + CachedCharacterType',
                                }
                        except ValueError as exc:
                            corpse['actor_state'] = {}
                            corpse['owner_link'] = None
                            errors.append({'packet_index': row['packet_index'], 'actor_guid': actor_guid,
                                           'schema': 'corpse_actor_owner', 'error': str(exc)})

    team_groups: dict[int, list[int]] = defaultdict(list)
    for character in characters.values():
        actor_guid = character["actor_guid"]
        if (character.get('team_component_object_guid') is not None
                and character['team_component_object_guid'] not in team_components.get(actor_guid, {})):
            character['team_actor_guid'] = None
            character['team_decode_packet_index'] = None
            character['team_component_object_guid'] = None
        has_ai_trace = character["ai_family_evidence"]["has_sg_character_ai_weapon_trace"]
        character["classification"] = (
            "probable_ai_character_family"
            if has_ai_trace
            else "remote_character_type_unresolved"
        )
        character["is_ai"] = None
        character["is_boss"] = None
        if character["character_type_evidence"]:
            decoded_type = character["character_type_evidence"]
            for name in ("classification", "character_type", "is_ai", "is_boss"):
                character[name] = decoded_type[name]
        character["is_local_team"] = (
            character["team_actor_guid"] == local_team_actor_guid
            if character["team_actor_guid"] not in (None, 0) and local_team_actor_guid not in (None, 0)
            else None
        )
        if character["team_actor_guid"] not in (None, 0):
            team_groups[character["team_actor_guid"]].append(actor_guid)

    character_list = sorted(
        characters.values(), key=lambda item: (item["spawn_packet_index"], item["actor_guid"])
    )
    corpse_list = sorted(
        corpses.values(), key=lambda item: (item["spawn_packet_index"], item["actor_guid"])
    )
    located_characters = [item for item in character_list if item.get("location")]
    for corpse in corpse_list:
        nearest = None
        if corpse.get("location") and located_characters:
            candidate = min(
                located_characters,
                key=lambda item: _distance(corpse["location"], item["location"]),
            )
            nearest = {
                "actor_guid": candidate["actor_guid"],
                "team_actor_guid": candidate["team_actor_guid"],
                "spawn_location_distance_cm": round(
                    _distance(corpse["location"], candidate["location"]), 1
                ),
            }
        corpse["nearest_remote_character_spawn"] = nearest
        corpse["classification"] = ("corpse_container" if corpse["unique_component_object_guid"]
                                    else "probable_corpse_box_family")
        corpse["box_owner_type"] = corpse_owner_type(corpse["corpse_state"])
        corpse["type_status"] = ("explicit_wire_value" if "dead_character_type" in corpse["corpse_state"]
                                  else "not_observed_no_default_inferred")
        link = corpse.get('owner_link')
        if link:
            explicit = corpse['corpse_state'].get('dead_character_type')
            if explicit is not None and explicit != link['dead_character_type']:
                corpse['box_owner_type'] = 'unresolved_dead_character_type'
                corpse['type_status'] = 'conflicting_explicit_and_owner_type'
            elif explicit is None:
                corpse['box_owner_type'] = corpse_owner_type(link)
                corpse['type_status'] = 'verified_dead_owner_reference'

    local_matches = [
        item["actor_guid"] for item in character_list if item["is_local_team"]
    ]
    probable_ai = [
        item for item in character_list
        if item["classification"] == "probable_ai_character_family"
    ]
    decoded_teams = [
        item for item in character_list if item["team_actor_guid"] is not None
    ]

    return {
        "schema_version": 2,
        "observation_policy": "latest actor-channel observation; exports visible through its packet only; not a current visibility list",
        "local_team_actor_guid": local_team_actor_guid,
        "remote_character_family": {
            "archetype_guid": REMOTE_CHARACTER_ARCHETYPE_GUID,
            "archetype_short_name_index": REMOTE_CHARACTER_ARCHETYPE_SHORT_NAME,
            "count": len(character_list),
            "team_reference_decoded_count": len(decoded_teams),
            "probable_ai_count": len(probable_ai),
            "verified_ai_count": sum(item["is_ai"] is True for item in character_list),
            "verified_player_count": sum(item["is_ai"] is False for item in character_list),
            "unknown_type_count": sum(item["is_ai"] is None for item in character_list),
            "local_team_match_count": len(local_matches),
            "local_team_actor_matches": local_matches,
            "classification_qualification": (
                "Verified types use CachedCharacterType handle 51, not component presence. "
                "The legacy family key also includes local characters. Unknown is not false."
            ),
            "characters": character_list,
        },
        "team_reference_signature": {
            "short_name_index": TEAM_COMPONENT_SHORT_NAME,
            "checksum": f"0x{TEAM_COMPONENT_CHECKSUM:08X}",
            "rep_handle": 3,
            "payload_bits": 33,
        },
        "team_groups": {
            str(team_guid): sorted(actor_guids)
            for team_guid, actor_guids in sorted(team_groups.items())
        },
        "probable_corpse_box_family": {
            "archetype_guid": PROBABLE_CORPSE_ARCHETYPE_GUID,
            "archetype_short_name_index": PROBABLE_CORPSE_ARCHETYPE_SHORT_NAME,
            "unique_component_signature": {
                "short_name_index": CORPSE_UNIQUE_COMPONENT_SHORT_NAME,
                "checksum": f"0x{CORPSE_UNIQUE_COMPONENT_CHECKSUM:08X}",
            },
            "count": len(corpse_list),
            "classification_qualification": (
                "CorpseContainer component bound by SDK property checksum with ActorComponent "
                "base 0xCAAAEE3E. Classification uses explicit DeadCharacterType or "
                "Actor.Owner linked to a preceding explicit death and character type; "
                "empty component payloads do not establish an asset default. Legacy report key retained."
            ),
            "actors": corpse_list,
        },
        "errors": errors,
        "character_state_events": character_events,
        "character_state_qualification": (
            "RepMovement location in cm, actor yaw separate from view yaw; crouch and raw movement mode only. "
            "Sparse state within an observed channel; per-field packet provenance; not a current visibility guarantee. "
            "Legacy location remains spawn location. Local autonomous-pawn movement may not be sent in this schema."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exports", type=Path, required=True)
    parser.add_argument("--content", type=Path, required=True)
    parser.add_argument("--local-team", type=int)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = build_report(
        load_jsonl(args.exports),
        load_jsonl(args.content),
        local_team_actor_guid=args.local_team,
    )
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "remote_characters": report["remote_character_family"]["count"],
                "team_references": report["remote_character_family"][
                    "team_reference_decoded_count"
                ],
                "probable_ai": report["remote_character_family"]["probable_ai_count"],
                "local_team_matches": report["remote_character_family"][
                    "local_team_match_count"
                ],
                "probable_corpse_boxes": report["probable_corpse_box_family"][
                    "count"
                ],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
