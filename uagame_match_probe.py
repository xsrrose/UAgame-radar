"""Build a conservative match evidence report from decrypted UAGame captures.

Only values derived from the wire are marked verified. User-provided labels are
kept separately so they can be used to recover RepLayout field mappings later.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

from tgcp_kind2_decrypt import _protobuf_fields, business_payload


def load_jsonl(path: Path):
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def allocation_from_tgcp(rows):
    for row in rows:
        if row.get("direction") != "s2c" or row.get("command") != "0x4013":
            continue
        try:
            payload = business_payload(base64.b64decode(row["plaintext_base64"]))
            envelope = list(_protobuf_fields(payload))
        except ValueError:
            continue
        for number, wire_type, value in envelope:
            if number not in (2, 4) or wire_type != 2:
                continue
            try:
                selected = {
                    field_number: field_value
                    for field_number, field_type, field_value in _protobuf_fields(value)
                    if (field_number, field_type) in ((2, 2), (3, 0), (4, 0), (5, 2))
                }
                host = selected[2].decode("ascii")
                port = selected[3]
                gid = selected[4]
                key = selected[5].decode("ascii")
            except (KeyError, UnicodeError, ValueError):
                continue
            if 0 < port <= 65535 and len(key) == 32:
                map_id = next(
                    (item for field, kind, item in envelope if field == 5 and kind == 0),
                    None,
                )
                return {
                    "sequence": row["sequence"],
                    "host": host,
                    "port": port,
                    "gid": gid,
                    "map_or_mode_id": map_id,
                    "aes_key_sha256_prefix": hashlib.sha256(key.encode("ascii")).hexdigest()[:16],
                }
    return None


def shifted_find(data: bytes, needle: bytes):
    for shift in range(8):
        shifted = int.from_bytes(data, "little") >> shift
        decoded = shifted.to_bytes((len(data) * 8 - shift + 7) // 8, "little")
        byte_offset = decoded.find(needle)
        if byte_offset >= 0:
            return shift + byte_offset * 8
    return None


def player_name_occurrences(udp_rows, framing_rows, player_name):
    frames = {row["packet_index"]: row for row in framing_rows}
    encoded = player_name.encode("utf-16-le")
    results = []
    for row in udp_rows:
        data = bytes.fromhex(row["plaintext_hex"])
        name_bit = shifted_find(data, encoded)
        if name_bit is None:
            continue
        fstring_length = None
        if name_bit >= 32:
            length_bits = int.from_bytes(data, "little") >> (name_bit - 32)
            signed = (length_bits & 0xFFFFFFFF)
            fstring_length = signed - (1 << 32) if signed & (1 << 31) else signed
        occurrence = {
            "packet_index": row["packet_index"],
            "direction": row["direction"],
            "absolute_name_bit": name_bit,
            "fstring_length": fstring_length,
            "fstring_encoding": "utf-16-le" if fstring_length and fstring_length < 0 else None,
        }
        frame = frames.get(row["packet_index"])
        if frame and frame.get("tiled"):
            for index, bunch in enumerate(frame["bunches"]):
                start = frame["body_start_bit"] + bunch["payload_start_bit"]
                end = start + bunch["payload_bits"]
                if start <= name_bit < end:
                    occurrence.update(
                        channel=bunch["channel"],
                        bunch_index=index,
                        payload_name_bit=name_bit - start,
                    )
                    break
        results.append(occurrence)
    return results


def farmland_paths(export_rows):
    paths = set()
    for row in export_rows:
        for entry in row.get("entries", []):
            path = entry.get("path")
            if path and "farmland" in path.lower():
                paths.add(path)
    return sorted(paths)


def actor_candidates(spawn_rows, name_occurrences):
    player_state = []
    for occurrence in name_occurrences:
        channel = occurrence.get("channel")
        packet_index = occurrence["packet_index"]
        candidates = [
            row
            for row in spawn_rows
            if row.get("channel") == channel and row["packet_index"] <= packet_index
        ]
        if not candidates:
            continue
        row = max(candidates, key=lambda item: item["packet_index"])
        record = {
            key: row.get(key)
            for key in (
                "packet_index",
                "channel",
                "actor_guid",
                "archetype_guid",
                "archetype_short_name_index",
                "location",
            )
        }
        if record not in player_state:
            player_state.append(record)

    first_name_packet = min(
        (item["packet_index"] for item in name_occurrences), default=1 << 62
    )
    pawn_candidates = [
        row
        for row in spawn_rows
        if row.get("dynamic")
        and row.get("location") not in (None, [0, 0, 0])
        and row["packet_index"] <= first_name_packet
    ]
    pawn = max(pawn_candidates, key=lambda row: row.get("remaining_bits", 0), default=None)
    pawn_record = None
    if pawn:
        pawn_record = {
            key: pawn.get(key)
            for key in (
                "packet_index",
                "channel",
                "actor_guid",
                "archetype_guid",
                "archetype_short_name_index",
                "location",
                "rotation",
                "velocity",
                "remaining_bits",
            )
        }
        pawn_record["selection"] = (
            "largest replicated spawn payload before the first player-name occurrence"
        )
        pawn_record["confidence"] = "candidate; object-reference chain not fully decoded"
    return player_state, pawn_record


def build_report(tgcp, udp, framing, exports, spawns, player_name, annotations):
    occurrences = player_name_occurrences(udp, framing, player_name)
    player_state, pawn = actor_candidates(spawns, occurrences)
    return {
        "validation_policy": "wire-derived values are separate from user annotations",
        "wire_evidence": {
            "allocation": allocation_from_tgcp(tgcp),
            "authenticated_udp_datagrams": len(udp),
            "farmland_export_paths": farmland_paths(exports),
            "player_name": player_name,
            "player_name_fstring_occurrences": occurrences,
            "player_state_candidates": player_state,
            "local_pawn_candidate": pawn,
        },
        "user_annotations_unverified": annotations,
        "unresolved": [
            "SCAR-L network item identifier",
            "magazine ammunition RepLayout handle and value 29",
            "helmet and body-armor equipment handles",
            "continuous movement position field",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tgcp", type=Path, required=True)
    parser.add_argument("--udp", type=Path, required=True)
    parser.add_argument("--framing", type=Path, required=True)
    parser.add_argument("--exports", type=Path, required=True)
    parser.add_argument("--spawns", type=Path, required=True)
    parser.add_argument("--player-name", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--map-label")
    parser.add_argument("--weapon-label")
    parser.add_argument("--ammo", type=int)
    parser.add_argument("--no-helmet", action="store_true")
    parser.add_argument("--no-armor", action="store_true")
    args = parser.parse_args()
    annotations = {
        "map": args.map_label,
        "weapon": args.weapon_label,
        "magazine_ammunition": args.ammo,
        "no_helmet": args.no_helmet,
        "no_body_armor": args.no_armor,
        "movement": "moved near the original position",
    }
    report = build_report(
        load_jsonl(args.tgcp),
        load_jsonl(args.udp),
        load_jsonl(args.framing),
        load_jsonl(args.exports),
        load_jsonl(args.spawns),
        args.player_name,
        annotations,
    )
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
