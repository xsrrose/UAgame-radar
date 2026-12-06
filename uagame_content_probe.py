"""Recover UE4 Actor content-block boundaries from decrypted UAGame traffic.

The block framing is verified against UE4's UActorChannel implementation:
two header bits, an optional subobject reference, a packed payload bit count,
and the payload itself. RepLayout property values are deliberately left raw
until a matching class layout maps handles to serializers and field names.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path

from uagame_actor_probe import Reassembler, spawn_prefix
from uagame_exports import read_exports, read_object
from uagame_udp_probe import BitError, BitReader, load_rows, probe_packet


def read_actor_channel_open_extension(reader, short_name_index, checksum):
    # APlayerController::OnActorChannelOpen reads NetPlayerIndex as one byte.
    # Captured native RVA 0x1B07BD8: destination this+0x4D4, Serialize(..., 1).
    if (short_name_index, checksum) == (115494, 0xE0484A73):
        return {"net_player_index": reader.bits(8), "actor_open_extension_bits": 8}
    return {}


def shifted_find(data: bytes, bit_count: int, needle: bytes) -> int | None:
    """Find byte content at any LSB-first bit offset inside a bounded payload."""
    needle_bits = len(needle) * 8
    if needle_bits > bit_count:
        return None
    value = int.from_bytes(data, "little")
    target = int.from_bytes(needle, "little")
    mask = (1 << needle_bits) - 1
    for shift in range(8):
        byte_offset = ((value >> shift).to_bytes(
            (bit_count - shift + 7) // 8, "little"
        )).find(needle)
        if byte_offset >= 0:
            position = shift + byte_offset * 8
            if position + needle_bits <= bit_count and (value >> position) & mask == target:
                return position
    return None


def read_object_reference_rep_payload(data: bytes, bit_count: int) -> dict:
    """Decode a RepLayout payload containing one UObject reference property."""
    reader = BitReader(data, bit_count)
    checksum_enabled = bool(reader.bit())
    handle, handle_raw = reader.packed_int("lsb")
    entries = []
    object_guid = read_object(reader, entries, exporting=False)
    terminator, terminator_raw = reader.packed_int("lsb")
    if terminator:
        raise BitError(f"expected RepLayout terminator, got handle {terminator}")
    if reader.remaining():
        raise BitError(f"object-reference payload has {reader.remaining()} trailing bits")
    return {
        "property_checksum_enabled": checksum_enabled,
        "handle": handle,
        "handle_raw": handle_raw,
        "object_guid": object_guid,
        "terminator": terminator,
        "terminator_raw": terminator_raw,
        "consumed_bits": reader.position,
    }


def read_content_block(reader: BitReader, *, direction='s2c') -> dict:
    """Read a UActorChannel block; clients reference existing subobjects only."""
    if direction not in ('s2c', 'c2s'):
        raise ValueError('unknown content direction')
    start = reader.position
    has_rep_layout = bool(reader.bit())
    is_actor = bool(reader.bit())
    result = {
        "start_bit": start,
        "has_rep_layout": has_rep_layout,
        "is_actor": is_actor,
        "object_guid": None,
        "class_guid": None,
        "stably_named": None,
        "deleted": False,
    }

    if not is_actor:
        entries = []
        result["object_guid"] = read_object(reader, entries, exporting=False)
        result["stably_named"] = bool(reader.bit()) if direction == 's2c' else None
        if direction == 's2c' and not result["stably_named"]:
            result["class_guid"] = read_object(reader, entries, exporting=False)
            if not result["class_guid"]:
                result.update(
                    deleted=True,
                    header_end_bit=reader.position,
                    payload_start_bit=reader.position,
                    payload_bits=0,
                    payload_hex="",
                    end_bit=reader.position,
                    first_rep_handle=None,
                )
                return result

    payload_bits, raw_length = reader.packed_int("lsb")
    if payload_bits > reader.remaining():
        raise BitError(
            f"content payload {payload_bits} exceeds {reader.remaining()} remaining bits"
        )
    result["payload_length_raw"] = raw_length
    result["header_end_bit"] = reader.position
    result["payload_start_bit"] = reader.position
    payload = reader.take(payload_bits)
    result["payload_bits"] = payload_bits
    result["payload_hex"] = payload.hex()
    result["end_bit"] = reader.position
    result["property_checksum_enabled"] = None
    result["first_rep_handle"] = None
    if has_rep_layout and payload_bits >= 9:
        payload_reader = BitReader(payload, payload_bits)
        result["property_checksum_enabled"] = bool(payload_reader.bit())
        result["first_rep_handle"] = payload_reader.packed_int("lsb")[0]
    return result


def read_content_blocks(reader: BitReader, *, direction='s2c') -> list[dict]:
    blocks = []
    while reader.remaining():
        blocks.append(read_content_block(reader, direction=direction))
    return blocks


def _consume_must_map(reader: BitReader) -> list[int]:
    count = reader.bits(16)
    if count > reader.remaining() // 8:
        raise BitError("must-map count exceeds payload")
    return [reader.packed_int("lsb")[0] for _ in range(count)]


def replay(input_path: Path, output_path: Path, player_name: str | None = None) -> dict:
    assembler = Reassembler()
    objects = {}
    stats = Counter()
    errors = Counter()
    name_bytes = player_name.encode("utf-16-le") if player_name else None
    channel_actors = {}

    with output_path.open("w", encoding="utf-8") as handle:
        for row in load_rows(input_path):
            packet = probe_packet(row)
            if packet.direction != "s2c":
                continue
            if not packet.tiled:
                assembler.invalidate(packet.direction)
                stats["rejected_framing"] += 1
                continue

            staged = []
            try:
                for bunch in packet.bunches:
                    export_reader = BitReader(
                        bytes.fromhex(bunch.payload_hex), bunch.payload_bits
                    )
                    entries = read_exports(export_reader)[1] if bunch.has_exports else []
                    staged.append((export_reader.position, entries))
            except BitError as exc:
                errors[str(exc)] += 1
                assembler.invalidate(packet.direction)
                continue

            for number, (bunch, (export_bits, entries)) in enumerate(
                zip(packet.bunches, staged)
            ):
                for entry in entries:
                    if entry.path_source:
                        objects[entry.guid] = entry
                logical = assembler.feed(packet, number, bunch, export_bits)
                if logical is None or bunch.channel == 0:
                    continue

                data = logical["value"].to_bytes((logical["bits"] + 7) // 8, "little")
                reader = BitReader(data, logical["bits"])
                result = {
                    "packet_index": packet.packet_index,
                    "channel": bunch.channel,
                    "open": bool(logical["open"]),
                    "close": bool(logical["close"]),
                    "logical_bits": logical["bits"],
                    "sources": logical["sources"],
                    "status": "error",
                }
                try:
                    if logical["must"]:
                        result["must_map"] = _consume_must_map(reader)
                    if logical["open"]:
                        result["spawn_start_bit"] = reader.position
                        spawn = spawn_prefix(reader)
                        result["actor_guid"] = spawn["actor_guid"]
                        result["archetype_guid"] = spawn.get("archetype_guid")
                        result["location"] = spawn.get("location")
                        result["rotation"] = spawn.get("rotation")
                        archetype = objects.get(spawn.get("archetype_guid"))
                        result["archetype_path"] = archetype.path if archetype else None
                        result["archetype_short_name_index"] = (
                            archetype.short_name_index if archetype else None
                        )
                        if archetype:
                            result.update(read_actor_channel_open_extension(
                                reader, archetype.short_name_index, archetype.checksum))
                        channel_actors[bunch.channel] = {
                            key: result.get(key)
                            for key in (
                                "actor_guid",
                                "archetype_guid",
                                "archetype_path",
                                "archetype_short_name_index",
                            )
                        }
                    else:
                        result.update(channel_actors.get(bunch.channel, {}))
                    result["content_start_bit"] = reader.position
                    blocks = read_content_blocks(reader)
                    if name_bytes:
                        for block in blocks:
                            block["player_name_bit"] = shifted_find(
                                bytes.fromhex(block["payload_hex"]),
                                block["payload_bits"],
                                name_bytes,
                            )
                            block["contains_player_name"] = (
                                block["player_name_bit"] is not None
                            )
                    result["blocks"] = blocks
                    result["status"] = "parsed"
                    stats["logical_bunches"] += 1
                    stats["content_blocks"] += len(blocks)
                    stats["actor_blocks"] += sum(b["is_actor"] for b in blocks)
                    stats["subobject_blocks"] += sum(not b["is_actor"] for b in blocks)
                    stats["rep_layout_blocks"] += sum(b["has_rep_layout"] for b in blocks)
                    stats["player_name_blocks"] += sum(
                        b.get("contains_player_name", False) for b in blocks
                    )
                except BitError as exc:
                    result["error"] = str(exc)
                    result["error_bit"] = reader.position
                    result["remaining_bits"] = reader.remaining()
                    errors[str(exc)] += 1
                handle.write(json.dumps(result, ensure_ascii=False) + "\n")
                if logical["close"]:
                    channel_actors.pop(bunch.channel, None)

    return {
        "counts": dict(stats),
        "reassembly": dict(assembler.stats),
        "incomplete_chains": len(assembler.pending),
        "errors": errors.most_common(20),
        "validation": "UE4 content-block framing; property serializers unresolved",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--player-name")
    args = parser.parse_args()
    print(
        json.dumps(
            replay(args.input, args.output, args.player_name),
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
