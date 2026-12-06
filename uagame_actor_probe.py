"""Conservative partial-bunch and spawn-prefix replay for UAGame.

Spawn layout: captured RVA 0x1717540, vector helper 0x3FAD2D0,
packed vector 0x1C22AE4, rotation 0x1215918. Property updates are not
decoded here. Output coordinates are spawn-prefix observations only.
"""

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import struct

from uagame_udp_probe import BitError, BitReader, load_rows, probe_packet
from uagame_exports import read_exports, read_object


def vector(reader, default):
    if not reader.bit():
        return list(default)
    if reader.bit():
        width = reader.serialize_int(24) + 2
        bias = 1 << (width - 1)
        return [(reader.bits(width) - bias) / 10.0 for _ in range(3)]
    result = list(struct.unpack("<fff", reader.take(96)))
    if not all(math.isfinite(x) for x in result):
        raise BitError("nonfinite spawn vector")
    return result


def spawn_prefix(reader):
    entries = []
    actor = read_object(reader, entries, exporting=False)
    if not actor or actor == 1:
        raise BitError("invalid or default actor GUID")
    result = dict(actor_guid=actor, dynamic=not bool(actor & 1))
    if actor & 1:
        result["end_bit"] = reader.position
        return result
    result["archetype_guid"] = read_object(reader, entries, exporting=False)
    result["level_guid"] = read_object(reader, entries, exporting=False)
    start = reader.position
    result["location"] = vector(reader, (0, 0, 0))
    result["location_bits"] = [start, reader.position]
    result["rotation"] = ([reader.bits(16) * 360.0 / 65536.0 if reader.bit() else 0.0
                           for _ in range(3)] if reader.bit() else [0.0]*3)
    result["scale"] = vector(reader, (1, 1, 1))
    result["velocity"] = vector(reader, (0, 0, 0))
    result["end_bit"] = reader.position
    return result


class Reassembler:
    """Join contiguous partial chains, checking the appropriate sequence space."""

    def __init__(self):
        self.pending = {}
        self.stats = Counter()

    def invalidate(self, direction):
        for key in list(self.pending):
            if key[0] == direction:
                del self.pending[key]
                self.stats["invalidated_chain"] += 1

    def feed(self, packet, number, bunch, export_bits=0):
        key = (packet.direction, bunch.channel)
        payload = bytes.fromhex(bunch.payload_hex)
        # Exports are consumed per physical bunch before partial reassembly.
        bits = bunch.payload_bits - export_bits
        reader = BitReader(payload, bunch.payload_bits)
        reader.position = export_bits
        value = int.from_bytes(reader.take(bits), "little")
        source = dict(packet_index=packet.packet_index, packet_sequence=packet.packet_sequence,
                      bunch_index=number, physical_start_bit=packet.body_start_bit +
                      bunch.payload_start_bit + export_bits, bit_count=bits)
        if not bunch.partial:
            self.pending.pop(key, None)
            return dict(value=value, bits=bits, open=bunch.open, close=bunch.close,
                        must=bool(bunch.has_must_map), sources=[source])
        if bunch.partial_initial:
            if key in self.pending:
                self.stats["replaced_incomplete_chain"] += 1
            self.pending[key] = dict(value=0, bits=0, open=bunch.open, close=0,
                                     must=False, sources=[], sequence=None,
                                     reliable=bool(bunch.reliable), packet_sequence=None)
        chain = self.pending.get(key)
        if chain is None:
            self.stats["orphan_partial"] += 1
            return None
        if chain["reliable"] != bool(bunch.reliable):
            self.pending.pop(key)
            self.stats["reliability_mismatch"] += 1
            return None
        if bunch.reliable:
            gap = (chain["sequence"] is not None and
                   bunch.reliable_sequence != (chain["sequence"]+1) % 1024)
        else:
            previous = chain["packet_sequence"]
            gap = previous is not None and packet.packet_sequence not in (
                previous, (previous + 1) % 16384
            )
        if gap:
            self.pending.pop(key)
            self.stats["sequence_gap"] += 1
            return None
        chain["value"] |= value << chain["bits"]
        chain["bits"] += bits
        chain["sources"].append(source)
        chain["must"] |= bool(bunch.has_must_map)
        chain["close"] = bunch.close
        chain["sequence"] = bunch.reliable_sequence
        chain["packet_sequence"] = packet.packet_sequence
        if chain["bits"] > 8 * 1024 * 1024:
            self.pending.pop(key)
            self.stats["oversized_chain"] += 1
            return None
        if bunch.partial_final:
            self.stats["completed_chains"] += 1
            return self.pending.pop(key)
        return None


def replay(input_path, output_path, coordinates_path=None):
    assembler = Reassembler()
    stats = Counter()
    errors = Counter()
    objects = {}
    coordinate_handle = (
        coordinates_path.open("w", encoding="utf-8") if coordinates_path else None
    )
    with output_path.open("w", encoding="utf-8") as handle:
        for row in load_rows(input_path):
            packet = probe_packet(row)
            if packet.direction != "s2c":
                continue
            if not packet.tiled:
                stats["rejected_framing"] += 1
                assembler.invalidate(packet.direction)
                continue
            # Validate every export before changing persistent state.
            staged = []
            try:
                for bunch in packet.bunches:
                    reader = BitReader(bytes.fromhex(bunch.payload_hex), bunch.payload_bits)
                    entries = read_exports(reader)[1] if bunch.has_exports else []
                    staged.append((reader.position, entries))
            except BitError as exc:
                errors[str(exc)] += 1
                assembler.invalidate(packet.direction)
                continue
            for number, (bunch, (export_bits, entries)) in enumerate(zip(packet.bunches, staged)):
                for entry in entries:
                    if entry.path_source:
                        objects[entry.guid] = entry
                logical = assembler.feed(packet, number, bunch, export_bits)
                if logical is None:
                    continue
                stats["logical_bunches"] += 1
                if not logical["open"] or bunch.channel == 0:
                    continue
                stats["open_bunches"] += 1
                data = logical["value"].to_bytes((logical["bits"]+7)//8, "little")
                reader = BitReader(data, logical["bits"])
                record = dict(packet_index=packet.packet_index, channel=bunch.channel,
                              sources=logical["sources"], source="spawn_prefix",
                              validation="native_layout; content_blocks_unverified")
                try:
                    if logical["must"]:
                        count = reader.bits(16)
                        if count > reader.remaining() // 8:
                            raise BitError("must-map count exceeds payload")
                        record["must_map"] = [reader.packed_int("lsb")[0] for _ in range(count)]
                    record["spawn_start_bit"] = reader.position
                    record.update(spawn_prefix(reader))
                    archetype = objects.get(record.get("archetype_guid"))
                    record["archetype_path"] = archetype.path if archetype else None
                    record["archetype_short_name_index"] = archetype.short_name_index if archetype else None
                    record["remaining_bits"] = reader.remaining()
                    record["status"] = "prefix_parsed"
                    stats["spawn_prefixes"] += 1
                    stats["with_location"] += int("location" in record)
                    if coordinate_handle and "location" in record:
                        coordinate = {
                            "kind": "unknown_actor",
                            "id": record["actor_guid"],
                            "prototype_id": record.get("archetype_guid"),
                            "prototype_short_name_index": record.get("archetype_short_name_index"),
                            "x": record["location"][0],
                            "y": record["location"][1],
                            "z": record["location"][2],
                            "yaw": record["rotation"][1],
                            "rotation": record["rotation"],
                            "velocity": record["velocity"],
                            "location_unit": "Unreal centimeters",
                            "packet_index": record["packet_index"],
                            "channel": record["channel"],
                            "source": record["sources"],
                            "business_fields": "not decoded from Actor content blocks",
                        }
                        coordinate_handle.write(
                            json.dumps(coordinate, ensure_ascii=False) + "\n"
                        )
                except BitError as exc:
                    record.update(status="error", error=str(exc), error_bit=reader.position)
                    errors[str(exc)] += 1
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    if coordinate_handle:
        coordinate_handle.close()
    return dict(counts=dict(stats), reassembly=dict(assembler.stats),
                incomplete_chains=len(assembler.pending), errors=errors.most_common(15),
                continuous_movement_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--coordinates-output", type=Path)
    args = parser.parse_args()
    print(json.dumps(replay(args.input, args.output, args.coordinates_output), indent=2))
