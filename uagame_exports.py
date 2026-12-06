"""UAGame object exports recovered from captured InternalLoadObject.

Native evidence: evidence/uagame-20332/manifest.json, RVA 0xCA85A8.
Short-name indices and GUID-derived paths remain unresolved without the game's
matching lookup tables. SDK property offsets are not network field handles.
"""

from dataclasses import asdict, dataclass
import argparse
from collections import Counter
import json
from pathlib import Path

from uagame_udp_probe import BitError, BitReader, load_rows, probe_packet


@dataclass(frozen=True)
class ObjectExport:
    guid: int
    flags: int
    start_bit: int
    end_bit: int
    outer: int | None = None
    path_source: str | None = None
    path: str | None = None
    path_mode: int | None = None
    short_name_index: int | None = None
    suffix: int | None = None
    lookup_guid: int | None = None
    checksum: int | None = None


def read_string(reader):
    length = reader.int32()
    if abs(length) > 4096:
        raise BitError(f"invalid path string length {length}")
    if length == 0:
        return ""
    width = 2 if length < 0 else 1
    raw = reader.take(abs(length) * width * 8)
    if raw[-width:] != bytes(width):
        raise BitError("unterminated path string")
    try:
        return raw[:-width].decode("utf-16-le" if width == 2 else "utf-8")
    except UnicodeDecodeError as exc:
        raise BitError("invalid path string encoding") from exc


def read_object(reader, entries, *, exporting=True, depth=0, short_name_u16=False):
    if depth > 16:
        raise BitError("object export recursion limit")
    start = reader.position
    guid, _ = reader.packed_int("lsb")
    if not guid:
        return 0
    flags = reader.bits(8) if exporting or guid == 1 else 0
    if flags & ~15:
        raise BitError(f"unsupported export flags {flags:#x}")
    lookup_guid = None
    if guid == 1 and flags & 8:
        lookup_guid, _ = reader.packed_int("lsb")
    outer = source = path = mode = index = suffix = checksum = None
    if flags & 1:
        outer = read_object(reader, entries, exporting=exporting, depth=depth+1,
                            short_name_u16=short_name_u16)
        if flags & 8:
            source = "guid_lookup"
            lookup_guid = guid if guid != 1 else lookup_guid
        else:
            mode = reader.bits(8)
            if mode & ~15:
                raise BitError(f"unsupported path mode {mode:#x}")
            if mode & 8:
                source = "string"
                path = read_string(reader)
            else:
                source = "short_name_index"
                index = reader.bits(16) if short_name_u16 else reader.packed_int("lsb")[0]
            # Native precedence: prefix modes 1/2 bypass the numeric suffix.
            if mode & 4 and not mode & 3:
                suffix = reader.bits(16)
        if flags & 4:
            checksum = reader.bits(32)
    entries.append(ObjectExport(guid, flags, start, reader.position, outer, source,
                                path, mode, index, suffix, lookup_guid, checksum))
    return guid


def read_exports(reader, *, short_name_u16=False):
    if reader.bit():
        raise BitError("NetField export layout not implemented")
    count = reader.int32()
    if not 0 <= count <= 2048:
        raise BitError(f"invalid export count {count}")
    entries = []
    roots = []
    for _ in range(count):
        roots.append(read_object(reader, entries, short_name_u16=short_name_u16))
    return roots, entries


def replay(input_path, output_path, *, short_name_u16=False):
    stats = Counter()
    errors = Counter()
    sources = Counter()
    with output_path.open("w", encoding="utf-8") as handle:
        for row in load_rows(input_path):
            packet = probe_packet(row)
            stats[f"packets_{packet.direction}"] += 1
            if not packet.tiled:
                stats["rejected_framing"] += 1
                continue
            for number, bunch in enumerate(packet.bunches):
                if not bunch.has_exports:
                    continue
                stats["export_bunches"] += 1
                reader = BitReader(bytes.fromhex(bunch.payload_hex), bunch.payload_bits)
                result = dict(packet_index=packet.packet_index, direction=packet.direction,
                              packet_sequence=packet.packet_sequence, channel=bunch.channel,
                              bunch_index=number, payload_bits=bunch.payload_bits)
                try:
                    roots, entries = read_exports(reader, short_name_u16=short_name_u16)
                    result.update(status="parsed", roots=roots,
                                  entries=[asdict(entry) for entry in entries])
                    stats["parsed_export_bunches"] += 1
                    stats["root_exports"] += len(roots)
                    for entry in entries:
                        if entry.path_source:
                            sources[entry.path_source] += 1
                except BitError as exc:
                    result.update(status="error", error=str(exc))
                    errors[str(exc)] += 1
                result.update(end_bit=reader.position, remaining_bits=reader.remaining())
                handle.write(json.dumps(result, ensure_ascii=False) + "\n")
    return dict(counts=dict(stats), path_sources=dict(sources), errors=errors.most_common(15),
                short_name_u16=short_name_u16, coordinates_verified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--short-name-u16", action="store_true")
    args = parser.parse_args()
    print(json.dumps(replay(args.input, args.output, short_name_u16=args.short_name_u16), indent=2))


if __name__ == "__main__":
    main()
