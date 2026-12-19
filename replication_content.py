#!/usr/bin/env python3
"""Decode UE4 exports, partial bunches, content blocks and actor spawns.

The layouts follow the target image's functions 0x140135fe0, 0x140148fc0,
0x140149f40 and their referenced content helpers.  Cross-version profile hooks
are explicit: signatures from another game build are never applied silently.
"""

from __future__ import annotations

import math
import struct
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from replication_packets import (
    PacketBitReader,
    PacketBitstreamError,
    ReplicationBunch,
    ReplicationPacket,
    slice_bits,
)


MAX_OBJECT_DEPTH = 16
MAX_STRING_UNITS = 4096
MAX_EXPORT_COUNT = 8192
MAX_PARTIAL_CHAIN_BITS = 8 * 1024 * 1024


@dataclass(frozen=True)
class ObjectReference:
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

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def read_fstring(reader: PacketBitReader) -> str:
    length = reader.int32()
    if abs(length) > MAX_STRING_UNITS:
        raise PacketBitstreamError(f"invalid path string length {length}")
    if length == 0:
        return ""
    width = 2 if length < 0 else 1
    raw = reader.take(abs(length) * width * 8)
    terminator = bytes(width)
    if not raw.endswith(terminator):
        raise PacketBitstreamError("unterminated path string")
    try:
        return raw[:-width].decode("utf-16le" if width == 2 else "utf-8")
    except UnicodeDecodeError as exc:
        raise PacketBitstreamError("invalid path string encoding") from exc


def read_object_reference(
    reader: PacketBitReader,
    entries: list[ObjectReference],
    *,
    exporting: bool = True,
    depth: int = 0,
) -> int:
    if depth > MAX_OBJECT_DEPTH:
        raise PacketBitstreamError("object export recursion limit")
    start = reader.position
    guid, _ = reader.packed_int_lsb()
    if not guid:
        return 0
    flags = reader.bits(8) if exporting or guid == 1 else 0
    if flags & ~15:
        raise PacketBitstreamError(f"unsupported export flags {flags:#x}")
    lookup_guid: int | None = None
    if guid == 1 and flags & 8:
        lookup_guid, _ = reader.packed_int_lsb()
    outer: int | None = None
    source: str | None = None
    path: str | None = None
    mode: int | None = None
    index: int | None = None
    suffix: int | None = None
    checksum: int | None = None
    if flags & 1:
        outer = read_object_reference(
            reader,
            entries,
            exporting=exporting,
            depth=depth + 1,
        )
        if flags & 8:
            source = "guid_lookup"
            lookup_guid = guid if guid != 1 else lookup_guid
        else:
            mode = reader.bits(8)
            if mode & ~15:
                raise PacketBitstreamError(f"unsupported path mode {mode:#x}")
            if mode & 8:
                source = "string"
                path = read_fstring(reader)
            else:
                source = "short_name_index"
                index, _ = reader.packed_int_lsb()
            if mode & 4 and not mode & 3:
                suffix = reader.bits(16)
        if flags & 4:
            checksum = reader.bits(32)
    entries.append(
        ObjectReference(
            guid=guid,
            flags=flags,
            start_bit=start,
            end_bit=reader.position,
            outer=outer,
            path_source=source,
            path=path,
            path_mode=mode,
            short_name_index=index,
            suffix=suffix,
            lookup_guid=lookup_guid,
            checksum=checksum,
        )
    )
    return guid


def read_exports(
    reader: PacketBitReader,
) -> tuple[list[int], list[ObjectReference]]:
    """Decode the layout-0 export block used by 0x140148fc0."""
    layout = reader.bit()
    if layout:
        raise PacketBitstreamError(
            "export layout 1 is not the verified RVA 0x140135fe0 profile"
        )
    count = reader.int32()
    if not 0 <= count <= MAX_EXPORT_COUNT:
        raise PacketBitstreamError(f"invalid export count {count}")
    entries: list[ObjectReference] = []
    roots: list[int] = []
    for _ in range(count):
        roots.append(read_object_reference(reader, entries, exporting=True))
    return roots, entries


@dataclass(frozen=True)
class LogicalBunch:
    direction: str
    channel: int
    bits: int
    value: bytes
    open: int
    close: int
    must_map: bool
    sources: tuple[dict[str, Any], ...]
    export_entries: tuple[ObjectReference, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "direction": self.direction,
            "channel": self.channel,
            "bits": self.bits,
            "valueHex": self.value.hex(),
            "open": self.open,
            "close": self.close,
            "mustMap": self.must_map,
            "sources": list(self.sources),
            "exportEntries": [entry.to_dict() for entry in self.export_entries],
        }


def _logical_bits_to_bytes(value_int: int, bits: int) -> bytes:
    return value_int.to_bytes((bits + 7) // 8, "little")


class Reassembler:
    """Join contiguous partial bunches using reliable and packet sequences."""

    def __init__(self) -> None:
        self.pending: dict[tuple[str, int], dict[str, Any]] = {}
        self.stats: Counter[str] = Counter()

    def invalidate(self, direction: str) -> None:
        for key in list(self.pending):
            if key[0] == direction:
                del self.pending[key]
                self.stats["invalidated_chain"] += 1

    def feed(
        self,
        packet: ReplicationPacket,
        direction: str,
        bunch_index: int,
        bunch: ReplicationBunch,
        export_bits: int = 0,
        export_entries: tuple[ObjectReference, ...] = (),
    ) -> LogicalBunch | None:
        if export_bits < 0 or export_bits > bunch.payload_bits:
            raise PacketBitstreamError("export block exceeds bunch payload")
        key = (direction, bunch.channel)
        remaining_bits = bunch.payload_bits - export_bits
        payload_bits = slice_bits(bunch.payload, export_bits, remaining_bits)
        value_int = int.from_bytes(payload_bits, "little")
        source = {
            "packetSequence": packet.packet_sequence,
            "bunchIndex": bunch_index,
            "physicalStartBit": (
                packet.body_start_bit + bunch.payload_start_bit + export_bits
            ),
            "bitCount": remaining_bits,
        }
        if not bunch.partial:
            self.pending.pop(key, None)
            return LogicalBunch(
                direction=direction,
                channel=bunch.channel,
                bits=remaining_bits,
                value=_logical_bits_to_bytes(value_int, remaining_bits),
                open=bunch.open,
                close=bunch.close,
                must_map=bool(bunch.has_must_map),
                sources=(source,),
                export_entries=export_entries,
            )
        if bunch.partial_initial:
            if key in self.pending:
                self.stats["replaced_incomplete_chain"] += 1
            self.pending[key] = {
                "value": 0,
                "bits": 0,
                "open": bunch.open,
                "close": 0,
                "must": False,
                "sources": [],
                "export_entries": [],
                "sequence": None,
                "reliable": bool(bunch.reliable),
                "packet_sequence": None,
            }
        chain = self.pending.get(key)
        if chain is None:
            self.stats["orphan_partial"] += 1
            return None
        if chain["reliable"] != bool(bunch.reliable):
            self.pending.pop(key)
            self.stats["reliability_mismatch"] += 1
            return None
        if bunch.reliable:
            gap = chain["sequence"] is not None and bunch.reliable_sequence != (
                chain["sequence"] + 1
            ) % 1024
        else:
            previous = chain["packet_sequence"]
            gap = previous is not None and packet.packet_sequence not in (
                previous,
                (previous + 1) % 16384,
            )
        if gap:
            self.pending.pop(key)
            self.stats["sequence_gap"] += 1
            return None
        chain["value"] |= value_int << chain["bits"]
        chain["bits"] += remaining_bits
        chain["sources"].append(source)
        chain["export_entries"].extend(export_entries)
        chain["must"] |= bool(bunch.has_must_map)
        chain["close"] = bunch.close
        chain["sequence"] = bunch.reliable_sequence
        chain["packet_sequence"] = packet.packet_sequence
        if chain["bits"] > MAX_PARTIAL_CHAIN_BITS:
            self.pending.pop(key)
            self.stats["oversized_chain"] += 1
            return None
        if bunch.partial_final:
            self.stats["completed_chains"] += 1
            completed = self.pending.pop(key)
            return LogicalBunch(
                direction=direction,
                channel=bunch.channel,
                bits=completed["bits"],
                value=_logical_bits_to_bytes(completed["value"], completed["bits"]),
                open=completed["open"],
                close=completed["close"],
                must_map=completed["must"],
                sources=tuple(completed["sources"]),
                export_entries=tuple(completed["export_entries"]),
            )
        return None


def consume_must_map(reader: PacketBitReader) -> list[int]:
    count = reader.bits(16)
    if count > reader.remaining // 8:
        raise PacketBitstreamError("must-map count exceeds payload")
    return [reader.packed_int_lsb()[0] for _ in range(count)]


@dataclass
class ContentBlock:
    start_bit: int
    has_rep_layout: bool
    is_actor: bool
    object_guid: int | None = None
    class_guid: int | None = None
    stably_named: bool | None = None
    deleted: bool = False
    payload_length_raw: list[int] = field(default_factory=list)
    header_end_bit: int = 0
    payload_start_bit: int = 0
    payload_bits: int = 0
    payload: bytes = b""
    end_bit: int = 0
    property_checksum_enabled: bool | None = None
    first_rep_handle: int | None = None
    object_reference: ObjectReference | None = None
    class_reference: ObjectReference | None = None

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["payloadHex"] = self.payload.hex()
        result.pop("payload")
        return result


def read_content_block(
    reader: PacketBitReader, *, direction: str = "s2c"
) -> ContentBlock:
    """Read one UActorChannel content block boundary."""
    if direction not in ("s2c", "c2s"):
        raise PacketBitstreamError("unknown content direction")
    start = reader.position
    has_rep_layout = bool(reader.bit())
    is_actor = bool(reader.bit())
    block = ContentBlock(
        start_bit=start,
        has_rep_layout=has_rep_layout,
        is_actor=is_actor,
    )
    entries: list[ObjectReference] = []
    if not is_actor:
        block.object_guid = read_object_reference(reader, entries, exporting=False)
        if entries:
            block.object_reference = entries[-1]
        block.stably_named = bool(reader.bit()) if direction == "s2c" else None
        if direction == "s2c" and not block.stably_named:
            block.class_guid = read_object_reference(reader, entries, exporting=False)
            if entries:
                block.class_reference = entries[-1]
            if not block.class_guid:
                block.deleted = True
                block.header_end_bit = reader.position
                block.payload_start_bit = reader.position
                block.end_bit = reader.position
                return block
    payload_bits, raw_length = reader.packed_int_lsb()
    if payload_bits > reader.remaining:
        raise PacketBitstreamError(
            f"content payload {payload_bits} exceeds {reader.remaining} remaining bits"
        )
    block.payload_length_raw = raw_length
    block.header_end_bit = reader.position
    block.payload_start_bit = reader.position
    block.payload = reader.take(payload_bits)
    block.payload_bits = payload_bits
    block.end_bit = reader.position
    if has_rep_layout and payload_bits >= 9:
        payload_reader = PacketBitReader(block.payload, payload_bits)
        block.property_checksum_enabled = bool(payload_reader.bit())
        block.first_rep_handle, _ = payload_reader.packed_int_lsb()
    return block


def read_content_blocks(
    reader: PacketBitReader, *, direction: str = "s2c"
) -> list[ContentBlock]:
    blocks: list[ContentBlock] = []
    while reader.remaining:
        blocks.append(read_content_block(reader, direction=direction))
    return blocks


def read_object_reference_rep_payload(
    data: bytes, bit_count: int
) -> dict[str, Any]:
    reader = PacketBitReader(data, bit_count)
    checksum_enabled = bool(reader.bit())
    handle, handle_raw = reader.packed_int_lsb()
    entries: list[ObjectReference] = []
    object_guid = read_object_reference(reader, entries, exporting=False)
    terminator, terminator_raw = reader.packed_int_lsb()
    if terminator:
        raise PacketBitstreamError(
            f"expected RepLayout terminator, got handle {terminator}"
        )
    if reader.remaining:
        raise PacketBitstreamError(
            f"object-reference payload has {reader.remaining} trailing bits"
        )
    return {
        "propertyChecksumEnabled": checksum_enabled,
        "handle": handle,
        "handleRaw": handle_raw,
        "objectGuid": object_guid,
        "references": [entry.to_dict() for entry in entries],
        "terminator": terminator,
        "terminatorRaw": terminator_raw,
        "consumedBits": reader.position,
    }


def read_vector(
    reader: PacketBitReader,
    default: tuple[float, float, float],
) -> list[float]:
    if not reader.bit():
        return list(default)
    if reader.bit():
        width = reader.serialize_int(24) + 2
        bias = 1 << (width - 1)
        return [(reader.bits(width) - bias) / 10.0 for _ in range(3)]
    raw = reader.take(96)
    result = list(struct.unpack("<fff", raw))
    if not all(math.isfinite(value) for value in result):
        raise PacketBitstreamError("non-finite spawn vector")
    return result


@dataclass(frozen=True)
class SpawnPrefix:
    actor_guid: int
    dynamic: bool
    archetype_guid: int | None
    level_guid: int | None
    location: tuple[float, float, float] | None
    rotation: tuple[float, float, float] | None
    scale: tuple[float, float, float] | None
    velocity: tuple[float, float, float] | None
    start_bit: int
    end_bit: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def read_spawn_prefix(reader: PacketBitReader) -> SpawnPrefix:
    start = reader.position
    entries: list[ObjectReference] = []
    actor = read_object_reference(reader, entries, exporting=False)
    if not actor or actor == 1:
        raise PacketBitstreamError("invalid or default actor GUID")
    if actor & 1:
        return SpawnPrefix(
            actor_guid=actor,
            dynamic=False,
            archetype_guid=None,
            level_guid=None,
            location=None,
            rotation=None,
            scale=None,
            velocity=None,
            start_bit=start,
            end_bit=reader.position,
        )
    archetype = read_object_reference(reader, entries, exporting=False)
    level = read_object_reference(reader, entries, exporting=False)
    location = read_vector(reader, (0.0, 0.0, 0.0))
    if reader.bit():
        rotation = tuple(
            reader.bits(16) * 360.0 / 65536.0 if reader.bit() else 0.0
            for _ in range(3)
        )
    else:
        rotation = (0.0, 0.0, 0.0)
    scale = read_vector(reader, (1.0, 1.0, 1.0))
    velocity = read_vector(reader, (0.0, 0.0, 0.0))
    return SpawnPrefix(
        actor_guid=actor,
        dynamic=True,
        archetype_guid=archetype,
        level_guid=level,
        location=tuple(location),  # type: ignore[arg-type]
        rotation=rotation,  # type: ignore[arg-type]
        scale=tuple(scale),  # type: ignore[arg-type]
        velocity=tuple(velocity),  # type: ignore[arg-type]
        start_bit=start,
        end_bit=reader.position,
    )


def read_actor_channel_open_extension(
    reader: PacketBitReader,
    short_name_index: int | None,
    checksum: int | None,
    *,
    profiles: dict[tuple[int, int], Callable[[PacketBitReader], dict[str, Any]]]
    | None = None,
) -> dict[str, Any]:
    """Apply only caller-supplied signature profiles for the matching build."""
    if profiles is None or short_name_index is None or checksum is None:
        return {}
    handler = profiles.get((short_name_index, checksum))
    return handler(reader) if handler is not None else {}


@dataclass
class ReplicationSession:
    direction: str = "s2c"
    objects: dict[int, ObjectReference] = field(default_factory=dict)
    reassembler: Reassembler = field(default_factory=Reassembler)

    def ingest_packet(self, packet: ReplicationPacket) -> list[LogicalBunch]:
        staged: list[tuple[int, tuple[ObjectReference, ...]]] = []
        for bunch in packet.bunches:
            reader = PacketBitReader(bunch.payload, bunch.payload_bits)
            entries: tuple[ObjectReference, ...] = ()
            if bunch.has_exports:
                _, parsed = read_exports(reader)
                entries = tuple(parsed)
                for entry in parsed:
                    self.objects[entry.guid] = entry
            staged.append((reader.position, entries))
        logical: list[LogicalBunch] = []
        for index, (bunch, (export_bits, entries)) in enumerate(
            zip(packet.bunches, staged)
        ):
            item = self.reassembler.feed(
                packet,
                self.direction,
                index,
                bunch,
                export_bits,
                entries,
            )
            if item is not None:
                logical.append(item)
        return logical
