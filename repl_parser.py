#!/usr/bin/env python3
"""Parse the bit-oriented replication records consumed by RVA 0x140147df0.

This module covers the recovered path grammar (0x140135da0), bounded property
records (0x140146da0), the packed FRepMovement property decoder
(0x140141a40), and the embedded path tables.  Unknown property payloads are
kept verbatim because every root record carries an explicit bit length.

The parser never interprets a NetGUID or an arbitrary numeric value as an item
catalog ID.  Catalog resolution lives in the state projection module.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

from path_catalog import PathCatalog
from replication_position import BitReader, BitWriter, BitstreamError, _read_truncated, _write_truncated


MAX_PATH_DEPTH = 16
MAX_INLINE_STRING_LENGTH = 0x10000
PROPERTY_HANDLE_LIMIT = 0x67
REPMOVEMENT_HANDLE = 0x52
REPMOVEMENT_MIN_BITS = 500
REPMOVEMENT_QUANTIZATION_CM = 0.01
REPMOVEMENT_ROTATION_SCALE = 360.0 / 256.0


class ReplicationError(ValueError):
    pass


@dataclass(frozen=True)
class ParsedPath:
    id: int
    text: str | None
    opaque: bool
    tag: int
    depth: int
    bit_offset: int
    bits_consumed: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MovementValue:
    position: tuple[float, float, float]
    rotation: tuple[float, float, float]
    heading: float
    flags: int
    extra_vectors: tuple[tuple[float, float, float], ...]
    applied_by_reference: bool
    valid_for_application: bool
    bit_offset: int
    bits_consumed: int
    remaining_bits: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PropertyValue:
    raw_hex: str
    bit_length: int
    fields: tuple[dict[str, Any], ...]
    movement: MovementValue | None
    zero_padding_bits: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RepRecord:
    index: int
    bit_offset: int
    bits_consumed: int
    tag_a: int
    tag_b: int
    path_a: ParsedPath
    path_b: ParsedPath | None
    linked_path_id: int | None
    value_bit_length: int
    path_a_text: str | None
    path_b_text: str | None
    value: PropertyValue | None
    movement: MovementValue | None
    semantic_kind: str
    branch: str = ""
    handler: str = ""
    path_link_defined: bool = False
    value_raw_hex: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _ensure_reader(reader: BitReader) -> None:
    if not isinstance(reader, BitReader):
        raise ReplicationError("reader must be a BitReader")


def read_varint_bits(reader: BitReader) -> int:
    """Decode RVA 0x140116840's seven-payload-bit varint."""
    _ensure_reader(reader)
    value = 0
    for group in range(5):
        chunk = reader.read_bits(8)
        if group == 4 and chunk > 0x1F:
            raise ReplicationError("replication varint exceeds 32 bits")
        value |= (chunk >> 1) << (group * 7)
        if not (chunk & 1):
            return value
    raise ReplicationError("replication varint is too long")


def write_varint_bits(writer: BitWriter, value: int) -> None:
    if not 0 <= value <= 0xFFFFFFFF:
        raise ReplicationError("replication varint value is outside uint32")
    while value >= 0x80:
        writer.write_bits(((value & 0x7F) << 1) | 1, 8)
        value >>= 7
    writer.write_bits(value << 1, 8)


def read_bits_bytes(reader: BitReader, bit_count: int) -> bytes:
    """Mirror RVA 0x1401168d0: read low bits of each partial byte."""
    if bit_count < 0:
        raise ReplicationError("negative bit count")
    if bit_count > reader.remaining:
        raise ReplicationError("truncated bit payload")
    output = bytearray((bit_count + 7) // 8)
    offset = 0
    remaining = bit_count
    while remaining:
        width = min(8, remaining)
        output[offset] = reader.read_bits(width)
        offset += 1
        remaining -= width
    return bytes(output)


def _remaining_all_zero(reader: BitReader) -> bool:
    for bit_index in range(reader.bit_offset, reader.bit_length):
        if reader.data[bit_index >> 3] & (1 << (bit_index & 7)):
            return False
    return True


def read_inline_string(reader: BitReader) -> str:
    """Decode the FString-like field read by RVA 0x140135bd0."""
    raw_length = reader.read_bits(32)
    if raw_length & 0x80000000:
        count = (-raw_length) & 0xFFFFFFFF
        width = 16
    else:
        count = raw_length
        width = 8
    if count >= MAX_INLINE_STRING_LENGTH:
        raise ReplicationError("FString too long")
    raw = read_bits_bytes(reader, count * width)
    if width == 8:
        raw = raw.split(b"\0", 1)[0]
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ReplicationError("inline narrow string is not valid UTF-8") from exc
    raw = raw[: len(raw) - (len(raw) % 2)]
    text = raw.decode("utf-16le", "strict")
    return text.split("\0", 1)[0]


def _join_path(left: str, right: str) -> str:
    if not left:
        return right
    if not right:
        return left
    if right.startswith("/"):
        return right
    return left.rstrip("/") + "/" + right.lstrip("/")


class PathResolver:
    """Stateful path-id registry matching the dynamic map at context + 0x570."""

    def __init__(self, catalog: PathCatalog | None = None) -> None:
        self.catalog = catalog
        self.dynamic: dict[int, str] = {}
        self.aliases: dict[int, int] = {}
        self.next_id = 0

    def lookup(self, path_id: int) -> str | None:
        seen: set[int] = set()
        while path_id in self.aliases and path_id not in seen:
            seen.add(path_id)
            path_id = self.aliases[path_id]
        value = self.dynamic.get(path_id)
        if value is not None:
            return value
        if self.catalog is not None:
            return self.catalog.resolve_path(path_id)
        return None

    def link(self, primary: int, target: int) -> None:
        if primary > 0 and target > 0 and primary != target:
            self.aliases[primary] = target

    def _register(self, text: str) -> int:
        self.next_id += 1
        if text:
            self.dynamic[self.next_id] = text
        return self.next_id

    def parse_path(self, reader: BitReader, depth: int = 0) -> ParsedPath:
        start = reader.bit_offset
        if depth > MAX_PATH_DEPTH:
            raise ReplicationError("Actor GUID nesting too deep")
        version = read_varint_bits(reader)
        if version != 1:
            raise ReplicationError(f"unsupported path grammar version: {version}")
        tag = reader.read_bits(8)
        opaque_reference = bool(tag & 8)
        if opaque_reference:
            read_varint_bits(reader)
        if not (tag & 1):
            path_id = self._register("")
            return ParsedPath(
                id=path_id,
                text=None,
                opaque=True,
                tag=tag,
                depth=depth,
                bit_offset=start,
                bits_consumed=reader.bit_offset - start,
            )

        child = self.parse_path(reader, depth + 1)
        inline_text: str | None = None
        name_ref = 0
        tag2 = 0
        if not opaque_reference:
            tag2 = reader.read_bits(8)
            if tag2 & 8:
                inline_text = read_inline_string(reader)
            else:
                name_ref = read_varint_bits(reader)
            if (tag2 & 7) == 4:
                reader.read_bits(16)
        if tag & 4:
            reader.read_bits(32)

        if opaque_reference:
            path_id = self._register("")
            return ParsedPath(
                id=path_id,
                text=None,
                opaque=True,
                tag=tag,
                depth=depth,
                bit_offset=start,
                bits_consumed=reader.bit_offset - start,
            )

        child_text = child.text or self.lookup(child.id) or ""
        if inline_text is not None:
            text = _join_path(child_text, inline_text)
        else:
            name_text = self.lookup(name_ref) or ""
            text = _join_path(child_text, name_text)
        known = bool(text)
        path_id = self._register(text)
        return ParsedPath(
            id=path_id,
            text=text if known else None,
            opaque=not known,
            tag=tag,
            depth=depth,
            bit_offset=start,
            bits_consumed=reader.bit_offset - start,
        )


def decode_packed_rep_movement(payload: bytes, bit_length: int | None = None) -> MovementValue:
    """Decode handle 0x52 inside the bounded property record at 0x140141a40."""
    reader = BitReader(payload, 0, bit_length)
    start = reader.bit_offset
    if reader.bit_length <= REPMOVEMENT_MIN_BITS:
        raise ReplicationError("FRepMovement payload is too short")
    first = reader.read_bits(1)
    if first != 1:
        raise ReplicationError("FRepMovement payload marker is not set")
    flags = reader.read_bits(2)
    precision = _read_truncated(reader, 30)
    if precision >= 30:
        raise ReplicationError("PackedVector width out of range")
    bias = 1 << (precision + 1)
    limit = bias * 2
    position = tuple(
        (_read_truncated(reader, limit) - bias) * REPMOVEMENT_QUANTIZATION_CM
        for _ in range(3)
    )
    # 0x140141a40 reads a presence bit before each of the three rotation
    # components.  An absent component consumes no value bits; it is exactly
    # zero, which is distinct from an explicitly transmitted zero byte.
    rotation_values: list[float] = []
    rotation_present: list[bool] = []
    for _ in range(3):
        present = bool(reader.read_bits(1))
        rotation_present.append(present)
        rotation_values.append(
            reader.read_bits(8) * REPMOVEMENT_ROTATION_SCALE if present else 0.0
        )
    rotation = tuple(rotation_values)

    # A velocity vector always follows the rotation tuple.  The native
    # function validates it but does not copy it into the actor position.  A
    # second vector is present when flags bit 1 requests RepPhysics.
    def read_unused_vector() -> tuple[float, float, float]:
        vector_precision = _read_truncated(reader, 24)
        if vector_precision >= 30:
            raise ReplicationError("PackedVector width out of range")
        vector_bias = 1 << (vector_precision + 1)
        vector_limit = vector_bias * 2
        return tuple(
            (_read_truncated(reader, vector_limit) - vector_bias)
            * REPMOVEMENT_QUANTIZATION_CM
            for _ in range(3)
        )  # type: ignore[return-value]

    extra_vectors = [read_unused_vector()]
    if flags & 2:
        extra_vectors.append(read_unused_vector())

    finite = all(math.isfinite(value) for value in (*position, *rotation))
    within_range = finite and all(abs(value) <= 10_000_000.0 for value in position)
    nonzero = any(value != 0.0 for value in position)
    return MovementValue(
        position=position,  # type: ignore[arg-type]
        rotation=rotation,  # type: ignore[arg-type]
        heading=rotation[1],
        flags=flags,
        extra_vectors=tuple(extra_vectors),
        applied_by_reference=False,
        valid_for_application=bool(within_range and nonzero),
        bit_offset=start,
        bits_consumed=reader.bit_offset - start,
        remaining_bits=reader.remaining,
    )


def decode_property_value(payload: bytes, bit_length: int) -> PropertyValue:
    """Decode outer (handle, bit-length, payload) entries from a root value."""
    if bit_length < 0 or bit_length > len(payload) * 8:
        raise ReplicationError("property bit length exceeds its payload")
    reader = BitReader(payload, 0, bit_length)
    fields: list[dict[str, Any]] = []
    movement: MovementValue | None = None
    while reader.remaining:
        # The original loop stops on a short entry and leaves the error flag
        # set.  A zero-padded tail is treated as padding, never as a field.
        if _remaining_all_zero(reader):
            reader.bit_offset = reader.bit_length
            break
        entry_start = reader.bit_offset
        handle = _read_truncated(reader, PROPERTY_HANDLE_LIMIT)
        nested_bits = read_varint_bits(reader)
        nested = read_bits_bytes(reader, nested_bits)
        nested_offset = reader.bit_offset - nested_bits
        decoded_movement: MovementValue | None = None
        if handle == REPMOVEMENT_HANDLE and nested_bits > REPMOVEMENT_MIN_BITS:
            decoded_movement = decode_packed_rep_movement(nested, nested_bits)
            movement = decoded_movement
        fields.append(
            {
                "handle": handle,
                "bit_offset": entry_start,
                "nested_bit_offset": nested_offset,
                "nested_bit_length": nested_bits,
                "nested_hex": nested.hex(),
                "movement": (
                    decoded_movement.to_dict() if decoded_movement is not None else None
                ),
            }
        )
    return PropertyValue(
        raw_hex=payload[: (bit_length + 7) // 8].hex(),
        bit_length=bit_length,
        fields=tuple(fields),
        movement=movement,
        zero_padding_bits=reader.bit_length - reader.bit_offset,
    )


def _clean_ascii(value: str | None) -> str:
    if not value:
        return ""
    return "".join(
        chr(ord(char) + 32) if "A" <= char <= "Z" else char for char in value
    )


def is_character_class(class_path: str | None) -> bool:
    value = _clean_ascii(class_path)
    if not value:
        return False
    return any(
        token.casefold() in value
        for token in (
            "AICharacter",
            "UamCharacter",
            "Character_",
            "/Character",
            "PlayerController",
            "PlayerState",
        )
    )


def is_character_movement_class(class_path: str | None) -> bool:
    """Mirror the two character predicates guarding 0x140141a40.

    PlayerState and PlayerController match broader character classification
    in the native object dispatcher, but 0x140146da0 calls the movement
    property decoder only for the AICharacter/Character branches, and it
    rejects component paths first.
    """
    value = _clean_ascii(class_path)
    if not value or "/components/" in value:
        return False
    if "playerstate" in value or "playercontroller" in value:
        return False
    if any(
        token in value
        for token in (
            "characterdeath",
            "attributeset",
            "spectating",
            "corpsecontainer",
            "weaponmanager",
        )
    ):
        return False
    return any(
        token in value
        for token in (
            "aicharacter",
            "uamcharacter",
            "/character",
            "character_",
        )
    )


def semantic_kind_for_paths(path_a: str | None, path_b: str | None) -> str:
    text = " ".join(part for part in (path_a, path_b) if part)
    if not text:
        return "unknown"
    low = text.casefold()
    if "characterdeath" in low or "sgcharacterdeathcomponent" in low:
        return "character_death"
    if "beusedcorpse" in low:
        return "corpse_used"
    if "brillianttime" in low:
        return "brilliant_time"
    if "spectatingcomponent" in low or "sgpcspectating" in low:
        return "spectating"
    if "weaponcontainer" in low or "weaponmanager" in low:
        return "weapon_state"
    if "sgcharacterendurance" in low or "enduranceattributeset" in low:
        return "character_status"
    if "sgframework" in low:
        return "framework_state"
    if (
        "bp_deathbox" in low
        or "bp_rewardbox" in low
        or "corpsecontainer" in low
        or "/inventory/container/" in low
    ):
        return "container"
    if "/inventory/items/" in low or "/lootitems/" in low:
        return "item"
    if is_character_class(path_a) or is_character_class(path_b):
        return "character"
    return "property"


def parse_root_stream(
    data: bytes,
    *,
    bit_length: int | None = None,
    resolver: PathResolver | None = None,
    class_path: str | None = None,
) -> list[RepRecord]:
    """Parse a 0x140146da0-style stream of bounded property records."""
    resolver = resolver or PathResolver()
    reader = BitReader(data, 0, bit_length)
    records: list[RepRecord] = []
    while reader.remaining:
        if _remaining_all_zero(reader):
            reader.bit_offset = reader.bit_length
            break
        start = reader.bit_offset
        tag_a = reader.read_bits(1)
        tag_b = reader.read_bits(1)
        path_b: ParsedPath | None = None
        path_link_defined = False
        if tag_b == 0:
            path_a = resolver.parse_path(reader)
            has_link = reader.read_bits(1)
            if not has_link:
                path_b = resolver.parse_path(reader)
                path_link_defined = bool(path_a.id and path_b.id)
                if path_link_defined:
                    resolver.link(path_a.id, path_b.id)
        else:
            path_a = ParsedPath(
                id=0,
                text=None,
                opaque=True,
                tag=0,
                depth=0,
                bit_offset=reader.bit_offset,
                bits_consumed=0,
            )
        value_bits = read_varint_bits(reader)
        if value_bits > reader.remaining:
            raise ReplicationError(
                f"property at bit {start} exceeds the root stream boundary"
            )
        value_bytes = read_bits_bytes(reader, value_bits)
        path_a_text = path_a.text or resolver.lookup(path_a.id)
        path_b_text = (
            (path_b.text or resolver.lookup(path_b.id)) if path_b is not None else None
        )
        branch = f"{tag_a}{tag_b}"
        semantic_path_a = path_a_text or class_path
        semantic_path_b = path_b_text or class_path
        movement: MovementValue | None = None
        value: PropertyValue | None = None
        if branch == "00":
            handler = "path_link"
        elif branch == "01":
            if is_character_movement_class(class_path):
                # Only this branch calls 0x140141a40, and only after the
                # class-path predicates in the native caller succeed.
                value = decode_property_value(value_bytes, value_bits)
                movement = value.movement
                handler = "character_movement_property"
            else:
                handler = "ignored_without_character_class"
        elif branch == "10":
            # 0x140146da0 dispatches this bounded payload to seven native
            # class-specific handlers.  It is not a generic handle/len
            # property envelope and must remain exact until a matching
            # signature-gated decoder exists.
            handler = "class_specialized"
        else:
            # 0x140146da0 sends this branch through 0x139230/0x1410e0 and
            # selects a state decoder from the object class.
            handler = "class_state"
        kind = (
            "movement"
            if movement is not None
            else semantic_kind_for_paths(semantic_path_a, semantic_path_b)
        )
        records.append(
            RepRecord(
                index=len(records),
                bit_offset=start,
                bits_consumed=reader.bit_offset - start,
                tag_a=tag_a,
                tag_b=tag_b,
                path_a=path_a,
                path_b=path_b,
                linked_path_id=path_b.id if path_b is not None else None,
                value_bit_length=value_bits,
                path_a_text=path_a_text,
                path_b_text=path_b_text,
                value=value,
                movement=movement,
                semantic_kind=kind,
                branch=branch,
                handler=handler,
                path_link_defined=path_link_defined,
                value_raw_hex=value_bytes.hex(),
            )
        )
    return records


def encode_tagged_path_path(text: str) -> bytes:
    """Build a depth-two expression that registers one inline path string."""
    writer = BitWriter()
    write_varint_bits(writer, 1)
    writer.write_bits(1, 8)
    write_varint_bits(writer, 1)
    writer.write_bits(0, 8)
    writer.write_bits(8, 8)
    encoded = text.encode("utf-8")
    writer.write_bits(len(encoded), 32)
    writer.write_bytes(encoded)
    return writer.to_bytes()


def encode_packed_rep_movement_fixture(
    position: tuple[float, float, float],
    rotation: tuple[float, float, float],
    *,
    flags: int = 0,
    rotation_present: tuple[bool, bool, bool] | None = None,
    minimum_bits: int = 501,
) -> tuple[bytes, int]:
    """Build a synthetic handle-0x52 payload matching 0x140141a40."""
    writer = BitWriter()
    writer.write_bits(1, 1)
    writer.write_bits(flags, 2)
    scaled = [round(component / REPMOVEMENT_QUANTIZATION_CM) for component in position]
    precision = max(0, max(abs(value) for value in scaled).bit_length())
    if precision >= 30:
        raise ReplicationError("fixture position precision exceeds 30")
    _write_truncated(writer, precision, 30)
    bias = 1 << (precision + 1)
    for value in scaled:
        _write_truncated(writer, value + bias, bias * 2)
    present_flags = (
        tuple(angle != 0.0 for angle in rotation)
        if rotation_present is None
        else rotation_present
    )
    for angle, present in zip(rotation, present_flags):
        writer.write_bits(int(present), 1)
        if not present:
            continue
        quantized = round(angle / REPMOVEMENT_ROTATION_SCALE) & 0xFF
        writer.write_bits(quantized, 8)

    # Velocity vector, followed by the RepPhysics angular vector when bit 1 is
    # set.  Both use the same packed-vector grammar as the position.
    def write_zero_packed_vector() -> None:
        _write_truncated(writer, 0, 24)
        for _ in range(3):
            _write_truncated(writer, 2, 4)

    write_zero_packed_vector()
    if flags & 2:
        write_zero_packed_vector()
    while len(writer.bits) < minimum_bits:
        writer.write_bits(0, 1)
    return writer.to_bytes(), len(writer.bits)


def encode_root_stream_fixture(
    *,
    tag_a: int,
    tag_b: int,
    path_text: str | None,
    value: bytes,
    value_bit_length: int,
) -> bytes:
    writer = BitWriter()
    writer.write_bits(tag_a, 1)
    writer.write_bits(tag_b, 1)
    if tag_b == 0:
        if path_text is None:
            write_varint_bits(writer, 1)
            writer.write_bits(0, 8)
        else:
            path_bits = encode_tagged_path_path(path_text)
            payload_reader = BitReader(path_bits)
            while payload_reader.remaining:
                writer.write_bits(payload_reader.read_bits(1), 1)
            writer.write_bits(1, 1)  # no second path
    write_varint_bits(writer, value_bit_length)
    value_reader = BitReader(value, 0, value_bit_length)
    while value_reader.remaining:
        writer.write_bits(value_reader.read_bits(1), 1)
    return writer.to_bytes()


def _print_json(value: Any) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    json.dump(value, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="bounded replication stream payload")
    parser.add_argument("--hex")
    parser.add_argument("--bit-length", type=int)
    parser.add_argument("--class-path")
    parser.add_argument("--catalog")
    args = parser.parse_args(argv)
    try:
        if (args.input is None) == (args.hex is None):
            raise ReplicationError("provide exactly one of INPUT or --hex")
        data = bytes.fromhex(args.hex) if args.hex is not None else Path(args.input).read_bytes()
        catalog = PathCatalog.load(args.catalog) if args.catalog else None
        resolver = PathResolver(catalog)
        records = parse_root_stream(
            data,
            bit_length=args.bit_length,
            resolver=resolver,
            class_path=args.class_path,
        )
        _print_json(
            {
                "records": [record.to_dict() for record in records],
                "dynamicPaths": {
                    str(path_id): text
                    for path_id, text in sorted(resolver.dynamic.items())
                },
            }
        )
        return 0
    except (OSError, ValueError, BitstreamError, ReplicationError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
