#!/usr/bin/env python3
"""Schema-gated UE4 RepLayout field decoding for content-block payloads.

Content blocks expose exact bit boundaries, but an unknown class layout cannot
be skipped field by field because ordinary RepLayout values do not carry their
own lengths.  This module therefore refuses to decode without an explicit,
build-matched schema.  Schemas are selected by an exact class path or by the
wire (short-name index, class checksum) pair; names or checksums alone are
never used as a loose fallback.
"""

from __future__ import annotations

import json
import math
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping

from replication_content import ObjectReference, read_fstring, read_object_reference
from replication_packets import (
    PacketBitReader,
    PacketBitstreamError,
    read_channel_name,
)
from repl_parser import ReplicationError


class LayoutError(ValueError):
    pass


def _read_u64(reader: PacketBitReader, width: int) -> int:
    if not 1 <= width <= 64:
        raise LayoutError(f"invalid integer width {width}")
    if width <= 32:
        return reader.bits(width)
    low = reader.bits(32)
    high = reader.bits(width - 32)
    return low | (high << 32)


def _read_truncated(reader: PacketBitReader, limit: int) -> int:
    if limit <= 0:
        raise LayoutError(f"invalid truncated range {limit}")
    value = 0
    power = 1
    while value + power < limit:
        if reader.bit():
            value |= power
        power <<= 1
    return value


def _packed_vector(
    reader: PacketBitReader,
    *,
    maximum: int,
    scale: float,
) -> list[float]:
    precision = reader.serialize_int(maximum)
    if precision >= 30:
        raise LayoutError("PackedVector width out of range")
    bias = 1 << (precision + 1)
    limit = bias * 2
    values = [(_read_truncated(reader, limit) - bias) / scale for _ in range(3)]
    if not all(math.isfinite(value) for value in values):
        raise LayoutError("non-finite replicated vector")
    return values


def _read_angle_tuple(reader: PacketBitReader) -> list[float]:
    return [
        reader.bits(16) * 360.0 / 65536.0 if reader.bit() else 0.0
        for _ in range(3)
    ]


def _read_standard_movement(reader: PacketBitReader) -> dict[str, Any]:
    flags = reader.bits(2)
    location = _packed_vector(reader, maximum=30, scale=100.0)
    rotation = [
        reader.bits(8) * 360.0 / 256.0 if reader.bit() else 0.0
        for _ in range(3)
    ]
    velocity = _packed_vector(reader, maximum=24, scale=100.0)
    angular = (
        _packed_vector(reader, maximum=24, scale=100.0)
        if flags & 2
        else None
    )
    return {
        "location_cm": location,
        "rotation_degrees": rotation,
        "heading": rotation[1],
        "velocity_cm_s": velocity,
        "angular_velocity": angular,
        "simulated_physics_sleep": bool(flags & 1),
        "rep_physics": bool(flags & 2),
    }


def _read_unique_net_id(reader: PacketBitReader) -> dict[str, Any]:
    flags = reader.bits(8)
    if flags & 2:
        return {"flags": flags, "empty": True}
    type_hash = flags >> 3
    type_name = read_fstring(reader) if type_hash == 31 else None
    if flags & 1:
        length = reader.bits(8)
        value = reader.take(length * 8).hex()
    else:
        value = read_fstring(reader)
    return {
        "flags": flags,
        "type_hash": type_hash,
        "type_name": type_name,
        "encoded": bool(flags & 1),
        "value": value,
    }


def _integer_or_float(spec: "FieldSpec") -> tuple[str, int]:
    if spec.kind in ("FloatProperty", "float"):
        return "float", 32
    if spec.kind in ("DoubleProperty", "double"):
        return "double", 64
    if spec.kind.startswith("Int"):
        width = spec.bits or {
            "IntProperty": 32,
            "Int8Property": 8,
            "Int16Property": 16,
            "Int64Property": 64,
        }.get(spec.kind)
        if width is None:
            raise LayoutError(f"missing width for {spec.kind}")
        return "int", width
    raise LayoutError(f"invalid numeric kind {spec.kind}")


def read_field_value(
    reader: PacketBitReader,
    spec: "FieldSpec",
    previous: Any = None,
) -> Any:
    kind = spec.kind
    unsigned_widths = {
        "ByteProperty": 8,
        "UInt16Property": 16,
        "UInt32Property": 32,
        "UInt64Property": 64,
        "uint": spec.bits,
        "bytes": spec.bits,
    }
    if kind in unsigned_widths:
        width = unsigned_widths[kind]
        if width is None:
            raise LayoutError(f"missing width for {kind}")
        return _read_u64(reader, width)
    if kind in (
        "IntProperty",
        "Int8Property",
        "Int16Property",
        "Int64Property",
        "int",
    ):
        _, width = _integer_or_float(spec)
        value = _read_u64(reader, width)
        return value - (1 << width) if value & (1 << (width - 1)) else value
    if kind in ("FloatProperty", "float", "DoubleProperty", "double"):
        _, width = _integer_or_float(spec)
        raw = reader.take(width)
        value = struct.unpack("<f" if width == 32 else "<d", raw)[0]
        if not math.isfinite(value):
            raise LayoutError("non-finite replicated float")
        return value
    if kind in ("BoolProperty", "bool"):
        return bool(reader.bit())
    if kind == "enum":
        if spec.bits is None or not 1 <= spec.bits <= 32:
            raise LayoutError(f"invalid enum width for {spec.name}")
        value = reader.bits(spec.bits)
        if spec.values and str(value) not in spec.values and value not in spec.values:
            raise LayoutError(f"invalid enum value {value} for {spec.name}")
        return value
    if kind in (
        "ObjectProperty",
        "WeakObjectProperty",
        "SoftObjectProperty",
        "LazyObjectProperty",
    ):
        entries: list[ObjectReference] = []
        value = read_object_reference(reader, entries, exporting=False)
        return {"guid": value, "entries": [entry.to_dict() for entry in entries]}
    if kind in ("StrProperty", "FString"):
        return read_fstring(reader)
    if kind in ("NameProperty", "FName"):
        return asdict(read_channel_name(reader))
    if kind == "unique_net_id":
        return _read_unique_net_id(reader)
    if kind in ("vector", "vector_quantize", "vector10", "vector100"):
        maximum, scale = {
            "vector": (24, 1.0),
            "vector_quantize": (20, 1.0),
            "vector10": (24, 10.0),
            "vector100": (30, 100.0),
        }[kind]
        return _packed_vector(reader, maximum=maximum, scale=scale)
    if kind == "rotator":
        return _read_angle_tuple(reader)
    if kind == "vector_raw":
        values = [
            struct.unpack("<f", reader.take(32))[0]
            for _ in range(3)
        ]
        if not all(math.isfinite(value) for value in values):
            raise LayoutError("non-finite raw vector")
        return values
    if kind == "movement":
        return _read_standard_movement(reader)
    if kind == "array":
        if not spec.fields:
            raise LayoutError(f"array {spec.name} has no field schema")
        length = reader.bits(16)
        if length > 4096:
            raise LayoutError(f"array {spec.name} exceeds supported bound")
        entries: list[dict[str, Any]] = [
            dict(previous[index])
            if isinstance(previous, list)
            and index < len(previous)
            and isinstance(previous[index], dict)
            else {}
            for index in range(length)
        ]
        last = 0
        while True:
            handle, _ = reader.packed_int_lsb()
            if not handle:
                return entries
            if handle <= last or handle > length * len(spec.fields):
                raise LayoutError(f"invalid array handle {handle} for {spec.name}")
            last = handle
            index, field = divmod(handle - 1, len(spec.fields))
            item = spec.fields[field]
            current = entries[index].get(item.name)
            entries[index][item.name] = read_field_value(reader, item, current)
    if kind == "raw_bits":
        if spec.bits is None or not 0 <= spec.bits <= 4096:
            raise LayoutError(f"invalid raw bit width for {spec.name}")
        return reader.take(spec.bits).hex()
    raise LayoutError(f"unsupported RepLayout serializer {kind} on {spec.name}")


@dataclass(frozen=True)
class FieldSpec:
    handle: int
    name: str
    kind: str
    bits: int | None = None
    values: Mapping[str, Any] | None = None
    fields: tuple["FieldSpec", ...] = ()
    semantic: str | None = None
    target: str = "actor"
    options: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(
        cls,
        document: dict[str, Any],
        *,
        default_handle: int | None = None,
    ) -> "FieldSpec":
        if not isinstance(document, dict):
            raise LayoutError("field schema must be an object")
        try:
            handle = int(
                document["handle"]
                if document.get("handle") is not None
                else default_handle
            )
            name = str(document["name"])
            kind = str(document["kind"])
        except (KeyError, TypeError, ValueError) as exc:
            raise LayoutError("field requires handle, name and kind") from exc
        if not 1 <= handle <= 0xFFFFFFFF:
            raise LayoutError(f"invalid field handle {handle}")
        raw_fields = document.get("fields", [])
        if not isinstance(raw_fields, list):
            raise LayoutError(f"fields for {name} must be a list")
        fields = tuple(
            cls.from_dict(item, default_handle=index + 1)
            for index, item in enumerate(raw_fields)
        )
        values = document.get("values")
        if values is not None and not isinstance(values, dict):
            raise LayoutError(f"values for {name} must be an object")
        target = str(document.get("target", "actor"))
        if target not in ("actor", "self"):
            raise LayoutError(f"invalid field target {target}")
        return cls(
            handle=handle,
            name=name,
            kind=kind,
            bits=int(document["bits"]) if document.get("bits") is not None else None,
            values=values,
            fields=fields,
            semantic=(
                str(document["semantic"])
                if document.get("semantic") is not None
                else None
            ),
            target=target,
            options=dict(document.get("options", {})),
        )

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["fields"] = [item.to_dict() for item in self.fields]
        return result


@dataclass(frozen=True)
class FieldValue:
    handle: int
    name: str
    kind: str
    value: Any
    start_bit: int
    end_bit: int
    semantic: str | None = None
    target: str = "actor"
    options: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DecodedLayout:
    property_checksum_enabled: bool
    fields: tuple[FieldValue, ...]
    consumed_bits: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "propertyChecksumEnabled": self.property_checksum_enabled,
            "fields": [item.to_dict() for item in self.fields],
            "consumedBits": self.consumed_bits,
        }


@dataclass(frozen=True)
class LayoutSchema:
    class_name: str
    fields: tuple[FieldSpec, ...]
    class_path: str | None = None
    short_name_index: int | None = None
    checksum: int | None = None
    signature_label: str | None = None

    @classmethod
    def from_dict(cls, document: dict[str, Any]) -> "LayoutSchema":
        if not isinstance(document, dict):
            raise LayoutError("schema entry must be an object")
        class_name = str(document.get("class_name") or document.get("className") or "")
        if not class_name:
            raise LayoutError("schema requires class_name")
        class_path = (
            str(document["class_path"])
            if document.get("class_path") is not None
            else None
        )
        short_name = document.get("short_name_index")
        checksum_raw = document.get("checksum")
        short_name_index = int(short_name) if short_name is not None else None
        checksum = (
            int(checksum_raw, 0)
            if isinstance(checksum_raw, str)
            else int(checksum_raw)
            if checksum_raw is not None
            else None
        )
        if (short_name_index is None) != (checksum is None):
            raise LayoutError(
                f"schema {class_name} must provide both short_name_index and checksum"
            )
        if class_path is None and short_name_index is None:
            raise LayoutError(f"schema {class_name} has no selection anchor")
        raw_fields = document.get("fields")
        if not isinstance(raw_fields, list) or not raw_fields:
            raise LayoutError(f"schema {class_name} requires fields")
        fields = tuple(FieldSpec.from_dict(item) for item in raw_fields)
        handles = [item.handle for item in fields]
        if handles != sorted(set(handles)):
            raise LayoutError(f"schema {class_name} handles must be unique and sorted")
        return cls(
            class_name=class_name,
            fields=fields,
            class_path=class_path,
            short_name_index=short_name_index,
            checksum=checksum,
            signature_label=(
                str(document["signature_label"])
                if document.get("signature_label") is not None
                else None
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "class_name": self.class_name,
            "class_path": self.class_path,
            "short_name_index": self.short_name_index,
            "checksum": self.checksum,
            "signature_label": self.signature_label,
            "fields": [item.to_dict() for item in self.fields],
        }


class LayoutSchemaRegistry:
    def __init__(self, schemas: list[LayoutSchema]) -> None:
        self.by_signature: dict[tuple[int, int], LayoutSchema] = {}
        self.by_path: dict[str, LayoutSchema] = {}
        for schema in schemas:
            if schema.short_name_index is not None and schema.checksum is not None:
                key = (schema.short_name_index, schema.checksum)
                if key in self.by_signature:
                    raise LayoutError(f"duplicate schema signature {key}")
                self.by_signature[key] = schema
            if schema.class_path:
                if schema.class_path in self.by_path:
                    raise LayoutError(f"duplicate schema class path {schema.class_path}")
                self.by_path[schema.class_path] = schema

    @classmethod
    def from_document(cls, document: dict[str, Any]) -> "LayoutSchemaRegistry":
        if not isinstance(document, dict) or document.get("format") != 1:
            raise LayoutError("unsupported layout schema format")
        raw_schemas = document.get("schemas")
        if not isinstance(raw_schemas, list):
            raise LayoutError("layout schema document requires schemas")
        return cls([LayoutSchema.from_dict(item) for item in raw_schemas])

    @classmethod
    def load(cls, path: str | Path) -> "LayoutSchemaRegistry":
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise LayoutError(f"cannot load layout schemas: {exc}") from exc
        return cls.from_document(document)

    def resolve(
        self,
        reference: ObjectReference | None,
        class_path: str | None,
    ) -> LayoutSchema | None:
        has_signature_identity = reference is not None and (
            reference.short_name_index is not None
            or reference.checksum is not None
        )
        if (
            reference is not None
            and reference.short_name_index is not None
            and reference.checksum is not None
        ):
            return self.by_signature.get(
                (reference.short_name_index, reference.checksum)
            )
        if class_path:
            schema = self.by_path.get(class_path)
            if schema is not None and (
                not has_signature_identity or schema.short_name_index is None
            ):
                return schema
        return None


def decode_rep_layout(
    data: bytes,
    bit_length: int,
    schema: LayoutSchema,
    *,
    previous: Mapping[str, Any] | None = None,
) -> DecodedLayout:
    """Decode one content-block payload using a build-matched schema."""
    if bit_length < 1 or bit_length > len(data) * 8:
        raise LayoutError("RepLayout bit length is outside the payload")
    reader = PacketBitReader(data, bit_length)
    checksum_enabled = bool(reader.bit())
    if checksum_enabled:
        raise LayoutError(
            f"schema {schema.class_name} does not include property-checksum layout"
        )
    by_handle = {item.handle: item for item in schema.fields}
    previous = previous or {}
    output: list[FieldValue] = []
    last = 0
    while True:
        handle, _ = reader.packed_int_lsb()
        if not handle:
            break
        if handle <= last:
            raise LayoutError(
                f"unordered RepLayout handle {handle} after {last} in "
                f"{schema.class_name}"
            )
        spec = by_handle.get(handle)
        if spec is None:
            raise LayoutError(
                f"schema {schema.class_name} is missing handle {handle}"
            )
        start = reader.position
        try:
            value = read_field_value(reader, spec, previous.get(spec.name))
        except (LayoutError, PacketBitstreamError, ReplicationError) as exc:
            raise LayoutError(
                f"{schema.class_name}.{spec.name} (handle {handle}, bit {start}): {exc}"
            ) from exc
        last = handle
        output.append(
            FieldValue(
                handle=handle,
                name=spec.name,
                kind=spec.kind,
                value=value,
                start_bit=start,
                end_bit=reader.position,
                semantic=spec.semantic,
                target=spec.target,
                options=spec.options,
            )
        )
    if reader.remaining:
        raise LayoutError(
            f"schema {schema.class_name} left {reader.remaining} trailing RepLayout bits"
        )
    return DecodedLayout(
        property_checksum_enabled=checksum_enabled,
        fields=tuple(output),
        consumed_bits=reader.position,
    )
