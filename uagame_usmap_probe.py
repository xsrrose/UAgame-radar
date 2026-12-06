"""Read enum and reflected-structure evidence from an Unreal .usmap file.

A .usmap name or property index is local to the mapping file and must not be
confused with a network name-table index or replication handle.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct

import zstandard


USMAP_MAGIC = 0x30C4
VERSION_LONG_FNAME = 2
VERSION_LARGE_ENUMS = 3
VERSION_EXPLICIT_ENUM_VALUES = 4
VERSION_ENGINE_VERSIONING = 5
COMPRESSION_NONE = 0
COMPRESSION_ZSTANDARD = 3

PROPERTY_TYPES = (
    "ByteProperty", "BoolProperty", "IntProperty", "FloatProperty",
    "ObjectProperty", "NameProperty", "DelegateProperty", "DoubleProperty",
    "ArrayProperty", "StructProperty", "StrProperty", "TextProperty",
    "InterfaceProperty", "MulticastDelegateProperty", "WeakObjectProperty",
    "LazyObjectProperty", "AssetObjectProperty", "SoftObjectProperty",
    "UInt64Property", "UInt32Property", "UInt16Property", "Int64Property",
    "Int16Property", "Int8Property", "MapProperty", "SetProperty",
    "EnumProperty", "FieldPathProperty", "OptionalProperty",
    "Utf8StrProperty", "AnsiStrProperty", "ClassProperty",
    "MulticastInlineDelegateProperty", "SoftClassProperty",
    "VerseStringProperty", "VerseDynamicProperty", "VerseFunctionProperty",
)


class UsmapError(ValueError):
    pass


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.position = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.position + size > len(self.data):
            raise UsmapError(
                f"need {size} bytes with {len(self.data) - self.position} remaining"
            )
        start = self.position
        self.position += size
        return self.data[start : self.position]

    def unpack(self, layout: str):
        size = struct.calcsize(layout)
        return struct.unpack(layout, self.take(size))[0]

    def u8(self) -> int:
        return self.unpack("<B")

    def u16(self) -> int:
        return self.unpack("<H")

    def u32(self) -> int:
        return self.unpack("<I")

    def u64(self) -> int:
        return self.unpack("<Q")


def _read_name(reader: Reader, names: list[str]) -> str:
    index = reader.u32()
    if index >= len(names):
        raise UsmapError(f"name index {index} exceeds table of {len(names)}")
    return names[index]


def _read_optional_name(reader: Reader, names: list[str]) -> str | None:
    index = reader.u32()
    if index == 0xFFFFFFFF:
        return None
    if index >= len(names):
        raise UsmapError(f"name index {index} exceeds table of {len(names)}")
    return names[index]


def _read_property_type(reader: Reader, names: list[str]) -> dict:
    type_id = reader.u8()
    if type_id >= len(PROPERTY_TYPES):
        raise UsmapError(f"unsupported property type {type_id:#x}")
    result = {"type": PROPERTY_TYPES[type_id]}
    if result["type"] == "EnumProperty":
        result["inner"] = _read_property_type(reader, names)
        result["enum"] = _read_optional_name(reader, names)
    elif result["type"] == "StructProperty":
        result["struct"] = _read_optional_name(reader, names)
    elif result["type"] in ("SetProperty", "ArrayProperty", "OptionalProperty"):
        result["inner"] = _read_property_type(reader, names)
    elif result["type"] == "MapProperty":
        result["key"] = _read_property_type(reader, names)
        result["value"] = _read_property_type(reader, names)
    return result


def read_usmap(data: bytes) -> dict:
    reader = Reader(data)
    magic = reader.u16()
    if magic != USMAP_MAGIC:
        raise UsmapError(f"invalid .usmap magic {magic:#x}")

    version = reader.u8()
    if version > VERSION_ENGINE_VERSIONING:
        raise UsmapError(f"unsupported .usmap version {version}")

    if version >= 1:
        has_versioning = bool(reader.u32())
        if has_versioning:
            if version >= VERSION_ENGINE_VERSIONING:
                raise UsmapError("engine-versioned .usmap headers are not implemented")
            reader.take(8)  # package UE4/UE5 versions
            custom_versions = reader.u32()
            reader.take(custom_versions * 20)
            reader.take(4)  # NetCL

    compression = reader.u8()
    compressed_size = reader.u32()
    decompressed_size = reader.u32()
    compressed = reader.take(compressed_size)
    if reader.position != len(data):
        raise UsmapError("trailing bytes after compressed .usmap body")

    if compression == COMPRESSION_NONE:
        if compressed_size != decompressed_size:
            raise UsmapError("uncompressed .usmap sizes do not match")
        body = compressed
    elif compression == COMPRESSION_ZSTANDARD:
        try:
            body = zstandard.ZstdDecompressor().decompress(
                compressed, max_output_size=decompressed_size
            )
        except zstandard.ZstdError as exc:
            raise UsmapError("invalid Zstandard .usmap body") from exc
    else:
        raise UsmapError(f"unsupported .usmap compression {compression}")
    if len(body) != decompressed_size:
        raise UsmapError(
            f"decompressed size {len(body)} does not match {decompressed_size}"
        )

    body_reader = Reader(body)
    name_count = body_reader.u32()
    names = []
    for _ in range(name_count):
        length = (
            body_reader.u16()
            if version >= VERSION_LONG_FNAME
            else body_reader.u8()
        )
        try:
            names.append(body_reader.take(length).decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise UsmapError("invalid UTF-8 in .usmap name table") from exc

    enum_count = body_reader.u32()
    enums = {}
    for _ in range(enum_count):
        enum_name = _read_name(body_reader, names)
        entry_count = (
            body_reader.u16()
            if version >= VERSION_LARGE_ENUMS
            else body_reader.u8()
        )
        values = {}
        for ordinal in range(entry_count):
            value = (
                body_reader.u64()
                if version >= VERSION_EXPLICIT_ENUM_VALUES
                else ordinal
            )
            value_name = _read_name(body_reader, names)
            values.setdefault(value, value_name)
        enums.setdefault(enum_name, values)

    enum_table_end = body_reader.position
    struct_count = body_reader.u32()
    structs = {}
    for _ in range(struct_count):
        struct_name = _read_name(body_reader, names)
        super_name = _read_optional_name(body_reader, names)
        property_count = body_reader.u16()
        serializable_property_count = body_reader.u16()
        properties = []
        for _ in range(serializable_property_count):
            index = body_reader.u16()
            array_dim = body_reader.u8()
            property_name = _read_name(body_reader, names)
            properties.append(
                {
                    "index": index,
                    "array_dim": array_dim,
                    "name": property_name,
                    "property_type": _read_property_type(body_reader, names),
                }
            )
        structs.setdefault(
            struct_name,
            {
                "super": super_name,
                "property_count": property_count,
                "serializable_property_count": serializable_property_count,
                "properties": properties,
            },
        )

    if body_reader.position != len(body):
        raise UsmapError(
            f"{len(body) - body_reader.position} trailing bytes after structure table"
        )

    return {
        "magic": magic,
        "version": version,
        "compression": compression,
        "compressed_size": compressed_size,
        "decompressed_size": decompressed_size,
        "name_count": name_count,
        "enum_count": enum_count,
        "enum_table_end": enum_table_end,
        "enums": enums,
        "struct_count": struct_count,
        "body_end": body_reader.position,
        "structs": structs,
    }


def read_enum_table(data: bytes) -> dict:
    """Backward-compatible entry point; now validates the complete mapping."""
    return read_usmap(data)


def probe(path: Path, enum_names: list[str], struct_names: list[str]) -> dict:
    parsed = read_usmap(path.read_bytes())
    selected = {
        name: parsed["enums"].get(name)
        for name in enum_names
        if name in parsed["enums"]
    }
    return {
        key: parsed[key]
        for key in (
            "magic",
            "version",
            "compression",
            "compressed_size",
            "decompressed_size",
            "name_count",
            "enum_count",
            "struct_count",
        )
    } | {
        "selected_enums": selected,
        "selected_structs": {
            name: parsed["structs"][name]
            for name in struct_names
            if name in parsed["structs"]
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--enum", action="append", default=[])
    parser.add_argument("--struct", action="append", default=[])
    args = parser.parse_args()
    print(
        json.dumps(
            probe(args.input, args.enum, args.struct), ensure_ascii=False, indent=2
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
