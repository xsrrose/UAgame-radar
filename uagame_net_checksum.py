"""Compute UE4.26 network class checksums from reflected schemas.

The network checksum is not a normal UTF-8 CRC. UE4 feeds every TCHAR into
CRC32 as a zero-extended four-byte code point, then recursively includes the
fields of struct and array properties.
"""

from __future__ import annotations

import zlib


CPP_TYPES = {
    "BoolProperty": "bool",
    "ByteProperty": "uint8",
    "DoubleProperty": "double",
    "FloatProperty": "float",
    "IntProperty": "int32",
    "Int8Property": "int8",
    "Int16Property": "int16",
    "Int64Property": "int64",
    "NameProperty": "FName",
    "ObjectProperty": "UObject*",
    "StrProperty": "FString",
    "TextProperty": "FText",
    "UInt16Property": "uint16",
    "UInt32Property": "uint32",
    "UInt64Property": "uint64",
}


def str_crc32(text: str, checksum: int = 0) -> int:
    """Match ``FCrc::StrCrc32<TCHAR>`` for UE4's two-byte TCHAR builds."""
    expanded = b"".join(ord(character).to_bytes(4, "little") for character in text)
    return zlib.crc32(expanded, checksum)


def cpp_type(property_type: dict, overrides: dict[str, str] | None = None) -> str:
    kind = property_type["type"]
    if overrides and kind in overrides:
        return overrides[kind]
    if kind == "EnumProperty":
        return property_type["enum"]
    if kind == "StructProperty":
        return f"F{property_type['struct']}"
    if kind == "ArrayProperty":
        return "TArray"
    if kind == "MapProperty":
        return "TMap"
    if kind == "SetProperty":
        return "TSet"
    return CPP_TYPES[kind]


def property_checksum(
    prop: dict,
    structs: dict,
    checksum: int = 0,
    *,
    type_overrides: dict[str, str] | None = None,
    included_struct_fields: dict[str, set[str]] | None = None,
) -> int:
    """Apply ``FClassNetCacheMgr::GetPropertyChecksum`` to one property."""
    checksum = str_crc32(prop["name"].lower(), checksum)
    checksum = str_crc32(cpp_type(prop["property_type"], type_overrides).lower(), checksum)
    checksum = str_crc32(str(prop.get("array_dim", 1)), checksum)
    kind = prop["property_type"]["type"]
    if kind == "ArrayProperty":
        inner = {
            "name": prop["name"],
            "array_dim": 1,
            "property_type": prop["property_type"]["inner"],
        }
        return property_checksum(
            inner,
            structs,
            checksum,
            type_overrides=type_overrides,
            included_struct_fields=included_struct_fields,
        )
    if kind == "StructProperty":
        struct_name = prop["property_type"]["struct"]
        checksum = str_crc32(struct_name.lower(), checksum)
        selected = None if included_struct_fields is None else included_struct_fields.get(struct_name)
        fields = structs[struct_name]["properties"]
        for field in sorted(fields, key=lambda value: value["index"]):
            if selected is None or field["name"] in selected:
                checksum = property_checksum(
                    field,
                    structs,
                    checksum,
                    type_overrides=type_overrides,
                    included_struct_fields=included_struct_fields,
                )
    return checksum


def class_checksum(
    class_name: str,
    structs: dict,
    inherited_checksum: int = 0,
    *,
    included_properties: set[str] | None = None,
    type_overrides: dict[str, str] | None = None,
    included_struct_fields: dict[str, set[str]] | None = None,
) -> int:
    """Checksum the selected owned properties of a reflected class."""
    checksum = inherited_checksum
    for prop in sorted(structs[class_name]["properties"], key=lambda value: value["index"]):
        if included_properties is None or prop["name"] in included_properties:
            checksum = property_checksum(
                prop,
                structs,
                checksum,
                type_overrides=type_overrides,
                included_struct_fields=included_struct_fields,
            )
    return checksum
