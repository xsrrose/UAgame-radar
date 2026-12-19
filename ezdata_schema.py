#!/usr/bin/env python3
"""Decode and encode the Ezdata radar protobuf recovered from Ez_ABINetanalyze.

The executable embeds this FileDescriptorProto at RVA 0x14041dd30.  This module
implements the small protobuf-wire subset needed by that schema, so decoding
does not require installing Google's protobuf runtime.
"""

from __future__ import annotations

import argparse
import json
import math
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class EzdataError(ValueError):
    pass


@dataclass(frozen=True)
class FieldSpec:
    name: str
    kind: str
    repeated: bool = False

    @property
    def wire_type(self) -> int:
        if self.kind in ("float",):
            return 5
        if self.kind in ("uint32", "bool"):
            return 0
        return 2


def _fields(*rows: tuple[int, str, str, bool]) -> dict[int, FieldSpec]:
    return {
        number: FieldSpec(name, kind, repeated)
        for number, name, kind, repeated in rows
    }


SCHEMA: dict[str, dict[int, FieldSpec]] = {
    "player": _fields(
        (1, "x", "float", False),
        (2, "y", "float", False),
        (3, "z", "float", False),
        (4, "e", "float", False),
        (5, "n", "string", False),
        (6, "st", "uint32", False),
        (7, "h", "float", False),
        (8, "t", "uint32", False),
        (9, "d", "uint32", False),
        (10, "w", "string", False),
        (11, "aim", "bool", False),
        (12, "ae", "bool", False),
        (13, "al", "uint32", False),
        (14, "an", "uint32", False),
        (15, "am", "uint32", False),
        (16, "kill", "uint32", False),
        (17, "ai", "bool", False),
        (18, "bs", "bool", False),
        (19, "hl", "uint32", False),
        (20, "bl", "uint32", False),
        (21, "hh", "float", False),
        (22, "bh", "float", False),
        (23, "mhh", "float", False),
        (24, "mbh", "float", False),
        (25, "c", "uint32", False),
        (26, "t7", "bool", False),
        (27, "tm", "bool", False),
        (28, "id", "uint32", False),
    ),
    "item": _fields(
        (1, "x", "float", False),
        (2, "y", "float", False),
        (3, "z", "float", False),
        (4, "l", "uint32", False),
        (5, "n", "string", False),
        (6, "v", "uint32", False),
        (7, "d", "uint32", False),
        (8, "id", "uint32", False),
    ),
    "child": _fields(
        (1, "l", "uint32", False),
        (2, "n", "string", False),
        (3, "v", "uint32", False),
    ),
    "con": _fields(
        (1, "x", "float", False),
        (2, "y", "float", False),
        (3, "z", "float", False),
        (4, "n", "string", False),
        (5, "d", "uint32", False),
        (6, "o", "bool", False),
        (7, "t", "uint32", False),
        (8, "id", "uint32", False),
        (9, "ci", "child", True),
    ),
    "exit": _fields(
        (1, "x", "float", False),
        (2, "y", "float", False),
        (3, "z", "float", False),
        (4, "n", "string", False),
        (5, "p", "string", False),
        (6, "s", "uint32", False),
        (7, "t", "uint32", False),
        (8, "d", "uint32", False),
        (9, "id", "uint32", False),
    ),
    "pro": _fields(
        (1, "x", "float", False),
        (2, "y", "float", False),
        (3, "z", "float", False),
        (4, "n", "string", False),
        (5, "d", "uint32", False),
        (6, "t", "float", False),
        (7, "f", "float", False),
        (8, "id", "uint32", False),
    ),
    "ez": _fields(
        (1, "s", "uint32", False),
        (2, "m", "string", False),
        (3, "loc", "player", False),
        (4, "f", "player", True),
        (5, "em", "player", True),
        (6, "c", "con", True),
        (7, "i", "item", True),
        (8, "e", "exit", True),
        (9, "p", "pro", True),
    ),
}


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for index in range(10):
        if offset >= len(data):
            raise EzdataError("truncated protobuf varint")
        byte = data[offset]
        offset += 1
        if index == 9 and byte > 1:
            raise EzdataError("protobuf varint exceeds 64 bits")
        value |= (byte & 0x7F) << (7 * index)
        if byte < 0x80:
            return value, offset
    raise EzdataError("protobuf varint is longer than 10 bytes")


def _encode_varint(value: int) -> bytes:
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise EzdataError(f"varint value is outside uint64: {value}")
    output = bytearray()
    while value >= 0x80:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


def _skip_unknown(
    data: bytes, offset: int, wire_type: int
) -> tuple[int, int | bytes, int]:
    start = offset
    if wire_type == 0:
        value, offset = _read_varint(data, offset)
        return offset, value, start
    if wire_type == 1:
        if offset + 8 > len(data):
            raise EzdataError("truncated unknown fixed64 field")
        return offset + 8, data[offset : offset + 8], start
    if wire_type == 2:
        length, offset = _read_varint(data, offset)
        if length > len(data) - offset:
            raise EzdataError("truncated unknown length-delimited field")
        return offset + length, data[offset : offset + length], start
    if wire_type == 5:
        if offset + 4 > len(data):
            raise EzdataError("truncated unknown fixed32 field")
        return offset + 4, data[offset : offset + 4], start
    raise EzdataError(f"unsupported protobuf wire type {wire_type}")


def _decode_scalar(kind: str, wire_type: int, raw: Any) -> Any:
    if kind == "float":
        return struct.unpack("<f", raw)[0]
    if kind == "uint32":
        return int(raw) & 0xFFFFFFFF
    if kind == "bool":
        return bool(raw)
    if kind == "string":
        return raw.decode("utf-8", "replace")
    raise EzdataError(f"unknown scalar kind: {kind}")


def _decode_message(
    kind: str, data: bytes, *, max_depth: int = 32, depth: int = 0
) -> dict[str, Any]:
    if depth > max_depth:
        raise EzdataError("protobuf nesting depth exceeded")
    fields = SCHEMA[kind]
    result: dict[str, Any] = {}
    unknown: list[dict[str, Any]] = []
    offset = 0
    while offset < len(data):
        field_offset = offset
        key, offset = _read_varint(data, offset)
        number = key >> 3
        wire_type = key & 7
        if number <= 0 or number > 0x1FFFFFFF:
            raise EzdataError(f"invalid protobuf field number {number}")
        spec = fields.get(number)
        if (
            spec is None
            or spec.wire_type != wire_type
            or wire_type not in (0, 2, 5)
        ):
            offset, raw, _ = _skip_unknown(data, offset, wire_type)
            unknown.append(
                {
                    "field": number,
                    "wire_type": wire_type,
                    "offset": field_offset,
                    "value": raw.hex() if isinstance(raw, bytes) else raw,
                }
            )
            continue
        if wire_type == 0:
            raw, offset = _read_varint(data, offset)
        elif wire_type == 5:
            if offset + 4 > len(data):
                raise EzdataError(
                    f"truncated fixed32 for {kind}.{spec.name}"
                )
            raw = data[offset : offset + 4]
            offset += 4
        else:
            length, offset = _read_varint(data, offset)
            if length > len(data) - offset:
                raise EzdataError(
                    f"truncated length-delimited field for {kind}.{spec.name}"
                )
            raw = data[offset : offset + length]
            offset += length

        if spec.kind in SCHEMA:
            value = _decode_message(
                spec.kind, raw, max_depth=max_depth, depth=depth + 1
            )
        else:
            value = _decode_scalar(spec.kind, wire_type, raw)
        if spec.repeated:
            result.setdefault(spec.name, []).append(value)
        else:
            result[spec.name] = value
    if unknown:
        result["_unknown_fields"] = unknown
    return result


def decode_message(kind: str, data: bytes, *, max_depth: int = 32) -> dict[str, Any]:
    if kind not in SCHEMA:
        raise EzdataError(f"unknown Ezdata message kind: {kind}")
    if not isinstance(data, (bytes, bytearray)):
        raise EzdataError("protobuf input must be bytes")
    return _decode_message(kind, bytes(data), max_depth=max_depth)


def decode_ez(data: bytes, *, max_depth: int = 32) -> dict[str, Any]:
    """Decode a serialized Ezdata.ez message."""
    return decode_message("ez", data, max_depth=max_depth)


def _encode_message(kind: str, value: dict[str, Any]) -> bytes:
    if not isinstance(value, dict):
        raise EzdataError(f"{kind} must be a JSON object")
    output = bytearray()
    for number, spec in sorted(SCHEMA[kind].items()):
        if spec.name not in value:
            continue
        raw_value = value[spec.name]
        values = raw_value if spec.repeated else [raw_value]
        if not isinstance(values, list):
            raise EzdataError(f"{kind}.{spec.name} must be an array")
        for item in values:
            key = (number << 3) | spec.wire_type
            output.extend(_encode_varint(key))
            if spec.kind == "float":
                output.extend(struct.pack("<f", float(item)))
            elif spec.kind == "uint32":
                integer = int(item)
                if not 0 <= integer <= 0xFFFFFFFF:
                    raise EzdataError(
                        f"{kind}.{spec.name} is outside uint32: {integer}"
                    )
                output.extend(_encode_varint(integer))
            elif spec.kind == "bool":
                output.extend(_encode_varint(1 if item else 0))
            elif spec.kind == "string":
                encoded = str(item).encode("utf-8")
                output.extend(_encode_varint(len(encoded)))
                output.extend(encoded)
            else:
                encoded = _encode_message(spec.kind, item)
                output.extend(_encode_varint(len(encoded)))
                output.extend(encoded)
    return bytes(output)


def encode_message(kind: str, value: dict[str, Any]) -> bytes:
    if kind not in SCHEMA:
        raise EzdataError(f"unknown Ezdata message kind: {kind}")
    return _encode_message(kind, value)


def encode_ez(value: dict[str, Any]) -> bytes:
    return encode_message("ez", value)


def decode_frames(
    data: bytes, framing: str = "raw", *, max_depth: int = 32
) -> list[dict[str, Any]]:
    """Decode one or more serialized messages using an optional length prefix."""
    if framing == "raw":
        return [{"offset": 0, "size": len(data), "message": decode_ez(data, max_depth=max_depth)}]
    frames: list[dict[str, Any]] = []
    offset = 0
    while offset < len(data):
        start = offset
        if framing == "varint":
            length, offset = _read_varint(data, offset)
        elif framing in ("u32le", "u32be"):
            if len(data) - offset < 4:
                raise EzdataError("truncated 32-bit frame length")
            byteorder = "little" if framing == "u32le" else "big"
            length = int.from_bytes(data[offset : offset + 4], byteorder)
            offset += 4
        else:
            raise EzdataError(f"unsupported framing mode: {framing}")
        if length > len(data) - offset:
            raise EzdataError("frame payload extends beyond input")
        payload = data[offset : offset + length]
        offset += length
        frames.append(
            {
                "offset": start,
                "size": offset - start,
                "message": decode_ez(payload, max_depth=max_depth),
            }
        )
    return frames


@dataclass(frozen=True)
class RadarTransformConfig:
    """Runtime map transform values used by world_to_radar.

    Defaults equal the constructor state at image load: cm -> m with scale
    100, no xy calibration, and heading offsets of +/-90 only for the two
    explicitly recognised maps.  The live program may load values into the
    corresponding globals from Config.Bin.
    """

    scale: float = 100.0
    height_heading_adjust: float = 90.0
    calibration_enabled: bool = False
    x_scale: float = 1.0
    x_offset: float = 0.0
    y_scale: float = 1.0
    y_offset: float = 0.0
    bypass_scale: bool = False


KNOWN_SWAPPED_MAPS = {"Lake_Main", "TVStation_Main"}


def world_to_radar(
    map_name: str,
    world_xyz: tuple[float, float, float],
    heading: float,
    config: RadarTransformConfig = RadarTransformConfig(),
) -> tuple[float, float, float, float]:
    """Mirror RVA 0x140163190: world cm/heading -> Ezdata meters/heading."""
    if len(world_xyz) != 3:
        raise EzdataError("world_xyz must contain exactly three values")
    world_x, world_y, world_z = map(float, world_xyz)
    swap_xy = config.calibration_enabled and map_name in KNOWN_SWAPPED_MAPS
    if config.bypass_scale:
        x = world_x
        y = world_y
    else:
        scaled_x = world_x / config.scale
        scaled_y = world_y / config.scale
        if config.calibration_enabled:
            if swap_xy:
                x = scaled_y * config.x_scale + config.x_offset
                y = scaled_x * config.y_scale + config.y_offset
            else:
                x = scaled_x * config.x_scale + config.x_offset
                y = scaled_y * config.y_scale + config.y_offset
        else:
            x = scaled_x
            y = scaled_y
    z = world_z / config.scale
    if map_name == "Lake_Main":
        heading -= config.height_heading_adjust
    elif map_name == "TVStation_Main":
        heading += config.height_heading_adjust
    return x, y, z, float(heading)


def radar_view(decoded: dict[str, Any]) -> dict[str, Any]:
    """Flatten Ezdata.ez into the entity lists a radar renderer consumes."""
    if not isinstance(decoded, dict):
        raise EzdataError("decoded Ezdata message must be an object")
    players: list[dict[str, Any]] = []
    for key, group in (("loc", "local"), ("f", "friendly"), ("em", "enemy")):
        items = [decoded[key]] if key == "loc" and key in decoded else decoded.get(key, [])
        for index, player in enumerate(items):
            players.append({"group": group, "index": index, **player})
    return {
        "map": decoded.get("m", ""),
        "sequence": decoded.get("s", 0),
        "players": players,
        "containers": decoded.get("c", []),
        "items": decoded.get("i", []),
        "exits": decoded.get("e", []),
        "markers": decoded.get("p", []),
    }


def _load_input(path: str | None, hex_text: str | None) -> bytes:
    if (path is None) == (hex_text is None):
        raise EzdataError("provide exactly one of INPUT or --hex")
    if hex_text is not None:
        try:
            return bytes.fromhex(hex_text)
        except ValueError as exc:
            raise EzdataError("--hex is not valid hexadecimal") from exc
    return Path(path).read_bytes()


def _print_json(value: Any) -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    json.dump(
        value,
        sys.stdout,
        ensure_ascii=False,
        indent=2,
        allow_nan=False,
    )
    sys.stdout.write("\n")


def _finite_json(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, list):
        return [_finite_json(item) for item in value]
    if isinstance(value, dict):
        return {key: _finite_json(item) for key, item in value.items()}
    return value


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    decode_parser = subparsers.add_parser("decode", help="decode Ezdata protobuf")
    decode_parser.add_argument("input", nargs="?")
    decode_parser.add_argument("--hex")
    decode_parser.add_argument(
        "--framing", choices=("raw", "varint", "u32le", "u32be"), default="raw"
    )
    decode_parser.add_argument("--radar-view", action="store_true")

    encode_parser = subparsers.add_parser("encode", help="encode Ezdata JSON")
    encode_parser.add_argument("input")
    encode_parser.add_argument("--output")

    args = parser.parse_args(argv)
    try:
        if args.command == "decode":
            data = _load_input(args.input, args.hex)
            frames = decode_frames(data, args.framing)
            if args.radar_view:
                for frame in frames:
                    frame["radar"] = radar_view(frame["message"])
                result: Any = frames[0]["radar"] if args.framing == "raw" else frames
            else:
                result = (
                    frames[0]["message"] if args.framing == "raw" else frames
                )
            _print_json(_finite_json(result))
            return 0
        document = json.loads(Path(args.input).read_text(encoding="utf-8"))
        encoded = encode_ez(document)
        if args.output:
            Path(args.output).write_bytes(encoded)
            print(f"wrote {len(encoded)} bytes to {args.output}")
        else:
            sys.stdout.write(encoded.hex() + "\n")
        return 0
    except (EzdataError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
