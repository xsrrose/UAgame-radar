#!/usr/bin/env python3
"""Decode the position/rotation block read by RVA 0x1401406f0.

The reader consumes LSB-first bits (RVA 0x1401166f0).  Values decoded here are
still UE world units (cm), before the 0x140163190 radar transform.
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


class BitstreamError(ValueError):
    pass


class BitReader:
    def __init__(
        self,
        data: bytes,
        bit_offset: int = 0,
        bit_length: int | None = None,
    ) -> None:
        self.data = bytes(data)
        self.bit_length = (
            len(self.data) * 8 if bit_length is None else int(bit_length)
        )
        if not 0 <= self.bit_length <= len(self.data) * 8:
            raise BitstreamError("bit length is outside the input")
        if not 0 <= bit_offset <= self.bit_length:
            raise BitstreamError("bit offset is outside the input")
        self.bit_offset = bit_offset
        self.start_offset = bit_offset

    @property
    def remaining(self) -> int:
        return self.bit_length - self.bit_offset

    def read_bits(self, count: int) -> int:
        if count < 0 or count > 32:
            raise BitstreamError(f"invalid bit count: {count}")
        if count > self.remaining:
            raise BitstreamError("truncated bitstream")
        value = 0
        for index in range(count):
            byte = self.data[self.bit_offset >> 3]
            bit = (byte >> (self.bit_offset & 7)) & 1
            value |= bit << index
            self.bit_offset += 1
        return value

    def read_bytes(self, count: int) -> bytes:
        return bytes(self.read_bits(8) for _ in range(count))


class BitWriter:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def write_bits(self, value: int, count: int) -> None:
        if count < 0 or count > 32:
            raise BitstreamError(f"invalid bit count: {count}")
        if not 0 <= value < (1 << count):
            raise BitstreamError(f"value {value} does not fit in {count} bits")
        self.bits.extend((value >> index) & 1 for index in range(count))

    def write_bytes(self, data: bytes) -> None:
        for byte in data:
            self.write_bits(byte, 8)

    def to_bytes(self) -> bytes:
        output = bytearray((len(self.bits) + 7) // 8)
        for index, bit in enumerate(self.bits):
            output[index >> 3] |= bit << (index & 7)
        return bytes(output)


def _read_truncated(reader: BitReader, limit: int) -> int:
    """Mirror the variable-width unsigned reader embedded in 0x1401406f0."""
    value = 0
    power = 1
    while value + power < limit:
        if reader.read_bits(1):
            value |= power
        power <<= 1
    return value


def _write_truncated(writer: BitWriter, value: int, limit: int) -> None:
    if not 0 <= value < limit:
        raise BitstreamError(f"value {value} is outside truncated range {limit}")
    power = 1
    bits: list[int] = []
    current = 0
    while current + power < limit:
        bit = 1 if value & power else 0
        bits.append(bit)
        if bit:
            current |= power
        power <<= 1
        if current + power >= limit and current == value:
            break
    if current != value:
        raise BitstreamError("value cannot be represented by the truncated reader")
    for bit in bits:
        writer.write_bits(bit, 1)


def _read_quantized_vector(reader: BitReader) -> list[float]:
    precision = _read_truncated(reader, 24)
    bias = 1 << (precision + 1)
    limit = bias * 2
    return [
        (_read_truncated(reader, limit) - bias) * 0.1 for _ in range(3)
    ]


def _read_control_vector(reader: BitReader) -> list[float]:
    if reader.read_bits(1):
        return _read_quantized_vector(reader)
    return list(struct.unpack("<3f", reader.read_bytes(12)))


def decode_position_bits(
    data: bytes,
    bit_offset: int = 0,
    *,
    bit_length: int | None = None,
    max_phases: int = 4,
) -> dict[str, Any]:
    """Decode up to four presence blocks from a 0x1401406f0 bitstream."""
    if not 0 < max_phases <= 4:
        raise BitstreamError("max_phases must be in 1..4")
    reader = BitReader(data, bit_offset, bit_length)
    position: list[float] | None = None
    rotation: list[float] | None = None
    extra_vectors: list[list[float]] = []
    phases: list[dict[str, Any]] = []
    for phase in range(max_phases):
        present = bool(reader.read_bits(1))
        if not present:
            phases.append({"phase": phase, "present": False})
            continue
        if phase == 1:
            values = [
                reader.read_bits(16) * (360.0 / 65536.0)
                if reader.read_bits(1)
                else 0.0
                for _ in range(3)
            ]
            rotation = values
            phases.append(
                {"phase": phase, "present": True, "kind": "rotation", "value": values}
            )
        else:
            values = _read_control_vector(reader)
            if phase == 0:
                position = values
            else:
                extra_vectors.append(values)
            phases.append(
                {"phase": phase, "present": True, "kind": "vector", "value": values}
            )
    return {
        "has_position": position is not None,
        "position": position,
        "has_rotation": rotation is not None,
        "rotation": rotation,
        # 0x1401406f0 writes encoded[1] to object+0x44, which 0x140108920
        # consumes as heading; +0x48 and +0x4c hold the other components.
        "heading": rotation[1] if rotation is not None else None,
        "extra_vectors": extra_vectors,
        "bit_offset": reader.start_offset,
        "bits_consumed": reader.bit_offset - reader.start_offset,
        "remaining_bits": reader.remaining,
        "phases": phases,
    }


def encode_position_bits(
    position: tuple[float, float, float] | None = None,
    rotation: tuple[float, float, float] | None = None,
    *,
    raw_position: bool = False,
    extra_vectors: tuple[tuple[float, float, float], ...] = (),
) -> bytes:
    """Build a fixture for decode_position_bits using the same bit grammar."""
    writer = BitWriter()

    def write_vector(vector: tuple[float, float, float]) -> None:
        writer.write_bits(1, 1)
        if raw_position:
            writer.write_bits(0, 1)
            writer.write_bytes(struct.pack("<3f", *vector))
            return
        scaled = []
        for component in vector:
            value = round(component / 0.1)
            if abs(value) > 32767:
                raise BitstreamError("quantized fixture value is too large")
            scaled.append(value)
        precision = max(0, max(abs(value) for value in scaled).bit_length())
        while max(abs(value) for value in scaled) >= (1 << (precision + 1)):
            precision += 1
        if precision >= 24:
            raise BitstreamError("quantized fixture precision exceeds decoder range")
        writer.write_bits(1, 1)
        _write_truncated(writer, precision, 24)
        bias = 1 << (precision + 1)
        for value in scaled:
            _write_truncated(writer, value + bias, bias * 2)

    if position is not None:
        write_vector(position)
    else:
        writer.write_bits(0, 1)

    if rotation is not None:
        writer.write_bits(1, 1)
        for angle in rotation:
            value = round((angle % 360.0) * 65536.0 / 360.0) & 0xFFFF
            writer.write_bits(1, 1)
            writer.write_bits(value, 16)
    else:
        writer.write_bits(0, 1)

    for vector in extra_vectors:
        write_vector(vector)
    for _ in range(2 - len(extra_vectors)):
        writer.write_bits(0, 1)
    return writer.to_bytes()


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?")
    parser.add_argument("--hex")
    parser.add_argument("--bit-offset", type=int, default=0)
    parser.add_argument("--bit-length", type=int)
    parser.add_argument("--max-phases", type=int, default=4)
    args = parser.parse_args(argv)
    try:
        if (args.input is None) == (args.hex is None):
            raise BitstreamError("provide exactly one of INPUT or --hex")
        data = (
            bytes.fromhex(args.hex)
            if args.hex is not None
            else Path(args.input).read_bytes()
        )
        result = decode_position_bits(
            data,
            args.bit_offset,
            bit_length=args.bit_length,
            max_phases=args.max_phases,
        )
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2, allow_nan=False)
        sys.stdout.write("\n")
        return 0
    except (BitstreamError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
