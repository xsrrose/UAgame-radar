"""Probe UAGame's post-AES UE4 packet and bunch framing.

This module deliberately stops at bunch payloads. Actor replication is only
decoded after the enclosing packet tiles exactly with one header profile.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Any


class BitError(ValueError):
    pass


class BitReader:
    def __init__(self, data: bytes, bit_count: int):
        if bit_count < 0 or bit_count > len(data) * 8:
            raise ValueError("invalid bit count")
        self.data = data
        self.bit_count = bit_count
        self.position = 0

    def remaining(self) -> int:
        return self.bit_count - self.position

    def bits(self, count: int) -> int:
        if count < 0 or count > 64 or count > self.remaining():
            raise BitError(f"need {count} bits with {self.remaining()} remaining")
        start = self.position
        self.position += count
        if not count:
            return 0
        first = start // 8
        last = (start + count + 7) // 8
        value = int.from_bytes(self.data[first:last], "little")
        return (value >> (start & 7)) & ((1 << count) - 1)

    def bit(self) -> int:
        return self.bits(1)

    def int32(self) -> int:
        value = self.bits(32)
        return value - (1 << 32) if value & (1 << 31) else value

    def serialize_int(self, maximum: int) -> int:
        if maximum <= 0:
            raise BitError(f"invalid SerializeInt maximum {maximum}")
        value = 0
        mask = 1
        while value + mask < maximum:
            if self.bit():
                value |= mask
            mask <<= 1
        return value

    def packed_int(self, variant: str) -> tuple[int, list[int]]:
        value = 0
        raw = []
        for group in range(5):
            encoded = self.bits(8)
            raw.append(encoded)
            if variant == "lsb":
                value |= (encoded >> 1) << (group * 7)
                if not encoded & 1:
                    return value, raw
            elif variant == "msb":
                value |= (encoded & 0x7F) << (group * 7)
                if not encoded & 0x80:
                    return value, raw
            else:
                raise ValueError(f"unknown packed-int variant {variant}")
        raise BitError("SerializeIntPacked exceeds 32 bits")

    def take(self, count: int) -> bytes:
        if count > self.remaining():
            raise BitError(f"payload {count} exceeds {self.remaining()} remaining bits")
        out = slice_bits(self.data, self.position, count)
        self.position += count
        return out


def slice_bits(data: bytes, start: int, count: int) -> bytes:
    if start < 0 or count < 0 or start + count > len(data) * 8:
        raise BitError("bit slice outside buffer")
    if not count:
        return b""
    value = int.from_bytes(data[start // 8 : (start + count + 7) // 8], "little")
    value >>= start & 7
    value &= (1 << count) - 1
    return value.to_bytes((count + 7) // 8, "little")


def highest_set_bit(data: bytes, bit_count: int) -> int:
    for position in range(bit_count - 1, -1, -1):
        if data[position // 8] & (1 << (position & 7)):
            return position
    raise BitError("missing inner termination bit")


@dataclass
class Bunch:
    start_bit: int
    end_bit: int = 0
    control: int = 0
    open: int = 0
    close: int = 0
    close_reason: int | None = None
    replication_paused: int = 0
    reliable: int = 0
    channel: int = 0
    channel_raw: list[int] = field(default_factory=list)
    has_exports: int = 0
    has_must_map: int = 0
    partial: int = 0
    partial_initial: int = 0
    partial_final: int = 0
    reliable_sequence: int | None = None
    channel_name: dict[str, Any] | None = None
    payload_bits: int = 0
    payload_start_bit: int = 0
    payload_hex: str = ""


@dataclass
class PacketProbe:
    packet_index: int
    direction: str
    plaintext_bits: int
    notify_packed: int = 0
    history_count: int = 0
    ack_sequence: int = 0
    packet_sequence: int = 0
    history_words: list[int] = field(default_factory=list)
    body_start_bit: int = 0
    inner_termination_bit: int | None = None
    packet_info_bits: int = 0
    frame_time_flag: int | None = None
    frame_time_byte: int | None = None
    remote_rate_byte: int | None = None
    bunches: list[Bunch] = field(default_factory=list)
    consumed_bits: int = 0
    tiled: bool = False
    error: str | None = None
    error_bit: int | None = None


def read_fname(reader: BitReader, packed_variant: str) -> dict[str, Any]:
    start = reader.position
    hardcoded = reader.bit()
    if hardcoded:
        index, raw = reader.packed_int(packed_variant)
        # UE hardcoded names use EName indices. A large value is structural
        # evidence of a wrong header profile, not a valid dynamic name.
        if index > 4096:
            raise BitError(f"hardcoded FName index {index} is implausible")
        return {
            "hardcoded": True,
            "index": index,
            "raw": raw,
            "start_bit": start,
            "end_bit": reader.position,
        }

    length = reader.int32()
    units = abs(length)
    if units > 4096:
        raise BitError(f"invalid FName string length {length}")
    unit_bits = 16 if length < 0 else 8
    raw = reader.take(units * unit_bits)
    number = reader.int32()
    encoding = "utf-16-le" if length < 0 else "utf-8"
    terminator = b"\x00\x00" if length < 0 else b"\x00"
    text = raw[:-len(terminator)] if raw.endswith(terminator) else raw
    return {
        "hardcoded": False,
        "text": text.decode(encoding, errors="replace"),
        "number": number,
        "start_bit": start,
        "end_bit": reader.position,
    }


def read_bunch(
    reader: BitReader,
    *,
    packed_variant: str,
    max_packet_bytes: int,
    close_reason_max: int,
) -> Bunch:
    bunch = Bunch(start_bit=reader.position)
    bunch.control = reader.bit()
    if bunch.control:
        bunch.open = reader.bit()
        bunch.close = reader.bit()
        if bunch.close:
            bunch.close_reason = reader.serialize_int(close_reason_max)
    bunch.replication_paused = reader.bit()
    bunch.reliable = reader.bit()
    bunch.channel, bunch.channel_raw = reader.packed_int(packed_variant)
    if bunch.channel >= 32767:
        raise BitError(f"channel {bunch.channel} exceeds MaxChannelSize")
    bunch.has_exports = reader.bit()
    bunch.has_must_map = reader.bit()
    bunch.partial = reader.bit()
    if bunch.reliable:
        bunch.reliable_sequence = reader.serialize_int(1024)
    if bunch.partial:
        bunch.partial_initial = reader.bit()
        bunch.partial_final = reader.bit()
    if bunch.reliable or bunch.open:
        bunch.channel_name = read_fname(reader, packed_variant)
    bunch.payload_bits = reader.serialize_int(max_packet_bytes * 8)
    bunch.payload_start_bit = reader.position
    bunch.payload_hex = reader.take(bunch.payload_bits).hex()
    bunch.end_bit = reader.position
    return bunch


def probe_packet(
    row: dict[str, Any],
    *,
    packed_variant: str = "lsb",
    max_packet_bytes: int = 1024,
    close_reason_max: int = 15,
) -> PacketProbe:
    data = bytes.fromhex(row["plaintext_hex"])
    total_bits = int(row["plaintext_bits"])
    out = PacketProbe(int(row["packet_index"]), row["direction"], total_bits)
    try:
        reader = BitReader(data, total_bits)
        out.notify_packed = reader.bits(32)
        out.history_count = (out.notify_packed & 0xF) + 1
        out.ack_sequence = (out.notify_packed >> 4) & 0x3FFF
        out.packet_sequence = (out.notify_packed >> 18) & 0x3FFF
        out.history_words = [reader.bits(32) for _ in range(out.history_count)]
        out.body_start_bit = reader.position

        body = slice_bits(data, reader.position, reader.remaining())
        body_storage_bits = reader.remaining()
        inner = highest_set_bit(body, body_storage_bits)
        out.inner_termination_bit = out.body_start_bit + inner
        body_reader = BitReader(body, inner)

        packet_info_start = body_reader.position
        out.frame_time_flag = body_reader.bit()
        # This UAGame build gates the whole extended PacketInfo block. The
        # common ACK-only shape is exactly: zero gate + inner termination.
        if out.frame_time_flag:
            if out.direction == "s2c":
                out.frame_time_byte = body_reader.bits(8)
            out.remote_rate_byte = body_reader.bits(8)
            # Captures use three additional PacketInfo bits in both directions.
            # Their meaning is unresolved; they are not part of the bunch header.
            body_reader.bits(3)
        out.packet_info_bits = body_reader.position - packet_info_start

        while body_reader.remaining():
            start = body_reader.position
            try:
                out.bunches.append(
                    read_bunch(
                        body_reader,
                        packed_variant=packed_variant,
                        max_packet_bytes=max_packet_bytes,
                        close_reason_max=close_reason_max,
                    )
                )
            except BitError as exc:
                out.error = str(exc)
                out.error_bit = out.body_start_bit + body_reader.position
                body_reader.position = start
                break
        out.consumed_bits = body_reader.position
        out.tiled = out.error is None and body_reader.position == inner
    except BitError as exc:
        out.error = str(exc)
        out.error_bit = out.body_start_bit
    return out


def load_rows(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def summarize(probes: list[PacketProbe]) -> dict[str, Any]:
    by_direction = defaultdict(lambda: Counter(total=0, tiled=0, ack_only=0, bunches=0))
    errors = Counter()
    channels = Counter()
    for probe in probes:
        stats = by_direction[probe.direction]
        stats["total"] += 1
        stats["tiled"] += int(probe.tiled)
        stats["ack_only"] += int(probe.tiled and not probe.bunches)
        stats["bunches"] += len(probe.bunches)
        for bunch in probe.bunches:
            channels[bunch.channel] += 1
        if probe.error:
            label = probe.error.split(" with ", 1)[0]
            errors[label] += 1
    return {
        "directions": {key: dict(value) for key, value in by_direction.items()},
        "top_errors": errors.most_common(12),
        "top_channels": channels.most_common(20),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--packed", choices=("lsb", "msb"), default="lsb")
    parser.add_argument("--max-packet", type=int, default=1024)
    parser.add_argument("--close-reason-max", type=int, default=15)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    probes = [
        probe_packet(
            row,
            packed_variant=args.packed,
            max_packet_bytes=args.max_packet,
            close_reason_max=args.close_reason_max,
        )
        for row in load_rows(args.input)
    ]
    report = {
        "profile": {
            "packed_variant": args.packed,
            "max_packet_bytes": args.max_packet,
            "close_reason_max": args.close_reason_max,
        },
        "summary": summarize(probes),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.output:
        with args.output.open("w", encoding="utf-8") as handle:
            for probe in probes:
                handle.write(json.dumps(asdict(probe), separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
