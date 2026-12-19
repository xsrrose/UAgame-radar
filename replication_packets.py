#!/usr/bin/env python3
"""Decode UE4 packet and bunch framing inside authenticated UDP payloads.

The layout matches RVA 0x140116c80 in the analysed image.  Bunches expose a
bounded payload bitstream; channel 1's payload is the stream consumed by
repl_parser.py.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


class PacketBitstreamError(ValueError):
    pass


class PacketBitReader:
    def __init__(self, data: bytes, bit_count: int | None = None) -> None:
        self.data = bytes(data)
        self.bit_count = len(self.data) * 8 if bit_count is None else int(bit_count)
        if not 0 <= self.bit_count <= len(self.data) * 8:
            raise PacketBitstreamError("bit count is outside the input")
        self.position = 0

    @property
    def remaining(self) -> int:
        return self.bit_count - self.position

    def bits(self, count: int) -> int:
        if count < 0 or count > 32:
            raise PacketBitstreamError(f"invalid bit count: {count}")
        if count > self.remaining:
            raise PacketBitstreamError(
                f"need {count} bits with {self.remaining} remaining"
            )
        if not count:
            return 0
        start = self.position
        self.position += count
        first = start >> 3
        last = (start + count + 7) >> 3
        value = int.from_bytes(self.data[first:last], "little")
        return (value >> (start & 7)) & ((1 << count) - 1)

    def bit(self) -> int:
        return self.bits(1)

    def int32(self) -> int:
        value = self.bits(32)
        return value - (1 << 32) if value & (1 << 31) else value

    def serialize_int(self, maximum: int) -> int:
        """Decode SerializeInt, including non-power-of-two truncated ranges."""
        if maximum <= 0:
            raise PacketBitstreamError(f"invalid SerializeInt maximum {maximum}")
        value = 0
        mask = 1
        while value + mask < maximum:
            if self.bit():
                value |= mask
            mask <<= 1
        return value

    def packed_int_lsb(self) -> tuple[int, list[int]]:
        """Decode UE4's SerializeIntPacked with low-bit-first chunks."""
        value = 0
        raw: list[int] = []
        for group in range(5):
            encoded = self.bits(8)
            raw.append(encoded)
            if group == 4 and encoded > 0x1F:
                raise PacketBitstreamError("SerializeIntPacked exceeds 32 bits")
            value |= (encoded >> 1) << (group * 7)
            if not (encoded & 1):
                return value, raw
        raise PacketBitstreamError("SerializeIntPacked is too long")

    def take(self, count: int) -> bytes:
        if count < 0 or count > self.remaining:
            raise PacketBitstreamError(
                f"payload {count} exceeds {self.remaining} remaining bits"
            )
        result = slice_bits(self.data, self.position, count)
        self.position += count
        return result


def slice_bits(data: bytes, start: int, count: int) -> bytes:
    if start < 0 or count < 0 or start + count > len(data) * 8:
        raise PacketBitstreamError("bit slice outside buffer")
    if not count:
        return b""
    first = start >> 3
    last = (start + count + 7) >> 3
    value = int.from_bytes(data[first:last], "little") >> (start & 7)
    value &= (1 << count) - 1
    return value.to_bytes((count + 7) // 8, "little")


def highest_set_bit(data: bytes, bit_count: int) -> int:
    if bit_count < 0 or bit_count > len(data) * 8:
        raise PacketBitstreamError("termination search is outside the input")
    for position in range(bit_count - 1, -1, -1):
        if data[position >> 3] & (1 << (position & 7)):
            return position
    raise PacketBitstreamError("missing inner termination bit")


@dataclass
class ChannelName:
    hardcoded: bool
    index: int | None = None
    text: str | None = None
    number: int | None = None
    packed_raw: list[int] = field(default_factory=list)
    start_bit: int = 0
    end_bit: int = 0

    @property
    def display(self) -> str:
        if self.hardcoded:
            return f"NameIndex({self.index})"
        text = self.text or ""
        if self.number:
            return f"{text}_{self.number - 1}"
        return text


@dataclass
class ReplicationBunch:
    index: int
    start_bit: int
    end_bit: int
    control: int
    open: int
    close: int
    close_reason: int | None
    replication_paused: int
    reliable: int
    channel: int
    channel_raw: list[int]
    has_exports: int
    has_must_map: int
    partial: int
    partial_initial: int
    partial_final: int
    reliable_sequence: int | None
    channel_name: ChannelName | None
    payload_bits: int
    payload_start_bit: int
    payload: bytes

    @property
    def payload_hex(self) -> str:
        return self.payload.hex()

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["payloadHex"] = self.payload_hex
        result.pop("payload")
        return result


@dataclass
class ReplicationPacket:
    plaintext_bits: int
    notify_packed: int
    history_count: int
    ack_sequence: int
    packet_sequence: int
    history_words: list[int]
    body_start_bit: int
    inner_termination_bit: int
    packet_info_gate: int
    packet_info_code: int | None
    packet_info_has_byte: int
    packet_info_byte: int | None
    packet_info_bits: int
    bunches: list[ReplicationBunch]
    consumed_bits: int
    tiled: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "plaintextBits": self.plaintext_bits,
            "notifyPacked": self.notify_packed,
            "historyCount": self.history_count,
            "ackSequence": self.ack_sequence,
            "packetSequence": self.packet_sequence,
            "historyWords": self.history_words,
            "bodyStartBit": self.body_start_bit,
            "innerTerminationBit": self.inner_termination_bit,
            "packetInfoGate": self.packet_info_gate,
            "packetInfoCode": self.packet_info_code,
            "packetInfoHasByte": self.packet_info_has_byte,
            "packetInfoByte": self.packet_info_byte,
            "packetInfoBits": self.packet_info_bits,
            "bunches": [bunch.to_dict() for bunch in self.bunches],
            "consumedBits": self.consumed_bits,
            "tiled": self.tiled,
        }


def read_channel_name(
    reader: PacketBitReader,
) -> ChannelName:
    start = reader.position
    hardcoded = reader.bit()
    if hardcoded:
        index, raw = reader.packed_int_lsb()
        if index > 4096:
            raise PacketBitstreamError(f"hardcoded FName index {index} is implausible")
        return ChannelName(
            hardcoded=True,
            index=index,
            packed_raw=raw,
            start_bit=start,
            end_bit=reader.position,
        )
    length = reader.int32()
    units = abs(length)
    if units > 4096:
        raise PacketBitstreamError(f"invalid FName string length {length}")
    unit_bits = 16 if length < 0 else 8
    raw = reader.take(units * unit_bits)
    number = reader.int32()
    if length < 0:
        text = raw.decode("utf-16le", "strict")
        text = text.split("\0", 1)[0]
    else:
        raw = raw.split(b"\0", 1)[0]
        text = raw.decode("utf-8", "strict")
    return ChannelName(
        hardcoded=False,
        text=text,
        number=number,
        start_bit=start,
        end_bit=reader.position,
    )


def read_bunch(
    reader: PacketBitReader,
    *,
    index: int = 0,
    max_packet_bytes: int = 1024,
    close_reason_max: int = 15,
) -> ReplicationBunch:
    start = reader.position
    control = reader.bit()
    open_flag = 0
    close_flag = 0
    close_reason: int | None = None
    if control:
        open_flag = reader.bit()
        close_flag = reader.bit()
        if close_flag:
            close_reason = reader.serialize_int(close_reason_max)
    replication_paused = reader.bit()
    reliable = reader.bit()
    channel, channel_raw = reader.packed_int_lsb()
    if channel >= 32767:
        raise PacketBitstreamError(f"channel {channel} exceeds MaxChannelSize")
    has_exports = reader.bit()
    has_must_map = reader.bit()
    partial = reader.bit()
    reliable_sequence: int | None = None
    if reliable:
        reliable_sequence = reader.serialize_int(1024)
    partial_initial = 0
    partial_final = 0
    if partial:
        partial_initial = reader.bit()
        partial_final = reader.bit()
    channel_name: ChannelName | None = None
    if reliable or open_flag:
        channel_name = read_channel_name(reader)
    payload_bits = reader.serialize_int(max_packet_bytes * 8)
    payload_start = reader.position
    payload = reader.take(payload_bits)
    return ReplicationBunch(
        index=index,
        start_bit=start,
        end_bit=reader.position,
        control=control,
        open=open_flag,
        close=close_flag,
        close_reason=close_reason,
        replication_paused=replication_paused,
        reliable=reliable,
        channel=channel,
        channel_raw=channel_raw,
        has_exports=has_exports,
        has_must_map=has_must_map,
        partial=partial,
        partial_initial=partial_initial,
        partial_final=partial_final,
        reliable_sequence=reliable_sequence,
        channel_name=channel_name,
        payload_bits=payload_bits,
        payload_start_bit=payload_start,
        payload=payload,
    )


def decode_packet(
    data: bytes,
    *,
    bit_length: int | None = None,
    direction: str = "s2c",
    max_packet_bytes: int = 1024,
    close_reason_max: int = 15,
    trim_terminator: bool = True,
) -> ReplicationPacket:
    """Decode one authenticated post-AES UE4 packet."""
    if direction not in ("s2c", "c2s"):
        raise PacketBitstreamError("direction must be s2c or c2s")
    total_bits = len(data) * 8 if bit_length is None else int(bit_length)
    reader = PacketBitReader(data, total_bits)
    if reader.remaining < 32:
        raise PacketBitstreamError("packet is shorter than NotifyPacket")
    notify_packed = reader.bits(32)
    history_count = (notify_packed & 0xF) + 1
    ack_sequence = (notify_packed >> 4) & 0x3FFF
    packet_sequence = (notify_packed >> 18) & 0x3FFF
    if reader.remaining < history_count * 32:
        raise PacketBitstreamError("truncated acknowledgement history")
    history_words = [reader.bits(32) for _ in range(history_count)]
    body_start = reader.position
    body_bits = reader.remaining
    if trim_terminator:
        body_storage = slice_bits(data, body_start, body_bits)
        inner_bits = highest_set_bit(body_storage, body_bits)
    else:
        inner_bits = body_bits
    inner_termination_bit = body_start + inner_bits
    body = PacketBitReader(slice_bits(data, body_start, inner_bits), inner_bits)
    packet_info_start = body.position
    packet_info_gate = body.bit()
    packet_info_code: int | None = None
    packet_info_has_byte = 0
    packet_info_byte: int | None = None
    if packet_info_gate:
        packet_info_code = body.serialize_int(1024)
        packet_info_has_byte = body.bit()
        if packet_info_has_byte and direction == "s2c":
            packet_info_byte = body.bits(8)
    packet_info_bits = body.position - packet_info_start

    bunches: list[ReplicationBunch] = []
    while body.remaining:
        bunches.append(
            read_bunch(
                body,
                index=len(bunches),
                max_packet_bytes=max_packet_bytes,
                close_reason_max=close_reason_max,
            )
        )
    return ReplicationPacket(
        plaintext_bits=total_bits,
        notify_packed=notify_packed,
        history_count=history_count,
        ack_sequence=ack_sequence,
        packet_sequence=packet_sequence,
        history_words=history_words,
        body_start_bit=body_start,
        inner_termination_bit=inner_termination_bit,
        packet_info_gate=packet_info_gate,
        packet_info_code=packet_info_code,
        packet_info_has_byte=packet_info_has_byte,
        packet_info_byte=packet_info_byte,
        packet_info_bits=packet_info_bits,
        bunches=bunches,
        consumed_bits=body.position,
        tiled=body.position == inner_bits,
    )


def decode_inner_payload_data(data: bytes) -> list[ReplicationPacket]:
    """Decode all packets in an exact authenticated in-memory payload.

    The deployed stream carries one packet per authenticated datagram.  This
    helper is intentionally limited to that deployed shape; concatenated
    streams require their outer packet lengths and are rejected.
    """
    return [decode_packet(data, direction="s2c")]


def _print_json(value: Any) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    json.dump(value, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?")
    parser.add_argument("--hex")
    parser.add_argument("--bit-length", type=int)
    parser.add_argument("--direction", choices=("s2c", "c2s"), default="s2c")
    parser.add_argument("--keep-terminator", action="store_true")
    args = parser.parse_args(argv)
    try:
        if (args.input is None) == (args.hex is None):
            raise PacketBitstreamError("provide exactly one of INPUT or --hex")
        data = (
            bytes.fromhex(args.hex)
            if args.hex is not None
            else Path(args.input).read_bytes()
        )
        packet = decode_packet(
            data,
            bit_length=args.bit_length,
            direction=args.direction,
            trim_terminator=not args.keep_terminator,
        )
        _print_json(packet.to_dict())
        return 0
    except (PacketBitstreamError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
