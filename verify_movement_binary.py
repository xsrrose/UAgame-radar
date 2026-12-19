#!/usr/bin/env python3
"""Differential check of replication_position.py against the original function.

This emulates RVA 0x1401406f0 directly from analysis/unpacked.init.bin.  It
requires the optional unicorn package and is not needed by the offline parser.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

from replication_position import decode_position_bits, encode_position_bits


IMAGE_BASE = 0x140000000
SCAN_BASE = 0x700000000000
MOVEMENT_RVA = 0x1406F0


def _run_original(image: bytes, payload: bytes, bit_length: int) -> dict[str, object]:
    from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, UC_PROT_ALL, Uc, UcError
    from unicorn.x86_const import (
        UC_X86_REG_RCX,
        UC_X86_REG_RDX,
        UC_X86_REG_RIP,
        UC_X86_REG_RSP,
    )

    page = 0x1000
    emulator = Uc(UC_ARCH_X86, UC_MODE_64)
    image_size = (len(image) + page - 1) & ~(page - 1)
    emulator.mem_map(IMAGE_BASE, image_size, UC_PROT_ALL)
    emulator.mem_write(IMAGE_BASE, image)
    emulator.mem_map(SCAN_BASE, 0x100000, UC_PROT_ALL)

    data_address = SCAN_BASE + 0x1000
    vector_address = SCAN_BASE + 0x2000
    reader_address = SCAN_BASE + 0x3000
    state_address = SCAN_BASE + 0x4000
    return_address = SCAN_BASE + 0x5000
    stack_pointer = SCAN_BASE + 0x80000

    emulator.mem_write(data_address, payload)
    emulator.mem_write(
        vector_address,
        struct.pack(
            "<QQQ",
            data_address,
            data_address + len(payload),
            data_address + len(payload),
        ),
    )
    emulator.mem_write(
        reader_address,
        struct.pack("<QIIQ", vector_address, bit_length, 0, 0) + b"\0" * 8,
    )
    emulator.mem_write(state_address, b"\0" * 0x80)
    emulator.mem_write(return_address, b"\xcc")
    emulator.mem_write(stack_pointer - 8, struct.pack("<Q", return_address))
    emulator.reg_write(UC_X86_REG_RSP, stack_pointer - 8)
    emulator.reg_write(UC_X86_REG_RCX, reader_address)
    emulator.reg_write(UC_X86_REG_RDX, state_address)

    finished: list[bool] = []

    def stop_at_return(uc, address, size, user_data) -> None:
        if address == return_address:
            finished.append(True)
            uc.emu_stop()

    emulator.hook_add(UC_HOOK_CODE, stop_at_return)
    try:
        emulator.emu_start(
            IMAGE_BASE + MOVEMENT_RVA,
            IMAGE_BASE + MOVEMENT_RVA + 0x720,
            count=2_000_000,
        )
    except UcError as exc:
        raise RuntimeError(
            f"emulation failed at {emulator.reg_read(UC_X86_REG_RIP):#x}: {exc}"
        ) from exc
    if not finished:
        raise RuntimeError("original movement function did not return")

    cursor = struct.unpack("<I", emulator.mem_read(reader_address + 0xC, 4))[0]
    error = emulator.mem_read(reader_address + 0x10, 1)[0]
    values = struct.unpack("<8f", bytes(emulator.mem_read(state_address + 0x38, 0x20)))
    return {
        "cursor": cursor,
        "error": error,
        "position": list(values[:3]),
        "rotation": [values[4], values[3], values[5]],
        "has_position": bool(emulator.mem_read(state_address + 0x60, 1)[0]),
    }


def _assert_close(label: str, left: list[float], right: list[float]) -> None:
    if len(left) != len(right) or any(
        abs(a - b) > 1e-5 for a, b in zip(left, right)
    ):
        raise AssertionError(f"{label}: Python={left}, image={right}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--snapshot",
        type=Path,
        default=Path(__file__).resolve().parent / "analysis" / "unpacked.init.bin",
    )
    args = parser.parse_args(argv)
    try:
        import unicorn  # noqa: F401
    except ImportError:
        print("error: optional dependency unicorn is not installed", file=sys.stderr)
        return 2

    image_path = args.snapshot
    image = image_path.read_bytes()
    # The raw-float fallback allocates through the executable's runtime heap
    # shim, so keep the emulator differential on the allocation-free packed
    # path.  The raw fallback is covered by the unit round-trip fixture.
    payload = encode_position_bits(
        position=(1.2, -0.8, 0.3),
        rotation=(10.0, 20.0, 90.0),
        raw_position=False,
    )
    decoded = decode_position_bits(payload)
    original = _run_original(image, payload, decoded["bits_consumed"])
    _assert_close("position", decoded["position"], original["position"])
    _assert_close("rotation", decoded["rotation"], original["rotation"])
    if decoded["bits_consumed"] != original["cursor"]:
        raise AssertionError(
            f"bit cursor: Python={decoded['bits_consumed']}, "
            f"image={original['cursor']}"
        )
    if original["error"]:
        raise AssertionError("original decoder set its error flag")
    print(
        f"packed: ok, {decoded['bits_consumed']} bits, "
        f"position={original['position']}, rotation={original['rotation']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
