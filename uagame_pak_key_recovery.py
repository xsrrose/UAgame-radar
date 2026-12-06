"""Recover a live UAGame PAK key through read-only CodeGuard access.

The probe mode is intentionally small: it authenticates, resolves the target's
main module, validates the PE image, and records section metadata.  Later
recovery stages can use that evidence without ever calling a write API.
"""

from __future__ import annotations

import argparse
import ctypes as c
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import struct

from codeguard_aes_scan import (
    CodeGuardReader,
    DEFAULT_SDK_ROOT,
    Diagnostics,
    parse_remote_pe,
)


def probe(pid: int, output: Path, sdk_root: Path = DEFAULT_SDK_ROOT) -> dict:
    card = os.environ.pop("CODEGUARD_CARD", None)
    if not card:
        raise RuntimeError("CODEGUARD_CARD is required for the elevated probe")

    reader = CodeGuardReader(sdk_root.resolve(), card)
    del card
    try:
        diagnostics = Diagnostics()
        c.set_last_error(0)
        if not reader.diagnostics(c.byref(diagnostics)):
            error = c.get_last_error()
            raise OSError(error, "CodeGuard diagnostics failed")

        c.set_last_error(0)
        base = reader.get_main_module(pid)
        if not base:
            error = c.get_last_error()
            raise OSError(error, f"could not resolve PID {pid} main module")

        header = reader.read(pid, base, 4096)
        image_size, sections = parse_remote_pe(reader, pid, base)
        pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
        result = {
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "access": "read-only",
            "pid": pid,
            "image_base": f"0x{base:X}",
            "image_size": image_size,
            "mz": header[:2] == b"MZ",
            "pe_timestamp": struct.unpack_from("<I", header, pe_offset + 8)[0],
            "diagnostics": {
                "windows_build": diagnostics.BuildNumber,
                "pml4_ready": diagnostics.Pml4Ready,
                "invlpg_ready": diagnostics.InvlpgReady,
                "system_cr3_state": diagnostics.SystemCr3,
            },
            "sections": [
                {
                    "name": section.name,
                    "rva": section.address - base,
                    "size": section.size,
                    "characteristics": f"0x{section.characteristics:08X}",
                    "readable": section.readable,
                    "executable": section.executable,
                }
                for section in sections
            ],
        }
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result
    finally:
        reader.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sdk-root", type=Path, default=DEFAULT_SDK_ROOT)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.pid <= 0:
        raise ValueError("PID must be positive")
    result = probe(args.pid, args.output, args.sdk_root)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
