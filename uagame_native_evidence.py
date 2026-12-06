"""Capture read-only code evidence and query it offline. Never captures .data."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct

from codeguard_aes_scan import CodeGuardReader, DEFAULT_SDK_ROOT, parse_remote_pe


def capture(pid, output):
    card = os.environ.pop("CODEGUARD_CARD")
    reader = CodeGuardReader(DEFAULT_SDK_ROOT, card)
    del card
    try:
        base = reader.get_main_module(pid)
        header = reader.read(pid, base, 4096)
        pe = struct.unpack_from("<I", header, 0x3C)[0]
        size, sections = parse_remote_pe(reader, pid, base)
        manifest = dict(pid=pid, image_base=base, image_size=size,
                        pe_timestamp=struct.unpack_from("<I", header, pe + 8)[0],
                        captured_at=datetime.now(timezone.utc).isoformat(), sections=[])
        output.mkdir(parents=True, exist_ok=False)
        for section in sections:
            if section.name not in (".text", ".pdata", ".rdata"):
                continue
            data = bytearray()
            unreadable = []
            for offset in range(0, section.size, 1024 * 1024):
                length = min(1024 * 1024, section.size - offset)
                try:
                    data.extend(reader.read(pid, section.address + offset, length))
                except OSError:
                    for page in range(offset, offset + length, 4096):
                        count = min(4096, offset + length - page)
                        try:
                            data.extend(reader.read(pid, section.address + page, count))
                        except OSError:
                            data.extend(bytes(count))
                            unreadable.append([section.address + page - base, count])
            filename = section.name.lstrip(".") + ".bin"
            (output / filename).write_bytes(data)
            manifest["sections"].append(dict(name=section.name, rva=section.address-base,
                size=section.size, file=filename, sha256=hashlib.sha256(data).hexdigest(),
                read_bytes=section.size-sum(n for _, n in unreadable), unreadable=unreadable))
        (output / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(json.dumps(manifest, indent=2))
    finally:
        reader.close()


class Image:
    def __init__(self, path):
        self.manifest = json.loads((path / "manifest.json").read_text())
        self.sections = [(s, (path / s["file"]).read_bytes()) for s in self.manifest["sections"]]
        pdata = next(data for s, data in self.sections if s["name"] == ".pdata")
        self.functions = list(struct.iter_unpack("<III", pdata[:len(pdata)//12*12]))

    def read(self, rva, count):
        for s, data in self.sections:
            offset = rva - s["rva"]
            if 0 <= offset and offset + count <= len(data):
                if any(rva < start+n and start < rva+count for start, n in s["unreadable"]):
                    raise ValueError("unreadable capture interval")
                return data[offset:offset+count]
        raise ValueError(f"uncaptured RVA {rva:#x}")

    def bounds(self, rva):
        import bisect
        index = bisect.bisect_right(self.functions, (rva, 0xFFFFFFFF, 0xFFFFFFFF)) - 1
        if index >= 0:
            start, end, unwind = self.functions[index]
            if start <= rva < end:
                return start, end, unwind
        raise ValueError(f"no function at {rva:#x}")

    def disasm(self, rva, count=None):
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        start, end, unwind = self.bounds(rva)
        if count is not None:
            start, end = rva, rva + count
        print(f"FUNCTION {start:#x}..{end:#x} unwind={unwind:#x}")
        decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        for ins in decoder.disasm(self.read(start, end-start), start):
            print(f"{ins.address:08x} {ins.bytes.hex():24s} {ins.mnemonic:8s} {ins.op_str}")

    def xrefs(self, target, branch=False):
        import re
        pattern = (rb"[\xe8\xe9].{4}|\x0f[\x80-\x8f].{4}" if branch else
                   rb"[\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d].{4}")
        # Lookahead permits overlapping candidates. Hits still need disassembly
        # from a known function boundary before being treated as instructions.
        for s, data in self.sections:
            if s["name"] != ".text":
                continue
            for match in re.finditer(b"(?=(" + pattern + b"))", data, re.DOTALL):
                raw = match.group(1)
                source = s["rva"] + match.start()
                destination = source + len(raw) + struct.unpack("<i", raw[-4:])[0]
                if destination == target:
                    try:
                        bounds = self.bounds(source)
                    except ValueError:
                        bounds = None
                    print(hex(source), raw.hex(), tuple(hex(v) for v in bounds) if bounds else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--capture", type=int, metavar="PID")
    parser.add_argument("--disasm", type=lambda x: int(x, 0))
    parser.add_argument("--count", type=lambda x: int(x, 0))
    parser.add_argument("--xref", type=lambda x: int(x, 0))
    parser.add_argument("--branch", action="store_true")
    args = parser.parse_args()
    if args.capture:
        capture(args.capture, args.path)
        return
    image = Image(args.path)
    if args.disasm is not None:
        image.disasm(args.disasm, args.count)
    if args.xref is not None:
        image.xrefs(args.xref, args.branch)


if __name__ == "__main__":
    main()
