"""Focused, read-only analysis helpers for UAGame encryption functions."""

from __future__ import annotations

import argparse
import ctypes as c
import getpass
import os
from pathlib import Path
import re
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM, Cs
from capstone.x86_const import X86_REG_RIP

from codeguard_aes_scan import CodeGuardReader, DEFAULT_SDK_ROOT, parse_remote_pe


DEFAULT_RVAS = (0x03972ED0, 0x03972F90)


def runtime_function_bounds(reader: CodeGuardReader, pid: int, base: int, rva: int) -> tuple[int, int]:
    header = reader.read(pid, base, 4096)
    pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
    optional_offset = pe_offset + 24
    magic = struct.unpack_from("<H", header, optional_offset)[0]
    directory_offset = optional_offset + (112 if magic == 0x20B else 96)
    exception_rva, exception_size = struct.unpack_from("<II", header, directory_offset + 3 * 8)
    entry_count = exception_size // 12

    def read_entry(index: int) -> tuple[int, int, int]:
        data = reader.read(pid, base + exception_rva + index * 12, 12)
        return struct.unpack("<III", data)

    low, high = 0, entry_count
    while low < high:
        middle = (low + high) // 2
        begin, _end, _unwind = read_entry(middle)
        if begin <= rva:
            low = middle + 1
        else:
            high = middle
    if low:
        begin, end, _unwind = read_entry(low - 1)
        if begin <= rva < end:
            return begin, end
    raise RuntimeError(f"RVA 0x{rva:X} was not found in the exception directory")


def printable_at(reader: CodeGuardReader, pid: int, address: int) -> str | None:
    try:
        data = reader.read(pid, address, 192)
    except OSError:
        return None
    ascii_end = data.find(b"\0")
    if 4 <= ascii_end <= 160:
        raw = data[:ascii_end]
        if all(0x20 <= value < 0x7F for value in raw):
            return raw.decode("ascii")
    wide_end = None
    for offset in range(0, min(len(data) - 1, 320), 2):
        if data[offset : offset + 2] == b"\0\0":
            wide_end = offset
            break
    if wide_end is not None and 8 <= wide_end <= 320:
        raw = data[:wide_end]
        try:
            text = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
        if all(character.isprintable() for character in text):
            return f'L"{text}"'
    return None


def disassemble_function(
    reader: CodeGuardReader, pid: int, base: int, rva: int, force_size: int | None = None
) -> tuple[int, int, list[int]]:
    used_fallback = False
    if force_size is not None:
        begin, end = rva, rva + force_size
        used_fallback = True
    else:
        try:
            begin, end = runtime_function_bounds(reader, pid, base, rva)
        except (OSError, RuntimeError):
            begin, end = rva, rva + 0x1000
            used_fallback = True
    address = base + begin
    code = reader.read(pid, address, end - begin)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    calls: list[int] = []
    boundary = "fallback" if used_fallback else "pdata"
    print(
        f"\nFUNCTION requested=0x{rva:X} bounds=0x{begin:X}-0x{end:X} "
        f"size=0x{end-begin:X} source={boundary}"
    )
    for instruction in decoder.disasm(code, address):
        annotations: list[str] = []
        for operand in instruction.operands:
            if operand.type == CS_OP_IMM and instruction.mnemonic == "call":
                calls.append(operand.imm)
                annotations.append(f"call_rva=0x{operand.imm - base:X}")
            elif operand.type == CS_OP_MEM and operand.mem.base == X86_REG_RIP:
                target = instruction.address + instruction.size + operand.mem.disp
                text = printable_at(reader, pid, target)
                annotation = f"rip=0x{target - base:X}"
                if text:
                    annotation += f" {text!r}"
                annotations.append(annotation)
        suffix = " ; " + " | ".join(annotations) if annotations else ""
        raw = instruction.bytes.hex(" ")
        print(
            f"0x{instruction.address:016X}  {raw:<30} "
            f"{instruction.mnemonic:<8} {instruction.op_str}{suffix}"
        )
        if used_fallback and instruction.mnemonic.startswith("ret"):
            end = instruction.address + instruction.size - base
            break
    return begin, end, calls


def scan_direct_callers(
    reader: CodeGuardReader,
    pid: int,
    sections,
    targets: dict[int, str],
) -> list[tuple[int, int, str]]:
    results: list[tuple[int, int, str]] = []
    for section in sections:
        if not section.executable:
            continue
        offset = 0
        overlap = b""
        while offset < section.size:
            size = min(1024 * 1024, section.size - offset)
            address = section.address + offset
            try:
                current = reader.read(pid, address, size)
            except OSError:
                pages = bytearray()
                page_offset = 0
                while page_offset < size:
                    page_size = min(4096, size - page_offset)
                    try:
                        pages.extend(reader.read(pid, address + page_offset, page_size))
                    except OSError:
                        pages.extend(b"\0" * page_size)
                    page_offset += page_size
                current = bytes(pages)
            data = overlap + current
            data_address = section.address + offset - len(overlap)
            cursor = 0
            while True:
                index = data.find(b"\xE8", cursor)
                if index < 0 or index + 5 > len(data):
                    break
                call_address = data_address + index
                displacement = struct.unpack_from("<i", data, index + 1)[0]
                destination = call_address + 5 + displacement
                if destination in targets:
                    results.append((call_address, destination, targets[destination]))
                cursor = index + 1
            overlap = current[-4:]
            offset += size
    return sorted(set(results))


def scan_relative_branches(reader: CodeGuardReader, pid: int, sections, targets: list[int]):
    """Find direct x64 call/jump references to exact runtime addresses."""
    targets_set = set(targets)
    results = []
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    for section in sections:
        if not section.executable:
            continue
        offset = 0
        overlap = b""
        while offset < section.size:
            size = min(1024 * 1024, section.size - offset)
            address = section.address + offset
            try:
                current = reader.read(pid, address, size)
            except OSError:
                current = bytearray()
                for page_offset in range(0, size, 4096):
                    page_size = min(4096, size - page_offset)
                    try:
                        current.extend(reader.read(pid, address + page_offset, page_size))
                    except OSError:
                        current.extend(b"\0" * page_size)
                current = bytes(current)
            data = overlap + current
            data_address = address - len(overlap)
            for instruction in decoder.disasm(data, data_address):
                if instruction.mnemonic not in {"call", "jmp"} and not instruction.mnemonic.startswith("j"):
                    continue
                if not instruction.operands or instruction.operands[0].type != CS_OP_IMM:
                    continue
                destination = instruction.operands[0].imm
                if destination in targets_set:
                    results.append(
                        (instruction.address, destination, instruction.mnemonic, instruction.op_str)
                    )
            overlap = current[-16:]
            offset += size
    return sorted(set(results))


def scan_strings(reader: CodeGuardReader, pid: int, sections, terms: list[str]):
    needles = []
    for term in terms:
        needles.append((term, "ascii", term.encode("ascii")))
        needles.append((term, "utf16", term.encode("utf-16-le")))
    results = []
    for section in sections:
        if not section.readable:
            continue
        offset = 0
        overlap = b""
        while offset < section.size:
            size = min(1024 * 1024, section.size - offset)
            address = section.address + offset
            try:
                current = reader.read(pid, address, size)
            except OSError:
                pages = bytearray()
                page_offset = 0
                while page_offset < size:
                    page_size = min(4096, size - page_offset)
                    try:
                        pages.extend(reader.read(pid, address + page_offset, page_size))
                    except OSError:
                        pages.extend(b"\0" * page_size)
                    page_offset += page_size
                current = bytes(pages)
            data = overlap + current
            data_address = section.address + offset - len(overlap)
            for term, encoding, needle in needles:
                start = 0
                while True:
                    found = data.find(needle, start)
                    if found < 0:
                        break
                    results.append((data_address + found, section.name, term, encoding))
                    start = found + 1
            overlap = current[-128:]
            offset += size
    return sorted(set(results))


def scan_rip_references(reader: CodeGuardReader, pid: int, sections, targets: list[int]):
    targets_set = set(targets)
    results = []
    # REX.W + LEA/MOV r64,[RIP+disp32], with any destination register.
    pattern = re.compile(rb"[\x48\x4c](?:\x8d|\x8b)[\x05\x0d\x15\x1d\x25\x2d\x35\x3d].{4}", re.DOTALL)
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    for section in sections:
        if not section.executable:
            continue
        offset = 0
        overlap = b""
        while offset < section.size:
            size = min(1024 * 1024, section.size - offset)
            current = reader.read(pid, section.address + offset, size)
            data = overlap + current
            data_address = section.address + offset - len(overlap)
            for match in pattern.finditer(data):
                instruction_address = data_address + match.start()
                displacement = struct.unpack_from("<i", match.group(0), 3)[0]
                destination = instruction_address + 7 + displacement
                if destination not in targets_set:
                    continue
                instruction = next(decoder.disasm(match.group(0), instruction_address), None)
                if instruction:
                    results.append(
                        (instruction.address, destination, instruction.mnemonic, instruction.op_str)
                    )
            overlap = current[-6:]
            offset += size
    return sorted(set(results))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--sdk-root", type=Path, default=DEFAULT_SDK_ROOT)
    parser.add_argument("--rva", type=lambda value: int(value, 0), action="append")
    parser.add_argument("--force-size", type=lambda value: int(value, 0))
    parser.add_argument("--callers", action="store_true")
    parser.add_argument("--find-string", action="append")
    parser.add_argument("--xref", type=lambda value: int(value, 0), action="append")
    parser.add_argument("--branch-xref", type=lambda value: int(value, 0), action="append")
    args = parser.parse_args()
    rvas = tuple(args.rva or (() if args.find_string else DEFAULT_RVAS))
    card = os.environ.pop("CODEGUARD_CARD", None) or getpass.getpass("CodeGuard card (hidden): ")
    reader = CodeGuardReader(args.sdk_root.resolve(), card)
    del card
    try:
        base = reader.get_main_module(args.pid)
        if not base:
            raise RuntimeError("failed to resolve main module")
        _image_size, sections = parse_remote_pe(reader, args.pid, base)
        print(f"PID={args.pid} base=0x{base:X}")
        if args.find_string:
            matches = scan_strings(reader, args.pid, sections, args.find_string)
            print(f"\nSTRING MATCHES ({len(matches)})")
            for address, section, term, encoding in matches:
                print(
                    f"0x{address:016X} RVA 0x{address-base:X} "
                    f"{section:<8} {encoding:<5} {term}"
                )
        if args.xref:
            targets = [base + value if value < base else value for value in args.xref]
            references = scan_rip_references(reader, args.pid, sections, targets)
            print(f"\nRIP REFERENCES ({len(references)})")
            for source, destination, mnemonic, operands in references:
                print(
                    f"0x{source:016X} RVA 0x{source-base:X} -> "
                    f"RVA 0x{destination-base:X}: {mnemonic} {operands}"
                )
        if args.branch_xref:
            targets = [base + value if value < base else value for value in args.branch_xref]
            references = scan_relative_branches(reader, args.pid, sections, targets)
            print(f"\nRELATIVE BRANCH REFERENCES ({len(references)})")
            for source, destination, mnemonic, operands in references:
                print(
                    f"0x{source:016X} RVA 0x{source-base:X} -> "
                    f"RVA 0x{destination-base:X}: {mnemonic} {operands}"
                )
        functions = []
        for rva in rvas:
            begin, end, calls = disassemble_function(
                reader, args.pid, base, rva, force_size=args.force_size
            )
            functions.append((begin, end, calls))
        if args.callers:
            targets = {base + begin: f"RVA 0x{begin:X}" for begin, _end, _calls in functions}
            callers = scan_direct_callers(reader, args.pid, sections, targets)
            print(f"\nDIRECT CALLERS ({len(callers)})")
            for source, destination, name in callers:
                print(
                    f"0x{source:016X} RVA 0x{source-base:X} -> "
                    f"0x{destination:016X} {name}"
                )
        return 0
    finally:
        reader.close()


if __name__ == "__main__":
    raise SystemExit(main())
