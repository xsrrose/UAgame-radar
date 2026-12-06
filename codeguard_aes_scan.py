"""Read a process main image through CodeGuard and locate AES implementation clues.

The scanner is intentionally read-only.  It inspects PE sections in the target's
main module and reports static constants, AES-NI instructions, and crypto-related
strings.  These are implementation clues, not cryptographic keys.
"""

from __future__ import annotations

import argparse
import ctypes as c
from ctypes import wintypes as w
from dataclasses import dataclass
import getpass
import os
from pathlib import Path
import re
import struct
import sys
from typing import Iterable, Iterator, Optional

try:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
except ImportError:  # Optional; only required for --xrefs.
    Cs = None


DEFAULT_SDK_ROOT = Path(os.environ.get('CODEGUARD_SDK_ROOT', 'CodeGuard-SDK'))
READ_CHUNK = 1024 * 1024
SCAN_OVERLAP = 512


class Diagnostics(c.Structure):
    _fields_ = [
        ("NtoskrnlBase", c.c_uint64),
        ("PteBase", c.c_uint64),
        ("SystemCr3", c.c_uint64),
        ("ActiveLinksOffset", w.ULONG),
        ("Pml4Ready", w.ULONG),
        ("InvlpgReady", w.ULONG),
        ("BuildNumber", w.ULONG),
    ]


class ProcessEntry32W(c.Structure):
    _fields_ = [
        ("dwSize", w.DWORD),
        ("cntUsage", w.DWORD),
        ("th32ProcessID", w.DWORD),
        ("th32DefaultHeapID", c.c_size_t),
        ("th32ModuleID", w.DWORD),
        ("cntThreads", w.DWORD),
        ("th32ParentProcessID", w.DWORD),
        ("pcPriClassBase", c.c_long),
        ("dwFlags", w.DWORD),
        ("szExeFile", c.c_wchar * 260),
    ]


@dataclass(frozen=True)
class PeSection:
    name: str
    address: int
    size: int
    characteristics: int

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & 0x40000000)


@dataclass(frozen=True)
class Finding:
    address: int
    section: str
    kind: str
    detail: str
    strength: int


@dataclass(frozen=True)
class CodeReference:
    address: int
    section: str
    target: int
    target_name: str
    instruction: str


AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)

AES_INV_SBOX = bytes.fromhex(
    "52096ad53036a538bf40a39e81f3d7fb"
    "7ce339829b2fff87348e4344c4dee9cb"
    "547b9432a6c2233dee4c950b42fac34e"
    "082ea16628d924b2765ba2496d8bd125"
    "72f8f66486689816d4a45ccc5d65b692"
    "6c704850fdedb9da5e154657a78d9d84"
    "90d8ab008cbcd30af7e45805b8b34506"
    "d02c1e8fca3f0f02c1afbd0301138a6b"
    "3a9111414f67dcea97f2cfcef0b4e673"
    "96ac7422e7ad3585e2f937e81c75df6e"
    "47f11a711d29c5896fb7620eaa18be1b"
    "fc563e4bc6d279209adbc0fe78cd5af4"
    "1fdda8338807c731b11210592780ec5f"
    "60517fa919b54a0d2de57a9f93c99cef"
    "a0e03b4dae2af5b0c8ebbb3c83539961"
    "172b047eba77d626e169146355210c7d"
)

ASCII_CRYPTO_RE = re.compile(
    rb"(?i)(?:aes(?:[-_ ]?256)?|rijndael|evp_aes_256_[a-z0-9_]+|"
    rb"aes[-_ ]?(?:gcm|cbc|ctr)|bcrypt(?:encrypt|decrypt|generate)|"
    rb"crypto(?:pp)?[-_ ]?aes)"
)

UTF16_CRYPTO_RE = re.compile(
    rb"(?i)(?:a\x00e\x00s\x00(?:[-_ ]\x002\x005\x006\x00)?|"
    rb"r\x00i\x00j\x00n\x00d\x00a\x00e\x00l\x00)"
)

AES_ROUND_RE = re.compile(rb"\x66\x0f\x38([\xdc-\xdf])([\x00-\xff])")
AES_KEYGEN_RE = re.compile(rb"\x66\x0f\x3a\xdf([\xc0-\xff])([\x00-\xff])")
RIP_REFERENCE_RE = re.compile(r"\[rip\s*([+-])\s*(0x[0-9a-f]+)\]", re.IGNORECASE)


def _gf_mul2(value: int) -> int:
    return ((value << 1) ^ (0x11B if value & 0x80 else 0)) & 0xFF


def _te0_prefix(byteorder: str) -> bytes:
    words = []
    for value in AES_SBOX[:16]:
        mul2 = _gf_mul2(value)
        mul3 = mul2 ^ value
        word = (mul2 << 24) | (value << 16) | (value << 8) | mul3
        words.append(word.to_bytes(4, byteorder))
    return b"".join(words)


TABLE_SIGNATURES = (
    ("AES S-box", AES_SBOX, 3),
    ("AES inverse S-box", AES_INV_SBOX, 3),
    ("AES Te0 prefix (little-endian)", _te0_prefix("little"), 2),
    ("AES Te0 prefix (big-endian)", _te0_prefix("big"), 2),
)


def find_process_ids(executable_name: str) -> list[int]:
    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = [w.DWORD, w.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = w.HANDLE
    kernel.Process32FirstW.argtypes = [w.HANDLE, c.POINTER(ProcessEntry32W)]
    kernel.Process32FirstW.restype = w.BOOL
    kernel.Process32NextW.argtypes = [w.HANDLE, c.POINTER(ProcessEntry32W)]
    kernel.Process32NextW.restype = w.BOOL
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL

    snapshot = kernel.CreateToolhelp32Snapshot(0x00000002, 0)
    if snapshot == c.c_void_p(-1).value:
        raise OSError(c.get_last_error(), "CreateToolhelp32Snapshot failed")
    entry = ProcessEntry32W()
    entry.dwSize = c.sizeof(entry)
    wanted = executable_name.casefold()
    matches: list[int] = []
    try:
        ok = kernel.Process32FirstW(snapshot, c.byref(entry))
        while ok:
            if entry.szExeFile.casefold() == wanted:
                matches.append(int(entry.th32ProcessID))
            ok = kernel.Process32NextW(snapshot, c.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return matches


class CodeGuardReader:
    def __init__(self, sdk_root: Path, card: str) -> None:
        if c.sizeof(c.c_void_p) != 8:
            raise RuntimeError("64-bit Python is required")
        dll_dir = sdk_root / "CodeGuard-DLL" / "CodeGuard-x64-Release"
        dll_path = dll_dir / "CodeGuard_64-MT.dll"
        if not dll_path.is_file():
            raise FileNotFoundError(f"CodeGuard DLL not found: {dll_path}")
        with os.add_dll_directory(str(sdk_root)), os.add_dll_directory(str(dll_dir)):
            self.sdk = c.CDLL(str(dll_path), use_last_error=True)

        self.initialize = self._bind("CodeGuardCommunicationInitialize", [c.c_char_p])
        self.diagnostics = self._bind("CodeGuardGetDiagnostics", [c.POINTER(Diagnostics)])
        self.get_main_module = self._bind("CodeGuardGetMainModule", [w.ULONG], c.c_uint64)
        self.read_memory = self._bind(
            "CodeGuardReadMemory",
            [c.c_int, w.ULONG, c.c_uint64, c.c_void_p, c.c_size_t],
        )

        encoded = card.encode("ascii")
        if not 1 <= len(encoded) <= 1024:
            raise ValueError("CodeGuard card must contain 1-1024 ASCII bytes")
        c.set_last_error(0)
        if not self.initialize(encoded):
            error = c.get_last_error()
            raise OSError(error, f"CodeGuard communication initialization failed: {c.FormatError(error).strip()}")

    def _bind(self, name: str, argtypes: list[object], restype: object = w.BOOL):
        function = getattr(self.sdk, name)
        function.argtypes = argtypes
        function.restype = restype
        return function

    def close(self) -> None:
        handle = w.HANDLE.in_dll(self.sdk, "CodeGuardCommunicationHandle")
        if handle.value not in (None, c.c_void_p(-1).value):
            kernel = c.WinDLL("kernel32", use_last_error=True)
            kernel.CloseHandle.argtypes = [w.HANDLE]
            kernel.CloseHandle.restype = w.BOOL
            kernel.CloseHandle(handle.value)
            handle.value = c.c_void_p(-1).value

    def read(self, pid: int, address: int, size: int) -> bytes:
        if size <= 0 or size > 2 * 1024 * 1024:
            raise ValueError("CodeGuard PML4 reads must be between 1 byte and 2 MiB")
        output = c.create_string_buffer(size)
        c.set_last_error(0)
        if not self.read_memory(0, pid, address, output, size):
            error = c.get_last_error()
            raise OSError(error, f"driver read failed at 0x{address:X} ({size} bytes)")
        return output.raw


def parse_remote_pe(reader: CodeGuardReader, pid: int, base: int) -> tuple[int, list[PeSection]]:
    header = reader.read(pid, base, 4096)
    if header[:2] != b"MZ":
        raise RuntimeError(f"main module at 0x{base:X} does not have an MZ header")
    pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
    if pe_offset > 1024 * 1024:
        raise RuntimeError(f"invalid PE header offset: 0x{pe_offset:X}")
    required = pe_offset + 24
    if required > len(header):
        header = reader.read(pid, base, min(2 * 1024 * 1024, required + 4096))
    if header[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise RuntimeError("remote image has an invalid PE signature")

    number_of_sections = struct.unpack_from("<H", header, pe_offset + 6)[0]
    optional_size = struct.unpack_from("<H", header, pe_offset + 20)[0]
    if not 1 <= number_of_sections <= 96:
        raise RuntimeError(f"implausible PE section count: {number_of_sections}")
    optional_offset = pe_offset + 24
    section_offset = optional_offset + optional_size
    table_end = section_offset + number_of_sections * 40
    if table_end > len(header):
        header = reader.read(pid, base, min(2 * 1024 * 1024, table_end))
    if table_end > len(header):
        raise RuntimeError("PE section table is too large")

    magic = struct.unpack_from("<H", header, optional_offset)[0]
    if magic not in (0x10B, 0x20B):
        raise RuntimeError(f"unsupported PE optional header magic: 0x{magic:X}")
    size_of_image = struct.unpack_from("<I", header, optional_offset + 56)[0]
    sections: list[PeSection] = []
    for index in range(number_of_sections):
        offset = section_offset + index * 40
        raw_name, virtual_size, virtual_address = struct.unpack_from("<8sII", header, offset)
        characteristics = struct.unpack_from("<I", header, offset + 36)[0]
        name = raw_name.split(b"\0", 1)[0].decode("ascii", "replace") or f"section-{index}"
        size = min(virtual_size, max(0, size_of_image - virtual_address))
        if size:
            sections.append(PeSection(name, base + virtual_address, size, characteristics))
    return size_of_image, sections


def iter_section_chunks(
    reader: CodeGuardReader, pid: int, section: PeSection
) -> Iterator[tuple[int, bytes]]:
    offset = 0
    previous = b""
    while offset < section.size:
        size = min(READ_CHUNK, section.size - offset)
        address = section.address + offset
        try:
            current = reader.read(pid, address, size)
        except OSError as chunk_error:
            # A section can straddle uncommitted pages.  Preserve readable pages.
            pages = bytearray()
            page_offset = 0
            while page_offset < size:
                page_size = min(4096, size - page_offset)
                try:
                    pages.extend(reader.read(pid, address + page_offset, page_size))
                except OSError:
                    pages.extend(b"\x00" * page_size)
                page_offset += page_size
            current = bytes(pages)
            if not current.strip(b"\x00"):
                print(f"  warning: unreadable range 0x{address:X}-0x{address + size:X}: {chunk_error}")
        combined = previous + current
        yield address - len(previous), combined
        previous = current[-SCAN_OVERLAP:]
        offset += size


def _all_offsets(data: bytes, needle: bytes) -> Iterator[int]:
    start = 0
    while True:
        found = data.find(needle, start)
        if found < 0:
            return
        yield found
        start = found + 1


def scan_chunk(data: bytes, address: int, section: str) -> list[Finding]:
    findings: list[Finding] = []
    for name, signature, strength in TABLE_SIGNATURES:
        for offset in _all_offsets(data, signature):
            findings.append(Finding(address + offset, section, "table", name, strength))

    for match in AES_ROUND_RE.finditer(data):
        opcode = match.group(1)[0]
        instruction = {0xDC: "AESENC", 0xDD: "AESENCLAST", 0xDE: "AESDEC", 0xDF: "AESDECLAST"}[opcode]
        findings.append(Finding(address + match.start(), section, "aes-ni", instruction, 2))

    for match in AES_KEYGEN_RE.finditer(data):
        immediate = match.group(2)[0]
        findings.append(
            Finding(address + match.start(), section, "keygen", f"AESKEYGENASSIST rcon=0x{immediate:02X}", 2)
        )

    for match in ASCII_CRYPTO_RE.finditer(data):
        text = match.group(0).decode("ascii", "replace")
        strength = 2 if "256" in text else 1
        findings.append(Finding(address + match.start(), section, "string", repr(text), strength))

    for match in UTF16_CRYPTO_RE.finditer(data):
        text = match.group(0).decode("utf-16-le", "replace")
        strength = 2 if "256" in text else 1
        findings.append(Finding(address + match.start(), section, "string", repr(text), strength))
    return findings


def deduplicate(findings: Iterable[Finding]) -> list[Finding]:
    unique = {(item.address, item.kind, item.detail): item for item in findings}
    return sorted(unique.values(), key=lambda item: (item.address, item.kind, item.detail))


def key_schedule_candidates(findings: Iterable[Finding]) -> list[tuple[int, int, list[int]]]:
    keygen = sorted((item.address, int(item.detail[-2:], 16)) for item in findings if item.kind == "keygen")
    clusters: list[list[tuple[int, int]]] = []
    for item in keygen:
        if not clusters or item[0] - clusters[-1][-1][0] > 0x400:
            clusters.append([item])
        else:
            clusters[-1].append(item)
    expected = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40}
    candidates = []
    for cluster in clusters:
        rcons = sorted({item[1] for item in cluster})
        coverage = len(expected.intersection(rcons))
        if coverage >= 4:
            candidates.append((cluster[0][0], cluster[-1][0], rcons))
    return candidates


def find_table_code_references(
    reader: CodeGuardReader,
    pid: int,
    sections: Iterable[PeSection],
    table_findings: Iterable[Finding],
) -> list[CodeReference]:
    if Cs is None:
        raise RuntimeError("Capstone is required for --xrefs (pip install capstone)")
    def table_span(name: str) -> int:
        if "S-box" in name:
            return 256
        if "Te0" in name:
            # OpenSSL's four 256-entry, 32-bit T-tables are normally contiguous.
            return 4 * 256 * 4
        return 256

    targets = [
        (item.address, item.detail, table_span(item.detail))
        for item in table_findings
        if item.kind == "table"
    ]
    if not targets:
        return []

    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.skipdata = True
    references: dict[tuple[int, int], CodeReference] = {}
    for section in sections:
        if not section.executable:
            continue
        last_address = 0
        for chunk_address, data in iter_section_chunks(reader, pid, section):
            for address, size, mnemonic, operands in decoder.disasm_lite(data, chunk_address):
                if address < last_address:
                    continue
                match = RIP_REFERENCE_RE.search(operands)
                if match:
                    displacement = int(match.group(2), 16)
                    if match.group(1) == "-":
                        displacement = -displacement
                    destination = address + size + displacement
                    for target, name, span in targets:
                        if target <= destination < target + span:
                            text = f"{mnemonic} {operands}".strip()
                            reference = CodeReference(address, section.name, destination, name, text)
                            references[(address, target)] = reference
                last_address = max(last_address, address + size)
    return sorted(references.values(), key=lambda item: (item.address, item.target))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Read a process through CodeGuard and locate AES clues")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--pid", type=int, help="target PID")
    target.add_argument("--process", default="UAGame.exe", help="target executable name (default: UAGame.exe)")
    parser.add_argument("--sdk-root", type=Path, default=DEFAULT_SDK_ROOT)
    parser.add_argument("--all-sections", action="store_true", help="also scan sections not marked readable/executable")
    parser.add_argument("--xrefs", action="store_true", help="disassemble executable sections and find AES-table references")
    parser.add_argument("--max-details", type=int, default=120, help="maximum individual findings to print")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.pid is not None:
        if args.pid <= 0:
            raise ValueError("PID must be positive")
        pid = args.pid
    else:
        pids = find_process_ids(args.process)
        if not pids:
            raise RuntimeError(f"process not found: {args.process}")
        if len(pids) > 1:
            raise RuntimeError(f"multiple {args.process} processes found; select one with --pid: {pids}")
        pid = pids[0]

    card = os.environ.pop("CODEGUARD_CARD", None) or getpass.getpass("CodeGuard card (hidden): ")
    reader = CodeGuardReader(args.sdk_root.resolve(), card)
    del card
    try:
        info = Diagnostics()
        c.set_last_error(0)
        if not reader.diagnostics(c.byref(info)):
            error = c.get_last_error()
            raise OSError(error, "CodeGuard diagnostics failed")
        print(
            f"Connected: Windows build={info.BuildNumber}, "
            f"PML4={info.Pml4Ready}, INVLPG={info.InvlpgReady}"
        )

        c.set_last_error(0)
        base = reader.get_main_module(pid)
        if not base:
            error = c.get_last_error()
            raise OSError(error, f"could not resolve PID {pid} main module")
        image_size, sections = parse_remote_pe(reader, pid, base)
        selected = [section for section in sections if args.all_sections or section.readable or section.executable]
        print(f"Target: PID={pid}, base=0x{base:X}, image_size=0x{image_size:X}, sections={len(selected)}")

        findings: list[Finding] = []
        total_bytes = 0
        for section in selected:
            flags = ("R" if section.readable else "-") + ("X" if section.executable else "-")
            print(f"Scanning {section.name:<8} {flags} 0x{section.address:X}-0x{section.address + section.size:X}")
            total_bytes += section.size
            for chunk_address, data in iter_section_chunks(reader, pid, section):
                findings.extend(scan_chunk(data, chunk_address, section.name))

        findings = deduplicate(findings)
        schedules = key_schedule_candidates(findings)
        print(f"\nScanned {total_bytes:,} bytes; unique findings={len(findings)}")
        counts: dict[str, int] = {}
        for finding in findings:
            counts[finding.kind] = counts.get(finding.kind, 0) + 1
        if counts:
            print("Evidence: " + ", ".join(f"{kind}={count}" for kind, count in sorted(counts.items())))

        for finding in findings[: max(0, args.max_details)]:
            stars = "*" * finding.strength
            print(f"  0x{finding.address:016X} {finding.section:<8} {stars:<3} {finding.kind:<7} {finding.detail}")
        if len(findings) > args.max_details:
            print(f"  ... {len(findings) - args.max_details} additional findings omitted")

        if schedules:
            print("\nAES key-schedule candidates:")
            for start, end, rcons in schedules:
                values = ",".join(f"{value:02X}" for value in rcons)
                print(f"  0x{start:X}-0x{end:X}: AESKEYGENASSIST rcon {{{values}}}")
        else:
            print("\nNo dense AESKEYGENASSIST schedule was identified.")

        if args.xrefs:
            table_findings = [item for item in findings if item.kind == "table"]
            references = find_table_code_references(reader, pid, selected, table_findings)
            print(f"\nAES table code references: {len(references)}")
            for reference in references[:200]:
                print(
                    f"  0x{reference.address:016X} {reference.section:<8} "
                    f"-> 0x{reference.target:016X} {reference.instruction} "
                    f"[{reference.target_name}]"
                )
            if len(references) > 200:
                print(f"  ... {len(references) - 200} additional references omitted")

        strong = [item for item in findings if item.strength >= 2]
        explicit_256 = [item for item in findings if item.kind == "string" and "256" in item.detail]
        if explicit_256 and strong:
            print(
                "Assessment: the image contains AES-256 registrations and AES implementation evidence; "
                "this proves capability, not that a live connection selected AES-256."
            )
        elif schedules or any(item.kind == "table" and item.strength == 3 for item in findings):
            print("Assessment: AES implementation evidence found, but key size is not proven by constants alone.")
        elif findings:
            print("Assessment: weak AES references found; no reliable AES-256 implementation match yet.")
        else:
            print("Assessment: no AES clues found in the scanned main image sections.")
        return 0
    finally:
        reader.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
