"""List verified ABI PAK directories and extract selected INI files."""

import argparse
import hashlib
import json
import struct
import zlib
import ctypes
import os
from pathlib import Path

from abi_pak_crypto import decrypt, footer


def decompress_oodle(data, size):
    library = ctypes.CDLL(str(Path(__file__).parent / 'oodle/bin/oodle-data-shared.dll'))
    function = library.OodleLZ_Decompress
    function.restype = ctypes.c_ssize_t
    function.argtypes = [ctypes.c_void_p, ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_ssize_t,
                        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p,
                        ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_void_p,
                        ctypes.c_void_p, ctypes.c_ssize_t, ctypes.c_int]
    source, target = ctypes.create_string_buffer(data), ctypes.create_string_buffer(size)
    result = function(source, len(data), target, size, 1, 0, 0, None, 0, None, None, None, 0, 3)
    if result != size:
        raise ValueError(f'Oodle decoded {result} bytes, expected {size}')
    return target.raw


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def read(self, size):
        if size < 0 or self.pos + size > len(self.data):
            raise ValueError("Read outside index")
        data = self.data[self.pos:self.pos + size]
        self.pos += size
        return data

    def number(self, fmt="i"):
        return struct.unpack("<" + fmt, self.read(struct.calcsize("<" + fmt)))[0]

    def string(self):
        size = self.number()
        if not 0 < abs(size) < 65536:
            raise ValueError("Invalid FString length")
        raw = self.read(size if size > 0 else -2 * size)
        end = 1 if size > 0 else 2
        if raw[-end:] != b"\0" * end:
            raise ValueError("Missing FString terminator")
        return raw[:-end].decode("utf-8" if size > 0 else "utf-16-le")


def block(stream, offset, size, limit):
    if offset < 0 or size < 0 or size > 256 * 1024 * 1024 or offset + size > limit:
        raise ValueError("Invalid block bounds")
    stream.seek(offset)
    raw = stream.read(size)
    if len(raw) != size:
        raise ValueError("Truncated block")
    return raw


def entries(path):
    key_hex = os.environ.get('ABI_PAK_KEY')
    if not key_hex:
        raise ValueError('Set ABI_PAK_KEY locally before reading encrypted PAK indices')
    info = footer(path)
    with path.open("rb") as stream:
        primary = decrypt(block(stream, info["offset"], info["length"], info["footer_start"]), key_hex)
        if hashlib.sha1(primary).hexdigest() != info["sha1"]:
            raise ValueError("Primary hash mismatch")
        reader = Reader(primary)
        mount = reader.string()
        count = reader.number()
        reader.read(8)
        if reader.number() != 1:
            raise ValueError("Missing path index")
        reader.read(36)
        if reader.number() != 1:
            raise ValueError("Missing full directory index")
        directory_offset, directory_size = reader.number("q"), reader.number("q")
        directory_hash = reader.read(20)
        encoded = Reader(reader.read(reader.number()))
        nonencoded = reader.number()
        directory = decrypt(block(stream, directory_offset, directory_size, info["footer_start"]), key_hex)
        if hashlib.sha1(directory).digest() != directory_hash:
            raise ValueError("Directory hash mismatch")
        folders = Reader(directory)
        rows = []
        for _ in range(folders.number()):
            folder = folders.string()
            for _ in range(folders.number()):
                name, location = folders.string(), folders.number()
                row = {"path": mount.rstrip("/") + "/" + folder.lstrip("/") + name, "location": location}
                if location >= 0:
                    encoded.pos = location
                    bits = encoded.number("I")
                    block_size = encoded.number("I") if bits & 63 == 63 else (bits & 63) << 11
                    row.update(offset=encoded.number("I" if bits & (1 << 31) else "q"),
                               size=encoded.number("I" if bits & (1 << 30) else "q"),
                               compression=(bits >> 23) & 63, encrypted=bool(bits & (1 << 22)))
                    compressed_size = encoded.number("I" if bits & (1 << 29) else "q") if row["compression"] else row["size"]
                    blocks = (bits >> 6) & 65535
                    header_size = 53 + (4 + 16 * blocks if row["compression"] else 0)
                    cursor = row["offset"] + header_size
                    chunks = []
                    for _ in range(blocks):
                        length = compressed_size if blocks == 1 and not row["encrypted"] else encoded.number("I")
                        chunks.append([cursor, length])
                        cursor += (length + 15) & ~15 if row["encrypted"] else length
                    row.update(header_size=header_size, chunks=chunks, block_size=block_size)
                rows.append(row)
        if len(rows) != count:
            raise ValueError(f"File count mismatch: {len(rows)} != {count}")
        return rows, nonencoded


def extract_raw(path, entry):
    with path.open("rb") as stream:
        size, method = entry["size"], entry["compression"]
        stream.seek(-160, 2)
        methods = [stream.read(32).split(b'\0')[0].lower() for _ in range(5)]
        method_name = methods[method - 1] if method else b'none'
        if not 0 < size <= 64 * 1024 * 1024:
            raise ValueError("INI empty or too large")
        start = entry["offset"] + entry["header_size"]
        def read_data(offset, length):
            raw = block(stream, offset, (length + 15) & ~15 if entry["encrypted"] else length, path.stat().st_size)
            if entry["encrypted"]:
                raw = raw.translate(bytes(b if b in (0, 0x93) else b ^ 0x93 for b in range(256)))
            return raw[:length]
        if method == 0:
            data = read_data(start, size)
        elif method_name == b'zlib':
            data = b"".join(zlib.decompress(read_data(a, length)) for a, length in entry["chunks"])
        elif method_name == b'oodle':
            blocks = []
            for a, length in entry['chunks']:
                expected = min(entry['block_size'] or size, size - sum(map(len, blocks)))
                blocks.append(decompress_oodle(read_data(a, length), expected))
            data = b''.join(blocks)
        else:
            raise ValueError(f"Compression method {method} requires another decoder")
        if len(data) != size:
            raise ValueError("Extracted length mismatch")
        return data


def extract_ini(path, entry):
        data = extract_raw(path, entry)
        if data[:1] == b"\x1b" and data[2:3] == b"U":
            if data[3] != 0x41:
                raise ValueError("Unsupported INI encryption version")
            actual = struct.unpack_from("<i", data, 4)[0]
            if not 0 <= actual <= len(data) - 8:
                raise ValueError("Invalid INI size")
            key_hex = os.environ.get('ABI_INI_KEY')
            if not key_hex:
                raise ValueError('Set ABI_INI_KEY locally for encrypted INI files')
            data = decrypt(data[8:8 + ((actual + 15) & ~15)], key_hex)[:actual]
        data.decode("utf-8-sig")
        return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pak_dir", type=Path)
    parser.add_argument("--output", type=Path, default=Path("evidence/abi-pak-index"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    summary, all_files = [], []
    for path in sorted(args.pak_dir.glob("*.pak")):
        rows, nonencoded = entries(path)
        record = {"pak": path.name, "files": len(rows), "nonencoded_entries": nonencoded, "extracted": [], "errors": []}
        for row in rows:
            all_files.append({"pak": path.name, **row})
            if row["path"].lower().endswith(".ini") and ("shortname" in row["path"].lower() or not any(s["extracted"] for s in summary) and not record["extracted"]):
                try:
                    data = extract_ini(path, row)
                    destination = args.output / path.stem / Path(row["path"]).name
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(data)
                    record["extracted"].append({"source": row["path"], "output": str(destination), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
                except (ValueError, KeyError, zlib.error) as exc:
                    record["errors"].append({"path": row["path"], "error": str(exc)})
        summary.append(record)
    (args.output / "files.json").write_text(json.dumps(all_files, indent=2), encoding="utf-8")
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({"archives": len(summary), "files": len(all_files), "extracted": [e for s in summary for e in s["extracted"]], "errors": [e for s in summary for e in s["errors"]]}, indent=2))


if __name__ == "__main__":
    main()
