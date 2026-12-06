"""Read-only ABI PC index key verification, based on CUE4Parse's ABI format."""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from abi_pak_crypto import MASK, decrypt, footer, rol


def mount_header(data):
    count = struct.unpack_from("<i", data)[0]
    if not (1 < abs(count) <= 1024):
        raise ValueError("Invalid mount FString length")
    length = count if count > 0 else -count * 2
    raw = data[4:4 + length]
    terminator = b"\0" if count > 0 else b"\0\0"
    if len(raw) != length or not raw.endswith(terminator):
        raise ValueError("Invalid mount terminator")
    mount = raw[:-len(terminator)].decode("utf-8" if count > 0 else "utf-16-le")
    if not mount.startswith("../../../") or any(ord(c) < 32 for c in mount):
        raise ValueError("Invalid mount path")
    files = struct.unpack_from("<i", data, 4 + length)[0]
    if not 0 <= files < 10000000:
        raise ValueError("Invalid file count")
    return mount, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pak_dir", type=Path)
    parser.add_argument("--keys", type=Path, required=True,
                        help="local JSON mapping candidate names to 64-hex-character keys")
    parser.add_argument("--report", type=Path, default=Path("evidence/pak-key-test.json"))
    args = parser.parse_args()
    keys = json.loads(args.keys.read_text(encoding="utf-8"))
    if not isinstance(keys, dict) or not keys or any(
            not isinstance(name, str) or not isinstance(key, str)
            or len(key) != 64 or any(c not in "0123456789abcdefABCDEF" for c in key)
            for name, key in keys.items()):
        parser.error("--keys must be a JSON object of names to 64-character hex keys")
    results = []
    for path in sorted(args.pak_dir.glob("*.pak")):
        row = {"pak": path.name, "size": path.stat().st_size}
        try:
            info = footer(path)
            row["footer"] = info
            with path.open("rb") as stream:
                stream.seek(info["offset"])
                encrypted = stream.read(info["length"])
            if len(encrypted) % 16:
                raise ValueError("Index not block aligned")
            row["candidates"] = {}
            for name, key in keys.items():
                candidate = {}
                row["candidates"][name] = candidate
                prefix = decrypt(encrypted[:min(len(encrypted), 4096)], key)
                candidate["prefix_hex"] = prefix[:32].hex()
                try:
                    mount, files = mount_header(prefix)
                except (ValueError, UnicodeError, struct.error) as exc:
                    candidate.update(valid_header=False, error=str(exc))
                    continue
                plain = decrypt(encrypted, key)
                digest = hashlib.sha1(plain).hexdigest()
                candidate.update(valid_header=True, mount=mount, files=files,
                                 actual_sha1=digest, sha1_matches=digest == info["sha1"])
        except (ValueError, OSError) as exc:
            row["error"] = str(exc)
        results.append(row)
    summary = {
        "archives": len(results),
        "footer_errors": sum("error" in r for r in results),
        "candidates": {name: {
            "valid_headers": sum(r.get("candidates", {}).get(name, {}).get("valid_header", False) for r in results),
            "sha1_matches": sum(r.get("candidates", {}).get(name, {}).get("sha1_matches", False) for r in results),
        } for name in keys},
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps({"source": "CUE4Parse 099b91b3b673d59f83026abeb1a4a10746513d3b", "summary": summary, "results": results}, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print(f"Report: {args.report.resolve()}")


if __name__ == "__main__":
    main()
