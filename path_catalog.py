#!/usr/bin/env python3
"""Extract and query the path tables embedded in the analysed game image.

The snapshot stores relocated absolute pointers in the two path tables.  The
runtime base can be recovered from the first pointer and its known string, so
the extractor does not depend on the ASLR address that happened to be active
when the snapshot was made.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


PATH_TABLE_RVA = 0x437450
PATH_TABLE_COUNT = 0x42D4
CLASS_TABLE_RVA = 0x4255C0
CLASS_TABLE_COUNT = 0x11E9
STABLE_TABLE_RVA = 0x47A1D0
STABLE_TABLE_COUNT = 0x4369
FIRST_PATH_TEXT = b"/Script/SGFramework\0"
MAX_STRING_BYTES = 4096


class PathCatalogError(ValueError):
    pass


@dataclass(frozen=True)
class PathCatalog:
    snapshot_sha256: str
    runtime_base: int
    paths: dict[int, str]
    classes: dict[int, str]
    stable_paths: dict[int, str]

    def resolve_path(self, path_id: int, *, include_stable: bool = True) -> str | None:
        value = self.paths.get(int(path_id))
        if value is not None:
            return value
        if include_stable:
            return self.stable_paths.get(int(path_id))
        return None

    def resolve_class(self, class_id: int) -> str | None:
        return self.classes.get(int(class_id))

    def lookup(self, value: int) -> dict[str, str | int] | None:
        number = int(value)
        path = self.paths.get(number)
        if path is not None:
            return {"table": "path", "id": number, "value": path}
        class_name = self.classes.get(number)
        if class_name is not None:
            return {"table": "class", "id": number, "value": class_name}
        stable = self.stable_paths.get(number)
        if stable is not None:
            return {"table": "stable_path", "id": number, "value": stable}
        return None

    def find_paths(self, needle: str, *, case_sensitive: bool = False) -> list[dict[str, str | int]]:
        needle_cmp = needle if case_sensitive else needle.casefold()
        result: list[dict[str, str | int]] = []
        seen: set[tuple[str, str]] = set()
        for table_name, table in (
            ("path", self.paths),
            ("stable_path", self.stable_paths),
        ):
            for path_id, text in sorted(table.items()):
                text_cmp = text if case_sensitive else text.casefold()
                key = (table_name, text)
                if needle_cmp in text_cmp and key not in seen:
                    seen.add(key)
                    result.append({"table": table_name, "id": path_id, "value": text})
        return result

    def find_classes(self, needle: str, *, case_sensitive: bool = False) -> list[dict[str, str | int]]:
        needle_cmp = needle if case_sensitive else needle.casefold()
        return [
            {"table": "class", "id": class_id, "value": text}
            for class_id, text in sorted(self.classes.items())
            if needle_cmp in (text if case_sensitive else text.casefold())
        ]

    def to_document(self) -> dict[str, Any]:
        return {
            "format": 1,
            "snapshot_sha256": self.snapshot_sha256,
            "runtime_base": self.runtime_base,
            "counts": {
                "paths": len(self.paths),
                "classes": len(self.classes),
                "stablePaths": len(self.stable_paths),
            },
            "paths": {str(key): value for key, value in sorted(self.paths.items())},
            "classes": {str(key): value for key, value in sorted(self.classes.items())},
            "stablePaths": {
                str(key): value for key, value in sorted(self.stable_paths.items())
            },
        }

    @classmethod
    def from_document(cls, document: dict[str, Any]) -> "PathCatalog":
        if document.get("format") != 1:
            raise PathCatalogError("unsupported path catalog format")
        try:
            return cls(
                snapshot_sha256=str(document["snapshot_sha256"]),
                runtime_base=int(document["runtime_base"]),
                paths={int(key): str(value) for key, value in document["paths"].items()},
                classes={int(key): str(value) for key, value in document["classes"].items()},
                stable_paths={
                    int(key): str(value)
                    for key, value in document["stablePaths"].items()
                },
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise PathCatalogError("path catalog document is malformed") from exc

    def save(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(
                self.to_document(),
                ensure_ascii=False,
                separators=(",", ":"),
            )
            + "\n",
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: str | Path) -> "PathCatalog":
        try:
            document = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PathCatalogError(f"cannot load path catalog: {exc}") from exc
        if not isinstance(document, dict):
            raise PathCatalogError("path catalog root is not an object")
        return cls.from_document(document)


def _read_c_string(image: bytes, offset: int) -> str:
    if not 0 <= offset < len(image):
        raise PathCatalogError(f"string offset is outside the image: {offset:#x}")
    end_limit = min(len(image), offset + MAX_STRING_BYTES)
    end = image.find(b"\0", offset, end_limit)
    if end < 0:
        raise PathCatalogError(f"unterminated string at image offset {offset:#x}")
    raw = image[offset:end]
    if not raw or any(byte < 0x20 or byte > 0x7E for byte in raw):
        raise PathCatalogError(f"non-printable table string at image offset {offset:#x}")
    return raw.decode("ascii")


def _infer_runtime_base(image: bytes) -> int:
    text_offset = image.find(FIRST_PATH_TEXT)
    if text_offset < 0:
        raise PathCatalogError("cannot locate the first path-table string")
    first_pointer = struct.unpack_from("<Q", image, PATH_TABLE_RVA + 8)[0]
    runtime_base = first_pointer - text_offset
    if runtime_base <= 0:
        raise PathCatalogError(f"invalid inferred runtime base: {runtime_base:#x}")
    return runtime_base


def _pointer_to_offset(pointer: int, runtime_base: int, image_size: int) -> int:
    for base in (runtime_base, 0x140000000):
        offset = pointer - base
        if 0 <= offset < image_size:
            return offset
    raise PathCatalogError(f"table pointer is outside the image: {pointer:#x}")


def _extract_table(
    image: bytes,
    rva: int,
    count: int,
    runtime_base: int,
    *,
    names: tuple[str, str],
) -> dict[int, str]:
    result: dict[int, str] = {}
    last_id = -1
    for index in range(count):
        entry_offset = rva + index * 16
        if entry_offset + 16 > len(image):
            raise PathCatalogError(f"{names[0]} table is truncated at entry {index}")
        table_id, reserved, pointer, _extra = struct.unpack_from(
            "<IIQQ", image, entry_offset
        )
        if reserved != 0:
            raise PathCatalogError(
                f"{names[0]} table entry {index} has non-zero reserved word"
            )
        if table_id <= last_id:
            raise PathCatalogError(
                f"{names[0]} table IDs are not strictly increasing at entry {index}"
            )
        last_id = table_id
        string_offset = _pointer_to_offset(pointer, runtime_base, len(image))
        result[table_id] = _read_c_string(image, string_offset)
    return result


def extract_catalog(snapshot: str | Path) -> PathCatalog:
    image = Path(snapshot).read_bytes()
    runtime_base = _infer_runtime_base(image)
    paths = _extract_table(
        image,
        PATH_TABLE_RVA,
        PATH_TABLE_COUNT,
        runtime_base,
        names=("path", "path"),
    )
    classes = _extract_table(
        image,
        CLASS_TABLE_RVA,
        CLASS_TABLE_COUNT,
        runtime_base,
        names=("class", "class"),
    )
    stable_paths = _extract_table(
        image,
        STABLE_TABLE_RVA,
        STABLE_TABLE_COUNT,
        runtime_base,
        names=("stable path", "path"),
    )
    return PathCatalog(
        snapshot_sha256=hashlib.sha256(image).hexdigest(),
        runtime_base=runtime_base,
        paths=paths,
        classes=classes,
        stable_paths=stable_paths,
    )


def _print_json(value: Any) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    json.dump(value, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    extract_parser = subparsers.add_parser("extract", help="extract tables from the snapshot")
    extract_parser.add_argument("snapshot")
    extract_parser.add_argument("--output", required=True)

    lookup_parser = subparsers.add_parser("lookup", help="resolve an encoded table ID")
    lookup_parser.add_argument("catalog")
    lookup_parser.add_argument("id")

    find_parser = subparsers.add_parser("find", help="search paths and class names")
    find_parser.add_argument("catalog")
    find_parser.add_argument("needle")
    find_parser.add_argument("--limit", type=int, default=50)

    args = parser.parse_args(argv)
    try:
        if args.command == "extract":
            catalog = extract_catalog(args.snapshot)
            catalog.save(args.output)
            _print_json(
                {
                    "output": str(Path(args.output)),
                    "runtimeBase": hex(catalog.runtime_base),
                    "counts": {
                        "paths": len(catalog.paths),
                        "classes": len(catalog.classes),
                        "stablePaths": len(catalog.stable_paths),
                    },
                }
            )
            return 0
        catalog = PathCatalog.load(args.catalog)
        if args.command == "lookup":
            _print_json(catalog.lookup(int(args.id, 0)))
            return 0
        matches = (catalog.find_paths(args.needle) + catalog.find_classes(args.needle))[
            : args.limit
        ]
        _print_json(matches)
        return 0
    except (PathCatalogError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
