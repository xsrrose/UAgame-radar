#!/usr/bin/env python3
"""Decode Ez_ABINetanalyze resource packs and resolve item/container references.

The container format was recovered from the process image:

    offset  size  field
    0       4     magic (NABI or NABC)
    4       4     version, currently 1
    8       4     uncompressed JSON size
    12      12    AES-GCM nonce
    24      16    AES-GCM tag
    40      ...   AES-GCM ciphertext

The AES-256 key is SHA-256 of a domain string. The plaintext is a compression
stream decoded by Cabinet!CreateDecompressor(format=5)/Decompress (LZMS).
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from Crypto.Cipher import AES


HEADER_SIZE = 12
NONCE_SIZE = 12
TAG_SIZE = 16
PREFIX_SIZE = HEADER_SIZE + NONCE_SIZE + TAG_SIZE
MAX_PAYLOAD_SIZE = 0x2000000
CABINET_LZMS_FORMAT = 5

PACK_SPECS = {
    b"NABI": {
        "kind": "item",
        "domain_key": b"Ez_Netanalyze::BaseItemBin::v1::2026",
    },
    b"NABC": {
        "kind": "container",
        "domain_key": b"Ez_Netanalyze::BaseContainerBin::v1::2026",
    },
}


class ResourceDecodeError(RuntimeError):
    pass


@dataclass(frozen=True)
class DecodedPack:
    kind: str
    magic: str
    version: int
    declared_size: int
    ciphertext_size: int
    compressed_size: int
    compressed_sha256: str
    json_sha256: str
    json_bytes: bytes
    document: dict[str, Any]


@dataclass(frozen=True)
class Match:
    kind: str
    value: Any
    matched_by: str


@dataclass(frozen=True)
class Resolution:
    status: str
    query: str
    result: dict[str, Any] | None
    matches: tuple[Match, ...]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["matches"] = [asdict(item) for item in self.matches]
        return data


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ascii_lower(value: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in value)


def _load_cabinet() -> ctypes.WinDLL:
    if sys.platform != "win32":
        raise ResourceDecodeError("LZMS decoding requires Windows Cabinet.dll")
    cabinet = ctypes.WinDLL("Cabinet")
    cabinet.CreateDecompressor.argtypes = [
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    cabinet.CreateDecompressor.restype = wintypes.BOOL
    cabinet.Decompress.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    cabinet.Decompress.restype = wintypes.BOOL
    cabinet.CloseDecompressor.argtypes = [ctypes.c_void_p]
    cabinet.CloseDecompressor.restype = wintypes.BOOL
    return cabinet


def decompress_lzms(data: bytes, expected_size: int) -> bytes:
    if not 0 < expected_size < MAX_PAYLOAD_SIZE:
        raise ResourceDecodeError(f"invalid LZMS output size: {expected_size}")
    cabinet = _load_cabinet()
    handle = ctypes.c_void_p()
    if not cabinet.CreateDecompressor(
        CABINET_LZMS_FORMAT, None, ctypes.byref(handle)
    ):
        raise ResourceDecodeError("Cabinet!CreateDecompressor(LZMS) failed")
    try:
        source = ctypes.create_string_buffer(data, len(data))
        destination = (ctypes.c_ubyte * expected_size)()
        produced = wintypes.DWORD()
        if not cabinet.Decompress(
            handle,
            source,
            len(data),
            destination,
            expected_size,
            ctypes.byref(produced),
        ):
            raise ResourceDecodeError("Cabinet!Decompress(LZMS) failed")
        if produced.value != expected_size:
            raise ResourceDecodeError(
                f"LZMS size mismatch: produced {produced.value}, expected {expected_size}"
            )
        return bytes(destination)
    finally:
        cabinet.CloseDecompressor(handle)


def decode_pack(raw: bytes) -> DecodedPack:
    if len(raw) < PREFIX_SIZE:
        raise ResourceDecodeError(f"resource is too short: {len(raw)}")
    magic = raw[:4]
    spec = PACK_SPECS.get(magic)
    if spec is None:
        raise ResourceDecodeError(f"unknown resource magic: {magic!r}")
    version = int.from_bytes(raw[4:8], "little")
    if version != 1:
        raise ResourceDecodeError(f"unsupported resource version: {version}")
    declared_size = int.from_bytes(raw[8:12], "little")
    if not 0 < declared_size < MAX_PAYLOAD_SIZE:
        raise ResourceDecodeError(f"invalid declared size: {declared_size}")

    header = raw[:HEADER_SIZE]
    nonce = raw[HEADER_SIZE : HEADER_SIZE + NONCE_SIZE]
    tag = raw[
        HEADER_SIZE + NONCE_SIZE : HEADER_SIZE + NONCE_SIZE + TAG_SIZE
    ]
    ciphertext = raw[PREFIX_SIZE:]
    key = hashlib.sha256(spec["domain_key"]).digest()
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
        cipher.update(header)
        compressed = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise ResourceDecodeError("AES-GCM authentication failed") from exc

    plaintext = decompress_lzms(compressed, declared_size)
    try:
        document = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ResourceDecodeError("decoded payload is not valid UTF-8 JSON") from exc
    if not isinstance(document, dict):
        raise ResourceDecodeError("decoded JSON root is not an object")

    kind = spec["kind"]
    if kind == "item":
        items = document.get("items")
        if not isinstance(items, list) or document.get("itemCount") != len(items):
            raise ResourceDecodeError("BaseItem itemCount does not match items array")
    else:
        boxes = document.get("boxes")
        entries = document.get("entries")
        if not isinstance(boxes, list) or document.get("boxCount") != len(boxes):
            raise ResourceDecodeError("BaseContainer boxCount does not match boxes array")
        if not isinstance(entries, list) or document.get("entryCount") != len(entries):
            raise ResourceDecodeError(
                "BaseContainer entryCount does not match entries array"
            )

    return DecodedPack(
        kind=kind,
        magic=magic.decode("ascii"),
        version=version,
        declared_size=declared_size,
        ciphertext_size=len(ciphertext),
        compressed_size=len(compressed),
        compressed_sha256=_sha256_hex(compressed),
        json_sha256=_sha256_hex(plaintext),
        json_bytes=plaintext,
        document=document,
    )


def decode_pack_file(path: str | Path) -> DecodedPack:
    return decode_pack(Path(path).read_bytes())


def decode_default_packs(
    resource_dir: str | Path, output_dir: str | Path | None = None
) -> dict[str, DecodedPack]:
    root = Path(resource_dir)
    result = {
        "item": decode_pack_file(root / "BaseItem.Bin"),
        "container": decode_pack_file(root / "BaseContainer.Bin"),
    }
    if output_dir is not None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        for kind, pack in result.items():
            name = "BaseItem.json" if kind == "item" else "BaseContainer.json"
            (out / name).write_bytes(pack.json_bytes)
    return result


def _unique_ints(values: Iterable[int]) -> list[int]:
    return sorted(set(values))


def _dedupe_match_values(values: Iterable[int]) -> list[int]:
    return _unique_ints(values)


def _path_basename(value: str) -> str:
    normalized = value.replace("\\", "/").rstrip("/")
    return normalized.rsplit("/", 1)[-1]


def _string_candidates(value: str) -> list[str]:
    """Return conservative forms used by the binary's resource lookup paths."""
    candidates: list[str] = []
    raw = value.strip()

    def add(candidate: str) -> None:
        candidate = candidate.strip()
        if candidate and candidate not in candidates:
            candidates.append(candidate)

    add(raw)
    add(raw.replace("\\", "/"))
    base = _path_basename(raw)
    add(base)
    add(re.sub(r"\.(?:uasset|json)$", "", base, flags=re.IGNORECASE))
    index = 0
    while index < len(candidates):
        candidate = candidates[index]
        index += 1
        lowered = _ascii_lower(candidate)
        if lowered.startswith("default__"):
            add(candidate[len("Default__") :])
        if lowered.endswith("_c"):
            add(candidate[:-2])
        if "." in candidate and "/" not in candidate:
            add(candidate.rsplit(".", 1)[-1])
    return candidates


def _normalized_candidates(value: str) -> list[str]:
    result: list[str] = []
    for candidate in _string_candidates(value):
        normalized = _ascii_lower(candidate)
        if normalized not in result:
            result.append(normalized)
    return result


def extract_numeric_tokens(value: str) -> list[int]:
    tokens: list[int] = []
    for match in re.finditer(r"\d+", value):
        try:
            number = int(match.group(0), 10)
        except ValueError:
            continue
        if number <= 0xFFFFFFFFFFFFFFFF:
            tokens.append(number)
    return tokens


class ResourceMapper:
    def __init__(
        self, base_item: dict[str, Any], base_container: dict[str, Any]
    ) -> None:
        self.base_item = base_item
        self.base_container = base_container
        self.items: list[dict[str, Any]] = base_item["items"]
        self.boxes: list[dict[str, Any]] = base_container["boxes"]
        self.entries: list[dict[str, Any]] = base_container["entries"]

        self.item_id: dict[int, list[int]] = defaultdict(list)
        self.item_package: dict[str, list[int]] = defaultdict(list)
        self.item_class: dict[str, list[int]] = defaultdict(list)
        self.item_slug: dict[str, list[int]] = defaultdict(list)
        self.item_slug_no_digits: dict[str, list[int]] = defaultdict(list)
        self.item_catalog_slug: dict[str, list[int]] = defaultdict(list)
        self.item_slug_any: dict[str, list[int]] = defaultdict(list)

        for index, item in enumerate(self.items):
            item_id = int(item["itemId"])
            self.item_id[item_id].append(index)
            for key in item.get("packages", []):
                self.item_package[_ascii_lower(key)].append(index)
            for key in item.get("classNames", []):
                self.item_class[_ascii_lower(key)].append(index)
            for key in item.get("slugs", []):
                normalized = _ascii_lower(key)
                self.item_slug[normalized].append(index)
                self.item_slug_any[normalized].append(index)
            for key in item.get("slugsNoDigits", []):
                self.item_slug_no_digits[_ascii_lower(key)].append(index)
            catalog = item.get("catalog")
            if isinstance(catalog, dict):
                for key in catalog.get("slugTableKeys", []):
                    normalized = _ascii_lower(key)
                    self.item_catalog_slug[normalized].append(index)
                    self.item_slug_any[normalized].append(index)

        self.box_id: dict[int, list[int]] = defaultdict(list)
        self.radar_box_id: dict[int, list[int]] = defaultdict(list)
        self.container_slug: dict[str, list[int]] = defaultdict(list)
        self.container_package: dict[str, list[int]] = defaultdict(list)
        self.container_class: dict[str, list[int]] = defaultdict(list)
        self.container_loc_key: dict[str, list[int]] = defaultdict(list)

        for index, box in enumerate(self.boxes):
            self.box_id[int(box["boxId"])].append(index)
            self.radar_box_id[int(box["radarBoxId"])].append(index)
            slug = box.get("containerSlug")
            if slug:
                self.container_slug[_ascii_lower(slug)].append(index)
            for key in box.get("slugs", []):
                normalized = _ascii_lower(key)
                if index not in self.container_slug[normalized]:
                    self.container_slug[normalized].append(index)

        for index, entry in enumerate(self.entries):
            for key in entry.get("packages", []):
                self.container_package[_ascii_lower(key)].append(index)
            for key in entry.get("classNames", []):
                self.container_class[_ascii_lower(key)].append(index)
            for key in entry.get("locKeys", []):
                self.container_loc_key[_ascii_lower(key)].append(index)

    @classmethod
    def from_decoded(cls, decoded: dict[str, DecodedPack]) -> "ResourceMapper":
        return cls(decoded["item"].document, decoded["container"].document)

    @classmethod
    def from_directory(cls, directory: str | Path) -> "ResourceMapper":
        root = Path(directory)
        return cls(
            json.loads((root / "BaseItem.json").read_bytes()),
            json.loads((root / "BaseContainer.json").read_bytes()),
        )

    @staticmethod
    def _unique_indexes(values: Iterable[int] | None) -> list[int]:
        if not values:
            return []
        return sorted(set(values))

    def lookup_item_id(self, item_id: int) -> list[dict[str, Any]]:
        if item_id <= 0:
            return []
        return [self.items[i] for i in self._unique_indexes(self.item_id.get(item_id))]

    def lookup_item_package(self, package: str) -> list[dict[str, Any]]:
        return [
            self.items[i]
            for i in self._unique_indexes(self.item_package.get(_ascii_lower(package)))
        ]

    def lookup_item_class(self, class_name: str) -> list[dict[str, Any]]:
        indexes: list[int] = []
        for candidate in _normalized_candidates(class_name):
            indexes.extend(self.item_class.get(candidate, []))
        return [self.items[i] for i in self._unique_indexes(indexes)]

    def lookup_item_slug(self, slug: str) -> list[dict[str, Any]]:
        normalized = _ascii_lower(slug)
        return [
            self.items[i]
            for i in self._unique_indexes(self.item_slug_any.get(normalized))
        ]

    def resolve_item(self, reference: str | int) -> Resolution:
        query = str(reference)
        stages: list[tuple[str, list[tuple[str, list[int]]]]] = []

        raw_lower = _ascii_lower(str(reference)) if isinstance(reference, str) else ""
        if isinstance(reference, int):
            if reference <= 0:
                return Resolution("missing", query, None, ())
            stages.append(("item_id", [("item_id", self.item_id.get(reference, []))]))
        else:
            raw_lower = _ascii_lower(query.strip())
            package_indexes: list[tuple[str, list[int]]] = []
            seen_package_candidates: list[str] = []
            for candidate in [raw_lower] + _normalized_candidates(query):
                if candidate in seen_package_candidates:
                    continue
                seen_package_candidates.append(candidate)
                indexes = self.item_package.get(candidate, [])
                if indexes:
                    package_indexes.append((f"package:{candidate}", indexes))
            numeric_indexes: list[tuple[str, list[int]]] = []
            for token in extract_numeric_tokens(query):
                if token > 0:
                    numeric_indexes.append(
                        ("numeric_item_id", self.item_id.get(token, []))
                    )
            class_indexes: list[tuple[str, list[int]]] = []
            for candidate in _normalized_candidates(query):
                if self.item_class.get(candidate):
                    class_indexes.append((f"class:{candidate}", self.item_class[candidate]))
            slug_indexes: list[tuple[str, list[int]]] = []
            for candidate in _normalized_candidates(query):
                if self.item_slug_any.get(candidate):
                    slug_indexes.append((f"slug:{candidate}", self.item_slug_any[candidate]))
            stages.extend(
                [
                    (
                        "package",
                        package_indexes,
                    ),
                    ("numeric_id", numeric_indexes),
                    ("class", class_indexes),
                    ("slug", slug_indexes),
                ]
            )

        for _, stage_matches in stages:
            for match_kind, indexes in stage_matches:
                candidates = [self.items[i] for i in self._unique_indexes(indexes)]
                if not candidates:
                    continue
                eligible = [
                    item
                    for item in candidates
                    if item.get("itemId", 0) > 0
                    or item.get("name")
                    or item.get("nameEn")
                ]
                if not eligible:
                    continue
                matches = tuple(
                    Match(
                        kind="item",
                        value=item,
                        matched_by=match_kind,
                    )
                    for item in eligible
                )
                if len(eligible) == 1:
                    return Resolution("matched", query, eligible[0], matches)
                return Resolution("ambiguous", query, None, matches)
        return Resolution("missing", query, None, ())

    def lookup_box_id(self, box_id: int) -> list[dict[str, Any]]:
        return [self.boxes[i] for i in self._unique_indexes(self.box_id.get(box_id))]

    def lookup_radar_box_id(self, radar_box_id: int) -> list[dict[str, Any]]:
        return [
            self.boxes[i]
            for i in self._unique_indexes(self.radar_box_id.get(radar_box_id))
        ]

    def lookup_container_slug(self, slug: str) -> list[dict[str, Any]]:
        indexes: list[int] = []
        for candidate in _normalized_candidates(slug):
            indexes.extend(self.container_slug.get(candidate, []))
        return [self.boxes[i] for i in self._unique_indexes(indexes)]

    @staticmethod
    def _entry_target(entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "radarBoxId": int(entry["radarBoxId"]),
            "boxId": int(entry["boxId"]),
            "name": entry.get("name", ""),
            "nameEn": entry.get("nameEn", ""),
        }

    def _collapse_entries(
        self, kind: str, matched_by: str, entry_indexes: Iterable[int]
    ) -> tuple[list[Match], list[dict[str, Any]]]:
        seen_targets: dict[tuple[Any, ...], dict[str, Any]] = {}
        for index in self._unique_indexes(entry_indexes):
            entry = self.entries[index]
            target = self._entry_target(entry)
            key = (
                target["radarBoxId"],
                target["boxId"],
                target["name"],
                target["nameEn"],
            )
            seen_targets.setdefault(
                key,
                {
                    "kind": kind,
                    "value": target,
                    "matched_by": matched_by,
                    "sourceEntryIndexes": [index],
                },
            )
        grouped = list(seen_targets.values())
        return (
            [
                Match(
                    kind=item["kind"],
                    value=item["value"],
                    matched_by=item["matched_by"],
                )
                for item in grouped
            ],
            grouped,
        )

    def _resolve_container_from_box(
        self, query: str, boxes: list[dict[str, Any]], matched_by: str
    ) -> Resolution | None:
        unique: dict[tuple[Any, ...], dict[str, Any]] = {}
        for box in boxes:
            key = (
                int(box["boxId"]),
                int(box["radarBoxId"]),
                box.get("containerSlug", ""),
                box.get("name", ""),
                box.get("nameEn", ""),
                tuple(box.get("slugs", [])),
            )
            unique.setdefault(key, box)
        if not unique:
            return None
        candidates = list(unique.values())
        matches = tuple(
            Match(kind="container_box", value=box, matched_by=matched_by)
            for box in candidates
        )
        if len(candidates) == 1:
            return Resolution("matched", query, candidates[0], matches)
        return Resolution("ambiguous", query, None, matches)

    def _resolve_container_from_entries(
        self, query: str, entries: list[dict[str, Any]], matched_by: str
    ) -> Resolution | None:
        target_map: dict[tuple[Any, ...], dict[str, Any]] = {}
        for entry in entries:
            target = self._entry_target(entry)
            key = (
                target["radarBoxId"],
                target["boxId"],
                target["name"],
                target["nameEn"],
            )
            target_map.setdefault(key, target)
        targets = list(target_map.values())
        if not targets:
            return None
        matches = tuple(
            Match(kind="container_entry", value=target, matched_by=matched_by)
            for target in targets
        )
        if len(targets) == 1:
            return Resolution("matched", query, targets[0], matches)
        return Resolution("ambiguous", query, None, matches)

    def resolve_container(self, reference: str | int) -> Resolution:
        query = str(reference)
        if isinstance(reference, int):
            boxes = self.lookup_box_id(reference)
            resolved = self._resolve_container_from_box(query, boxes, "box_id")
            return resolved or Resolution("missing", query, None, ())

        raw = _ascii_lower(reference.strip())
        normalized = _normalized_candidates(reference)

        package_entries: list[int] = []
        for candidate in [raw] + normalized:
            package_entries.extend(self.container_package.get(candidate, []))
        resolved = self._resolve_container_from_entries(
            query,
            [self.entries[i] for i in self._unique_indexes(package_entries)],
            "package",
        )
        if resolved:
            return resolved

        for kind, index, matched_by in [
            ("slug", self.container_slug, "container_slug"),
            ("class", self.container_class, "class_name"),
            ("loc_key", self.container_loc_key, "loc_key"),
        ]:
            indexes: list[int] = []
            for candidate in normalized:
                indexes.extend(index.get(candidate, []))
            indexes = self._unique_indexes(indexes)
            if kind == "slug":
                boxes = [self.boxes[i] for i in indexes]
                resolved = self._resolve_container_from_box(query, boxes, matched_by)
            else:
                resolved = self._resolve_container_from_entries(
                    query, [self.entries[i] for i in indexes], matched_by
                )
            if resolved:
                return resolved

        if raw.isascii() and raw.isdigit():
            box_id = int(raw)
            resolved = self._resolve_container_from_box(
                query, self.lookup_box_id(box_id), "box_id"
            )
            if resolved:
                return resolved
        return Resolution("missing", query, None, ())

    def radar_box_id_for_legacy_box_id(self, box_id: int) -> int:
        """Apply the binary's fallback when a legacy box id is not in the table."""
        boxes = self.lookup_box_id(box_id)
        if len(boxes) == 1:
            return int(boxes[0]["radarBoxId"])
        if box_id in (35, 40):
            return 14
        if box_id == 36:
            return 25
        if box_id in (37, 38):
            return 13
        if box_id == 39:
            return 6
        return 3

    def summary(self) -> dict[str, Any]:
        item_id_duplicates = {
            key: _unique_ints(indices)
            for key, indices in self.item_id.items()
            if len(indices) > 1
        }
        return {
            "items": {
                "count": len(self.items),
                "positiveIds": sum(1 for item in self.items if item["itemId"] > 0),
                "zeroIdPlaceholders": sum(
                    1 for item in self.items if item["itemId"] == 0
                ),
                "duplicateIds": item_id_duplicates,
                "packages": len(self.item_package),
                "classNames": len(self.item_class),
                "slugs": len(self.item_slug_any),
                "slugsNoDigits": len(self.item_slug_no_digits),
            },
            "containers": {
                "boxes": len(self.boxes),
                "entries": len(self.entries),
                "boxIds": len(self.box_id),
                "radarBoxIds": len(self.radar_box_id),
                "slugs": len(self.container_slug),
                "packages": len(self.container_package),
                "classNames": len(self.container_class),
                "locKeys": len(self.container_loc_key),
            },
        }

    def compact_index(self) -> dict[str, dict[str, list[int]]]:
        def by_id(records: list[dict[str, Any]]) -> dict[str, list[int]]:
            result: dict[str, list[int]] = defaultdict(list)
            for record in records:
                result[str(int(record["itemId"]))].append(
                    int(record.get("itemId", -1))
                )
            return dict(sorted(result.items(), key=lambda pair: int(pair[0])))

        def slug_index(index: dict[str, list[int]]) -> dict[str, list[int]]:
            result: dict[str, list[int]] = {}
            for key in sorted(index):
                ids = _unique_ints(
                    int(self.items[i]["itemId"]) for i in index[key]
                )
                result[key] = ids
            return result

        def container_index(
            index: dict[str, list[int]], entries: bool
        ) -> dict[str, list[int]]:
            result: dict[str, list[int]] = {}
            for key in sorted(index):
                if entries:
                    ids = _unique_ints(
                        int(self.entries[i]["radarBoxId"]) for i in index[key]
                    )
                else:
                    ids = _unique_ints(int(self.boxes[i]["radarBoxId"]) for i in index[key])
                result[key] = ids
            return result

        return {
            "itemsById": by_id(self.items),
            "itemsByPackage": slug_index(self.item_package),
            "itemsByClass": slug_index(self.item_class),
            "itemsBySlug": slug_index(self.item_slug_any),
            "containersBySlug": container_index(self.container_slug, False),
            "containersByPackage": container_index(self.container_package, True),
            "containersByClass": container_index(self.container_class, True),
            "containersByLocKey": container_index(self.container_loc_key, True),
        }


def _print_json(value: Any) -> None:
    json.dump(value, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    decode_parser = subparsers.add_parser("decode", help="decrypt and decode packs")
    decode_parser.add_argument(
        "--resource-dir",
        default=str(Path(__file__).resolve().parent / "evidence" / "ez-resources"),
    )
    decode_parser.add_argument("--output-dir", required=True)

    item_parser = subparsers.add_parser("item", help="resolve an item reference")
    item_parser.add_argument("query")
    item_parser.add_argument(
        "--decoded-dir",
        default=str(Path(__file__).resolve().parent / "evidence" / "ez-resources"),
    )

    container_parser = subparsers.add_parser(
        "container", help="resolve a container reference"
    )
    container_parser.add_argument("query")
    container_parser.add_argument(
        "--decoded-dir",
        default=str(Path(__file__).resolve().parent / "evidence" / "ez-resources"),
    )

    index_parser = subparsers.add_parser("index", help="write compact mapping index")
    index_parser.add_argument("--decoded-dir", required=True)
    index_parser.add_argument("--output", required=True)

    args = parser.parse_args(argv)
    if args.command == "decode":
        decoded = decode_default_packs(args.resource_dir, args.output_dir)
        _print_json(
            {
                kind: {
                    key: value
                    for key, value in asdict(pack).items()
                    if key not in ("document", "json_bytes")
                }
                for kind, pack in decoded.items()
            }
        )
        return 0

    mapper = ResourceMapper.from_directory(args.decoded_dir)
    if args.command == "item":
        _print_json(mapper.resolve_item(args.query).to_dict())
        return 0
    if args.command == "container":
        _print_json(mapper.resolve_container(args.query).to_dict())
        return 0
    if args.command == "index":
        index = mapper.compact_index()
        Path(args.output).write_text(
            json.dumps(index, ensure_ascii=False, separators=(",", ":")),
            encoding="utf-8",
            newline="\n",
        )
        _print_json({"output": str(Path(args.output).resolve()), "counts": {
            key: len(value) for key, value in index.items()
        }})
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
