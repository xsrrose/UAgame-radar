from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from resource_mapping import (
    ResourceMapper,
    decode_default_packs,
    decode_pack_file,
    extract_numeric_tokens,
)


WORKSPACE = Path(__file__).resolve().parent
RESOURCE_DIR = WORKSPACE / "evidence" / "ez-resources"


class ResourceMappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.decoded = decode_default_packs(RESOURCE_DIR, cls.temp_dir.name)
        cls.mapper = ResourceMapper.from_decoded(cls.decoded)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp_dir.cleanup()

    def test_pack_headers_and_counts(self) -> None:
        item = decode_pack_file(RESOURCE_DIR / "BaseItem.Bin")
        container = decode_pack_file(RESOURCE_DIR / "BaseContainer.Bin")
        self.assertEqual((item.magic, item.version), ("NABI", 1))
        self.assertEqual((container.magic, container.version), ("NABC", 1))
        self.assertEqual(item.declared_size, 2_722_518)
        self.assertEqual(container.declared_size, 188_573)
        self.assertEqual(item.document["itemCount"], 4121)
        self.assertEqual(container.document["boxCount"], 40)
        self.assertEqual(container.document["entryCount"], 513)
        self.assertEqual(len(item.document["items"]), 4121)
        self.assertEqual(len(container.document["boxes"]), 40)
        self.assertEqual(len(container.document["entries"]), 513)
        for kind, filename in (
            ("item", "BaseItem.json"),
            ("container", "BaseContainer.json"),
        ):
            output = (Path(self.temp_dir.name) / filename).read_bytes()
            self.assertEqual(
                hashlib.sha256(output).hexdigest(),
                self.decoded[kind].json_sha256,
            )

    def test_decoded_json_is_serializable(self) -> None:
        for pack in self.decoded.values():
            encoded = json.dumps(pack.document, ensure_ascii=False).encode("utf-8")
            decoded = json.loads(encoded)
            self.assertEqual(decoded["version"], 1)

    def test_item_resolution_paths(self) -> None:
        by_id = self.mapper.resolve_item("101010001")
        self.assertEqual(by_id.status, "matched")
        self.assertEqual(by_id.result["itemId"], 101010001)
        self.assertEqual(by_id.result["shortNameEn"], "AKM")

        by_package = self.mapper.resolve_item(
            "/Game/InBattle/Blueprints/Inventory/Items/LootItems/"
            "408150018/408150018"
        )
        self.assertEqual(by_package.status, "matched")
        self.assertEqual(by_package.result["itemId"], 408150018)

        by_class = self.mapper.resolve_item("BP_Weapon_M4A1_Uam_C")
        self.assertEqual(by_class.status, "matched")
        self.assertEqual(by_class.result["itemId"], 101010002)
        for class_query in (
            "bp_weapon_m4a1_uam_c",
            "Default__BP_Weapon_M4A1_Uam_C",
            "DEFAULT__bp_weapon_m4a1_uam_c",
        ):
            with self.subTest(class_query=class_query):
                resolved_class = self.mapper.resolve_item(class_query)
                self.assertEqual(resolved_class.status, "matched")
                self.assertEqual(resolved_class.result["itemId"], 101010002)

        by_slug = self.mapper.resolve_item("m4a1rifle")
        self.assertEqual(by_slug.status, "matched")
        self.assertEqual(by_slug.result["itemId"], 101010002)

    def test_zero_id_placeholder_requires_a_real_identity_key(self) -> None:
        for query in ("0", 0):
            with self.subTest(query=query):
                self.assertEqual(
                    self.mapper.resolve_item(query).status, "missing"
                )
        badge = self.mapper.resolve_item(
            "/Game/InBattle/Blueprints/Inventory/Armor/Badge/BP_BadgeBase"
        )
        self.assertEqual(badge.status, "matched")
        self.assertEqual(badge.result["itemId"], 0)
        self.assertEqual(badge.result["category"], "Armor")

    def test_item_package_query_normalizes_windows_paths(self) -> None:
        package = (
            "/Game/InBattle/Blueprints/Inventory/Items/LootItems/"
            "408150018/408150018"
        )
        query = "  " + package.replace("/", "\\").upper() + "  "
        resolved = self.mapper.resolve_item(query)
        self.assertEqual(resolved.status, "matched")
        self.assertEqual(resolved.result["itemId"], 408150018)

    def test_numeric_token_extraction(self) -> None:
        self.assertEqual(
            extract_numeric_tokens(
                "/Game/InBattle/Blueprints/Inventory/Items/LootItems/"
                "408150018/408150018"
            ),
            [408150018, 408150018],
        )

    def test_container_resolution(self) -> None:
        safe_slug = self.mapper.resolve_container("safebox")
        self.assertEqual(safe_slug.status, "matched")
        self.assertEqual(safe_slug.result["radarBoxId"], 1)

        safe_entry = self.mapper.resolve_container(
            "/Game/InBattle/Blueprints/Loot/InventoryStore/Inventory/"
            "012SafeBox/Inventory_012SafeBox"
        )
        self.assertEqual(safe_entry.status, "matched")
        self.assertEqual(safe_entry.result["radarBoxId"], 1)

        by_class = self.mapper.resolve_container("Inventory_074BioSafeBox")
        self.assertEqual(by_class.status, "matched")
        self.assertEqual(by_class.result["radarBoxId"], 1)

        for query in ("36", " 36 ", "  036  "):
            with self.subTest(query=query):
                by_box_id = self.mapper.resolve_container(query)
                self.assertEqual(by_box_id.status, "matched")
                self.assertEqual(by_box_id.result["radarBoxId"], 25)
        self.assertEqual(
            self.mapper.radar_box_id_for_legacy_box_id(35),
            14,
        )

    def test_summary_reports_zero_placeholders_without_flattening(self) -> None:
        summary = self.mapper.summary()
        self.assertEqual(summary["items"]["zeroIdPlaceholders"], 32)
        self.assertIn(0, summary["items"]["duplicateIds"])
        self.assertEqual(len(summary["items"]["duplicateIds"][0]), 32)

    def test_duplicate_box_id_with_different_targets_is_ambiguous(self) -> None:
        mapper = ResourceMapper(
            {"version": 1, "itemCount": 0, "items": []},
            {
                "version": 1,
                "boxCount": 2,
                "boxes": [
                    {
                        "boxId": 1,
                        "radarBoxId": 2,
                        "name": "A",
                        "nameEn": "Alpha",
                        "containerSlug": "alpha",
                        "slugs": ["alpha"],
                    },
                    {
                        "boxId": 1,
                        "radarBoxId": 3,
                        "name": "B",
                        "nameEn": "Beta",
                        "containerSlug": "beta",
                        "slugs": ["beta"],
                    },
                ],
                "entryCount": 0,
                "entries": [],
            },
        )
        resolved = mapper.resolve_container(1)
        self.assertEqual(resolved.status, "ambiguous")
        self.assertIsNone(resolved.result)
        self.assertEqual(len(resolved.matches), 2)


if __name__ == "__main__":
    unittest.main()
