from __future__ import annotations

import unittest
from pathlib import Path

from path_catalog import PathCatalog


WORKSPACE = Path(__file__).resolve().parent


class PathCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = PathCatalog.load(
            WORKSPACE / "evidence" / "ez-resources" / "path_catalog.json"
        )

    def test_table_counts_and_known_ids(self) -> None:
        self.assertEqual(len(self.catalog.paths), 0x42D4)
        self.assertEqual(len(self.catalog.classes), 0x11E9)
        self.assertEqual(len(self.catalog.stable_paths), 0x4369)
        self.assertEqual(self.catalog.resolve_path(0x9), "/Script/SGFramework")
        self.assertEqual(
            self.catalog.resolve_class(0x58E1), "Loot_002_AdvanceWeaponCase_C"
        )
        self.assertEqual(
            self.catalog.resolve_path(0x24F89),
            "GunInspectorWeaponAppendAttrBlock_HD",
        )

    def test_dynamic_table_takes_precedence_over_static_tables(self) -> None:
        document = self.catalog.to_document()
        document["paths"]["9"] = "/Game/Replacement"
        loaded = PathCatalog.from_document(document)
        self.assertEqual(loaded.resolve_path(9), "/Game/Replacement")

    def test_round_trip_document(self) -> None:
        loaded = PathCatalog.from_document(self.catalog.to_document())
        self.assertEqual(loaded.runtime_base, self.catalog.runtime_base)
        self.assertEqual(loaded.paths, self.catalog.paths)
        self.assertEqual(loaded.classes, self.catalog.classes)
        self.assertEqual(loaded.stable_paths, self.catalog.stable_paths)

    def test_find_is_case_insensitive_by_default(self) -> None:
        matches = self.catalog.find_classes("advanceweaponcase_c")
        self.assertTrue(
            any(match["value"] == "Loot_002_AdvanceWeaponCase_C" for match in matches)
        )

    def test_catalog_data_rejects_invalid_root(self) -> None:
        with self.assertRaisesRegex(Exception, "format"):
            PathCatalog.from_document({"format": 2})


if __name__ == "__main__":
    unittest.main()
