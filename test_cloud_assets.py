from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent
WWW = ROOT / "radar" / "RadarServer" / "www"
CLOUD = WWW / "maps" / "ABS6"


class CloudBasemapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = json.loads((CLOUD / "manifest.json").read_text(encoding="utf-8"))
        cls.files = cls.manifest["maps"]["files"]

    def test_all_seven_maps_and_counts_are_present(self) -> None:
        expected = {
            "Armory_Main": 2352,
            "Cthulhu_Main": 2519,
            "Farmland_715_Main": 1705,
            "Lake_Main": 1516,
            "Terminal_Main": 2921,
            "TVStation_Main": 1370,
            "Valley_715_Main": 2519,
        }
        actual = {
            name: counts["present"]
            for name, counts in self.manifest["maps"]["byMap"].items()
        }
        self.assertEqual(actual, expected)
        self.assertEqual(self.manifest["maps"]["presentCount"], 14902)
        self.assertEqual(self.manifest["maps"]["presentBytes"], 100912701)
        for name in expected:
            self.assertTrue((CLOUD / name).is_dir(), name)

    def test_manifest_integrity_matches_local_files(self) -> None:
        self.assertEqual(len(self.files), 14902)
        for entry in self.files:
            relative = entry["path"].removeprefix("ABS6/")
            path = CLOUD / relative
            self.assertTrue(path.is_file(), relative)
            data = path.read_bytes()
            self.assertEqual(len(data), entry["bytes"], relative)
            self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"], relative)

    def test_client_uses_local_cloud_map_base_only(self) -> None:
        for name in ("app.340a9855.js", "app.80c08f7a.js"):
            script = (WWW / "js" / name).read_text(encoding="utf-8")
            self.assertIn('mapBaseUrl:"/maps/ABS6"', script, name)
            self.assertIn('this.mapBaseUrl="/maps/ABS6"', script, name)
            self.assertNotIn("map.eayzmodel.com", script, name)
        index = (WWW / "index.html").read_text(encoding="utf-8")
        self.assertIn("/js/app.80c08f7a.js?v=cn3", index)


class Removed3DFeatureTests(unittest.TestCase):
    def test_3d_scene_assets_and_toggle_are_removed(self) -> None:
        self.assertFalse((WWW / "3D").exists())
        self.assertFalse((WWW / "js" / "radar-3d-scene.e9e9267a.js").exists())
        for name in ("app.340a9855.js", "app.80c08f7a.js"):
            script = (WWW / "js" / name).read_text(encoding="utf-8")
            self.assertIn("supportsThreeD(){return!1}", script)
            self.assertNotIn('staticClass:"view-mode-switch"', script)
            self.assertNotIn("radar-3d-scene.e9e9267a.js", script)


if __name__ == "__main__":
    unittest.main()
