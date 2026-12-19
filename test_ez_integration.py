from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ezdata_schema import decode_frames
from radar_ezdata_bridge import build_timeline
from test_radar_ezdata_bridge import FakeReplay
from uagame_state_replay import write_ezdata_artifacts


ROOT = Path(__file__).resolve().parent


class EzIntegrationTests(unittest.TestCase):
    def test_cli_exposes_capture_and_ezdata_outputs(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(ROOT / "uagame_state_replay.py"), "--help"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertIn("--capture", completed.stdout)
        self.assertIn("--ezdata-dir", completed.stdout)
        self.assertIn("--ezdata-raw-packet", completed.stdout)

    def test_ezdata_artifacts_without_catalog_create_empty_binding_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report"
            ezdata = root / "ezdata"
            report.mkdir()
            manifest = {"frameCount": 2}
            with patch(
                "uagame_state_replay.build_ezdata_timeline",
                return_value=manifest,
            ) as build:
                actual = write_ezdata_artifacts(
                    report,
                    ezdata,
                    timing_capture=None,
                    raw_packets=[3],
                    binding=None,
                )
            self.assertIs(actual, manifest)
            build.assert_called_once_with(
                report,
                ezdata,
                timing_capture=None,
                raw_packets=[3],
            )
            binding = json.loads(
                (report / "catalog-bindings.json").read_text(encoding="utf-8")
            )
            self.assertEqual(binding["bindings"], [])
            self.assertIsNone(binding["catalog_source"])

    def test_build_timeline_writes_manifest_and_decodable_stream(self) -> None:
        frame = {
            "packet": 1,
            "seconds": 0.5,
            "map": "Farmland_715_Main",
            "players": [],
            "ground_items": [],
            "corpses": [],
            "containers": [],
        }
        replay = FakeReplay({1: frame}, start=1, end=1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "report"
            output = root / "ezdata"
            report.mkdir()
            (report / "summary.json").write_text(
                json.dumps({
                    "source": "synthetic.pcap",
                    "source_sha256": "source-hash",
                    "tcp_catalog_capture": None,
                    "catalog_bindings": 0,
                }),
                encoding="utf-8",
            )
            with patch(
                "radar_ezdata_bridge.load_replay",
                return_value=(replay, "pcap_timestamps"),
            ):
                manifest = build_timeline(
                    report,
                    output,
                    raw_packets=[1],
                )
            self.assertEqual(manifest["frameCount"], 1)
            self.assertEqual(manifest["sourceReport"], str(report.resolve()))
            self.assertTrue((output / "manifest.json").is_file())
            self.assertTrue((output / "snapshots" / "ezdata-1.ez").is_file())
            stream = (output / "ezdata.ezstream").read_bytes()
            decoded = decode_frames(stream, framing="varint")
            self.assertEqual(len(decoded), 1)
            self.assertEqual(decoded[0]["message"]["s"], 1)


if __name__ == "__main__":
    unittest.main()
