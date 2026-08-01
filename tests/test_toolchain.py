from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dfm_cover_dump.toolchain import (
    bundled_toolchain,
    inspect_toolchain,
    repository_root,
)


class RepositoryRootTests(unittest.TestCase):
    def test_repository_root_is_checkout_root(self) -> None:
        expected = Path(__file__).resolve().parents[1]

        self.assertEqual(repository_root(), expected)
        self.assertTrue((expected / "pyproject.toml").is_file())

    def test_bundled_paths_are_absolute_and_stable(self) -> None:
        root = repository_root()
        repak_name = "repak.exe" if os.name == "nt" else "repak"

        self.assertEqual(
            bundled_toolchain(),
            {
                "repak": str(
                    (root / "vendor" / "repak" / "target" / "release" / repak_name).resolve()
                ),
                "indexer": str((root / "tools" / "build_pak_index.py").resolve()),
                "extractor": str((root / "tools" / "extract_map_assets.py").resolve()),
                "generator": str(
                    (root / "tools" / "generate_mobile_dfcols.py").resolve()
                ),
            },
        )


class InspectToolchainTests(unittest.TestCase):
    def test_report_marks_present_and_missing_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            present = root / "present-tool"
            present.write_bytes(b"tool")
            configured = {
                "repak": str(present),
                "indexer": str(root / "missing-indexer.py"),
                "extractor": str(present),
                "generator": str(root / "missing-generator.py"),
            }

            with (
                mock.patch(
                    "dfm_cover_dump.toolchain.bundled_toolchain",
                    return_value=configured,
                ),
                mock.patch(
                    "dfm_cover_dump.toolchain.repository_root", return_value=root
                ),
            ):
                report = inspect_toolchain()

        self.assertFalse(report["ok"])
        self.assertEqual(report["repository_root"], str(root))
        self.assertEqual(report["tools"]["repak"]["status"], "present")
        self.assertTrue(report["tools"]["extractor"]["exists"])
        self.assertEqual(report["tools"]["indexer"]["status"], "missing")
        self.assertFalse(report["tools"]["generator"]["exists"])
        json.dumps(report)

    def test_report_is_ok_when_all_tools_are_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            configured: dict[str, str] = {}
            for name in ("repak", "indexer", "extractor", "generator"):
                path = root / name
                path.write_bytes(name.encode("ascii"))
                configured[name] = str(path)

            with (
                mock.patch(
                    "dfm_cover_dump.toolchain.bundled_toolchain",
                    return_value=configured,
                ),
                mock.patch(
                    "dfm_cover_dump.toolchain.repository_root", return_value=root
                ),
            ):
                report = inspect_toolchain()

        self.assertTrue(report["ok"])
        self.assertTrue(
            all(tool["status"] == "present" for tool in report["tools"].values())
        )


if __name__ == "__main__":
    unittest.main()
