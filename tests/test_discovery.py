from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from dfm_cover_dump.discovery import classify_pak, scan_paks, sha256_file


class ClassifyPakTests(unittest.TestCase):
    def test_classifies_exact_directory_components_case_insensitively(self) -> None:
        self.assertEqual(classify_pak(Path("dump") / "DOLPHIN" / "opaque.pak"), "Dolphin")
        self.assertEqual(classify_pak(Path("dump") / "gamelet" / "opaque.pak"), "Gamelet")
        self.assertEqual(classify_pak(Path("dump") / "PuFfEr" / "opaque.pak"), "Puffer")

    def test_classifies_common_filename_and_path_variants(self) -> None:
        self.assertEqual(classify_pak("gamelet5831a20240704community_Android_ASTC.pak"), "Gamelet")
        self.assertEqual(classify_pak("DolphinClient_patch.PAK"), "Dolphin")
        self.assertEqual(classify_pak(Path("dfm-puffer-cache") / "chunk.pak"), "Puffer")

    def test_exact_family_directory_is_stronger_than_filename(self) -> None:
        self.assertEqual(
            classify_pak(Path("Puffer") / "dolphin_named_patch.pak"),
            "Puffer",
        )

    def test_does_not_guess_from_unrelated_word(self) -> None:
        self.assertEqual(classify_pak("dolphinarium_assets.pak"), "Unknown")
        self.assertEqual(classify_pak("plain_chunk.pak"), "Unknown")


class ScanPaksTests(unittest.TestCase):
    def test_recursive_scan_is_stable_relative_and_json_serializable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory) / "input"
            (root / "Puffer").mkdir(parents=True)
            (root / "dolphin" / "nested").mkdir(parents=True)
            (root / "Gamelet").mkdir(parents=True)

            (root / "Puffer" / "z.pak").write_bytes(b"puffer")
            (root / "dolphin" / "nested" / "A.PAK").write_bytes(b"d")
            (root / "Gamelet" / "b.pak").write_bytes(b"game")
            (root / "ignored.txt").write_bytes(b"not a pak")
            (root / "directory.pak").mkdir()

            records = scan_paks(root)

            self.assertEqual(
                records,
                [
                    {"path": "dolphin/nested/A.PAK", "family": "Dolphin", "size": 1},
                    {"path": "Gamelet/b.pak", "family": "Gamelet", "size": 4},
                    {"path": "Puffer/z.pak", "family": "Puffer", "size": 6},
                ],
            )
            self.assertIsInstance(json.dumps(records), str)
            self.assertTrue(all("sha256" not in record for record in records))

    def test_non_recursive_scan_only_returns_direct_children(self) -> None:
        with tempfile.TemporaryDirectory(prefix="Puffer-") as temporary_directory:
            root = Path(temporary_directory) / "UnknownRoot"
            (root / "nested").mkdir(parents=True)
            (root / "direct.pak").write_bytes(b"direct")
            (root / "nested" / "hidden.pak").write_bytes(b"nested")

            self.assertEqual(
                scan_paks(root, recursive=False),
                [{"path": "direct.pak", "family": "Unknown", "size": 6}],
            )

    def test_optional_sha256_is_correct(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory) / "Dolphin"
            root.mkdir()
            payload = b"DFM PAK discovery test payload\x00\xff"
            pak_path = root / "chunk.pak"
            pak_path.write_bytes(payload)

            records = scan_paks(root, include_sha256=True)

            expected_digest = hashlib.sha256(payload).hexdigest()
            self.assertEqual(
                records,
                [
                    {
                        "path": "chunk.pak",
                        "family": "Dolphin",
                        "size": len(payload),
                        "sha256": expected_digest,
                    }
                ],
            )
            self.assertEqual(sha256_file(pak_path), expected_digest)

    def test_rejects_missing_or_non_directory_roots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            missing = root / "missing"
            regular_file = root / "file.pak"
            regular_file.write_bytes(b"pak")

            with self.assertRaises(FileNotFoundError):
                scan_paks(missing)
            with self.assertRaises(NotADirectoryError):
                scan_paks(regular_file)


if __name__ == "__main__":
    unittest.main()
