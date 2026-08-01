from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
INDEXER_PATH = ROOT / "tools" / "build_pak_index.py"
SPEC = importlib.util.spec_from_file_location("bundled_build_pak_index", INDEXER_PATH)
assert SPEC is not None and SPEC.loader is not None
indexer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(indexer)


def standard_footer(*, guid: str, encrypted: bool) -> bytes:
    return b"".join(
        [
            bytes.fromhex(guid),
            bytes([encrypted]),
            struct.pack("<IiQQ", indexer.PAK_MAGIC, 11, 0, 16),
            b"h" * 20,
            b"\0" * 160,
        ]
    )


def shortened_footer() -> bytes:
    return b"".join(
        [
            struct.pack("<IiQQ", indexer.PAK_MAGIC, 11, 0, 16),
            b"h" * 20,
            b"\0" * 160,
        ]
    )


class FooterTests(unittest.TestCase):
    def test_parses_synthetic_standard_v11_footer(self) -> None:
        guid = "0123456789ABCDEFFEDCBA9876543210"
        with tempfile.TemporaryDirectory() as temporary_dir:
            pak = Path(temporary_dir) / "pakchunk7-test.pak"
            pak.write_bytes(b"i" * 32 + standard_footer(guid=guid, encrypted=True))

            parsed = indexer.parse_footer(pak)

        self.assertEqual(parsed["guid_raw"], guid)
        self.assertIs(parsed["encrypted_index"], True)
        self.assertEqual(parsed["version"], 11)
        self.assertEqual(parsed["index_offset"], 0)
        self.assertEqual(parsed["index_size"], 16)

    def test_rejects_204_byte_footer_instead_of_guessing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            pak = Path(temporary_dir) / "shortened.pak"
            pak.write_bytes(shortened_footer())

            with self.assertRaisesRegex(indexer.FooterError, "204-byte"):
                indexer.parse_footer(pak)

    def test_rejects_embedded_204_byte_footer_with_invalid_prefix_flag(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            pak = Path(temporary_dir) / "shortened-with-body.pak"
            pak.write_bytes(b"\x02" * 32 + shortened_footer())

            with self.assertRaisesRegex(indexer.FooterError, "ambiguous 204-byte"):
                indexer.parse_footer(pak)


class IndexBuildTests(unittest.TestCase):
    def _write_pak(self, root: Path, name: str, guid: str, encrypted: bool) -> Path:
        pak = root / name
        pak.parent.mkdir(parents=True, exist_ok=True)
        pak.write_bytes(b"i" * 32 + standard_footer(guid=guid, encrypted=encrypted))
        return pak

    def _write_repak(self, root: Path) -> Path:
        repak = root / "bundled-repak.exe"
        repak.write_bytes(b"synthetic executable")
        return repak

    @patch.object(indexer.subprocess, "run")
    @patch.object(indexer, "load_keyring")
    def test_credential_uses_stdin_and_never_enters_outputs(
        self, load_keyring, run
    ) -> None:
        guid = "10" * 16
        secret = "AB" * 32
        load_keyring.return_value = {guid: secret}
        run.return_value.returncode = 0
        run.return_value.stdout = "z/asset.uasset\na/asset.uexp\n"
        run.return_value.stderr = ""

        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root = root / "paks"
            output = root / "work"
            pak = self._write_pak(pak_root, "pakchunk9-test.pak", guid, True)
            repak = self._write_repak(root)

            summary = indexer.build_index(
                pak_root=pak_root,
                output_dir=output,
                repak=repak,
                keyring_path=root / "local.json",
                jobs=2,
            )

            manifest_text = (output / "pak_manifest.json").read_text("utf-8")
            contents_text = (output / "pak_contents.tsv").read_text("utf-8")

        argv = run.call_args.args[0]
        self.assertEqual(
            argv, [str(repak), "--aes-key-stdin", "list", str(pak)]
        )
        self.assertNotIn(secret, argv)
        self.assertEqual(run.call_args.kwargs["input"], secret + "\n")
        self.assertNotIn(secret, manifest_text)
        self.assertNotIn(secret, contents_text)
        self.assertNotIn("aes_key", manifest_text.lower())
        self.assertNotIn("blob", manifest_text.lower())
        self.assertEqual(summary["listed"], 1)
        self.assertLess(contents_text.index("a/asset.uexp"), contents_text.index("z/asset.uasset"))

    @patch.object(indexer.subprocess, "run")
    @patch.object(indexer, "load_keyring")
    def test_missing_encrypted_guid_is_unsupported_and_not_listed(
        self, load_keyring, run
    ) -> None:
        guid = "20" * 16
        load_keyring.return_value = {}

        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root = root / "paks"
            output = root / "work"
            self._write_pak(pak_root, "encrypted.pak", guid, True)
            repak = self._write_repak(root)

            summary = indexer.build_index(
                pak_root=pak_root,
                output_dir=output,
                repak=repak,
                keyring_path=root / "local.json",
            )
            manifest = json.loads(
                (output / "pak_manifest.json").read_text(encoding="utf-8")
            )

        run.assert_not_called()
        self.assertEqual(summary["unsupported"], 1)
        self.assertIs(manifest[0]["supported"], False)
        self.assertIs(manifest[0]["listed"], False)
        self.assertEqual(manifest[0]["guid_raw"], guid)

    @patch.object(indexer.subprocess, "run")
    @patch.object(indexer, "load_keyring")
    def test_cli_stdout_does_not_disclose_credential(self, load_keyring, run) -> None:
        guid = "30" * 16
        secret = "CD" * 32
        load_keyring.return_value = {guid: secret}
        run.return_value.returncode = 0
        run.return_value.stdout = "DeltaForce/Content/Maps/Test.uasset\n"
        run.return_value.stderr = ""

        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root = root / "paks"
            output = root / "work"
            self._write_pak(pak_root, "test.pak", guid, True)
            repak = self._write_repak(root)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                returncode = indexer.main(
                    [
                        "--pak-root",
                        str(pak_root),
                        "--output-dir",
                        str(output),
                        "--repak",
                        str(repak),
                        "--keyring",
                        str(root / "local.json"),
                    ]
                )

        self.assertEqual(returncode, 0)
        self.assertNotIn(secret, stdout.getvalue())

    @patch.object(indexer.subprocess, "run")
    def test_repak_error_is_redacted_before_manifest_write(self, run) -> None:
        guid = "40" * 16
        secret = "EF" * 32
        run.return_value.returncode = 9
        run.return_value.stdout = ""
        run.return_value.stderr = f"invalid credential {secret}"

        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root = root / "paks"
            output = root / "work"
            self._write_pak(pak_root, "test.pak", guid, True)
            repak = self._write_repak(root)
            with patch.object(indexer, "load_keyring", return_value={guid: secret}):
                indexer.build_index(
                    pak_root=pak_root,
                    output_dir=output,
                    repak=repak,
                    keyring_path=root / "local.json",
                )
            manifest_text = (output / "pak_manifest.json").read_text("utf-8")

        self.assertNotIn(secret, manifest_text)
        self.assertIn("<redacted>", manifest_text)

    @patch.object(indexer.subprocess, "run")
    def test_success_output_echoing_credential_fails_closed(self, run) -> None:
        guid = "50" * 16
        secret = "12" * 32
        run.return_value.returncode = 0
        run.return_value.stdout = f"debug={secret}\n"
        run.return_value.stderr = ""

        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root = root / "paks"
            output = root / "work"
            self._write_pak(pak_root, "test.pak", guid, True)
            repak = self._write_repak(root)
            with patch.object(indexer, "load_keyring", return_value={guid: secret}):
                summary = indexer.build_index(
                    pak_root=pak_root,
                    output_dir=output,
                    repak=repak,
                    keyring_path=root / "local.json",
                )
            all_output = (
                (output / "pak_manifest.json").read_text("utf-8")
                + (output / "pak_contents.tsv").read_text("utf-8")
            )

        self.assertEqual(summary["list_failures"], 1)
        self.assertNotIn(secret, all_output)

    def test_rejects_empty_pak_root_and_missing_repak(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root = root / "paks"
            pak_root.mkdir()
            with self.assertRaisesRegex(ValueError, "repak executable"):
                indexer.build_index(
                    pak_root=pak_root,
                    output_dir=root / "work",
                    repak=root / "missing-repak.exe",
                )

            repak = self._write_repak(root)
            with self.assertRaisesRegex(ValueError, "no PAK files"):
                indexer.build_index(
                    pak_root=pak_root,
                    output_dir=root / "work",
                    repak=repak,
                )

    @patch.object(indexer.subprocess, "run")
    def test_indexes_uppercase_pak_suffix(self, run) -> None:
        guid = "80" * 16
        run.return_value = subprocess.CompletedProcess([], 0, "asset.uasset\n", "")
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root = root / "paks"
            self._write_pak(pak_root, "UPPER.PAK", guid, False)
            repak = self._write_repak(root)

            summary = indexer.build_index(
                pak_root=pak_root,
                output_dir=root / "work",
                repak=repak,
            )

        self.assertEqual(summary["paks"], 1)
        self.assertEqual(summary["listed"], 1)


if __name__ == "__main__":
    unittest.main()
