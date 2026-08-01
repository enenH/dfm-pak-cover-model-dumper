from __future__ import annotations

import contextlib
import csv
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
EXTRACTOR_PATH = ROOT / "tools" / "extract_map_assets.py"
SPEC = importlib.util.spec_from_file_location("bundled_extract_map_assets", EXTRACTOR_PATH)
assert SPEC is not None and SPEC.loader is not None
extractor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(extractor)


def write_index(
    work_dir: Path,
    manifest: list[dict[str, object]],
    map_relatives: list[str],
) -> None:
    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "pak_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    with (work_dir / "pak_contents.tsv").open(
        "w", encoding="utf-8", newline=""
    ) as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(["pak_relative", "pakchunk", "guid_raw", "asset_path"])
        for index, relative in enumerate(map_relatives):
            writer.writerow(
                [
                    relative,
                    index,
                    manifest[index]["guid_raw"],
                    f"DeltaForce/Content/Maps/Test{index}.uasset",
                ]
            )


def manifest_item(
    relative_path: str,
    guid: str,
    *,
    encrypted: bool = False,
    legacy_path: str | None = None,
) -> dict[str, object]:
    item: dict[str, object] = {
        "relative_path": relative_path,
        "guid_raw": guid,
        "encrypted_index": encrypted,
        "supported": True,
        "listed": True,
    }
    if legacy_path is not None:
        item["path"] = legacy_path
    return item


class SelectionTests(unittest.TestCase):
    def test_mount_order_matches_force_overwrite_priority(self) -> None:
        paths = [
            "Dolphin/1.10/Paks/d.pak",
            "Puffer/1/cached/p10.pak",
            "Dolphin/1.9/Paks/d.pak",
            "Other/p1.pak",
            "Puffer/1/Paks/p2.pak",
        ]

        self.assertEqual(
            sorted(paths, key=extractor.mount_rank),
            [
                "Puffer/1/Paks/p2.pak",
                "Puffer/1/cached/p10.pak",
                "Dolphin/1.9/Paks/d.pak",
                "Dolphin/1.10/Paks/d.pak",
                "Other/p1.pak",
            ],
        )

    def test_explicit_include_values_replace_defaults(self) -> None:
        parser = extractor.build_parser()
        base = ["--pak-root", "p", "--work-dir", "w", "--output", "o"]

        default_args = parser.parse_args(base)
        explicit_args = parser.parse_args(base + ["--include", "Deps/"])

        self.assertIsNone(default_args.include)
        self.assertEqual(explicit_args.include, ["Deps/"])
        self.assertEqual(extractor.DEFAULT_INCLUDES, ("DeltaForce/Content/Maps/",))

    def test_relative_path_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            with self.assertRaises(extractor.ExtractionError):
                extractor._resolve_pak(Path(temporary_dir), "../outside.pak")

    def test_unsupported_footer_entry_may_lack_guid_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            manifest_path = Path(temporary_dir) / "pak_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    [
                        {
                            "relative_path": "Unknown/bad.pak",
                            "guid_raw": None,
                            "encrypted_index": None,
                            "supported": False,
                            "listed": False,
                        }
                    ]
                ),
                encoding="utf-8",
            )

            loaded = extractor._load_manifest(manifest_path)

        self.assertIsNone(loaded[0]["guid_raw"])
        self.assertIsNone(loaded[0]["encrypted_index"])

    def test_supported_entry_requires_guid_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            manifest_path = Path(temporary_dir) / "pak_manifest.json"
            manifest_path.write_text(
                json.dumps(
                    [
                        {
                            "relative_path": "Unknown/bad.pak",
                            "guid_raw": None,
                            "encrypted_index": None,
                            "supported": True,
                            "listed": True,
                        }
                    ]
                ),
                encoding="utf-8",
            )

            with self.assertRaises(extractor.ExtractionError):
                extractor._load_manifest(manifest_path)


class ExtractionTests(unittest.TestCase):
    def _layout(self, root: Path, relatives: list[str]) -> tuple[Path, Path, Path, Path]:
        pak_root = root / "current-paks"
        work_dir = root / "work"
        output = root / "MapsCooked"
        repak = root / "repak.exe"
        repak.write_bytes(b"synthetic")
        for relative in relatives:
            pak = pak_root.joinpath(*relative.split("/"))
            pak.parent.mkdir(parents=True, exist_ok=True)
            pak.write_bytes(b"pak")
        return pak_root, work_dir, output, repak

    @patch.object(extractor.subprocess, "run")
    @patch.object(extractor, "load_keyring")
    def test_uses_current_pak_root_stdin_key_order_and_atomic_publish(
        self, load_keyring, run
    ) -> None:
        secret = "AB" * 32
        encrypted_guid = "10" * 16
        relatives = [
            "Dolphin/1.10/Paks/d.pak",
            "Puffer/1/cached/p10.pak",
            "Dolphin/1.9/Paks/d.pak",
            "Puffer/1/Paks/p2.pak",
        ]
        guids = [encrypted_guid, "20" * 16, "30" * 16, "40" * 16]
        load_keyring.return_value = {encrypted_guid: secret}

        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root, work_dir, output, repak = self._layout(root, relatives)
            manifest = [
                manifest_item(
                    relative,
                    guid,
                    encrypted=(guid == encrypted_guid),
                    legacy_path=str(root / "stale-machine" / "wrong.pak"),
                )
                for relative, guid in zip(relatives, guids)
            ]
            write_index(work_dir, manifest, relatives)

            call_number = 0

            def fake_run(argv, **kwargs):
                nonlocal call_number
                call_number += 1
                staging = Path(argv[argv.index("-o") + 1])
                staging.mkdir(parents=True, exist_ok=True)
                (staging / f"asset-{call_number}.uasset").write_bytes(b"asset")
                stdout = f"diagnostic {secret}" if kwargs.get("input") else "ok"
                return subprocess.CompletedProcess(argv, 0, stdout, "")

            run.side_effect = fake_run
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                returncode = extractor.main(
                    [
                        "--pak-root",
                        str(pak_root),
                        "--work-dir",
                        str(work_dir),
                        "--output",
                        str(output),
                        "--repak",
                        str(repak),
                        "--keyring",
                        str(root / "keyring.local.json"),
                    ]
                )

            report_text = (work_dir / extractor.REPORT_NAME).read_text("utf-8")
            output_files = sorted(path.name for path in output.iterdir())
            calls = list(run.call_args_list)

        self.assertEqual(returncode, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(output_files, [
            "asset-1.uasset",
            "asset-2.uasset",
            "asset-3.uasset",
            "asset-4.uasset",
        ])
        ordered_paks = [Path(call.args[0][-1]).name for call in calls]
        self.assertEqual(ordered_paks, ["p2.pak", "p10.pak", "d.pak", "d.pak"])
        for call in calls:
            argv = call.args[0]
            self.assertNotIn(secret, argv)
            self.assertNotIn("-a", argv)
            self.assertEqual(
                [argv[index + 1] for index, value in enumerate(argv) if value == "-i"],
                [extractor.MAP_ASSET_PREFIX],
            )
            self.assertIn(str(pak_root.resolve()).casefold(), argv[-1].casefold())
            self.assertNotIn("stale-machine", argv[-1])
        encrypted_call = next(
            call for call in calls if "--aes-key-stdin" in call.args[0]
        )
        self.assertEqual(encrypted_call.kwargs["input"], secret + "\n")
        self.assertEqual(
            sum("--aes-key-stdin" in call.args[0] for call in calls), 1
        )
        self.assertNotIn(secret, report_text)
        self.assertNotIn(secret, stdout.getvalue())
        self.assertNotIn("aes_key", report_text.casefold())
        self.assertIn(extractor.REDACTED, report_text)

    @patch.object(extractor.subprocess, "run")
    def test_nonempty_output_is_rejected_without_overwrite(self, run) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            output = root / "MapsCooked"
            output.mkdir()
            (output / "stale.uasset").write_bytes(b"stale")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                returncode = extractor.main(
                    [
                        "--pak-root",
                        str(root / "paks"),
                        "--work-dir",
                        str(root / "work"),
                        "--output",
                        str(output),
                        "--repak",
                        str(root / "repak.exe"),
                    ]
                )

        self.assertEqual(returncode, 2)
        self.assertIn("--overwrite", stderr.getvalue())
        run.assert_not_called()

    @patch.object(extractor.subprocess, "run")
    def test_output_must_not_replace_pak_root_or_work_dir(self, run) -> None:
        relative = "Puffer/1/Paks/map.pak"
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root, work_dir, _output, repak = self._layout(root, [relative])
            for unsafe_output in (pak_root, work_dir, root):
                with self.subTest(output=unsafe_output):
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr):
                        returncode = extractor.main(
                            [
                                "--pak-root",
                                str(pak_root),
                                "--work-dir",
                                str(work_dir),
                                "--output",
                                str(unsafe_output),
                                "--repak",
                                str(repak),
                                "--overwrite",
                            ]
                        )
                    self.assertEqual(returncode, 2)
                    self.assertTrue((pak_root / Path(*relative.split("/"))).is_file())
                    self.assertTrue(repak.is_file())
        run.assert_not_called()

    @patch.object(extractor.subprocess, "run")
    def test_output_must_not_contain_keyring(self, run) -> None:
        relative = "Puffer/1/Paks/map.pak"
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root, work_dir, output, repak = self._layout(root, [relative])
            output.mkdir()
            keyring = output / "keyring.json"
            keyring.write_text("protected", encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                returncode = extractor.main(
                    [
                        "--pak-root",
                        str(pak_root),
                        "--work-dir",
                        str(work_dir),
                        "--output",
                        str(output),
                        "--repak",
                        str(repak),
                        "--keyring",
                        str(keyring),
                        "--overwrite",
                    ]
                )

            self.assertEqual(returncode, 2)
            self.assertTrue(keyring.is_file())
        run.assert_not_called()

    @patch.object(extractor.subprocess, "run")
    def test_failed_overwrite_keeps_old_tree_and_redacts_report(self, run) -> None:
        secret_like_output = "CD" * 32
        relative = "Puffer/1/Paks/map.pak"
        guid = "50" * 16

        def fail_after_write(argv, **_kwargs):
            staging = Path(argv[argv.index("-o") + 1])
            (staging / "partial.uasset").write_bytes(b"partial")
            return subprocess.CompletedProcess(
                argv, 7, "", f"repak rejected {secret_like_output}"
            )

        run.side_effect = fail_after_write
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root, work_dir, output, repak = self._layout(root, [relative])
            write_index(work_dir, [manifest_item(relative, guid)], [relative])
            output.mkdir()
            (output / "old.uasset").write_bytes(b"old")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                returncode = extractor.main(
                    [
                        "--pak-root",
                        str(pak_root),
                        "--work-dir",
                        str(work_dir),
                        "--output",
                        str(output),
                        "--repak",
                        str(repak),
                        "--overwrite",
                    ]
                )
            report_text = (work_dir / extractor.REPORT_NAME).read_text("utf-8")
            remaining = sorted(path.name for path in output.iterdir())

        self.assertEqual(returncode, 1)
        self.assertEqual(remaining, ["old.uasset"])
        self.assertNotIn(secret_like_output, stdout.getvalue())
        self.assertNotIn(secret_like_output, report_text)
        self.assertIn(extractor.REDACTED, report_text)

    @patch.object(extractor.subprocess, "run")
    def test_manifest_with_aes_key_is_rejected_before_launch(self, run) -> None:
        relative = "Puffer/1/Paks/map.pak"
        guid = "60" * 16
        secret = "EF" * 32
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root, work_dir, output, repak = self._layout(root, [relative])
            item = manifest_item(relative, guid)
            item["aes_key"] = secret
            write_index(work_dir, [item], [relative])
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                returncode = extractor.main(
                    [
                        "--pak-root",
                        str(pak_root),
                        "--work-dir",
                        str(work_dir),
                        "--output",
                        str(output),
                        "--repak",
                        str(repak),
                    ]
                )

        self.assertEqual(returncode, 2)
        self.assertNotIn(secret, stderr.getvalue())
        run.assert_not_called()

    @patch.object(extractor.subprocess, "run")
    @patch.object(extractor, "load_keyring", return_value={})
    def test_missing_encrypted_guid_fails_closed(
        self, _load_keyring, run
    ) -> None:
        relative = "Puffer/1/Paks/map.pak"
        guid = "70" * 16
        with tempfile.TemporaryDirectory() as temporary_dir:
            root = Path(temporary_dir)
            pak_root, work_dir, output, repak = self._layout(root, [relative])
            write_index(
                work_dir,
                [manifest_item(relative, guid, encrypted=True)],
                [relative],
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                returncode = extractor.main(
                    [
                        "--pak-root",
                        str(pak_root),
                        "--work-dir",
                        str(work_dir),
                        "--output",
                        str(output),
                        "--repak",
                        str(repak),
                        "--keyring",
                        str(root / "keyring.local.json"),
                    ]
                )

            self.assertFalse(output.exists())

        self.assertEqual(returncode, 2)
        self.assertIn("no matching key", stderr.getvalue())
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
