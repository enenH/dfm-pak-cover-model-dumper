from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from dfm_cover_dump import cli


class PlanCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundled = {
            "repak": "bundled/repak.exe",
            "indexer": "bundled/build_pak_index.py",
            "extractor": "bundled/extract_map_assets.py",
            "generator": "bundled/generate_mobile_dfcols.py",
        }

    def _run_plan(self, *extra_arguments: str) -> tuple[int, dict[str, object]]:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            return_code = cli.main(
                [
                    "plan",
                    "--pak-root",
                    "pak",
                    "--work-dir",
                    "work",
                    "--output-dir",
                    "output",
                    *extra_arguments,
                    "--json",
                    "-",
                ]
            )
        return return_code, json.loads(stdout.getvalue())

    def test_plan_uses_bundled_tools_when_paths_are_omitted(self) -> None:
        generated_plan = {"schema_version": 1, "stages": []}
        with tempfile.TemporaryDirectory() as temporary_dir:
            checkout = Path(temporary_dir)
            with (
                mock.patch(
                    "dfm_cover_dump.toolchain.bundled_toolchain",
                    return_value=self.bundled,
                ),
                mock.patch(
                    "dfm_cover_dump.toolchain.repository_root",
                    return_value=checkout,
                ),
                mock.patch(
                    "dfm_cover_dump.pipeline.build_plan",
                    return_value=generated_plan,
                ) as build_plan,
            ):
                return_code, written_plan = self._run_plan()

        self.assertEqual(return_code, 0)
        self.assertEqual(written_plan, generated_plan)
        build_plan.assert_called_once_with(
            pak_root=Path("pak"),
            work_dir=Path("work"),
            output_dir=Path("output"),
            repak=self.bundled["repak"],
            indexer=self.bundled["indexer"],
            extractor=self.bundled["extractor"],
            generator=self.bundled["generator"],
            keyring=None,
            maps=[],
            forrest_input=None,
            secret_service_input=None,
            jobs=8,
            audit=False,
            overwrite=False,
        )

    def test_explicit_keyring_and_overwrite_are_forwarded(self) -> None:
        keyring = Path("private/current-keyring.json")
        with tempfile.TemporaryDirectory() as temporary_dir:
            with (
                mock.patch(
                    "dfm_cover_dump.toolchain.bundled_toolchain",
                    return_value=self.bundled,
                ),
                mock.patch(
                    "dfm_cover_dump.toolchain.repository_root",
                    return_value=Path(temporary_dir),
                ),
                mock.patch(
                    "dfm_cover_dump.pipeline.build_plan",
                    return_value={"schema_version": 1},
                ) as build_plan,
            ):
                return_code, _ = self._run_plan(
                    "--keyring", str(keyring), "--overwrite"
                )

        self.assertEqual(return_code, 0)
        arguments = build_plan.call_args.kwargs
        self.assertEqual(arguments["keyring"], keyring)
        self.assertTrue(arguments["overwrite"])

    def test_existing_local_keyring_is_used_automatically(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            checkout = Path(temporary_dir)
            local_keyring = checkout / "config" / "keyring.local.json"
            local_keyring.parent.mkdir()
            local_keyring.write_text("{}\n", encoding="utf-8")

            with (
                mock.patch(
                    "dfm_cover_dump.toolchain.bundled_toolchain",
                    return_value=self.bundled,
                ),
                mock.patch(
                    "dfm_cover_dump.toolchain.repository_root",
                    return_value=checkout,
                ),
                mock.patch(
                    "dfm_cover_dump.pipeline.build_plan",
                    return_value={"schema_version": 1},
                ) as build_plan,
            ):
                return_code, _ = self._run_plan()

        self.assertEqual(return_code, 0)
        self.assertEqual(build_plan.call_args.kwargs["keyring"], local_keyring)


class DoctorCommandTests(unittest.TestCase):
    def test_doctor_writes_json_and_reflects_health_in_exit_code(self) -> None:
        reports = (
            ({"ok": True, "tools": {"repak": {"status": "present"}}}, 0),
            ({"ok": False, "tools": {"repak": {"status": "missing"}}}, 1),
        )

        for report, expected_return_code in reports:
            with self.subTest(ok=report["ok"]):
                stdout = io.StringIO()
                with (
                    mock.patch(
                        "dfm_cover_dump.toolchain.inspect_toolchain",
                        return_value=report,
                    ) as inspect_toolchain,
                    redirect_stdout(stdout),
                ):
                    return_code = cli.main(["doctor", "--json", "-"])

                self.assertEqual(return_code, expected_return_code)
                self.assertEqual(json.loads(stdout.getvalue()), report)
                inspect_toolchain.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
