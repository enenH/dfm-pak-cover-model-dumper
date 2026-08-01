from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from dfm_cover_dump.pipeline import MAX_LOG_BYTES, build_plan, redact_text, run_plan


class BuildPlanTests(unittest.TestCase):
    def test_builds_json_safe_three_stage_plan(self) -> None:
        plan = build_plan(
            Path("pak"),
            Path("work"),
            Path("out"),
            Path("bin/repak"),
            Path("tools/index.py"),
            Path("tools/extract.py"),
            Path("tools/generate.py"),
            keyring=Path("config/keyring.local.json"),
            maps=["Forrest", "SecretService"],
            forrest_input=Path("sources/forrest/MapsCooked"),
            secret_service_input=Path("sources/secret/MapsCooked"),
            jobs=3,
            audit=True,
            overwrite=True,
        )

        json.dumps(plan)
        self.assertEqual(plan["schema_version"], 1)
        self.assertEqual(
            [stage["name"] for stage in plan["stages"]],
            ["index", "extract", "build"],
        )
        self.assertEqual(
            {stage["cwd"] for stage in plan["stages"]},
            {str(Path.cwd().resolve())},
        )

        index, extract, build = [stage["argv"] for stage in plan["stages"]]
        self.assertEqual(index[0:2], [sys.executable, str(Path("tools/index.py"))])
        self.assertEqual(
            index[2:],
            [
                "--pak-root",
                "pak",
                "--output-dir",
                "work",
                "--repak",
                str(Path("bin/repak")),
                "--jobs",
                "3",
                "--keyring",
                str(Path("config/keyring.local.json")),
            ],
        )
        self.assertEqual(extract[0:2], [sys.executable, str(Path("tools/extract.py"))])
        self.assertEqual(extract[extract.index("--output") + 1], str(Path("work/MapsCooked")))
        self.assertNotIn("--jobs", extract)
        self.assertIn("--overwrite", extract)
        self.assertIn("--overwrite", build)
        self.assertEqual(
            extract[extract.index("--keyring") + 1],
            str(Path("config/keyring.local.json")),
        )
        self.assertEqual(build[0:2], [sys.executable, str(Path("tools/generate.py"))])
        self.assertEqual(build[build.index("--input") + 1], str(Path("work/MapsCooked")))
        self.assertEqual(build[build.index("--output") + 1], "out")
        self.assertEqual(
            [build[index + 1] for index, arg in enumerate(build) if arg == "--map"],
            ["Forrest", "SecretService"],
        )
        self.assertIn("--audit", build)
        all_arguments = [arg for stage in plan["stages"] for arg in stage["argv"]]
        self.assertNotIn("-a", all_arguments)
        self.assertNotIn("--aes-key", all_arguments)
        self.assertNotIn("aes_key", json.dumps(plan).lower())

    def test_defaults_do_not_add_optional_build_flags(self) -> None:
        plan = build_plan("pak", "work", "out", "repak", "i.py", "e.py", "g.py")
        build = plan["stages"][2]["argv"]
        self.assertNotIn("--map", build)
        extracted = str(Path("work") / "MapsCooked")
        self.assertEqual(build[build.index("--forrest-input") + 1], extracted)
        self.assertEqual(
            build[build.index("--secret-service-input") + 1], extracted
        )
        self.assertNotIn("--audit", build)
        self.assertNotIn("--overwrite", plan["stages"][1]["argv"])
        self.assertNotIn("--overwrite", plan["stages"][2]["argv"])
        self.assertNotIn("--keyring", plan["stages"][0]["argv"])
        self.assertNotIn("--keyring", plan["stages"][1]["argv"])

    def test_rejects_invalid_jobs(self) -> None:
        with self.assertRaises(ValueError):
            build_plan("p", "w", "o", "r", "i", "e", "g", jobs=0)
        with self.assertRaises(ValueError):
            build_plan("p", "w", "o", "r", "i", "e", "g", jobs=True)

    def test_rejects_overlapping_runtime_roots(self) -> None:
        common = dict(
            repak="missing-repak",
            indexer="missing-indexer.py",
            extractor="missing-extractor.py",
            generator="missing-generator.py",
        )
        cases = (
            {"pak_root": "data", "work_dir": "data/work", "output_dir": "out"},
            {"pak_root": "paks", "work_dir": "work", "output_dir": "work/out"},
            {"pak_root": "paks", "work_dir": "work", "output_dir": "paks"},
        )
        for roots in cases:
            with self.subTest(roots=roots), self.assertRaises(ValueError):
                build_plan(**roots, **common)

    def test_rejects_output_that_contains_keyring_or_generator_input(self) -> None:
        common = dict(
            pak_root="paks",
            work_dir="work",
            output_dir="out",
            repak="missing-repak",
            indexer="missing-indexer.py",
            extractor="missing-extractor.py",
            generator="missing-generator.py",
        )
        with self.assertRaises(ValueError):
            build_plan(**common, keyring=Path("out/config/keyring.json"))
        with self.assertRaises(ValueError):
            build_plan(**common, keyring=Path("work/MapsCooked/keyring.json"))
        with self.assertRaises(ValueError):
            build_plan(**common, forrest_input=Path("out/source/MapsCooked"))

    def test_fingerprints_resolved_tools_and_marks_missing_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            tool = Path(temporary_dir) / "tool.py"
            tool.write_bytes(b"print('tool')\n")
            plan = build_plan(
                "pak", "work", "out", tool, tool, tool, "definitely-missing-tool"
            )

        for name in ("repak", "indexer", "extractor"):
            record = plan["tools"][name]
            self.assertEqual(record["status"], "fingerprinted")
            self.assertEqual(record["size"], len(b"print('tool')\n"))
            self.assertRegex(record["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(plan["tools"]["generator"]["status"], "unresolved")


class RedactionTests(unittest.TestCase):
    def test_redacts_hex_key_and_a_argument(self) -> None:
        key = "Ab" * 32
        source = f"first={key}\nrepak -a synthetic-secret list file.pak"
        redacted = redact_text(source)
        self.assertNotIn(key, redacted)
        self.assertNotIn("synthetic-secret", redacted)
        self.assertEqual(redacted.count("<redacted>"), 2)
        self.assertIn("repak -a <redacted> list", redacted)

    def test_redacts_quoted_and_equals_a_arguments(self) -> None:
        redacted = redact_text("repak -a 'one two' list\nrepak -a=three unpack")
        self.assertNotIn("one two", redacted)
        self.assertNotIn("three", redacted)


class RunPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = {
            "schema_version": 1,
            "stages": [
                {"name": "index", "argv": ["python", "index.py"]},
                {"name": "extract", "argv": ["python", "extract.py"]},
                {"name": "build", "argv": ["python", "build.py"]},
            ],
        }

    @patch("dfm_cover_dump.pipeline.subprocess.run")
    def test_dry_run_obeys_stage_bounds_without_launching(self, run) -> None:
        report = run_plan(
            self.plan, dry_run=True, start_at="extract", stop_after="build"
        )
        run.assert_not_called()
        self.assertEqual(report["status"], "dry-run")
        self.assertEqual(
            [stage["name"] for stage in report["stages"]], ["extract", "build"]
        )

    @patch("dfm_cover_dump.pipeline.subprocess.run")
    def test_runs_stages_in_order_and_redacts_logs(self, run) -> None:
        key = "1a" * 32
        run.side_effect = [
            subprocess.CompletedProcess([], 0, f"indexed {key}", ""),
            subprocess.CompletedProcess([], 0, "repak -a not-a-hex-key unpack", ""),
            subprocess.CompletedProcess([], 0, "built", ""),
        ]

        report = run_plan(self.plan)

        self.assertEqual(report["status"], "succeeded")
        self.assertEqual(
            run.call_args_list,
            [
                call(["python", "index.py"], capture_output=True, text=True, check=False),
                call(["python", "extract.py"], capture_output=True, text=True, check=False),
                call(["python", "build.py"], capture_output=True, text=True, check=False),
            ],
        )
        serialised = json.dumps(report)
        self.assertNotIn(key, serialised)
        self.assertNotIn("not-a-hex-key", serialised)

    @patch("dfm_cover_dump.pipeline.subprocess.run")
    def test_nonzero_return_code_is_fail_fast(self, run) -> None:
        run.side_effect = [
            subprocess.CompletedProcess([], 0, "ok", ""),
            subprocess.CompletedProcess([], 9, "", "failed"),
        ]

        report = run_plan(self.plan)

        self.assertEqual(run.call_count, 2)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["failed_stage"], "extract")
        self.assertEqual([item["name"] for item in report["stages"]], ["index", "extract"])

    @patch("dfm_cover_dump.pipeline.subprocess.run")
    def test_launch_error_is_fail_fast_and_redacted(self, run) -> None:
        key = "f" * 64
        run.side_effect = OSError(f"cannot launch repak -a {key} list")

        report = run_plan(self.plan)

        self.assertEqual(run.call_count, 1)
        self.assertEqual(report["status"], "failed")
        self.assertNotIn(key, report["stages"][0]["stderr"])

    def test_rejects_invalid_stage_range(self) -> None:
        with self.assertRaises(ValueError):
            run_plan(self.plan, start_at="build", stop_after="index")
        with self.assertRaises(ValueError):
            run_plan(self.plan, start_at="unknown")

    @patch("dfm_cover_dump.pipeline.subprocess.run")
    def test_rejects_key_material_in_argv_without_launching(self, run) -> None:
        plan = {
            "schema_version": 1,
            "stages": [
                {"name": "index", "argv": ["repak", "-a", "plain-secret", "list"]},
                {"name": "extract", "argv": ["python", "extract.py"]},
                {"name": "build", "argv": ["python", "build.py"]},
            ],
        }
        with self.assertRaisesRegex(ValueError, "forbidden key material"):
            run_plan(plan, dry_run=True, stop_after="index")
        run.assert_not_called()

        forbidden_arguments = [
            "-a=secret",
            "--aes-key",
            "--aes-key=secret",
            "x" + ("aB" * 32) + "y",
        ]
        for forbidden in forbidden_arguments:
            with self.subTest(argument=forbidden):
                plan["stages"][0]["argv"] = ["repak", forbidden]
                with self.assertRaisesRegex(ValueError, "forbidden key material"):
                    run_plan(plan, dry_run=True)
        run.assert_not_called()

    @patch("dfm_cover_dump.pipeline.subprocess.run")
    def test_logs_are_redacted_then_bounded_to_64_kib(self, run) -> None:
        key = "01" * 32
        oversized_stdout = f"secret={key}\n" + ("界" * MAX_LOG_BYTES)
        oversized_stderr = "g" * (MAX_LOG_BYTES + 100)
        run.return_value = subprocess.CompletedProcess(
            [], 0, oversized_stdout, oversized_stderr
        )

        report = run_plan(self.plan, stop_after="index")
        stage = report["stages"][0]

        self.assertNotIn(key, stage["stdout"])
        self.assertLessEqual(len(stage["stdout"].encode("utf-8")), MAX_LOG_BYTES)
        self.assertLessEqual(len(stage["stderr"].encode("utf-8")), MAX_LOG_BYTES)
        self.assertTrue(stage["stdout_truncated"])
        self.assertTrue(stage["stderr_truncated"])

    @patch("dfm_cover_dump.pipeline.subprocess.run")
    def test_changed_tool_fingerprint_fails_closed(self, run) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            tool = Path(temporary_dir) / "tool.py"
            tool.write_bytes(b"first")
            plan = build_plan("pak", "work", "out", tool, tool, tool, tool)
            tool.write_bytes(b"changed")

            with self.assertRaisesRegex(ValueError, "fingerprint changed"):
                run_plan(plan)

        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
