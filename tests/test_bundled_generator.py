from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "tools" / "generate_mobile_dfcols.py"
MODULE_NAME = "_dfm_bundled_generate_mobile_dfcols"


def load_generator() -> ModuleType:
    cached = sys.modules.get(MODULE_NAME)
    if cached is not None:
        return cached

    spec = importlib.util.spec_from_file_location(MODULE_NAME, GENERATOR)
    if spec is None or spec.loader is None:
        raise AssertionError(f"cannot load bundled generator: {GENERATOR}")
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves postponed annotations through sys.modules while the
    # module is executing, so register the standalone script before exec.
    sys.modules[MODULE_NAME] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(MODULE_NAME, None)
        raise
    return module


class BundledGeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = GENERATOR.read_text(encoding="utf-8")
        cls.generator = load_generator()

    def test_complete_generator_is_bundled_and_importable(self) -> None:
        self.assertGreater(len(self.source.encode("utf-8")), 170_000)
        for required_name in (
            "UEPackage",
            "PhysXCollection",
            "MobileMapCook",
            "ForrestCook",
            "serialize_dfcol",
            "verify_dfcol_bytes",
            "build_output_set",
            "main",
        ):
            with self.subTest(name=required_name):
                self.assertTrue(hasattr(self.generator, required_name))

    def test_source_has_no_machine_absolute_default_paths(self) -> None:
        self.assertIsNone(
            re.search(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]", self.source)
        )
        for path in (
            self.generator.DEFAULT_INPUT,
            self.generator.DEFAULT_FORREST_INPUT,
            self.generator.DEFAULT_SECRET_SERVICE_INPUT,
            self.generator.DEFAULT_OUTPUT,
        ):
            with self.subTest(path=path):
                self.assertFalse(path.is_absolute())

    def test_help_succeeds_without_assets(self) -> None:
        result = subprocess.run(
            [sys.executable, str(GENERATOR), "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for option in (
            "--input",
            "--forrest-input",
            "--secret-service-input",
            "--output",
            "--overwrite",
            "--map",
            "--audit",
        ):
            with self.subTest(option=option):
                self.assertIn(option, result.stdout)

    def test_cli_accepts_all_seven_map_parameters(self) -> None:
        expected = {
            "AZ-5",
            "Brakkesh",
            "Dam_Iris",
            "SecretService",
            "SpaceCenter",
            "Tide",
            "Forrest",
        }
        declared = {spec.name for spec in self.generator.MAP_SPECS} | {"Forrest"}
        self.assertEqual(declared, expected)

        argv: list[str] = []
        for name in sorted(expected):
            argv.extend(("--map", name))
        arguments = self.generator.parse_arguments(argv)
        self.assertEqual(arguments.maps, sorted(expected))

    def test_specialized_inputs_follow_explicit_general_input(self) -> None:
        input_root = Path("revision-specific") / "MapsCooked"
        arguments = self.generator.parse_arguments(["--input", str(input_root)])
        self.assertEqual(arguments.input, input_root)
        self.assertEqual(arguments.forrest_input, input_root)
        self.assertEqual(arguments.secret_service_input, input_root)

    def test_nonempty_output_is_rejected_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            output.mkdir()
            (output / "old.dfcol").write_bytes(b"old")

            with self.assertRaisesRegex(
                self.generator.GenerationError, "not empty"
            ):
                self.generator.write_atomic(
                    output, {"new.dfcol": b"new"}
                )

            self.assertEqual((output / "old.dfcol").read_bytes(), b"old")
            self.assertEqual([path.name for path in output.iterdir()], ["old.dfcol"])

    def test_overwrite_replaces_complete_tree_without_stale_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            output = parent / "output"
            output.mkdir()
            (output / "old.dfcol").write_bytes(b"old")
            (output / "stale.json").write_bytes(b"stale")

            self.generator.write_atomic(
                output,
                {
                    "new.dfcol": b"new",
                    "dfcol_mobile_manifest.json": b"{}\n",
                },
                overwrite=True,
            )

            self.assertEqual(
                {path.name for path in output.iterdir()},
                {"new.dfcol", "dfcol_mobile_manifest.json"},
            )
            self.assertEqual((output / "new.dfcol").read_bytes(), b"new")
            self.assertEqual(
                [
                    path.name
                    for path in parent.iterdir()
                    if path.name.startswith(".output.")
                ],
                [],
            )

    def test_publish_failure_restores_previous_output_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            output = parent / "output"
            output.mkdir()
            (output / "old.dfcol").write_bytes(b"old")
            (output / "old.json").write_bytes(b"old manifest")
            real_replace = self.generator.os.replace
            replace_count = 0

            def fail_second_replace(source: str, destination: str) -> None:
                nonlocal replace_count
                replace_count += 1
                if replace_count == 2:
                    raise OSError("simulated publish failure")
                real_replace(source, destination)

            with mock.patch.object(
                self.generator.os,
                "replace",
                side_effect=fail_second_replace,
            ):
                with self.assertRaisesRegex(
                    self.generator.GenerationError,
                    "cannot publish output directory",
                ):
                    self.generator.write_atomic(
                        output,
                        {"new.dfcol": b"new"},
                        overwrite=True,
                    )

            self.assertEqual(
                {path.name for path in output.iterdir()},
                {"old.dfcol", "old.json"},
            )
            self.assertEqual((output / "old.dfcol").read_bytes(), b"old")
            self.assertFalse((output / "new.dfcol").exists())
            self.assertEqual(
                [
                    path.name
                    for path in parent.iterdir()
                    if path.name.startswith(".output.")
                ],
                [],
            )

    def test_output_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            output.write_bytes(b"not a directory")
            with self.assertRaisesRegex(
                self.generator.GenerationError, "not a directory"
            ):
                self.generator.write_atomic(
                    output, {"new.dfcol": b"new"}, overwrite=True
                )
            self.assertEqual(output.read_bytes(), b"not a directory")

    def test_output_must_not_overlap_any_input_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cooked = root / "cooked" / "MapsCooked"
            cooked.mkdir(parents=True)
            cases = {
                "same": cooked,
                "output-inside-input": cooked / "generated",
                "input-inside-output": root / "cooked",
            }
            for label, output in cases.items():
                with self.subTest(label=label):
                    with self.assertRaisesRegex(
                        self.generator.GenerationError, "must not overlap"
                    ):
                        self.generator.write_atomic(
                            output,
                            {"new.dfcol": b"new"},
                            overwrite=True,
                            input_roots=[cooked],
                        )
                    self.assertFalse(
                        any(
                            path.name.startswith(f".{output.name}.staging-")
                            for path in output.parent.glob(".*")
                        )
                    )

    def test_output_must_not_contain_checkout_or_python_executable(self) -> None:
        protected_outputs = {
            "checkout": ROOT,
            "checkout-ancestor": ROOT.parent,
            "python-directory": Path(sys.executable).resolve().parent,
        }
        for label, output in protected_outputs.items():
            with self.subTest(label=label):
                with self.assertRaisesRegex(
                    self.generator.GenerationError,
                    "must not contain",
                ):
                    self.generator.validate_output_separation(output, [])
        self.generator.validate_output_separation(ROOT / "output", [])


if __name__ == "__main__":
    unittest.main()
