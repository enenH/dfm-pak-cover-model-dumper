"""Command-line interface for the DFM PAK cover-model pipeline."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

from . import __version__


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _json_default(value: object) -> object:
    if isinstance(value, Path):
        return str(value)
    raise TypeError(f"{type(value).__name__} is not JSON serializable")


def _write_json(payload: Any, destination: Path | None) -> None:
    """Write stable UTF-8 JSON to stdout or atomically to a file."""

    if destination is None or str(destination) == "-":
        json.dump(
            payload,
            sys.stdout,
            default=_json_default,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
        return

    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=destination.parent,
        prefix=f".{destination.name}.",
        suffix=".tmp",
        text=True,
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(
                payload,
                stream,
                default=_json_default,
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, destination)
    except BaseException:
        temporary_path.unlink(missing_ok=True)
        raise


def _read_plan(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as stream:
            plan = json.load(stream)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"invalid plan JSON in {path}: line {error.lineno}, column {error.colno}"
        ) from error

    if not isinstance(plan, dict):
        raise ValueError(f"plan JSON in {path} must contain an object")
    return plan


def _scan(args: argparse.Namespace) -> int:
    from .discovery import scan_paks

    inventory = scan_paks(args.pak_root, include_sha256=args.sha256)
    _write_json(inventory, args.json)
    return 0


def _plan(args: argparse.Namespace) -> int:
    from .pipeline import build_plan
    from .toolchain import bundled_toolchain, repository_root

    bundled = bundled_toolchain()
    keyring = args.keyring
    if keyring is None:
        local_keyring = repository_root() / "config" / "keyring.local.json"
        if local_keyring.is_file():
            keyring = local_keyring

    plan = build_plan(
        pak_root=args.pak_root,
        work_dir=args.work_dir,
        output_dir=args.output_dir,
        repak=args.repak or bundled["repak"],
        indexer=args.indexer or bundled["indexer"],
        extractor=args.extractor or bundled["extractor"],
        generator=args.generator or bundled["generator"],
        keyring=keyring,
        maps=list(args.maps),
        forrest_input=args.forrest_input,
        secret_service_input=args.secret_service_input,
        jobs=args.jobs,
        audit=args.audit,
        overwrite=args.overwrite,
    )
    _write_json(plan, args.json)
    return 0


def _doctor(args: argparse.Namespace) -> int:
    from .toolchain import inspect_toolchain

    report = inspect_toolchain()
    _write_json(report, args.json)
    return 0 if report.get("ok") is True else 1


def _run(args: argparse.Namespace) -> int:
    from .pipeline import run_plan

    plan = _read_plan(args.plan_json)
    report = run_plan(
        plan,
        dry_run=args.dry_run,
        start_at=args.start_at,
        stop_after=args.stop_after,
    )
    _write_json(report, args.json)
    return 1 if report.get("status") == "failed" else 0


def _verify(args: argparse.Namespace) -> int:
    from .dfcol import inspect_dfcol, verify_output_dir

    if args.path.is_file():
        report = inspect_dfcol(args.path)
    elif args.path.is_dir():
        report = verify_output_dir(args.path)
    else:
        raise ValueError(f"verification path does not exist: {args.path}")

    _write_json(report, args.json)
    return 0 if report.get("ok") is True else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dfm-cover-dump",
        description=(
            "Discover Delta Force PAKs and build a reproducible cover-model "
            "extraction plan."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="inventory PAK files without extracting them",
        description="Scan a PAK root and emit a deterministic JSON inventory.",
    )
    scan_parser.add_argument("pak_root", type=Path, help="root directory containing PAK files")
    scan_parser.add_argument(
        "--sha256",
        action="store_true",
        help="include a SHA-256 digest for every discovered PAK (slower)",
    )
    scan_parser.add_argument(
        "--json",
        type=Path,
        metavar="FILE",
        help="write inventory JSON to FILE; defaults to stdout (use - for stdout)",
    )
    scan_parser.set_defaults(handler=_scan)

    plan_parser = subparsers.add_parser(
        "plan",
        help="create a reviewable extraction plan",
        description=(
            "Create a JSON plan using the repository-bundled toolchain by default. "
            "The plan may contain a local keyring path, but never key values."
        ),
    )
    plan_parser.add_argument("--pak-root", required=True, type=Path, help="PAK input root")
    plan_parser.add_argument(
        "--work-dir",
        required=True,
        type=Path,
        help="workspace for indexes and extracted intermediate files",
    )
    plan_parser.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="destination for generated cover-model artifacts",
    )
    plan_parser.add_argument(
        "--repak",
        default=None,
        metavar="COMMAND",
        help="repak executable; defaults to the repository-bundled build",
    )
    plan_parser.add_argument(
        "--indexer",
        default=None,
        metavar="SCRIPT",
        help="PAK indexing script; defaults to the bundled script",
    )
    plan_parser.add_argument(
        "--extractor",
        default=None,
        metavar="SCRIPT",
        help="asset extraction script; defaults to the bundled script",
    )
    plan_parser.add_argument(
        "--generator",
        default=None,
        metavar="SCRIPT",
        help="cover-model generator; defaults to the bundled script",
    )
    plan_parser.add_argument(
        "--keyring",
        type=Path,
        metavar="FILE",
        help=(
            "current-build local keyring file; defaults to Git-ignored "
            "config/keyring.local.json when that file exists"
        ),
    )
    plan_parser.add_argument(
        "--map",
        dest="maps",
        action="append",
        default=[],
        metavar="NAME",
        help="limit the plan to NAME; repeat to select multiple maps",
    )
    plan_parser.add_argument(
        "--forrest-input",
        type=Path,
        metavar="DIR",
        help="authoritative mobile-cooked MapsCooked input for Forrest",
    )
    plan_parser.add_argument(
        "--secret-service-input",
        type=Path,
        metavar="DIR",
        help="authoritative mobile-cooked MapsCooked input for SecretService",
    )
    plan_parser.add_argument(
        "--jobs",
        type=_positive_int,
        default=8,
        metavar="N",
        help="maximum concurrent jobs (default: 8)",
    )
    plan_parser.add_argument(
        "--audit",
        action="store_true",
        help=(
            "pass --audit to the generator to validate source selection "
            "without writing DFCOL"
        ),
    )
    plan_parser.add_argument(
        "--overwrite",
        action="store_true",
        help=(
            "allow extraction and generation to atomically replace their "
            "existing output trees"
        ),
    )
    plan_parser.add_argument(
        "--json",
        required=True,
        type=Path,
        metavar="FILE",
        help="write the plan to FILE (use - for stdout)",
    )
    plan_parser.set_defaults(handler=_plan)

    run_parser = subparsers.add_parser(
        "run",
        help="execute a reviewed JSON plan",
        description="Execute all or a bounded range of stages from a plan JSON file.",
    )
    run_parser.add_argument("plan_json", type=Path, help="plan JSON created by the plan command")
    run_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="validate and report commands without executing them",
    )
    run_parser.add_argument(
        "--start-at",
        choices=("index", "extract", "build"),
        metavar="STAGE",
        help="begin at index, extract, or build instead of the first stage",
    )
    run_parser.add_argument(
        "--stop-after",
        choices=("index", "extract", "build"),
        metavar="STAGE",
        help="stop after index, extract, or build instead of the final stage",
    )
    run_parser.add_argument(
        "--json",
        type=Path,
        metavar="FILE",
        help="write the run report to FILE; defaults to stdout (use - for stdout)",
    )
    run_parser.set_defaults(handler=_run)

    verify_parser = subparsers.add_parser(
        "verify",
        help="check DFCOL structure and integrity",
        description=(
            "Inspect one DFCOL file or verify a DFCOL output directory. This "
            "checks structure and integrity only; it does not replace the real "
            "loader/BVH/linecast self-test."
        ),
    )
    verify_parser.add_argument(
        "path",
        type=Path,
        metavar="PATH",
        help="DFCOL file or output directory to verify",
    )
    verify_parser.add_argument(
        "--json",
        type=Path,
        metavar="FILE",
        help="write the verification report to FILE; defaults to stdout (use - for stdout)",
    )
    verify_parser.set_defaults(handler=_verify)

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="check the repository-bundled toolchain",
        description=(
            "Check that the bundled patched repak build and all bundled Python "
            "tools are present."
        ),
    )
    doctor_parser.add_argument(
        "--json",
        type=Path,
        metavar="FILE",
        help="write the toolchain report to FILE; defaults to stdout (use - for stdout)",
    )
    doctor_parser.set_defaults(handler=_doctor)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (OSError, TypeError, ValueError) as error:
        parser.error(str(error))
    except KeyboardInterrupt:
        return 130


__all__ = ["build_parser", "main"]
