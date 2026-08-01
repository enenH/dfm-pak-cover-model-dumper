"""Build and execute the three-stage DFM cover-model pipeline.

The plan contains tool locations, ordinary pipeline arguments, and optionally
the path of a protected local keyring.  PAK decryption key *values* are loaded
only inside the indexing/extraction processes and must never be added to a
plan or command line.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


PLAN_SCHEMA_VERSION = 1
STAGE_NAMES = ("index", "extract", "build")
REDACTED = "<redacted>"
MAX_LOG_BYTES = 64 * 1024

_HEX_SECRET_RE = re.compile(r"(?i)[0-9a-f]{64,}")
_A_ARGUMENT_RE = re.compile(
    r"(?P<prefix>(?<!\S)-a(?:[^\S\r\n]+|=))"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;\]\)]+)"
)


def redact_text(text: object) -> str:
    """Return *text* with likely PAK secrets removed.

    AES-256 keys are scrubbed wherever a run of at least 64 hexadecimal
    characters occurs.  The value following repak's ``-a`` option is also
    scrubbed, even when it is not hexadecimal (which makes synthetic logs and
    future key formats safe as well).
    """

    if text is None:
        return ""
    if isinstance(text, bytes):
        value = text.decode(errors="replace")
    else:
        value = str(text)

    value = _HEX_SECRET_RE.sub(REDACTED, value)
    return _A_ARGUMENT_RE.sub(
        lambda match: f"{match.group('prefix')}{REDACTED}", value
    )


def _bounded_redacted_log(text: object) -> tuple[str, bool]:
    redacted = redact_text(text)
    encoded = redacted.encode("utf-8")
    if len(encoded) <= MAX_LOG_BYTES:
        return redacted, False
    # Dropping an incomplete final code point keeps the report valid UTF-8 and
    # guarantees that the retained value itself never exceeds the byte limit.
    return encoded[:MAX_LOG_BYTES].decode("utf-8", errors="ignore"), True


def _path_text(value: os.PathLike[str] | str, *, name: str) -> str:
    try:
        result = os.fspath(value)
    except TypeError as exc:
        raise TypeError(f"{name} must be a path-like string") from exc
    if isinstance(result, bytes):
        raise TypeError(f"{name} must not be a bytes path")
    if not result:
        raise ValueError(f"{name} must not be empty")
    return result


def _normalise_maps(maps: Iterable[object] | object | None) -> list[str]:
    if maps is None:
        return []
    if isinstance(maps, (str, os.PathLike)):
        values: Iterable[object] = (maps,)
    else:
        try:
            values = iter(maps)  # type: ignore[arg-type]
        except TypeError as exc:
            raise TypeError("maps must be an iterable of map names") from exc

    result: list[str] = []
    for item in values:
        name = str(item)
        if not name:
            raise ValueError("map names must not be empty")
        result.append(name)
    return result


def _resolved_tool_path(requested: str) -> Path | None:
    direct = Path(requested)
    if direct.is_file():
        return direct.resolve()
    located = shutil.which(requested)
    if located is None:
        return None
    candidate = Path(located)
    return candidate.resolve() if candidate.is_file() else None


def _contains_path(container: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(container)
    except ValueError:
        return False
    return True


def _paths_overlap(first: Path, second: Path) -> bool:
    return _contains_path(first, second) or _contains_path(second, first)


def _fingerprint_file(path: Path) -> dict[str, Any]:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        after = os.fstat(stream.fileno())
    if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
        raise OSError(f"tool changed while it was being fingerprinted: {path}")
    return {
        "path": str(path),
        "size": after.st_size,
        "sha256": digest.hexdigest(),
    }


def _tool_record(requested: str) -> dict[str, Any]:
    """Fingerprint an explicit tool only; never inspect workspace data files."""

    resolved = _resolved_tool_path(requested)
    if resolved is None:
        return {"requested": requested, "status": "unresolved"}
    try:
        fingerprint = _fingerprint_file(resolved)
    except OSError:
        # Plans remain useful on machines where a named tool is installed but
        # cannot currently be read.  Such a tool has no fingerprint to verify.
        return {"requested": requested, "status": "unresolved"}
    return {
        "requested": requested,
        "status": "fingerprinted",
        **fingerprint,
    }


def build_plan(
    pak_root: os.PathLike[str] | str,
    work_dir: os.PathLike[str] | str,
    output_dir: os.PathLike[str] | str,
    repak: os.PathLike[str] | str,
    indexer: os.PathLike[str] | str,
    extractor: os.PathLike[str] | str,
    generator: os.PathLike[str] | str,
    keyring: os.PathLike[str] | str | None = None,
    maps: Iterable[object] | object | None = None,
    forrest_input: os.PathLike[str] | str | None = None,
    secret_service_input: os.PathLike[str] | str | None = None,
    jobs: int = 8,
    audit: bool = False,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Create a JSON-serialisable index/extract/build execution plan."""

    if isinstance(jobs, bool) or not isinstance(jobs, int) or jobs < 1:
        raise ValueError("jobs must be a positive integer")

    pak_root_text = _path_text(pak_root, name="pak_root")
    work_dir_text = _path_text(work_dir, name="work_dir")
    output_dir_text = _path_text(output_dir, name="output_dir")
    repak_text = _path_text(repak, name="repak")
    indexer_text = _path_text(indexer, name="indexer")
    extractor_text = _path_text(extractor, name="extractor")
    generator_text = _path_text(generator, name="generator")
    extracted_dir = str(Path(work_dir_text) / "MapsCooked")

    protected_roots = {
        "pak_root": Path(pak_root_text).resolve(),
        "work_dir": Path(work_dir_text).resolve(),
        "output_dir": Path(output_dir_text).resolve(),
    }
    protected_items = list(protected_roots.items())
    for index, (first_name, first_path) in enumerate(protected_items):
        for second_name, second_path in protected_items[index + 1 :]:
            if _paths_overlap(first_path, second_path):
                raise ValueError(
                    f"{first_name} and {second_name} must not overlap"
                )

    output_path = protected_roots["output_dir"]
    extracted_path = (protected_roots["work_dir"] / "MapsCooked").resolve()
    for optional_name, optional_value in (
        ("keyring", keyring),
        ("forrest_input", forrest_input),
        ("secret_service_input", secret_service_input),
    ):
        if optional_value is None:
            continue
        optional_path = Path(
            _path_text(optional_value, name=optional_name)
        ).resolve()
        if _paths_overlap(output_path, optional_path):
            raise ValueError(f"output_dir must not overlap {optional_name}")
        if optional_name == "keyring" and _paths_overlap(
            extracted_path, optional_path
        ):
            raise ValueError("extracted output must not overlap keyring")

    for tool_name, tool_text in (
        ("repak", repak_text),
        ("indexer", indexer_text),
        ("extractor", extractor_text),
        ("generator", generator_text),
    ):
        resolved_tool = _resolved_tool_path(tool_text)
        if resolved_tool is not None and _contains_path(output_path, resolved_tool):
            raise ValueError(f"output_dir must not contain the {tool_name} tool")

    index_argv = [
        sys.executable,
        indexer_text,
        "--pak-root",
        pak_root_text,
        "--output-dir",
        work_dir_text,
        "--repak",
        repak_text,
        "--jobs",
        str(jobs),
    ]
    extract_argv = [
        sys.executable,
        extractor_text,
        "--pak-root",
        pak_root_text,
        "--work-dir",
        work_dir_text,
        "--output",
        extracted_dir,
        "--repak",
        repak_text,
    ]
    build_argv = [
        sys.executable,
        generator_text,
        "--input",
        extracted_dir,
        "--output",
        output_dir_text,
    ]

    if keyring is not None:
        keyring_text = _path_text(keyring, name="keyring")
        index_argv.extend(["--keyring", keyring_text])
        extract_argv.extend(["--keyring", keyring_text])
    if overwrite:
        extract_argv.append("--overwrite")
        build_argv.append("--overwrite")

    # Keep all three generator inputs explicit in the reviewed plan. They use
    # this plan's extracted tree unless the caller deliberately supplies a
    # separate authoritative cooked root.
    build_argv.extend(
        [
            "--forrest-input",
            (
                _path_text(forrest_input, name="forrest_input")
                if forrest_input is not None
                else extracted_dir
            ),
            "--secret-service-input",
            (
                _path_text(secret_service_input, name="secret_service_input")
                if secret_service_input is not None
                else extracted_dir
            ),
        ]
    )
    for map_name in _normalise_maps(maps):
        build_argv.extend(["--map", map_name])
    if audit:
        build_argv.append("--audit")

    plan_cwd = str(Path.cwd().resolve())

    return {
        "schema_version": PLAN_SCHEMA_VERSION,
        "tools": {
            "repak": _tool_record(repak_text),
            "indexer": _tool_record(indexer_text),
            "extractor": _tool_record(extractor_text),
            "generator": _tool_record(generator_text),
        },
        "stages": [
            {"name": "index", "argv": index_argv, "cwd": plan_cwd},
            {"name": "extract", "argv": extract_argv, "cwd": plan_cwd},
            {"name": "build", "argv": build_argv, "cwd": plan_cwd},
        ],
    }


def _validated_stages(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(plan, Mapping):
        raise TypeError("plan must be a mapping")
    if plan.get("schema_version") != PLAN_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported plan schema_version: {plan.get('schema_version')!r}"
        )

    stages_value = plan.get("stages")
    if not isinstance(stages_value, list):
        raise ValueError("plan stages must be a list")
    if len(stages_value) != len(STAGE_NAMES):
        raise ValueError("plan must contain exactly index, extract, and build stages")

    stages: list[dict[str, Any]] = []
    for expected_name, stage in zip(STAGE_NAMES, stages_value):
        if not isinstance(stage, Mapping) or stage.get("name") != expected_name:
            raise ValueError("plan stages must be ordered as index, extract, build")
        argv = stage.get("argv")
        if (
            not isinstance(argv, list)
            or not argv
            or any(not isinstance(arg, str) or not arg for arg in argv)
        ):
            raise ValueError(f"{expected_name} stage argv must be non-empty strings")
        for argument in argv:
            folded = argument.casefold()
            if (
                folded == "-a"
                or folded.startswith("-a=")
                or folded == "--aes-key"
                or folded.startswith("--aes-key=")
                or _HEX_SECRET_RE.search(argument) is not None
            ):
                # Never echo the rejected value: it may itself be the secret.
                raise ValueError(
                    f"{expected_name} stage argv contains forbidden key material"
                )

        clean_stage: dict[str, Any] = {"name": expected_name, "argv": list(argv)}
        if "cwd" in stage:
            cwd = stage["cwd"]
            if not isinstance(cwd, str) or not cwd:
                raise ValueError(f"{expected_name} stage cwd must be a non-empty string")
            clean_stage["cwd"] = cwd
        stages.append(clean_stage)
    return stages


def _verify_tool_fingerprints(plan: Mapping[str, Any]) -> None:
    tools = plan.get("tools")
    if tools is None:
        # Compatibility for hand-authored schema-v1 plans.  Plans produced by
        # build_plan always include this section.
        return
    if not isinstance(tools, Mapping):
        raise ValueError("plan tools must be an object")

    for name in ("repak", "indexer", "extractor", "generator"):
        record = tools.get(name)
        if not isinstance(record, Mapping):
            raise ValueError(f"plan is missing the {name} tool record")
        status = record.get("status")
        if status == "unresolved":
            continue
        if status != "fingerprinted":
            raise ValueError(f"invalid {name} tool fingerprint status: {status!r}")

        path = record.get("path")
        expected_size = record.get("size")
        expected_sha256 = record.get("sha256")
        if (
            not isinstance(path, str)
            or not path
            or isinstance(expected_size, bool)
            or not isinstance(expected_size, int)
            or expected_size < 0
            or not isinstance(expected_sha256, str)
            or re.fullmatch(r"(?i)[0-9a-f]{64}", expected_sha256) is None
        ):
            raise ValueError(f"invalid {name} tool fingerprint")

        try:
            actual = _fingerprint_file(Path(path))
        except OSError as exc:
            raise ValueError(f"cannot verify {name} tool fingerprint: {path}") from exc
        if actual["size"] != expected_size or actual["sha256"] != expected_sha256:
            raise ValueError(f"{name} tool fingerprint changed: {path}")


def _selected_stages(
    stages: Sequence[dict[str, Any]],
    start_at: str | None,
    stop_after: str | None,
) -> Sequence[dict[str, Any]]:
    names = [stage["name"] for stage in stages]
    if start_at is not None and start_at not in names:
        raise ValueError(f"unknown start_at stage: {start_at!r}")
    if stop_after is not None and stop_after not in names:
        raise ValueError(f"unknown stop_after stage: {stop_after!r}")

    first = names.index(start_at) if start_at is not None else 0
    last = names.index(stop_after) if stop_after is not None else len(stages) - 1
    if first > last:
        raise ValueError("start_at must not come after stop_after")
    return stages[first : last + 1]


def _redact_argv(argv: Sequence[str]) -> list[str]:
    result: list[str] = []
    redact_next = False
    for argument in argv:
        if redact_next:
            result.append(REDACTED)
            redact_next = False
            continue
        result.append(redact_text(argument))
        if argument == "-a":
            redact_next = True
    return result


def run_plan(
    plan: Mapping[str, Any],
    dry_run: bool = False,
    start_at: str | None = None,
    stop_after: str | None = None,
) -> dict[str, Any]:
    """Execute selected stages in order and return a redacted run report.

    A non-zero exit status or a process-launch error ends the run immediately.
    ``dry_run`` validates and selects the plan but launches no subprocesses.
    """

    stages = _validated_stages(plan)
    _verify_tool_fingerprints(plan)
    selected = _selected_stages(stages, start_at, stop_after)
    report: dict[str, Any] = {
        "schema_version": PLAN_SCHEMA_VERSION,
        "status": "dry-run" if dry_run else "succeeded",
        "dry_run": bool(dry_run),
        "start_at": start_at,
        "stop_after": stop_after,
        "stages": [],
    }

    for stage in selected:
        stage_report: dict[str, Any] = {
            "name": stage["name"],
            "argv": _redact_argv(stage["argv"]),
        }
        if "cwd" in stage:
            stage_report["cwd"] = stage["cwd"]
        if dry_run:
            stage_report["status"] = "dry-run"
            report["stages"].append(stage_report)
            continue

        run_kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "check": False,
        }
        if "cwd" in stage:
            run_kwargs["cwd"] = stage["cwd"]

        try:
            completed = subprocess.run(stage["argv"], **run_kwargs)
        except OSError as exc:
            stderr, stderr_truncated = _bounded_redacted_log(exc)
            stage_report.update(
                {
                    "status": "failed",
                    "returncode": None,
                    "stdout": "",
                    "stderr": stderr,
                    "stdout_truncated": False,
                    "stderr_truncated": stderr_truncated,
                }
            )
            report["stages"].append(stage_report)
            report["status"] = "failed"
            report["failed_stage"] = stage["name"]
            break

        returncode = int(completed.returncode)
        stdout, stdout_truncated = _bounded_redacted_log(completed.stdout)
        stderr, stderr_truncated = _bounded_redacted_log(completed.stderr)
        stage_report.update(
            {
                "status": "succeeded" if returncode == 0 else "failed",
                "returncode": returncode,
                "stdout": stdout,
                "stderr": stderr,
                "stdout_truncated": stdout_truncated,
                "stderr_truncated": stderr_truncated,
            }
        )
        report["stages"].append(stage_report)
        if returncode != 0:
            report["status"] = "failed"
            report["failed_stage"] = stage["name"]
            break

    return report


__all__ = [
    "PLAN_SCHEMA_VERSION",
    "MAX_LOG_BYTES",
    "STAGE_NAMES",
    "build_plan",
    "redact_text",
    "run_plan",
]
