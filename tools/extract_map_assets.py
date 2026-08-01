"""Extract cooked Delta Force map packages from an indexed PAK set.

The index manifest is intentionally key-free.  When an encrypted PAK is
selected, its footer GUID is resolved through the caller-supplied local
keyring and the key is sent to the bundled repak over stdin.  Key material is
never copied into this tool's report or console output.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    # Keep ``python tools/extract_map_assets.py`` usable from a fresh checkout
    # without requiring an editable install first.
    sys.path.insert(0, str(SRC_ROOT))

from dfm_cover_dump.keyring import load_keyring


DEFAULT_REPAK = REPO_ROOT / "vendor" / "repak" / "target" / "release" / (
    "repak.exe" if os.name == "nt" else "repak"
)
DEFAULT_INCLUDES = ("DeltaForce/Content/Maps/",)
MAP_ASSET_PREFIX = "DeltaForce/Content/Maps/"
REPORT_NAME = "map_unpack_manifest.json"
REDACTED = "<redacted>"
MAX_LOG_BYTES = 64 * 1024
_HEX_SECRET_RE = re.compile(r"(?i)[0-9a-f]{64,}")
_GUID_RE = re.compile(r"(?i)[0-9a-f]{32}")


class ExtractionError(RuntimeError):
    """A safe, user-facing extraction failure."""


def natural_key(text: str) -> tuple[object, ...]:
    """Return a stable key that orders embedded decimal numbers naturally."""

    return tuple(
        int(part) if part.isdigit() else part.casefold()
        for part in re.split(r"(\d+)", text)
    )


def mount_rank(relative_path: str) -> tuple[object, ...]:
    """Model the game's known low-to-high priority PAK mount order.

    Extraction uses repak's force-overwrite option, so later entries win:
    normal Puffer, cached Puffer, version-sorted Dolphin, then other families.
    """

    normalized = relative_path.replace("/", "\\")
    folded = normalized.casefold()
    if folded.startswith("puffer\\"):
        cached = "\\cached\\" in folded
        return (1 if cached else 0, *natural_key(normalized))
    if folded.startswith("dolphin\\"):
        version_match = re.search(r"(?i)Dolphin\\([^\\]+)", normalized)
        version = natural_key(version_match.group(1)) if version_match else ()
        return (2, *version, *natural_key(normalized))
    return (3, *natural_key(normalized))


def long_path(path: Path) -> str:
    """Return an absolute path that bypasses the legacy Win32 MAX_PATH limit."""

    absolute = os.path.abspath(os.fspath(path))
    if os.name != "nt" or absolute.startswith("\\\\?\\"):
        return absolute
    if absolute.startswith("\\\\"):
        return "\\\\?\\UNC\\" + absolute[2:]
    return "\\\\?\\" + absolute


def output_stats(root: Path) -> tuple[int, int]:
    """Return recursive file count and byte size for an extracted tree."""

    file_count = 0
    total_bytes = 0
    for directory, _subdirectories, filenames in os.walk(long_path(root)):
        for filename in filenames:
            file_count += 1
            total_bytes += os.stat(os.path.join(directory, filename)).st_size
    return file_count, total_bytes


def _canonical_relative(value: str) -> str:
    """Canonicalise a manifest path for matching without making it absolute."""

    normalized = value.replace("\\", "/")
    pure = PurePosixPath(normalized)
    if (
        not normalized
        or pure.is_absolute()
        or pure.drive
        or any(part in ("", ".", "..") for part in pure.parts)
        or re.match(r"^[A-Za-z]:", normalized)
    ):
        raise ExtractionError("manifest contains an unsafe relative_path")
    return pure.as_posix()


def _resolve_pak(pak_root: Path, relative_path: str) -> Path:
    """Resolve a manifest entry exclusively below the current ``--pak-root``."""

    canonical = _canonical_relative(relative_path)
    root = pak_root.resolve()
    candidate = (root / Path(*PurePosixPath(canonical).parts)).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ExtractionError("manifest relative_path escapes --pak-root") from exc
    return candidate


def _contains_path(container: Path, candidate: Path) -> bool:
    """Return whether *container* is equal to or an ancestor of *candidate*."""

    try:
        candidate.relative_to(container)
    except ValueError:
        return False
    return True


def _paths_overlap(first: Path, second: Path) -> bool:
    return _contains_path(first, second) or _contains_path(second, first)


def _load_manifest(path: Path) -> list[dict[str, Any]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ExtractionError("cannot read a valid pak_manifest.json") from exc
    if not isinstance(value, list):
        raise ExtractionError("pak_manifest.json must contain a JSON array")

    manifest: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_item in value:
        if not isinstance(raw_item, dict):
            raise ExtractionError("every pak manifest entry must be an object")
        if any(str(field).casefold() == "aes_key" for field in raw_item):
            raise ExtractionError("pak_manifest.json must not contain AES keys")

        relative = raw_item.get("relative_path")
        guid_raw = raw_item.get("guid_raw")
        if not isinstance(relative, str):
            raise ExtractionError("manifest entry has no relative_path")
        canonical = _canonical_relative(relative)
        match_key = canonical.casefold()
        if match_key in seen:
            raise ExtractionError("pak_manifest.json contains duplicate relative_path values")
        seen.add(match_key)
        for field in ("supported", "listed"):
            if not isinstance(raw_item.get(field), bool):
                raise ExtractionError(f"manifest entry has no boolean {field}")
        encrypted_index = raw_item.get("encrypted_index")
        if encrypted_index is not None and not isinstance(encrypted_index, bool):
            raise ExtractionError("manifest entry has an invalid encrypted_index")
        if guid_raw is not None and (
            not isinstance(guid_raw, str) or _GUID_RE.fullmatch(guid_raw) is None
        ):
            raise ExtractionError("manifest entry has an invalid guid_raw")
        if raw_item["supported"] is True or raw_item["listed"] is True:
            if not isinstance(guid_raw, str) or not isinstance(encrypted_index, bool):
                raise ExtractionError(
                    "a supported manifest entry lacks footer encryption metadata"
                )

        # Deliberately do not consume the optional legacy ``path`` field.  It
        # may refer to the indexer's machine; current PAK paths are always
        # reconstructed from --pak-root and relative_path.
        manifest.append(
            {
                "relative_path": canonical,
                "guid_raw": guid_raw.upper() if isinstance(guid_raw, str) else None,
                "encrypted_index": encrypted_index,
                "supported": raw_item["supported"],
                "listed": raw_item["listed"],
            }
        )
    return manifest


def _map_pak_paths(path: Path) -> set[str]:
    try:
        source = path.open("r", encoding="utf-8", newline="")
    except OSError as exc:
        raise ExtractionError("cannot read pak_contents.tsv") from exc
    with source:
        reader = csv.DictReader(source, delimiter="\t")
        required = {"pak_relative", "asset_path"}
        if reader.fieldnames is None or not required.issubset(reader.fieldnames):
            raise ExtractionError(
                "pak_contents.tsv must contain pak_relative and asset_path columns"
            )
        selected: set[str] = set()
        try:
            for row in reader:
                asset_path = (row.get("asset_path") or "").replace("\\", "/")
                if asset_path.casefold().startswith(MAP_ASSET_PREFIX.casefold()):
                    relative = row.get("pak_relative") or ""
                    selected.add(_canonical_relative(relative).casefold())
        except csv.Error as exc:
            raise ExtractionError("cannot parse pak_contents.tsv") from exc
    return selected


def select_map_paks(
    manifest: Sequence[Mapping[str, Any]], map_paks: set[str]
) -> list[dict[str, Any]]:
    """Select map-bearing PAKs and order them for deterministic overwrite."""

    by_relative = {
        str(item["relative_path"]).casefold(): dict(item) for item in manifest
    }
    unknown = map_paks.difference(by_relative)
    if unknown:
        raise ExtractionError("pak_contents.tsv references a PAK absent from manifest")

    selected: list[dict[str, Any]] = []
    for relative_key in map_paks:
        item = by_relative[relative_key]
        if item.get("supported") is not True or item.get("listed") is not True:
            raise ExtractionError("a selected map PAK was not successfully indexed")
        selected.append(item)
    selected.sort(key=lambda item: mount_rank(str(item["relative_path"])))
    if not selected:
        raise ExtractionError("no map PAKs were found in pak_contents.tsv")
    return selected


def _output_is_nonempty(path: Path) -> bool:
    return path.is_dir() and next(path.iterdir(), None) is not None


def _check_output(path: Path, *, overwrite: bool) -> None:
    if path.exists() and not path.is_dir():
        raise ExtractionError("--output exists and is not a directory")
    if _output_is_nonempty(path) and not overwrite:
        raise ExtractionError(
            "--output is not empty; use --overwrite for an intentional replacement"
        )


def _safe_load_keyring(path: Path | None) -> Mapping[str, str]:
    if path is None:
        return {}
    try:
        return load_keyring(path)
    except (OSError, TypeError, ValueError) as exc:
        # Do not interpolate the loader's message: malformed keyring errors
        # must never accidentally echo a secret value.
        raise ExtractionError(
            f"cannot load --keyring ({type(exc).__name__})"
        ) from exc


def _redact(text: object, secrets: Iterable[str] = ()) -> str:
    value = "" if text is None else str(text)
    for secret in secrets:
        if secret:
            value = re.sub(re.escape(secret), REDACTED, value, flags=re.IGNORECASE)
    value = _HEX_SECRET_RE.sub(REDACTED, value)
    encoded = value.encode("utf-8")
    if len(encoded) <= MAX_LOG_BYTES:
        return value
    return encoded[:MAX_LOG_BYTES].decode("utf-8", errors="ignore")


def _atomic_write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def _publish_staging(staging: Path, output: Path) -> None:
    """Publish a complete tree and restore the prior output if rename fails."""

    backup: Path | None = None
    if output.exists():
        backup = Path(
            tempfile.mkdtemp(prefix=f".{output.name}.backup-", dir=output.parent)
        )
        backup.rmdir()
        os.replace(output, backup)
    try:
        os.replace(staging, output)
    except BaseException:
        if backup is not None and backup.exists() and not output.exists():
            os.replace(backup, output)
        raise
    if backup is not None:
        shutil.rmtree(backup)


def extract_map_assets(
    *,
    pak_root: Path,
    work_dir: Path,
    output: Path,
    repak: Path,
    keyring_path: Path | None,
    includes: Sequence[str],
    overwrite: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run extraction and return the public summary and key-free report rows."""

    if output.is_symlink():
        raise ExtractionError("--output must not be a symbolic link")
    pak_root = pak_root.resolve()
    work_dir = work_dir.resolve()
    output = output.resolve()
    repak = repak.resolve()
    repository_root = REPO_ROOT.resolve()
    if output == output.parent:
        raise ExtractionError("refusing filesystem-root --output")
    if _paths_overlap(output, pak_root):
        raise ExtractionError("--output must not overlap --pak-root")
    if _contains_path(output, work_dir):
        raise ExtractionError("--output must not contain --work-dir")
    if _contains_path(output, repak):
        raise ExtractionError("--output must not contain the repak executable")
    if _contains_path(output, repository_root):
        raise ExtractionError("--output must not contain the source checkout")
    if _contains_path(output, Path(sys.executable).resolve()):
        raise ExtractionError("--output must not contain the Python executable")
    if keyring_path is not None and _contains_path(output, keyring_path.resolve()):
        raise ExtractionError("--output must not contain --keyring")
    _check_output(output, overwrite=overwrite)
    if not pak_root.is_dir():
        raise ExtractionError("--pak-root is not a directory")
    if not repak.is_file():
        raise ExtractionError("--repak is not a file; build the bundled repak first")
    if not includes or any(not isinstance(prefix, str) or not prefix for prefix in includes):
        raise ExtractionError("at least one non-empty --include prefix is required")

    manifest = _load_manifest(work_dir / "pak_manifest.json")
    map_paks = _map_pak_paths(work_dir / "pak_contents.tsv")
    selected = select_map_paks(manifest, map_paks)
    keyring = _safe_load_keyring(keyring_path)

    prepared: list[tuple[dict[str, Any], Path, str | None]] = []
    for item in selected:
        pak_path = _resolve_pak(pak_root, str(item["relative_path"]))
        if not pak_path.is_file():
            raise ExtractionError("a selected PAK does not exist below --pak-root")
        key: str | None = None
        if item["encrypted_index"]:
            key = keyring.get(str(item["guid_raw"]).upper())
            if key is None:
                raise ExtractionError(
                    "an encrypted map PAK has no matching key in --keyring"
                )
        prepared.append((item, pak_path, key))

    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{output.name}.staging-", dir=output.parent)
    )
    results: list[dict[str, Any]] = []
    failures = 0
    try:
        total = len(prepared)
        for index, (item, pak_path, key) in enumerate(prepared, 1):
            relative = str(item["relative_path"])
            command = [str(repak)]
            stdin_text: str | None = None
            if key is not None:
                command.append("--aes-key-stdin")
                stdin_text = key + "\n"
            command.extend(["unpack", "-o", long_path(staging), "-q", "-f"])
            for prefix in includes:
                command.extend(["-i", prefix])
            command.append(long_path(pak_path))

            print(f"[{index:02d}/{total:02d}] {relative}", flush=True)
            try:
                completed = subprocess.run(
                    command,
                    input=stdin_text,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                returncode: int | None = int(completed.returncode)
                stdout = _redact(completed.stdout, (key,) if key else ())
                stderr = _redact(completed.stderr, (key,) if key else ())
            except OSError as exc:
                returncode = None
                stdout = ""
                stderr = _redact(f"{type(exc).__name__}: {exc}", (key,) if key else ())

            result: dict[str, Any] = {
                "relative_path": relative,
                "returncode": returncode,
            }
            if stdout.strip():
                result["stdout"] = stdout.strip()
            if stderr.strip():
                result["stderr"] = stderr.strip()
            results.append(result)
            if returncode != 0:
                failures += 1
                detail = stderr.strip() or stdout.strip()
                suffix = f": {detail}" if detail else ""
                print(f"  FAILED exit={returncode}{suffix}", flush=True)

        if failures == 0:
            _publish_staging(staging, output)
            file_count, total_bytes = output_stats(output)
        else:
            file_count, total_bytes = (0, 0)

        report_path = work_dir / REPORT_NAME
        _atomic_write_json(report_path, results)
        summary: dict[str, Any] = {
            "pak_count": len(prepared),
            "failures": failures,
            "published": failures == 0,
            "output": str(output),
            "file_count": file_count,
            "bytes": total_bytes,
            "report": str(report_path),
        }
        return summary, results
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Unpack cooked Delta Force map assets from a key-free PAK index."
    )
    parser.add_argument("--pak-root", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repak", type=Path, default=DEFAULT_REPAK)
    parser.add_argument(
        "--keyring",
        type=Path,
        help="local keyring; required only when a selected PAK is encrypted",
    )
    parser.add_argument(
        "--include",
        action="append",
        default=None,
        help=(
            "repak include prefix; repeat as needed (explicit values replace the "
            f"default {MAP_ASSET_PREFIX!r})"
        ),
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="replace an existing non-empty output only after extraction succeeds",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    includes = tuple(args.include) if args.include is not None else DEFAULT_INCLUDES
    try:
        summary, _results = extract_map_assets(
            pak_root=args.pak_root,
            work_dir=args.work_dir,
            output=args.output,
            repak=args.repak,
            keyring_path=args.keyring,
            includes=includes,
            overwrite=bool(args.overwrite),
        )
    except ExtractionError as exc:
        print(f"error: {exc}", file=sys.stderr, flush=True)
        return 2
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    return 0 if summary["failures"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
