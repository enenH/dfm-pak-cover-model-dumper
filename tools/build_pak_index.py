from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Mapping, Sequence


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from dfm_cover_dump.keyring import load_keyring


PAK_MAGIC = 0x5A6F12E1
PAK_VERSION_V11 = 11
FOOTER_SIZE_V11 = 221
FOOTER_SIZE_V11_WITHOUT_ENCRYPTION_FIELDS = 204
DEFAULT_REPAK = REPO_ROOT / "vendor" / "repak" / "target" / "release" / (
    "repak.exe" if os.name == "nt" else "repak"
)
MAX_ERROR_CHARS = 4096
_HEX_SECRET_RE = re.compile(r"(?i)[0-9a-f]{64,}")


class FooterError(ValueError):
    """The PAK footer cannot be interpreted without guessing."""


def _normalise_guid(value: object) -> str:
    guid = str(value).strip().strip("{}").replace("-", "")
    if guid.lower().startswith("0x"):
        guid = guid[2:]
    if not re.fullmatch(r"[0-9a-fA-F]{32}", guid):
        raise ValueError("credential map contains an invalid GUID")
    return guid.upper()


def _credentials(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    loaded: Mapping[str, str] = load_keyring(path)
    return {_normalise_guid(guid): str(secret) for guid, secret in loaded.items()}


def _redact_secret(text: str, secret: str | None) -> str:
    if secret:
        text = re.sub(re.escape(secret), "<redacted>", text, flags=re.IGNORECASE)
    return _HEX_SECRET_RE.sub("<redacted>", text)[:MAX_ERROR_CHARS]


def parse_footer(path: Path) -> dict[str, object]:
    """Parse a standard UE V11 footer, rejecting ambiguous shortened footers.

    Delta Force builds can contain a 204-byte V11 variant that omits the GUID
    and encrypted-index flag.  Those fields cannot be reconstructed safely, so
    this function never guesses them when the omission is observable.  Because
    the last 204 bytes overlap in both layouts, passing these checks identifies
    only a 221-byte *candidate*; successful parsing by bundled repak remains the
    final format check.
    """

    size = path.stat().st_size
    if size < FOOTER_SIZE_V11_WITHOUT_ENCRYPTION_FIELDS:
        raise FooterError(f"file is smaller than a V11 footer: {size}")

    read_size = min(size, FOOTER_SIZE_V11)
    with path.open("rb") as source:
        source.seek(-read_size, os.SEEK_END)
        tail = source.read(read_size)

    common = tail[-FOOTER_SIZE_V11_WITHOUT_ENCRYPTION_FIELDS:]
    magic, version = struct.unpack_from("<Ii", common, 0)
    if magic != PAK_MAGIC:
        raise FooterError(f"unexpected footer magic 0x{magic:08X}")
    if version != PAK_VERSION_V11:
        raise FooterError(f"unsupported PAK footer version {version}")

    index_offset, index_size = struct.unpack_from("<QQ", common, 8)
    index_end = index_offset + index_size
    if index_end < index_offset:
        raise FooterError("primary index range overflows")

    if size < FOOTER_SIZE_V11:
        raise FooterError(
            "204-byte V11 footer omits encryption metadata; refusing to guess"
        )

    encryption_fields = tail[:17]
    encrypted_flag = encryption_fields[16]
    if encrypted_flag not in (0, 1):
        raise FooterError(
            "ambiguous 204-byte V11 footer has no reliable encryption metadata"
        )

    footer_start = size - FOOTER_SIZE_V11
    if index_end > footer_start:
        raise FooterError(
            f"primary index {index_offset}+{index_size} overlaps the V11 footer"
        )

    return {
        "size": size,
        "guid_raw": encryption_fields[:16].hex().upper(),
        "encrypted_index": bool(encrypted_flag),
        "version": version,
        "index_offset": index_offset,
        "index_size": index_size,
        "index_sha1": common[24:44].hex().upper(),
        "footer_layout": "v11-221-candidate",
    }


def list_pak(
    repak: Path, pak_path: Path, secret: str | None
) -> tuple[list[str], str | None]:
    """Run the bundled repak without placing a credential in the argv."""

    command = [str(repak)]
    stdin = None
    if secret is not None:
        command.append("--aes-key-stdin")
        stdin = secret + "\n"
    command.extend(["list", str(pak_path)])

    try:
        result = subprocess.run(
            command,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        return [], _redact_secret(f"launch failed: {exc}", secret)

    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        detail = _redact_secret(detail, secret)
        return [], f"exit={result.returncode}: {detail}"

    if secret and (
        re.search(re.escape(secret), result.stdout, flags=re.IGNORECASE)
        or re.search(re.escape(secret), result.stderr, flags=re.IGNORECASE)
    ):
        return [], "repak output contained redacted credential material"

    paths = sorted(line for line in result.stdout.splitlines() if line)
    return paths, None


def _atomic_write_text(path: Path, contents: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as output:
            temporary_name = output.name
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_name, path)
        temporary_name = None
    finally:
        if temporary_name is not None:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass


def build_index(
    *,
    pak_root: Path,
    output_dir: Path,
    repak: Path = DEFAULT_REPAK,
    keyring_path: Path | None = None,
    jobs: int = 8,
) -> dict[str, object]:
    if type(jobs) is not int or jobs < 1:
        raise ValueError("jobs must be at least 1")
    if not pak_root.is_dir():
        raise ValueError(f"PAK root is not a directory: {pak_root}")
    if not repak.is_file():
        raise ValueError(f"repak executable is not a file: {repak}")

    pak_root = pak_root.resolve()
    repak = repak.resolve()
    credentials = _credentials(keyring_path)
    pak_paths: list[Path] = []
    for candidate in pak_root.rglob("*"):
        if not candidate.is_file() or candidate.suffix.casefold() != ".pak":
            continue
        try:
            candidate.resolve().relative_to(pak_root)
        except ValueError as exc:
            raise ValueError("PAK path escapes --pak-root") from exc
        pak_paths.append(candidate)
    pak_paths.sort(
        key=lambda path: (
            path.relative_to(pak_root).as_posix().casefold(),
            path.relative_to(pak_root).as_posix(),
        )
    )
    if not pak_paths:
        raise ValueError(f"no PAK files found under: {pak_root}")
    manifest: list[dict[str, object]] = []
    paths_by_relative: dict[str, Path] = {}
    secrets_by_relative: dict[str, str | None] = {}

    for pak_path in pak_paths:
        relative_path = pak_path.relative_to(pak_root).as_posix()
        item: dict[str, object] = {
            "relative_path": relative_path,
            "guid_raw": None,
            "encrypted_index": None,
            "supported": False,
            "listed": False,
        }
        chunk_match = re.search(r"pakchunk(\d+)", pak_path.name, re.IGNORECASE)
        if chunk_match:
            item["pakchunk"] = int(chunk_match.group(1))

        try:
            item.update(parse_footer(pak_path))
            secret = None
            if item["encrypted_index"]:
                secret = credentials.get(str(item["guid_raw"]))
                if secret is None:
                    item["error"] = (
                        "credential unavailable for encrypted GUID "
                        f"{item['guid_raw']}"
                    )
                else:
                    item["supported"] = True
            else:
                item["supported"] = True

            if item["supported"]:
                paths_by_relative[relative_path] = pak_path
                secrets_by_relative[relative_path] = secret
        except (OSError, ValueError) as exc:
            item["error"] = str(exc)
        manifest.append(item)

    rows_by_relative: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {
            pool.submit(
                list_pak,
                repak,
                paths_by_relative[relative],
                secrets_by_relative[relative],
            ): item
            for item in manifest
            if item["supported"]
            for relative in [str(item["relative_path"])]
        }
        for future in as_completed(futures):
            item = futures[future]
            relative = str(item["relative_path"])
            try:
                paths, error = future.result()
            except Exception as exc:  # defensive: preserve the rest of the index
                paths, error = [], f"listing worker failed: {type(exc).__name__}"
            if error is not None:
                item["list_error"] = error
            else:
                item["listed"] = True
                item["entry_count"] = len(paths)
                rows_by_relative[relative] = paths

    output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = output_dir / "pak_manifest.json"
    contents_path = output_dir / "pak_contents.tsv"
    _atomic_write_text(
        manifest_path,
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
    )

    contents = io.StringIO(newline="")
    writer = csv.writer(contents, delimiter="\t", lineterminator="\n")
    writer.writerow(["pak_relative", "pakchunk", "guid_raw", "asset_path"])
    for item in manifest:
        relative = str(item["relative_path"])
        for asset_path in rows_by_relative.get(relative, []):
            writer.writerow(
                [
                    relative,
                    item.get("pakchunk", ""),
                    item.get("guid_raw") or "",
                    asset_path,
                ]
            )
    _atomic_write_text(contents_path, contents.getvalue())

    return {
        "paks": len(manifest),
        "supported": sum(item["supported"] is True for item in manifest),
        "unsupported": sum(item["supported"] is False for item in manifest),
        "listed": sum(item["listed"] is True for item in manifest),
        "list_failures": sum("list_error" in item for item in manifest),
        "entries": sum(int(item.get("entry_count", 0)) for item in manifest),
        "manifest": str(manifest_path),
        "contents": str(contents_path),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build a deterministic Delta Force PAK file index."
    )
    parser.add_argument("--pak-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--repak",
        type=Path,
        default=DEFAULT_REPAK,
        help="repak executable (default: repository vendored release build)",
    )
    parser.add_argument(
        "--keyring",
        dest="keyring_path",
        type=Path,
        help="optional local credential file; required only for encrypted indexes",
    )
    parser.add_argument("--jobs", type=int, default=8)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        summary = build_index(
            pak_root=args.pak_root,
            output_dir=args.output_dir,
            repak=args.repak,
            keyring_path=args.keyring_path,
            jobs=args.jobs,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"error: {_redact_secret(str(exc), None)}", file=sys.stderr)
        return 2

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary["unsupported"] == 0 and summary["list_failures"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
