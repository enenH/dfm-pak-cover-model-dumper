"""Discover Delta Force PAK files without inspecting their encrypted contents.

Discovery deliberately uses only filesystem metadata and path/name hints.  It
does not load, accept, or expose AES keys.  File contents are read only when a
caller explicitly asks for a SHA-256 digest.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Final


PAK_FAMILIES: Final[tuple[str, ...]] = ("Dolphin", "Gamelet", "Puffer")
UNKNOWN_FAMILY: Final = "Unknown"

_FAMILY_BY_CASEFOLD: Final = {family.casefold(): family for family in PAK_FAMILIES}
_WORD_RE: Final = re.compile(r"[a-z]+", re.IGNORECASE)
_HASH_CHUNK_SIZE: Final = 1024 * 1024
_KNOWN_CONCATENATED_SUFFIXES: Final = (
    "archive",
    "build",
    "cache",
    "client",
    "content",
    "game",
    "pak",
    "patch",
)


def _family_hint(text: str) -> str | None:
    """Return a family named explicitly in one path component.

    Splitting into alphabetic words recognizes common variants such as
    ``Gamelet5831`` and ``dfm-puffer-cache`` while avoiding accidental matches
    inside unrelated words such as ``dolphinarium``.
    """

    folded = text.casefold()
    exact = _FAMILY_BY_CASEFOLD.get(folded)
    if exact is not None:
        return exact

    words = _WORD_RE.findall(folded)
    for word in words:
        family = _FAMILY_BY_CASEFOLD.get(word)
        if family is not None:
            return family

    # Build systems also commonly concatenate a family with a descriptive
    # suffix (for example, ``DolphinClient``).  Limit this looser rule to the
    # beginning of the component to keep classification conservative.
    for family_key, family in _FAMILY_BY_CASEFOLD.items():
        suffix = folded[len(family_key) :] if folded.startswith(family_key) else ""
        if suffix and suffix.startswith(_KNOWN_CONCATENATED_SUFFIXES):
            return family
    return None


def classify_pak(path: str | os.PathLike[str]) -> str:
    """Classify a PAK as ``Dolphin``, ``Gamelet``, ``Puffer``, or ``Unknown``.

    Exact directory components are the strongest signal because real DFM dump
    layouts group opaque/hash-named PAKs beneath a family directory.  If no
    exact directory component exists, the filename and then nearby directory
    variants are considered.  Matching is case-insensitive.
    """

    candidate = Path(path)
    directory_parts = candidate.parts[:-1]

    for part in reversed(directory_parts):
        exact = _FAMILY_BY_CASEFOLD.get(part.casefold())
        if exact is not None:
            return exact

    filename_hint = _family_hint(candidate.stem)
    if filename_hint is not None:
        return filename_hint

    for part in reversed(directory_parts):
        hint = _family_hint(part)
        if hint is not None:
            return hint

    return UNKNOWN_FAMILY


def sha256_file(path: str | os.PathLike[str]) -> str:
    """Return the lowercase SHA-256 digest of *path* using bounded reads."""

    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(_HASH_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_paks(
    pak_dir: str | os.PathLike[str],
    *,
    recursive: bool = True,
    include_sha256: bool = False,
) -> list[dict[str, object]]:
    """Scan *pak_dir* and return deterministic, JSON-serializable records.

    Each record contains a root-relative POSIX ``path``, ``family``, and byte
    ``size``.  A lowercase ``sha256`` field is added only when
    ``include_sha256`` is true.  Only regular files with a case-insensitive
    ``.pak`` suffix are returned.
    """

    root = Path(pak_dir)
    if not root.exists():
        raise FileNotFoundError(f"PAK directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"PAK scan root is not a directory: {root}")
    root = root.resolve()

    candidates = root.rglob("*") if recursive else root.iterdir()
    pak_paths: list[Path] = []
    for path in candidates:
        if not path.is_file() or path.suffix.casefold() != ".pak":
            continue
        try:
            path.resolve().relative_to(root)
        except ValueError as exc:
            raise ValueError("PAK path escapes the explicit scan root") from exc
        pak_paths.append(path)

    def relative_path(path: Path) -> str:
        return path.relative_to(root).as_posix()

    pak_paths.sort(key=lambda path: (relative_path(path).casefold(), relative_path(path)))

    records: list[dict[str, object]] = []
    for path in pak_paths:
        relative = relative_path(path)
        # Include the scan root's own name as a classification signal without
        # allowing unrelated absolute-path ancestors to affect the result.
        classification_path = Path(root.name) / Path(relative)
        record: dict[str, object] = {
            "path": relative,
            "family": classify_pak(classification_path),
            "size": path.stat().st_size,
        }
        if include_sha256:
            record["sha256"] = sha256_file(path)
        records.append(record)

    return records


__all__ = [
    "PAK_FAMILIES",
    "UNKNOWN_FAMILY",
    "classify_pak",
    "scan_paks",
    "sha256_file",
]
