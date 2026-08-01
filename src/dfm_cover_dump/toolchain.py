"""Locate and inspect the toolchain bundled in a source checkout."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any


_TOOL_NAMES = ("repak", "indexer", "extractor", "generator")


def repository_root() -> Path:
    """Return the root of the source checkout containing this module.

    The bundled Rust and Python tools intentionally live outside the installed
    Python package, so this project is designed to run directly from a clone.
    Walking upwards instead of relying on the process working directory keeps
    the wrapper and CLI usable from any directory.
    """

    module_dir = Path(__file__).resolve().parent
    for candidate in (module_dir, *module_dir.parents):
        if (candidate / "pyproject.toml").is_file() and (
            candidate / "src" / "dfm_cover_dump"
        ).is_dir():
            return candidate
    raise RuntimeError(
        "cannot locate the dfm-pak-cover-model-dumper repository root; "
        "run this package from a complete source checkout"
    )


def bundled_toolchain() -> dict[str, str]:
    """Return absolute paths for every tool shipped in the checkout."""

    root = repository_root()
    repak_name = "repak.exe" if os.name == "nt" else "repak"
    paths = {
        "repak": root / "vendor" / "repak" / "target" / "release" / repak_name,
        "indexer": root / "tools" / "build_pak_index.py",
        "extractor": root / "tools" / "extract_map_assets.py",
        "generator": root / "tools" / "generate_mobile_dfcols.py",
    }
    return {name: str(path.resolve()) for name, path in paths.items()}


def inspect_toolchain() -> dict[str, Any]:
    """Return a JSON-safe presence report for the bundled toolchain."""

    configured = bundled_toolchain()
    tools: dict[str, dict[str, object]] = {}
    for name in _TOOL_NAMES:
        path = Path(configured[name])
        exists = path.is_file()
        tools[name] = {
            "path": str(path),
            "status": "present" if exists else "missing",
            "exists": exists,
        }

    return {
        "ok": all(bool(tools[name]["exists"]) for name in _TOOL_NAMES),
        "repository_root": str(repository_root()),
        "tools": tools,
    }


__all__ = ["bundled_toolchain", "inspect_toolchain", "repository_root"]
