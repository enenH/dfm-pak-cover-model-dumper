"""Strict, non-reporting loader for local PAK decryption keyrings.

The loader deliberately has no logging or export helper.  Callers receive an
immutable mapping and must keep key material out of command lines, plans, and
run reports themselves.
"""

from __future__ import annotations

import json
import math
import os
import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final


_GUID_RE: Final = re.compile(r"[0-9A-Fa-f]{32}\Z")
_AES_KEY_RE: Final = re.compile(r"[0-9A-Fa-f]{64}\Z")
_CANONICAL_ROOT_FIELDS: Final = frozenset({"schema_version", "keys"})
_CANONICAL_ENTRY_FIELDS: Final = frozenset({"guid", "key", "label"})
_LEGACY_REQUIRED_FIELDS: Final = frozenset({"guid_raw", "aes_key"})


class _ReadOnlyKeyring(Mapping[str, str]):
    """Immutable mapping whose representation never contains key material."""

    __slots__ = ("__data",)

    def __init__(self, data: Mapping[str, str]) -> None:
        self.__data = MappingProxyType(dict(data))

    def __getitem__(self, guid: str) -> str:
        return self.__data[guid]

    def __iter__(self) -> Iterator[str]:
        return iter(self.__data)

    def __len__(self) -> int:
        return len(self.__data)

    def __repr__(self) -> str:
        return f"Keyring(entries={len(self)}, values=<redacted>)"

    def __reduce__(self) -> object:
        raise TypeError("keyring serialization is disabled")

    def __reduce_ex__(self, protocol: int) -> object:
        del protocol
        raise TypeError("keyring serialization is disabled")


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name, value in pairs:
        if name in result:
            # Do not echo the member name: a hostile document could put secret
            # material in a JSON object key and provoke an information leak.
            raise ValueError("keyring JSON contains a duplicate object member")
        result[name] = value
    return result


def _reject_json_constant(value: str) -> object:
    del value
    raise ValueError("keyring JSON contains a non-finite number")


def _parse_document(text: str) -> object:
    if not text.strip():
        raise ValueError("keyring file is empty")

    try:
        return json.loads(
            text,
            object_pairs_hook=_strict_object,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as error:
        # JSONDecodeError includes a source excerpt in its normal rendering.
        # Expose only its location, never the source document.
        raise ValueError(
            f"invalid keyring JSON at line {error.lineno}, column {error.colno}"
        ) from None
    except RecursionError:
        raise ValueError("keyring JSON is nested too deeply") from None


def _normalise_guid(value: object, entry_number: int) -> str:
    if type(value) is not str or _GUID_RE.fullmatch(value) is None:
        raise ValueError(
            f"keyring entry {entry_number} has an invalid GUID; "
            "expected exactly 32 hexadecimal characters"
        )
    return value.upper()


def _normalise_key(value: object, entry_number: int) -> str:
    if type(value) is not str or _AES_KEY_RE.fullmatch(value) is None:
        raise ValueError(
            f"keyring entry {entry_number} has an invalid AES key; "
            "expected exactly 64 hexadecimal characters"
        )
    return value.upper()


def _validate_legacy_metadata(entry: Mapping[str, object], entry_number: int) -> None:
    """Allow flat legacy metadata while rejecting nested or non-finite values."""

    for name, value in entry.items():
        if name in _LEGACY_REQUIRED_FIELDS:
            continue
        if value is None or type(value) in (str, int, bool):
            continue
        if type(value) is float and math.isfinite(value):
            continue
        raise ValueError(
            f"legacy keyring entry {entry_number} contains unsupported metadata"
        )


def _canonical_entries(document: dict[str, object]) -> list[dict[str, object]]:
    if set(document) != _CANONICAL_ROOT_FIELDS:
        raise ValueError("canonical keyring has missing or unsupported fields")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ValueError("unsupported keyring schema_version")

    entries = document["keys"]
    if type(entries) is not list or not entries:
        raise ValueError("canonical keyring keys must be a non-empty array")

    checked: list[dict[str, object]] = []
    for entry_number, entry in enumerate(entries, start=1):
        if type(entry) is not dict:
            raise ValueError(f"keyring entry {entry_number} must be an object")
        if not {"guid", "key"}.issubset(entry) or not set(entry).issubset(
            _CANONICAL_ENTRY_FIELDS
        ):
            raise ValueError(
                f"canonical keyring entry {entry_number} has missing or unsupported fields"
            )
        if "label" in entry and type(entry["label"]) is not str:
            raise ValueError(f"keyring entry {entry_number} label must be a string")
        checked.append(entry)
    return checked


def _legacy_entries(document: list[object]) -> list[dict[str, object]]:
    if not document:
        raise ValueError("legacy keyring must be a non-empty array")

    checked: list[dict[str, object]] = []
    for entry_number, entry in enumerate(document, start=1):
        if type(entry) is not dict:
            raise ValueError(f"keyring entry {entry_number} must be an object")
        if not _LEGACY_REQUIRED_FIELDS.issubset(entry):
            raise ValueError(f"legacy keyring entry {entry_number} is missing required fields")
        _validate_legacy_metadata(entry, entry_number)
        checked.append(entry)
    return checked


def load_keyring(path: str | os.PathLike[str]) -> Mapping[str, str]:
    """Load *path* as a normalized, immutable GUID-to-AES-key mapping.

    Accepted documents are either the version-1 object schema using ``guid``
    and ``key`` fields or the legacy top-level array using ``guid_raw`` and
    ``aes_key``.  Duplicate GUIDs carrying the same key are coalesced; a GUID
    associated with different keys is rejected without including either key in
    the exception.
    """

    raw_path = os.fspath(path)
    if type(raw_path) is not str:
        raise TypeError("keyring path must be a text path")
    if not raw_path.strip():
        raise ValueError("keyring path must not be empty")

    keyring_path = Path(raw_path)
    if keyring_path.is_dir():
        # Windows reports opening a directory as PermissionError rather than
        # IsADirectoryError, so make this API consistent across platforms.
        raise IsADirectoryError(f"keyring path is a directory: {keyring_path}")
    try:
        text = keyring_path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("keyring file must contain UTF-8 JSON") from None

    document = _parse_document(text)
    if type(document) is dict:
        entries = _canonical_entries(document)
        guid_field = "guid"
        key_field = "key"
    elif type(document) is list:
        entries = _legacy_entries(document)
        guid_field = "guid_raw"
        key_field = "aes_key"
    else:
        raise ValueError("keyring root must be an object or array")

    result: dict[str, str] = {}
    for entry_number, entry in enumerate(entries, start=1):
        guid = _normalise_guid(entry[guid_field], entry_number)
        key = _normalise_key(entry[key_field], entry_number)
        existing = result.get(guid)
        if existing is not None and existing != key:
            raise ValueError(f"keyring entry {entry_number} conflicts with a duplicate GUID")
        result[guid] = key

    return _ReadOnlyKeyring(result)


__all__ = ["load_keyring"]
