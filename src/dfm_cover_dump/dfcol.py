"""Read-only integrity checks for DFCOL v1 files and output directories.

This module deliberately stops at structural and byte-integrity validation.  It
does not reconstruct convex hulls, build the runtime BVHs, or exercise a
linecast; those checks remain the responsibility of the real DFCOL loader and
its self-test.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import struct
import zlib
from pathlib import Path, PureWindowsPath
from typing import Any, BinaryIO, Final


DFCOL_MAGIC: Final = b"DFCOL\r\n\x1a"
DFCOL_VERSION: Final = 1
DFCOL_HEADER_SIZE: Final = 64
DFCOL_ENDIAN_TAG: Final = 0x01020304
DFCOL_FLAGS: Final = 1
DFCOL_ACTOR_SIZE: Final = 92

_HEADER = struct.Struct("<8s10IQII")
_TRIANGLE_HEADER = struct.Struct("<III")
_HEIGHT_FIELD_HEADER = struct.Struct("<IIfffB3x")
_CONVEX_HEADER = struct.Struct("<III")
_CHUNK_BYTES: Final = 1024 * 1024
_MAX_MANIFEST_BYTES: Final = 16 * 1024 * 1024
_MAX_DFCOL_BYTES: Final = 1 << 30
_MAX_GEOMETRY_RECORDS: Final = 100_000
_MAX_ACTORS: Final = 1_000_000
_MAX_CONVEX_FLAT_INDICES: Final = 4_096
_AGGREGATE_MANIFEST_NAMES: Final = (
    "dfcol_mobile_manifest.json",
    "dfcol_manifest.json",
    "manifest.json",
)
_AGGREGATE_FORMAT: Final = "DFCOL CN Mobile all-playable-maps manifest v2"
_FORREST_FORMAT: Final = "DFCOL Forrest generation manifest v2"
_COUNT_FIELDS: Final = (
    "triangle_meshes",
    "height_fields",
    "boxes",
    "convex_meshes",
    "actors",
)
_MANIFEST_INT_FIELDS: Final = (
    *_COUNT_FIELDS,
    "payload_bytes",
    "file_bytes",
    "payload_crc32",
    "header_crc32",
)
_LIMITATION: Final = (
    "integrity validation only; convex-hull closure, BVH construction, and "
    "linecast semantics are not validated"
)


class _ValidationError(Exception):
    def __init__(self, code: str, message: str, offset: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.offset = offset


class _DuplicateJsonKey(ValueError):
    pass


def _error_dict(error: _ValidationError) -> dict[str, Any]:
    result: dict[str, Any] = {"code": error.code, "message": error.message}
    if error.offset is not None:
        result["offset"] = error.offset
    return result


def _base_result(kind: str, path: object) -> dict[str, Any]:
    return {
        "ok": False,
        "kind": kind,
        "path": str(path),
        "integrity_only": True,
        "limitations": [_LIMITATION],
        "errors": [],
    }


def _failure(
    kind: str, path: object, code: str, message: str, offset: int | None = None
) -> dict[str, Any]:
    result = _base_result(kind, path)
    result["errors"] = [_error_dict(_ValidationError(code, message, offset))]
    return result


def _read_exact(stream: BinaryIO, size: int, label: str) -> bytes:
    offset = stream.tell()
    data = stream.read(size)
    if len(data) != size:
        raise _ValidationError(
            "section_bounds",
            f"{label} ends outside the declared DFCOL payload",
            offset,
        )
    return data


def _require_span(offset: int, size: int, end: int, label: str) -> None:
    if size < 0 or offset < DFCOL_HEADER_SIZE or offset > end or size > end - offset:
        raise _ValidationError(
            "section_bounds",
            f"{label} ends outside the declared DFCOL payload",
            offset,
        )


def _require_possible_count(
    count: int, offset: int, end: int, minimum_record_bytes: int, label: str
) -> None:
    if count > (end - offset) // minimum_record_bytes:
        raise _ValidationError(
            "section_bounds",
            f"{label} count cannot fit in the remaining payload",
            offset,
        )


def _validate_floats(
    stream: BinaryIO, offset: int, float_count: int, label: str
) -> None:
    stream.seek(offset)
    remaining = float_count
    checked = 0
    values_per_chunk = max(1, _CHUNK_BYTES // 4)
    while remaining:
        take = min(remaining, values_per_chunk)
        data = _read_exact(stream, take * 4, label)
        for index, (value,) in enumerate(struct.iter_unpack("<f", data)):
            if not math.isfinite(value):
                raise _ValidationError(
                    "nonfinite_float",
                    f"{label} contains a non-finite float",
                    offset + (checked + index) * 4,
                )
        checked += take
        remaining -= take


def _validate_triangle_indices(
    stream: BinaryIO,
    offset: int,
    index_count: int,
    index_size: int,
    vertex_count: int,
) -> None:
    stream.seek(offset)
    remaining = index_count
    checked = 0
    values_per_chunk = max(1, _CHUNK_BYTES // index_size)
    unpack_format = "<H" if index_size == 2 else "<I"
    while remaining:
        take = min(remaining, values_per_chunk)
        data = _read_exact(stream, take * index_size, "triangle indices")
        for index, (value,) in enumerate(struct.iter_unpack(unpack_format, data)):
            if value >= vertex_count:
                raise _ValidationError(
                    "index_out_of_range",
                    f"triangle index {value} is outside {vertex_count} vertices",
                    offset + (checked + index) * index_size,
                )
        checked += take
        remaining -= take


def _validate_box_extents(stream: BinaryIO, offset: int, box_count: int) -> None:
    stream.seek(offset)
    for box_index in range(box_count):
        record_offset = stream.tell()
        extents = struct.unpack("<3f", _read_exact(stream, 12, "box half extents"))
        if any(not math.isfinite(value) or value <= 0.0 for value in extents):
            raise _ValidationError(
                "invalid_box",
                f"box {box_index} half extents must be finite and positive",
                record_offset,
            )


def _validate_byte_indices(
    stream: BinaryIO, offset: int, index_count: int, vertex_count: int
) -> None:
    stream.seek(offset)
    remaining = index_count
    checked = 0
    while remaining:
        take = min(remaining, _CHUNK_BYTES)
        data = _read_exact(stream, take, "convex flat indices")
        for index, value in enumerate(data):
            if value >= vertex_count:
                raise _ValidationError(
                    "index_out_of_range",
                    f"convex index {value} is outside {vertex_count} vertices",
                    offset + checked + index,
                )
        checked += take
        remaining -= take


def _validate_actor(record: bytes, actor_index: int, geometry_limits: tuple[int, ...]) -> None:
    actor_offset = 0
    float_values = (
        struct.unpack_from("<7f", record, 0)
        + struct.unpack_from("<3f", record, 32)
        + struct.unpack_from("<11f", record, 44)
    )
    if any(not math.isfinite(value) for value in float_values):
        raise _ValidationError(
            "nonfinite_float",
            f"actor {actor_index} contains a non-finite transform value",
            actor_offset,
        )
    geometry_type = record[28]
    if geometry_type >= len(geometry_limits):
        raise _ValidationError(
            "invalid_actor_geometry",
            f"actor {actor_index} has unknown geometry type {geometry_type}",
            actor_offset + 28,
        )
    geometry_id = struct.unpack_from("<I", record, 88)[0]
    if geometry_id >= geometry_limits[geometry_type]:
        raise _ValidationError(
            "invalid_actor_geometry",
            f"actor {actor_index} geometry id {geometry_id} is out of range",
            actor_offset + 88,
        )


def _inspect_open_file(stream: BinaryIO, source: Path) -> dict[str, Any]:
    before = os.fstat(stream.fileno())
    if not stat.S_ISREG(before.st_mode):
        raise _ValidationError("not_file", "path is not a regular file")
    if before.st_size < DFCOL_HEADER_SIZE:
        raise _ValidationError(
            "file_too_small",
            f"DFCOL header requires {DFCOL_HEADER_SIZE} bytes",
            0,
        )
    if before.st_size > _MAX_DFCOL_BYTES:
        raise _ValidationError(
            "resource_limit",
            f"DFCOL exceeds the {_MAX_DFCOL_BYTES}-byte loader limit",
            0,
        )

    stream.seek(0)
    header = _read_exact(stream, DFCOL_HEADER_SIZE, "DFCOL header")
    (
        magic,
        version,
        header_size,
        endian_tag,
        flags,
        triangle_count,
        height_count,
        box_count,
        convex_count,
        actor_count,
        reserved,
        payload_bytes,
        payload_crc32,
        header_crc32,
    ) = _HEADER.unpack(header)

    if magic != DFCOL_MAGIC:
        raise _ValidationError("bad_magic", "invalid DFCOL magic", 0)
    if version != DFCOL_VERSION:
        raise _ValidationError(
            "unsupported_version", f"unsupported DFCOL version {version}", 8
        )
    if header_size != DFCOL_HEADER_SIZE:
        raise _ValidationError(
            "bad_header_size", f"invalid DFCOL header size {header_size}", 12
        )
    if endian_tag != DFCOL_ENDIAN_TAG:
        raise _ValidationError("bad_endian_tag", "invalid DFCOL endian tag", 16)
    if flags != DFCOL_FLAGS:
        raise _ValidationError(
            "unsupported_flags", f"unsupported DFCOL flags 0x{flags:08x}", 20
        )
    if reserved != 0:
        raise _ValidationError(
            "reserved_nonzero", "DFCOL reserved header field is nonzero", 44
        )
    geometry_counts = (triangle_count, height_count, box_count, convex_count)
    if any(count > _MAX_GEOMETRY_RECORDS for count in geometry_counts):
        raise _ValidationError(
            "resource_limit",
            f"a geometry section exceeds {_MAX_GEOMETRY_RECORDS} records",
            24,
        )
    if not 1 <= actor_count <= _MAX_ACTORS:
        raise _ValidationError(
            "resource_limit",
            f"actor count must be between 1 and {_MAX_ACTORS}",
            40,
        )
    expected_file_bytes = DFCOL_HEADER_SIZE + payload_bytes
    if before.st_size != expected_file_bytes:
        raise _ValidationError(
            "physical_size_mismatch",
            f"physical size {before.st_size} does not equal declared size "
            f"{expected_file_bytes}",
            48,
        )

    actual_header_crc32 = zlib.crc32(header[:60]) & 0xFFFFFFFF
    if actual_header_crc32 != header_crc32:
        raise _ValidationError(
            "header_crc_mismatch",
            f"header CRC32 is 0x{actual_header_crc32:08x}, expected "
            f"0x{header_crc32:08x}",
            60,
        )

    sha256 = hashlib.sha256(header)
    actual_payload_crc32 = 0
    stream.seek(DFCOL_HEADER_SIZE)
    remaining = payload_bytes
    while remaining:
        chunk = stream.read(min(remaining, _CHUNK_BYTES))
        if not chunk:
            raise _ValidationError(
                "physical_size_mismatch", "DFCOL payload ended early", stream.tell()
            )
        sha256.update(chunk)
        actual_payload_crc32 = zlib.crc32(chunk, actual_payload_crc32)
        remaining -= len(chunk)
    actual_payload_crc32 &= 0xFFFFFFFF
    if actual_payload_crc32 != payload_crc32:
        raise _ValidationError(
            "payload_crc_mismatch",
            f"payload CRC32 is 0x{actual_payload_crc32:08x}, expected "
            f"0x{payload_crc32:08x}",
            56,
        )

    payload_end = expected_file_bytes
    cursor = DFCOL_HEADER_SIZE
    sections: dict[str, dict[str, int]] = {}

    start = cursor
    _require_possible_count(triangle_count, cursor, payload_end, 54, "triangle mesh")
    for mesh_index in range(triangle_count):
        _require_span(cursor, _TRIANGLE_HEADER.size, payload_end, "triangle header")
        stream.seek(cursor)
        vertex_count, record_triangles, triangle_flags = _TRIANGLE_HEADER.unpack(
            _read_exact(stream, _TRIANGLE_HEADER.size, "triangle header")
        )
        if vertex_count < 3 or record_triangles < 1:
            raise _ValidationError(
                "invalid_triangle_mesh",
                f"triangle mesh {mesh_index} has invalid counts",
                cursor,
            )
        if triangle_flags & ~0x06:
            raise _ValidationError(
                "invalid_triangle_flags",
                f"triangle mesh {mesh_index} has unknown flags "
                f"0x{triangle_flags:08x}",
                cursor + 8,
            )
        vertex_offset = cursor + _TRIANGLE_HEADER.size
        vertex_bytes = vertex_count * 12
        index_size = 2 if triangle_flags & 0x02 else 4
        index_count = record_triangles * 3
        index_bytes = index_count * index_size
        _require_span(
            vertex_offset,
            vertex_bytes + index_bytes,
            payload_end,
            f"triangle mesh {mesh_index}",
        )
        _validate_floats(stream, vertex_offset, vertex_count * 3, "triangle vertices")
        _validate_triangle_indices(
            stream,
            vertex_offset + vertex_bytes,
            index_count,
            index_size,
            vertex_count,
        )
        cursor = vertex_offset + vertex_bytes + index_bytes
    sections["triangle_meshes"] = {
        "offset": start,
        "bytes": cursor - start,
        "count": triangle_count,
    }

    start = cursor
    _require_possible_count(height_count, cursor, payload_end, 40, "height field")
    for field_index in range(height_count):
        _require_span(cursor, _HEIGHT_FIELD_HEADER.size, payload_end, "height-field header")
        stream.seek(cursor)
        rows, columns, height_scale, row_scale, column_scale, field_flags = (
            _HEIGHT_FIELD_HEADER.unpack(
                _read_exact(stream, _HEIGHT_FIELD_HEADER.size, "height-field header")
            )
        )
        if rows < 2 or columns < 2:
            raise _ValidationError(
                "invalid_height_field",
                f"height field {field_index} has invalid dimensions",
                cursor,
            )
        if any(
            not math.isfinite(value) or value <= 0.0
            for value in (height_scale, row_scale, column_scale)
        ):
            raise _ValidationError(
                "invalid_height_field",
                f"height field {field_index} scales must be finite and positive",
                cursor + 8,
            )
        if field_flags & ~0x02:
            raise _ValidationError(
                "invalid_height_flags",
                f"height field {field_index} has unknown flags 0x{field_flags:02x}",
                cursor + 20,
            )
        samples_offset = cursor + _HEIGHT_FIELD_HEADER.size
        sample_bytes = rows * columns * 4
        _require_span(
            samples_offset,
            sample_bytes,
            payload_end,
            f"height field {field_index} samples",
        )
        cursor = samples_offset + sample_bytes
    sections["height_fields"] = {
        "offset": start,
        "bytes": cursor - start,
        "count": height_count,
    }

    start = cursor
    box_bytes = box_count * 12
    _require_span(cursor, box_bytes, payload_end, "box section")
    _validate_box_extents(stream, cursor, box_count)
    cursor += box_bytes
    sections["boxes"] = {
        "offset": start,
        "bytes": cursor - start,
        "count": box_count,
    }

    start = cursor
    _require_possible_count(convex_count, cursor, payload_end, 64, "convex mesh")
    for convex_index in range(convex_count):
        _require_span(cursor, _CONVEX_HEADER.size, payload_end, "convex header")
        stream.seek(cursor)
        vertex_count, flat_index_count, polygon_count = _CONVEX_HEADER.unpack(
            _read_exact(stream, _CONVEX_HEADER.size, "convex header")
        )
        if not 4 <= vertex_count <= 256:
            raise _ValidationError(
                "invalid_convex_mesh",
                f"convex mesh {convex_index} has invalid vertex count",
                cursor,
            )
        if not 4 <= polygon_count <= 255 or flat_index_count < polygon_count * 3:
            raise _ValidationError(
                "invalid_convex_mesh",
                f"convex mesh {convex_index} has invalid polygon/index counts",
                cursor + 4,
            )
        if flat_index_count > _MAX_CONVEX_FLAT_INDICES:
            raise _ValidationError(
                "resource_limit",
                f"convex mesh {convex_index} exceeds "
                f"{_MAX_CONVEX_FLAT_INDICES} flat indices",
                cursor + 4,
            )
        vertex_offset = cursor + _CONVEX_HEADER.size
        vertex_bytes = vertex_count * 12
        _require_span(
            vertex_offset,
            vertex_bytes + flat_index_count,
            payload_end,
            f"convex mesh {convex_index}",
        )
        _validate_floats(stream, vertex_offset, vertex_count * 3, "convex vertices")
        _validate_byte_indices(
            stream, vertex_offset + vertex_bytes, flat_index_count, vertex_count
        )
        cursor = vertex_offset + vertex_bytes + flat_index_count
    sections["convex_meshes"] = {
        "offset": start,
        "bytes": cursor - start,
        "count": convex_count,
    }

    start = cursor
    actor_bytes = actor_count * DFCOL_ACTOR_SIZE
    if cursor + actor_bytes != payload_end:
        raise _ValidationError(
            "section_bounds",
            "actor section does not end at the exact declared EOF",
            cursor,
        )
    geometry_limits = (triangle_count, height_count, box_count, convex_count)
    stream.seek(cursor)
    for actor_index in range(actor_count):
        actor_offset = stream.tell()
        record = _read_exact(stream, DFCOL_ACTOR_SIZE, "actor record")
        try:
            _validate_actor(record, actor_index, geometry_limits)
        except _ValidationError as error:
            if error.offset is not None:
                error.offset += actor_offset
            raise
    cursor += actor_bytes
    sections["actors"] = {
        "offset": start,
        "bytes": cursor - start,
        "count": actor_count,
    }

    after = os.fstat(stream.fileno())
    before_identity = (
        before.st_size,
        getattr(before, "st_mtime_ns", None),
        getattr(before, "st_ctime_ns", None),
    )
    after_identity = (
        after.st_size,
        getattr(after, "st_mtime_ns", None),
        getattr(after, "st_ctime_ns", None),
    )
    if before_identity != after_identity:
        raise _ValidationError(
            "file_changed", "DFCOL file changed while it was being inspected"
        )

    counts = {
        "triangle_meshes": triangle_count,
        "height_fields": height_count,
        "boxes": box_count,
        "convex_meshes": convex_count,
        "actors": actor_count,
    }
    return {
        "ok": True,
        "kind": "dfcol",
        "path": str(source),
        "integrity_only": True,
        "limitations": [_LIMITATION],
        "errors": [],
        "version": version,
        "flags": flags,
        **counts,
        "counts": counts,
        "payload_bytes": payload_bytes,
        "file_bytes": before.st_size,
        "payload_crc32": payload_crc32,
        "header_crc32": header_crc32,
        "sha256": sha256.hexdigest(),
        "sections": sections,
    }


def inspect_dfcol(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Inspect one DFCOL file without extracting or returning any asset bytes.

    Malformed files and I/O failures are represented by ``ok == False`` and a
    structured ``errors`` list.  The function intentionally does not raise for
    ordinary validation failures so CLI callers can emit the result directly.
    """

    try:
        source = Path(os.fspath(path))
    except (TypeError, ValueError, OSError) as error:
        return _failure("dfcol", path, "invalid_path", f"invalid path: {error}")

    try:
        with source.open("rb") as stream:
            return _inspect_open_file(stream, source)
    except _ValidationError as error:
        result = _base_result("dfcol", source)
        result["errors"] = [_error_dict(error)]
        return result
    except OSError as error:
        return _failure("dfcol", source, "io_error", f"cannot read DFCOL: {error}")
    except (OverflowError, struct.error, ValueError) as error:
        return _failure(
            "dfcol", source, "malformed_dfcol", f"malformed DFCOL: {error}"
        )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKey(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _load_manifest(path: Path) -> tuple[dict[str, Any], str]:
    try:
        info = path.lstat()
    except OSError as error:
        raise _ValidationError("manifest_io_error", f"cannot stat manifest: {error}")
    if path.is_symlink() or not stat.S_ISREG(info.st_mode):
        raise _ValidationError(
            "manifest_not_regular", "manifest must be a regular, non-symlink file"
        )
    if info.st_size > _MAX_MANIFEST_BYTES:
        raise _ValidationError(
            "manifest_too_large",
            f"manifest exceeds {_MAX_MANIFEST_BYTES} bytes",
        )
    try:
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        document = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, _DuplicateJsonKey) as error:
        raise _ValidationError("invalid_manifest", f"cannot parse manifest: {error}")
    if not isinstance(document, dict):
        raise _ValidationError("invalid_manifest", "manifest root must be an object")
    return document, digest


def _safe_dfcol_name(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise _ValidationError("invalid_manifest", f"{context} file must be a string")
    windows_path = PureWindowsPath(value)
    if (
        windows_path.is_absolute()
        or windows_path.drive
        or value in {".", ".."}
        or "/" in value
        or "\\" in value
        or Path(value).name != value
        or not value.casefold().endswith(".dfcol")
    ):
        raise _ValidationError(
            "unsafe_manifest_path",
            f"{context} must name a colocated .dfcol file, got {value!r}",
        )
    return value


def _validate_manifest_stats(entry: Any, context: str) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise _ValidationError("invalid_manifest", f"{context} must be an object")
    normalized: dict[str, Any] = {}
    digest = entry.get("sha256")
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(character not in "0123456789abcdefABCDEF" for character in digest)
    ):
        raise _ValidationError(
            "invalid_manifest", f"{context}.sha256 must be 64 hexadecimal characters"
        )
    normalized["sha256"] = digest.casefold()
    for field in _MANIFEST_INT_FIELDS:
        value = entry.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise _ValidationError(
                "invalid_manifest", f"{context}.{field} must be a non-negative integer"
            )
        if field.endswith("crc32") and value > 0xFFFFFFFF:
            raise _ValidationError(
                "invalid_manifest", f"{context}.{field} exceeds uint32"
            )
        normalized[field] = value
    return normalized


def _add_manifest_entry(
    entries: dict[str, dict[str, Any]], filename: str, stats: dict[str, Any], context: str
) -> None:
    folded = filename.casefold()
    previous = entries.get(folded)
    item = {"file": filename, "context": context, **stats}
    if previous is not None:
        comparable_fields = ("sha256", *_MANIFEST_INT_FIELDS)
        if any(previous[field] != item[field] for field in comparable_fields):
            raise _ValidationError(
                "manifest_conflict",
                f"conflicting metadata for {filename!r} in {context}",
            )
        return
    entries[folded] = item


def _collect_state_entries(
    entries: dict[str, dict[str, Any]], states: Any, context: str
) -> None:
    if not isinstance(states, dict):
        raise _ValidationError("invalid_manifest", f"{context} must be an object")
    for raw_name, raw_stats in states.items():
        filename = _safe_dfcol_name(raw_name, f"{context}[{raw_name!r}]")
        stats = _validate_manifest_stats(raw_stats, f"{context}[{raw_name!r}]")
        _add_manifest_entry(entries, filename, stats, context)


def _collect_aggregate_entries(
    manifest: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    if manifest.get("format") != _AGGREGATE_FORMAT:
        raise _ValidationError(
            "unsupported_manifest",
            f"aggregate manifest format must be {_AGGREGATE_FORMAT!r}",
        )
    maps = manifest.get("maps")
    if not isinstance(maps, dict) or not maps:
        raise _ValidationError("invalid_manifest", "manifest.maps must be a non-empty object")
    playable_maps = manifest.get("playable_maps")
    if (
        not isinstance(playable_maps, list)
        or any(not isinstance(name, str) for name in playable_maps)
        or len(set(playable_maps)) != len(playable_maps)
        or set(playable_maps) != set(maps)
    ):
        raise _ValidationError(
            "invalid_manifest",
            "manifest.playable_maps must contain every maps key exactly once",
        )

    entries: dict[str, dict[str, Any]] = {}
    for map_name, raw_entry in maps.items():
        if not isinstance(map_name, str) or not map_name:
            raise _ValidationError("invalid_manifest", "manifest map names must be strings")
        if not isinstance(raw_entry, dict):
            raise _ValidationError(
                "invalid_manifest", f"manifest.maps[{map_name!r}] must be an object"
            )
        filename = _safe_dfcol_name(
            raw_entry.get("file"), f"manifest.maps[{map_name!r}]"
        )
        stats = _validate_manifest_stats(
            raw_entry, f"manifest.maps[{map_name!r}]"
        )
        _add_manifest_entry(entries, filename, stats, f"map {map_name}")
        if "states" in raw_entry:
            _collect_state_entries(
                entries,
                raw_entry["states"],
                f"manifest.maps[{map_name!r}].states",
            )
    return entries


def _directory_listing(root: Path) -> dict[str, Path]:
    listing: dict[str, Path] = {}
    try:
        children = list(root.iterdir())
    except OSError as error:
        raise _ValidationError("directory_io_error", f"cannot list directory: {error}")
    for child in children:
        folded = child.name.casefold()
        if folded in listing:
            raise _ValidationError(
                "ambiguous_filename",
                f"directory contains case-colliding names for {child.name!r}",
            )
        listing[folded] = child
    return listing


def _find_aggregate_manifest(listing: dict[str, Path]) -> Path:
    for name in _AGGREGATE_MANIFEST_NAMES:
        candidate = listing.get(name.casefold())
        if candidate is not None:
            return candidate
    raise _ValidationError(
        "manifest_missing",
        "no aggregate DFCOL manifest was found",
    )


def _metadata_mismatches(
    filename: str, expected: dict[str, Any], actual: dict[str, Any]
) -> list[dict[str, Any]]:
    errors: list[dict[str, Any]] = []
    for field in ("sha256", *_MANIFEST_INT_FIELDS):
        if actual.get(field) != expected[field]:
            errors.append(
                {
                    "code": "manifest_mismatch",
                    "message": (
                        f"{filename}: {field} is {actual.get(field)!r}, "
                        f"manifest declares {expected[field]!r}"
                    ),
                    "file": filename,
                    "field": field,
                }
            )
    return errors


def verify_output_dir(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Verify a colocated DFCOL output set against its aggregate manifest.

    The aggregate ``dfcol_mobile_manifest.json`` is preferred.  The historical
    fallback names ``dfcol_manifest.json`` and ``manifest.json`` are accepted
    only when the preferred file is absent. Map state files are declared by
    each aggregate entry's ``states`` object. The historical colocated
    ``Forrest.dfcol.manifest.json`` companion remains readable for old exports;
    new exports consolidate its metadata into the aggregate manifest.
    """

    try:
        root = Path(os.fspath(path))
    except (TypeError, ValueError, OSError) as error:
        return _failure("directory", path, "invalid_path", f"invalid path: {error}")

    result = _base_result("directory", root)
    result["files"] = {}
    try:
        root_info = root.stat()
        if not stat.S_ISDIR(root_info.st_mode):
            raise _ValidationError("not_directory", "path is not a directory")
        listing = _directory_listing(root)
        aggregate_path = _find_aggregate_manifest(listing)
        aggregate, aggregate_sha256 = _load_manifest(aggregate_path)
        entries = _collect_aggregate_entries(aggregate)

        companion = listing.get("forrest.dfcol.manifest.json")
        companion_name: str | None = None
        companion_sha256: str | None = None
        if companion is not None:
            companion_manifest, companion_sha256 = _load_manifest(companion)
            if companion_manifest.get("format") != _FORREST_FORMAT:
                raise _ValidationError(
                    "unsupported_manifest",
                    f"Forrest companion format must be {_FORREST_FORMAT!r}",
                )
            _collect_state_entries(
                entries,
                companion_manifest.get("states"),
                "Forrest.dfcol.manifest.json.states",
            )
            default_digest = companion_manifest.get("default_file_sha256")
            default_entry = entries.get("forrest.dfcol")
            if default_digest is not None and (
                not isinstance(default_digest, str)
                or default_entry is None
                or default_digest.casefold() != default_entry["sha256"]
            ):
                raise _ValidationError(
                    "manifest_conflict",
                    "Forrest companion default_file_sha256 conflicts with aggregate metadata",
                )
            companion_name = companion.name

        declared = set(entries)
        present_dfcols = {
            name: child
            for name, child in listing.items()
            if name.endswith(".dfcol")
        }
        missing = sorted(declared - set(present_dfcols))
        extra = sorted(set(present_dfcols) - declared)
        errors: list[dict[str, Any]] = []
        for folded in missing:
            errors.append(
                {
                    "code": "manifest_file_missing",
                    "message": f"manifest-declared file {entries[folded]['file']!r} is missing",
                    "file": entries[folded]["file"],
                }
            )
        for folded in extra:
            errors.append(
                {
                    "code": "unlisted_dfcol",
                    "message": f"DFCOL file {present_dfcols[folded].name!r} is not in a manifest",
                    "file": present_dfcols[folded].name,
                }
            )

        file_results: dict[str, dict[str, Any]] = {}
        for folded in sorted(declared & set(present_dfcols)):
            expected = entries[folded]
            file_path = present_dfcols[folded]
            try:
                info = file_path.lstat()
                is_regular = stat.S_ISREG(info.st_mode) and not file_path.is_symlink()
            except OSError:
                is_regular = False
            if not is_regular:
                errors.append(
                    {
                        "code": "dfcol_not_regular",
                        "message": f"{file_path.name!r} must be a regular, non-symlink file",
                        "file": file_path.name,
                    }
                )
                continue
            inspected = inspect_dfcol(file_path)
            file_results[expected["file"]] = inspected
            if not inspected.get("ok"):
                errors.append(
                    {
                        "code": "dfcol_invalid",
                        "message": f"{file_path.name!r} failed DFCOL integrity validation",
                        "file": file_path.name,
                        "details": inspected.get("errors", []),
                    }
                )
                continue
            errors.extend(_metadata_mismatches(expected["file"], expected, inspected))

        result.update(
            {
                "ok": not errors,
                "manifest": aggregate_path.name,
                "manifest_format": aggregate.get("format"),
                "manifest_sha256": aggregate_sha256,
                "companion_manifest": companion_name,
                "companion_manifest_sha256": companion_sha256,
                "declared_files": sorted(item["file"] for item in entries.values()),
                "file_count": len(file_results),
                "files": file_results,
                "errors": errors,
            }
        )
        return result
    except _ValidationError as error:
        result["errors"] = [_error_dict(error)]
        return result
    except OSError as error:
        result["errors"] = [
            {"code": "directory_io_error", "message": f"cannot verify directory: {error}"}
        ]
        return result
    except (OverflowError, ValueError) as error:
        result["errors"] = [
            {"code": "invalid_manifest", "message": f"cannot verify manifest: {error}"}
        ]
        return result


__all__ = ["inspect_dfcol", "verify_output_dir"]
