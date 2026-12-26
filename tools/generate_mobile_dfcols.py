#!/usr/bin/env python3
"""Generate every playable DFM DFCOL from current CN Mobile cooked assets.

This is the single standalone generator. It contains the UE4 package parser,
PhysX 3.4 SEBD decoder, deterministic DFCOL serializer and verifier, Forrest
state compiler, and the policies for every other playable map. Existing NPAK
and DFCOL files are never read as inputs.

Only runtime-selected collision sources are consumed. Alternate FarPhysicsProxy
LODs and inactive event states are excluded so they cannot create phantom trees
or cover. Parsing is fail-closed and output replacement is atomic.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import math
import os
import shutil
import struct
import sys
import uuid
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Generic, TypeVar


UE_PACKAGE_TAG: Final[bytes] = bytes.fromhex("C1 83 2A 9E")
DFCOL_MAGIC: Final[bytes] = b"DFCOL\r\n\x1a"
DFCOL_VERSION: Final[int] = 1
DFCOL_HEADER_SIZE: Final[int] = 64
DFCOL_ENDIAN_TAG: Final[int] = 0x01020304
DFCOL_FLAGS: Final[int] = 1
DFCOL_ACTOR_SIZE: Final[int] = 92

PHYSX_MAGIC: Final[bytes] = b"SEBD"
PHYSX_VERSION: Final[int] = 0x03040000
PHYSX_BINARY_VERSION: Final[int] = 0
PHYSX_PLATFORM: Final[bytes] = b"ANDR"
PHYSX_SERIAL_ALIGN: Final[int] = 16
PHYSX_FILE_ALIGN: Final[int] = 128
PHYSX_PTR_KIND: Final[int] = 0x80000000

PX_HEIGHTFIELD: Final[int] = 1
PX_CONVEX_MESH: Final[int] = 2
PX_RTREE_TRIANGLE_MESH: Final[int] = 3
PX_RIGID_STATIC: Final[int] = 7
PX_SHAPE: Final[int] = 8
PX_MATERIAL: Final[int] = 9

PX_CLASS_SIZES: Final[dict[int, int]] = {
    PX_HEIGHTFIELD: 136,
    PX_CONVEX_MESH: 168,
    PX_RTREE_TRIANGLE_MESH: 288,
    PX_RIGID_STATIC: 176,
    PX_SHAPE: 272,
    PX_MATERIAL: 80,
}

PX_GEOM_BOX: Final[int] = 3
PX_GEOM_CONVEX: Final[int] = 4
PX_GEOM_TRIANGLE: Final[int] = 5
PX_GEOM_HEIGHTFIELD: Final[int] = 6

DFCOL_TRIANGLE: Final[int] = 0
DFCOL_HEIGHTFIELD: Final[int] = 1
DFCOL_BOX: Final[int] = 2
DFCOL_CONVEX: Final[int] = 3

DECLARED_SOURCE_PAK_SHA256: Final[str] = (
    "29B77727E72A67666A387E52181E3F51ACE4869C2C056895EBF6C35689C74420"
)

STATE_PAIRS: Final[tuple[tuple[str, str], ...]] = (
    ("WithAirCrash", "WithFire"),
    ("WithAirCrash", "WithoutFire"),
    ("WithoutAirCrash", "WithFire"),
    ("WithoutAirCrash", "WithoutFire"),
)
DEFAULT_STATE: Final[tuple[str, str]] = ("WithoutAirCrash", "WithoutFire")

ALLOWED_SOURCE_SUFFIXES: Final[frozenset[str]] = frozenset(
    {".uasset", ".umap", ".uexp", ".ubulk", ".uptnl"}
)
LEGACY_CONTAINER_SUFFIX: Final[str] = "." + "n" + "pak"
FORBIDDEN_SOURCE_MARKERS: Final[tuple[str, ...]] = (
    "地圖模型0629",
    "\\13\\dfm\\",
    "/13/dfm/",
)


class GenerationError(RuntimeError):
    """A source mismatch that must abort generation."""


class ParseError(GenerationError):
    def __init__(self, context: str, offset: int, message: str) -> None:
        super().__init__(f"{context}: offset 0x{offset:x}: {message}")
        self.context = context
        self.offset = offset
        self.message = message


def fail(context: str, offset: int, message: str) -> None:
    raise ParseError(context, offset, message)


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0 or alignment & (alignment - 1):
        raise ValueError("alignment must be a positive power of two")
    return (value + alignment - 1) & -alignment


def checked_count(value: int, maximum: int, description: str) -> int:
    if value < 0 or value > maximum:
        raise GenerationError(f"invalid {description}: {value}")
    return value


def finite(values: Iterable[float]) -> bool:
    return all(math.isfinite(value) for value in values)


def quaternion_sane(value: tuple[float, float, float, float]) -> bool:
    if not finite(value):
        return False
    norm2 = sum(component * component for component in value)
    return math.isfinite(norm2) and abs(norm2 - 1.0) <= 1.0e-2


def normalize_quaternion(
    value: tuple[float, float, float, float],
) -> tuple[float, float, float, float]:
    norm = math.sqrt(sum(component * component for component in value))
    if norm < 1.0e-20 or not math.isfinite(norm):
        raise GenerationError(f"invalid quaternion {value!r}")
    return tuple(component / norm for component in value)  # type: ignore[return-value]


def f32(value: float) -> float:
    """Round one arithmetic result exactly as an UE4/PhysX float."""

    return struct.unpack("<f", struct.pack("<f", value))[0]


def add_vec3(
    left: tuple[float, float, float], right: tuple[float, float, float]
) -> tuple[float, float, float]:
    return tuple(f32(a + b) for a, b in zip(left, right, strict=True))  # type: ignore[return-value]


def multiply_vec3(
    left: tuple[float, float, float], right: tuple[float, float, float]
) -> tuple[float, float, float]:
    return tuple(f32(a * b) for a, b in zip(left, right, strict=True))  # type: ignore[return-value]


def quaternion_key(value: tuple[float, float, float, float]) -> bytes:
    """Canonicalize q/-q before using a rotation in a deduplication key."""

    return struct.pack("<4f", *canonical_quaternion(value))


def canonical_quaternion(
    value: tuple[float, float, float, float],
) -> tuple[float, float, float, float]:
    """Return one stable float32 representative for the q/-q rotation pair."""

    normalized = tuple(f32(component) for component in normalize_quaternion(value))
    for component in reversed(normalized):
        if abs(component) > 1.0e-8:
            if component < 0.0:
                normalized = tuple(-item for item in normalized)  # type: ignore[assignment]
            break
    # Do not let negative zero make two physically identical actors serialize
    # differently.
    return tuple(0.0 if component == 0.0 else component for component in normalized)  # type: ignore[return-value]


def multiply_quaternions(
    left: tuple[float, float, float, float],
    right: tuple[float, float, float, float],
) -> tuple[float, float, float, float]:
    """Hamilton product matching UE FQuat/PxQuat composition order."""

    lx, ly, lz, lw = left
    rx, ry, rz, rw = right
    return canonical_quaternion(
        (
            f32(lw * rx + lx * rw + ly * rz - lz * ry),
            f32(lw * ry - lx * rz + ly * rw + lz * rx),
            f32(lw * rz + lx * ry - ly * rx + lz * rw),
            f32(lw * rw - lx * rx - ly * ry - lz * rz),
        )
    )


def identity_transform(value: "Transform", tolerance: float = 1.0e-6) -> bool:
    return (
        all(abs(component) <= tolerance for component in value.position)
        and abs(value.rotation[0]) <= tolerance
        and abs(value.rotation[1]) <= tolerance
        and abs(value.rotation[2]) <= tolerance
        and abs(abs(value.rotation[3]) - 1.0) <= tolerance
    )


def identity_mesh_scale(value: "MeshScale", tolerance: float = 1.0e-6) -> bool:
    return (
        all(abs(component - 1.0) <= tolerance for component in value.scale)
        and abs(value.rotation[0]) <= tolerance
        and abs(value.rotation[1]) <= tolerance
        and abs(value.rotation[2]) <= tolerance
        and abs(abs(value.rotation[3]) - 1.0) <= tolerance
    )


def sha256_hex(data: bytes | memoryview) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def canonical_json(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("utf-8")


def _long_windows_path(path: Path) -> str:
    absolute = str(path.absolute())
    if os.name != "nt" or absolute.startswith("\\\\?\\"):
        return absolute
    if absolute.startswith("\\\\"):
        return "\\\\?\\UNC\\" + absolute[2:]
    return "\\\\?\\" + absolute


class SourcePolicy:
    """Confine all reads to the selected mobile cooked root."""

    def __init__(
        self,
        root: Path,
        physx_shared_prefix: str = "/Game/Maps/BuildMaps/PhysXShared_Forrest_",
    ) -> None:
        self.root = root.absolute()
        lowered = str(self.root).replace("/", "\\").casefold()
        for marker in FORBIDDEN_SOURCE_MARKERS:
            if marker.casefold() in lowered:
                raise GenerationError(
                    f"refusing forbidden PC/old-model source path: {self.root}"
                )
        if self.root.name.casefold() != "mapscooked":
            raise GenerationError(
                f"--input must be the extracted mobile MapsCooked root: {self.root}"
            )
        build_maps = self.root / "DeltaForce" / "Content" / "Maps" / "BuildMaps"
        if not build_maps.is_dir():
            raise GenerationError(f"missing mobile BuildMaps directory: {build_maps}")
        self.build_maps = build_maps
        physx_shared_root = "/Game/Maps/BuildMaps/PhysXShared"
        if not (
            physx_shared_prefix == physx_shared_root
            or physx_shared_prefix.startswith(physx_shared_root + "_")
        ):
            raise GenerationError(
                f"invalid mobile PhysXShared prefix: {physx_shared_prefix}"
            )
        self.physx_shared_prefix = physx_shared_prefix
        self.read_log: dict[str, tuple[int, str]] = {}

    def guard(self, path: Path) -> Path:
        absolute = path.absolute()
        try:
            common = os.path.commonpath((str(self.root), str(absolute)))
        except ValueError as exc:
            raise GenerationError(f"source path escapes --input: {path}") from exc
        if os.path.normcase(common) != os.path.normcase(str(self.root)):
            raise GenerationError(f"source path escapes --input: {path}")
        if absolute.suffix.casefold() not in ALLOWED_SOURCE_SUFFIXES:
            raise GenerationError(f"unsupported source suffix: {absolute}")
        lowered = str(absolute).replace("/", "\\").casefold()
        if lowered.endswith(LEGACY_CONTAINER_SUFFIX) or lowered.endswith(".dfcol"):
            raise GenerationError(f"old collision input is forbidden: {absolute}")
        for marker in FORBIDDEN_SOURCE_MARKERS:
            if marker.casefold() in lowered:
                raise GenerationError(f"forbidden PC source path: {absolute}")
        return absolute

    def read_bytes(self, path: Path) -> bytes:
        absolute = self.guard(path)
        try:
            with open(_long_windows_path(absolute), "rb") as source:
                data = source.read()
        except OSError as exc:
            raise GenerationError(f"cannot read {absolute}: {exc}") from exc
        relative = absolute.relative_to(self.root).as_posix()
        digest = sha256_hex(data)
        previous = self.read_log.setdefault(relative, (len(data), digest))
        if previous != (len(data), digest):
            raise GenerationError(f"source changed while generating: {absolute}")
        return data


class BinaryView:
    def __init__(self, data: bytes | memoryview, context: str) -> None:
        self.data = memoryview(data)
        self.context = context

    def require(self, offset: int, size: int, description: str) -> None:
        if offset < 0 or size < 0 or offset > len(self.data) - size:
            fail(self.context, max(offset, 0), f"truncated {description}")

    def bytes(self, offset: int, size: int, description: str) -> bytes:
        self.require(offset, size, description)
        return bytes(self.data[offset : offset + size])

    def u8(self, offset: int, description: str = "u8") -> int:
        self.require(offset, 1, description)
        return self.data[offset]

    def u16(self, offset: int, description: str = "u16") -> int:
        self.require(offset, 2, description)
        return struct.unpack_from("<H", self.data, offset)[0]

    def i16(self, offset: int, description: str = "i16") -> int:
        self.require(offset, 2, description)
        return struct.unpack_from("<h", self.data, offset)[0]

    def u32(self, offset: int, description: str = "u32") -> int:
        self.require(offset, 4, description)
        return struct.unpack_from("<I", self.data, offset)[0]

    def i32(self, offset: int, description: str = "i32") -> int:
        self.require(offset, 4, description)
        return struct.unpack_from("<i", self.data, offset)[0]

    def u64(self, offset: int, description: str = "u64") -> int:
        self.require(offset, 8, description)
        return struct.unpack_from("<Q", self.data, offset)[0]

    def i64(self, offset: int, description: str = "i64") -> int:
        self.require(offset, 8, description)
        return struct.unpack_from("<q", self.data, offset)[0]

    def f32(self, offset: int, description: str = "float") -> float:
        self.require(offset, 4, description)
        return struct.unpack_from("<f", self.data, offset)[0]

    def vec3(self, offset: int, description: str = "vec3") -> tuple[float, float, float]:
        self.require(offset, 12, description)
        value = struct.unpack_from("<3f", self.data, offset)
        if not finite(value):
            fail(self.context, offset, f"non-finite {description}")
        return value

    def quat(
        self, offset: int, description: str = "quaternion"
    ) -> tuple[float, float, float, float]:
        self.require(offset, 16, description)
        value = struct.unpack_from("<4f", self.data, offset)
        if not quaternion_sane(value):
            fail(self.context, offset, f"invalid {description}: {value!r}")
        return normalize_quaternion(value)


@dataclass(frozen=True)
class FNameRef:
    text: str
    number: int
    index: int

    @property
    def display(self) -> str:
        # UE stores the displayed numeric suffix plus one in FName.Number.
        return self.text if self.number == 0 else f"{self.text}_{self.number - 1}"


@dataclass(frozen=True)
class UEImport:
    class_package: FNameRef
    class_name: FNameRef
    outer_index: int
    object_name: FNameRef


@dataclass(frozen=True)
class UEExport:
    class_index: int
    super_index: int
    template_index: int
    outer_index: int
    object_name: FNameRef
    object_flags: int
    serial_size: int
    serial_offset: int


@dataclass(frozen=True)
class PropertyTag:
    name: FNameRef
    property_type: FNameRef | None
    size: int
    array_index: int
    metadata: dict[str, object]
    value_offset: int
    end_offset: int


@dataclass(frozen=True)
class SerialBodyInstance:
    source_package: str
    source_export: str
    element_index: int
    flags: int
    location: tuple[float, float, float]
    rotation: tuple[float, float, float, float]
    scaling: tuple[float, float, float]
    body_setup_package: str
    body_setup_object: str
    body_setup_package_index: int
    body_setup_import_index: int | None
    body_setup_export_index: int | None
    source_info: FNameRef
    component_export_index: int | None = None
    owner_export_index: int | None = None
    attach_parent_export_index: int | None = None


class UEPackage:
    def __init__(
        self,
        policy: SourcePolicy,
        header_path: Path,
        header: bytes,
        export_data: bytes,
    ) -> None:
        self.policy = policy
        self.header_path = header_path.absolute()
        self.context = str(self.header_path)
        self.header = BinaryView(header, self.context)
        self.export_data = BinaryView(export_data, str(header_path.with_suffix(".uexp")))
        self.names: list[str] = []
        self.imports: list[UEImport] = []
        self.exports: list[UEExport] = []
        self.total_header_size = 0
        self.folder_name = ""
        self.package_flags = 0
        self._top_level_property_cache: dict[int, dict[str, PropertyTag]] = {}
        self._parse_summary()

    @classmethod
    def load(cls, policy: SourcePolicy, header_path: Path) -> "UEPackage":
        if header_path.suffix.casefold() not in {".uasset", ".umap"}:
            raise GenerationError(f"not a UE package header: {header_path}")
        header = policy.read_bytes(header_path)
        export_path = header_path.with_suffix(".uexp")
        if not export_path.is_file():
            raise GenerationError(f"missing companion .uexp: {export_path}")
        export_data = policy.read_bytes(export_path)
        return cls(policy, header_path, header, export_data)

    def _read_fstring(self, offset: int, description: str) -> tuple[str, int]:
        length = self.header.i32(offset, f"{description} length")
        offset += 4
        if length == 0:
            return "", offset
        if length > 0:
            checked_count(length, 1 << 20, f"{description} length")
            raw = self.header.bytes(offset, length, description)
            if not raw.endswith(b"\0"):
                fail(self.context, offset, f"unterminated {description}")
            try:
                text = raw[:-1].decode("utf-8")
            except UnicodeDecodeError as exc:
                fail(self.context, offset + exc.start, f"invalid UTF-8 {description}")
            return text, offset + length
        code_units = -length
        checked_count(code_units, 1 << 20, f"{description} UTF-16 length")
        raw = self.header.bytes(offset, code_units * 2, description)
        if not raw.endswith(b"\0\0"):
            fail(self.context, offset, f"unterminated UTF-16 {description}")
        try:
            text = raw[:-2].decode("utf-16-le")
        except UnicodeDecodeError as exc:
            fail(self.context, offset + exc.start, f"invalid UTF-16 {description}")
        return text, offset + code_units * 2

    def _fname(self, view: BinaryView, offset: int, description: str) -> FNameRef:
        index = view.i32(offset, f"{description} name index")
        number = view.i32(offset + 4, f"{description} name number")
        if index < 0 or index >= len(self.names):
            fail(view.context, offset, f"{description} name index {index} is out of range")
        if number < 0:
            fail(view.context, offset + 4, f"negative {description} name number")
        return FNameRef(self.names[index], number, index)

    def _parse_summary(self) -> None:
        if self.header.bytes(0, 4, "package tag") != UE_PACKAGE_TAG:
            fail(self.context, 0, "invalid UE4 package tag")
        custom_count = self.header.i32(0x14, "custom-version count")
        checked_count(custom_count, 4096, "custom-version count")
        offset = 24 + custom_count * 20
        self.total_header_size = self.header.i32(offset, "TotalHeaderSize")
        offset += 4
        if self.total_header_size != len(self.header.data):
            fail(
                self.context,
                offset - 4,
                f"TotalHeaderSize {self.total_header_size} != header file size {len(self.header.data)}",
            )
        self.folder_name, offset = self._read_fstring(offset, "FolderName")
        self.package_flags = self.header.u32(offset, "PackageFlags")
        offset += 4

        name_count = self.header.i32(offset, "NameCount")
        name_offset = self.header.i32(offset + 4, "NameOffset")
        offset += 8
        # GatherableTextDataCount/Offset.
        offset += 8
        export_count = self.header.i32(offset, "ExportCount")
        export_offset = self.header.i32(offset + 4, "ExportOffset")
        offset += 8
        import_count = self.header.i32(offset, "ImportCount")
        import_offset = self.header.i32(offset + 4, "ImportOffset")

        checked_count(name_count, 1_000_000, "name count")
        checked_count(import_count, 1_000_000, "import count")
        checked_count(export_count, 1_000_000, "export count")

        cursor = name_offset
        for index in range(name_count):
            name, cursor = self._read_fstring(cursor, f"name[{index}]")
            self.header.require(cursor, 4, f"name[{index}] hashes")
            cursor += 4
            self.names.append(name)
        if len(set(self.names)) != len(self.names):
            fail(self.context, name_offset, "name map contains duplicate strings")

        self.header.require(import_offset, import_count * 28, "import table")
        for index in range(import_count):
            entry = import_offset + index * 28
            self.imports.append(
                UEImport(
                    self._fname(self.header, entry, f"import[{index}].ClassPackage"),
                    self._fname(self.header, entry + 8, f"import[{index}].ClassName"),
                    self.header.i32(entry + 16, f"import[{index}].OuterIndex"),
                    self._fname(self.header, entry + 20, f"import[{index}].ObjectName"),
                )
            )

        self.header.require(export_offset, export_count * 104, "export table")
        for index in range(export_count):
            entry = export_offset + index * 104
            serial_size = self.header.i64(entry + 28, f"export[{index}].SerialSize")
            serial_offset = self.header.i64(entry + 36, f"export[{index}].SerialOffset")
            if serial_size < 0 or serial_offset < 0:
                fail(self.context, entry + 28, f"negative export[{index}] serial range")
            if serial_size:
                data_offset = serial_offset - self.total_header_size
                self.export_data.require(data_offset, serial_size, f"export[{index}] data")
            self.exports.append(
                UEExport(
                    self.header.i32(entry, f"export[{index}].ClassIndex"),
                    self.header.i32(entry + 4, f"export[{index}].SuperIndex"),
                    self.header.i32(entry + 8, f"export[{index}].TemplateIndex"),
                    self.header.i32(entry + 12, f"export[{index}].OuterIndex"),
                    self._fname(self.header, entry + 16, f"export[{index}].ObjectName"),
                    self.header.u32(entry + 24, f"export[{index}].ObjectFlags"),
                    serial_size,
                    serial_offset,
                )
            )

    @property
    def package_name(self) -> str:
        relative = self.header_path.relative_to(
            self.policy.root / "DeltaForce" / "Content"
        )
        return "/Game/" + relative.with_suffix("").as_posix()

    def export_view(self, index: int) -> BinaryView:
        if index < 0 or index >= len(self.exports):
            raise GenerationError(f"export index out of range: {index}")
        export = self.exports[index]
        offset = export.serial_offset - self.total_header_size
        data = self.export_data.data[offset : offset + export.serial_size]
        return BinaryView(
            data,
            f"{self.export_data.context}:export[{index}]/{export.object_name.text}",
        )

    def package_index_name(self, package_index: int) -> str:
        if package_index == 0:
            return "None"
        if package_index > 0:
            index = package_index - 1
            if index >= len(self.exports):
                raise GenerationError(f"export package index out of range: {package_index}")
            return self.exports[index].object_name.text
        index = -package_index - 1
        if index >= len(self.imports):
            raise GenerationError(f"import package index out of range: {package_index}")
        return self.imports[index].object_name.text

    def import_package_path(self, import_index: int) -> str:
        if import_index < 0 or import_index >= len(self.imports):
            raise GenerationError(f"import index out of range: {import_index}")
        seen: set[int] = set()
        current = import_index
        components: list[str] = []
        while True:
            if current in seen:
                raise GenerationError(f"cycle in import outers at index {current}")
            seen.add(current)
            item = self.imports[current]
            # This cook uses the FName number as a stable decimal body-setup ID.
            # Dropping it aliases distinct physical PhysXShared packages that
            # deliberately share the same base name.
            components.append(item.object_name.display)
            if item.outer_index == 0:
                break
            if item.outer_index > 0:
                raise GenerationError(
                    f"import {current} unexpectedly has export outer {item.outer_index}"
                )
            current = -item.outer_index - 1
            if current >= len(self.imports):
                raise GenerationError(f"import outer index out of range: {current}")
        components.reverse()
        root = components[0]
        if root.startswith("/"):
            return root
        return "/".join(components)

    def _property_tag(self, view: BinaryView, offset: int) -> PropertyTag:
        start = offset
        name = self._fname(view, offset, "property")
        offset += 8
        if name.number != 0:
            fail(view.context, start + 4, "numbered property name is unsupported")
        if name.text == "None":
            return PropertyTag(name, None, 0, 0, {}, offset, offset)

        property_type = self._fname(view, offset, f"property {name.text} type")
        offset += 8
        size = view.i32(offset, f"property {name.text} size")
        array_index = view.i32(offset + 4, f"property {name.text} array index")
        offset += 8
        checked_count(size, 1 << 30, f"property {name.text} size")
        if array_index < 0:
            fail(view.context, offset - 4, f"negative array index for {name.text}")

        metadata: dict[str, object] = {}
        type_name = property_type.text
        if type_name == "StructProperty":
            metadata["struct"] = self._fname(view, offset, f"{name.text} struct")
            offset += 8
            metadata["struct_guid"] = view.bytes(offset, 16, f"{name.text} struct GUID")
            offset += 16
        elif type_name == "BoolProperty":
            metadata["bool"] = view.u8(offset, f"{name.text} bool tag value")
            offset += 1
        elif type_name in {"ByteProperty", "EnumProperty"}:
            metadata["enum"] = self._fname(view, offset, f"{name.text} enum")
            offset += 8
        elif type_name == "ArrayProperty":
            metadata["inner"] = self._fname(view, offset, f"{name.text} inner type")
            offset += 8
        elif type_name == "SetProperty":
            metadata["element"] = self._fname(view, offset, f"{name.text} element type")
            offset += 8
        elif type_name == "MapProperty":
            metadata["key"] = self._fname(view, offset, f"{name.text} key type")
            metadata["value"] = self._fname(view, offset + 8, f"{name.text} value type")
            offset += 16

        has_guid = view.u8(offset, f"property {name.text} GUID flag")
        offset += 1
        if has_guid not in (0, 1):
            fail(view.context, offset - 1, f"invalid property GUID flag {has_guid}")
        if has_guid:
            metadata["property_guid"] = view.bytes(offset, 16, f"{name.text} property GUID")
            offset += 16
        view.require(offset, size, f"property {name.text} value")
        return PropertyTag(
            name, property_type, size, array_index, metadata, offset, offset + size
        )

    def _find_serial_body_tag(self, view: BinaryView) -> PropertyTag | None:
        if "SerialBodyInstances" not in self.names:
            return None
        target_index = self.names.index("SerialBodyInstances")
        needle = struct.pack("<ii", target_index, 0)
        data = bytes(view.data)
        candidates: list[PropertyTag] = []
        cursor = 0
        while True:
            found = data.find(needle, cursor)
            if found < 0:
                break
            cursor = found + 1
            try:
                tag = self._property_tag(view, found)
            except GenerationError:
                continue
            if (
                tag.name.text == "SerialBodyInstances"
                and tag.property_type is not None
                and tag.property_type.text == "ArrayProperty"
                and isinstance(tag.metadata.get("inner"), FNameRef)
                and tag.metadata["inner"].text == "StructProperty"  # type: ignore[union-attr]
            ):
                candidates.append(tag)
        if not candidates:
            return None
        if len(candidates) != 1:
            fail(view.context, 0, f"found {len(candidates)} SerialBodyInstances tags")
        return candidates[0]

    def _top_level_property_map(self, export_index: int) -> dict[str, PropertyTag]:
        cached = self._top_level_property_cache.get(export_index)
        if cached is not None:
            return cached
        view = self.export_view(export_index)
        cursor = 0
        result: dict[str, PropertyTag] = {}
        while True:
            name = self._fname(view, cursor, "top-level property")
            if name.number != 0:
                fail(view.context, cursor + 4, "numbered top-level property name")
            if name.text == "None":
                cursor += 8
                break
            tag = self._property_tag(view, cursor)
            if tag.name.text in result:
                fail(view.context, cursor, f"duplicate top-level property {tag.name.text}")
            result[tag.name.text] = tag
            cursor = tag.end_offset
        # Native component serialization may follow the tagged-property
        # terminator, so reaching the terminator (rather than EOF) is the bound.
        view.require(cursor, 0, "top-level property terminator")
        self._top_level_property_cache[export_index] = result
        return result

    def _object_property_export_index(
        self, export_index: int, properties: dict[str, PropertyTag], name: str
    ) -> int:
        tag = properties.get(name)
        if (
            tag is None
            or tag.property_type is None
            or tag.property_type.text != "ObjectProperty"
            or tag.size != 4
            or tag.array_index != 0
        ):
            raise GenerationError(
                f"{self.context}: export[{export_index}] has invalid {name} property"
            )
        package_index = self.export_view(export_index).i32(
            tag.value_offset, f"{name} object reference"
        )
        if package_index <= 0 or package_index > len(self.exports):
            fail(
                self.export_view(export_index).context,
                tag.value_offset,
                f"{name} does not reference an export",
            )
        return package_index - 1

    def _relative_location(
        self,
        export_index: int,
        properties: dict[str, PropertyTag],
        *,
        required: bool,
    ) -> tuple[float, float, float]:
        tag = properties.get("RelativeLocation")
        if tag is None:
            if required:
                raise GenerationError(
                    f"{self.context}: export[{export_index}] has no RelativeLocation"
                )
            return (0.0, 0.0, 0.0)
        struct_name = tag.metadata.get("struct")
        if (
            tag.property_type is None
            or tag.property_type.text != "StructProperty"
            or tag.size != 12
            or tag.array_index != 0
            or not isinstance(struct_name, FNameRef)
            or struct_name.text != "EncVector"
            or tag.metadata.get("struct_guid") != bytes(16)
        ):
            raise GenerationError(
                f"{self.context}: export[{export_index}] RelativeLocation layout changed"
            )
        return self.export_view(export_index).vec3(
            tag.value_offset, "RelativeLocation"
        )

    def _physx_component_binding(
        self, component_index: int
    ) -> tuple[int, int, tuple[float, float, float]]:
        component = self.exports[component_index]
        if self.package_index_name(component.class_index) != "PhysXSerialComponent":
            raise GenerationError(
                f"{self.context}: export[{component_index}] is not PhysXSerialComponent"
            )
        if component.outer_index <= 0 or component.outer_index > len(self.exports):
            raise GenerationError(
                f"{self.context}: component export[{component_index}] has invalid actor outer"
            )
        owner_index = component.outer_index - 1
        owner = self.exports[owner_index]
        if self.package_index_name(owner.class_index) != "OpenWorldBuiltActor":
            raise GenerationError(
                f"{self.context}: component owner is not OpenWorldBuiltActor"
            )

        component_properties = self._top_level_property_map(component_index)
        owner_properties = self._top_level_property_map(owner_index)
        parent_index = self._object_property_export_index(
            component_index, component_properties, "AttachParent"
        )
        root_index = self._object_property_export_index(
            owner_index, owner_properties, "RootComponent"
        )
        if parent_index != root_index:
            raise GenerationError(
                f"{self.context}: component AttachParent != actor RootComponent"
            )
        parent = self.exports[parent_index]
        if (
            self.package_index_name(parent.class_index) != "SceneComponent"
            or parent.outer_index != component.outer_index
        ):
            raise GenerationError(
                f"{self.context}: component parent ownership/class is inconsistent"
            )
        parent_properties = self._top_level_property_map(parent_index)
        for properties, description in (
            (component_properties, "PhysXSerialComponent"),
            (parent_properties, "DefaultSceneRoot"),
        ):
            unexpected = sorted(
                name
                for name in ("RelativeRotation", "RelativeScale3D")
                if name in properties
            )
            if unexpected:
                raise GenerationError(
                    f"{self.context}: {description} has unsupported transform fields "
                    f"{', '.join(unexpected)}"
                )
        parent_location = self._relative_location(
            parent_index, parent_properties, required=True
        )
        component_location = self._relative_location(
            component_index, component_properties, required=False
        )
        return owner_index, parent_index, add_vec3(parent_location, component_location)

    def serial_body_instances(self) -> list[SerialBodyInstance]:
        found: list[SerialBodyInstance] = []
        for export_index, export in enumerate(self.exports):
            if export.serial_size == 0:
                continue
            view = self.export_view(export_index)
            outer = self._find_serial_body_tag(view)
            if outer is None:
                continue
            source_export = export.object_name.display
            instances = self._parse_serial_body_array(view, outer, source_export)
            if self.package_index_name(export.class_index) == "PhysXSerialComponent":
                top_level = self._top_level_property_map(export_index)
                top_level_array = top_level.get("SerialBodyInstances")
                if (
                    top_level_array is None
                    or top_level_array.value_offset != outer.value_offset
                    or top_level_array.end_offset != outer.end_offset
                ):
                    fail(
                        view.context,
                        outer.value_offset,
                        "SerialBodyInstances is not the component top-level property",
                    )
                owner_index, parent_index, component_origin = (
                    self._physx_component_binding(export_index)
                )
                instances = [
                    dataclasses.replace(
                        instance,
                        location=add_vec3(component_origin, instance.location),
                        component_export_index=export_index,
                        owner_export_index=owner_index,
                        attach_parent_export_index=parent_index,
                    )
                    for instance in instances
                ]
            found.extend(instances)
        return found

    def positioned_serial_body_instances(self) -> list[SerialBodyInstance]:
        """Return nested body instances translated by their cell Position.

        LandscapeCollisionAsset and OpenWorldFoliageAsset serialize body
        locations relative to a single ``Position`` vector in the enclosing
        asset/PhysicsData struct.  PhysicsProxy maps do not use this helper.
        """

        instances = self.serial_body_instances()
        if not instances:
            return []
        if "Position" not in self.names:
            raise GenerationError(f"{self.context}: positioned body asset has no Position name")
        target_index = self.names.index("Position")
        needle = struct.pack("<ii", target_index, 0)
        candidates: list[tuple[float, float, float]] = []
        for export_index, export in enumerate(self.exports):
            if export.serial_size == 0:
                continue
            view = self.export_view(export_index)
            data = bytes(view.data)
            cursor = 0
            while True:
                found = data.find(needle, cursor)
                if found < 0:
                    break
                cursor = found + 1
                try:
                    tag = self._property_tag(view, found)
                except GenerationError:
                    continue
                struct_name = tag.metadata.get("struct")
                if (
                    tag.name.text == "Position"
                    and tag.property_type is not None
                    and tag.property_type.text == "StructProperty"
                    and tag.size == 12
                    and isinstance(struct_name, FNameRef)
                    and struct_name.text == "Vector"
                    and tag.metadata.get("struct_guid") == bytes(16)
                ):
                    candidates.append(view.vec3(tag.value_offset, "cell Position"))
        if len(candidates) != 1:
            raise GenerationError(
                f"{self.context}: expected one positioned-body Position, found {len(candidates)}"
            )
        position = candidates[0]
        return [
            dataclasses.replace(
                instance,
                location=add_vec3(position, instance.location),
            )
            for instance in instances
        ]

    def _parse_serial_body_array(
        self, view: BinaryView, outer: PropertyTag, source_export: str
    ) -> list[SerialBodyInstance]:
        if outer.array_index != 0:
            fail(view.context, outer.value_offset, "SerialBodyInstances array index is nonzero")
        count = view.i32(outer.value_offset, "SerialBodyInstances count")
        checked_count(count, 1_000_000, "SerialBodyInstances count")
        cursor = outer.value_offset + 4

        wrapper = self._property_tag(view, cursor)
        if (
            wrapper.name.text != "SerialBodyInstances"
            or wrapper.property_type is None
            or wrapper.property_type.text != "StructProperty"
            or not isinstance(wrapper.metadata.get("struct"), FNameRef)
            or wrapper.metadata["struct"].text != "PhysXSerialBodyInstance"  # type: ignore[union-attr]
            or wrapper.array_index != 0
            or wrapper.end_offset != outer.end_offset
        ):
            fail(view.context, cursor, "unexpected PhysXSerialBodyInstance array wrapper")
        if wrapper.metadata.get("struct_guid") != bytes(16):
            fail(view.context, cursor, "PhysXSerialBodyInstance struct GUID changed")
        cursor = wrapper.value_offset

        instances: list[SerialBodyInstance] = []
        required = {
            "Flag": ("UInt32Property", 4),
            "Location": ("StructProperty", 12),
            "Rotation": ("StructProperty", 16),
            "Scaling": ("StructProperty", 12),
            "BodySetup": ("ObjectProperty", 4),
            "SourceInfo": ("NameProperty", 8),
        }
        known_optional = {
            "PhysMaterialOverride",
            "OverrideBlendMasks",
            "DisabledBlendMasks",
            "OverrideFilterDataBytes",
        }
        for element_index in range(count):
            values: dict[str, tuple[PropertyTag, bytes]] = {}
            while True:
                tag = self._property_tag(view, cursor)
                cursor = tag.end_offset
                if tag.property_type is None:
                    break
                if tag.name.text in values:
                    fail(view.context, tag.value_offset, f"duplicate {tag.name.text} in body instance")
                value = view.bytes(tag.value_offset, tag.size, f"{tag.name.text} value")
                if tag.name.text in required:
                    expected_type, expected_size = required[tag.name.text]
                    if tag.property_type.text != expected_type or tag.size != expected_size:
                        fail(
                            view.context,
                            tag.value_offset,
                            f"{tag.name.text} layout changed: {tag.property_type.text}/{tag.size}",
                        )
                    values[tag.name.text] = (tag, value)
                elif tag.name.text not in known_optional:
                    fail(view.context, tag.value_offset, f"unknown body-instance field {tag.name.text}")

            missing = sorted(set(required) - values.keys())
            if missing:
                fail(view.context, cursor, f"body instance missing fields: {', '.join(missing)}")

            location = struct.unpack("<3f", values["Location"][1])
            rotation = struct.unpack("<4f", values["Rotation"][1])
            scaling = struct.unpack("<3f", values["Scaling"][1])
            if not finite(location + rotation + scaling) or not quaternion_sane(rotation):
                fail(view.context, values["Location"][0].value_offset, "invalid body transform")
            # A zero component is a valid UE transform used to disable an
            # instance.  Keep it in the parsed source audit and let the scene
            # compiler omit that non-collidable instance.  Rejecting it here
            # made otherwise valid Mobile dynamic-state packages impossible
            # to inspect.
            if any(abs(component) > 1.0e6 for component in scaling):
                fail(view.context, values["Scaling"][0].value_offset, f"invalid body scale {scaling!r}")

            body_package_index = struct.unpack("<i", values["BodySetup"][1])[0]
            import_index: int | None = None
            export_index: int | None = None
            if body_package_index < 0:
                import_index = -body_package_index - 1
                if import_index >= len(self.imports):
                    fail(view.context, values["BodySetup"][0].value_offset, "BodySetup import out of range")
                body_import = self.imports[import_index]
                if body_import.class_name.text != "PhysXSerialBodySetup":
                    fail(
                        view.context,
                        values["BodySetup"][0].value_offset,
                        f"BodySetup class changed to {body_import.class_name.text}",
                    )
                if body_import.outer_index >= 0:
                    fail(view.context, values["BodySetup"][0].value_offset, "BodySetup has no package outer")
                package_import_index = -body_import.outer_index - 1
                body_package = self.import_package_path(package_import_index)
                body_object = body_import.object_name.display
                if not body_package.startswith(self.policy.physx_shared_prefix):
                    fail(
                        view.context,
                        values["BodySetup"][0].value_offset,
                        "BodySetup escapes selected mobile PhysXShared prefix "
                        f"{self.policy.physx_shared_prefix}: {body_package}",
                    )
            elif body_package_index > 0:
                export_index = body_package_index - 1
                if export_index >= len(self.exports):
                    fail(view.context, values["BodySetup"][0].value_offset, "BodySetup export out of range")
                body_export = self.exports[export_index]
                if self.package_index_name(body_export.class_index) != "PhysXSerialBodySetup":
                    fail(
                        view.context,
                        values["BodySetup"][0].value_offset,
                        "local BodySetup export class changed",
                    )
                body_package = self.package_name
                body_object = body_export.object_name.display
            else:
                fail(view.context, values["BodySetup"][0].value_offset, "BodySetup is null")

            source_name_index, source_name_number = struct.unpack(
                "<ii", values["SourceInfo"][1]
            )
            if source_name_index < 0 or source_name_index >= len(self.names) or source_name_number < 0:
                fail(view.context, values["SourceInfo"][0].value_offset, "invalid SourceInfo FName")
            instances.append(
                SerialBodyInstance(
                    self.package_name,
                    source_export,
                    element_index,
                    struct.unpack("<I", values["Flag"][1])[0],
                    location,
                    rotation,
                    scaling,
                    body_package,
                    body_object,
                    body_package_index,
                    import_index,
                    export_index,
                    FNameRef(
                        self.names[source_name_index], source_name_number, source_name_index
                    ),
                )
            )

        if cursor != wrapper.end_offset:
            fail(
                view.context,
                cursor,
                f"SerialBodyInstances ended at 0x{cursor:x}, expected 0x{wrapper.end_offset:x}",
            )
        return instances


@dataclass(frozen=True)
class Transform:
    rotation: tuple[float, float, float, float]
    position: tuple[float, float, float]


@dataclass(frozen=True)
class MeshScale:
    scale: tuple[float, float, float]
    rotation: tuple[float, float, float, float]


IDENTITY_TRANSFORM: Final[Transform] = Transform(
    (0.0, 0.0, 0.0, 1.0), (0.0, 0.0, 0.0)
)
IDENTITY_MESH_SCALE: Final[MeshScale] = MeshScale(
    (1.0, 1.0, 1.0), (0.0, 0.0, 0.0, 1.0)
)


@dataclass(frozen=True)
class TriangleMesh:
    object_index: int
    vertex_count: int
    triangle_count: int
    flags: int
    vertices: bytes
    indices: bytes
    content_key: bytes


@dataclass(frozen=True)
class ConvexMesh:
    object_index: int
    vertex_count: int
    polygon_count: int
    flat_index_count: int
    vertices: bytes
    flat_indices: bytes
    content_key: bytes


@dataclass(frozen=True)
class HeightFieldSource:
    object_index: int
    rows: int
    columns: int
    source_flags: int
    samples: bytes
    content_key: bytes


@dataclass(frozen=True)
class PxShapeRecord:
    object_index: int
    actor_object_index: int
    shape_flags: int
    query_filter: tuple[int, int, int, int]
    exclusive_actor_count: int
    geometry_type: int
    local_pose: Transform
    mesh_scale: MeshScale
    geometry_object_index: int | None
    box_half_extents: tuple[float, float, float] | None
    height_scale: float | None
    row_scale: float | None
    column_scale: float | None
    geometry_flags: int


@dataclass(frozen=True)
class PxRigidStaticRecord:
    object_index: int
    global_pose: Transform
    shape_indices: tuple[int, ...]


@dataclass(frozen=True)
class PxReference:
    index: int
    external: bool


@dataclass(frozen=True)
class PxManifestEntry:
    offset: int
    concrete_type: int


@dataclass(frozen=True)
class PxImportReference:
    serial_id: int
    concrete_type: int


@dataclass(frozen=True)
class PxExportReference:
    serial_id: int
    object_index: int


@dataclass
class PhysXCollection:
    source_package: str
    blob_sha256: str
    manifest: tuple[PxManifestEntry, ...]
    imports: tuple[PxImportReference, ...]
    exports: tuple[PxExportReference, ...]
    pointer_references: dict[int, PxReference]
    index_references: dict[tuple[int, int], PxReference]
    triangles: dict[int, TriangleMesh] = field(default_factory=dict)
    convexes: dict[int, ConvexMesh] = field(default_factory=dict)
    height_fields: dict[int, HeightFieldSource] = field(default_factory=dict)
    shapes: dict[int, PxShapeRecord] = field(default_factory=dict)
    rigid_statics: dict[int, PxRigidStaticRecord] = field(default_factory=dict)
    convex_mirrors: dict[int, int] = field(default_factory=dict)

    def object_type(self, object_index: int) -> int:
        if object_index < 0 or object_index >= len(self.manifest):
            raise GenerationError(
                f"{self.source_package}: PhysX object index {object_index} is out of range"
            )
        return self.manifest[object_index].concrete_type


def game_package_header(policy: SourcePolicy, package_name: str) -> Path:
    if not package_name.startswith("/Game/"):
        raise GenerationError(f"not a /Game package: {package_name}")
    relative = package_name[len("/Game/") :]
    if not relative or ".." in Path(relative).parts:
        raise GenerationError(f"invalid package name: {package_name}")
    return policy.root / "DeltaForce" / "Content" / Path(relative + ".uasset")


def resolve_physx_package_header(
    policy: SourcePolicy, package_name: str, object_name: str
) -> Path:
    """Resolve a logical PhysXShared package to its ID-suffixed cooked file.

    The imports deliberately use the logical body-setup package name, while the
    extracted cook names the physical file ``<object>_<decimal-id>.uasset``.
    Resolution is constrained to the imported package's exact parent directory
    and is verified against the package export below.
    """

    direct = game_package_header(policy, package_name)
    if direct.is_file():
        return direct
    directory = direct.parent
    if not directory.is_dir():
        raise GenerationError(f"missing PhysXShared directory: {directory}")
    prefix = direct.stem + "_"
    candidates = sorted(
        path
        for path in directory.glob(prefix + "*.uasset")
        if path.stem.startswith(prefix) and path.stem[len(prefix) :].isdigit()
    )
    if len(candidates) != 1:
        raise GenerationError(
            f"{package_name}/{object_name}: expected one ID-suffixed cooked body setup, "
            f"found {len(candidates)}"
        )
    return candidates[0]


def extract_physx_blob(package: UEPackage) -> bytes:
    candidates: list[tuple[int, int, int]] = []
    for export_index, export in enumerate(package.exports):
        if export.serial_size == 0:
            continue
        view = package.export_view(export_index)
        data = bytes(view.data)
        cursor = 0
        while True:
            sebd = data.find(PHYSX_MAGIC, cursor)
            if sebd < 0:
                break
            cursor = sebd + 1
            if sebd < 8:
                continue
            element_size = view.u32(sebd - 8, "PhysX bulk element size")
            blob_size = view.u32(sebd - 4, "PhysX bulk byte count")
            if element_size != 1 or blob_size < 32:
                continue
            end = sebd + blob_size
            if end >= len(data):
                continue
            if data[sebd + 16 : sebd + 20] != PHYSX_PLATFORM:
                continue
            if data[end] != 2:
                continue
            global_end = (
                export.serial_offset - package.total_header_size + end + 1
            )
            if package.export_data.bytes(
                global_end, 4, "package tag after PhysX bulk"
            ) != UE_PACKAGE_TAG:
                continue
            candidates.append((export_index, sebd, blob_size))
    if len(candidates) != 1:
        raise GenerationError(
            f"{package.context}: expected exactly one bounded ANDR SEBD bulk, found {len(candidates)}"
        )
    export_index, sebd, blob_size = candidates[0]
    view = package.export_view(export_index)
    blob = view.bytes(sebd, blob_size, "PhysX SEBD blob")
    # PxSerialization requires the destination allocation to be 128-byte aligned.
    # Python parsing uses relative offsets and never passes this allocation to PhysX;
    # preserving the exact bytes and alignments in the blob is therefore sufficient.
    return blob


class PhysXCollectionParser:
    def __init__(self, blob: bytes, source_package: str) -> None:
        self.blob = blob
        self.source_package = source_package
        self.view = BinaryView(blob, f"{source_package}:SEBD")
        self.manifest: list[PxManifestEntry] = []
        self.imports: list[PxImportReference] = []
        self.exports: list[PxExportReference] = []
        self.pointer_references: dict[int, PxReference] = {}
        self.index_references: dict[tuple[int, int], PxReference] = {}
        self.object_base = 0
        self.object_end = 0
        self._rigid_shape_tokens: dict[int, tuple[int, ...]] = {}

    def parse(self) -> PhysXCollection:
        self._parse_tables()
        collection = PhysXCollection(
            self.source_package,
            sha256_hex(self.blob),
            tuple(self.manifest),
            tuple(self.imports),
            tuple(self.exports),
            dict(self.pointer_references),
            dict(self.index_references),
        )
        self._walk_extra_data(collection)
        self._parse_shapes_and_rigids(collection)
        if len(collection.rigid_statics) != 1:
            fail(
                self.view.context,
                self.object_base,
                f"expected one NpRigidStatic, found {len(collection.rigid_statics)}",
            )
        self._pair_convex_mirrors(collection)
        return collection

    def _align(self, offset: int, alignment: int = PHYSX_SERIAL_ALIGN) -> int:
        aligned = align_up(offset, alignment)
        self.view.require(offset, aligned - offset, f"{alignment}-byte alignment padding")
        return aligned

    def _parse_tables(self) -> None:
        if self.view.bytes(0, 4, "SEBD magic") != PHYSX_MAGIC:
            fail(self.view.context, 0, "invalid SEBD magic")
        if self.view.u32(4, "PhysX version") != PHYSX_VERSION:
            fail(self.view.context, 4, "unexpected PhysX version")
        if self.view.u32(8, "PhysX binary version") != PHYSX_BINARY_VERSION:
            fail(self.view.context, 8, "unexpected PhysX binary version")
        if self.view.u32(12, "PhysX build number") != 0:
            fail(self.view.context, 12, "unexpected PhysX build number")
        if self.view.bytes(16, 4, "PhysX platform") != PHYSX_PLATFORM:
            fail(self.view.context, 16, "SEBD is not the ANDR platform")
        if self.view.u32(20, "marked-padding flag") != 1:
            fail(self.view.context, 20, "SEBD marked-padding flag is not enabled")

        cursor = self._align(24)
        object_count = self.view.u32(cursor, "collection object count")
        checked_count(object_count, 100_000, "PhysX object count")
        cursor += 4

        cursor = self._align(cursor)
        manifest_count = self.view.u32(cursor, "manifest count")
        cursor += 4
        if manifest_count != object_count:
            fail(self.view.context, cursor - 4, "manifest/object count mismatch")
        for index in range(manifest_count):
            offset = self.view.u32(cursor, f"manifest[{index}] offset")
            concrete_type = self.view.u16(cursor + 4, f"manifest[{index}] type")
            if concrete_type not in PX_CLASS_SIZES:
                fail(self.view.context, cursor + 4, f"unsupported PhysX type {concrete_type}")
            self.manifest.append(PxManifestEntry(offset, concrete_type))
            cursor += 8
        self.object_end = self.view.u32(cursor, "manifest object-buffer end")
        cursor += 4

        expected_offset = 0
        for index, entry in enumerate(self.manifest):
            if entry.offset != expected_offset:
                fail(
                    self.view.context,
                    cursor,
                    f"manifest[{index}] offset {entry.offset} != expected {expected_offset}",
                )
            expected_offset += align_up(PX_CLASS_SIZES[entry.concrete_type], 16)
        if self.object_end != expected_offset:
            fail(self.view.context, cursor - 4, "manifest end offset is inconsistent")

        cursor = self._align(cursor)
        import_count = self.view.u32(cursor, "PhysX import count")
        checked_count(import_count, 100_000, "PhysX import count")
        cursor += 4
        for index in range(import_count):
            serial_id = self.view.u64(cursor, f"import[{index}] id")
            concrete_type = self.view.u16(cursor + 8, f"import[{index}] type")
            if serial_id == 0:
                fail(self.view.context, cursor, "zero PhysX import id")
            self.imports.append(PxImportReference(serial_id, concrete_type))
            cursor += 16

        cursor = self._align(cursor)
        export_count = self.view.u32(cursor, "PhysX export count")
        checked_count(export_count, object_count, "PhysX export count")
        cursor += 4
        export_ids: set[int] = set()
        export_objects: set[int] = set()
        for index in range(export_count):
            serial_id = self.view.u64(cursor, f"export[{index}] id")
            object_index = self.view.u32(cursor + 8, f"export[{index}] object index")
            if serial_id == 0 or serial_id in export_ids:
                fail(self.view.context, cursor, "invalid/duplicate PhysX export id")
            if object_index >= object_count or object_index & 0x80000000:
                fail(self.view.context, cursor + 8, "invalid PhysX export object index")
            if object_index in export_objects:
                fail(self.view.context, cursor + 8, "duplicate PhysX exported object")
            export_ids.add(serial_id)
            export_objects.add(object_index)
            self.exports.append(PxExportReference(serial_id, object_index))
            cursor += 16

        cursor = self._align(cursor)
        pointer_count = self.view.u32(cursor, "pointer-reference count")
        checked_count(pointer_count, 1_000_000, "pointer-reference count")
        cursor += 4
        for index in range(pointer_count):
            token = self.view.u64(cursor, f"pointer-reference[{index}] token")
            kind = self.view.u32(cursor + 8, f"pointer-reference[{index}] kind")
            raw_index = self.view.u32(cursor + 12, f"pointer-reference[{index}] object")
            if kind != PHYSX_PTR_KIND:
                fail(self.view.context, cursor + 8, f"unexpected pointer-reference kind 0x{kind:x}")
            reference = self._decode_reference(raw_index, cursor + 12)
            if token == 0 or token in self.pointer_references:
                fail(self.view.context, cursor, "invalid/duplicate pointer-reference token")
            self.pointer_references[token] = reference
            cursor += 16

        index_count = self.view.u32(cursor, "index-reference count")
        checked_count(index_count, 1_000_000, "index-reference count")
        cursor += 4
        for index in range(index_count):
            token = self.view.u32(cursor, f"index-reference[{index}] token")
            kind = self.view.u32(cursor + 4, f"index-reference[{index}] kind")
            raw_index = self.view.u32(cursor + 8, f"index-reference[{index}] object")
            key = (token, kind)
            if key in self.index_references:
                fail(self.view.context, cursor, "duplicate index-reference token/kind")
            self.index_references[key] = self._decode_reference(raw_index, cursor + 8)
            cursor += 12

        self.object_base = self._align(cursor)
        self.view.require(self.object_base, self.object_end, "PhysX object buffer")

    def _decode_reference(self, raw_index: int, offset: int) -> PxReference:
        external = bool(raw_index & 0x80000000)
        index = raw_index & 0x7FFFFFFF
        limit = len(self.imports) if external else len(self.manifest)
        if index >= limit:
            fail(self.view.context, offset, "PhysX reference object index is out of range")
        return PxReference(index, external)

    def _object_view(self, object_index: int) -> BinaryView:
        entry = self.manifest[object_index]
        size = PX_CLASS_SIZES[entry.concrete_type]
        start = self.object_base + entry.offset
        return BinaryView(
            self.view.data[start : start + size],
            f"{self.source_package}:SEBD:object[{object_index}]/type{entry.concrete_type}",
        )

    def _resolve_pointer(
        self, token: int, offset: int, expected_type: int
    ) -> int:
        reference = self.pointer_references.get(token)
        if reference is None:
            fail(self.view.context, offset, f"unregistered PhysX pointer token 0x{token:x}")
        if reference.external:
            fail(self.view.context, offset, "geometry/shape pointer resolves externally")
        actual_type = self.manifest[reference.index].concrete_type
        if actual_type != expected_type:
            fail(
                self.view.context,
                offset,
                f"pointer type {actual_type} != expected {expected_type}",
            )
        return reference.index

    def _read_exported_name(self, cursor: int, object_name_pointer: int) -> int:
        length = self.view.u32(cursor, "PhysX exported name length")
        checked_count(length, 1 << 20, "PhysX exported name length")
        self.view.require(cursor + 4, length, "PhysX exported name")
        if length:
            raw = self.view.bytes(cursor + 4, length, "PhysX exported name")
            if not raw.endswith(b"\0"):
                fail(self.view.context, cursor + 4, "unterminated PhysX exported name")
        # exportNames=false is used by this cook, so both null and non-null source
        # pointers legitimately serialize a zero length.
        del object_name_pointer
        return cursor + 4 + length

    def _walk_extra_data(self, collection: PhysXCollection) -> None:
        cursor = self.object_base + self.object_end
        for object_index, entry in enumerate(self.manifest):
            cursor = self._align(cursor)
            obj = self._object_view(object_index)
            if entry.concrete_type == PX_HEIGHTFIELD:
                cursor = self._parse_height_field_extra(collection, object_index, obj, cursor)
            elif entry.concrete_type == PX_CONVEX_MESH:
                cursor = self._parse_convex_extra(collection, object_index, obj, cursor)
            elif entry.concrete_type == PX_RTREE_TRIANGLE_MESH:
                cursor = self._parse_triangle_extra(collection, object_index, obj, cursor)
            elif entry.concrete_type == PX_RIGID_STATIC:
                cursor = self._parse_rigid_extra(object_index, obj, cursor)
            elif entry.concrete_type == PX_SHAPE:
                cursor = self._parse_shape_extra(obj, cursor)
            elif entry.concrete_type == PX_MATERIAL:
                pass
            else:  # guarded by the manifest parser
                fail(self.view.context, cursor, f"unhandled PhysX type {entry.concrete_type}")
        if cursor != len(self.blob):
            fail(
                self.view.context,
                cursor,
                f"PhysX extra-data endpoint 0x{cursor:x} != bulk endpoint 0x{len(self.blob):x}",
            )

    def _parse_triangle_extra(
        self,
        collection: PhysXCollection,
        object_index: int,
        obj: BinaryView,
        cursor: int,
    ) -> int:
        vertex_count = obj.u32(28, "triangle vertex count")
        triangle_count = obj.u32(32, "triangle count")
        checked_count(vertex_count, 4_000_000, "triangle vertex count")
        checked_count(triangle_count, 4_000_000, "triangle count")
        if vertex_count < 3 or triangle_count < 1:
            fail(obj.context, 28, "empty triangle mesh")
        if obj.u64(40, "triangle vertex pointer") == 0 or obj.u64(48, "index pointer") == 0:
            fail(obj.context, 40, "triangle mesh has null core arrays")
        source_flags = obj.u8(92, "triangle flags")
        if source_flags & ~0x02:
            fail(obj.context, 92, f"unknown triangle flags 0x{source_flags:x}")
        index_size = 2 if source_flags & 0x02 else 4
        total_pages = obj.u32(272, "RTree total pages")
        checked_count(total_pages, 10_000_000, "RTree page count")

        cursor = self._align(cursor, PHYSX_FILE_ALIGN)
        self.view.require(cursor, total_pages * 112, "RTree pages")
        cursor += total_pages * 112

        cursor = self._align(cursor)
        vertices = self.view.bytes(cursor, vertex_count * 12, "triangle vertices")
        for vertex_index, value in enumerate(struct.iter_unpack("<3f", vertices)):
            if not finite(value):
                fail(self.view.context, cursor + vertex_index * 12, "non-finite triangle vertex")
        cursor += len(vertices)

        cursor = self._align(cursor)
        indices = self.view.bytes(
            cursor, triangle_count * 3 * index_size, "triangle indices"
        )
        index_format = "<H" if index_size == 2 else "<I"
        for flat_index, (value,) in enumerate(struct.iter_unpack(index_format, indices)):
            if value >= vertex_count:
                fail(
                    self.view.context,
                    cursor + flat_index * index_size,
                    f"triangle index {value} >= vertex count {vertex_count}",
                )
        cursor += len(indices)

        optional = (
            (obj.u64(80, "extra-triangle-data pointer"), triangle_count, "extra triangle data"),
            (obj.u64(96, "material-index pointer"), triangle_count * 2, "triangle materials"),
            (obj.u64(104, "face-remap pointer"), triangle_count * 4, "face remap"),
            (obj.u64(112, "adjacency pointer"), triangle_count * 12, "triangle adjacency"),
        )
        for pointer, byte_count, description in optional:
            if pointer:
                cursor = self._align(cursor)
                self.view.require(cursor, byte_count, description)
                cursor += byte_count

        dfcol_flags = (0x02 if index_size == 2 else 0) | (
            0x04 if optional[-1][0] else 0
        )
        key = hashlib.sha256(
            struct.pack("<III", vertex_count, triangle_count, dfcol_flags)
            + vertices
            + indices
        ).digest()
        collection.triangles[object_index] = TriangleMesh(
            object_index,
            vertex_count,
            triangle_count,
            dfcol_flags,
            vertices,
            indices,
            key,
        )
        return cursor

    def _parse_convex_extra(
        self,
        collection: PhysXCollection,
        object_index: int,
        obj: BinaryView,
        cursor: int,
    ) -> int:
        edge_word = obj.u16(68, "convex edge word")
        edge_count = edge_word & 0x7FFF
        vertex_count = obj.u8(70, "convex vertex count")
        polygon_count = obj.u8(71, "convex polygon count")
        flat_word = obj.u32(104, "convex flat-index count")
        flat_count = flat_word & 0x7FFFFFFF
        if not (4 <= vertex_count <= 255 and 4 <= polygon_count <= 255):
            fail(obj.context, 70, "invalid convex vertex/polygon count")
        if flat_count < polygon_count * 3 or flat_count > 4096:
            fail(obj.context, 104, "invalid convex flat-index count")
        if obj.u64(72, "convex polygon-buffer pointer") == 0:
            fail(obj.context, 72, "null convex polygon buffer")

        polygon_bytes = polygon_count * 20
        vertex_bytes = vertex_count * 12
        buffer_size = (
            polygon_bytes
            + vertex_bytes
            + edge_count * 2
            + vertex_count * 3
            + (edge_count * 4 if edge_word & 0x8000 else 0)
            + flat_count
        )
        buffer_size = align_up(buffer_size, 4)
        cursor = self._align(cursor)
        raw = self.view.bytes(cursor, buffer_size, "convex hull buffer")
        raw_view = BinaryView(raw, f"{obj.context}:convex-buffer")
        vertices_offset = polygon_bytes
        vertices = raw_view.bytes(vertices_offset, vertex_bytes, "convex vertices")
        for vertex_index, value in enumerate(struct.iter_unpack("<3f", vertices)):
            if not finite(value):
                fail(raw_view.context, vertices_offset + vertex_index * 12, "non-finite convex vertex")

        flat_offset = (
            polygon_bytes
            + vertex_bytes
            + edge_count * 2
            + vertex_count * 3
            + (edge_count * 4 if edge_word & 0x8000 else 0)
        )
        flat_indices = raw_view.bytes(flat_offset, flat_count, "convex flat indices")
        if any(value >= vertex_count for value in flat_indices):
            fail(raw_view.context, flat_offset, "convex flat index is out of range")
        covered = bytearray(flat_count)
        polygon_vertices = 0
        for polygon_index in range(polygon_count):
            polygon = polygon_index * 20
            first = raw_view.u16(polygon + 16, f"polygon[{polygon_index}] first index")
            count = raw_view.u8(polygon + 18, f"polygon[{polygon_index}] vertex count")
            if count < 3 or first + count > flat_count:
                fail(raw_view.context, polygon + 16, "invalid convex polygon index range")
            if any(covered[first : first + count]):
                fail(raw_view.context, polygon + 16, "overlapping convex polygon index ranges")
            covered[first : first + count] = b"\x01" * count
            polygon_vertices += count
        if polygon_vertices != flat_count or not all(covered):
            fail(raw_view.context, flat_offset, "convex polygon indices do not cover flat buffer")
        cursor += buffer_size

        if obj.u64(112, "BigConvexData pointer"):
            cursor = self._align(cursor)
            big_offset = cursor
            self.view.require(big_offset, 48, "BigConvexData")
            sample_count = self.view.u16(big_offset + 2, "BigConvexData sample count")
            sample_pointer = self.view.u64(big_offset + 8, "BigConvexData sample pointer")
            big_vertex_count = self.view.u32(big_offset + 16, "BigConvexData vertex count")
            adjacent_count = self.view.u32(big_offset + 20, "BigConvexData adjacency count")
            valency_pointer = self.view.u64(big_offset + 24, "BigConvexData valency pointer")
            adjacent_pointer = self.view.u64(big_offset + 32, "BigConvexData adjacency pointer")
            cursor += 48
            if sample_pointer:
                cursor = self._align(cursor)
                self.view.require(cursor, sample_count * 2, "BigConvexData samples")
                cursor += sample_count * 2
            elif sample_count:
                fail(self.view.context, big_offset + 2, "BigConvexData samples have null pointer")
            if valency_pointer:
                if adjacent_count and not adjacent_pointer:
                    fail(self.view.context, big_offset + 32, "null BigConvex adjacency pointer")
                cursor = self._align(cursor)
                byte_count = align_up(big_vertex_count, 4) * 4 + adjacent_count
                self.view.require(cursor, byte_count, "BigConvexData valencies/adjacency")
                cursor += byte_count
            elif big_vertex_count or adjacent_count or adjacent_pointer:
                fail(self.view.context, big_offset + 16, "inconsistent BigConvexData valencies")

        key = hashlib.sha256(
            struct.pack("<III", vertex_count, flat_count, polygon_count)
            + vertices
            + flat_indices
        ).digest()
        collection.convexes[object_index] = ConvexMesh(
            object_index,
            vertex_count,
            polygon_count,
            flat_count,
            vertices,
            flat_indices,
            key,
        )
        return cursor

    def _parse_height_field_extra(
        self,
        collection: PhysXCollection,
        object_index: int,
        obj: BinaryView,
        cursor: int,
    ) -> int:
        rows = obj.u32(56, "height-field rows")
        columns = obj.u32(60, "height-field columns")
        sample_stride = obj.u32(104, "height-field sample stride")
        sample_count = obj.u32(108, "height-field sample count")
        source_flags = obj.u16(96, "height-field source flags")
        source_format = obj.u32(100, "height-field source format")
        if rows < 2 or columns < 2 or rows > 65536 or columns > 65536:
            fail(obj.context, 56, "invalid height-field dimensions")
        if sample_count != rows * columns:
            fail(obj.context, 108, "height-field sample count mismatch")
        if sample_stride != 4 or source_format != 1:
            fail(obj.context, 100, "unexpected height-field sample layout")
        if obj.u64(80, "height-field sample pointer") == 0:
            fail(obj.context, 80, "null height-field sample pointer")
        cursor = self._align(cursor)
        samples = self.view.bytes(cursor, sample_count * 4, "height-field samples")
        cursor += len(samples)
        key = hashlib.sha256(
            struct.pack("<IIH", rows, columns, source_flags) + samples
        ).digest()
        collection.height_fields[object_index] = HeightFieldSource(
            object_index, rows, columns, source_flags, samples, key
        )
        return cursor

    def _parse_rigid_extra(self, object_index: int, obj: BinaryView, cursor: int) -> int:
        shape_count = obj.u16(48, "rigid shape count")
        scene_query_count = obj.u16(64, "rigid scene-query count")
        if shape_count < 1 or shape_count != scene_query_count:
            fail(obj.context, 48, "rigid shape/scene-query counts differ or are zero")
        if obj.u64(32, "rigid connector pointer") != 0:
            fail(obj.context, 32, "NpRigidStatic connector arrays are unsupported")
        if shape_count == 1:
            shape_tokens = (obj.u64(40, "single rigid shape token"),)
        else:
            cursor = self._align(cursor)
            self.view.require(cursor, shape_count * 8, "rigid shape pointer table")
            shape_tokens = struct.unpack_from(f"<{shape_count}Q", self.view.data, cursor)
            cursor += shape_count * 8
        if scene_query_count > 1:
            cursor = self._align(cursor)
            self.view.require(cursor, scene_query_count * 8, "rigid scene-query table")
            cursor += scene_query_count * 8
        if not all(shape_tokens) or len(set(shape_tokens)) != len(shape_tokens):
            fail(obj.context, 40, "invalid/duplicate rigid shape tokens")
        self._rigid_shape_tokens[object_index] = tuple(shape_tokens)
        return self._read_exported_name(cursor, obj.u64(24, "rigid name pointer"))

    def _parse_shape_extra(self, obj: BinaryView, cursor: int) -> int:
        geometry_type = obj.u32(152, "shape geometry type")
        if geometry_type == PX_GEOM_TRIANGLE:
            material_count = obj.u16(224, "triangle shape material count")
            material_pointer = obj.u64(216, "triangle shape material pointer")
        elif geometry_type == PX_GEOM_HEIGHTFIELD:
            material_count = obj.u16(200, "height-field shape material count")
            material_pointer = obj.u64(192, "height-field shape material pointer")
        elif geometry_type in (PX_GEOM_BOX, PX_GEOM_CONVEX):
            material_count = 0
            material_pointer = 0
        else:
            fail(obj.context, 152, f"unsupported shape geometry type {geometry_type}")
        if geometry_type in (PX_GEOM_TRIANGLE, PX_GEOM_HEIGHTFIELD):
            if material_count < 1 or not material_pointer:
                fail(obj.context, 192, "mesh shape has no material table")
            cursor = self._align(cursor)
            self.view.require(cursor, material_count * 2, "shape material table")
            cursor += material_count * 2
        return self._read_exported_name(cursor, obj.u64(256, "shape name pointer"))

    def _parse_shapes_and_rigids(self, collection: PhysXCollection) -> None:
        for object_index, entry in enumerate(self.manifest):
            if entry.concrete_type != PX_SHAPE:
                continue
            obj = self._object_view(object_index)
            actor_object = self._resolve_pointer(
                obj.u64(40, "shape actor token"), 40, PX_RIGID_STATIC
            )
            shape_flags = obj.u8(144, "shape flags")
            query_filter = struct.unpack_from("<4I", obj.data, 80)
            exclusive_actor_count = obj.u32(264, "shape exclusive/actor count")
            if exclusive_actor_count != 0x80000001:
                fail(
                    obj.context,
                    264,
                    f"unexpected shape exclusive/actor count 0x{exclusive_actor_count:x}",
                )
            local_pose = Transform(
                obj.quat(112, "shape local-pose rotation"),
                obj.vec3(128, "shape local-pose position"),
            )
            geometry_type = obj.u32(152, "shape geometry type")
            mesh_scale = IDENTITY_MESH_SCALE
            geometry_object: int | None = None
            box: tuple[float, float, float] | None = None
            height_scale: float | None = None
            row_scale: float | None = None
            column_scale: float | None = None
            geometry_flags = 0
            if geometry_type == PX_GEOM_BOX:
                box = obj.vec3(156, "box half extents")
                if any(component <= 0.0 for component in box):
                    fail(obj.context, 156, f"non-positive box half extents {box!r}")
            elif geometry_type == PX_GEOM_CONVEX:
                mesh_scale = MeshScale(
                    obj.vec3(156, "convex mesh scale"),
                    obj.quat(168, "convex scale rotation"),
                )
                token = obj.u64(184, "convex mesh token")
                geometry_object = self._resolve_pointer(token, 184, PX_CONVEX_MESH)
                geometry_flags = obj.u8(192, "convex geometry flags")
            elif geometry_type == PX_GEOM_TRIANGLE:
                mesh_scale = MeshScale(
                    obj.vec3(156, "triangle mesh scale"),
                    obj.quat(168, "triangle scale rotation"),
                )
                geometry_flags = obj.u8(184, "triangle geometry flags")
                token = obj.u64(192, "triangle mesh token")
                geometry_object = self._resolve_pointer(token, 192, PX_RTREE_TRIANGLE_MESH)
            elif geometry_type == PX_GEOM_HEIGHTFIELD:
                token = obj.u64(160, "height-field token")
                geometry_object = self._resolve_pointer(token, 160, PX_HEIGHTFIELD)
                height_scale = obj.f32(168, "height scale")
                row_scale = obj.f32(172, "row scale")
                column_scale = obj.f32(176, "column scale")
                geometry_flags = obj.u8(180, "height-field geometry flags")
                scales = (height_scale, row_scale, column_scale)
                if not finite(scales) or any(value <= 0.0 for value in scales):
                    fail(obj.context, 168, f"invalid height-field scales {scales!r}")
            else:
                fail(obj.context, 152, f"unsupported shape geometry type {geometry_type}")
            collection.shapes[object_index] = PxShapeRecord(
                object_index,
                actor_object,
                shape_flags,
                query_filter,
                exclusive_actor_count,
                geometry_type,
                local_pose,
                mesh_scale,
                geometry_object,
                box,
                height_scale,
                row_scale,
                column_scale,
                geometry_flags,
            )

        for object_index, shape_tokens in self._rigid_shape_tokens.items():
            obj = self._object_view(object_index)
            # NpRigidStatic.mRigidStatic(+96) -> Scb::RigidStatic.mStatic(+32)
            # -> Sc::StaticCore.mCore(+16) -> PxsRigidCore.body2World(+0).
            global_pose = Transform(
                obj.quat(144, "rigid global-pose rotation"),
                obj.vec3(160, "rigid global-pose position"),
            )
            shape_indices = tuple(
                self._resolve_pointer(token, 40, PX_SHAPE) for token in shape_tokens
            )
            if len(set(shape_indices)) != len(shape_indices):
                fail(obj.context, 40, "rigid resolves duplicate shapes")
            collection.rigid_statics[object_index] = PxRigidStaticRecord(
                object_index, global_pose, shape_indices
            )

        assigned_shapes: dict[int, int] = {}
        for rigid_index, rigid in collection.rigid_statics.items():
            for shape_index in rigid.shape_indices:
                previous = assigned_shapes.setdefault(shape_index, rigid_index)
                if previous != rigid_index:
                    fail(
                        self.view.context,
                        self.object_base + self.manifest[rigid_index].offset,
                        f"shape {shape_index} is assigned to multiple rigid actors",
                    )
                shape = collection.shapes.get(shape_index)
                if shape is None or shape.actor_object_index != rigid_index:
                    fail(
                        self.view.context,
                        self.object_base + self.manifest[shape_index].offset,
                        f"shape {shape_index} actor back-reference is inconsistent",
                    )
        if set(assigned_shapes) != set(collection.shapes):
            missing = sorted(set(collection.shapes) - set(assigned_shapes))
            fail(
                self.view.context,
                self.object_base,
                f"{len(missing)} shapes are not owned by a rigid actor",
            )

    def _pair_convex_mirrors(self, collection: PhysXCollection) -> None:
        """Pair every shape-referenced convex with UE's unreferenced NegX cook."""

        rigid = next(iter(collection.rigid_statics.values()))
        convex_shapes = [
            collection.shapes[shape_index]
            for shape_index in rigid.shape_indices
            if collection.shapes[shape_index].geometry_type == PX_GEOM_CONVEX
        ]
        normal_indices = [shape.geometry_object_index for shape in convex_shapes]
        if any(index is None for index in normal_indices):
            raise AssertionError("convex shape has no geometry object")
        normals = [int(index) for index in normal_indices]
        if len(normals) != len(set(normals)):
            fail(self.view.context, self.object_base, "a normal convex is used by multiple shapes")
        normal_set = set(normals)
        mirrored_candidates = [
            object_index
            for object_index, entry in enumerate(self.manifest)
            if entry.concrete_type == PX_CONVEX_MESH and object_index not in normal_set
        ]
        if set(collection.convexes) != normal_set | set(mirrored_candidates):
            fail(self.view.context, self.object_base, "convex object graph is incomplete")

        required_normals = {
            int(shape.geometry_object_index)
            for shape in convex_shapes
            if selected_physx_shape(shape) and shape.geometry_object_index is not None
        }
        used_mirrors: set[int] = set()
        for normal_index in normals:
            normal = collection.convexes[normal_index]
            expected_vertices = Counter(
                (-x, y, z) for x, y, z in struct.iter_unpack("<3f", normal.vertices)
            )
            matches = [
                mirrored_index
                for mirrored_index in mirrored_candidates
                if mirrored_index not in used_mirrors
                and expected_vertices
                == Counter(
                    struct.iter_unpack(
                        "<3f", collection.convexes[mirrored_index].vertices
                    )
                )
            ]
            if len(matches) == 1:
                mirrored_index = matches[0]
                collection.convex_mirrors[normal_index] = mirrored_index
                used_mirrors.add(mirrored_index)
            elif normal_index in required_normals:
                fail(
                    self.view.context,
                    self.object_base + self.manifest[normal_index].offset,
                    f"selected convex {normal_index} has {len(matches)} X mirrors",
                )


def load_physx_collection(
    policy: SourcePolicy, package_name: str, object_name: str
) -> PhysXCollection:
    header = resolve_physx_package_header(policy, package_name, object_name)
    package = UEPackage.load(policy, header)
    matching_indices = [
        index
        for index, export in enumerate(package.exports)
        if export.object_name.display == object_name
    ]
    if len(matching_indices) != 1:
        raise GenerationError(
            f"{header}: expected one exported body setup named {object_name}, "
            f"found {len(matching_indices)}"
        )
    matching_export = package.exports[matching_indices[0]]
    if package.package_index_name(matching_export.class_index) != "PhysXSerialBodySetup":
        raise GenerationError(
            f"{header}: {object_name} is not a PhysXSerialBodySetup export"
        )
    blob = extract_physx_blob(package)
    return PhysXCollectionParser(blob, package_name).parse()


@dataclass(frozen=True)
class HeightFieldRecord:
    rows: int
    columns: int
    height_scale: float
    row_scale: float
    column_scale: float
    flags: int
    samples: bytes
    content_key: bytes


@dataclass(frozen=True)
class BoxRecord:
    half_extents: tuple[float, float, float]
    content_key: bytes


@dataclass(frozen=True)
class ActorRecord:
    actor_pose: Transform
    geometry_type: int
    geometry_scale: tuple[float, float, float]
    scale_rotation: tuple[float, float, float, float]
    local_pose: Transform
    geometry_id: int
    provenance: str = field(compare=False, default="")


@dataclass(frozen=True)
class PendingActor:
    actor_pose: Transform
    geometry_type: int
    geometry_scale: tuple[float, float, float]
    scale_rotation: tuple[float, float, float, float]
    local_pose: Transform
    geometry_key: bytes
    provenance: str


@dataclass(frozen=True)
class DFCOLScene:
    triangles: tuple[TriangleMesh, ...]
    height_fields: tuple[HeightFieldRecord, ...]
    boxes: tuple[BoxRecord, ...]
    convexes: tuple[ConvexMesh, ...]
    actors: tuple[ActorRecord, ...]


@dataclass(frozen=True)
class DFCOLStats:
    triangle_meshes: int
    height_fields: int
    boxes: int
    convex_meshes: int
    actors: int
    payload_bytes: int
    file_bytes: int
    payload_crc32: int
    header_crc32: int


def _geometry_record_payload(record: object) -> bytes:
    """Return exactly the bytes that identify one type-local geometry record."""

    if isinstance(record, TriangleMesh):
        return (
            struct.pack(
                "<III", record.vertex_count, record.triangle_count, record.flags
            )
            + record.vertices
            + record.indices
        )
    if isinstance(record, HeightFieldRecord):
        return (
            struct.pack(
                "<IIfffB3x",
                record.rows,
                record.columns,
                record.height_scale,
                record.row_scale,
                record.column_scale,
                record.flags,
            )
            + record.samples
        )
    if isinstance(record, BoxRecord):
        return struct.pack("<3f", *record.half_extents)
    if isinstance(record, ConvexMesh):
        return (
            struct.pack(
                "<III",
                record.vertex_count,
                record.flat_index_count,
                record.polygon_count,
            )
            + record.vertices
            + record.flat_indices
        )
    raise TypeError(f"unsupported geometry record {type(record).__name__}")


def convex_scale_policy(
    scale: tuple[float, float, float],
) -> tuple[bool, tuple[float, float, float, float]]:
    """Mirror choice and UE negative-scale compensation for a convex shape.

    This is the PhysX UE4.26 ``CalcMeshNegScaleCompensation`` policy.  The
    mirrored convex is selected for a negative determinant; the 180-degree
    compensation makes the remaining positive PxMeshScale reproduce the
    original component signs.
    """

    sx, sy, sz = scale
    if sy > 0.0:
        compensation = (
            (0.0, 0.0, 0.0, 1.0)
            if sz > 0.0
            else (0.0, 1.0, 0.0, 0.0)
        )
    else:
        compensation = (
            (0.0, 0.0, 1.0, 0.0)
            if sz > 0.0
            else (1.0, 0.0, 0.0, 0.0)
        )
    determinant = f32(f32(sx * sy) * sz)
    return determinant < 0.0, compensation


def selected_physx_shape(shape: PxShapeRecord) -> bool:
    """Match the project's live PhysX world-geometry selection policy."""

    if shape.geometry_type == PX_GEOM_TRIANGLE:
        return bool(shape.shape_flags & 0x03)
    if shape.shape_flags not in (10, 11):
        return False
    if shape.geometry_type == PX_GEOM_HEIGHTFIELD:
        return True
    if shape.geometry_type not in (PX_GEOM_BOX, PX_GEOM_CONVEX):
        return False
    _, word1, word2, word3 = shape.query_filter
    return ((word1 >> 24) & 0xFF) != 0x7F and word2 == 0 and word3 == 19


def pack_actor(actor: ActorRecord) -> bytes:
    if actor.geometry_type not in (
        DFCOL_TRIANGLE,
        DFCOL_HEIGHTFIELD,
        DFCOL_BOX,
        DFCOL_CONVEX,
    ):
        raise GenerationError(f"invalid DFCOL geometry type {actor.geometry_type}")
    values = (
        actor.actor_pose.rotation
        + actor.actor_pose.position
        + actor.geometry_scale
        + actor.scale_rotation
        + actor.local_pose.rotation
        + actor.local_pose.position
    )
    if not finite(values):
        raise GenerationError(f"non-finite actor {actor.provenance}")
    if not quaternion_sane(actor.actor_pose.rotation):
        raise GenerationError(f"invalid actor rotation {actor.provenance}")
    if not quaternion_sane(actor.scale_rotation):
        raise GenerationError(f"invalid scale rotation {actor.provenance}")
    if not quaternion_sane(actor.local_pose.rotation):
        raise GenerationError(f"invalid local-pose rotation {actor.provenance}")
    packed = struct.pack(
        "<4f3fB3x3f4f4f3fI",
        *normalize_quaternion(actor.actor_pose.rotation),
        *actor.actor_pose.position,
        actor.geometry_type,
        *actor.geometry_scale,
        *normalize_quaternion(actor.scale_rotation),
        *normalize_quaternion(actor.local_pose.rotation),
        *actor.local_pose.position,
        actor.geometry_id,
    )
    if len(packed) != DFCOL_ACTOR_SIZE:
        raise AssertionError(f"internal actor size {len(packed)} != {DFCOL_ACTOR_SIZE}")
    return packed


def _assert_unique_keys(records: Sequence[object], description: str) -> None:
    keys = [getattr(record, "content_key") for record in records]
    if len(keys) != len(set(keys)):
        raise GenerationError(f"{description} pool is not content-deduplicated")
    if keys != sorted(keys):
        raise GenerationError(f"{description} pool is not deterministically sorted")


def serialize_dfcol(scene: DFCOLScene) -> tuple[bytes, DFCOLStats]:
    counts = (
        len(scene.triangles),
        len(scene.height_fields),
        len(scene.boxes),
        len(scene.convexes),
        len(scene.actors),
    )
    for value, description, maximum in zip(
        counts,
        ("triangle meshes", "height fields", "boxes", "convex meshes", "actors"),
        (100_000, 100_000, 100_000, 100_000, 1_000_000),
        strict=True,
    ):
        checked_count(value, maximum, description)
    if not scene.actors:
        raise GenerationError("refusing to write a DFCOL with no actors")
    _assert_unique_keys(scene.triangles, "triangle")
    _assert_unique_keys(scene.height_fields, "height-field")
    _assert_unique_keys(scene.boxes, "box")
    _assert_unique_keys(scene.convexes, "convex")

    payload = bytearray()
    for mesh in scene.triangles:
        if mesh.vertex_count < 3 or mesh.triangle_count < 1:
            raise GenerationError("invalid triangle-mesh counts")
        if mesh.flags & ~0x06:
            raise GenerationError(f"unsupported DFCOL triangle flags 0x{mesh.flags:x}")
        index_size = 2 if mesh.flags & 0x02 else 4
        if len(mesh.vertices) != mesh.vertex_count * 12:
            raise GenerationError("triangle vertex payload size mismatch")
        if len(mesh.indices) != mesh.triangle_count * 3 * index_size:
            raise GenerationError("triangle index payload size mismatch")
        payload += struct.pack("<III", mesh.vertex_count, mesh.triangle_count, mesh.flags)
        payload += mesh.vertices
        payload += mesh.indices

    for height_field in scene.height_fields:
        if (
            height_field.rows < 2
            or height_field.columns < 2
            or len(height_field.samples) != height_field.rows * height_field.columns * 4
        ):
            raise GenerationError("invalid height-field sample layout")
        if (
            not finite(
                (
                    height_field.height_scale,
                    height_field.row_scale,
                    height_field.column_scale,
                )
            )
            or height_field.height_scale < 0.0001 / 65535.0
            or height_field.row_scale < 1.0e-8
            or height_field.column_scale < 1.0e-8
        ):
            raise GenerationError("invalid height-field scales")
        if height_field.flags & ~0x02:
            raise GenerationError(f"unsupported height-field flags 0x{height_field.flags:x}")
        payload += struct.pack(
            "<IIfffB3x",
            height_field.rows,
            height_field.columns,
            height_field.height_scale,
            height_field.row_scale,
            height_field.column_scale,
            height_field.flags,
        )
        payload += height_field.samples

    for box in scene.boxes:
        if not finite(box.half_extents) or any(value <= 0.0 for value in box.half_extents):
            raise GenerationError(f"invalid box half extents {box.half_extents!r}")
        payload += struct.pack("<3f", *box.half_extents)

    for convex in scene.convexes:
        if (
            not 4 <= convex.vertex_count <= 256
            or not 4 <= convex.polygon_count <= 255
            or convex.flat_index_count < convex.polygon_count * 3
            or len(convex.vertices) != convex.vertex_count * 12
            or len(convex.flat_indices) != convex.flat_index_count
        ):
            raise GenerationError("invalid convex DFCOL record")
        if any(index >= convex.vertex_count for index in convex.flat_indices):
            raise GenerationError("convex DFCOL flat index is out of range")
        payload += struct.pack(
            "<III", convex.vertex_count, convex.flat_index_count, convex.polygon_count
        )
        payload += convex.vertices
        payload += convex.flat_indices

    referenced: list[set[int]] = [set(), set(), set(), set()]
    packed_actors: list[bytes] = []
    limits = (
        len(scene.triangles),
        len(scene.height_fields),
        len(scene.boxes),
        len(scene.convexes),
    )
    for actor in scene.actors:
        if actor.geometry_id < 0 or actor.geometry_id >= limits[actor.geometry_type]:
            raise GenerationError(
                f"actor {actor.provenance} geometry id {actor.geometry_id} is out of range"
            )
        referenced[actor.geometry_type].add(actor.geometry_id)
        packed_actors.append(pack_actor(actor))
    if packed_actors != sorted(packed_actors):
        raise GenerationError("actor records are not deterministically sorted")
    for geometry_type, (used, total) in enumerate(zip(referenced, limits, strict=True)):
        if used != set(range(total)):
            missing = sorted(set(range(total)) - used)
            raise GenerationError(
                f"geometry type {geometry_type} contains {len(missing)} unreferenced records"
            )
    payload += b"".join(packed_actors)

    if len(payload) > (1 << 30) - DFCOL_HEADER_SIZE:
        raise GenerationError("DFCOL exceeds the 1 GiB loader limit")
    payload_crc = zlib.crc32(payload) & 0xFFFFFFFF
    header_without_crc = DFCOL_MAGIC + struct.pack(
        "<10IQI",
        DFCOL_VERSION,
        DFCOL_HEADER_SIZE,
        DFCOL_ENDIAN_TAG,
        DFCOL_FLAGS,
        *counts,
        0,
        len(payload),
        payload_crc,
    )
    if len(header_without_crc) != 60:
        raise AssertionError(f"internal DFCOL header prefix is {len(header_without_crc)} bytes")
    header_crc = zlib.crc32(header_without_crc) & 0xFFFFFFFF
    output = header_without_crc + struct.pack("<I", header_crc) + payload
    stats = DFCOLStats(
        *counts,
        len(payload),
        len(output),
        payload_crc,
        header_crc,
    )
    verified = verify_dfcol_bytes(output)
    if verified != stats:
        raise AssertionError(f"DFCOL verification stats mismatch: {verified!r} != {stats!r}")
    return output, stats


def verify_dfcol_bytes(data: bytes) -> DFCOLStats:
    view = BinaryView(data, "generated DFCOL")
    view.require(0, DFCOL_HEADER_SIZE, "DFCOL header")
    if view.bytes(0, 8, "DFCOL magic") != DFCOL_MAGIC:
        fail(view.context, 0, "invalid DFCOL magic")
    if view.u32(8, "version") != DFCOL_VERSION:
        fail(view.context, 8, "invalid DFCOL version")
    if view.u32(12, "header size") != DFCOL_HEADER_SIZE:
        fail(view.context, 12, "invalid DFCOL header size")
    if view.u32(16, "endian tag") != DFCOL_ENDIAN_TAG:
        fail(view.context, 16, "invalid DFCOL endian tag")
    if view.u32(20, "flags") != DFCOL_FLAGS:
        fail(view.context, 20, "invalid DFCOL flags")
    counts = tuple(view.u32(24 + index * 4, "section count") for index in range(5))
    if view.u32(44, "reserved") != 0:
        fail(view.context, 44, "nonzero DFCOL reserved field")
    payload_bytes = view.u64(48, "payload byte count")
    payload_crc = view.u32(56, "payload CRC32")
    header_crc = view.u32(60, "header CRC32")
    if len(data) != DFCOL_HEADER_SIZE + payload_bytes:
        fail(view.context, 48, "DFCOL physical size mismatch")
    if (zlib.crc32(data[:60]) & 0xFFFFFFFF) != header_crc:
        fail(view.context, 60, "DFCOL header CRC32 mismatch")
    if (zlib.crc32(data[64:]) & 0xFFFFFFFF) != payload_crc:
        fail(view.context, 56, "DFCOL payload CRC32 mismatch")

    triangle_count, height_count, box_count, convex_count, actor_count = counts
    cursor = 64
    geometry_limits = counts[:4]
    for mesh_index in range(triangle_count):
        vertex_count = view.u32(cursor, "triangle vertex count")
        source_triangles = view.u32(cursor + 4, "triangle count")
        flags = view.u32(cursor + 8, "triangle flags")
        if vertex_count < 3 or source_triangles < 1 or flags & ~0x06:
            fail(view.context, cursor, f"invalid triangle record {mesh_index}")
        cursor += 12
        view.require(cursor, vertex_count * 12, "triangle vertices")
        cursor += vertex_count * 12
        index_size = 2 if flags & 0x02 else 4
        index_bytes = source_triangles * 3 * index_size
        view.require(cursor, index_bytes, "triangle indices")
        cursor += index_bytes
    for field_index in range(height_count):
        rows = view.u32(cursor, "height-field rows")
        columns = view.u32(cursor + 4, "height-field columns")
        scales = struct.unpack_from("<3f", view.data, cursor + 8)
        flags = view.u8(cursor + 20, "height-field flags")
        if rows < 2 or columns < 2 or not finite(scales) or flags & ~0x02:
            fail(view.context, cursor, f"invalid height field {field_index}")
        cursor += 24
        sample_bytes = rows * columns * 4
        view.require(cursor, sample_bytes, "height-field samples")
        cursor += sample_bytes
    for box_index in range(box_count):
        extents = view.vec3(cursor, "box half extents")
        if any(value <= 0.0 for value in extents):
            fail(view.context, cursor, f"invalid box {box_index}")
        cursor += 12
    for convex_index in range(convex_count):
        vertex_count = view.u32(cursor, "convex vertex count")
        flat_count = view.u32(cursor + 4, "convex flat-index count")
        polygon_count = view.u32(cursor + 8, "convex polygon count")
        if (
            not 4 <= vertex_count <= 256
            or not 4 <= polygon_count <= 255
            or flat_count < polygon_count * 3
        ):
            fail(view.context, cursor, f"invalid convex {convex_index}")
        cursor += 12
        view.require(cursor, vertex_count * 12 + flat_count, "convex payload")
        cursor += vertex_count * 12 + flat_count
    expected_actor_bytes = actor_count * DFCOL_ACTOR_SIZE
    if cursor + expected_actor_bytes != len(data):
        fail(view.context, cursor, "actor section does not end at exact EOF")
    for actor_index in range(actor_count):
        actor_offset = cursor + actor_index * DFCOL_ACTOR_SIZE
        actor_rotation = struct.unpack_from("<4f", view.data, actor_offset)
        geometry_type = view.u8(actor_offset + 28, "actor geometry type")
        scale = struct.unpack_from("<3f", view.data, actor_offset + 32)
        scale_rotation = struct.unpack_from("<4f", view.data, actor_offset + 44)
        local_rotation = struct.unpack_from("<4f", view.data, actor_offset + 60)
        geometry_id = view.u32(actor_offset + 88, "actor geometry id")
        if geometry_type > DFCOL_CONVEX or geometry_id >= geometry_limits[geometry_type]:
            fail(view.context, actor_offset + 28, f"invalid actor {actor_index} geometry")
        if (
            not finite(scale)
            or not quaternion_sane(actor_rotation)
            or not quaternion_sane(scale_rotation)
            or not quaternion_sane(local_rotation)
        ):
            fail(view.context, actor_offset, f"invalid actor {actor_index} transform")

    return DFCOLStats(
        triangle_count,
        height_count,
        box_count,
        convex_count,
        actor_count,
        payload_bytes,
        len(data),
        payload_crc,
        header_crc,
    )


EXPECTED_BASE_SERIAL_COUNTS: Final[dict[str, int]] = {
    "BasePhysicsProxy": 8,
    "Batch_HQ_Decorations": 5_224,
    "Batch_HQ_Decorations_HQ": 621,
    "Batch_HQ_Decorations_SQ": 329,
    "BigPhysicsProxy": 15_217,
    "MidPhysicsProxy": 7_494,
    "NearPhysicsProxy": 14_402,
    "SmallPhysicsProxy": 6_908,
}
EXPECTED_DYNAMIC_SERIAL_COUNTS: Final[dict[str, int]] = {
    "Forrest_WithAirCrash": 403,
    "Forrest_WithoutAirCrash": 452,
    "Forrest_WithFire": 629,
    "Forrest_WithoutFire": 694,
}
DYNAMIC_PROXY_DIRECTORIES: Final[tuple[str, ...]] = (
    "BigPhysicsProxy",
    "MidPhysicsProxy",
    "NearPhysicsProxy",
    "SmallPhysicsProxy",
    "Batch_HQ_Decorations",
    "Batch_HQ_Decorations_SQ",
)
EXPECTED_STATE_UNIQUE_BODY_COUNTS: Final[dict[tuple[str, str], int]] = {
    ("WithAirCrash", "WithFire"): 40_681,
    ("WithAirCrash", "WithoutFire"): 40_721,
    ("WithoutAirCrash", "WithFire"): 40_739,
    ("WithoutAirCrash", "WithoutFire"): 40_779,
}
EXPECTED_COLLECTION_TOTALS: Final[dict[str, int]] = {
    "collections": 2_966,
    "triangle_meshes": 2_564,
    "convex_meshes": 4_372,
    "height_fields": 324,
    "shapes": 7_113,
    "rigid_statics": 2_966,
    "convex_mirror_pairs": 2_186,
    "selected_triangle_shapes": 2_564,
    "selected_height_field_shapes": 324,
    "selected_box_shapes": 132,
    "selected_convex_shapes": 163,
}


class ForrestCook:
    def __init__(self, policy: SourcePolicy) -> None:
        self.policy = policy
        self._serial_cache: dict[Path, tuple[SerialBodyInstance, ...]] = {}
        self._base_proxy_instances: tuple[SerialBodyInstance, ...] | None = None
        self._base_instances: tuple[SerialBodyInstance, ...] | None = None
        self._dynamic_instances: dict[str, tuple[SerialBodyInstance, ...]] = {}
        self._foliage_instances: dict[str, tuple[SerialBodyInstance, ...]] = {}
        self._foliage_assets: dict[
            tuple[str, bool], dict[str, tuple[SerialBodyInstance, ...]]
        ] = {}
        self._landscape_instances: tuple[SerialBodyInstance, ...] | None = None
        self._state_instances: dict[
            tuple[str, str], tuple[SerialBodyInstance, ...]
        ] = {}
        self._unique_state_instances: dict[
            tuple[str, str], tuple[SerialBodyInstance, ...]
        ] = {}
        self._collection_cache: dict[tuple[str, str], PhysXCollection] = {}

    @staticmethod
    def _sort_paths(paths: Iterable[Path]) -> list[Path]:
        return sorted(paths, key=lambda path: path.as_posix().casefold())

    def _instances_from_map(self, header: Path) -> tuple[SerialBodyInstance, ...]:
        absolute = header.absolute()
        cached = self._serial_cache.get(absolute)
        if cached is None:
            cached = tuple(UEPackage.load(self.policy, absolute).serial_body_instances())
            self._serial_cache[absolute] = cached
        return cached

    def base_proxy_instances(self) -> tuple[SerialBodyInstance, ...]:
        if self._base_proxy_instances is not None:
            return self._base_proxy_instances
        runtime = self.policy.build_maps / "Forrest_Long3" / "Runtime"
        counts: dict[str, int] = {}
        instances: list[SerialBodyInstance] = []
        for directory, expected_count in EXPECTED_BASE_SERIAL_COUNTS.items():
            headers = self._sort_paths((runtime / directory).glob("*.umap"))
            if not headers:
                raise GenerationError(f"no cooked maps in base source {runtime / directory}")
            group: list[SerialBodyInstance] = []
            for header in headers:
                group.extend(self._instances_from_map(header))
            counts[directory] = len(group)
            if len(group) != expected_count:
                raise GenerationError(
                    f"base {directory} instance count {len(group)} != expected {expected_count}"
                )
            instances.extend(group)
        if counts != EXPECTED_BASE_SERIAL_COUNTS:
            raise AssertionError("internal base-count ordering mismatch")
        if len(instances) != 50_203:
            raise GenerationError(f"base serial instance total {len(instances)} != 50203")
        self._base_proxy_instances = tuple(instances)
        return self._base_proxy_instances

    def base_instances(self) -> tuple[SerialBodyInstance, ...]:
        if self._base_instances is not None:
            return self._base_instances
        instances = list(self.base_proxy_instances())
        instances.extend(self.foliage_instances("Tree"))
        instances.extend(self.foliage_instances("Bushes"))
        instances.extend(self.landscape_instances())
        if len(instances) != 53_873:
            raise GenerationError(f"full base instance total {len(instances)} != 53873")
        self._base_instances = tuple(instances)
        return self._base_instances

    def _foliage_asset_instances(
        self, kind: str, with_fire: bool
    ) -> dict[str, tuple[SerialBodyInstance, ...]]:
        cache_key = (kind, with_fire)
        cached = self._foliage_assets.get(cache_key)
        if cached is not None:
            return cached
        if kind not in ("Tree", "Bushes"):
            raise GenerationError(f"unknown foliage collision kind {kind}")
        if with_fire:
            directory = (
                self.policy.build_maps
                / "Forrest_DynamicRequest"
                / "Forrest_WithFire"
                / "Runtime"
                / kind
                / f"{kind}Streamer"
            )
            expected_packages = 46
            expected_instances = {"Tree": 220, "Bushes": 10}[kind]
        else:
            directory = (
                self.policy.build_maps
                / "Forrest_Long3"
                / "Runtime"
                / kind
                / f"{kind}Streamer"
            )
            expected_packages = {"Tree": 576, "Bushes": 469}[kind]
            expected_instances = {"Tree": 2_954, "Bushes": 392}[kind]

        result: dict[str, tuple[SerialBodyInstance, ...]] = {}
        for header in self._sort_paths(directory.glob("*.uasset")):
            if header.stem in result:
                raise GenerationError(f"duplicate foliage cell key {header.stem}")
            package = UEPackage.load(self.policy, header)
            nested = package.serial_body_instances()
            result[header.stem] = (
                tuple(package.positioned_serial_body_instances()) if nested else ()
            )
        if len(result) != expected_packages:
            raise GenerationError(
                f"{directory}: package count {len(result)} != {expected_packages}"
            )
        actual_instances = sum(len(values) for values in result.values())
        if actual_instances != expected_instances:
            raise GenerationError(
                f"{directory}: positioned instances {actual_instances} != "
                f"{expected_instances}"
            )
        self._foliage_assets[cache_key] = result
        return result

    def foliage_instances(self, kind: str) -> tuple[SerialBodyInstance, ...]:
        cached = self._foliage_instances.get(kind)
        if cached is not None:
            return cached
        instances: list[SerialBodyInstance] = []
        assets = self._foliage_asset_instances(kind, with_fire=False)
        for key in sorted(assets, key=str.casefold):
            instances.extend(assets[key])
        expected = {"Tree": 2_954, "Bushes": 392}[kind]
        if len(instances) != expected:
            raise GenerationError(
                f"{kind} positioned instance count {len(instances)} != expected {expected}"
            )
        result = tuple(instances)
        self._foliage_instances[kind] = result
        return result

    def state_foliage_instances(
        self, fire_state: str
    ) -> tuple[SerialBodyInstance, ...]:
        if fire_state not in ("WithFire", "WithoutFire"):
            raise GenerationError(f"unknown Forrest fire state {fire_state}")
        instances: list[SerialBodyInstance] = []
        for kind in ("Tree", "Bushes"):
            selected = dict(self._foliage_asset_instances(kind, with_fire=False))
            if fire_state == "WithFire":
                replacements = self._foliage_asset_instances(kind, with_fire=True)
                missing = sorted(set(replacements) - set(selected), key=str.casefold)
                if missing:
                    raise GenerationError(
                        f"WithFire {kind} contains {len(missing)} non-base cell keys"
                    )
                removed = sum(len(selected[key]) for key in replacements)
                expected_removed = {"Tree": 210, "Bushes": 20}[kind]
                if removed != expected_removed:
                    raise GenerationError(
                        f"WithFire {kind} replaces {removed} base instances, "
                        f"expected {expected_removed}"
                    )
                # Updating with an empty tuple is intentional: an empty dynamic
                # cell removes all collision from that base foliage cell.
                selected.update(replacements)
            for key in sorted(selected, key=str.casefold):
                instances.extend(selected[key])
        if len(instances) != 3_346:
            raise GenerationError(
                f"{fire_state} foliage instance total {len(instances)} != 3346"
            )
        return tuple(instances)

    def landscape_instances(self) -> tuple[SerialBodyInstance, ...]:
        if self._landscape_instances is not None:
            return self._landscape_instances
        directory = (
            self.policy.build_maps
            / "Forrest_Long3"
            / "Runtime"
            / "LandscapePhysics"
        )
        instances: list[SerialBodyInstance] = []
        headers = self._sort_paths(directory.rglob("LandscapeCollision_*.uasset"))
        for header in headers:
            package = UEPackage.load(self.policy, header)
            positioned = package.positioned_serial_body_instances()
            if len(positioned) != 1 or positioned[0].body_setup_export_index is None:
                raise GenerationError(
                    f"{header}: expected one local-export LandscapeCollision body instance"
                )
            instances.extend(positioned)
        if len(instances) != 324:
            raise GenerationError(
                f"LandscapeCollision positioned instance count {len(instances)} != 324"
            )
        self._landscape_instances = tuple(instances)
        return self._landscape_instances

    def dynamic_instances(self, state_name: str) -> tuple[SerialBodyInstance, ...]:
        cached = self._dynamic_instances.get(state_name)
        if cached is not None:
            return cached
        expected = EXPECTED_DYNAMIC_SERIAL_COUNTS.get(state_name)
        if expected is None:
            raise GenerationError(f"unknown Forrest dynamic state {state_name}")
        runtime = (
            self.policy.build_maps
            / "Forrest_DynamicRequest"
            / state_name
            / "Runtime"
        )
        instances: list[SerialBodyInstance] = []
        # FarPhysicsProxy is an alternate duplicate LOD.  The selected collision
        # representation is Big/Mid/Near/Small plus decoration components; the
        # exact expected counts below prove that exclusion for this cook.
        for directory_name in DYNAMIC_PROXY_DIRECTORIES:
            directory = runtime / directory_name
            if not directory.is_dir():
                continue
            for header in self._sort_paths(directory.glob("*.umap")):
                instances.extend(self._instances_from_map(header))
        if len(instances) != expected:
            raise GenerationError(
                f"dynamic {state_name} instance count {len(instances)} != expected {expected}"
            )
        result = tuple(instances)
        self._dynamic_instances[state_name] = result
        return result

    def state_instances(
        self, air_state: str, fire_state: str
    ) -> tuple[SerialBodyInstance, ...]:
        state = (air_state, fire_state)
        cached = self._state_instances.get(state)
        if cached is not None:
            return cached
        if state not in STATE_PAIRS:
            raise GenerationError(f"unknown Forrest state {state!r}")
        result = (
            self.base_proxy_instances()
            + self.state_foliage_instances(fire_state)
            + self.landscape_instances()
            + self.dynamic_instances("Forrest_" + air_state)
            + self.dynamic_instances("Forrest_" + fire_state)
        )
        expected = (
            53_873
            + EXPECTED_DYNAMIC_SERIAL_COUNTS["Forrest_" + air_state]
            + EXPECTED_DYNAMIC_SERIAL_COUNTS["Forrest_" + fire_state]
        )
        if len(result) != expected:
            raise AssertionError("state instance closure is inconsistent")
        self._state_instances[state] = result
        return result

    @staticmethod
    def _body_instance_key(instance: SerialBodyInstance) -> tuple[object, ...]:
        return (
            instance.body_setup_package,
            instance.body_setup_object,
            struct.pack("<3f", *instance.location),
            quaternion_key(instance.rotation),
            struct.pack("<3f", *instance.scaling),
        )

    def unique_state_instances(
        self, air_state: str, fire_state: str
    ) -> tuple[SerialBodyInstance, ...]:
        state = (air_state, fire_state)
        cached = self._unique_state_instances.get(state)
        if cached is not None:
            return cached
        unique: dict[tuple[object, ...], SerialBodyInstance] = {}
        for instance in self.state_instances(air_state, fire_state):
            key = self._body_instance_key(instance)
            previous = unique.setdefault(key, instance)
            if previous.flags != instance.flags:
                raise GenerationError(
                    f"duplicate body instance has conflicting flags: "
                    f"{instance.source_package}/{instance.element_index}"
                )
        result = tuple(unique.values())
        expected = EXPECTED_STATE_UNIQUE_BODY_COUNTS.get(state)
        if expected is None or len(result) != expected:
            raise GenerationError(
                f"{air_state}+{fire_state} unique body count {len(result)} != {expected}"
            )
        self._unique_state_instances[state] = result
        return result

    def _collection_for(self, instance: SerialBodyInstance) -> PhysXCollection:
        key = (instance.body_setup_package, instance.body_setup_object)
        collection = self._collection_cache.get(key)
        if collection is None:
            collection = load_physx_collection(self.policy, *key)
            self._collection_cache[key] = collection
        return collection

    def _physical_collection_headers(self) -> list[Path]:
        headers: list[Path] = []
        for directory in self._sort_paths(
            self.policy.build_maps.glob("PhysXShared_Forrest_*")
        ):
            if directory.is_dir():
                headers.extend(directory.glob("*.uasset"))
        landscape = (
            self.policy.build_maps
            / "Forrest_Long3"
            / "Runtime"
            / "LandscapePhysics"
        )
        headers.extend(landscape.rglob("LandscapeCollision_*.uasset"))
        return self._sort_paths(headers)

    def audit(self, parse_all_collections: bool = True) -> dict[str, object]:
        base = self.base_instances()
        dynamics = {
            name: self.dynamic_instances(name)
            for name in EXPECTED_DYNAMIC_SERIAL_COUNTS
        }
        report: dict[str, object] = {
            "format": "Forrest mobile cooked-source audit v1",
            "input": str(self.policy.root),
            "declared_source_pak_sha256": DECLARED_SOURCE_PAK_SHA256,
            "base_instances": len(base),
            "base_physics_proxy_instances": 50_203,
            "tree_instances": len(self.foliage_instances("Tree")),
            "bush_instances": len(self.foliage_instances("Bushes")),
            "landscape_instances": len(self.landscape_instances()),
            "dynamic_serial_instances": {
                name: len(values) for name, values in dynamics.items()
            },
            "state_serial_instance_counts": {
                f"{air}_{fire}": len(self.state_instances(air, fire))
                for air, fire in STATE_PAIRS
            },
            "state_unique_body_counts": {
                f"{air}_{fire}": len(self.unique_state_instances(air, fire))
                for air, fire in STATE_PAIRS
            },
            "optional_pak_required": False,
            "generation_ready": True,
            "fail_closed_blockers": [],
        }
        if parse_all_collections:
            totals = {
                "collections": 0,
                "triangle_meshes": 0,
                "convex_meshes": 0,
                "height_fields": 0,
                "shapes": 0,
                "rigid_statics": 0,
                "convex_mirror_pairs": 0,
                "selected_triangle_shapes": 0,
                "selected_height_field_shapes": 0,
                "selected_box_shapes": 0,
                "selected_convex_shapes": 0,
            }
            for header in self._physical_collection_headers():
                package = UEPackage.load(self.policy, header)
                blob = extract_physx_blob(package)
                collection = PhysXCollectionParser(blob, package.package_name).parse()
                totals["collections"] += 1
                totals["triangle_meshes"] += len(collection.triangles)
                totals["convex_meshes"] += len(collection.convexes)
                totals["height_fields"] += len(collection.height_fields)
                totals["shapes"] += len(collection.shapes)
                totals["rigid_statics"] += len(collection.rigid_statics)
                totals["convex_mirror_pairs"] += len(collection.convex_mirrors)
                selected = [
                    shape
                    for shape in collection.shapes.values()
                    if selected_physx_shape(shape)
                ]
                totals["selected_triangle_shapes"] += sum(
                    shape.geometry_type == PX_GEOM_TRIANGLE for shape in selected
                )
                totals["selected_height_field_shapes"] += sum(
                    shape.geometry_type == PX_GEOM_HEIGHTFIELD for shape in selected
                )
                totals["selected_box_shapes"] += sum(
                    shape.geometry_type == PX_GEOM_BOX for shape in selected
                )
                totals["selected_convex_shapes"] += sum(
                    shape.geometry_type == PX_GEOM_CONVEX for shape in selected
                )
            if totals != EXPECTED_COLLECTION_TOTALS:
                raise GenerationError(
                    f"mobile PhysX collection totals changed: {totals!r} != "
                    f"{EXPECTED_COLLECTION_TOTALS!r}"
                )
            report["physx_totals"] = totals
        report["source_files_read"] = len(self.policy.read_log)
        report["source_readset_sha256"] = source_readset_sha256(self.policy.read_log)
        return report

    def compile_state(self, air_state: str, fire_state: str) -> DFCOLScene:
        triangle_pool: dict[bytes, TriangleMesh] = {}
        height_pool: dict[bytes, HeightFieldRecord] = {}
        box_pool: dict[bytes, BoxRecord] = {}
        convex_pool: dict[bytes, ConvexMesh] = {}
        pending: list[PendingActor] = []

        def register_geometry(
            pool: dict[bytes, object], key: bytes, record: object, payload: bytes
        ) -> None:
            previous = pool.get(key)
            if previous is None:
                pool[key] = record
                return
            if _geometry_record_payload(previous) != payload:
                raise GenerationError("SHA-256 collision in geometry content pool")

        for instance in self.unique_state_instances(air_state, fire_state):
            collection = self._collection_for(instance)
            if len(collection.rigid_statics) != 1:
                raise GenerationError(
                    f"{collection.source_package}: expected exactly one rigid actor"
                )
            rigid = next(iter(collection.rigid_statics.values()))
            if not identity_transform(rigid.global_pose):
                raise GenerationError(
                    f"{collection.source_package}: non-identity cooked rigid pose"
                )
            actor_pose = Transform(
                canonical_quaternion(instance.rotation),
                tuple(f32(value) for value in instance.location),  # type: ignore[arg-type]
            )
            instance_scale = tuple(f32(value) for value in instance.scaling)
            if any(abs(value) < 1.0e-6 or abs(value) > 1.0e6 for value in instance_scale):
                raise GenerationError(
                    f"{instance.source_package}: unsupported instance scale {instance_scale!r}"
                )
            provenance_base = (
                f"{instance.source_package}:{instance.source_export}"
                f"/export[{instance.component_export_index}]"
                f"/owner[{instance.owner_export_index}]"
                f"/parent[{instance.attach_parent_export_index}]"
                f"/element[{instance.element_index}]/{instance.body_setup_object}"
            )

            for shape_index in rigid.shape_indices:
                shape = collection.shapes[shape_index]
                if not selected_physx_shape(shape):
                    continue
                local_position = multiply_vec3(shape.local_pose.position, instance_scale)
                local_rotation = canonical_quaternion(shape.local_pose.rotation)
                geometry_scale: tuple[float, float, float]
                scale_rotation = (0.0, 0.0, 0.0, 1.0)
                geometry_key: bytes
                geometry_type: int

                if shape.geometry_type == PX_GEOM_TRIANGLE:
                    if not identity_mesh_scale(shape.mesh_scale):
                        raise GenerationError(
                            f"{collection.source_package}: non-identity triangle PxMeshScale"
                        )
                    object_index = shape.geometry_object_index
                    mesh = collection.triangles.get(-1 if object_index is None else object_index)
                    if mesh is None:
                        raise GenerationError(
                            f"{collection.source_package}: triangle shape has no mesh"
                        )
                    register_geometry(
                        triangle_pool,
                        mesh.content_key,
                        mesh,
                        _geometry_record_payload(mesh),
                    )
                    geometry_type = DFCOL_TRIANGLE
                    geometry_key = mesh.content_key
                    geometry_scale = instance_scale
                    scale_rotation = canonical_quaternion(shape.mesh_scale.rotation)

                elif shape.geometry_type == PX_GEOM_HEIGHTFIELD:
                    if any(abs(value - 1.0) > 1.0e-6 for value in instance_scale):
                        raise GenerationError(
                            f"{collection.source_package}: scaled Landscape height field"
                        )
                    object_index = shape.geometry_object_index
                    source = collection.height_fields.get(
                        -1 if object_index is None else object_index
                    )
                    scales = (
                        shape.height_scale,
                        shape.row_scale,
                        shape.column_scale,
                    )
                    if source is None or any(value is None for value in scales):
                        raise GenerationError(
                            f"{collection.source_package}: height-field shape is incomplete"
                        )
                    height_scale, row_scale, column_scale = (
                        f32(float(value)) for value in scales
                    )
                    flags = shape.geometry_flags
                    if flags & ~0x02:
                        raise GenerationError(
                            f"{collection.source_package}: unsupported height-field flags "
                            f"0x{flags:x}"
                        )
                    payload = (
                        struct.pack(
                            "<IIfffB3x",
                            source.rows,
                            source.columns,
                            height_scale,
                            row_scale,
                            column_scale,
                            flags,
                        )
                        + source.samples
                    )
                    geometry_key = hashlib.sha256(payload).digest()
                    record = HeightFieldRecord(
                        source.rows,
                        source.columns,
                        height_scale,
                        row_scale,
                        column_scale,
                        flags,
                        source.samples,
                        geometry_key,
                    )
                    register_geometry(height_pool, geometry_key, record, payload)
                    geometry_type = DFCOL_HEIGHTFIELD
                    # The loader expands a height field as X=column, Y=height,
                    # Z=row and checks this scale tuple against the record.
                    geometry_scale = (column_scale, height_scale, row_scale)

                elif shape.geometry_type == PX_GEOM_BOX:
                    if shape.box_half_extents is None:
                        raise GenerationError(
                            f"{collection.source_package}: box shape has no half extents"
                        )
                    half_extents = tuple(
                        f32(max(abs(scale) * half, 1.0e-4))
                        for half, scale in zip(
                            shape.box_half_extents, instance_scale, strict=True
                        )
                    )
                    payload = struct.pack("<3f", *half_extents)
                    geometry_key = hashlib.sha256(payload).digest()
                    record = BoxRecord(half_extents, geometry_key)
                    register_geometry(box_pool, geometry_key, record, payload)
                    geometry_type = DFCOL_BOX
                    # Box dimensions are already baked into the geometry pool;
                    # DFCOL repeats them here as an integrity check only.
                    geometry_scale = half_extents

                elif shape.geometry_type == PX_GEOM_CONVEX:
                    if not identity_mesh_scale(shape.mesh_scale):
                        raise GenerationError(
                            f"{collection.source_package}: non-identity convex PxMeshScale"
                        )
                    object_index = shape.geometry_object_index
                    if object_index is None:
                        raise GenerationError(
                            f"{collection.source_package}: convex shape has no mesh"
                        )
                    use_mirror, compensation = convex_scale_policy(instance_scale)
                    if use_mirror:
                        object_index = collection.convex_mirrors.get(object_index, -1)
                    mesh = collection.convexes.get(object_index)
                    if mesh is None:
                        raise GenerationError(
                            f"{collection.source_package}: selected convex mesh is absent"
                        )
                    register_geometry(
                        convex_pool,
                        mesh.content_key,
                        mesh,
                        _geometry_record_payload(mesh),
                    )
                    geometry_type = DFCOL_CONVEX
                    geometry_key = mesh.content_key
                    geometry_scale = tuple(f32(abs(value)) for value in instance_scale)
                    scale_rotation = canonical_quaternion(shape.mesh_scale.rotation)
                    local_rotation = multiply_quaternions(
                        compensation, shape.local_pose.rotation
                    )

                else:
                    raise GenerationError(
                        f"{collection.source_package}: unsupported shape geometry "
                        f"{shape.geometry_type}"
                    )

                pending.append(
                    PendingActor(
                        actor_pose,
                        geometry_type,
                        geometry_scale,
                        scale_rotation,
                        Transform(local_rotation, local_position),
                        geometry_key,
                        f"{provenance_base}/shape[{shape_index}]",
                    )
                )

        triangles = tuple(record for _, record in sorted(triangle_pool.items()))
        height_fields = tuple(record for _, record in sorted(height_pool.items()))
        boxes = tuple(record for _, record in sorted(box_pool.items()))
        convexes = tuple(record for _, record in sorted(convex_pool.items()))
        geometry_ids = (
            {record.content_key: index for index, record in enumerate(triangles)},
            {record.content_key: index for index, record in enumerate(height_fields)},
            {record.content_key: index for index, record in enumerate(boxes)},
            {record.content_key: index for index, record in enumerate(convexes)},
        )

        packed_actor_map: dict[bytes, ActorRecord] = {}
        for actor in pending:
            geometry_id = geometry_ids[actor.geometry_type].get(actor.geometry_key)
            if geometry_id is None:
                raise AssertionError("pending actor geometry was not registered")
            final = ActorRecord(
                actor.actor_pose,
                actor.geometry_type,
                actor.geometry_scale,
                actor.scale_rotation,
                actor.local_pose,
                geometry_id,
                actor.provenance,
            )
            packed = pack_actor(final)
            packed_actor_map.setdefault(packed, final)
        actors = tuple(packed_actor_map[key] for key in sorted(packed_actor_map))
        return DFCOLScene(triangles, height_fields, boxes, convexes, actors)


def source_readset_sha256(read_log: dict[str, tuple[int, str]]) -> str:
    normalized = [
        {"path": path, "bytes": size, "sha256": digest}
        for path, (size, digest) in sorted(read_log.items())
    ]
    return sha256_hex(canonical_json(normalized))


def state_file_name(air_state: str, fire_state: str) -> str:
    return f"Forrest_{air_state}_{fire_state}.dfcol"


# Portable defaults are resolved from the caller's working directory.  A
# version-specific extraction may still provide distinct roots through the
# existing --forrest-input and --secret-service-input options.
DEFAULT_INPUT: Final[Path] = Path("work") / "MapsCooked"
DEFAULT_FORREST_INPUT: Final[Path] = DEFAULT_INPUT
DEFAULT_SECRET_SERVICE_INPUT: Final[Path] = DEFAULT_INPUT
DEFAULT_OUTPUT: Final[Path] = Path("output")
SOURCE_CHECKOUT_ROOT: Final[Path] = Path(__file__).resolve().parents[1]

PROXY_DIRECTORIES: Final[tuple[str, ...]] = (
    "BasePhysicsProxy",
    "Batch_HQ_Decorations",
    "Batch_HQ_Decorations_HQ",
    "Batch_HQ_Decorations_SQ",
    "BigPhysicsProxy",
    "MidPhysicsProxy",
    "NearPhysicsProxy",
    "SmallPhysicsProxy",
)


@dataclass(frozen=True)
class GroupExpectation:
    packages: int
    instances: int


@dataclass(frozen=True)
class RuntimeSpec:
    relative_path: str
    groups: dict[str, GroupExpectation]


@dataclass(frozen=True)
class MapSpec:
    name: str
    physx_shared_prefix: str
    runtimes: tuple[RuntimeSpec, ...]
    expected_raw_instances: int
    expected_unique_instances: int | None
    expected_zero_scale_instances: int = 0
    state_policy: str = "base"
    target_marker: str | None = None
    expected_target_marker_instances: int = 0


def groups(**values: tuple[int, int]) -> dict[str, GroupExpectation]:
    return {
        name: GroupExpectation(package_count, instance_count)
        for name, (package_count, instance_count) in values.items()
    }


MAP_SPECS: Final[tuple[MapSpec, ...]] = (
    MapSpec(
        "AZ-5",
        "/Game/Maps/BuildMaps/PhysXShared_AZ-5",
        (
            RuntimeSpec(
                "AZ-5/Runtime",
                groups(
                    BasePhysicsProxy=(6, 20),
                    Batch_HQ_Decorations=(134, 2_251),
                    Batch_HQ_Decorations_HQ=(17, 18),
                    Batch_HQ_Decorations_SQ=(9, 11),
                    BigPhysicsProxy=(96, 22_233),
                    MidPhysicsProxy=(185, 4_857),
                    NearPhysicsProxy=(207, 13_271),
                    SmallPhysicsProxy=(158, 8_404),
                    Tree=(270, 548),
                    Bushes=(374, 0),
                    LandscapePhysics=(289, 289),
                ),
            ),
        ),
        51_902,
        37_555,
        state_policy="base AZ-5 state; event alternatives are not unioned",
    ),
    MapSpec(
        "Brakkesh",
        "/Game/Maps/BuildMaps/PhysXShared",
        (
            RuntimeSpec(
                "Brakkesh_Long3/Runtime",
                groups(
                    BasePhysicsProxy=(7, 9),
                    Batch_HQ_Decorations=(58, 3_578),
                    Batch_HQ_Decorations_HQ=(30, 644),
                    Batch_HQ_Decorations_SQ=(1, 1),
                    BigPhysicsProxy=(27, 5_868),
                    MidPhysicsProxy=(62, 3_112),
                    NearPhysicsProxy=(64, 6_737),
                    SmallPhysicsProxy=(52, 3_625),
                    Tree=(43, 219),
                    Bushes=(59, 363),
                    LandscapePhysics=(42, 42),
                ),
            ),
        ),
        24_198,
        17_660,
    ),
    MapSpec(
        "Dam_Iris",
        "/Game/Maps/BuildMaps/PhysXShared_Dam_Iris_",
        (
            RuntimeSpec(
                "Dam_Iris_Long3/Runtime",
                groups(
                    BasePhysicsProxy=(7, 10),
                    Batch_HQ_Decorations=(128, 3_566),
                    Batch_HQ_Decorations_HQ=(108, 809),
                    Batch_HQ_Decorations_SQ=(36, 362),
                    BigPhysicsProxy=(49, 12_858),
                    MidPhysicsProxy=(105, 6_211),
                    NearPhysicsProxy=(106, 7_265),
                    SmallPhysicsProxy=(53, 1_054),
                    Tree=(210, 1_281),
                    Bushes=(202, 359),
                    LandscapePhysics=(81, 81),
                ),
            ),
            RuntimeSpec(
                "Dam_Iris_Underground/Runtime",
                groups(
                    Batch_HQ_Decorations=(12, 426),
                    Batch_HQ_Decorations_HQ=(10, 58),
                    Batch_HQ_Decorations_SQ=(5, 10),
                    BigPhysicsProxy=(6, 199),
                    MidPhysicsProxy=(12, 511),
                    NearPhysicsProxy=(12, 1_234),
                    SmallPhysicsProxy=(12, 723),
                ),
            ),
            RuntimeSpec(
                "Dam_Iris_DynamicRequest/Dam_Iris_WithoutEvent/Runtime",
                groups(
                    Batch_HQ_Decorations=(1, 91),
                    Batch_HQ_Decorations_HQ=(1, 57),
                    BigPhysicsProxy=(2, 35),
                    MidPhysicsProxy=(1, 33),
                    NearPhysicsProxy=(2, 37),
                    SmallPhysicsProxy=(2, 4),
                ),
            ),
        ),
        37_274,
        29_176,
        expected_zero_scale_instances=1,
        state_policy="base + underground + Dam_Iris_WithoutEvent",
    ),
    MapSpec(
        # The SecretService slot carries the firing range. Clients load it for
        # the range scene; the SafeHouse lobby itself needs no cover model.
        "SecretService",
        "/Game/Maps/BuildMaps/PhysXShared_ShootingArea",
        (
            RuntimeSpec(
                "ShootingArea/Runtime",
                groups(
                    Batch_HQ_Decorations=(2, 76),
                    Batch_HQ_Decorations_HQ=(1, 1),
                    Batch_HQ_Decorations_SQ=(1, 6),
                    BigPhysicsProxy=(3, 164),
                    MidPhysicsProxy=(2, 94),
                    NearPhysicsProxy=(2, 137),
                    SmallPhysicsProxy=(1, 43),
                ),
            ),
        ),
        521,
        385,
        state_policy=(
            "Maps/ShootingArea V2 firing range runtime proxies; "
            "FarPhysicsProxy is the duplicate BigPhysicsProxy LOD"
        ),
        target_marker="DeltaForce/Content/Maps/ShootingArea/ShootingArea.umap",
        expected_target_marker_instances=0,
    ),
    MapSpec(
        "SpaceCenter",
        "/Game/Maps/BuildMaps/PhysXShared_SpaceCenter_",
        (
            RuntimeSpec(
                "SpaceCenter_Ma1/Runtime",
                groups(
                    BasePhysicsProxy=(3, 5),
                    Batch_HQ_Decorations=(101, 4_216),
                    Batch_HQ_Decorations_HQ=(44, 193),
                    Batch_HQ_Decorations_SQ=(64, 449),
                    BigPhysicsProxy=(46, 5_550),
                    MidPhysicsProxy=(78, 4_106),
                    NearPhysicsProxy=(81, 7_669),
                    SmallPhysicsProxy=(65, 3_563),
                    Tree=(86, 432),
                    Bushes=(135, 426),
                    LandscapePhysics=(64, 64),
                ),
            ),
            RuntimeSpec(
                "SpaceCenter_DynamicRequest/SpaceCenter_WithoutEvent_Ma1/Runtime",
                groups(
                    Batch_HQ_Decorations=(4, 14),
                    Batch_HQ_Decorations_HQ=(1, 0),
                    BigPhysicsProxy=(3, 50),
                    MidPhysicsProxy=(5, 33),
                    NearPhysicsProxy=(5, 33),
                ),
            ),
        ),
        26_803,
        19_458,
        state_policy="base + SpaceCenter_WithoutEvent_Ma1",
    ),
    MapSpec(
        "Tide",
        "/Game/Maps/BuildMaps/PhysXShared_Tide",
        (
            RuntimeSpec(
                "Tide/Runtime",
                groups(
                    Batch_HQ_Decorations=(33, 3_186),
                    Batch_HQ_Decorations_HQ=(24, 631),
                    Batch_HQ_Decorations_SQ=(28, 178),
                    BigPhysicsProxy=(107, 2_181),
                    MidPhysicsProxy=(197, 3_867),
                    NearPhysicsProxy=(416, 14_620),
                    SmallPhysicsProxy=(309, 10_753),
                    Bushes=(111, 505),
                    LandscapePhysics=(36, 36),
                ),
            ),
        ),
        35_957,
        22_079,
    ),
)


# SpaceCenter closures audited against CN Mobile 1.201.37119.49. Keep event
# layers separate: combining them leaves mutually exclusive cargo positions.
SPACECENTER_WITH_EVENT_RUNTIME: Final[RuntimeSpec] = RuntimeSpec(
    "SpaceCenter_DynamicRequest/SpaceCenter_WithEvent_Ma1/Runtime",
    groups(
        Batch_HQ_Decorations=(2, 1),
        BigPhysicsProxy=(3, 99),
        MidPhysicsProxy=(5, 38),
        NearPhysicsProxy=(5, 40),
        SmallPhysicsProxy=(1, 2),
    ),
)
SPACECENTER_WITH_EVENT_UNIQUE_INSTANCES: Final[int] = 19_503


def spacecenter_with_event_spec(default: MapSpec) -> MapSpec:
    without_event = (
        "SpaceCenter_DynamicRequest/SpaceCenter_WithoutEvent_Ma1/Runtime"
    )
    common = tuple(
        runtime for runtime in default.runtimes
        if runtime.relative_path != without_event
    )
    if default.name != "SpaceCenter" or len(common) != len(default.runtimes) - 1:
        raise GenerationError("SpaceCenter profile must contain one WithoutEvent layer")
    runtimes = (*common, SPACECENTER_WITH_EVENT_RUNTIME)
    return dataclasses.replace(
        default,
        name="SpaceCenter_WithEvent",
        runtimes=runtimes,
        expected_raw_instances=sum(
            expected.instances
            for runtime in runtimes
            for expected in runtime.groups.values()
        ),
        expected_unique_instances=SPACECENTER_WITH_EVENT_UNIQUE_INSTANCES,
        state_policy="base + SpaceCenter_WithEvent_Ma1",
    )


def instance_key(instance: SerialBodyInstance) -> tuple[object, ...]:
    return (
        instance.body_setup_package,
        instance.body_setup_object,
        struct.pack("<3f", *instance.location),
        quaternion_key(instance.rotation),
        struct.pack("<3f", *instance.scaling),
    )


def collection_collision_semantics(
    collection: PhysXCollection,
) -> tuple[bytes, tuple[bytes, ...]]:
    """Canonical bytes for everything the DFCOL compiler can observe."""

    rigid = next(iter(collection.rigid_statics.values()))
    rigid_key = struct.pack(
        "<4f3f",
        *canonical_quaternion(rigid.global_pose.rotation),
        *rigid.global_pose.position,
    )
    records: list[bytes] = []
    for shape_index in rigid.shape_indices:
        shape = collection.shapes[shape_index]
        if not selected_physx_shape(shape):
            continue
        common = struct.pack(
            "<I4f3f3f4fI",
            shape.geometry_type,
            *canonical_quaternion(shape.local_pose.rotation),
            *shape.local_pose.position,
            *shape.mesh_scale.scale,
            *canonical_quaternion(shape.mesh_scale.rotation),
            shape.geometry_flags,
        )
        object_index = shape.geometry_object_index
        if shape.geometry_type == PX_GEOM_TRIANGLE:
            mesh = collection.triangles.get(
                -1 if object_index is None else object_index
            )
            if mesh is None:
                raise GenerationError(
                    f"{collection.source_package}: fallback triangle is absent"
                )
            geometry = mesh.content_key
        elif shape.geometry_type == PX_GEOM_HEIGHTFIELD:
            field = collection.height_fields.get(
                -1 if object_index is None else object_index
            )
            if (
                field is None
                or shape.height_scale is None
                or shape.row_scale is None
                or shape.column_scale is None
            ):
                raise GenerationError(
                    f"{collection.source_package}: fallback height field is incomplete"
                )
            geometry = (
                field.content_key
                + struct.pack(
                    "<3f",
                    shape.height_scale,
                    shape.row_scale,
                    shape.column_scale,
                )
            )
        elif shape.geometry_type == PX_GEOM_BOX:
            if shape.box_half_extents is None:
                raise GenerationError(
                    f"{collection.source_package}: fallback box is incomplete"
                )
            geometry = struct.pack("<3f", *shape.box_half_extents)
        elif shape.geometry_type == PX_GEOM_CONVEX:
            if object_index is None or object_index not in collection.convexes:
                raise GenerationError(
                    f"{collection.source_package}: fallback convex is absent"
                )
            normal = collection.convexes[object_index].content_key
            mirror_index = collection.convex_mirrors.get(object_index)
            mirror = (
                collection.convexes[mirror_index].content_key
                if mirror_index is not None
                else bytes(32)
            )
            geometry = normal + mirror
        else:
            raise AssertionError("selected unsupported fallback geometry")
        records.append(common + geometry)
    return rigid_key, tuple(sorted(records))


class MobileMapCook:
    def __init__(
        self,
        root: Path,
        spec: MapSpec,
        fallback_forrest_root: Path | None = None,
    ) -> None:
        self.spec = spec
        self.policy = SourcePolicy(root, spec.physx_shared_prefix)
        self.fallback_policy = (
            SourcePolicy(fallback_forrest_root)
            if fallback_forrest_root is not None
            else None
        )
        self._package_cache: dict[Path, UEPackage] = {}
        self._collection_cache: dict[
            tuple[str, str], PhysXCollection
        ] = {}
        self._fallback_collection_keys: set[tuple[str, str]] = set()
        self._instances: tuple[SerialBodyInstance, ...] | None = None
        self._active_instances: tuple[SerialBodyInstance, ...] | None = None

    @staticmethod
    def _sort_paths(paths: Iterable[Path]) -> list[Path]:
        return sorted(paths, key=lambda path: path.as_posix().casefold())

    def _package(self, path: Path) -> UEPackage:
        absolute = path.absolute()
        package = self._package_cache.get(absolute)
        if package is None:
            package = UEPackage.load(self.policy, absolute)
            self._package_cache[absolute] = package
        return package

    def _proxy_group(
        self, runtime: Path, name: str
    ) -> tuple[int, list[SerialBodyInstance]]:
        headers = self._sort_paths((runtime / name).glob("*.umap"))
        result: list[SerialBodyInstance] = []
        for header in headers:
            result.extend(self._package(header).serial_body_instances())
        return len(headers), result

    def _foliage_group(
        self, runtime: Path, kind: str
    ) -> tuple[int, list[SerialBodyInstance]]:
        directory = runtime / kind / f"{kind}Streamer"
        headers = self._sort_paths(directory.glob("*.uasset"))
        result: list[SerialBodyInstance] = []
        for header in headers:
            package = self._package(header)
            if package.serial_body_instances():
                result.extend(package.positioned_serial_body_instances())
        return len(headers), result

    def _landscape_group(
        self, runtime: Path
    ) -> tuple[int, list[SerialBodyInstance]]:
        headers = self._sort_paths(
            (runtime / "LandscapePhysics").rglob("LandscapeCollision_*.uasset")
        )
        result: list[SerialBodyInstance] = []
        for header in headers:
            positioned = self._package(header).positioned_serial_body_instances()
            if (
                len(positioned) != 1
                or positioned[0].body_setup_export_index is None
            ):
                raise GenerationError(
                    f"{header}: expected one local LandscapeCollision body"
                )
            result.extend(positioned)
        return len(headers), result

    def source_instances(self) -> tuple[SerialBodyInstance, ...]:
        if self._instances is not None:
            return self._instances
        if self.spec.target_marker is not None:
            marker = self.policy.root / Path(self.spec.target_marker)
            if not marker.is_file():
                raise GenerationError(
                    f"{self.spec.name}: missing target marker {marker}"
                )
            marker_instances = self._package(marker).serial_body_instances()
            if len(marker_instances) != self.spec.expected_target_marker_instances:
                raise GenerationError(
                    f"{self.spec.name}: target marker serial instance count "
                    f"{len(marker_instances)} != "
                    f"{self.spec.expected_target_marker_instances}"
                )
        instances: list[SerialBodyInstance] = []
        for runtime_spec in self.spec.runtimes:
            runtime = self.policy.build_maps / Path(runtime_spec.relative_path)
            if not runtime.is_dir():
                raise GenerationError(
                    f"{self.spec.name}: missing Mobile runtime {runtime}"
                )
            for name, expected in runtime_spec.groups.items():
                if name in PROXY_DIRECTORIES:
                    package_count, values = self._proxy_group(runtime, name)
                elif name in ("Tree", "Bushes"):
                    package_count, values = self._foliage_group(runtime, name)
                elif name == "LandscapePhysics":
                    package_count, values = self._landscape_group(runtime)
                else:
                    raise AssertionError(f"unknown source group {name}")
                if package_count != expected.packages or len(values) != expected.instances:
                    raise GenerationError(
                        f"{self.spec.name}:{runtime_spec.relative_path}/{name}: "
                        f"packages/instances {package_count}/{len(values)} != "
                        f"{expected.packages}/{expected.instances}"
                    )
                instances.extend(values)
        if len(instances) != self.spec.expected_raw_instances:
            raise GenerationError(
                f"{self.spec.name}: raw instance count {len(instances)} != "
                f"{self.spec.expected_raw_instances}"
            )
        self._instances = tuple(instances)
        return self._instances

    def active_instances(self) -> tuple[SerialBodyInstance, ...]:
        if self._active_instances is not None:
            return self._active_instances
        unique: dict[tuple[object, ...], SerialBodyInstance] = {}
        zero_scale = 0
        for instance in self.source_instances():
            if any(abs(component) < 1.0e-8 for component in instance.scaling):
                zero_scale += 1
                continue
            key = instance_key(instance)
            previous = unique.setdefault(key, instance)
            if previous.flags != instance.flags:
                raise GenerationError(
                    f"{self.spec.name}: duplicate instance has conflicting flags: "
                    f"{instance.source_package}/{instance.element_index}"
                )
        if zero_scale != self.spec.expected_zero_scale_instances:
            raise GenerationError(
                f"{self.spec.name}: zero-scale instance count {zero_scale} != "
                f"{self.spec.expected_zero_scale_instances}"
            )
        if (
            self.spec.expected_unique_instances is not None
            and len(unique) != self.spec.expected_unique_instances
        ):
            raise GenerationError(
                f"{self.spec.name}: active unique instance count {len(unique)} != "
                f"{self.spec.expected_unique_instances}"
            )
        self._active_instances = tuple(unique.values())
        return self._active_instances

    def _collection_for(
        self, instance: SerialBodyInstance
    ) -> PhysXCollection:
        key = (instance.body_setup_package, instance.body_setup_object)
        collection = self._collection_cache.get(key)
        if collection is None:
            try:
                collection = load_physx_collection(self.policy, *key)
            except GenerationError as primary_error:
                collection = self._fallback_collection(
                    instance.body_setup_package,
                    instance.body_setup_object,
                    primary_error,
                )
                self._fallback_collection_keys.add(key)
            self._collection_cache[key] = collection
        return collection

    def _fallback_collection(
        self,
        package_name: str,
        object_name: str,
        primary_error: GenerationError,
    ) -> PhysXCollection:
        """Resolve a missing shared BodySetup from the newer Mobile Forrest PAK.

        The object name ends in UE's decimal collision-content identifier.  A
        fallback is accepted only when every state copy with that exact name
        contains the same SEBD bytes and exports the requested body setup.
        Existing-but-malformed primary packages are not silently replaced.
        """

        if self.fallback_policy is None:
            raise primary_error
        primary_direct = game_package_header(self.policy, package_name)
        primary_prefix = primary_direct.stem + "_"
        primary_candidates = [
            path
            for path in primary_direct.parent.glob(primary_prefix + "*.uasset")
            if path.stem.startswith(primary_prefix)
            and path.stem[len(primary_prefix) :].isdigit()
        ]
        if primary_direct.is_file() or primary_candidates:
            raise primary_error

        candidate_sources: list[tuple[SourcePolicy, Path]] = []
        candidate_policies = [self.policy]
        if self.fallback_policy is not None:
            candidate_policies.append(self.fallback_policy)
        seen_paths: set[str] = set()
        for candidate_policy in candidate_policies:
            for directory in self._sort_paths(
                candidate_policy.build_maps.glob("PhysXShared*")
            ):
                candidate = directory / f"{object_name}.uasset"
                normalized = os.path.normcase(str(candidate.absolute()))
                if candidate.is_file() and normalized not in seen_paths:
                    seen_paths.add(normalized)
                    candidate_sources.append((candidate_policy, candidate))
        if not candidate_sources:
            raise GenerationError(
                f"{package_name}/{object_name}: primary Mobile BodySetup is "
                f"missing and no exact Mobile PhysXShared fallback exists "
                f"({primary_error})"
            )

        parsed: list[tuple[str, PhysXCollection]] = []
        for candidate_policy, header in candidate_sources:
            package = UEPackage.load(candidate_policy, header)
            matching = [
                index
                for index, export in enumerate(package.exports)
                if export.object_name.display == object_name
                and package.package_index_name(export.class_index)
                == "PhysXSerialBodySetup"
            ]
            if len(matching) != 1:
                raise GenerationError(
                    f"{header}: exact fallback export {object_name} count "
                    f"{len(matching)} != 1"
                )
            blob = extract_physx_blob(package)
            parsed.append(
                (
                    sha256_hex(blob),
                    PhysXCollectionParser(blob, package.package_name).parse(),
                )
            )
        semantic_keys = {
            collection_collision_semantics(collection)
            for _, collection in parsed
        }
        if len(semantic_keys) != 1:
            raise GenerationError(
                f"{package_name}/{object_name}: {len(candidate_sources)} Mobile "
                f"fallback copies have {len(semantic_keys)} different "
                "selected-collision meanings"
            )
        return parsed[0][1]

    def compile(self) -> DFCOLScene:
        triangle_pool: dict[bytes, TriangleMesh] = {}
        height_pool: dict[bytes, HeightFieldRecord] = {}
        box_pool: dict[bytes, BoxRecord] = {}
        convex_pool: dict[bytes, ConvexMesh] = {}
        pending: list[PendingActor] = []

        def register_geometry(
            pool: dict[bytes, object], key: bytes, record: object, payload: bytes
        ) -> None:
            previous = pool.get(key)
            if previous is None:
                pool[key] = record
            elif _geometry_record_payload(previous) != payload:
                raise GenerationError("SHA-256 collision in geometry pool")

        for instance in self.active_instances():
            collection = self._collection_for(instance)
            if len(collection.rigid_statics) != 1:
                raise GenerationError(
                    f"{collection.source_package}: expected one rigid actor"
                )
            rigid = next(iter(collection.rigid_statics.values()))
            if not identity_transform(rigid.global_pose):
                raise GenerationError(
                    f"{collection.source_package}: non-identity cooked rigid pose"
                )
            actor_pose = Transform(
                canonical_quaternion(instance.rotation),
                tuple(f32(value) for value in instance.location),
            )
            instance_scale = tuple(f32(value) for value in instance.scaling)
            if any(
                abs(value) < 1.0e-6 or abs(value) > 1.0e6
                for value in instance_scale
            ):
                raise GenerationError(
                    f"{instance.source_package}: unsupported scale {instance_scale!r}"
                )
            provenance_base = (
                f"{instance.source_package}:{instance.source_export}"
                f"/export[{instance.component_export_index}]"
                f"/owner[{instance.owner_export_index}]"
                f"/parent[{instance.attach_parent_export_index}]"
                f"/element[{instance.element_index}]/{instance.body_setup_object}"
            )

            for shape_index in rigid.shape_indices:
                shape = collection.shapes[shape_index]
                if not selected_physx_shape(shape):
                    continue
                local_position = multiply_vec3(
                    shape.local_pose.position, instance_scale
                )
                local_rotation = canonical_quaternion(
                    shape.local_pose.rotation
                )
                scale_rotation = (0.0, 0.0, 0.0, 1.0)

                if shape.geometry_type == PX_GEOM_TRIANGLE:
                    if not identity_mesh_scale(shape.mesh_scale):
                        raise GenerationError(
                            f"{collection.source_package}: non-identity "
                            "triangle PxMeshScale"
                        )
                    object_index = shape.geometry_object_index
                    mesh = collection.triangles.get(
                        -1 if object_index is None else object_index
                    )
                    if mesh is None:
                        raise GenerationError(
                            f"{collection.source_package}: triangle shape has no mesh"
                        )
                    register_geometry(
                        triangle_pool,
                        mesh.content_key,
                        mesh,
                        _geometry_record_payload(mesh),
                    )
                    geometry_type = DFCOL_TRIANGLE
                    geometry_key = mesh.content_key
                    geometry_scale = instance_scale

                elif shape.geometry_type == PX_GEOM_HEIGHTFIELD:
                    if any(
                        abs(value - 1.0) > 1.0e-6 for value in instance_scale
                    ):
                        raise GenerationError(
                            f"{collection.source_package}: scaled height field"
                        )
                    object_index = shape.geometry_object_index
                    source = collection.height_fields.get(
                        -1 if object_index is None else object_index
                    )
                    scales = (
                        shape.height_scale,
                        shape.row_scale,
                        shape.column_scale,
                    )
                    if source is None or any(value is None for value in scales):
                        raise GenerationError(
                            f"{collection.source_package}: incomplete height field"
                        )
                    height_scale, row_scale, column_scale = (
                        f32(float(value)) for value in scales
                    )
                    flags = shape.geometry_flags
                    if flags & ~0x02:
                        raise GenerationError(
                            f"{collection.source_package}: height-field flags "
                            f"0x{flags:x}"
                        )
                    payload = (
                        struct.pack(
                            "<IIfffB3x",
                            source.rows,
                            source.columns,
                            height_scale,
                            row_scale,
                            column_scale,
                            flags,
                        )
                        + source.samples
                    )
                    geometry_key = hashlib.sha256(payload).digest()
                    record = HeightFieldRecord(
                        source.rows,
                        source.columns,
                        height_scale,
                        row_scale,
                        column_scale,
                        flags,
                        source.samples,
                        geometry_key,
                    )
                    register_geometry(height_pool, geometry_key, record, payload)
                    geometry_type = DFCOL_HEIGHTFIELD
                    geometry_scale = (column_scale, height_scale, row_scale)

                elif shape.geometry_type == PX_GEOM_BOX:
                    if shape.box_half_extents is None:
                        raise GenerationError(
                            f"{collection.source_package}: box has no extents"
                        )
                    half_extents = tuple(
                        f32(max(abs(scale) * half, 1.0e-4))
                        for half, scale in zip(
                            shape.box_half_extents,
                            instance_scale,
                            strict=True,
                        )
                    )
                    payload = struct.pack("<3f", *half_extents)
                    geometry_key = hashlib.sha256(payload).digest()
                    record = BoxRecord(half_extents, geometry_key)
                    register_geometry(box_pool, geometry_key, record, payload)
                    geometry_type = DFCOL_BOX
                    geometry_scale = half_extents

                elif shape.geometry_type == PX_GEOM_CONVEX:
                    if not identity_mesh_scale(shape.mesh_scale):
                        raise GenerationError(
                            f"{collection.source_package}: non-identity "
                            "convex PxMeshScale"
                        )
                    object_index = shape.geometry_object_index
                    if object_index is None:
                        raise GenerationError(
                            f"{collection.source_package}: convex has no mesh"
                        )
                    use_mirror, compensation = convex_scale_policy(
                        instance_scale
                    )
                    if use_mirror:
                        object_index = collection.convex_mirrors.get(
                            object_index, -1
                        )
                    mesh = collection.convexes.get(object_index)
                    if mesh is None:
                        raise GenerationError(
                            f"{collection.source_package}: selected convex or "
                            "its NegX cook is absent"
                        )
                    register_geometry(
                        convex_pool,
                        mesh.content_key,
                        mesh,
                        _geometry_record_payload(mesh),
                    )
                    geometry_type = DFCOL_CONVEX
                    geometry_key = mesh.content_key
                    geometry_scale = tuple(
                        f32(abs(value)) for value in instance_scale
                    )
                    local_rotation = multiply_quaternions(
                        compensation, shape.local_pose.rotation
                    )

                else:
                    raise GenerationError(
                        f"{collection.source_package}: unsupported geometry "
                        f"{shape.geometry_type}"
                    )

                pending.append(
                    PendingActor(
                        actor_pose,
                        geometry_type,
                        geometry_scale,
                        scale_rotation,
                        Transform(local_rotation, local_position),
                        geometry_key,
                        f"{provenance_base}/shape[{shape_index}]",
                    )
                )

        triangles = tuple(record for _, record in sorted(triangle_pool.items()))
        height_fields = tuple(record for _, record in sorted(height_pool.items()))
        boxes = tuple(record for _, record in sorted(box_pool.items()))
        convexes = tuple(record for _, record in sorted(convex_pool.items()))
        geometry_ids = (
            {record.content_key: index for index, record in enumerate(triangles)},
            {record.content_key: index for index, record in enumerate(height_fields)},
            {record.content_key: index for index, record in enumerate(boxes)},
            {record.content_key: index for index, record in enumerate(convexes)},
        )

        packed_actor_map: dict[bytes, ActorRecord] = {}
        for actor in pending:
            geometry_id = geometry_ids[actor.geometry_type].get(
                actor.geometry_key
            )
            if geometry_id is None:
                raise AssertionError("pending geometry was not registered")
            final = ActorRecord(
                actor.actor_pose,
                actor.geometry_type,
                actor.geometry_scale,
                actor.scale_rotation,
                actor.local_pose,
                geometry_id,
                actor.provenance,
            )
            packed_actor_map.setdefault(pack_actor(final), final)
        actors = tuple(packed_actor_map[key] for key in sorted(packed_actor_map))
        return DFCOLScene(
            triangles, height_fields, boxes, convexes, actors
        )

    def audit(self) -> dict[str, object]:
        active = self.active_instances()
        return {
            "map": self.spec.name,
            "state_policy": self.spec.state_policy,
            "target_marker": self.spec.target_marker,
            "target_marker_serial_instances": (
                self.spec.expected_target_marker_instances
                if self.spec.target_marker is not None
                else None
            ),
            "raw_instances": len(self.source_instances()),
            "active_unique_instances": len(active),
            "zero_scale_instances_omitted": self.spec.expected_zero_scale_instances,
            "source_files_read": len(self.policy.read_log),
            "source_readset_sha256": source_readset_sha256(
                self.policy.read_log
            ),
            "fallback_forrest_collections": len(
                self._fallback_collection_keys
            ),
            "fallback_forrest_source_files_read": (
                len(self.fallback_policy.read_log)
                if self.fallback_policy is not None
                else 0
            ),
        }


def source_file_manifest(
    policy: SourcePolicy,
) -> list[dict[str, object]]:
    return source_file_records(policy.read_log)


def source_file_records(
    read_log: dict[str, tuple[int, str]],
) -> list[dict[str, object]]:
    return [
        {"path": path, "bytes": size, "sha256": digest}
        for path, (size, digest) in sorted(read_log.items())
    ]


def merge_source_logs(
    *policies: SourcePolicy | None,
) -> dict[str, tuple[int, str]]:
    merged: dict[str, tuple[int, str]] = {}
    for policy in policies:
        if policy is None:
            continue
        for path, record in policy.read_log.items():
            if merged.setdefault(path, record) != record:
                raise GenerationError(f"source changed between map states: {path}")
    return merged


def compile_mobile_map(cook: MobileMapCook) -> tuple[bytes, dict[str, object]]:
    name = cook.spec.name
    print(f"compile_begin map={name}", file=sys.stderr, flush=True)
    scene = cook.compile()
    data, stats = serialize_dfcol(scene)
    repeated, repeated_stats = serialize_dfcol(scene)
    if data != repeated or stats != repeated_stats:
        raise GenerationError(f"{name}: nondeterministic serialization")
    entry = {
        **cook.audit(),
        "file": f"{name}.dfcol",
        "sha256": sha256_hex(data),
        **dataclasses.asdict(stats),
        "source_files": source_file_manifest(cook.policy),
        "fallback_forrest_source_files": (
            source_file_manifest(cook.fallback_policy)
            if cook.fallback_policy is not None else []
        ),
    }
    print(
        f"compile_end map={name} actors={stats.actors} "
        f"bytes={stats.file_bytes} sha256={entry['sha256']}",
        file=sys.stderr,
        flush=True,
    )
    return data, entry


def build_output_set(
    input_root: Path,
    secret_service_root: Path,
    forrest_root: Path,
    selected_names: set[str],
) -> tuple[dict[str, bytes], dict[str, object]]:
    files: dict[str, bytes] = {}
    maps: dict[str, object] = {}

    for spec in MAP_SPECS:
        if spec.name not in selected_names:
            continue
        source_root = (
            secret_service_root
            if spec.name == "SecretService"
            else input_root
        )
        fallback_root = None if spec.name == "SecretService" else forrest_root
        cook = MobileMapCook(source_root, spec, fallback_root)
        data, entry = compile_mobile_map(cook)
        name = f"{spec.name}.dfcol"
        files[name] = data
        maps[spec.name] = entry
        if spec.name == "SpaceCenter":
            event_spec = spacecenter_with_event_spec(spec)
            event_cook = MobileMapCook(source_root, event_spec, fallback_root)
            event_data, event_entry = compile_mobile_map(event_cook)
            event_name = f"{event_spec.name}.dfcol"
            files[event_name] = event_data
            sources = merge_source_logs(cook.policy, event_cook.policy)
            fallback_sources = merge_source_logs(
                cook.fallback_policy, event_cook.fallback_policy
            )
            maps[spec.name] = {
                **entry,
                "default_state": "WithoutEvent",
                "states": {name: entry, event_name: event_entry},
                "source_files": source_file_records(sources),
                "source_files_read": len(sources),
                "source_readset_sha256": source_readset_sha256(sources),
                "fallback_forrest_source_files": source_file_records(fallback_sources),
                "fallback_forrest_source_files_read": len(fallback_sources),
                "fallback_forrest_collections": len(
                    cook._fallback_collection_keys | event_cook._fallback_collection_keys
                ),
            }

    if "Forrest" in selected_names:
        print("compile_begin map=Forrest", file=sys.stderr, flush=True)
        policy = SourcePolicy(forrest_root)
        cook = ForrestCook(policy)
        scenes = {state: cook.compile_state(*state) for state in STATE_PAIRS}
        state_manifest: dict[str, object] = {}
        for state in STATE_PAIRS:
            name = state_file_name(*state)
            data, stats = serialize_dfcol(scenes[state])
            repeated, repeated_stats = serialize_dfcol(scenes[state])
            if data != repeated or stats != repeated_stats:
                raise GenerationError(
                    f"Forrest {state}: nondeterministic serialization"
                )
            files[name] = data
            state_manifest[name] = {
                "sha256": sha256_hex(data),
                **dataclasses.asdict(stats),
            }
        default_name = state_file_name(*DEFAULT_STATE)
        files["Forrest.dfcol"] = files[default_name]
        default_stats = state_manifest[default_name]
        maps["Forrest"] = {
            "map": "Forrest",
            "state_policy": "WithoutAirCrash + WithoutFire",
            "default_state": "_".join(DEFAULT_STATE),
            "file": "Forrest.dfcol",
            **default_stats,
            "states": state_manifest,
            "source_files_read": len(policy.read_log),
            "source_readset_sha256": source_readset_sha256(
                policy.read_log
            ),
            "source_files": source_file_manifest(policy),
            "optional_pak_used": False,
        }
        print(
            f"compile_end map=Forrest actors={default_stats['actors']} "
            f"bytes={default_stats['file_bytes']} "
            f"sha256={default_stats['sha256']}",
            file=sys.stderr,
            flush=True,
        )

    manifest: dict[str, object] = {
        "format": "DFCOL CN Mobile all-playable-maps manifest v2",
        "source_kind": "CN Mobile UE4 cooked packages only",
        "legacy_input_root": str(input_root.absolute()),
        "secret_service_input_root": str(secret_service_root.absolute()),
        "forrest_input_root": str(forrest_root.absolute()),
        "maps": maps,
        "playable_maps": sorted(selected_names),
        "excluded_legacy_files": {},
        "replaced_legacy_files": {
            "SecretService.dfcol": (
                "regenerated as the firing range from the Maps/ShootingArea "
                "marker, ShootingArea runtime proxies, and PhysXShared_ShootingArea"
            )
        },
        "forbidden_inputs_used": [],
        "selection_policy": {
            "included": list(PROXY_DIRECTORIES)
            + ["Tree/TreeStreamer", "Bushes/BushesStreamer", "LandscapePhysics"],
            "excluded": [
                "FarPhysicsProxy alternate LOD",
                "render-only batch/HLOD directories",
                "inactive event-state unions",
            ],
        },
    }
    files["dfcol_mobile_manifest.json"] = canonical_json(manifest)
    return files, manifest


def _path_snapshot(path: Path) -> tuple[int, int, int, int, int] | None:
    """Return a no-follow identity snapshot, including directory mutations."""

    try:
        status = os.stat(_long_windows_path(path), follow_symlinks=False)
    except FileNotFoundError:
        return None
    return (
        status.st_mode,
        status.st_dev,
        status.st_ino,
        status.st_mtime_ns,
        status.st_ctime_ns,
    )


def _is_symlink(path: Path) -> bool:
    try:
        return os.path.islink(_long_windows_path(path))
    except OSError:
        return False


def _directory_is_empty(path: Path) -> bool:
    with os.scandir(_long_windows_path(path)) as entries:
        return next(entries, None) is None


def _fsync_directory(path: Path) -> None:
    """Persist directory entries where the host exposes directory fsync."""

    if os.name == "nt":
        return
    descriptor = os.open(
        _long_windows_path(path),
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _unique_sibling(output: Path, purpose: str) -> Path:
    base = output.name[:48] or "output"
    for _ in range(100):
        candidate = output.parent / (
            f".{base}.{purpose}-{os.getpid()}-{uuid.uuid4().hex}"
        )
        if _path_snapshot(candidate) is None and not _is_symlink(candidate):
            return candidate
    raise GenerationError(
        f"cannot reserve unique {purpose} path beside output: {output.parent}"
    )


def _assert_unchanged(
    path: Path,
    expected: tuple[int, int, int, int, int] | None,
    purpose: str,
) -> None:
    if _path_snapshot(path) != expected:
        raise GenerationError(
            f"{purpose} changed during generation; refusing to modify it: {path}"
        )


def _assert_same_object(
    path: Path,
    expected: tuple[int, int, int, int, int],
    purpose: str,
) -> None:
    current = _path_snapshot(path)
    if current is None or current[:3] != expected[:3]:
        raise GenerationError(
            f"{purpose} was replaced; refusing to remove it: {path}"
        )


def _remove_owned_tree(
    path: Path,
    *,
    output: Path,
    purpose: str,
    expected: tuple[int, int, int, int, int] | None = None,
) -> None:
    """Remove only a generated sibling path or the exact published output."""

    allowed_prefixes = (
        f".{(output.name[:48] or 'output')}.staging-",
        f".{(output.name[:48] or 'output')}.backup-",
    )
    if path != output and (
        path.parent != output.parent
        or not any(path.name.startswith(prefix) for prefix in allowed_prefixes)
    ):
        raise GenerationError(f"refusing to remove ambiguous {purpose}: {path}")
    if expected is not None:
        _assert_unchanged(path, expected, purpose)
    snapshot = _path_snapshot(path)
    if snapshot is None and not _is_symlink(path):
        return
    if _is_symlink(path):
        raise GenerationError(f"refusing to follow {purpose} symlink: {path}")
    if not os.path.isdir(_long_windows_path(path)):
        raise GenerationError(f"refusing to remove non-directory {purpose}: {path}")
    shutil.rmtree(_long_windows_path(path))


def _inspect_output(
    output: Path, *, overwrite: bool
) -> tuple[int, int, int, int, int] | None:
    if _is_symlink(output):
        raise GenerationError(f"--output must not be a symlink: {output}")
    snapshot = _path_snapshot(output)
    if snapshot is None:
        return None
    if not os.path.isdir(_long_windows_path(output)):
        raise GenerationError(f"--output exists and is not a directory: {output}")
    if not overwrite and not _directory_is_empty(output):
        raise GenerationError(
            f"--output is not empty; pass --overwrite to replace it: {output}"
        )
    return snapshot


def validate_output_separation(
    output: Path,
    input_roots: Sequence[Path],
) -> None:
    """Reject either direction of overlap between output and cooked inputs."""

    resolved_output = output.resolve(strict=False)
    protected_paths = (
        ("source checkout", SOURCE_CHECKOUT_ROOT),
        ("Python executable", Path(sys.executable).resolve(strict=False)),
    )
    for label, protected in protected_paths:
        try:
            protected.relative_to(resolved_output)
        except ValueError:
            continue
        raise GenerationError(
            f"--output must not contain the {label}: "
            f"output={resolved_output} protected={protected}"
        )

    for input_root in input_roots:
        resolved_input = input_root.resolve(strict=False)
        try:
            resolved_output.relative_to(resolved_input)
            output_within_input = True
        except ValueError:
            output_within_input = False
        try:
            resolved_input.relative_to(resolved_output)
            input_within_output = True
        except ValueError:
            input_within_output = False
        if output_within_input or input_within_output:
            raise GenerationError(
                "--output and cooked input roots must not overlap: "
                f"output={resolved_output} input={resolved_input}"
            )


def _publish_staging(
    output: Path,
    staging: Path,
    *,
    overwrite: bool,
    initial_output: tuple[int, int, int, int, int] | None,
) -> None:
    current_output = _inspect_output(output, overwrite=overwrite)
    if current_output != initial_output:
        raise GenerationError(
            f"--output changed while files were staged; refusing to replace it: {output}"
        )

    staging_snapshot = _path_snapshot(staging)
    if staging_snapshot is None:
        raise GenerationError(f"staging directory disappeared: {staging}")
    backup: Path | None = None
    backup_snapshot: tuple[int, int, int, int, int] | None = None
    published_snapshot: tuple[int, int, int, int, int] | None = None
    old_moved = False
    published = False

    try:
        if current_output is not None:
            backup = _unique_sibling(output, "backup")
            _assert_unchanged(output, current_output, "output directory")
            os.replace(_long_windows_path(output), _long_windows_path(backup))
            old_moved = True
            backup_snapshot = _path_snapshot(backup)
            if backup_snapshot is None:
                raise GenerationError(f"output backup disappeared: {backup}")
            _fsync_directory(output.parent)

        _assert_unchanged(staging, staging_snapshot, "staging directory")
        os.replace(_long_windows_path(staging), _long_windows_path(output))
        published = True
        published_snapshot = _path_snapshot(output)
        if published_snapshot is None:
            raise GenerationError(f"published output disappeared: {output}")
        _fsync_directory(output.parent)
    except BaseException as publish_error:
        try:
            if published:
                _assert_unchanged(output, published_snapshot, "published output")
                os.replace(_long_windows_path(output), _long_windows_path(staging))
                published = False
            if old_moved and backup is not None:
                _assert_unchanged(backup, backup_snapshot, "output backup")
                os.replace(_long_windows_path(backup), _long_windows_path(output))
                old_moved = False
            _fsync_directory(output.parent)
        except BaseException as rollback_error:
            raise GenerationError(
                "output publication failed and the previous output could not "
                f"be restored; backup retained at {backup}: {rollback_error}"
            ) from publish_error
        if isinstance(publish_error, GenerationError):
            raise
        raise GenerationError(f"cannot publish output directory: {publish_error}") from publish_error

    if old_moved and backup is not None:
        _remove_owned_tree(
            backup,
            output=output,
            purpose="output backup",
            expected=backup_snapshot,
        )
        _fsync_directory(output.parent)


def write_atomic(
    output: Path,
    files: dict[str, bytes],
    *,
    overwrite: bool = False,
    input_roots: Sequence[Path] = (),
) -> None:
    """Write and atomically publish one complete output-directory generation."""

    output = output.absolute()
    if output == output.parent:
        raise GenerationError(f"refusing filesystem-root --output: {output}")
    validate_output_separation(output, input_roots)
    output.parent.mkdir(parents=True, exist_ok=True)
    initial_output = _inspect_output(output, overwrite=overwrite)
    if not files:
        raise GenerationError("refusing to publish an empty output set")

    staging = _unique_sibling(output, "staging")
    os.mkdir(_long_windows_path(staging))
    staging_identity = _path_snapshot(staging)
    if staging_identity is None:
        raise GenerationError(f"cannot create staging directory: {staging}")
    try:
        for name, data in sorted(files.items()):
            filename = Path(name)
            if (
                not name
                or filename.is_absolute()
                or filename.name != name
                or name in {".", ".."}
            ):
                raise GenerationError(f"unsafe output filename: {name!r}")
            destination = staging / name
            with open(_long_windows_path(destination), "xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            if (
                os.stat(_long_windows_path(destination), follow_symlinks=False).st_size
                != len(data)
            ):
                raise GenerationError(f"short staged output: {destination}")
        _fsync_directory(staging)
        _publish_staging(
            output,
            staging,
            overwrite=overwrite,
            initial_output=initial_output,
        )
    finally:
        if _path_snapshot(staging) is not None or _is_symlink(staging):
            _assert_same_object(staging, staging_identity, "staging directory")
            _remove_owned_tree(
                staging,
                output=output,
                purpose="staging directory",
            )


def parse_arguments(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument(
        "--forrest-input",
        type=Path,
        default=None,
        help="Forrest cooked root (defaults to --input)",
    )
    parser.add_argument(
        "--secret-service-input",
        type=Path,
        default=None,
        help="SecretService cooked root (defaults to --input)",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="replace an existing non-empty output directory transactionally",
    )
    parser.add_argument(
        "--map",
        action="append",
        dest="maps",
        choices=[spec.name for spec in MAP_SPECS] + ["Forrest"],
        help="generate the selected map and its state variants; repeat as needed",
    )
    parser.add_argument(
        "--audit",
        action="store_true",
        help="parse and validate source instance closure without writing files",
    )
    arguments = parser.parse_args(argv)
    if arguments.forrest_input is None:
        arguments.forrest_input = arguments.input
    if arguments.secret_service_input is None:
        arguments.secret_service_input = arguments.input
    return arguments


def main(argv: Sequence[str] | None = None) -> int:
    arguments = parse_arguments(sys.argv[1:] if argv is None else argv)
    selected = set(arguments.maps or [spec.name for spec in MAP_SPECS] + ["Forrest"])
    if arguments.audit:
        report: dict[str, object] = {}
        for spec in MAP_SPECS:
            if spec.name in selected:
                source_root = (
                    arguments.secret_service_input
                    if spec.name == "SecretService"
                    else arguments.input
                )
                default_report = MobileMapCook(
                    source_root, spec
                ).audit()
                report[spec.name] = default_report
                if spec.name == "SpaceCenter":
                    event_spec = spacecenter_with_event_spec(spec)
                    report[spec.name] = {
                        **default_report,
                        "default_state": "WithoutEvent",
                        "states": {
                            f"{spec.name}.dfcol": default_report,
                            f"{event_spec.name}.dfcol": MobileMapCook(
                                source_root, event_spec
                            ).audit(),
                        },
                    }
        if "Forrest" in selected:
            policy = SourcePolicy(arguments.forrest_input)
            report["Forrest"] = ForrestCook(policy).audit(
                parse_all_collections=False
            )
        print(canonical_json(report).decode("utf-8"), end="")
        return 0

    input_roots = (
        arguments.input,
        arguments.secret_service_input,
        arguments.forrest_input,
    )
    validate_output_separation(arguments.output, input_roots)
    absolute_output = arguments.output.absolute()
    if absolute_output == absolute_output.parent:
        raise GenerationError(f"refusing filesystem-root --output: {absolute_output}")
    _inspect_output(absolute_output, overwrite=arguments.overwrite)
    files, manifest = build_output_set(
        arguments.input,
        arguments.secret_service_input,
        arguments.forrest_input,
        selected,
    )
    write_atomic(
        arguments.output,
        files,
        overwrite=arguments.overwrite,
        input_roots=input_roots,
    )
    print(canonical_json(manifest).decode("utf-8"), end="")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except GenerationError as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(2)
