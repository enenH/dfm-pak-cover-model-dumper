from __future__ import annotations

import json
import math
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dfm_cover_dump.dfcol import inspect_dfcol, verify_output_dir  # noqa: E402


MAGIC = b"DFCOL\r\n\x1a"
FORMAT = "DFCOL CN Mobile all-playable-maps manifest v2"
FORREST_FORMAT = "DFCOL Forrest generation manifest v2"
STAT_FIELDS = (
    "triangle_meshes",
    "height_fields",
    "boxes",
    "convex_meshes",
    "actors",
    "payload_bytes",
    "file_bytes",
    "payload_crc32",
    "header_crc32",
)


def actor(geometry_type: int, geometry_id: int, position_x: float = 0.0) -> bytes:
    return struct.pack(
        "<4f3fB3x3f4f4f3fI",
        0.0,
        0.0,
        0.0,
        1.0,
        position_x,
        0.0,
        0.0,
        geometry_type,
        1.0,
        1.0,
        1.0,
        0.0,
        0.0,
        0.0,
        1.0,
        0.0,
        0.0,
        0.0,
        1.0,
        0.0,
        0.0,
        0.0,
        geometry_id,
    )


def dfcol(payload: bytes, counts: tuple[int, int, int, int, int]) -> bytes:
    payload_crc = zlib.crc32(payload) & 0xFFFFFFFF
    header_prefix = MAGIC + struct.pack(
        "<10IQI",
        1,
        64,
        0x01020304,
        1,
        *counts,
        0,
        len(payload),
        payload_crc,
    )
    assert len(header_prefix) == 60
    header_crc = zlib.crc32(header_prefix) & 0xFFFFFFFF
    return header_prefix + struct.pack("<I", header_crc) + payload


def box_dfcol(*, actor_id: int = 0, position_x: float = 0.0) -> bytes:
    payload = struct.pack("<3f", 1.0, 2.0, 3.0)
    payload += actor(2, actor_id, position_x)
    return dfcol(payload, (0, 0, 1, 0, 1))


def triangle_dfcol(*, last_index: int = 2, first_vertex: float = 0.0) -> bytes:
    payload = struct.pack("<III", 3, 1, 0x02)
    payload += struct.pack(
        "<9f",
        first_vertex,
        0.0,
        0.0,
        1.0,
        0.0,
        0.0,
        0.0,
        1.0,
        0.0,
    )
    payload += struct.pack("<3H", 0, 1, last_index)
    payload += actor(0, 0)
    return dfcol(payload, (1, 0, 0, 0, 1))


def manifest_stats(result: dict[str, object]) -> dict[str, object]:
    return {
        "sha256": result["sha256"],
        **{field: result[field] for field in STAT_FIELDS},
    }


class InspectDfcolTests(unittest.TestCase):
    def write_fixture(self, root: Path, name: str, data: bytes) -> Path:
        path = root / name
        path.write_bytes(data)
        return path

    def error_codes(self, result: dict[str, object]) -> set[str]:
        return {error["code"] for error in result["errors"]}  # type: ignore[index]

    def test_valid_minimal_box_and_actor(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_fixture(Path(temporary), "Synthetic.dfcol", box_dfcol())
            result = inspect_dfcol(path)

        self.assertTrue(result["ok"], result)
        self.assertTrue(result["integrity_only"])
        self.assertEqual(result["boxes"], 1)
        self.assertEqual(result["actors"], 1)
        self.assertEqual(result["file_bytes"], len(box_dfcol()))
        self.assertEqual(result["sections"]["actors"]["bytes"], 92)

    def test_payload_crc_corruption_fails_closed(self) -> None:
        data = bytearray(box_dfcol())
        data[-1] ^= 0x01
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_fixture(Path(temporary), "Corrupt.dfcol", bytes(data))
            result = inspect_dfcol(path)

        self.assertFalse(result["ok"])
        self.assertIn("payload_crc_mismatch", self.error_codes(result))

    def test_truncated_file_is_rejected_before_section_walk(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_fixture(
                Path(temporary), "Truncated.dfcol", box_dfcol()[:-1]
            )
            result = inspect_dfcol(path)

        self.assertFalse(result["ok"])
        self.assertIn("physical_size_mismatch", self.error_codes(result))

    def test_triangle_index_must_reference_a_vertex(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_fixture(
                Path(temporary), "BadIndex.dfcol", triangle_dfcol(last_index=3)
            )
            result = inspect_dfcol(path)

        self.assertFalse(result["ok"])
        self.assertIn("index_out_of_range", self.error_codes(result))

    def test_geometry_float_must_be_finite(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_fixture(
                Path(temporary),
                "NonFinite.dfcol",
                triangle_dfcol(first_vertex=math.nan),
            )
            result = inspect_dfcol(path)

        self.assertFalse(result["ok"])
        self.assertIn("nonfinite_float", self.error_codes(result))

    def test_actor_geometry_id_must_be_in_type_local_range(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_fixture(
                Path(temporary), "BadActor.dfcol", box_dfcol(actor_id=1)
            )
            result = inspect_dfcol(path)

        self.assertFalse(result["ok"])
        self.assertIn("invalid_actor_geometry", self.error_codes(result))


class VerifyOutputDirectoryTests(unittest.TestCase):
    def make_aggregate(self, name: str, stats: dict[str, object]) -> dict[str, object]:
        return {
            "format": FORMAT,
            "maps": {"Synthetic": {"file": name, **stats}},
            "playable_maps": ["Synthetic"],
        }

    def test_aggregate_manifest_matches_synthetic_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            file_path = root / "Synthetic.dfcol"
            file_path.write_bytes(box_dfcol())
            inspected = inspect_dfcol(file_path)
            manifest = self.make_aggregate(file_path.name, manifest_stats(inspected))
            (root / "dfcol_mobile_manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )

            result = verify_output_dir(root)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["file_count"], 1)
        self.assertIn("Synthetic.dfcol", result["files"])

    def test_forrest_companion_declares_state_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            default_path = root / "Forrest.dfcol"
            state_path = root / "Forrest_WithoutAirCrash_WithoutFire.dfcol"
            default_path.write_bytes(box_dfcol())
            state_path.write_bytes(box_dfcol(position_x=4.0))
            default_stats = manifest_stats(inspect_dfcol(default_path))
            state_stats = manifest_stats(inspect_dfcol(state_path))
            aggregate = {
                "format": FORMAT,
                "maps": {"Forrest": {"file": default_path.name, **default_stats}},
                "playable_maps": ["Forrest"],
            }
            companion = {
                "format": FORREST_FORMAT,
                "default_file_sha256": default_stats["sha256"],
                "states": {state_path.name: state_stats},
            }
            (root / "dfcol_mobile_manifest.json").write_text(
                json.dumps(aggregate), encoding="utf-8"
            )
            (root / "Forrest.dfcol.manifest.json").write_text(
                json.dumps(companion), encoding="utf-8"
            )

            result = verify_output_dir(root)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["file_count"], 2)

    def test_unlisted_dfcol_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            declared = root / "Synthetic.dfcol"
            declared.write_bytes(box_dfcol())
            (root / "Unlisted.dfcol").write_bytes(box_dfcol())
            aggregate = self.make_aggregate(
                declared.name, manifest_stats(inspect_dfcol(declared))
            )
            (root / "dfcol_mobile_manifest.json").write_text(
                json.dumps(aggregate), encoding="utf-8"
            )

            result = verify_output_dir(root)

        self.assertFalse(result["ok"])
        codes = {error["code"] for error in result["errors"]}
        self.assertIn("unlisted_dfcol", codes)

    def test_manifest_path_cannot_escape_output_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            stats = manifest_stats(inspect_dfcol(self._write_box(root)))
            aggregate = self.make_aggregate("../Synthetic.dfcol", stats)
            (root / "dfcol_mobile_manifest.json").write_text(
                json.dumps(aggregate), encoding="utf-8"
            )

            result = verify_output_dir(root)

        self.assertFalse(result["ok"])
        self.assertEqual(result["errors"][0]["code"], "unsafe_manifest_path")

    @staticmethod
    def _write_box(root: Path) -> Path:
        path = root / "Synthetic.dfcol"
        path.write_bytes(box_dfcol())
        return path


if __name__ == "__main__":
    unittest.main()
