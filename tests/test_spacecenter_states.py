from __future__ import annotations

import contextlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dfm_cover_dump.dfcol import verify_output_dir
from test_bundled_generator import load_generator


class SpaceCenterStateTests(unittest.TestCase):
    """Synthetic source records exercise the real compiler and publication path."""

    def setUp(self) -> None:
        self.g = g = load_generator()
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        temporary = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.root = Path(temporary) / "MapsCooked"
        self.output = Path(temporary) / "output"
        build_maps = self.root / "DeltaForce/Content/Maps/BuildMaps"
        self.base = g.RuntimeSpec("SpaceCenter_Ma1/Runtime", g.groups(BigPhysicsProxy=(1, 1)))
        self.without = g.RuntimeSpec(
            "SpaceCenter_DynamicRequest/SpaceCenter_WithoutEvent_Ma1/Runtime",
            g.groups(BigPhysicsProxy=(1, 1)),
        )
        self.with_event = g.RuntimeSpec(
            "SpaceCenter_DynamicRequest/SpaceCenter_WithEvent_Ma1/Runtime",
            g.groups(BigPhysicsProxy=(1, 1)),
        )
        self.positions = {
            self.base.relative_path: 0.0,
            self.without.relative_path: 100.0,
            self.with_event.relative_path: 200.0,
        }
        self.headers = {}
        for runtime in (self.base, self.without, self.with_event):
            header = build_maps / runtime.relative_path / "BigPhysicsProxy/fixture.umap"
            header.parent.mkdir(parents=True)
            header.write_bytes(b"synthetic instance source")
            self.headers[runtime.relative_path] = header
        self.body = build_maps / "PhysXShared_SpaceCenter_Fixture/box.uasset"
        self.body.parent.mkdir()
        self.body.write_bytes(b"synthetic box source")
        self.default_spec = g.MapSpec(
            "SpaceCenter", "/Game/Maps/BuildMaps/PhysXShared_SpaceCenter_",
            (self.base, self.without), 2, 2,
            state_policy="base + SpaceCenter_WithoutEvent_Ma1",
        )
        self.collection = g.PhysXCollection(
            "/Game/Maps/BuildMaps/PhysXShared_SpaceCenter_Fixture/box",
            "synthetic", (), (), (), {}, {},
            shapes={1: g.PxShapeRecord(
                object_index=1, actor_object_index=0, shape_flags=11,
                query_filter=(0, 0, 0, 19), exclusive_actor_count=1,
                geometry_type=g.PX_GEOM_BOX, local_pose=g.IDENTITY_TRANSFORM,
                mesh_scale=g.IDENTITY_MESH_SCALE, geometry_object_index=None,
                box_half_extents=(1.0, 2.0, 3.0), height_scale=None,
                row_scale=None, column_scale=None, geometry_flags=0,
            )},
            rigid_statics={0: g.PxRigidStaticRecord(0, g.IDENTITY_TRANSFORM, (1,))},
        )
        self.base_reads = 0
        self.change_common_on_second_read = False

        def proxy_group(cook, runtime, name):
            relative = runtime.relative_to(cook.policy.build_maps).as_posix()
            if relative == self.base.relative_path:
                self.base_reads += 1
                if self.change_common_on_second_read and self.base_reads == 2:
                    self.headers[relative].write_bytes(b"changed synthetic instance source")
            headers = sorted((runtime / name).glob("*.umap"))
            values = []
            for header in headers:
                cook.policy.read_bytes(header)
                values.append(g.SerialBodyInstance(
                    source_package="/Game/Maps/BuildMaps/" + relative + "/fixture",
                    source_export="FixtureComponent", element_index=0, flags=0,
                    location=(self.positions[relative], 0.0, 0.0),
                    rotation=(0.0, 0.0, 0.0, 1.0), scaling=(1.0, 1.0, 1.0),
                    body_setup_package=self.collection.source_package,
                    body_setup_object="box", body_setup_package_index=-1,
                    body_setup_import_index=0, body_setup_export_index=None,
                    source_info=g.FNameRef("Fixture", 0, 0),
                ))
            return len(headers), values

        def collection_for(cook, instance):
            cook.policy.read_bytes(self.body)
            return self.collection

        for name, value in (
            ("MAP_SPECS", (self.default_spec,)),
            ("SPACECENTER_WITH_EVENT_RUNTIME", self.with_event),
            ("SPACECENTER_WITH_EVENT_UNIQUE_INSTANCES", 2),
        ):
            self.stack.enter_context(mock.patch.object(g, name, value))
        self.stack.enter_context(mock.patch.object(g.MobileMapCook, "_proxy_group", proxy_group))
        self.stack.enter_context(mock.patch.object(g.MobileMapCook, "_collection_for", collection_for))

    def run_generator(self, *extra: str, map_name: str | None = "SpaceCenter"):
        stdout = io.StringIO()
        arguments = ["--input", str(self.root), "--output", str(self.output)]
        if map_name is not None:
            arguments.extend(("--map", map_name))
        arguments.extend(extra)
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            result = self.g.main(arguments)
        self.assertEqual(result, 0)
        return json.loads(stdout.getvalue())

    def positions_in(self, filename: str) -> set[float]:
        data = (self.output / filename).read_bytes()
        count = struct.unpack_from("<I", data, 40)[0]
        start = len(data) - count * 92
        return {struct.unpack_from("<f", data, start + i * 92 + 16)[0] for i in range(count)}

    def test_selected_map_publishes_exactly_two_separate_states(self) -> None:
        manifest = self.run_generator()
        self.assertEqual(
            {p.name for p in self.output.iterdir()},
            {"SpaceCenter.dfcol", "SpaceCenter_WithEvent.dfcol", "dfcol_mobile_manifest.json"},
        )
        self.assertEqual(self.positions_in("SpaceCenter.dfcol"), {0.0, 100.0})
        self.assertEqual(self.positions_in("SpaceCenter_WithEvent.dfcol"), {0.0, 200.0})
        entry = manifest["maps"]["SpaceCenter"]
        self.assertEqual(manifest["playable_maps"], ["SpaceCenter"])
        self.assertEqual(entry["file"], "SpaceCenter.dfcol")
        self.assertEqual(entry["default_state"], "WithoutEvent")
        self.assertEqual(set(entry["states"]), {"SpaceCenter.dfcol", "SpaceCenter_WithEvent.dfcol"})
        self.assertEqual(entry["sha256"], entry["states"]["SpaceCenter.dfcol"]["sha256"])
        source_sets = [{x["path"] for x in state["source_files"]} for state in entry["states"].values()]
        self.assertEqual({x["path"] for x in entry["source_files"]}, set.union(*source_sets))
        self.assertEqual(entry["source_files_read"], 4)
        self.assertEqual(len(source_sets[0] & source_sets[1]), 2)
        verified = verify_output_dir(self.output)
        self.assertTrue(verified["ok"], verified)
        self.assertEqual(verified["file_count"], 2)

    def test_audit_checks_both_states_without_writing(self) -> None:
        report = self.run_generator("--audit")["SpaceCenter"]
        self.assertEqual(set(report["states"]), {"SpaceCenter.dfcol", "SpaceCenter_WithEvent.dfcol"})
        for state in report["states"].values():
            self.assertEqual(state["raw_instances"], 2)
            self.assertEqual(state["active_unique_instances"], 2)
        self.assertFalse(self.output.exists())

    def test_missing_event_source_aborts_before_replacing_previous_output(self) -> None:
        self.headers[self.with_event.relative_path].unlink()
        self.output.mkdir()
        previous = self.output / "SpaceCenter.dfcol"
        previous.write_bytes(b"previous complete publication")
        with self.assertRaisesRegex(self.g.GenerationError, "SpaceCenter_WithEvent"):
            self.run_generator("--overwrite")
        self.assertEqual(previous.read_bytes(), b"previous complete publication")
        self.assertEqual([p.name for p in self.output.iterdir()], ["SpaceCenter.dfcol"])

    def test_audit_rejects_missing_event_source(self) -> None:
        self.headers[self.with_event.relative_path].unlink()
        with self.assertRaisesRegex(self.g.GenerationError, "SpaceCenter_WithEvent"):
            self.run_generator("--audit")
        self.assertFalse(self.output.exists())

    def test_changed_shared_source_between_states_rejects_output(self) -> None:
        self.change_common_on_second_read = True
        with self.assertRaisesRegex(self.g.GenerationError, "source changed between map states"):
            self.run_generator()
        self.assertFalse(self.output.exists())

    def test_other_maps_remain_single_file(self) -> None:
        other = self.g.dataclasses.replace(
            self.default_spec, name="Synthetic", runtimes=(self.base,),
            expected_raw_instances=1, expected_unique_instances=1,
        )
        with mock.patch.object(self.g, "MAP_SPECS", (other,)):
            manifest = self.run_generator(map_name="Synthetic")
        self.assertEqual({p.name for p in self.output.glob("*.dfcol")}, {"Synthetic.dfcol"})
        self.assertNotIn("states", manifest["maps"]["Synthetic"])
        self.assertTrue(verify_output_dir(self.output)["ok"])

    def test_default_dump_consolidates_forrest_and_spacecenter_manifests(self) -> None:
        g = self.g
        scene = g.MobileMapCook(self.root, self.default_spec).compile()
        body = self.body

        class SyntheticForrestCook:
            def __init__(self, policy):
                self.policy = policy

            def compile_state(self, air, fire):
                self.policy.read_bytes(body)
                x = (1000.0 if air == "WithAirCrash" else 2000.0)
                x += 100.0 if fire == "WithFire" else 200.0
                actor = g.dataclasses.replace(
                    scene.actors[0],
                    actor_pose=g.Transform((0.0, 0.0, 0.0, 1.0), (x, 0.0, 0.0)),
                )
                return g.dataclasses.replace(scene, actors=(actor,))

        # Also exercise a complete overwrite: legacy companion manifests must
        # disappear with the old output tree, rather than linger beside it.
        self.output.mkdir()
        (self.output / "Forrest.dfcol.manifest.json").write_bytes(b"old companion")
        with mock.patch.object(g, "ForrestCook", SyntheticForrestCook):
            manifest = self.run_generator("--overwrite", map_name=None)
        self.assertEqual(
            {p.name for p in self.output.glob("*.json")},
            {"dfcol_mobile_manifest.json"},
        )
        self.assertEqual(set(manifest["maps"]), {"SpaceCenter", "Forrest"})
        self.assertEqual(len(manifest["maps"]["SpaceCenter"]["states"]), 2)
        forrest = manifest["maps"]["Forrest"]
        self.assertEqual(forrest["default_state"], "WithoutAirCrash_WithoutFire")
        self.assertEqual(len(forrest["states"]), 4)
        self.assertEqual(forrest["source_files_read"], 1)
        self.assertEqual(
            (self.output / "Forrest.dfcol").read_bytes(),
            (self.output / "Forrest_WithoutAirCrash_WithoutFire.dfcol").read_bytes(),
        )
        verified = verify_output_dir(self.output)
        self.assertTrue(verified["ok"], verified)
        self.assertEqual(verified["file_count"], 7)
        self.assertIsNone(verified["companion_manifest"])


if __name__ == "__main__":
    unittest.main()
