import json
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from pyroclastic.magmalyze.corpus import seed_coverage
from pyroclastic.magmalyze.corpus.seed_minimize import sha256


class SeedCoverageCache(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory(prefix="seed-edge-cache-")
        self.root = Path(self.temporary_directory.name)
        self.binary = self.root / "target"
        self.binary.write_bytes(b"target binary")
        self.library = self.root / "libtarget.so"
        self.library.write_bytes(b"target library")
        self.project = SimpleNamespace(
            loader=SimpleNamespace(
                all_objects=[
                    SimpleNamespace(binary=str(self.binary), provides=None),
                    SimpleNamespace(binary=str(self.library), provides=None),
                ]
            ),
            arch="AMD64",
            simos=SimpleNamespace(),
        )
        self.seed = self.root / "seed"
        self.seed.write_bytes(b"input")

    def tearDown(self):
        self.temporary_directory.cleanup()

    def test_cache_round_trip_unions_per_seed_edges(self):
        argv = [str(self.binary), "/tmp/input.txt"]
        fingerprint = seed_coverage.project_fingerprint(self.project, argv, None, 30000)
        digest = sha256(self.seed)
        cache_path = seed_coverage._cache_path(self.root / "seed_edges", fingerprint, digest)
        seed_coverage._write_json_atomic(
            cache_path,
            {
                "fingerprint": fingerprint,
                "seed_sha256": digest,
                "edge_count": 2,
                "edges": [[1, 2], [2, 3]],
            },
        )

        edges = seed_coverage.load_seed_edges(
            self.root / "seed_edges", self.project, argv, [str(self.seed), str(self.seed)], None, 30000
        )

        self.assertEqual(edges, {(1, 2), (2, 3)})

    def test_fingerprint_changes_with_replay_configuration_or_loaded_binary(self):
        argv = [str(self.binary), "/tmp/input.txt"]
        original = seed_coverage.project_fingerprint(self.project, argv, None, 30000)

        self.assertNotEqual(
            original, seed_coverage.project_fingerprint(self.project, argv, 500, 30000)
        )
        self.assertNotEqual(
            original, seed_coverage.project_fingerprint(self.project, argv, None, 20000)
        )
        self.assertNotEqual(
            original,
            seed_coverage.project_fingerprint(
                self.project, [str(self.binary), "/tmp/other-input.txt"], None, 30000
            ),
        )

        self.library.write_bytes(b"updated target library")
        self.assertNotEqual(
            original, seed_coverage.project_fingerprint(self.project, argv, None, 30000)
        )

    def test_missing_seed_cache_fails_with_preprocessing_instructions(self):
        with self.assertRaisesRegex(FileNotFoundError, "lava-seed-coverage"):
            seed_coverage.load_seed_edges(
                self.root / "seed_edges",
                self.project,
                [str(self.binary), "/tmp/input.txt"],
                [str(self.seed)],
                None,
                30000,
            )

    @unittest.skipIf(shutil.which("cc") is None, "no C compiler (cc)")
    def test_preprocessing_persists_metrics_and_reuses_existing_seed_edges(self):
        from pyroclastic.magmalyze.concolic import explore_demo
        from pyroclastic.magmalyze.concolic.angr_concolic_explore import SYMBOLIC_FS_PATH, SeedTraceTimeout

        workdir = self.root / "preprocess"
        workdir.mkdir()
        binary = Path(explore_demo.build_target("labyrinth", str(workdir)))
        seeds_dir = workdir / "seed-min"
        seeds_dir.mkdir()
        seed_file = seeds_dir / "seed.bin"
        seed_file.write_bytes(bytes(8))
        cache_root = workdir / "seed_edges"
        project_paths = SimpleNamespace(
            config={"command": f"{binary} {{input_file}}"},
            generate_executable_install_dir=binary.parent,
        )

        fingerprint_dir = seed_coverage.preprocess_seed_coverage(
            project_paths, seeds_dir, cache_root, max_steps=100
        )
        manifest_path = fingerprint_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["seed_count"], 1)
        self.assertEqual(manifest["traced_seeds"], 1)
        self.assertGreater(manifest["peak_rss_mb"], 0)
        self.assertGreaterEqual(manifest["seeds"][0]["elapsed_seconds"], 0)
        self.assertGreater(manifest["seeds"][0]["steps"], 0)

        import angr

        actual_argv = [str(binary), SYMBOLIC_FS_PATH]
        project = angr.Project(str(binary), auto_load_libs=True, load_debug_info=False)
        edges = seed_coverage.load_seed_edges(
            cache_root, project, actual_argv, [str(seed_file)], max_steps=100, solver_timeout_ms=30000
        )
        self.assertEqual(len(edges), manifest["unique_edge_count"])

        seed_coverage.preprocess_seed_coverage(project_paths, seeds_dir, cache_root, max_steps=100)
        updated_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(updated_manifest["cache_hits"], 1)
        self.assertEqual(updated_manifest["traced_seeds"], 0)

        unfinished_seed = seeds_dir / "unfinished.bin"
        unfinished_seed.write_bytes(bytes([1]) * 8)
        with patch(
            "pyroclastic.magmalyze.concolic.angr_concolic_explore.trace_seed_edges",
            side_effect=SeedTraceTimeout(unfinished_seed.name),
        ) as trace:
            seed_coverage.preprocess_seed_coverage(
                project_paths, seeds_dir, cache_root, max_steps=100, timeout=3600
            )
        self.assertIsNotNone(trace.call_args.kwargs["deadline"])
        partial = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertTrue(partial["timed_out"])
        self.assertEqual(partial["cache_hits"], 1)
        self.assertEqual(partial["remaining_seeds"], 1)
        self.assertFalse((fingerprint_dir / f"{sha256(unfinished_seed)}.json").exists())

    def test_batch_exploration_defaults_to_minimized_seeds_without_modifying_them(self):
        from pyroclastic.magmalyze.concolic import angr_concolic_explore as ace

        config_dir = self.root / "config"
        minimized_seeds = config_dir / "seed-min"
        raw_seeds = self.root / "build" / "inputs"
        minimized_seeds.mkdir(parents=True)
        raw_seeds.mkdir(parents=True)
        minimized_seed = minimized_seeds / "kept.bin"
        minimized_seed.write_bytes(b"kept")
        (raw_seeds / "raw.bin").write_bytes(b"raw")
        project_paths = SimpleNamespace(
            name="toy",
            config={"config_dir": str(config_dir), "command": "/bin/true {input_file}"},
            config_dir=config_dir,
            generate_directory_inputs_path=str(raw_seeds),
            generate_executable_install_dir=self.root / "install",
            generate_project_root_directory=self.root / "generation" / "toy",
        )
        result = SimpleNamespace(completed=[], files=0, flips=[])

        with patch.object(ace, "explore", return_value=result) as explore_mock:
            ace.perform_batch_concolic_exploration(project_paths, seed_coverage_filter=False)

        self.assertEqual(explore_mock.call_args.args[2], [str(minimized_seed)])
        self.assertEqual(
            explore_mock.call_args.kwargs["output_dirs"],
            (str(config_dir / "generated_inputs"),),
        )
        self.assertEqual(
            explore_mock.call_args.kwargs["seed_edges_dir"],
            str(project_paths.generate_project_root_directory / "seed_edges"),
        )
        self.assertEqual([path.name for path in minimized_seeds.iterdir()], ["kept.bin"])

    def test_batch_exploration_reports_missing_inputs(self):
        from pyroclastic.magmalyze.concolic import angr_concolic_explore as ace

        config_dir = self.root / "empty-config"
        config_dir.mkdir()
        project_paths = SimpleNamespace(
            name="toy",
            config={"config_dir": str(config_dir), "command": "/bin/true {input_file}"},
            config_dir=config_dir,
            generate_directory_inputs_path="",
            generate_executable_install_dir=self.root / "install",
            generate_project_root_directory=self.root / "generation" / "toy",
        )

        with self.assertRaisesRegex(RuntimeError, "No input files found"):
            ace.perform_batch_concolic_exploration(project_paths, seed_coverage_filter=False)


if __name__ == "__main__":
    unittest.main()
