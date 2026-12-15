r"""
How KLEE random-path, DFS and uniform selection explore two tiny C programs.

labyrinth (explore_labyrinth.png)
---------------------------------
Each of eight input bytes chooses L (below 128) or R (128 and above).
Read from the root down. Three decisions are shown here. The real tree
has eight levels of decisions and 2**8 = 256 possible paths.

                         root
                     /          \
                   L              R
                 /   \          /   \
               LL     LR      RL     RR
              /  \   /  \    /  \   /  \
            LLL LLR LRL LRR RLL RLR RRL RRR

The top plots turn each completed path into one row. Read across for
decisions (white = L, black = R) and down for completion order.
Here are two possible orders for the same eight leaves above.

             DFS       KLEE random-path
             RRR             LRL
             RRL             RRR
             RLR             LLL
             RLL             RLL
             LRR             LRR
             LRL             RRL
             LLR             LLR
             LLL             RLR

DFS finishes a subtree before leaving it. In the example above,
the first column stays the same for four rows, the second for two,
and the third changes every row.
That's the staircase in the DFS barcode. KLEE walks from the root again
at each selection, choosing randomly between live children. Consecutive
finishes can come from opposite sides, so the barcode looks scrambled.

What changes with the random seed? These tests and magmalyze-demo use
seed 7 by default, so the same setup should reproduce the same plots.
Try magmalyze-demo --seed 3. Our DFS randomizes which child goes first
at each fork. The black and white blocks can swap places, but the
staircase remains because DFS still finishes each subtree together.
KLEE random-path can reshuffle the completion order across subtrees.

In the lower plots each square represents one possible path. Color gives
its completion order. White squares are unfinished when the run stops.
Here KLEE runs to exhaustion and DFS gets a 2,000-step budget.

labyrinth_lopsided (explore_labyrinth_lopsided.png)
---------------------------------------------------
The first of nine bytes chooses between two very different workloads.

                            byte 0
                      < 128 /    \ >= 128
                           /      \
                  bytes 1 through 8    one state
                        /  \              |
                       L    R        200 loop iterations
                      / \  / \            |
                     ...  ...         prints S and a sum
                  256 paths             1 path

"Shallow" counts forks. The loop takes many steps but never forks again.
That keeps it alive while the other side accumulates live states.

Suppose the branching side has 31 live states and the loop has one.
What is the chance that the loop gets the next step?

    KLEE random-path    1/2   = 50%      choose a side at the root
    Uniform             1/32  =  3.125%  choose one of 32 live states

Neither strategy considers how close a state is to finishing. While both
sides are live, KLEE keeps giving the loop half the chances at the root.
Under uniform selection, every new live state dilutes the loop's share.
The plot tracks the cumulative fraction of selections given to the loop
until it finishes or the step budget runs out.

The starvation test asks how often the loop gets another turn after the
first fork. Both strategies can reach the >= 128 side. KLEE gives it a
50% chance per selection while both sides are live, with no guarantee
of finishing by a particular step. Uniform can finish it too. With seed
7 in the example plot, KLEE finished the loop at step 486 and uniform
had yet to finish it when the 1,500-step budget ran out.

Running the tests
-----------------
The exploration tests need angr and a C compiler. They skip if either is
missing or LAVA_SKIP_ANGR_TESTS=1. The comparisons use a fixed seed and
step counts so machine speed doesn't decide the outcome. See the tests
for the reasoning behind the thresholds.

With matplotlib installed, the tests save plots to $LAVA_TEST_REPORTS
(default test_reports/), which CI uploads as an artifact.
To draw the plots yourself, run magmalyze-demo.
"""
import os
import shutil
import subprocess
import tempfile
import unittest

from pyroclastic.magmalyze.concolic import explore_demo as demo

REPORTS = os.environ.get("LAVA_TEST_REPORTS", "test_reports")
SEED = 7
# labyrinth_lopsided, measured over seeds 1-5: KLEE's shallow-side share
# was 0.48-0.51 over ~420 selections (binomial sd ~0.024, so 0.4 is ~4 sd away), and
# uniform's was 0.013-0.015
SHALLOW_SHARE_KLEE_MIN = 0.4
SHALLOW_SHARE_UNIFORM_MAX = 0.1


def _skip_reason():
    if os.environ.get("LAVA_SKIP_ANGR_TESTS"):
        return "LAVA_SKIP_ANGR_TESTS is set"
    if shutil.which("cc") is None:
        return "no C compiler (cc)"
    try:
        import angr  # noqa: F401
    except ImportError:
        return "angr is not installed"
    return None


SKIP = _skip_reason()


@unittest.skipIf(SKIP is not None, SKIP or "")
class LabyrinthExploration(unittest.TestCase):
    """Balanced tree of 256 paths: KLEE finds them all, in an order that isn't depth-first."""

    @classmethod
    def setUpClass(cls):
        cls.workdir = tempfile.mkdtemp(prefix="labyrinth_")
        cls.binary = demo.build_target("labyrinth", cls.workdir)
        seed_file = demo.zero_seed("labyrinth", cls.workdir)
        # KLEE runs to exhaustion (about a minute); DFS only needs enough completions to
        # show its shape
        cls.klee = demo.run("labyrinth", cls.binary, seed_file, "klee", SEED)
        cls.dfs = demo.run("labyrinth", cls.binary, seed_file, "dfs", SEED, max_steps=2000)
        cls.klee_paths = demo.lr_paths(cls.klee)
        cls.dfs_paths = demo.lr_paths(cls.dfs)
        demo.plot_labyrinth({"klee": cls.klee, "dfs": cls.dfs}, os.path.join(REPORTS, "explore_labyrinth.png"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.workdir, ignore_errors=True)

    def test_klee_finds_every_path(self):
        self.assertIsNone(self.klee.error)
        self.assertEqual(self.klee.errored, 0)
        self.assertEqual(len(self.klee_paths), 256)
        self.assertEqual(len(set(self.klee_paths)), 256)
        for p in self.klee_paths:
            self.assertRegex(p, r"^[LR]{8}$")

    def test_generated_inputs_replay_on_the_real_binary(self):
        """Each solved input, run concretely, takes exactly the path angr said it would."""
        replay = os.path.join(self.workdir, "replay.bin")
        for gen in self.klee.completed:
            with open(replay, "wb") as f:
                f.write(gen.data)
            out = subprocess.run([self.binary, replay], capture_output=True, check=True).stdout
            self.assertEqual(out.splitlines()[0], gen.stdout.splitlines()[0],
                             f"input {gen.data.hex()} replayed to a different path")

    def test_dfs_is_depth_first(self):
        """
        DFS drains one side of the first fork before the other: at most 2 runs of equal
        first decisions, and consecutive paths share most of their prefix.
        """
        self.assertGreaterEqual(len(self.dfs_paths), 32)
        self.assertLessEqual(demo.first_decision_runs(self.dfs_paths), 2)
        self.assertGreaterEqual(demo.mean_common_prefix(self.dfs_paths), 4.0)

    def test_klee_is_not_depth_first(self):
        """
        KLEE's first 64 paths: a random order has about 32.5 first-decision runs (sd ~4), so
        >= 16 is ~4 sd below the mean and DFS's 2 is nowhere close. Two random paths share a
        prefix of about 1 decision; <= 2.5 still sits far below DFS's ~6.
        """
        first64 = self.klee_paths[:64]
        self.assertGreaterEqual(demo.first_decision_runs(first64), 16)
        self.assertLessEqual(demo.mean_common_prefix(first64), 2.5)


@unittest.skipIf(SKIP is not None, SKIP or "")
class LopsidedExploration(unittest.TestCase):
    """
    One long, fork-free path opposite a 256-path subtree. This is what separates KLEE
    random-path from uniform random selection, which labyrinth can't.
    """

    # KLEE finishes the shallow path around step 460; uniform hadn't by step 3000
    MAX_STEPS = 1500

    @classmethod
    def setUpClass(cls):
        cls.workdir = tempfile.mkdtemp(prefix="lopsided_")
        binary = demo.build_target("labyrinth_lopsided", cls.workdir)
        seed_file = demo.zero_seed("labyrinth_lopsided", cls.workdir)
        cls.klee = demo.run("labyrinth_lopsided", binary, seed_file, "klee", SEED, max_steps=cls.MAX_STEPS)
        cls.uniform = demo.run("labyrinth_lopsided", binary, seed_file, "uniform", SEED, max_steps=cls.MAX_STEPS)
        demo.plot_lopsided({"klee": cls.klee, "uniform": cls.uniform},
                           os.path.join(REPORTS, "explore_labyrinth_lopsided.png"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.workdir, ignore_errors=True)

    def test_klee_gives_the_shallow_side_half(self):
        share, window, done = demo.lopsided_shallow_share(self.klee)
        self.assertIsNotNone(done, "KLEE never finished the shallow path")
        self.assertGreater(window, 100)
        self.assertGreater(share, SHALLOW_SHARE_KLEE_MIN)
        self.assertLess(share, 1 - SHALLOW_SHARE_KLEE_MIN)

    def test_uniform_starves_the_shallow_side(self):
        share, _, _ = demo.lopsided_shallow_share(self.uniform)
        self.assertLess(share, SHALLOW_SHARE_UNIFORM_MAX)

    def test_klee_finishes_the_shallow_path_first(self):
        _, _, klee_done = demo.lopsided_shallow_share(self.klee)
        _, _, uniform_done = demo.lopsided_shallow_share(self.uniform)
        self.assertLess(klee_done, uniform_done if uniform_done is not None else self.MAX_STEPS + 1)


def _seed_file(workdir: str, size: int) -> str:
    path = os.path.join(workdir, f"zero_{size}.bin")
    with open(path, "wb") as f:
        f.write(bytes(size))
    return path


@unittest.skipIf(SKIP is not None, SKIP or "")
class SeedFlipperTargetCache(unittest.TestCase):
    def test_in_target_caches_true_and_false_lookups(self):
        from unittest.mock import Mock
        from pyroclastic.magmalyze.concolic.angr_concolic_explore import SeedFlipper

        main_object = object()
        for resolved_object, expected in ((main_object, True), (None, False)):
            with self.subTest(expected=expected):
                project = Mock()
                project.loader.main_object = main_object
                project.loader.find_object_containing.return_value = resolved_object
                flipper = SeedFlipper(project=project)

                self.assertEqual(flipper.in_target(0x1000), expected)
                self.assertEqual(flipper.in_target(0x1000), expected)
                project.loader.find_object_containing.assert_called_once_with(0x1000)


@unittest.skipIf(SKIP is not None, SKIP or "")
class ConcolicExploration(unittest.TestCase):
    """
    Concolic exploration: every input byte symbolic, preconstrained to a
    seed, branch flips become new runs.
    """

    @classmethod
    def setUpClass(cls):
        from pyroclastic.magmalyze.concolic.angr_concolic_explore import explore
        cls.explore = staticmethod(explore)
        cls.workdir = tempfile.mkdtemp(prefix="seeded_")
        cls.binary = demo.build_target("labyrinth", cls.workdir)
        cls.argv = [cls.binary, "{SYMBOLIC_FILE_PATH}"]
        cls.out = os.path.join(cls.workdir, "out")
        # labyrinth's 8 tests are one loop branch, so lift the per-edge limit and the seed
        # filter to let it enumerate the whole tree
        cls.full = explore(cls.binary, cls.argv, [_seed_file(cls.workdir, 8)],
                           strategy="klee", seed=SEED, max_flips_per_edge=None, seed_coverage_filter=False,
                           output_dirs=(cls.out,), strict=True)
        cls.paths = demo.lr_paths(cls.full)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.workdir, ignore_errors=True)

    def test_finds_every_path_from_one_seed(self):
        self.assertIsNone(self.full.error)
        self.assertEqual(len(self.paths), 256)
        self.assertEqual(len(set(self.paths)), 256)
        # The seed's own path is one of them, and a 256-leaf tree needs exactly 255 flips
        self.assertIn("LLLLLLLL", self.paths)
        self.assertEqual(len(self.full.flips), 255)

    def test_seed_edge_trace_matches_preconstrained_replay(self):
        import angr
        from pyroclastic.magmalyze.concolic.angr_concolic_explore import (
            SYMBOLIC_FS_PATH, _edges, create_seeded_state, trace_seed_edges
        )

        actual_argv = [arg.replace("{SYMBOLIC_FILE_PATH}", SYMBOLIC_FS_PATH) for arg in self.argv]
        seed_file = _seed_file(self.workdir, 8)
        project = angr.Project(self.binary, auto_load_libs=True, load_debug_info=False)
        state = create_seeded_state(project, actual_argv, seed_file)
        reference = project.factory.simulation_manager(state.copy())
        for _ in range(500):
            if not reference.active:
                break
            reference.step()
        expected = set()
        for path_state in reference.active + reference.deadended:
            expected |= _edges(path_state)

        trace_summary = []
        actual = trace_seed_edges(
            project,
            [state],
            max_steps=500,
            actual_argv=actual_argv,
            on_seed_complete=lambda name, edges, steps, elapsed: trace_summary.append(
                (name, edges, steps, elapsed)
            ),
        )
        self.assertEqual(actual, expected)
        self.assertEqual(trace_summary[0][0], os.path.basename(seed_file))
        self.assertEqual(trace_summary[0][1], expected)
        self.assertGreater(trace_summary[0][2], 0)
        self.assertLessEqual(trace_summary[0][2], 500)
        self.assertGreaterEqual(trace_summary[0][3], 0)

    def test_explore_uses_cached_seed_edges_without_replaying(self):
        from unittest.mock import patch
        from pathlib import Path

        import angr
        from pyroclastic.magmalyze.concolic import angr_concolic_explore as ace
        from pyroclastic.magmalyze.corpus.seed_coverage import (
            _cache_path, _write_json_atomic, project_fingerprint,
        )
        from pyroclastic.magmalyze.corpus.seed_minimize import sha256

        seed_file = _seed_file(self.workdir, 8)
        actual_argv = [arg.replace("{SYMBOLIC_FILE_PATH}", ace.SYMBOLIC_FS_PATH) for arg in self.argv]
        project = angr.Project(self.binary, auto_load_libs=True, load_debug_info=False)
        fingerprint = project_fingerprint(project, actual_argv, 1, 30000)
        digest = sha256(Path(seed_file))
        cache_root = os.path.join(self.workdir, "seed_edges")
        _write_json_atomic(
            _cache_path(Path(cache_root), fingerprint, digest),
            {
                "fingerprint": fingerprint,
                "seed_sha256": digest,
                "edge_count": 0,
                "edges": [],
                "steps": 500,
                "elapsed_seconds": 0.1,
                "process_peak_rss_mb_at_trace": 1,
            },
        )

        with patch.object(ace, "trace_seed_edges", side_effect=AssertionError("replayed seed")):
            result = self.explore(
                self.binary,
                self.argv,
                [seed_file],
                strategy="klee",
                seed=SEED,
                max_steps=1,
                seed_edges_dir=cache_root,
                output_dirs=(os.path.join(self.workdir, "cached-out"),),
                strict=True,
            )

        self.assertIsNone(result.error)

    def test_inputs_replay_on_the_real_binary(self):
        replay = os.path.join(self.workdir, "replay.bin")
        for gen in self.full.completed:
            with open(replay, "wb") as f:
                f.write(gen.data)
            out = subprocess.run([self.binary, replay], capture_output=True, check=True).stdout
            self.assertEqual(out.splitlines()[0], gen.stdout.splitlines()[0])

    def test_every_input_is_written_and_logged(self):
        import json
        files = sorted(f for f in os.listdir(self.out) if f.endswith(".bin"))
        # One file per distinct input: a finished path reuses the file its flip wrote
        self.assertEqual(len(files), self.full.files)
        self.assertEqual(len(files), len({g.data for g in self.full.inputs}))
        self.assertTrue(all(g.file and os.path.isfile(g.file) for g in self.full.inputs))
        self.assertFalse([f for f in os.listdir(self.out) if f.endswith(".tmp")])
        with open(os.path.join(self.out, "generated_inputs.jsonl")) as f:
            records = [json.loads(line) for line in f]
        self.assertEqual(sorted(r["file"] for r in records), files)
        self.assertTrue(all(r["seed"] == SEED and r["strategy"] == "klee" for r in records))

    def test_big_seed_still_finds_new_paths(self):
        """
        Why this generalizes to real inputs: a 1000-byte seed where only bytes 0-7 matter.
        Every byte is symbolic, but only input-dependent branches get flipped, so the 992
        unused bytes cost solver time, not search effort: it keeps flipping the branch that
        matters (137 flips in 1000 steps on the 8-byte seed; a full run of the 1000-byte one
        finds all 256 paths but takes ~3 min, so this stops at 1000 steps). Every flip is a
        distinct new input.
        """
        big = _seed_file(self.workdir, 1000)
        result = self.explore(self.binary, self.argv, [big], strategy="klee", seed=SEED,
                              max_flips_per_edge=None, seed_coverage_filter=False, max_steps=1000, strict=True)
        self.assertGreaterEqual(len(result.flips), 50)
        self.assertEqual(len({f.data for f in result.flips}), len(result.flips))
        self.assertTrue(all(len(f.data) == 1000 for f in result.flips))

    def test_solver_timeout_survives_a_flip(self):
        """
        The per-query timeout is set on each seed state, and set again on a flipped state
        (removing the preconstraints rebuilds its solver, which would drop it).
        """
        import angr
        from pyroclastic.magmalyze.concolic import angr_concolic_explore as ace
        p = angr.Project(self.binary, auto_load_libs=True, load_debug_info=True)
        state = ace.create_seeded_state(p, [self.binary, ace.SYMBOLIC_FS_PATH],
                                        _seed_file(self.workdir, 8), solver_timeout_ms=1234)
        self.assertEqual(state.solver._solver.timeout, 1234)
        flipper = ace.SeedFlipper(project=p, max_flips_per_edge=None, solver_timeout_ms=1234)
        sm = p.factory.simulation_manager([state], save_unsat=True)
        flipped = []
        while sm.active and not flipped:
            sm.step()
            flipped = flipper.flip(sm.stashes.get('unsat', []))
            sm.drop(stash='unsat')
        self.assertTrue(flipped, "never reached the input-dependent branch")
        self.assertEqual(flipped[0][0].solver._solver.timeout, 1234)

    def test_default_bounds_limit_the_flips(self):
        """
        Defaults: the all-zero seed covers the L edge, so the seed filter leaves only the R
        edge, and max_flips_per_edge=4 allows 4 flips of it.
        """
        bounded = self.explore(self.binary, self.argv, [_seed_file(self.workdir, 8)],
                               strategy="klee", seed=SEED, strict=True)
        self.assertEqual(len(bounded.flips), 4)
        self.assertGreater(bounded.flips_skipped, 0)


SIGTERM_RUNNER = """
import sys
from pyroclastic.magmalyze.concolic.angr_concolic_explore import explore
binary, seed_file, out = sys.argv[1:4]
r = explore(binary, [binary, "{SYMBOLIC_FILE_PATH}"], [seed_file], strategy="klee",
            seed=7, max_flips_per_edge=None, seed_coverage_filter=False, output_dirs=(out,))
print("STOPPED_AFTER", r.steps, r.files, flush=True)
"""


@unittest.skipIf(SKIP is not None, SKIP or "")
class StopsCleanlyOnSigterm(unittest.TestCase):
    """
    What SLURM does at a time limit: SIGTERM, then SIGKILL after a grace period. A run must
    stop cleanly on SIGTERM, with everything it found already on disk.
    """

    def test_sigterm_stops_the_run_and_keeps_the_inputs(self):
        import json
        import signal
        import sys
        import time
        workdir = tempfile.mkdtemp(prefix="sigterm_")
        try:
            binary = demo.build_target("labyrinth", workdir)
            out = os.path.join(workdir, "out")
            src = os.path.join(demo.find_repo_root(), "python", "src")
            env = dict(os.environ, PYTHONPATH=src + os.pathsep + os.environ.get("PYTHONPATH", ""))
            proc = subprocess.Popen([sys.executable, "-c", SIGTERM_RUNNER, binary, _seed_file(workdir, 8), out],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, text=True)
            # Wait until it has written a few inputs, i.e. it's mid-exploration, then stop it
            deadline = time.time() + 300
            while time.time() < deadline and proc.poll() is None:
                if os.path.isdir(out) and len([f for f in os.listdir(out) if f.endswith(".bin")]) >= 10:
                    break
                time.sleep(0.5)
            self.assertIsNone(proc.poll(), "the run finished before it could be interrupted")
            proc.send_signal(signal.SIGTERM)
            output, _ = proc.communicate(timeout=120)
            self.assertEqual(proc.returncode, 0, output[-2000:])
            stopped = [line for line in output.splitlines() if line.startswith("STOPPED_AFTER")]
            self.assertTrue(stopped, output[-2000:])
            steps, n_inputs = map(int, stopped[0].split()[1:])
            self.assertLess(steps, 5405, "it ran to completion instead of stopping")
            files = [f for f in os.listdir(out) if f.endswith(".bin")]
            with open(os.path.join(out, "generated_inputs.jsonl")) as f:
                logged = [json.loads(line)["file"] for line in f]
            self.assertEqual(len(files), n_inputs)
            self.assertEqual(sorted(files), sorted(logged))
        finally:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == '__main__':
    unittest.main()
