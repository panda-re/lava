"""Precompute and cache per-seed Angr edge coverage for Magmalyze."""

import argparse
import angr
import hashlib
import json
import os
import platform
import shlex
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, TypeAlias

from ...utils.vars import LavaPaths
from .seed_minimize import seed_inventory, sha256
from .coverage import compile, setup

Edge: TypeAlias = tuple[int, int]  # Source and destination block addresses.
DEFAULT_TIMEOUT = 24 * 60 * 60


def project_fingerprint(project: angr.Project, actual_argv: list[str], max_steps: int | None,
                        solver_timeout_ms: int | None) -> str:
    """
    Fingerprint the binary, loaded objects, and settings that determine replayed edges.
    Args:
        project: The angr project to fingerprint.
        actual_argv: The actual argv used to launch the binary.
        max_steps: The maximum number of steps to allow during replay.
        solver_timeout_ms: The solver timeout in milliseconds.
    Returns:
        A SHA256 hex digest of the fingerprint data.
    """
    loaded_objects = []
    for obj in project.loader.all_objects:
        binary = getattr(obj, "binary", None)
        if isinstance(binary, str) and Path(binary).is_file():
            identity = {"name": Path(binary).name, "sha256": sha256(Path(binary))}
        else:
            identity = {
                "name": getattr(obj, "provides", None) or str(binary or type(obj).__name__),
                "sha256": None,
            }
        loaded_objects.append(identity)
    loaded_objects.sort(key=lambda item: (str(item["name"]), str(item["sha256"])))

    fingerprint_data = {
        "angr_version": angr.__version__,
        "platform": sys.platform,
        "machine": platform.machine(),
        "architecture": str(project.arch),
        "simos": f"{type(project.simos).__module__}.{type(project.simos).__qualname__}",
        "loaded_objects": loaded_objects,
        "argv": ["<main-object>", *actual_argv[1:]],
        "max_steps": max_steps,
        "solver_timeout_ms": solver_timeout_ms,
        "state_options": ["ZERO_FILL_UNCONSTRAINED_MEMORY", "ALL_FILES_EXIST"],
        "auto_load_libs": True,
        "load_debug_info": False,
    }
    encoded = json.dumps(fingerprint_data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _cache_path(cache_root: Path, fingerprint: str, seed_sha256: str) -> Path:
    """
    Cache path for a seed edge record based on the cache root, 
    project fingerprint, and seed SHA256.
    Args:
        cache_root: The root directory for the seed edge cache.
        fingerprint: The project fingerprint.
        seed_sha256: The SHA256 hash of the seed file.
    Returns:
        The Path to the cached seed edge record JSON file.
    """
    return cache_root / fingerprint / f"{seed_sha256}.json"


def _read_seed_record(path: Path, fingerprint: str, seed_sha256: str) -> dict[str, Any]:
    """
    Read and validate a seed edge cache record from the given path.
    Args:
        path: The path to the seed edge cache record.
        fingerprint: The expected project fingerprint.
        seed_sha256: The expected SHA256 hash of the seed file.
    Returns:
        The parsed seed edge cache record as a dictionary.
    """
    with path.open(encoding="utf-8") as file:
        record = json.load(file)
    if not isinstance(record, dict):
        raise ValueError(f"Invalid seed edge cache record: {path}")
    if record.get("fingerprint") != fingerprint or record.get("seed_sha256") != seed_sha256:
        raise ValueError(f"Seed edge cache metadata does not match its path: {path}")
    edges = record.get("edges")
    if not isinstance(edges, list) or any(
        not isinstance(edge, list) or len(edge) != 2 or
        any(not isinstance(address, int) or isinstance(address, bool) for address in edge)
        for edge in edges
    ):
        raise ValueError(f"Invalid edge data in seed cache: {path}")
    if record.get("edge_count") != len(edges):
        raise ValueError(f"Seed edge cache count is inconsistent: {path}")
    return record


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    """
    Write JSON data to a file atomically by writing to a temporary file
    and then renaming it.
    Args:
        path: The target path to write the JSON data.
        data: The dictionary to serialize as JSON.
    Returns:
        None
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp",
            delete=False,
        ) as file:
            temporary_path = Path(file.name)
            json.dump(data, file, indent=2, sort_keys=True)
            file.write("\n")
        os.replace(temporary_path, path)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def load_seed_edges(cache_root: str | Path, project: angr.Project, actual_argv: list[str],
                    seed_files: list[str], max_steps: int | None,
                    solver_timeout_ms: int | None) -> set[Edge]:
    """
    Load and union cached edge sets, 
    failing explicitly on a missing or invalid entry.
    Args:
        cache_root: The root directory for the seed edge cache.
        project: The angr project to fingerprint.
        actual_argv: The actual argv used to launch the binary.
        seed_files: A list of seed file paths to load edges for.
        max_steps: The maximum number of steps to allow during replay.
        solver_timeout_ms: The solver timeout in milliseconds.
    Returns:
        A set of unique edges (tuples of integers) covered by the seeds.
    Raises:
        FileNotFoundError: If any seed edge cache is missing.
        ValueError: If any seed edge cache is invalid or inconsistent.
    """
    cache_root = Path(cache_root)
    fingerprint = project_fingerprint(project, actual_argv, max_steps, solver_timeout_ms)
    edges: set[Edge] = set()
    missing: list[str] = []
    loaded_seeds: set[str] = set()
    for seed_file in seed_files:
        seed_sha256 = sha256(Path(seed_file))
        if seed_sha256 in loaded_seeds:
            continue
        cache_path = _cache_path(cache_root, fingerprint, seed_sha256)
        if not cache_path.is_file():
            missing.append(os.path.basename(seed_file))
            continue
        record = _read_seed_record(cache_path, fingerprint, seed_sha256)
        edges.update((edge[0], edge[1]) for edge in record["edges"])
        loaded_seeds.add(seed_sha256)

    if missing:
        examples = ", ".join(missing[:5])
        more = f" (and {len(missing) - 5} more)" if len(missing) > 5 else ""
        raise FileNotFoundError(
            f"Seed edge cache is missing {len(missing)} input(s): {examples}{more}. "
            "Run `lava-seed-coverage -p PROJECT` with the same seed corpus and replay settings first."
        )
    return edges


def preprocess_seed_coverage(project_paths: LavaPaths, seeds_dir: Path, cache_root: Path,
                             max_steps: int | None = None,
                             solver_timeout: float | None = 30,
                             timeout: int | None = DEFAULT_TIMEOUT) -> Path:
    """
    Trace uncached seeds and publish per-seed edges
    plus timing and memory metadata.
    Args:
        project_paths: The paths for the Lava project.
        seeds_dir: The directory containing the seed files.
        cache_root: The root directory for the seed edge cache.
        max_steps: The maximum number of steps to allow during replay.
        solver_timeout: The solver timeout in seconds.
        timeout: Wall-clock seconds for preprocessing, or None for no limit.

    Returns:
        The path to the directory where the preprocessed seed coverage data is stored.  
    """
    # The explorer imports the cache loader during module initialization.
    from ..concolic.angr_concolic_explore import (
        SYMBOLIC_FS_PATH,
        SeedTraceTimeout,
        create_seeded_state,
        peak_rss_mb,
        trace_seed_edges,
    )

    started = time.monotonic()
    deadline = started + timeout if timeout is not None else None
    records = seed_inventory(seeds_dir)
    if not records:
        raise ValueError(f"No seed files found in {seeds_dir}")

    command = project_paths.config["command"].format(
        install_dir=shlex.quote(str(project_paths.generate_executable_install_dir)),
        input_file=SYMBOLIC_FS_PATH,
    ).strip()
    argv = shlex.split(command)
    actual_argv = [arg.replace("{SYMBOLIC_FILE_PATH}", SYMBOLIC_FS_PATH) for arg in argv]
    solver_timeout_ms = int(solver_timeout * 1000) if solver_timeout else None
    binary_path = actual_argv[0]

    project_started = time.perf_counter()
    project = angr.Project(binary_path, auto_load_libs=True, load_debug_info=False)
    project_load_seconds = time.perf_counter() - project_started
    fingerprint = project_fingerprint(project, actual_argv, max_steps, solver_timeout_ms)
    fingerprint_dir = cache_root / fingerprint
    fingerprint_dir.mkdir(parents=True, exist_ok=True)

    per_seed: list[dict[str, Any]] = []
    overall_edges: set[Edge] = set()
    cache_hits = 0
    traced_seeds = 0
    timed_out = False
    for seed in records:
        if deadline is not None and time.monotonic() >= deadline:
            timed_out = True
            break
        seed_path = seeds_dir / seed["path"]
        cache_path = _cache_path(cache_root, fingerprint, seed["sha256"])
        if cache_path.is_file():
            cached = _read_seed_record(cache_path, fingerprint, seed["sha256"])
            overall_edges.update((edge[0], edge[1]) for edge in cached["edges"])
            cache_hits += 1
            per_seed.append({
                "path": seed["path"],
                "sha256": seed["sha256"],
                "size_bytes": seed["size_bytes"],
                "edge_count": cached["edge_count"],
                "steps": cached["steps"],
                "elapsed_seconds": cached["elapsed_seconds"],
                "process_peak_rss_mb_at_trace": cached["process_peak_rss_mb_at_trace"],
                "cache_hit": True,
            })
            print(f"[*] Seed cache hit: {seed['path']} ({cached['edge_count']} edges)")
            continue

        print(f"[*] Tracing seed: {seed['path']} ({seed['size_bytes']} bytes)", flush=True)
        seed_started = time.perf_counter()
        state = create_seeded_state(project, actual_argv, str(seed_path), solver_timeout_ms)
        trace_summary: dict[str, Any] = {}

        def capture_trace(name: str, seed_edges: set[Edge], steps: int, elapsed: float) -> None:
            trace_summary.update(
                name=name, 
                edge_count=len(seed_edges), 
                steps=steps, 
                trace_seconds=elapsed
            )

        try:
            seed_edges = trace_seed_edges(
                project,
                [state],
                max_steps,
                actual_argv=actual_argv,
                solver_timeout_ms=solver_timeout_ms,
                on_seed_complete=capture_trace,
                deadline=deadline,
            )
        except SeedTraceTimeout:
            print(f"[*] Time limit reached while tracing {seed['path']}")
            timed_out = True
            break
        elapsed_seconds = time.perf_counter() - seed_started
        if not trace_summary:
            raise RuntimeError(f"Seed trace did not produce completion metrics for {seed['path']}")
        if trace_summary["edge_count"] != len(seed_edges):
            raise RuntimeError(f"Seed trace edge count is inconsistent for {seed['path']}")
        record = {
            "fingerprint": fingerprint,
            "seed_sha256": seed["sha256"],
            "seed_path": seed["path"],
            "trace_name": trace_summary["name"],
            "size_bytes": seed["size_bytes"],
            "edge_count": len(seed_edges),
            "edges": [list(edge) for edge in sorted(seed_edges)],
            "steps": trace_summary["steps"],
            "elapsed_seconds": elapsed_seconds,
            "trace_seconds": trace_summary["trace_seconds"],
            "process_peak_rss_mb_at_trace": peak_rss_mb(),
        }
        _write_json_atomic(cache_path, record)
        overall_edges.update(seed_edges)
        traced_seeds += 1
        per_seed.append({
            "path": seed["path"],
            "sha256": seed["sha256"],
            "size_bytes": seed["size_bytes"],
            "edge_count": len(seed_edges),
            "steps": trace_summary["steps"],
            "elapsed_seconds": elapsed_seconds,
            "process_peak_rss_mb_at_trace": record["process_peak_rss_mb_at_trace"],
            "cache_hit": False,
        })
        print(
            f"[*] Seed complete: {seed['path']}, {trace_summary['steps']} steps, "
            f"{len(seed_edges)} edges, {elapsed_seconds:.1f}s"
        )
        del state

    total_elapsed = time.monotonic() - started
    manifest = {
        "fingerprint": fingerprint,
        "seed_directory": str(seeds_dir.resolve()),
        "cache_directory": str(fingerprint_dir.resolve()),
        "binary": binary_path,
        "angr_version": angr.__version__,
        "max_steps": max_steps,
        "solver_timeout_ms": solver_timeout_ms,
        "project_load_seconds": project_load_seconds,
        "total_elapsed_seconds": total_elapsed,
        "timeout_seconds": timeout,
        "timed_out": timed_out,
        "peak_rss_mb": peak_rss_mb(),
        "seed_count": len(records),
        "cache_hits": cache_hits,
        "traced_seeds": traced_seeds,
        "remaining_seeds": len(records) - len(per_seed),
        "unique_edge_count": len(overall_edges),
        "seeds": per_seed,
    }
    manifest_path = fingerprint_dir / "manifest.json"
    _write_json_atomic(manifest_path, manifest)
    status = "timed out" if timed_out else "complete"
    print(
        f"[*] Seed coverage preprocessing {status}: {len(per_seed)}/{len(records)} seeds, "
        f"{traced_seeds} newly traced, {cache_hits} cache hits, {len(overall_edges)} unique edges, "
        f"{total_elapsed:.1f}s, peak RSS {manifest['peak_rss_mb']} MB"
    )
    print(f"[*] Seed edge cache: {fingerprint_dir}")
    print(f"[*] Preprocessing manifest: {manifest_path}")
    return fingerprint_dir


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Precompute per-seed Angr edge coverage for Magmalyze."
    )
    parser.add_argument("--project", "-p", required=True, dest="project_name", help="LAVA project name")
    parser.add_argument(
        "--seeds-dir",
        default=None,
        help="seed corpus to trace (default: <config_dir>/seed-min from lava-seed-minimize)",
    )
    parser.add_argument(
        "--seed-edges-dir",
        default=None,
        help="cache root (default: target_generation/<project>/seed_edges)",
    )
    parser.add_argument("--max-steps", type=int, default=None, help="maximum replay steps per seed")
    parser.add_argument("--timeout", "-t", type=int, default=DEFAULT_TIMEOUT,
                        help="preprocessing wall-clock seconds (default: 86400; 0 disables the limit)")
    parser.add_argument(
        "--solver-timeout",
        type=float,
        default=30,
        help="solver timeout in seconds (default: 30; 0 uses Claripy's default)",
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="reuse the existing Magmalyze build instead of rebuilding it",
    )
    args = parser.parse_args()
    if args.timeout < 0:
        parser.error("--timeout must be zero or a positive number of seconds")
    lava_paths = LavaPaths(args)

    seeds_dir = Path(args.seeds_dir).resolve() if args.seeds_dir else lava_paths.config_dir / "seed-min"
    if not seeds_dir.is_dir():
        parser.error(
            f"Seed corpus not found: {seeds_dir}. Run `lava-seed-minimize -p {args.project_name}` first "
            "or pass --seeds-dir."
        )
    cache_root = Path(args.seed_edges_dir).resolve() if args.seed_edges_dir else (
        lava_paths.generate_project_root_directory / "seed_edges"
    )

    if args.no_build:
        install_dir = lava_paths.generate_project_root_unpacked_tar_directory / "lava-install"
        if not install_dir.is_dir():
            parser.error(f"--no-build: no build at {install_dir}. Run `magmalyze -p {args.project_name} --build-only` first.")
        lava_paths.generate_executable_install_dir = install_dir
    else:
        setup(lava_paths)
        compile(lava_paths)

    preprocess_seed_coverage(
        lava_paths,
        seeds_dir,
        cache_root,
        max_steps=args.max_steps,
        solver_timeout=args.solver_timeout or None,
        timeout=args.timeout or None,
    )


if __name__ == "__main__":
    main()
