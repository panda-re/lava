"""Check that AFL++ minimization retains at least 99% of libxml2 coverage."""

import argparse
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess
from time import perf_counter

import pytest

from pyroclastic.magmalyze.corpus import coverage, seed_minimize
from pyroclastic.utils.vars import LavaPaths


CoverageRegion = tuple[str, str, int, int, int, int]


def covered_regions(binary: Path, seeds: list[Path], work: Path, llvm_bin: Path) -> set[CoverageRegion]:
    """Return the LLVM code regions executed by any of the seeds.

    Each tuple contains the LLVM function name, source file path, start line,
    start column, end line, and end column, in that order. Two regions match
    when all six fields match in order. The execution count determines
    whether to include a region in the set. Expansion, gap, and skipped
    regions are excluded.
    """
    work.mkdir()
    profiles = []
    for index, seed in enumerate(seeds):
        profile = work / f"{index}.profraw"
        subprocess.run(
            [binary, seed], env={**os.environ, "LLVM_PROFILE_FILE": str(profile)},
            capture_output=True, check=True, timeout=30,
        )
        assert profile.is_file(), f"No LLVM profile for {seed}"
        profiles.append(profile)
    merged = work / "coverage.profdata"
    subprocess.run([llvm_bin / "llvm-profdata", "merge", "-sparse", "-o", merged, *profiles], check=True)
    result = subprocess.check_output([llvm_bin / "llvm-cov", "export", binary, "-instr-profile", merged])
    functions = json.loads(result)["data"][0]["functions"]
    return {
        (function["name"], function["filenames"][region[5]], *region[:4])
        for function in functions
        for region in function["regions"]
        if region[4] > 0 and region[7] == 0
    }


def test_libxml2_afl_min_retains_llvm_coverage(tmp_path, monkeypatch):
    target = "libxml2"
    for tool in ("afl-cmin", "afl-clang-fast", "afl-clang-fast++", "autoreconf", "libtoolize", "make"):
        if shutil.which(tool) is None:
            pytest.skip(f"{target} integration test requires {tool}")

    repo = Path(__file__).resolve().parents[2]
    source_config = repo / "target_configs" / target
    archive_name = json.loads((source_config / f"{target}.json").read_text())["tarfile"]
    archive = repo / "target_bins" / archive_name
    if not archive.is_file():
        pytest.skip(f"pinned {target} source archive is required")

    host_file = repo / "host.json"
    host = json.loads(host_file.read_text()) if host_file.is_file() else {}
    llvm_bin = Path(host.get("llvm", "/usr/lib/llvm-14")).resolve() / "bin"
    for tool in ("clang", "clang++", "llvm-cov", "llvm-profdata"):
        if not (llvm_bin / tool).is_file():
            pytest.skip(f"{target} integration test requires {llvm_bin / tool}")

    config = tmp_path / "target_configs" / target
    shutil.copytree(
        source_config, config,
        ignore=shutil.ignore_patterns("inputs*", "seed-min*", ".fuzzbench-prepare", "__pycache__"),
    )
    host.update(
        config_dir=str(config.parent), tar_dir=str(archive.parent), qemu="x86_64",
        output_dir=str(tmp_path / "output"), generation_dir=str(tmp_path / "generation"),
        db_suffix="", llvm=str(llvm_bin.parent),
    )
    (tmp_path / "host.json").write_text(json.dumps(host))
    monkeypatch.chdir(tmp_path)
    started = perf_counter()
    paths = LavaPaths(argparse.Namespace(project_name=target))
    inputs = config / "inputs"
    print(f"{target} seed preparation: {perf_counter() - started:.2f}s")

    started = perf_counter()
    afl_build = tmp_path / "afl"
    afl_build.mkdir()
    command = seed_minimize.build_target(paths, afl_build)
    print(f"{target} AFL build: {perf_counter() - started:.2f}s")
    minimized = tmp_path / "seed-min"
    started = perf_counter()
    # Older afl-cmin versions reject paths under /tmp by default.
    monkeypatch.setenv("AFL_ALLOW_TMP", "1")
    seed_minimize.minimize_corpus(inputs, minimized, command)
    print(f"afl-cmin: {perf_counter() - started:.2f}s")

    original_seeds = sorted(path for path in inputs.rglob("*") if path.is_file())
    minimized_seeds = sorted(path for path in minimized.rglob("*") if path.is_file())
    assert 0 < len(minimized_seeds) <= len(original_seeds)

    started = perf_counter()
    paths.generate_project_root_directory = tmp_path / "llvm"
    paths.generate_project_root_unpacked_tar_directory = paths.generate_project_root_directory / paths.tar_source_root
    coverage.setup(paths)
    coverage.compile(paths, coverage=True)
    binary = Path(shlex.split(paths.config["command"].format(
        install_dir=shlex.quote(str(paths.generate_executable_install_dir)), input_file=""))[0])
    print(f"{target} LLVM build: {perf_counter() - started:.2f}s")

    started = perf_counter()
    original_regions = covered_regions(binary, original_seeds, tmp_path / "original-profile", llvm_bin)
    minimized_regions = covered_regions(binary, minimized_seeds, tmp_path / "minimized-profile", llvm_bin)
    assert original_regions
    missing = original_regions - minimized_regions
    extra = minimized_regions - original_regions
    retained = 1 - len(missing) / len(original_regions)
    print(
        f"LLVM coverage: {len(original_seeds)} → {len(minimized_seeds)} seeds, "
        f"{len(original_regions)} → {len(minimized_regions)} regions "
        f"({retained:.2%} of original regions retained) in {perf_counter() - started:.2f}s "
        f"Examples of lost regions: {sorted(missing)[:3]}"
    )
    assert len(missing) * 100 <= len(original_regions), (
        f"{target} lost {len(missing)}/{len(original_regions)} covered LLVM regions "
        f"({len(missing) / len(original_regions):.2%}), with {len(extra)} gained. "
        f"Examples of lost regions: {sorted(missing)[:3]}"
    )
