"""Select a subset of a LAVA project's seed corpus using AFL++ coverage.

Run `lava-seed-minimize -p PROJECT` from a workspace with `host.json`.
The command builds a temporary native AFL++ target using the project's build
instructions and runs afl-cmin against copies of seeds from `<config_dir>/inputs`.
It writes the selected files to `<config_dir>/seed-min` with their original
paths and records kept and filtered seeds in the adjacent
`seed-min.manifest.json`. In the recorded command, `-i inputs -o seed-min`
is relative to the temporary working directory. The recorded elapsed time
covers only afl-cmin.
Pass `--keep-build` to retain the instrumented target for auditing.
Move both outputs aside to run the command again.
"""

import argparse
import hashlib
import json
import os
import shlex
import shutil
import subprocess
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp
from time import perf_counter
from typing import TypedDict

from ...utils.funcs import configure_project, make_and_install, unpack_tar
from ...utils.vars import LavaPaths, get_project_env


class SeedRecord(TypedDict):
    """Metadata for one seed, with a path relative to its corpus directory."""

    path: str
    size_bytes: int
    sha256: str


def sha256(path: Path) -> str:
    """
    Calculate the SHA-256 hash of a file.
    Args:
        path: The path to the file.
    Returns:
        The hexadecimal SHA-256 digest of the file.
    Raises:
        FileNotFoundError: If the file does not exist.
        IOError: If the file cannot be read.
    """
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def seed_inventory(directory: Path) -> list[SeedRecord]:
    """
    List seed paths, sizes, and digests in path order, excluding AFL traces.
    Args:
        directory: The directory containing the seed files.
    Returns:
        A list of dictionaries, each containing the path, size, and SHA-256 digest of a seed file.
    """
    return [
        {
            "path": path.relative_to(directory).as_posix(),
            "size_bytes": path.stat().st_size,
            "sha256": sha256(path),
        }
        for path in sorted(directory.rglob("*"))
        if path.is_file() and path.relative_to(directory).parts[0] != ".traces"
    ]


def require_tool(name: str) -> str:
    """
    Find a tool on PATH while preserving the compiler wrapper's name.
    Args:
        name: The name of the tool to find.
    Returns:
        The absolute path to the tool.
    Raises:
        FileNotFoundError: If the tool is not found on PATH.
    """
    path = shutil.which(name)
    if path is None:
        raise FileNotFoundError(f"{name} is missing from PATH. Install AFL++.")
    # Keep the compiler wrapper's basename: AFL++ uses it to choose its mode.
    return os.path.abspath(path)


def afl_package_version() -> str | None:
    """
    Return the installed AFL++ Debian package version if available.
    Args:
        None.
    Returns:
        The version string of the installed AFL++ package, or None if not found.
    """
    if shutil.which("dpkg-query"):
        version_query = subprocess.run(
            ["dpkg-query", "-W", "-f=${Version}", "afl++"],
            capture_output=True,
            text=True,
        )
        if version_query.returncode == 0:
            return version_query.stdout.strip()
    return None


def build_target(lava_paths: LavaPaths, build_root: Path) -> list[str]:
    """
    Build a native AFL++ target and return its command with an @@ placeholder.
    Args:
        lava_paths: A class holding all paths in the LAVA project.
        build_root: The root directory where the project will be built.
    Returns:
        A list of strings representing the command to run the AFL++ target with an @@ placeholder.
    """
    # afl-cmin executes the target on the host, independently of the PANDA guest.
    build_env = get_project_env(str(lava_paths.llvm_path))
    build_env.update(CC=require_tool("afl-clang-fast"), CXX=require_tool("afl-clang-fast++"))
    lava_paths.config["afl_cmin"] = build_env
    lava_paths.config["config_dir"] = str(lava_paths.config_dir)

    unpack_tar(lava_paths, main_directory=str(build_root))
    source_dir = str(build_root / lava_paths.tar_source_root)
    install_dir = configure_project(lava_paths, main_directory=source_dir, environment="afl_cmin")
    make_and_install(lava_paths, main_directory=source_dir, environment="afl_cmin")
    return [
        command_argument.format(install_dir=install_dir, input_file="@@")
        for command_argument in shlex.split(lava_paths.config["command"])
    ]


def minimize_corpus(seeds: Path, output: Path, target_command: list[str]) -> Path:
    """
    Run afl-cmin on staged copies and publish the selected corpus and manifest.
    Args:
        seeds: The directory containing the original seed files.
        output: The directory where the minimized seeds will be stored.
        target_command: The command to run the AFL++ target with an @@ placeholder.
    Returns:
        The path to the output directory containing the minimized seeds.
    """
    afl_cmin_path = require_tool("afl-cmin")
    target_executable = shutil.which(target_command[0])
    if target_executable is None:
        raise FileNotFoundError(f"Target is missing or not executable: {target_command[0]}")

    manifest_path = output.with_name(f"{output.name}.manifest.json")
    if os.path.lexists(output) or os.path.lexists(manifest_path):
        raise FileExistsError(f"Move the previous results at {output} and {manifest_path} before rerunning.")

    input_seeds = seed_inventory(seeds)
    nonempty_seeds = [seed for seed in input_seeds if seed["size_bytes"]]
    if not nonempty_seeds:
        raise ValueError(f"No nonempty seeds in {seeds}")

    with TemporaryDirectory(prefix=".seed-min-", dir=output.parent) as temporary_dir:
        work_dir = Path(temporary_dir)
        staged_inputs = work_dir / "inputs"
        staged_output = work_dir / "seed-min"
        staged_inputs.mkdir()
        # Some afl-cmin versions write into the input directory and identify
        # seeds by basename. Stage copies with unique names and restore paths.
        seeds_by_staged_name = {
            f"seed-{index:08d}": seed for index, seed in enumerate(nonempty_seeds)
        }
        for staged_name, seed in seeds_by_staged_name.items():
            shutil.copyfile(seeds / seed["path"], staged_inputs / staged_name)

        minimize_command = [
            afl_cmin_path, "-i", staged_inputs.name, "-o", staged_output.name, "--",
            os.path.abspath(target_executable), *target_command[1:],
        ]
        start_time = perf_counter()
        subprocess.run(minimize_command, cwd=work_dir, check=True)
        elapsed_seconds = perf_counter() - start_time

        selected_seeds = seed_inventory(staged_output)
        if not selected_seeds:
            raise RuntimeError("afl-cmin selected no seeds")

        restored_seed_dir = work_dir / "restored"
        restored_seed_dir.mkdir()
        selected_paths: set[str] = set()
        for seed in selected_seeds:
            original_seed = seeds_by_staged_name.get(seed["path"])
            if original_seed is None or original_seed["sha256"] != seed["sha256"]:
                raise RuntimeError(f"Unexpected afl-cmin output: {seed['path']}")
            restored_path = restored_seed_dir / original_seed["path"]
            restored_path.parent.mkdir(parents=True, exist_ok=True)
            (staged_output / seed["path"]).rename(restored_path)
            selected_paths.add(original_seed["path"])

        manifest = {
            "command": minimize_command,
            "working_directory": str(work_dir),
            "input_directory": str(seeds),
            "output_directory": str(output),
            "aflplusplus_deb_version": afl_package_version(),
            "afl_cmin_sha256": sha256(Path(afl_cmin_path)),
            "afl_environment": {
                key: value for key, value in os.environ.items() if key.startswith("AFL_")
            },
            "target_sha256": sha256(Path(target_executable)),
            "elapsed_seconds": elapsed_seconds,
            "input_seeds": input_seeds,
            "selected_seeds": [seed for seed in input_seeds if seed["path"] in selected_paths],
            "filtered_seeds": [seed for seed in input_seeds if seed["path"] not in selected_paths],
        }

        staged_manifest = work_dir / manifest_path.name
        staged_manifest.write_text(json.dumps(manifest, indent=4) + "\n", encoding="utf-8")
        # Publish only complete results. Linking reserves the manifest path
        # exclusively if two minimizations finish at the same time.
        manifest_path.hardlink_to(staged_manifest)
        try:
            restored_seed_dir.rename(output)
        except OSError:
            manifest_path.unlink()
            raise

    return output


def main() -> None:
    """
    Build and minimize the LAVA project selected on the command line.
    Args:
        None.
    Returns:
        None.
    """
    parser = argparse.ArgumentParser(description="Minimize a LAVA project's inputs with AFL++ coverage.")
    parser.add_argument("--project", "-p", required=True, dest="project_name", help="LAVA project name")
    parser.add_argument(
        "--keep-build", action="store_true",
        help="retain the AFL++ target build in the project's generation directory",
    )
    args = parser.parse_args()

    try:
        require_tool("afl-cmin")
        lava_paths = LavaPaths(args)
        seeds = lava_paths.config_dir / "inputs"
        output = lava_paths.config_dir / "seed-min"
        manifest_path = output.with_name(f"{output.name}.manifest.json")
        if os.path.lexists(output) or os.path.lexists(manifest_path):
            raise FileExistsError(f"Move the previous results at {output} and {manifest_path} before rerunning.")
        if not seeds.is_dir():
            raise FileNotFoundError(f"Seed directory does not exist: {seeds}")

        generation_dir = lava_paths.generate_project_root_directory.resolve()
        generation_dir.mkdir(parents=True, exist_ok=True)
        if args.keep_build:
            retained_build = mkdtemp(prefix="afl-cmin-build-", dir=generation_dir)
            print(f"AFL++ build directory: {retained_build}", flush=True)
            build_context = nullcontext(retained_build)
        else:
            build_context = TemporaryDirectory(prefix="afl-cmin-build-", dir=generation_dir)
        with build_context as build_dir:
            target_command = build_target(lava_paths, Path(build_dir))
            minimize_corpus(seeds, output, target_command)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")

    print(f"Minimized seeds: {output}")
    print(f"Manifest: {manifest_path}")


if __name__ == "__main__":
    main()
