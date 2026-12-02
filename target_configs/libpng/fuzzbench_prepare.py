#!/usr/bin/env python3
"""Prepare only libpng's pinned source archive and harness support.

Evidence: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libpng_libpng_read_fuzzer
See target_bins/Fuzzbench.md for this target's benchmark, checkout order and
build commands. SOURCE pins the upstream URL/bytes and harness path. This
script never prepares seeds or compiles a binary. prepare.sh runs the
independent fuzzbench_inputs.py afterward; --setup-tree only checks/adds
source support and preserves existing, possibly instrumented adapters.
Each target is self-contained: no imports from sibling configurations.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

CONFIG_DIR = Path(__file__).resolve().parent
TARGET: str = 'libpng'
# URL, archive filename, SHA-256, upstream harness, optional local adapter.
SOURCE: tuple[str, str, str, str, str | None] = (
    'https://github.com/glennrp/libpng/archive/cd0ea2a7f53b603d3d9b5b891c779c430047b39a.tar.gz',
    'libpng-fuzzbench-cd0ea2a.tar.gz',
    'aaf3b337bc96e0a788bea8f3ceb31351ae7228ee43c24421dc82d8b052f359de',
    'contrib/oss-fuzz/libpng_read_fuzzer.cc',
    'fuzzbench_driver.c',
)
HARNESS_BINARIES: tuple[str, ...] = ('libpng_read_fuzzer',)


def run(*args: str) -> None:
    """Run an argv-style source download command; fail on a nonzero exit.

    This local utility does not interpret shell text or import the seed script.
    """
    subprocess.run(args, check=True)


def digest(path: Path) -> str:
    """Return a file's SHA-256 in bounded-memory chunks for archive integrity."""
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def ensure_archive(tar_dir: Path, tarfile: Path | None = None) -> Path:
    """Verify or download the raw upstream archive identified by SOURCE.

    Preserve a mismatched existing file; verify a temporary download before
    publishing it. Return the archive path without repacking or adding adapters.
    """
    url, name, expected, _, _ = SOURCE
    tar_dir.mkdir(parents=True, exist_ok=True)
    archive = tarfile if tarfile is not None else tar_dir / name
    archive.parent.mkdir(parents=True, exist_ok=True)
    if archive.exists():
        if digest(archive) != expected:
            raise ValueError(f"Archive checksum mismatch; preserving existing file: {archive}")
        print(f"Archive already verified: {archive}", flush=True)
        return archive
    with tempfile.NamedTemporaryFile(dir=archive.parent, suffix=".part", delete=False) as stream:
        temporary = Path(stream.name)
    try:
        run("curl", "-fL", "--retry", "2", url, "-o", str(temporary))
        if digest(temporary) != expected:
            raise ValueError("Downloaded archive checksum differs from the audited archive")
        temporary.replace(archive)
    finally:
        temporary.unlink(missing_ok=True)
    print(f"Downloaded and verified: {archive}", flush=True)
    return archive


def setup_tree(tree: Path) -> None:
    """Check the upstream harness and add the local file-input adapter if absent.

    The adapter calls the existing fuzz callback; it is not upstream project
    logic. Never overwrite a modified/instrumented copy. This changes only
    the extracted tree, not the raw source archive or seed directory.
    """
    _, _, _, harness, driver = SOURCE
    if not (tree / harness).is_file():
        raise ValueError(f"Expected upstream harness is missing: {tree / harness}")
    if driver is None:
        if not (tree / "fuzz/test-corpus.c").is_file():
            raise ValueError("OpenSSL upstream file runner is missing")
        print("OpenSSL already has its upstream file runner; no adapter needed.")
        return
    destination = tree / driver
    data = (CONFIG_DIR / "fuzzbench_driver.c").read_bytes()
    if destination.exists():
        if destination.read_bytes() == data:
            print(f"Adapter already present: {destination}")
        else:
            print(f"Preserving existing/possibly instrumented adapter: {destination}")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    # Never replace an existing file, including during concurrent setup.
    with destination.open("xb") as stream:
        stream.write(data)
    print(f"Copied adapter into fresh tree: {destination}")


def main() -> None:
    """Verify source artifacts or check an extracted build tree, never seeds.

    --print-archive is the machine-readable handoff to prepare.sh; all progress
    goes to stderr. LAVA's automatic call receives absolute paths through its
    environment. A different source/CLI selection is skipped before downloading.
    Compilation commands and target flags remain in this project's JSON.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tar-dir', type=Path, help='archive directory; or LAVA_TAR_DIR')
    parser.add_argument('--tarfile', type=Path, help='explicit archive; or LAVA_TARFILE')
    parser.add_argument('--work-dir', type=Path, help='source-lock directory; default .fuzzbench-prepare/')
    parser.add_argument('--print-archive', action='store_true', help='print the verified archive path for prepare.sh')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--source-only', action='store_true', help='explicit alias for the source-only default')
    modes.add_argument('--setup-tree', type=Path, help='check/copy support in an existing extracted tree')
    args = parser.parse_args()
    try:
        with contextlib.redirect_stdout(sys.stderr):
            if (os.environ.get('LAVA_PROJECT_CONFIG') and args.tarfile is None
                    and args.tar_dir is None and args.setup_tree is None):
                project = json.loads(Path(os.environ['LAVA_PROJECT_CONFIG']).read_text())
                command = shlex.split(project['command'])
                if (Path(project['tarfile']).name != SOURCE[1] or not command
                        or Path(command[0]).name not in HARNESS_BINARIES):
                    print('Skipping FuzzBench preparation: JSON selects another source/CLI workload.')
                    return
            if args.setup_tree is not None:
                setup_tree(args.setup_tree.resolve())
                return
            archive_path = args.tarfile
            if archive_path is None and args.tar_dir is None and os.environ.get('LAVA_TARFILE'):
                archive_path = Path(os.environ['LAVA_TARFILE'])
            tar_dir = args.tar_dir or (archive_path.parent if archive_path else None)
            if tar_dir is None and os.environ.get('LAVA_TAR_DIR'):
                tar_dir = Path(os.environ['LAVA_TAR_DIR'])
            if tar_dir is None:
                parser.error('Pass --tar-dir or --tarfile; LAVA supplies the path automatically')
            work = (args.work_dir or CONFIG_DIR / '.fuzzbench-prepare').resolve()
            work.mkdir(parents=True, exist_ok=True)
            with (work / 'source.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                archive = ensure_archive(tar_dir.resolve(), archive_path.resolve() if archive_path else None)
        if args.print_archive:
            print(archive)
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
