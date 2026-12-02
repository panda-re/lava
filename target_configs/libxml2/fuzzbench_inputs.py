#!/usr/bin/env python3
"""libxml2 FuzzBench seed provenance.

The pinned build.sh invokes make seed/xml.stamp in fuzz/. The pinned upstream
fuzz/Makefile.am selects tests and fuzz/genSeed.c serializes parser options and
URL/content entity bundles. Run that rule rather than inventing raw XML seeds.
Source revision: c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e
FuzzBench recipe: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libxml2_xml
Normalization (1 MiB limit, SHA-1 names/content deduplication):
https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/experiment/runner.py
This file is intentionally project-local and requires no sibling configurations.

This script owns ALL seed selection, generation, normalization and caching.
Use --tarfile after source preparation, or an extracted source tree with --output.
It never imports fuzzbench_prepare.py; prepare.sh orchestrates the two stages.
"""
import argparse
from collections.abc import Iterable
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any

CONFIG_DIR = Path(__file__).resolve().parent
TARGET: str = 'libxml2'
PIN: str = 'c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e'
FB_COMMIT: str = '3234e151d70f6093272a9b4155e68ee57faf986c'
ARCHIVE_SHA256: str = '082fdf8d09c08e069de6d6bc3651a441229863fe8b4c2aeeb65067f85dc94c9c'


def run(*args: str) -> None:
    """Run one argv-style corpus command and raise if it fails.

    Commands implement the target-specific rules cited in the module docstring.
    """
    subprocess.run(args, check=True)


def digest(path: Path) -> str:
    """Return SHA-256 in chunks for archive, seed, script and manifest checks."""
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def save_json(path: Path, value: dict[str, Any]) -> None:
    """Atomically publish an audit/cache JSON record in an existing directory.

    These local records explain provenance and cache reuse; they are not seeds.
    """
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, indent=2)
        stream.write("\n")
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def seed_files(source: Path, temporary: Path) -> tuple[list[Path], Path]:
    """Generate and return libxml2's encoded XML/entity seed bundles.

    The pinned libxml2_xml/build.sh invokes make seed/xml.stamp in fuzz/. Its
    upstream genSeed.c encodes options, URLs and entity contents; raw XML files
    are not equivalent. Require a configured/built tree, run that rule, then
    return fuzz/seed/xml files and their root. ``temporary`` is unused here.
    """
    if not (source / "fuzz/Makefile").is_file():
        raise ValueError("Configure/build pinned libxml2 before generating its encoded seeds")
    run("make", "-C", str(source / "fuzz"), "seed/xml.stamp")
    corpus = source / "fuzz/seed/xml"
    return sorted(p for p in corpus.iterdir() if p.is_file()), corpus


def write_inputs(files: Iterable[Path], source: Path, output: Path) -> tuple[list[dict[str, Any]], int]:
    """Normalize seeds and return per-source audit records plus the unique count.

    Follow pinned runner.py: skip files over 1 MiB, name bytes by SHA-1 and
    deduplicate contents. Record SHA-256 too, and refuse to replace/mix unrelated
    existing inputs. ``source`` is the root for relative provenance paths.
    """
    selected, entries = {}, []
    for path in files:
        if not path.is_file():
            continue
        size = path.stat().st_size
        entry = {"source": str(path.relative_to(source)), "bytes": size}
        if size > 1048576:
            entry["status"] = "too_large"
        else:
            data = path.read_bytes()
            name = hashlib.sha1(data).hexdigest()
            entry.update(name=name, sha256=hashlib.sha256(data).hexdigest(),
                         status="duplicate" if name in selected else "retained")
            if name in selected and selected[name] != data:
                raise ValueError("SHA-1 collision")
            selected[name] = data
        entries.append(entry)
    if not selected:
        raise ValueError("No seed files found; check the source revision/path")
    if output.exists():
        for existing in output.iterdir():
            if (not existing.is_file() or existing.name not in selected
                    or existing.read_bytes() != selected[existing.name]):
                raise ValueError(f"Refusing to mix/replace existing inputs: {existing}. "
                                 "Use --output with an empty directory.")
    output.mkdir(parents=True, exist_ok=True)
    for name, data in selected.items():
        (output / name).write_bytes(data)
    return entries, len(selected)


def seeds_ready(output: Path, state: Path, identity: dict[str, Any]) -> bool:
    """Check cache identity, manifest integrity, exact filenames and seed hashes.

    Return False on stale/missing/malformed records without modifying inputs.
    The cache is a local optimization, not the upstream corpus selection rule.
    """
    try:
        record = json.loads(state.read_text())
        if record["identity"] != identity or record["inputs_directory"] != str(output):
            return False
        manifest = output.parent / (output.name + ".fuzzbench-manifest.json")
        if digest(manifest) != record["manifest_sha256"]:
            return False
        data = json.loads(manifest.read_text())
        expected = {entry["name"]: entry["sha256"] for entry in data["entries"]
                    if entry["status"] != "too_large"}
        return bool(expected) and set(expected) == {p.name for p in output.iterdir()} and all(
            (output / name).is_file() and digest(output / name) == h
            for name, h in expected.items())
    except (OSError, ValueError, KeyError, TypeError):
        return False


def build_seed_tools(source: Path, jobs: int) -> None:
    """Build the native library needed by libxml2's upstream genSeed utility.

    The pinned libxml2_xml/build.sh configures these features before invoking
    make seed/xml.stamp. Use a disposable source tree and native flags, not
    LAVA's guest/static/coverage environment. This is seed generation, not the
    instrumented target build; seed_files() runs the actual upstream seed rule.
    """
    env = os.environ.copy()
    env.update(CC='clang-14', CXX='clang++-14', CFLAGS='-O0 -g', CXXFLAGS='-O0 -g')
    env.pop('LDFLAGS', None)
    env.pop('CPPFLAGS', None)
    subprocess.run(['./autogen.sh', '--disable-shared', '--without-debug',
                    '--without-ftp', '--without-http', '--without-legacy',
                    '--without-python'], cwd=source, env=env, check=True)
    subprocess.run(['make', f'-j{jobs}', 'libxml2.la'], cwd=source, env=env, check=True)


def prepare_inputs(archive: Path, work: Path, output: Path, jobs: int) -> None:
    """Verify the source archive, then build/cache this target's baseline seeds.

    This owns corpus extraction, generation, normalization and audit records;
    fuzzbench_prepare.py never invokes it. Refuse unrelated/modified fixtures.
    Scratch extraction keeps seed generation away from LAVA's instrumented tree.
    The cache depends on this seed script and archive, not the source helper.
    ``jobs`` only affects libxml2's native seed-tool build.
    """
    if digest(archive) != ARCHIVE_SHA256:
        raise ValueError(f'Archive checksum mismatch; preserving existing file: {archive}')
    identity = {'target': TARGET, 'revision': PIN, 'archive_sha256': ARCHIVE_SHA256,
                'seed_helper_sha256': digest(Path(__file__))}
    state = work / 'prepared.json'
    if seeds_ready(output, state, identity):
        print(f'Inputs already verified; skipping extraction/generation: {output}')
        return
    if output.exists() and any(not p.is_file() or len(p.name) != 40
                               or any(c not in '0123456789abcdef' for c in p.name)
                               for p in output.iterdir()):
        raise ValueError(f'Existing CLI fixtures are preserved in {output}; choose --inputs-dir with an empty directory')
    with tempfile.TemporaryDirectory(dir=work, prefix='source-') as temporary:
        source = Path(temporary) / 'src'
        source.mkdir()
        run('tar', 'xzf', str(archive), '--strip-components=1', '-C', str(source))
        build_seed_tools(source, jobs)
        with tempfile.TemporaryDirectory(dir=work, prefix='corpus-') as corpus_temp:
            files, root = seed_files(source, Path(corpus_temp))
            entries, count = write_inputs(files, root, output)
        manifest = output.parent / (output.name + '.fuzzbench-manifest.json')
        save_json(manifest, {'target': TARGET, 'expected_source_revision': PIN,
                            'fuzzbench_revision': FB_COMMIT, 'archive': str(archive),
                            'archive_sha256': ARCHIVE_SHA256, 'output': str(output),
                            'unique_inputs': count, 'entries': entries})
        save_json(state, {'identity': identity, 'inputs_directory': str(output),
                          'manifest_sha256': digest(manifest), 'unique_inputs': count})
        print(f'Prepared {count} unique inputs in {output}')


def main() -> None:
    """Populate only the seed corpus, from a verified archive or a supplied tree.

    prepare.sh passes --tarfile after source preparation. Existing manual usage
    (source_directory --output DIRECTORY) is retained; supplied trees are not
    fully rehashed, so their expected pin is recorded without claiming proof.
    No archive is downloaded here; OpenSSL may fetch its omitted Git corpus.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', nargs='?', type=Path, help='pinned extracted tree (libxml2 must already be configured/built)')
    parser.add_argument('--tarfile', type=Path, help='verified source archive from the source stage')
    parser.add_argument('--output', '--inputs-dir', dest='output', type=Path, help='seed destination; or LAVA_INPUTS_DIR')
    parser.add_argument('--work-dir', type=Path, help='cache/temporary directory; default .fuzzbench-prepare/')
    parser.add_argument('--jobs', type=int, default=4, help='parallelism for libxml2 seed-tool compilation; otherwise unused')
    args = parser.parse_args()
    if (args.source is None) == (args.tarfile is None):
        parser.error('Pass exactly one of source or --tarfile')
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    output = (args.output or Path(os.environ.get('LAVA_INPUTS_DIR', str(CONFIG_DIR / 'inputs')))).resolve()
    work = (args.work_dir or CONFIG_DIR / '.fuzzbench-prepare').resolve()
    try:
        work.mkdir(parents=True, exist_ok=True)
        with (work / 'inputs.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if args.tarfile is not None:
                prepare_inputs(args.tarfile.resolve(), work, output, args.jobs)
                return
            source = args.source.resolve()
            with tempfile.TemporaryDirectory(dir=work, prefix='corpus-') as temporary:
                files, corpus_root = seed_files(source, Path(temporary))
                entries, count = write_inputs(files, corpus_root, output)
            manifest = output.parent / (output.name + '.fuzzbench-manifest.json')
            save_json(manifest, {'target': TARGET, 'expected_source_revision': PIN,
                                'fuzzbench_revision': FB_COMMIT, 'source_directory': str(source),
                                'output': str(output), 'unique_inputs': count,
                                'note': 'Use the pinned source; supplied trees are not fully rehashed.',
                                'entries': entries})
            print(f'{len(entries)} source files -> {count} unique inputs in {output}')
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
