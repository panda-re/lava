"""Shared corpus normalization, integrity checks, caching and seed-only CLI."""
from abc import ABC, abstractmethod
import argparse
from collections.abc import Iterable, Sequence
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from . import _artifacts
from ._artifacts import digest, run, save_json


class SeedPreparation(ABC):
    """Declare pinned metadata and override the target's upstream seed rule.

    Only seed_files() is required. Override build_seed_tools() when encoded
    corpora need a native generator, as libxml2 does. The base class never reads
    sibling configurations or imports the target's source-preparation script.
    """

    target: str
    pin: str
    fuzzbench_revision: str
    archive_sha256: str

    def __init__(self, script: Path) -> None:
        """Anchor paths and the target-specific cache fingerprint to the script."""
        self.script = script.resolve()
        self.config_dir = self.script.parent

    @abstractmethod
    def seed_files(self, source: Path, temporary: Path) -> tuple[list[Path], Path]:
        """Return selected/generated upstream seeds and their provenance root."""
        raise NotImplementedError

    def build_seed_tools(self, source: Path, jobs: int) -> None:
        """Do nothing unless a subclass requires native seed-tool compilation."""

    @staticmethod
    def write_inputs(files: Iterable[Path], source: Path, output: Path) -> tuple[list[dict[str, Any]], int]:
        """Apply pinned runner.py's 1 MiB limit and SHA-1 naming/deduplication.

        Also record SHA-256 and relative provenance. Preserve unrelated or
        modified existing seeds by rejecting the output directory. Return an
        entry per source file, including skipped/duplicate files, and the unique
        retained count. Empty files are retained, matching the pinned rule.
        """
        selected, entries = {}, []
        for path in files:
            if not path.is_file():
                continue
            size = path.stat().st_size
            entry = {'source': str(path.relative_to(source)), 'bytes': size}
            if size > 1048576:
                entry['status'] = 'too_large'
            else:
                data = path.read_bytes()
                name = hashlib.sha1(data).hexdigest()
                entry.update(name=name, sha256=hashlib.sha256(data).hexdigest(),
                             status='duplicate' if name in selected else 'retained')
                if name in selected and selected[name] != data:
                    raise ValueError('SHA-1 collision')
                selected[name] = data
            entries.append(entry)
        if not selected:
            raise ValueError('No seed files found; check the source revision/path')
        if output.exists():
            for existing in output.iterdir():
                if (not existing.is_file() or existing.name not in selected
                        or existing.read_bytes() != selected[existing.name]):
                    raise ValueError(f'Refusing to mix/replace existing inputs: {existing}. '
                                     'Use --output with an empty directory.')
        output.mkdir(parents=True, exist_ok=True)
        for name, data in selected.items():
            (output / name).write_bytes(data)
        return entries, len(selected)

    @staticmethod
    def seeds_ready(output: Path, state: Path, identity: dict[str, Any]) -> bool:
        """Check cache identity, manifest integrity, exact names and seed hashes."""
        try:
            record = json.loads(state.read_text())
            if record['identity'] != identity or record['inputs_directory'] != str(output):
                return False
            manifest = output.parent / (output.name + '.fuzzbench-manifest.json')
            if digest(manifest) != record['manifest_sha256']:
                return False
            data = json.loads(manifest.read_text())
            expected = {entry['name']: entry['sha256'] for entry in data['entries']
                        if entry['status'] != 'too_large'}
            return bool(expected) and set(expected) == {p.name for p in output.iterdir()} and all(
                (output / name).is_file() and digest(output / name) == value
                for name, value in expected.items())
        except (OSError, ValueError, KeyError, TypeError):
            return False

    def cache_identity(self) -> dict[str, str]:
        """Fingerprint the pin, archive, local rules and shared seed engine.

        Changes to shared normalization/cache mechanics must invalidate old
        corpora too. Source-stage code is deliberately not a seed dependency.
        """
        return {'target': self.target, 'revision': self.pin,
                'archive_sha256': self.archive_sha256,
                'seed_helper_sha256': digest(self.script),
                'seed_engine_sha256': digest(Path(__file__)),
                'artifact_helpers_sha256': digest(Path(_artifacts.__file__))}

    def prepare_inputs(self, archive: Path, work: Path, output: Path, jobs: int) -> None:
        """Verify an archive and prepare/cache seeds in disposable source trees.

        The archive must already exist; this method never downloads it. Refuse
        unrelated fixtures and preserve LAVA's instrumented working tree.
        """
        if digest(archive) != self.archive_sha256:
            raise ValueError(f'Archive checksum mismatch; preserving existing file: {archive}')
        identity = self.cache_identity()
        state = work / 'prepared.json'
        if self.seeds_ready(output, state, identity):
            print(f'Inputs already verified; skipping extraction/generation: {output}')
            return
        if output.exists() and any(not p.is_file() or len(p.name) != 40
                                   or any(c not in '0123456789abcdef' for c in p.name)
                                   for p in output.iterdir()):
            raise ValueError(f'Existing CLI fixtures are preserved in {output}; '
                             'choose --inputs-dir with an empty directory')
        with tempfile.TemporaryDirectory(dir=work, prefix='source-') as temporary:
            source = Path(temporary) / 'src'
            source.mkdir()
            run('tar', 'xzf', str(archive), '--strip-components=1', '-C', str(source))
            self.build_seed_tools(source, jobs)
            with tempfile.TemporaryDirectory(dir=work, prefix='corpus-') as corpus_temp:
                files, root = self.seed_files(source, Path(corpus_temp))
                entries, count = self.write_inputs(files, root, output)
            manifest = output.parent / (output.name + '.fuzzbench-manifest.json')
            save_json(manifest, {'target': self.target, 'expected_source_revision': self.pin,
                                'fuzzbench_revision': self.fuzzbench_revision, 'archive': str(archive),
                                'archive_sha256': self.archive_sha256, 'output': str(output),
                                'unique_inputs': count, 'entries': entries})
            save_json(state, {'identity': identity, 'inputs_directory': str(output),
                              'manifest_sha256': digest(manifest), 'unique_inputs': count})
            print(f'Prepared {count} unique inputs in {output}')

    def main(self, argv: Sequence[str] | None = None, description: str | None = None) -> None:
        """Run seed-only preparation from an archive or supplied extracted tree.

        Supplied trees are not fully rehashed; report their expected pin without
        claiming verification. Existing positional-source/--output usage and
        LAVA_INPUTS_DIR are retained. The lock covers only this seed cache.
        """
        parser = argparse.ArgumentParser(description=description or self.__doc__)
        parser.add_argument('source', nargs='?', type=Path, help='pinned extracted tree; libxml2 must be configured/built')
        parser.add_argument('--tarfile', type=Path, help='verified source archive from source preparation')
        parser.add_argument('--output', '--inputs-dir', dest='output', type=Path, help='seed destination; or LAVA_INPUTS_DIR')
        parser.add_argument('--work-dir', type=Path, help='cache/temp directory; default .fuzzbench-prepare/')
        parser.add_argument('--jobs', type=int, default=4, help='parallelism for native seed-tool compilation')
        args = parser.parse_args(argv)
        if (args.source is None) == (args.tarfile is None):
            parser.error('Pass exactly one of source or --tarfile')
        if args.jobs < 1:
            parser.error('--jobs must be positive')
        output = (args.output or Path(os.environ.get('LAVA_INPUTS_DIR', str(self.config_dir / 'inputs')))).resolve()
        work = (args.work_dir or self.config_dir / '.fuzzbench-prepare').resolve()
        try:
            work.mkdir(parents=True, exist_ok=True)
            with (work / 'inputs.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if args.tarfile is not None:
                    self.prepare_inputs(args.tarfile.resolve(), work, output, args.jobs)
                    return
                source = args.source.resolve()
                with tempfile.TemporaryDirectory(dir=work, prefix='corpus-') as temporary:
                    files, corpus_root = self.seed_files(source, Path(temporary))
                    entries, count = self.write_inputs(files, corpus_root, output)
                manifest = output.parent / (output.name + '.fuzzbench-manifest.json')
                save_json(manifest, {'target': self.target, 'expected_source_revision': self.pin,
                                    'fuzzbench_revision': self.fuzzbench_revision, 'source_directory': str(source),
                                    'output': str(output), 'unique_inputs': count,
                                    'note': 'Use the pinned source; supplied trees are not fully rehashed.',
                                    'entries': entries})
                print(f'{len(entries)} source files -> {count} unique inputs in {output}')
        except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
            parser.exit(1, f'{error}\n')
