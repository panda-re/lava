"""Raw source verification and extracted-project setup, independent of seeds."""
import argparse
from collections.abc import Sequence
import contextlib
import fcntl
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

from ._artifacts import ArchiveSpec, digest, run


class SourcePreparation:
    """Inherit archive/setup mechanics and declare only target-local settings.

    Subclasses provide archive, required_sources and harness_binaries. Set
    adapter_path only when an extra file-reading driver is needed. The script
    path explicitly anchors configuration files; no parent/sibling is searched.
    Compilation commands and phase flags remain in the target's project JSON.
    """

    archive: ArchiveSpec
    required_sources: tuple[str, ...]
    harness_binaries: tuple[str, ...]
    adapter_path: str | None = None

    def __init__(self, script: Path) -> None:
        """Anchor local adapter files and defaults to the caller's script."""
        self.script = script.resolve()
        self.config_dir = self.script.parent

    def ensure_archive(self, tar_dir: Path, tarfile: Path | None = None) -> Path:
        """Verify/download the source tarball only; do not validate seed inputs.

        Preserve a mismatched existing archive. Verify a temporary download
        before publishing it, without repacking or adding files. Seed integrity
        belongs to SeedPreparation, not this source-stage method.
        """
        tar_dir.mkdir(parents=True, exist_ok=True)
        archive = tarfile if tarfile is not None else tar_dir / self.archive.filename
        archive.parent.mkdir(parents=True, exist_ok=True)
        if archive.exists():
            if digest(archive) != self.archive.sha256:
                raise ValueError(f'Archive checksum mismatch; preserving existing file: {archive}')
            print(f'Archive already verified: {archive}', flush=True)
            return archive
        with tempfile.NamedTemporaryFile(dir=archive.parent, suffix='.part', delete=False) as stream:
            temporary = Path(stream.name)
        try:
            run('curl', '-fL', '--retry', '2', self.archive.url, '-o', str(temporary))
            if digest(temporary) != self.archive.sha256:
                raise ValueError('Downloaded archive checksum differs from the audited archive')
            temporary.replace(archive)
        finally:
            temporary.unlink(missing_ok=True)
        print(f'Downloaded and verified: {archive}', flush=True)
        return archive

    def setup_project(self, tree: Path) -> None:
        """Check extracted sources and add an absent file-input adapter if needed.

        --setup-tree invokes this method. Never replace an existing, possibly
        instrumented driver or modify the raw archive. Targets whose upstream
        tree already supplies a file runner leave adapter_path unset.

        The upstream harness callback and the program's main are separate:
        FuzzBench links a fuzzing engine that supplies main; LAVA's one-file
        execution needs a file-reading main instead. adapter_path selects our
        local runner for that purpose, not missing FuzzBench harness code.
        The FuzzBench file-runner profiles reserve lava-driver/ for added code;
        upstream harness/library sources keep their original locations.
        """
        for relative in self.required_sources:
            if not (tree / relative).is_file():
                raise ValueError(f'Expected upstream source is missing: {tree / relative}')
        if self.adapter_path is None:
            print('Upstream file runner already present; no adapter needed.')
            return
        destination = tree / self.adapter_path
        data = (self.config_dir / 'fuzzbench_driver.c').read_bytes()
        if destination.exists():
            if destination.read_bytes() == data:
                print(f'Adapter already present: {destination}')
            else:
                print(f'Preserving existing/possibly instrumented adapter: {destination}')
            return
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as stream:
            stream.write(data)
        print(f'Copied adapter into fresh tree: {destination}')

    def main(self, argv: Sequence[str] | None = None, description: str | None = None) -> None:
        """Run the source-only CLI, using explicit paths or LAVA's environment.

        A mismatched automatic project selection is skipped before downloading.
        --print-archive reserves stdout for the orchestration handoff; progress
        goes to stderr. This never invokes seed generation or a target build.
        """
        parser = argparse.ArgumentParser(description=description or self.__doc__)
        parser.add_argument('--tar-dir', type=Path, help='archive directory; or LAVA_TAR_DIR')
        parser.add_argument('--tarfile', type=Path, help='explicit archive; or LAVA_TARFILE')
        parser.add_argument('--work-dir', type=Path, help='source-lock directory; default .fuzzbench-prepare/')
        parser.add_argument('--print-archive', action='store_true', help='print the verified archive path')
        modes = parser.add_mutually_exclusive_group()
        modes.add_argument('--source-only', action='store_true', help='explicit source-only default')
        modes.add_argument('--setup-tree', type=Path, help='check/add support in an extracted source tree')
        args = parser.parse_args(argv)
        try:
            with contextlib.redirect_stdout(sys.stderr):
                if (os.environ.get('LAVA_PROJECT_CONFIG') and args.tarfile is None
                        and args.tar_dir is None and args.setup_tree is None):
                    project = json.loads(Path(os.environ['LAVA_PROJECT_CONFIG']).read_text())
                    command = shlex.split(project['command'])
                    if (Path(project['tarfile']).name != self.archive.filename or not command
                            or Path(command[0]).name not in self.harness_binaries):
                        print('Skipping FuzzBench preparation: JSON selects another source/CLI workload.')
                        return
                if args.setup_tree is not None:
                    self.setup_project(args.setup_tree.resolve())
                    return
                archive_path = args.tarfile
                if archive_path is None and args.tar_dir is None and os.environ.get('LAVA_TARFILE'):
                    archive_path = Path(os.environ['LAVA_TARFILE'])
                tar_dir = args.tar_dir or (archive_path.parent if archive_path else None)
                if tar_dir is None and os.environ.get('LAVA_TAR_DIR'):
                    tar_dir = Path(os.environ['LAVA_TAR_DIR'])
                if tar_dir is None:
                    parser.error('Pass --tar-dir or --tarfile; LAVA supplies the path automatically')
                work = (args.work_dir or self.config_dir / '.fuzzbench-prepare').resolve()
                work.mkdir(parents=True, exist_ok=True)
                with (work / 'source.lock').open('a') as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    archive = self.ensure_archive(tar_dir.resolve(), archive_path.resolve() if archive_path else None)
            if args.print_archive:
                print(archive)
        except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
            parser.exit(1, f'{error}\n')
