"""Route one project's prepare.sh call through its separate source/seed CLIs."""
import argparse
from collections.abc import Sequence
from pathlib import Path
import subprocess
import sys


def main(argv: Sequence[str] | None = None) -> int:
    """Run explicit project-local stages with the current package interpreter.

    Source-only/setup modes never require the seed script. An empty source
    handoff means the automatic project guard declined preparation. All target
    paths are anchored by --config-dir, never discovered in sibling folders.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config-dir', required=True, type=Path)
    parser.add_argument('--tar-dir', type=Path)
    parser.add_argument('--tarfile', type=Path)
    parser.add_argument('--inputs-dir', '--output', dest='output', type=Path)
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--jobs', type=int, default=4)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--source-only', action='store_true')
    modes.add_argument('--setup-tree', type=Path)
    args = parser.parse_args(argv)
    config = args.config_dir.resolve()
    source_command = [sys.executable, str(config / 'fuzzbench_prepare.py')]
    for option, value in (('--tar-dir', args.tar_dir), ('--tarfile', args.tarfile),
                          ('--work-dir', args.work_dir), ('--setup-tree', args.setup_tree)):
        if value is not None:
            source_command.extend((option, str(value)))
    try:
        if args.source_only or args.setup_tree is not None:
            if args.source_only:
                source_command.append('--source-only')
            return subprocess.run(source_command, check=True).returncode
        source_command.append('--print-archive')
        result = subprocess.run(source_command, check=True, stdout=subprocess.PIPE, text=True)
        archive = result.stdout.strip()
        if not archive:
            return 0
        input_command = [sys.executable, str(config / 'fuzzbench_inputs.py'),
                         '--tarfile', archive, '--jobs', str(args.jobs)]
        for option, value in (('--inputs-dir', args.output), ('--work-dir', args.work_dir)):
            if value is not None:
                input_command.extend((option, str(value)))
        return subprocess.run(input_command, check=True).returncode
    except subprocess.CalledProcessError as error:
        return error.returncode


if __name__ == '__main__':
    sys.exit(main())
