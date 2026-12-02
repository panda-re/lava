#!/usr/bin/env python3
"""libxml2 FuzzBench seed provenance.

The pinned build.sh invokes make seed/xml.stamp in fuzz/. The pinned upstream
fuzz/Makefile.am selects tests and fuzz/genSeed.c serializes parser options and
URL/content entity bundles. Run that rule rather than inventing raw XML seeds.
Source revision: c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e
FuzzBench recipe: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libxml2_xml
Normalization (1 MiB limit, SHA-1 names/content deduplication):
https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/experiment/runner.py

Inherit normalization, cache integrity and CLI handling from SeedPreparation
in pyroclastic.targets. Only project-specific rules are overridden below.
Requires the matching LAVA package; never imports a sibling configuration.
"""
import os
from pathlib import Path
import subprocess

from pyroclastic.targets import SeedPreparation, run


class Libxml2Seeds(SeedPreparation):
    """Select the pinned libxml2 corpus using the documented upstream rule."""

    target = 'libxml2'
    pin = 'c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e'
    fuzzbench_revision = '3234e151d70f6093272a9b4155e68ee57faf986c'
    archive_sha256 = '082fdf8d09c08e069de6d6bc3651a441229863fe8b4c2aeeb65067f85dc94c9c'

    def seed_files(self, source: Path, temporary: Path) -> tuple[list[Path], Path]:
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

    def build_seed_tools(self, source: Path, jobs: int) -> None:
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


preparation = Libxml2Seeds(Path(__file__))


if __name__ == '__main__':
    preparation.main(description=__doc__)
