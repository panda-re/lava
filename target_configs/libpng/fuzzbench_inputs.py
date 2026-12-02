#!/usr/bin/env python3
"""libpng FuzzBench seed provenance.

The pinned upstream contrib/oss-fuzz/build.sh selects *.png under the source
tree and excludes paths containing crashers. The Dockerfile also copies a
separate seed.png into /opt/seeds, but that is not part of this packaging rule.
Source revision: cd0ea2a7f53b603d3d9b5b891c779c430047b39a
FuzzBench recipe: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libpng_libpng_read_fuzzer
Normalization (1 MiB limit, SHA-1 names/content deduplication):
https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/experiment/runner.py

Inherit normalization, cache integrity and CLI handling from SeedPreparation
in pyroclastic.targets. Only project-specific rules are overridden below.
Requires the matching LAVA package; never imports a sibling configuration.
"""
from pathlib import Path

from pyroclastic.targets import SeedPreparation


class LibpngSeeds(SeedPreparation):
    """Select the pinned libpng corpus using the documented upstream rule."""

    target = 'libpng'
    pin = 'cd0ea2a7f53b603d3d9b5b891c779c430047b39a'
    fuzzbench_revision = '3234e151d70f6093272a9b4155e68ee57faf986c'
    archive_sha256 = 'aaf3b337bc96e0a788bea8f3ceb31351ae7228ee43c24421dc82d8b052f359de'

    def seed_files(self, source: Path, temporary: Path) -> tuple[list[Path], Path]:
        """Return pinned upstream PNG files except paths containing crashers.

        This mirrors upstream contrib/oss-fuzz/build.sh's PNG selection; it is
        not a current OSS-Fuzz download. Return the source root for provenance.
        ``temporary`` is unused because no generated corpus or checkout is needed.
        """
        return sorted(p for p in source.rglob("*.png") if "crashers" not in str(p)), source


preparation = LibpngSeeds(Path(__file__))


if __name__ == '__main__':
    preparation.main(description=__doc__)
