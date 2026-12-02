#!/usr/bin/env python3
"""sqlite FuzzBench seed provenance.

The pinned Dockerfile uses find $SRC/sqlite3 -name "*.test" to build its ZIP.
Retain those files verbatim, including Tcl tests; do not extract SQL statements.
manifest.uuid must match the pinned Fossil source revision.
Source revision: c78cbf2e86850cc6882d3f0bd5415f6e731c3c675ffe77bb343682c619cb8cd9
FuzzBench recipe: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/sqlite3_ossfuzz
Normalization (1 MiB limit, SHA-1 names/content deduplication):
https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/experiment/runner.py

Inherit normalization, cache integrity and CLI handling from SeedPreparation
in pyroclastic.targets. Only project-specific rules are overridden below.
Requires the matching LAVA package; never imports a sibling configuration.
"""
from pathlib import Path

from pyroclastic.targets import SeedPreparation


class SQLiteSeeds(SeedPreparation):
    """Select the pinned sqlite corpus using the documented upstream rule."""

    target = 'sqlite'
    pin = 'c78cbf2e86850cc6882d3f0bd5415f6e731c3c675ffe77bb343682c619cb8cd9'
    fuzzbench_revision = '3234e151d70f6093272a9b4155e68ee57faf986c'
    archive_sha256 = '56aed54ec87608e2ba6d752b7e63e1233d19561922c1d4a4ed85f30c9a6bcf3c'

    def seed_files(self, source: Path, temporary: Path) -> tuple[list[Path], Path]:
        """Return upstream *.test files after checking the Fossil manifest UUID.

        The pinned sqlite3_ossfuzz Dockerfile packages these files verbatim, including
        Tcl tests; do not extract SQL strings. ``temporary`` is unused because the
        corpus is already in the archive. Return the source root for provenance.
        """
        if (source / "manifest.uuid").read_text().strip() != self.pin:
            raise ValueError("SQLite manifest.uuid does not match the FuzzBench pin")
        return sorted(source.rglob("*.test")), source


preparation = SQLiteSeeds(Path(__file__))


if __name__ == '__main__':
    preparation.main(description=__doc__)
