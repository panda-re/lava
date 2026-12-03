#!/usr/bin/env python3
"""Prepare only sqlite's pinned source archive and harness support.

Evidence: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/sqlite3_ossfuzz

Archive verification and setup_project() are inherited from SourcePreparation
in pyroclastic.targets. Only this project's pins and source layout live here.
Requires the matching LAVA package; never reads sibling configurations.
"""
from pathlib import Path

from pyroclastic.targets import ArchiveSpec, SourcePreparation


class SQLiteSource(SourcePreparation):
    """Use the pinned sqlite harness with the existing file-input recipe."""

    archive = ArchiveSpec(
        url='https://sqlite.org/src/tarball/sqlite.tar.gz?r=c78cbf2e86850cc6',
        filename='sqlite-fuzzbench-c78cbf2e86850cc6.tar.gz',
        sha256='56aed54ec87608e2ba6d752b7e63e1233d19561922c1d4a4ed85f30c9a6bcf3c',
    )
    required_sources = ('test/ossfuzz.c',)
    harness_binaries = ('ossfuzz',)
    adapter_path = 'bld/fuzzbench_driver.c'  # Copied from target_configs/sqlite/fuzzbench_driver.c: file-reading main for the upstream test/ossfuzz.c callback.


preparation = SQLiteSource(Path(__file__))


if __name__ == '__main__':
    preparation.main(description=__doc__)
