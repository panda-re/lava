#!/usr/bin/env python3
"""Prepare only libpng's pinned source archive and harness support.

Evidence: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libpng_libpng_read_fuzzer

Archive verification and setup_project() are inherited from SourcePreparation
in pyroclastic.targets. Only this project's pins and source layout live here.
Requires the matching LAVA package; never reads sibling configurations.
"""
from pathlib import Path

from pyroclastic.targets import ArchiveSpec, SourcePreparation


class LibpngSource(SourcePreparation):
    """Use the pinned libpng harness with the existing file-input recipe."""

    archive = ArchiveSpec(
        url='https://github.com/glennrp/libpng/archive/cd0ea2a7f53b603d3d9b5b891c779c430047b39a.tar.gz',
        filename='libpng-fuzzbench-cd0ea2a.tar.gz',
        sha256='aaf3b337bc96e0a788bea8f3ceb31351ae7228ee43c24421dc82d8b052f359de',
    )
    required_sources = ('contrib/oss-fuzz/libpng_read_fuzzer.cc',)
    harness_binaries = ('libpng_read_fuzzer',)
    adapter_path = 'fuzzbench_driver.c'  # Copied from target_configs/libpng/fuzzbench_driver.c: file-reading main for the upstream contrib/oss-fuzz/libpng_read_fuzzer.cc callback.


preparation = LibpngSource(Path(__file__))


if __name__ == '__main__':
    preparation.main(description=__doc__)
