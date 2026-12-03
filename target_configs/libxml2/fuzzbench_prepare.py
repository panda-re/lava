#!/usr/bin/env python3
"""Prepare only libxml2's pinned source archive and harness support.

Evidence: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/libxml2_xml

Archive verification and setup_project() are inherited from SourcePreparation
in pyroclastic.targets. Only this project's pins and source layout live here.
Requires the matching LAVA package; never reads sibling configurations.
"""
from pathlib import Path

from pyroclastic.targets import ArchiveSpec, SourcePreparation


class Libxml2Source(SourcePreparation):
    """Use the pinned libxml2 harness with the existing file-input recipe."""

    archive = ArchiveSpec(
        url='https://github.com/GNOME/libxml2/archive/c7260a47f19e01f4f663b6a56fbdc2dafd8a6e7e.tar.gz',
        filename='libxml2-fuzzbench-c7260a4.tar.gz',
        sha256='082fdf8d09c08e069de6d6bc3651a441229863fe8b4c2aeeb65067f85dc94c9c',
    )
    required_sources = ('fuzz/xml.c',)
    harness_binaries = ('xml',)
    adapter_path = 'fuzz/fuzzbench_driver.c'  # Copied from target_configs/libxml2/fuzzbench_driver.c: file-reading main for the upstream fuzz/xml.c callback.


preparation = Libxml2Source(Path(__file__))


if __name__ == '__main__':
    preparation.main(description=__doc__)
