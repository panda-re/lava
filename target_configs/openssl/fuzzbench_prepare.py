#!/usr/bin/env python3
"""Prepare only openssl's pinned source archive and harness support.

Evidence: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/openssl_x509

Archive verification and setup_project() are inherited from SourcePreparation
in pyroclastic.targets. Only this project's pins and source layout live here.
Requires the matching LAVA package; never reads sibling configurations.
"""
from pathlib import Path

from pyroclastic.targets import ArchiveSpec, SourcePreparation


class OpenSSLSource(SourcePreparation):
    """Use the pinned openssl harness with the existing file-input recipe."""

    archive = ArchiveSpec(
        url='https://github.com/openssl/openssl/archive/b0593c086dd303af31dc1e30233149978dd613c4.tar.gz',
        filename='openssl-fuzzbench-b0593c0.tar.gz',
        sha256='c41bf3c5bceddcc1755c1c730ae03a8ee893ce0f142872107ca59626288c6518',
    )
    required_sources = ('fuzz/x509.c', 'fuzz/test-corpus.c')
    harness_binaries = ('x509-test', 'x509')
    # OpenSSL already supplies test-corpus.c; no extra adapter is copied.


preparation = OpenSSLSource(Path(__file__))


if __name__ == '__main__':
    preparation.main(description=__doc__)
