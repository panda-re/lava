#!/usr/bin/env python3
"""openssl FuzzBench seed provenance.

The pinned build.sh zips fuzz/corpora/${fuzzer}/*; x509 selects raw DER cases.
The source archive excludes this corpus via .gitattributes export-ignore, so
we fetch its exact historical Git tree when absent, not a current OSS-Fuzz ZIP.
Source revision: b0593c086dd303af31dc1e30233149978dd613c4
FuzzBench recipe: https://github.com/google/fuzzbench/tree/3234e151d70f6093272a9b4155e68ee57faf986c/benchmarks/openssl_x509
Normalization (1 MiB limit, SHA-1 names/content deduplication):
https://github.com/google/fuzzbench/blob/3234e151d70f6093272a9b4155e68ee57faf986c/experiment/runner.py

Inherit normalization, cache integrity and CLI handling from SeedPreparation
in pyroclastic.targets. Only project-specific rules are overridden below.
Requires the matching LAVA package; never imports a sibling configuration.
"""
from pathlib import Path

from pyroclastic.targets import SeedPreparation, run


class OpenSSLSeeds(SeedPreparation):
    """Select the pinned openssl corpus using the documented upstream rule."""

    target = 'openssl'
    pin = 'b0593c086dd303af31dc1e30233149978dd613c4'
    fuzzbench_revision = '3234e151d70f6093272a9b4155e68ee57faf986c'
    archive_sha256 = 'c41bf3c5bceddcc1755c1c730ae03a8ee893ce0f142872107ca59626288c6518'

    def seed_files(self, source: Path, temporary: Path) -> tuple[list[Path], Path]:
        """Return OpenSSL's sorted X.509 corpus files and corpus root.

        The pinned openssl_x509/build.sh zips fuzz/corpora/${fuzzer}/*, with x509
        selected by benchmark.yaml. OpenSSL export-ignore omits it from archives,
        so fetch PIN into a temporary Git tree only if absent from ``source``.
        An existing corpus is trusted as supplied; its revision is not revalidated.
        """
        corpus = source / "fuzz/corpora/x509"
        if not corpus.is_dir():
            # Source archives omit this directory through upstream export-ignore.
            checkout = temporary / "openssl-corpus"
            run("git", "init", str(checkout))
            run("git", "-C", str(checkout), "remote", "add", "origin",
                "https://github.com/openssl/openssl.git")
            run("git", "-C", str(checkout), "fetch", "--depth=1", "origin", self.pin)
            run("git", "-C", str(checkout), "restore", "--source=" + self.pin,
                "--worktree", "--", "fuzz/corpora/x509")
            corpus = checkout / "fuzz/corpora/x509"
        return sorted(p for p in corpus.iterdir() if p.is_file()), corpus


preparation = OpenSSLSeeds(Path(__file__))


if __name__ == '__main__':
    preparation.main(description=__doc__)
