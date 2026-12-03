"""Competition corpus assembly and standalone crash grading utilities.

The public package deliberately does not run a Rode0day web service or
submission database.  It restores the offline half: source/build selection,
validation, reinjection, answer preservation, and artifact review packaging.
"""

from .competition import (
    FORMAT,
    build_variant,
    digest,
    generate,
    main,
    rebuild_tarball,
    select_candidates,
    write_json,
)

__all__ = [
    "FORMAT",
    "build_variant",
    "generate",
    "main",
    "rebuild_tarball",
    "select_candidates",
    "write_json",
    "digest",
]
