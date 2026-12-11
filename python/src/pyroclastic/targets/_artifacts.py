"""Small integrity and command helpers used by both preparation stages."""
from dataclasses import dataclass
from pathlib import Path
import subprocess
from typing import Any

from ..utils.artifacts import digest as digest, write_json_atomic


@dataclass(frozen=True)
class ArchiveSpec:
    """Identify raw source bytes; this describes neither seeds nor binaries."""

    url: str
    filename: str
    sha256: str


def run(*args: str) -> None:
    """Run an argv-style command, without a shell, and raise on failure."""
    subprocess.run(args, check=True)


def save_json(path: str | Path, value: dict[str, Any]) -> None:
    """Publish a complete manifest/cache record atomically in its directory."""
    write_json_atomic(path, value, indent=4)
