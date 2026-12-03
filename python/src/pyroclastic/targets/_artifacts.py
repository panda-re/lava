"""Small integrity and command helpers used by both preparation stages."""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any


@dataclass(frozen=True)
class ArchiveSpec:
    """Identify raw source bytes; this describes neither seeds nor binaries."""

    url: str
    filename: str
    sha256: str


def run(*args: str) -> None:
    """Run an argv-style command, without a shell, and raise on failure."""
    subprocess.run(args, check=True)


def digest(path: Path) -> str:
    """Return a file's SHA-256 using bounded-memory chunks."""
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            value.update(block)
    return value.hexdigest()


def save_json(path: Path, value: dict[str, Any]) -> None:
    """Publish a complete manifest/cache record atomically in its directory."""
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, indent=4)
        stream.write('\n')
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
