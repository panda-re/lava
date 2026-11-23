"""Small helpers for durable JSON artifacts and file integrity checks."""
import hashlib
import json
from pathlib import Path
import tempfile
from typing import Any


def digest(path: str | Path) -> str:
    """Return a file's SHA-256 using bounded-memory chunks."""
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def write_json_atomic(path: str | Path, value: Any, indent: int = 4) -> None:
    """Publish a complete JSON document via a temporary file in its directory."""
    path = Path(path)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        json.dump(value, stream, indent=indent)
        stream.write('\n')
    try:
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
