"""Versioned JSON caches for immutable analysis artifacts; never serialize code."""
from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .analysis_common import RunSpec, write_json

CACHE_FORMAT = 1


def fingerprint(value: Any) -> str:
    """Return a stable identity for JSON-compatible analysis parameters."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()


def execution_identity(run: RunSpec) -> dict:
    """Include inherited environment in cache identity without persisting its values.

    Args:
        run: Effective argv template, directory, overrides, and execution policy.
    Returns:
        Execution identity with a digest of the full merged environment.
    """
    return {'run': run.metadata(),
            'environment_sha256': fingerprint({**os.environ, **run.env})}


class AnalysisCache:
    """Opt-in persistent cache with identity and payload-integrity checks.

    Args:
        cache_directory: Dedicated cache location, or None to disable caching.
    """
    def __init__(self, cache_directory: str | Path | None):
        self.directory = Path(cache_directory).resolve() if cache_directory is not None else None
        self.events: list[dict] = []

    def key(self, namespace: str, parameters: dict) -> str:
        """Return a content-derived artifact identity.

        Args:
            namespace: Artifact category such as cfg, traces, or distances.
            parameters: Build, tool, and execution identities for this artifact.
        Returns:
            SHA-256 key including this cache format version.
        """
        return fingerprint({'format': CACHE_FORMAT, 'namespace': namespace, 'parameters': parameters})

    def load(self, namespace: str, parameters: dict) -> Any | None:
        """Load a matching artifact, treating corruption as a reported miss.

        Args:
            namespace: Artifact category to read.
            parameters: Exact identity required for reuse.
        Returns:
            Verified JSON payload, or None when absent, invalid, or disabled.
        """
        if self.directory is None:
            return None
        key = self.key(namespace, parameters)
        path = self.directory / namespace / f'{key}.json'
        status = 'miss'
        try:
            entry = json.loads(path.read_text())
            if (entry['format'] != CACHE_FORMAT or entry['parameters'] != parameters
                    or entry['payload_sha256'] != fingerprint(entry['payload'])):
                status = 'invalid'
            else:
                self.events.append({'namespace': namespace, 'key': key, 'status': 'hit'})
                return entry['payload']
        except FileNotFoundError:
            pass
        except (ValueError, KeyError, TypeError):
            status = 'invalid'
        self.events.append({'namespace': namespace, 'key': key, 'status': status})
        return None

    def store(self, namespace: str, parameters: dict, payload: Any) -> None:
        """Atomically publish a complete artifact.

        Args:
            namespace: Artifact category to write.
            parameters: Identity used to validate future reuse.
            payload: JSON-compatible graph, trace, or measurement data.
        Returns:
            None; disabled caches perform no write.
        """
        if self.directory is not None:
            path = self.directory / namespace / f'{self.key(namespace, parameters)}.json'
            write_json(path, {'format': CACHE_FORMAT, 'parameters': parameters, 'payload': payload,
                              'payload_sha256': fingerprint(payload)})

    def obtain(self, namespace: str, parameters: dict, compute: Callable[[], Any]) -> Any:
        """Reuse or compute a deterministic artifact.

        Args:
            namespace: Artifact category.
            parameters: Exact identity required for reuse.
            compute: Producer invoked only on a miss.
        Returns:
            The saved or newly computed JSON-compatible payload.
        """
        payload = self.load(namespace, parameters)
        if payload is None:
            payload = compute()
            self.store(namespace, parameters, payload)
        return payload

    def metadata(self) -> dict:
        """Return cache activity separately from measured coverage and distances."""
        return {'directory': str(self.directory) if self.directory is not None else None,
                'events': list(self.events)}
