"""Shared preparation mechanics; source pins and corpus rules stay in each target.

Importing this package needs only the standard library. It does not discover
target directories or load PANDA, a database, or sibling configurations.
"""
from ._artifacts import ArchiveSpec, run
from .inputs import SeedPreparation
from .sources import SourcePreparation

__all__ = ['ArchiveSpec', 'SourcePreparation', 'SeedPreparation', 'run']
