"""Metadata and identity checks for packaged competition analysis."""
from __future__ import annotations

import json
from pathlib import Path

from .analysis_common import sha256
from .atp_mapping import competition_source_metadata


def collect_competition_metadata(competition_output_directory: Path, competition_manifest: dict) -> dict:
    """Record source mappings and binary identities without executing analysis.

    Args:
        competition_output_directory: Root containing public/private competition artifacts.
        competition_manifest: Final source, install paths, and validated bug identities.
    Returns:
        Metadata for both variants, suitable for the PRIVATE competition manifest.
    """
    competition_output_directory = competition_output_directory.resolve()
    private_source_root = competition_output_directory / competition_manifest['source']
    public_source_root = competition_output_directory / 'public' / 'src' / private_source_root.name
    variants = competition_source_metadata(private_source_root, public_source_root,
                                           [bug['id'] for bug in competition_manifest['bugs']])
    for variant_name, variant_metadata in variants.items():
        variant_install_directory = competition_output_directory / competition_manifest['variants'][variant_name]['install']
        binaries = []
        for binary_path in sorted(variant_install_directory.rglob('*')):
            if binary_path.is_file():
                with binary_path.open('rb') as binary_stream:
                    is_elf = binary_stream.read(4) == b'\x7fELF'
                if is_elf:
                    binaries.append({'path': binary_path.relative_to(competition_output_directory).as_posix(),
                                     'sha256': sha256(binary_path)})
        variant_metadata.update(binaries=binaries, install=competition_manifest['variants'][variant_name]['install'])
    return {'format': 1, 'mapping': 'competition-lavalog', 'variants': variants}


def load_competition_manifest(competition_manifest_path: str | Path) -> tuple[dict, Path]:
    """Load completed competition output, including an extracted private package.

    Args:
        competition_manifest_path: Root or private competition manifest.json path.
    Returns:
        The manifest and root against which its artifact paths are resolved.
    Raises:
        ValueError: The manifest is incomplete or not a competition artifact.
    """
    competition_manifest_path = Path(competition_manifest_path).resolve()
    competition_manifest = json.loads(competition_manifest_path.read_text())
    if competition_manifest.get('format') != 'lava-competition-1' or not competition_manifest.get('complete'):
        raise ValueError('A completed lava-competition manifest is required, not inject.py output')
    competition_output_directory = competition_manifest_path.parent
    if (competition_output_directory.name == 'private' and not (
            competition_output_directory / competition_manifest['variants']['private']['install']).is_dir()):
        competition_output_directory = competition_output_directory.parent
    return competition_manifest, competition_output_directory


def competition_seed_inputs(competition_manifest: dict, competition_output_directory: Path,
                            variant_name: str = 'public') -> list[Path]:
    """Find the original packaged seeds and verify their recorded content hashes.

    Args:
        competition_manifest: Completed private/root competition manifest.
        competition_output_directory: Root for recorded artifact paths.
        variant_name: Fallback package when only one archive was extracted.
    Returns:
        The original seed suite, never crashing solutions or generated inputs.
    """
    seeds = []
    for seed_name in competition_manifest['seeds']:
        seed_path = competition_output_directory / seed_name
        hash_key = seed_name
        if not seed_path.is_file():
            hash_key = f'{variant_name}/{seed_name}'
            seed_path = competition_output_directory / hash_key
        if not seed_path.resolve().is_relative_to(competition_output_directory.resolve()):
            raise ValueError('Seed path escapes competition output directory')
        expected = competition_manifest['hashes'].get(hash_key)
        if not expected or not seed_path.is_file() or sha256(seed_path) != expected:
            raise ValueError(f'Original competition seed hash mismatch: {seed_name}')
        seeds.append(seed_path.resolve())
    if not seeds:
        raise ValueError('Competition manifest has no original seeds')
    return sorted(seeds)


def competition_variant_metadata(competition_manifest: dict, competition_output_directory: Path,
                                 competition_binary_path: Path, variant_name: str) -> dict:
    """Select one measured variant and validate its binary, without mixing builds.

    Args:
        competition_manifest: Completed manifest with coverage_distance metadata.
        competition_output_directory: Artifact root for public/private paths.
        competition_binary_path: Exact executable to recover and replay.
        variant_name: The explicitly selected public or private variant.
    Returns:
        The matching variant's source mappings, install path, and binary identities.
    """
    metadata = competition_manifest.get('coverage_distance', {})
    if metadata.get('format') != 1 or metadata.get('mapping') != 'competition-lavalog':
        raise ValueError('Competition manifest lacks LAVALOG mappings; regenerate the competition artifact')
    if variant_name not in ('public', 'private'):
        raise ValueError('Choose the public or private competition variant')
    variant_metadata = metadata['variants'][variant_name]
    binary_hash = sha256(competition_binary_path)
    if not any(entry['sha256'] == binary_hash and
               (competition_output_directory / entry['path']).resolve() == competition_binary_path.resolve()
               for entry in variant_metadata['binaries']):
        raise ValueError(f'Binary path/hash does not match competition {variant_name} variant')
    return variant_metadata
