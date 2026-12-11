"""Build offline Rode0day-style challenge artifacts.

This module is the modern replacement for the corpus-production role of the
legacy ``competition.py``: select mined bugs, reinject/validate candidates,
retain one candidate per source attack line, and package public/private files.
Crash attribution intentionally lives in ``grade_competition.py``.
"""
import argparse
import copy
from dataclasses import dataclass
from datetime import date
import hashlib
import json
from pathlib import Path
import posixpath
import random
import shutil
import subprocess
import tarfile
import warnings
from typing import Any, Iterable
from sqlalchemy.orm import Query
# LAVA
from ..utils.funcs import configure_project, make_and_install
from ..inject.verify_build import extract_tarball, rebuild
from ..inject import inject as inj
from ..inject.dataflow import genFnTraceHelper
from ..utils.database_types import LavaDatabase, Bug, Dua, DuaBytes, BugKind
from ..utils.vars import LavaPaths
from ..utils.artifacts import digest, write_json_atomic as write_json
from .grade_competition import verify_clean_input
from .replace_macros import strip_tree
from .build_artifact import build_from_recipe
from .grade_competition import verify_pair

FORMAT = 'lava-competition-1'
COMPETITION_BUG_KINDS = {
    BugKind.BUG_PTR_ADD,
    BugKind.BUG_REL_WRITE,
    BugKind.BUG_RET_BUFFER,
    BugKind.BUG_CHAFF_STACK_CONST,
    BugKind.BUG_CHAFF_HEAP_CONST,
    BugKind.BUG_CHAFF_DIVZERO,
}


@dataclass
class ValidatedBuild:
    """Artifacts from the final stable injection attempt."""
    bug_ids: list[int]
    source_tar: Path
    internal_install: Path
    seed_dir: Path
    answers_dir: Path


def validate_competition_bugtypes(bugtypes: Iterable[int]) -> None:
    """We currently will only allow bugs that can crash. By default, we allow the
    original 3 LAVA bug types, plus the chaff types that can crash. 
    - We do not allow chaff_stack_unused as it can't crash without force_div_zero, 
    which is not allowed in competition.
    - We also warn about chaff_heap_const, which is a WIP and may not crash reliably.

    Args:
        bugtypes: An iterable of integers representing the bug types to validate.
    """
    allowed = set(bugtypes)
    supported = {kind.value for kind in COMPETITION_BUG_KINDS}
    unsupported = allowed - supported
    if not allowed or unsupported:
        names = ', '.join(
            kind.name.removeprefix('BUG_').lower()
            for kind in sorted(COMPETITION_BUG_KINDS, key=lambda kind: kind.value)
        )
        unsupported_names = ', '.join(
            BugKind(bugtype).name.removeprefix('BUG_').lower()
            for bugtype in sorted(unsupported)
        )
        reason = ''
        if BugKind.BUG_CHAFF_STACK_UNUSED.value in unsupported:
            reason = (
                ' chaff_stack_unused requires force_div_zero, which competition '
                'deliberately rejects because it substitutes debug traps for real payloads.'
            )
        raise ValueError(
            f'Unsupported bug types for competition crash attribution: '
            f'{unsupported_names or "(none)"}.'
            f'{reason} Supported types: {names}'
        )
    if BugKind.BUG_CHAFF_HEAP_CONST.value in allowed:
        warnings.warn(
            'chaff_heap_const is retained for historical reasons and remains a WIP; '
            'its payload is known to be unreliable and may not crash.',
            RuntimeWarning,
            stacklevel=2,
        )


def sample_candidate_bugs(
    bugs: Iterable[Any],
    count: int | None,
    seed: int,
) -> list[int]:
    """
    Used in Step 1 to get the candidate Bugs.

    Return a seeded candidate set, optionally capped to a batch size.

    Legacy competition selection had yield weights and SQL-randomized queries.
    This deterministic replacement preserves stable selection while permitting
    multiple same-line candidates in the validation pass.

    Args:
        bugs: An iterable of bug objects to sample from.
        count: The maximum number of candidates to select. If None, all candidates are selected.
        seed: A seed for the random number generator to ensure reproducibility.
    """
    if count is not None and count < 1:
        raise ValueError('Candidate batch size must be positive')
    rng = random.Random(seed)
    reservoir: list[int] = []
    eligible = 0
    for bug in bugs:
        eligible += 1
        if count is None or len(reservoir) < count:
            reservoir.append(bug.id)
        else:
            slot = rng.randrange(eligible)
            if slot < count:
                reservoir[slot] = bug.id
    rng.shuffle(reservoir)
    return reservoir


def limit_atp_by_line(
    bugs: Iterable[Any],
    max_per_line: int = 1,
) -> tuple[list[int], list[int]]:
    """Keep the first bug(s) at each normalized source file/line.

    This is competition's strict final collision policy. It is intentionally
    separate from ``inject.limit_atp_reuse()``, whose type-aware rules allow
    unlimited PTR_ADD/RET_BUFFER reuse.

    Args:
        bugs: An iterable of bug objects to filter.
        max_per_line: The maximum number of bugs allowed per source line. Must be positive.
    """
    if max_per_line < 1:
        raise ValueError('Maximum bugs per source line must be positive')
    seen: dict[tuple[str, int], int] = {}
    accepted: list[int] = []
    rejected: list[int] = []
    for bug in bugs:
        loc = bug.atp_relationship.loc
        key = (posixpath.normpath(loc.filename), loc.begin.line)
        if seen.get(key, 0) < max_per_line:
            accepted.append(bug.id)
            seen[key] = seen.get(key, 0) + 1
        else:
            rejected.append(bug.id)
    return accepted, rejected


def select_refill_candidates(
    bugs: Iterable[Any],
    count: int | None,
    seed: int,
    attempted_ids: set[int],
    occupied_lines: set[tuple[str, int]],
) -> list[int]:
    """
    Choose fresh candidates without revisiting tried bugs or accepted ATP lines.
    
    Args:
        bugs: An iterable of bug objects to sample from.
        count: The maximum number of candidates to select. If None, all candidates are selected.
        seed: A seed for the random number generator to ensure reproducibility.
        attempted_ids: A set of bug IDs that have already been attempted.
        occupied_lines: A set of (filename, line) tuples representing lines with accepted ATP.
    Returns:
        A list of selected bug IDs that are not in attempted_ids and do not occupy lines in occupied_lines.
    """
    remaining = (
        bug for bug in bugs
        if bug.id not in attempted_ids
        and (posixpath.normpath(bug.atp_relationship.loc.filename),
             bug.atp_relationship.loc.begin.line) not in occupied_lines
    )
    return sample_candidate_bugs(remaining, count, seed)


def build_variant(
    lp: LavaPaths,
    source_tar: str | Path,
    dest: str | Path,
    logging: bool,
) -> Path:
    """
    Rebuild an extracted injected source as public or private/logging variant.
    
    There are two versions, one with LAVA_LOGGING enabled for internal grading, 
    and one without for public release.

    Args:
        lp: The LavaPaths object containing project paths and configuration.
        source_tar: The path to the source tarball to build.
        dest: The path to the output directory for the built variant.
        logging: A boolean indicating whether to enable LAVA_LOGGING in the build.
    Returns:
        The path to the installation directory of the built variant.
    """
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=False)
    with tarfile.open(source_tar) as archive:
        try:
            archive.extractall(dest, filter='data')
        except TypeError:
            archive.extractall(dest)
    src = dest / lp.tar_source_root
    local = copy.copy(lp)
    local.config = copy.deepcopy(lp.config)
    for environment in ('default', 'inject'):
        for flag in ('CFLAGS', 'CXXFLAGS'):
            value = local.config[environment].get(flag, '')
            if any(marker in value for marker in ('LAVA_LOGGING', 'DUA_LOGGING')):
                raise ValueError('Base build flags must not enable grading logs')
            if logging:
                local.config[environment][flag] = value + ' -DLAVA_LOGGING'
    configure_project(local, main_directory=str(src), environment='default')
    result = make_and_install(local, main_directory=str(src), environment='inject', capture_build=True)
    if isinstance(result, tuple):
        rv, _ = result
    else:
        rv = result.returncode
    if rv:
        raise RuntimeError(f'Build failed: {dest}')
    return src / 'lava-install'


def rebuild_tarball(
    lp: LavaPaths,
    source_tar: str | Path,
    dest: str | Path,
) -> Path:
    """Rebuild a competition source tarball independently, like ``lava-verify``.

    This reuses the install/rebuild primitive in ``inject/verify_build.py``.
    It does not require the LAVA database or original bug checkout.

    Args:
        lp: The LavaPaths object containing project paths and configuration.
        source_tar: The path to the source tarball to rebuild.
        dest: The path to the output directory for the rebuilt source.
    """
    destination = Path(dest)
    destination.mkdir(parents=True, exist_ok=False)
    extract_tarball(Path(source_tar), destination)
    src = destination / lp.tar_source_root
    if not rebuild(lp, src):
        raise RuntimeError(f'Rebuild failed: {destination}')
    return src / 'lava-install'


def default_output_dir(project: str, today: date | None = None) -> Path:
    """
    Return the default Rode0day-style location for a project's challenge.
    This is only used when the user does not specify an output directory in 
    the command line arguments.
    Args:
        project: The name of the project for which the challenge is being generated.
        today: An optional date object representing the current date. If None, the current date is used.
    Returns:
        A Path object representing the default output directory for the challenge.
    """
    challenge_date = (today or date.today()).isoformat()
    return Path.home() / 'rode0day' / challenge_date / project


def build_validation_variant(
    lp: LavaPaths,
    source_tar: str | Path,
    destination: Path,
) -> Path:
    """
    Build the logging-enabled binary used to validate injected triggers.
    Args:
        lp: The LavaPaths object containing project paths and configuration.
        source_tar: The path to the source tarball to build.
        destination: The path to the output directory for the validation build.
    Returns:
        The path to the installation directory of the built validation variant.
    """
    return build_variant(lp, source_tar, destination, logging=True)


def build_public_variant(lp: LavaPaths, source_tar: str | Path, destination: Path) -> Path:
    """
    Build the non-logging binary shipped with the public challenge.
    Args:
        lp: The LavaPaths object containing project paths and configuration.
        source_tar: The path to the source tarball to build.
        destination: The path to the output directory for the public build.
    Returns:
        The path to the installation directory of the built public variant.
    """
    return build_variant(lp, source_tar, destination, logging=False)


def write_answer_key(path: str | Path, project: str, bugs: list[dict[str, Any]]) -> None:
    """
    Write the private, machine-readable answer key from validated bug entries.
    Args:
        path: The path to the output file.
        project: The name of the project.
        bugs: A list of dictionaries containing validated bug information.
    """
    entries = []
    for bug in bugs:
        if not bug['validated']:
            continue
        entries.append({
            'id': bug['id'],
            'key': bug['key'],
            'type': bug['type'],
            'atp': bug['atp'],
            'answer': f"crashes/{Path(bug['answer']).name}",
            'answer_sha256': bug['answer_sha256'],
        })
    write_json(path, {
        'format': 'lava-competition-answer-key-1',
        'project': project,
        'bugs': entries,
    })


def copy_seed_corpus(source: Path, destination: Path) -> list[Path]:
    """
    Copy original seed files while preserving their names and subdirectories.
    Args:
        source: The source directory containing the original seed files.
        destination: The destination directory where the seeds will be copied.
    Returns:
        A list of Paths to the copied seed files in the destination directory.
    """
    copied = []
    for seed in sorted(path for path in source.rglob('*') if path.is_file()):
        relative = seed.relative_to(source)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(seed, target)
        copied.append(target)
    if not copied:
        raise ValueError(f'No public fuzzing seeds available in {source}')
    return copied


def write_build_recipe(
    package_dir: Path,
    lp: LavaPaths,
    variant: str,
    source_root: str,
    logging: bool,
) -> None:
    """
    Write a self-contained recipe and build script for a reviewer.
    Args:
        package_dir: The directory where the build package will be created.
        lp: The LavaProject instance.
        variant: The variant to build (e.g., 'public' or 'private').
        source_root: The root directory of the source code.
        logging: Whether to include logging in the build.
    """
    package_dir.mkdir(parents=True, exist_ok=True)
    config_dir = package_dir / 'config'
    shutil.copytree(Path(lp.config_dir), config_dir, dirs_exist_ok=True)
    config_keys = (
        'configure', 'make', 'install', 'pre_make', 'makefile_append',
        'default', 'inject',
    )
    project_config = {
        key: copy.deepcopy(lp.config[key])
        for key in config_keys
        if key in lp.config
    }
    project_config['config_dir'] = 'config'
    if not logging:
        for environment in ('default', 'inject'):
            flags = project_config.get(environment, {})
            if any(
                marker in flags.get(name, '')
                for marker in ('LAVA_LOGGING', 'DUA_LOGGING')
                for name in ('CFLAGS', 'CXXFLAGS')
            ):
                raise ValueError('Public build flags must not enable grading logs')
    if logging:
        for environment in ('default', 'inject'):
            flags = project_config.setdefault(environment, {})
            for name in ('CFLAGS', 'CXXFLAGS'):
                value = flags.get(name, '')
                if 'LAVA_LOGGING' not in value:
                    flags[name] = (value + ' -DLAVA_LOGGING').strip()
    recipe = {
        'config_dir': 'config',
        'project_config': project_config,
        'variants': {
            variant: {
                'source_root': f'src/{source_root}',
                'install_dir': 'lava-install',
            },
        },
    }
    write_json(package_dir / 'build-config.json', recipe)
    shutil.copy2(Path(__file__).with_name('build_artifact.py'), package_dir / 'build_artifact.py')
    script = (
        '#!/bin/sh\n'
        'set -eu\n'
        'HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
        f'exec python3 "$HERE/build_artifact.py" '
        f'--recipe "$HERE/build-config.json" --variant {variant} "$@"\n'
    )
    build_script = package_dir / 'build.sh'
    build_script.write_text(script)
    build_script.chmod(0o755)


def write_root_build_script(output: Path) -> None:
    """
    Write the convenience wrapper that builds either or both variants.
    Args:
        output: The root directory where the public and private build scripts are located.
    """
    script = (
        '#!/bin/sh\n'
        'set -eu\n'
        'HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
        'case "${1:-all}" in\n'
        '  public) exec "$HERE/public/build.sh" ;;\n'
        '  private|internal) exec "$HERE/private/build.sh" ;;\n'
        '  all) "$HERE/public/build.sh"; exec "$HERE/private/build.sh" ;;\n'
        '  *) echo "usage: $0 [public|private|all]" >&2; exit 2 ;;\n'
        'esac\n'
    )
    build_script = output / 'build.sh'
    build_script.write_text(script)
    build_script.chmod(0o755)


def archive_tree(source: Path, destination: Path, arcname: str) -> None:
    """
    Create a gzip tarball containing only a final public or private package.
    
    Args:
        source: The source directory to include in the archive.
        destination: The path to the output tarball.
        arcname: The name of the directory within the archive.
    Returns:
        None
    """
    with tarfile.open(destination, 'w:gz') as archive:
        archive.add(source, arcname=arcname)


def validate_and_reinject(
    args: argparse.Namespace,
    lp: LavaPaths,
    db: LavaDatabase,
    inject_options: argparse.Namespace,
    initial_candidate_bug_ids: list[int],
    competition_output_directory: Path,
    temporary_work_dir: Path,
    seed_dir: Path,
    manifest: dict[str, Any],
    candidate_query: Query[Bug],
) -> ValidatedBuild:
    """
    Validate candidate batches, refill short yields, then stabilize the subset.
    This completes Steps 2 - 4 described in generate() for bug injection and validation
    for a specified set of candidate bugs. 
    It returns a ValidatedBuild object containing the final stable set of validated bugs, 
    the source tarball, and the internal install directory.
    Args:
        args: Command line arguments containing batch size, seed, and other options.
        lp: LavaPaths object containing project paths and configuration.
        db: LavaDatabase object for accessing the bug database.
        inject_options: Namespace containing injection options.
        selected_bugs_to_inject: List of bug IDs selected for injection.
        competition_output_directory: Path to the output directory for the competition artifacts.
        temporary_work_dir: Path to a temporary working directory for intermediate files.
        seed_dir: Path to the directory containing seed inputs.
        manifest: Dictionary to store metadata about the injection and validation process.
        candidate_query: SQLAlchemy query object for selecting candidate bugs.
    Returns:
        ValidatedBuild: An object containing the final validated bug IDs, source tarball, and internal install directory.
    """
    candidate_bug_ids = initial_candidate_bug_ids.copy()
    attempted_ids = set(candidate_bug_ids)
    last_yield = 0
    for attempt in range(args.max_attempts):
        # Note the first iteration, will be be messy, it just injects everything it can
        # But this baseline helps on future iterations for better yield/bug placement
        genFnTraceHelper(db, candidate_bug_ids, str(lp.project_dir / 'fninstr'), str(lp.project_dir / 'getfns.json'))
        # Borrow the same logic to inject the bug via modifying source code via Clang
        build, _, solutions = inj.inject_bugs(
            candidate_bug_ids, db, lp, lp.config, inject_options,
            dataflow=lp.config.get('dataflow', False),
            competition=True,
            lavatoolseed=args.seed,
        )
        attempt_dir = temporary_work_dir / f'attempt-{attempt + 1}'
        attempt_dir.mkdir()
        source_tar = attempt_dir / 'source.tar.gz'
        subprocess.run(
            ['git', 'archive', '--format=tar.gz', f'--prefix={lp.tar_source_root}/',
             '-o', str(source_tar), f'build{build.id}'],
            cwd=lp.bugs_build,
            check=True,
        )
        manifest['source'] = str(source_tar.relative_to(competition_output_directory))
        manifest['build'] = build.id
        manifest['solutions'] = {str(k): [v.hex() for v in values] for k, values in solutions.items()}
        # Using the tar-ball built from this injection run, unpack it, we need to validate.
        internal_install = build_validation_variant(lp, source_tar, attempt_dir / 'internal')
        manifest['variants'] = {
            'internal': {
                'install': str(internal_install.relative_to(competition_output_directory))}
        }
        # Bug ID -> Result dictionary in inject.py
        validation: dict[int, dict] = {}
        validation_lava_paths = copy.copy(lp)
        validation_lava_paths.bugs_install = str(internal_install)
        # 1- Confirms the original seeds still works
        # 2- runs 'validate_bug', where a new input is made to try to crash the injected bug
        # Currently it disables the assert of at least 1 crash, but it saves all results in 'validation' dict
        # we can use this validation dict to confirm that the injected bugs are valid and can be used for the competition
        inj.validate_bugs(
            candidate_bug_ids, db, 
            validation_lava_paths, lp.config, [], build, inject_options,
            competition=True,
            bug_solutions=solutions,
            bug_results=validation,
            require_validated=False,
        )
        answers = attempt_dir / 'answers'
        answers.mkdir()
        manifest['bugs'] = []
        # Since 'validation' is a dict of bug_id -> result
        # we can use this to filter out the bugs that are not validated
        for bug in inj.validate_bug_targets(db, candidate_bug_ids):
            result = validation[bug.id]
            if not result['validated']:
                continue
            # Update the manifest with the confirmed crash
            generated = inj.get_build_dir(lp, build) / result['input']
            answer = answers / f'{bug.id}.input'
            shutil.copy2(generated, answer)
            entry = inj.bug_manifest_entry(bug, result)
            entry.update(
                answer=str(Path('crashes') / str(bug.id)),
                answer_sha256=digest(answer),
            )
            manifest['bugs'].append(entry)

        validated_bug_ids = [entry['id'] for entry in manifest['bugs']]
        bugs_by_id = {bug.id: bug for bug in inj.get_bugs(db, candidate_bug_ids)}
        validated_bug_id_set = set(validated_bug_ids)
        validated_bug_objects = [
            bugs_by_id[bug_id] for bug_id in candidate_bug_ids
            if bug_id in validated_bug_id_set and bug_id in bugs_by_id
        ]
        # This final filter is stricter than inject.py's type-aware ATP reuse rules.
        accepted_bug_ids, atp_collisions = limit_atp_by_line(validated_bug_objects)
        last_yield = len(accepted_bug_ids)
        manifest['attempts'].append({
            'build': build.id,
            'selected': candidate_bug_ids.copy(),
            'validated': validated_bug_ids,
            'accepted': accepted_bug_ids,
            'rejected': sorted(set(candidate_bug_ids) - set(validated_bug_ids)),
            'excluded_atp_collision': atp_collisions,
        })
        write_json(competition_output_directory / 'manifest.json', manifest)
        # Key point, if a minimum yield is expected, this is where it is enforced
        if len(accepted_bug_ids) < args.min_validated:
            attempted_ids.update(candidate_bug_ids)
            # Select new bugs, but avoid reusing any source line that
            # has already been accepted in this run.
            occupied_lines: set[tuple[str, int]] = {
                (posixpath.normpath(bug.atp_relationship.loc.filename),
                 bug.atp_relationship.loc.begin.line)
                for bug in validated_bug_objects if bug.id in accepted_bug_ids
            }
            additions = select_refill_candidates(
                candidate_query.filter(~Bug.id.in_(attempted_ids)).yield_per(500),
                args.batch_size,
                args.seed + attempt + 1,
                attempted_ids,
                occupied_lines,
            )
            # If no other valid candidates, you might as well terminate now
            if not additions:
                raise RuntimeError(
                    f'Validated yield {len(accepted_bug_ids)} is below the required '
                    f'{args.min_validated}; no unused candidates remain'
                )
            candidate_bug_ids = accepted_bug_ids + additions
            continue
        if set(accepted_bug_ids) == set(candidate_bug_ids):
            build.compile = True
            db.session.commit()
            return ValidatedBuild(
                bug_ids=accepted_bug_ids,
                source_tar=source_tar,
                internal_install=internal_install,
                seed_dir=seed_dir,
                answers_dir=answers,
            )
        attempted_ids.update(candidate_bug_ids)
        candidate_bug_ids = accepted_bug_ids

    raise RuntimeError(
        f'Could not reach a stable yield of {args.min_validated} validated bugs '
        f'within --max-attempts={args.max_attempts}; last accepted yield was {last_yield}'
    )


def generate(args: argparse.Namespace) -> None:
    """Generate a corpus by the legacy competition workflow:
    1. candidate selection
    2. initial injection to find all viable bugs
    3. validation of initial injection
    4. reinjection (Loop 2/3 until desired minimum yield is hit) and 
       limit 1 bug per line of code
    5. packaging a private code base with LAVA logging (identifies bug id) and public code which doesn't reveal bug id upon crash.
    Candidate mutation and trigger replay reuse ``inject.inject_bugs()`` and
    ``inject.validate_bugs()`` rather than recreating old exploit orchestration.

    Args:
        args: Command line arguments containing project name, output directory, batch size, seed, and other options.
    Raises: 
        ValueError: If the selected bug types are unsupported or if the minimum validated yield cannot be achieved.
    """
    # Keep the old competition.py flow while delegating injection to today's inject.py.
    lp = LavaPaths(argparse.Namespace(project_name=args.project))
    if not inj.check_architecture_compatibility(lp.config['qemu']):
        raise ValueError('Generation requires a host capable of running the target architecture')
    inject_options = argparse.Namespace(bugtypes=args.bugtypes, knobTrigger=0, checkStacktrace=False,
                                 exitCode=args.exit_code, competition=True)
    allowed_bug_types = inj.get_allowed_bugtype_num(inject_options)
    validate_competition_bugtypes(allowed_bug_types)
    if lp.config.get('force_div_zero'):
        raise ValueError('Competition generation requires real payloads, not debug traps')
    competition_output_directory = Path(args.output_dir).resolve()
    competition_output_directory.mkdir(parents=True, exist_ok=False)
    temporary_working_dir = competition_output_directory / '.work'
    temporary_working_dir.mkdir()
    public_competition_output = competition_output_directory / 'public'
    private_competition_output = competition_output_directory / 'private'
    public_competition_output.mkdir()
    private_competition_output.mkdir()
    complete_seeds_directory = competition_output_directory / 'inputs'
    # Copy inputs from target_configs to the competition output directory
    input_files = copy_seed_corpus(Path(lp.config_dir) / 'inputs', complete_seeds_directory)
    # Start a manifest for this comeptition injection run
    manifest = {
        'format': FORMAT,
        'complete': False,
        'project': lp.name,
        'command': lp.config['command'],
        'architecture': lp.config['qemu'],
        'library_path': lp.config.get('library_path', ''),
        'timeout': lp.config.get('timeout', 5),
        'expected_exit_code': args.exit_code,
        'seed': args.seed,
        'batch_size': args.batch_size,
        'attempts': [],
        'minimum_validated': args.min_validated,
        'seeds': [str(path.relative_to(competition_output_directory)) for path in input_files],
        'bugs': [],
        'hashes': {},
        'build_env': {k: lp.config['inject'].get(k) for k in
                      ('CC', 'CXX', 'CFLAGS', 'CXXFLAGS', 'LDFLAGS')},
        'target_tar_sha256': digest(lp.config['tarfile']),
        'config_sha256': hashlib.sha256(
            json.dumps(lp.config, sort_keys=True, default=str).encode()
        ).hexdigest(),
        'lava_revision': subprocess.check_output(
            ['git', 'rev-parse', 'HEAD'], text=True,
        ).strip(),
    }
    write_json(competition_output_directory / 'manifest.json', manifest)
    try:
        # Step 1. Select candidates
        with LavaDatabase(lp.config) as db:
            in_scope_bugs_query = (
                db.scoped_bugs()
                .join(DuaBytes, Bug.trigger == DuaBytes.id)
                .join(Dua, DuaBytes.dua == Dua.id)
                .filter(Dua.fake_dua.is_(False), Bug.type.in_(allowed_bug_types))
                .order_by(Bug.id)
            )
            if args.bug_ids is not None:
                explicitly_selected_bugs = args.bug_ids
                in_scope_bugs_query = in_scope_bugs_query.filter(Bug.id.in_(explicitly_selected_bugs))
                found = in_scope_bugs_query.all()
                if {bug.id for bug in found} != set(explicitly_selected_bugs):
                    raise ValueError('Explicit IDs include unavailable, fake or unsupported bugs')
                selected_bugs_to_inject = explicitly_selected_bugs.copy()
            else:
                selected_bugs_to_inject = sample_candidate_bugs(
                    in_scope_bugs_query.yield_per(500), args.batch_size, args.seed,
                )
            manifest['requested_ids'] = selected_bugs_to_inject.copy()
            if not selected_bugs_to_inject:
                raise RuntimeError('No eligible candidate bugs available')

            # Step 2-4. Validate the selected bugs by injecting now
            # save in-progress results to .work to avoid cluttering output file
            inj.validate_bug_targets(db, selected_bugs_to_inject)
            lp.bugs_top_dir = str(temporary_working_dir / 'injection')
            Path(lp.bugs_top_dir).mkdir(parents=True, exist_ok=True)
            inj.get_bugs_parent(lp)
            # If you finish here, you have a complete final build with minimum yield
            # Note that 'selected_bugs_to_inject' is silently updated
            validated = validate_and_reinject(
                args, lp, db, inject_options, selected_bugs_to_inject, competition_output_directory, temporary_working_dir, complete_seeds_directory,
                manifest, in_scope_bugs_query,
            )

        # Step 5: Packaging
        source_root = lp.tar_source_root
        private_src = private_competition_output / 'src'
        private_src.mkdir()
        # unpack the final updated source code tarball into the 
        # private competition output directory
        with tarfile.open(validated.source_tar) as archive:
            try:
                archive.extractall(private_src, filter='data')
            except TypeError:
                archive.extractall(private_src)
        private_source = private_src / source_root
        public_src = public_competition_output / 'src'
        shutil.copytree(private_source, public_src / source_root)

        # strip_tree removes all LAVA_LOGGING and DUA_LOGGING instrumentation
        # from the public source tree
        strip_tree(public_src / source_root)
        # Copy the original seed corpus into both public and private competition directories
        shutil.copytree(complete_seeds_directory, public_competition_output / 'inputs')
        shutil.copytree(complete_seeds_directory, private_competition_output / 'inputs')

        # Copy the validated answers into both public and private competition directories
        crashes = competition_output_directory / 'crashes'
        crashes.mkdir()
        private_crashes = private_competition_output / 'crashes'
        private_crashes.mkdir()
        for bug in manifest['bugs']:
            # To make it easier to identify the bug, the crashing input file name is the
            # bug ID. This is also the name used in the answer key.
            source_answer = validated.answers_dir / f"{bug['id']}.input"
            answer = crashes / str(bug['id'])
            shutil.copy2(source_answer, answer)
            shutil.copy2(answer, private_crashes / answer.name)
            bug['answer'] = f'crashes/{bug["id"]}'
            bug['answer_sha256'] = digest(answer)

        # Rebuild the final stripped/public and logging/private variants 
        # before replaying packaged artifacts.
        write_build_recipe(private_competition_output, lp, 'private', source_root, logging=True)
        write_build_recipe(public_competition_output, lp, 'public', source_root, logging=False)
        public_install = build_from_recipe(public_competition_output / 'build-config.json', 'public')
        private_install = build_from_recipe(private_competition_output / 'build-config.json', 'private')
        manifest['source'] = f'private/src/{source_root}'
        manifest['variants'] = {
            'public': {'install': str(public_install.relative_to(competition_output_directory))},
            'private': {'install': str(private_install.relative_to(competition_output_directory))},
        }
        write_root_build_script(competition_output_directory)

        # For each original seed, verify that it still runs cleanly in both the public and private builds.
        for seed in input_files:
            clean_result = verify_clean_input(
                manifest['command'], public_install, private_install, seed,
                args.exit_code, manifest['timeout'], manifest['library_path'],
            )
            if not clean_result['accepted']:
                raise RuntimeError(f'Original seed failed final clean replay: {seed}')
        manifest['clean_seed_replay'] = [
            {
                'input': str(seed.relative_to(competition_output_directory)), 
                'sha256': digest(seed), 
                'accepted': True
            }
            for seed in input_files
        ]
        # Now that you packed everything, check the bugs again!
        for bug in manifest['bugs']:
            answer = crashes / str(bug['id'])
            result: dict = verify_pair(
                manifest['command'], public_install, private_install, answer,
                bug['id'], manifest['timeout'], manifest['library_path'],
            )
            if not result['accepted']:
                raise RuntimeError(
                    f"Final paired replay failed for bug {bug['id']}: "
                    f"public_crashed={result['public']['crashed']}, "
                    f"private_crashed={result['internal']['crashed']}, "
                    f"observed_ids={result['observed_ids']}"
                )
            bug['final_replay'] = {
                'accepted': True,
                'input_sha256': result['input_sha256'],
                'observed_ids': result['observed_ids'],
            }
        # Tells bug id, what input, bug type, etc. on an answer sheet
        write_answer_key(private_competition_output / 'answer-key.json', lp.name, manifest['bugs'])
        # Give info to properly rebuild the public challenge without revealing bug IDs or answers
        write_json(public_competition_output / 'challenge.json', {
            key: manifest[key] for key in (
                'format', 'project', 'command', 'architecture', 'library_path',
                'timeout', 'expected_exit_code',
            )
        })
        manifest['hashes'] = {
            str(path.relative_to(competition_output_directory)): digest(path)
            for folder in (public_competition_output, private_competition_output, complete_seeds_directory, crashes)
            for path in sorted(folder.rglob('*'))
            if path.is_file() and path.name not in {'manifest.json', 'challenge.json'}
        }
        # Capture LAVALOG-derived coordinates on each final variant before archiving.
        # These remain private; the public challenge contains no bug identity maps.
        from ..magmalyze.coverage_distance.artifacts import collect_competition_metadata
        manifest['coverage_distance'] = collect_competition_metadata(competition_output_directory, manifest)
        manifest['complete'] = True
        public_archive = competition_output_directory / f'{lp.name}-public.tar.gz'
        private_archive = competition_output_directory / f'{lp.name}-private.tar.gz'
        manifest['public_archive'] = public_archive.name
        manifest['private_archive'] = private_archive.name
        # Keep the full answer manifest private; public files contain no bug IDs.
        write_json(private_competition_output / 'manifest.json', manifest)
        write_json(competition_output_directory / 'manifest.json', manifest)
        archive_tree(public_competition_output, public_archive, 'public')
        archive_tree(private_competition_output, private_archive, 'private')
        shutil.rmtree(temporary_working_dir)
        print(f'Competition ready: {competition_output_directory} ({len(validated.bug_ids)} validated bugs)')
    except Exception as error:
        manifest['error'] = str(error)
        manifest['complete'] = False
        write_json(competition_output_directory / 'manifest.json', manifest)
        if private_competition_output.exists():
            write_json(private_competition_output / 'manifest.json', manifest)
        raise


def parse_bug_ids(value: str) -> list[int]:
    """
    Parse an explicit JSON array of integer bug IDs for argparse.
    This is used to validate the --bug-ids argument and ensure 
    it is a non-empty list of positive integers without duplicates.

    Args:
        value (str): The input string representing a JSON array of bug IDs.
    Returns:
        list[int]: A list of unique positive integer bug IDs.
    Raises:
        argparse.ArgumentTypeError: If the input is not a valid JSON array of positive integers.
    """
    try:
        bug_ids = json.loads(value)
    except json.JSONDecodeError as error:
        raise argparse.ArgumentTypeError('--bug-ids must be a JSON array of integers') from error
    if not isinstance(bug_ids, list) or not bug_ids or any(
        type(bug_id) is not int or bug_id < 1 for bug_id in bug_ids
    ):
        raise argparse.ArgumentTypeError('--bug-ids must be a non-empty JSON array of positive integers')
    if len(set(bug_ids)) != len(bug_ids):
        raise argparse.ArgumentTypeError('--bug-ids cannot contain duplicate IDs')
    return bug_ids


def main(argv: list[str] | None = None) -> None:
    """
    CLI entry point for offline Rode0day corpus generation.
    """
    parser = argparse.ArgumentParser(
        prog="lava-competition",
        description="Generate and package an offline Rode0day-style corpus "
                    "from an already tainted/mined LAVA project.",
    )
    parser.add_argument("-p", "--project", required=True,
                        help="The specific LAVA project name, from which target_configs is parsed from")
    parser.add_argument("--output-dir",
                        help="New output directory (default: ~/rode0day/<date>/<project>)")
    parser.add_argument("--batch-size", type=int,
                        help="Optional maximum candidates per validation round (default: all eligible bugs)")
    parser.add_argument("--min-validated", "-n", type=int, default=1,
                        help="Required validated bugs after final reinjection")
    parser.add_argument(
        "--bugtypes",
        default="ptr_add,rel_write,ret_buffer",
        help="Comma-separated bug types; crashable chaff types are opt-in",
    )
    parser.add_argument("--bug-ids", type=parse_bug_ids,
                        help="Explicit JSON array of candidate IDs")
    parser.add_argument("--seed", type=int, default=1,
                        help="Deterministic candidate selection seed. The Bug's magic value was created from another seed.")
    parser.add_argument("--max-attempts", type=int, default=3,
                        help="Maximum injection, validation and refill rounds")
    parser.add_argument("--exit-code", type=int, default=0,
                        help="Expected clean-seed exit status")
    args = parser.parse_args(argv)
    if args.batch_size is not None and args.batch_size < 1:
        parser.error("--batch-size must be positive")
    if args.min_validated < 1:
        parser.error("--min-validated must be positive")
    if args.max_attempts < 1:
        parser.error("--max-attempts must be positive")
    if args.bug_ids is not None and args.min_validated > len(args.bug_ids):
        parser.error("--min-validated exceeds the number of requested bug IDs")
    if args.batch_size is not None and args.bug_ids is None:
        if args.min_validated > args.batch_size * args.max_attempts:
            parser.error('--min-validated exceeds the maximum candidates across all rounds')
    if args.seed < 1:
        parser.error("--seed must be positive")
    if args.output_dir is None:
        args.output_dir = str(default_output_dir(args.project))
    output = Path(args.output_dir).expanduser().resolve()
    if output.exists():
        parser.error(f'Output directory already exists: {output}')
    args.output_dir = str(output)
    generate(args)


if __name__ == '__main__':
    main()
