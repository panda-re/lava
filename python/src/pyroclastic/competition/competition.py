"""Build offline Rode0day-style challenge artifacts.

This module is the modern replacement for the corpus-production role of the
legacy ``competition.py``: select mined bugs, reinject/validate candidates,
retain one candidate per source attack line, and package public/private files.
Crash attribution intentionally lives in ``test_crash.py``.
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
from typing import Any, Iterable
# LAVA
from ..utils.funcs import configure_project, make_and_install
from ..inject.verify_build import extract_tarball, rebuild
from ..inject import inject as inj
from ..inject.dataflow import genFnTraceHelper
from ..utils.database_types import LavaDatabase, Bug, Dua, DuaBytes, BugKind
from ..utils.vars import LavaPaths

FORMAT = 'lava-competition-1'

@dataclass
class ValidatedBuild:
    """Artifacts from the final stable injection attempt."""
    bug_ids: list[int]
    source_tar: Path
    internal_install: Path
    seed_dir: Path
    answers_dir: Path


def write_json(path: str | Path, value: Any) -> None:
    """Atomically write a JSON artifact so interrupted runs leave no partial file."""
    path = Path(path)
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.replace(path)


def digest(path: str | Path) -> str:
    """Return the SHA-256 digest of a file."""
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def select_candidates(
    bugs: Iterable[Any],
    count: int,
    seed: int,
    max_per_line: int = 1,
) -> list[int]:
    """Reservoir-sample candidates without SQL ``random()``.

    Legacy competition selection had yield weights and SQL-randomized queries.
    This deterministic replacement preserves one candidate per normalized source
    line by default, matching the old line/collision policy at a shared Python
    boundary.
    """
    if count < 1:
        raise ValueError('Candidate count must be positive')
    rng = random.Random(seed)
    reservoir, seen = [], {}
    eligible = 0
    for bug in bugs:
        loc = bug.atp_relationship.loc
        key = (posixpath.normpath(loc.filename), loc.begin.line)
        if seen.get(key, 0) >= max_per_line:
            continue
        seen[key] = seen.get(key, 0) + 1
        eligible += 1
        if len(reservoir) < count:
            reservoir.append(bug.id)
        else:
            slot = rng.randrange(eligible)
            if slot < count:
                reservoir[slot] = bug.id
    rng.shuffle(reservoir)
    return reservoir


def select_refill_candidates(
    bugs: Iterable[Any],
    count: int,
    seed: int,
    attempted_ids: set[int],
    occupied_lines: set[tuple[str, int]],
) -> list[int]:
    """Choose fresh candidates without revisiting tried bugs or accepted ATP lines."""
    remaining = (
        bug for bug in bugs
        if bug.id not in attempted_ids
        and (posixpath.normpath(bug.atp_relationship.loc.filename),
             bug.atp_relationship.loc.begin.line) not in occupied_lines
    )
    return select_candidates(remaining, count, seed, max_per_line=50)


def build_variant(
    lp: Any,
    source_tar: str | Path,
    dest: str | Path,
    logging: bool,
) -> Path:
    """Rebuild an extracted injected source as public or private/logging variant."""
    dest.mkdir(parents=True)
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
    rv, _ = make_and_install(local, main_directory=str(src), environment='inject', capture_build=True)
    if rv:
        raise RuntimeError(f'Build failed: {dest}')
    return src / 'lava-install'


def rebuild_tarball(
    lp: Any,
    source_tar: str | Path,
    dest: str | Path,
) -> Path:
    """Rebuild a competition source tarball independently, like ``lava-verify``.

    This reuses the install/rebuild primitive in ``inject/verify_build.py``.
    It does not require the LAVA database or original bug checkout.
    """
    destination = Path(dest)
    destination.mkdir(parents=True, exist_ok=False)
    extract_tarball(Path(source_tar), destination)
    src = destination / lp.tar_source_root
    if not rebuild(lp, src):
        raise RuntimeError(f'Rebuild failed: {destination}')
    return src / 'lava-install'


def default_output_dir(project: str, today: date | None = None) -> Path:
    """Return the default Rode0day-style location for a project's challenge."""
    project_name = Path(project).name
    if project_name in {'', '.', '..'}:
        raise ValueError('Project must be a project name, not a path traversal')
    challenge_date = (today or date.today()).isoformat()
    return Path.home() / 'rode0day' / challenge_date / project_name


def build_validation_variant(
    lp: Any,
    source_tar: str | Path,
    destination: Path,
) -> Path:
    """Build the logging-enabled binary used to validate injected triggers."""
    return build_variant(lp, source_tar, destination, logging=True)


def build_public_variant(lp: Any, source_tar: str | Path, destination: Path) -> Path:
    """Build the non-logging binary shipped with the public challenge."""
    return build_variant(lp, source_tar, destination, logging=False)


def write_answer_key(path: str | Path, project: str, bugs: list[dict[str, Any]]) -> None:
    """Write the private, machine-readable answer key from validated bug entries."""
    entries = []
    for bug in bugs:
        if not bug['validated']:
            continue
        entries.append({
            'id': bug['id'],
            'key': bug['key'],
            'type': bug['type'],
            'atp': bug['atp'],
            'answer': f"answers/{Path(bug['answer']).name}",
            'answer_sha256': bug['answer_sha256'],
        })
    write_json(path, {
        'format': 'lava-competition-answer-key-1',
        'project': project,
        'bugs': entries,
    })


def validate_and_reinject(
    args: argparse.Namespace,
    lp: Any,
    db: LavaDatabase,
    options: argparse.Namespace,
    selected: list[int],
    output: Path,
    private: Path,
    manifest: dict[str, Any],
    candidate_query: Any,
) -> ValidatedBuild:
    """Validate candidate batches, refill short yields, then stabilize the subset."""
    attempted_ids = set(selected)
    last_yield = 0
    for attempt in range(args.max_attempts):
        genFnTraceHelper(db, selected, str(lp.project_dir / 'fninstr'), str(lp.project_dir / 'getfns.json'))
        build, _, solutions = inj.inject_bugs(
            selected, db, lp, lp.config, options,
            dataflow=lp.config.get('dataflow', False),
            competition=True,
            lavatoolseed=args.seed,
        )
        attempt_dir = private / f'attempt-{attempt + 1}'
        attempt_dir.mkdir()
        source_tar = attempt_dir / 'source.tar.gz'
        subprocess.run(
            ['git', 'archive', '--format=tar.gz', f'--prefix={lp.tar_source_root}/',
             '-o', str(source_tar), f'build{build.id}'],
            cwd=lp.bugs_build,
            check=True,
        )
        manifest['source'] = str(source_tar.relative_to(output))
        manifest['build'] = build.id
        manifest['solutions'] = {str(k): [v.hex() for v in values] for k, values in solutions.items()}
        internal_install = build_validation_variant(lp, source_tar, attempt_dir / 'internal')
        manifest['variants'] = {
            'internal': {'install': str(internal_install.relative_to(output))}
        }

        seed_dir = attempt_dir / 'seeds'
        seed_dir.mkdir()
        manifest['seeds'] = []
        seeds = sorted((lp.config_dir / 'inputs').rglob('*'))
        for index, seed in enumerate(p for p in seeds if p.is_file()):
            target = seed_dir / f'{index:05d}{seed.suffix}'
            shutil.copy2(seed, target)
            manifest['seeds'].append(str(target.relative_to(output)))
        if not manifest['seeds']:
            raise ValueError('No public fuzzing seeds available')

        validation = {}
        validation_paths = copy.copy(lp)
        validation_paths.bugs_install = str(internal_install)
        inj.validate_bugs(
            selected, db, validation_paths, lp.config, [], build, options,
            competition=True,
            bug_solutions=solutions,
            bug_results=validation,
            require_validated=False,
        )
        answers = attempt_dir / 'answers'
        answers.mkdir()
        manifest['bugs'] = []
        for bug in inj.validate_bug_targets(db, selected):
            result = validation[bug.id]
            if not result['validated']:
                continue
            generated = inj.get_build_dir(lp, build) / result['input']
            answer = answers / f'{bug.id}.input'
            shutil.copy2(generated, answer)
            entry = inj.bug_manifest_entry(bug, result)
            entry.update(
                answer=str((Path('private') / 'answers' / answer.name)),
                answer_sha256=digest(answer),
            )
            manifest['bugs'].append(entry)

        validated_ids = [entry['id'] for entry in manifest['bugs']]
        accepted_bugs = [bug for bug in inj.get_bugs(db, selected) if bug.id in validated_ids]
        accepted = select_candidates(accepted_bugs, max(1, len(accepted_bugs)), args.seed)
        last_yield = len(accepted)
        manifest['attempts'].append({
            'build': build.id,
            'selected': selected.copy(),
            'validated': validated_ids,
            'accepted': accepted,
            'rejected': sorted(set(selected) - set(validated_ids)),
            'excluded_atp_collision': sorted(set(validated_ids) - set(accepted)),
        })
        write_json(private / 'manifest.json', manifest)
        if len(accepted) < args.min_validated:
            attempted_ids.update(selected)
            occupied_lines = {
                (posixpath.normpath(bug.atp_relationship.loc.filename),
                 bug.atp_relationship.loc.begin.line)
                for bug in accepted_bugs if bug.id in accepted
            }
            refill_query = candidate_query
            if attempted_ids:
                refill_query = refill_query.filter(~Bug.id.in_(attempted_ids))
            additions = select_refill_candidates(
                refill_query.yield_per(500),
                args.candidate_count,
                args.seed + attempt + 1,
                attempted_ids,
                occupied_lines,
            )
            if not additions:
                raise RuntimeError(
                    f'Validated yield {len(accepted)} is below the required '
                    f'{args.min_validated}; no unused candidates remain'
                )
            selected = accepted + additions
            continue
        if set(accepted) == set(selected):
            build.compile = True
            db.session.commit()
            return ValidatedBuild(
                bug_ids=selected,
                source_tar=source_tar,
                internal_install=internal_install,
                seed_dir=seed_dir,
                answers_dir=answers,
            )
        attempted_ids.update(selected)
        selected = accepted

    raise RuntimeError(
        f'Could not reach a stable yield of {args.min_validated} validated bugs '
        f'within --max-attempts={args.max_attempts}; last accepted yield was {last_yield}'
    )


def generate(args: argparse.Namespace) -> None:
    """Generate a corpus by the legacy competition workflow:
    candidate selection -> injection -> validation -> reinjection -> packaging.

    Candidate mutation and trigger replay reuse ``inject.inject_bugs()`` and
    ``inject.validate_bugs()`` rather than recreating old exploit orchestration.
    """
    lp = LavaPaths(argparse.Namespace(project_name=args.project))
    if not inj.check_architecture_compatibility(lp.config['qemu']):
        raise ValueError('Generation requires a host capable of running the target architecture')
    if lp.config.get('force_div_zero'):
        raise ValueError('Competition generation requires real payloads, not debug traps')
    options = argparse.Namespace(bugtypes=args.bugtypes, knobTrigger=0, checkStacktrace=False,
                                 exitCode=args.exit_code, competition=True)
    allowed = inj.get_allowed_bugtype_num(options)
    supported = {BugKind.BUG_PTR_ADD, BugKind.BUG_REL_WRITE, BugKind.BUG_RET_BUFFER}
    if not allowed or not set(allowed) <= supported:
        raise ValueError('Crash grading currently supports ptr_add, rel_write and ret_buffer')
    output = Path(args.output_dir).resolve()
    output.mkdir(parents=True, exist_ok=False)
    private = output / 'private'
    private.mkdir()
    manifest = {'format': FORMAT, 'complete': False, 'project': lp.name,
                'command': lp.config['command'], 'architecture': lp.config['qemu'],
                'library_path': lp.config.get('library_path', ''), 'timeout': lp.config.get('timeout', 5),
                'expected_exit_code': args.exit_code, 'seed': args.seed, 'attempts': [],
                'minimum_validated': args.min_validated, 'bugs': [], 'hashes': {},
                'build_env': {k: lp.config['inject'].get(k) for k in
                              ('CC', 'CXX', 'CFLAGS', 'CXXFLAGS', 'LDFLAGS')},
                'target_tar_sha256': digest(lp.config['tarfile']),
                'config_sha256': hashlib.sha256(json.dumps(lp.config, sort_keys=True, default=str).encode()).hexdigest(),
                'lava_revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()}
    write_json(private / 'manifest.json', manifest)
    try:
        with LavaDatabase(lp.config) as db:
            query = db.scoped_bugs().join(DuaBytes, Bug.trigger == DuaBytes.id).join(Dua, DuaBytes.dua == Dua.id).filter(
                Dua.fake_dua.is_(False), Bug.type.in_(allowed)).order_by(Bug.id)
            if args.bug_ids is not None:
                explicit = args.bug_ids
                query = query.filter(Bug.id.in_(explicit))
                found = query.all()
                if {b.id for b in found} != set(explicit):
                    raise ValueError('Explicit IDs include unavailable, fake or unsupported bugs')
                selected = [bug_id for bug_id in explicit]
            else:
                selected = select_candidates(query.yield_per(500), args.candidate_count, args.seed, max_per_line=50)
            manifest['requested_ids'] = selected.copy()
            if not selected:
                raise RuntimeError('No eligible candidate bugs available')
            inj.validate_bug_targets(db, selected)
            lp.bugs_top_dir = str(private / 'work')
            lp.set_bugs_parent(str(private / 'work' / 'injection'))
            validated = validate_and_reinject(
                args, lp, db, options, selected, output, private, manifest, query
            )
        selected = validated.bug_ids
        seed_dir = validated.seed_dir
        answers = validated.answers_dir
        public_install = build_public_variant(
            lp, validated.source_tar, validated.source_tar.parent / 'public'
        )
        manifest['variants'] = {
            'public': {'install': str(public_install.relative_to(output))},
            'internal': {'install': str(validated.internal_install.relative_to(output))},
        }
        # Explicit public/private allowlists. Never copy private answers or
        # logging variants into the public challenge tree.
        public = output / 'public'
        public.mkdir()
        shutil.copytree(output / manifest['variants']['public']['install'], public / 'lava-install', symlinks=False)
        shutil.copytree(seed_dir, public / 'seeds')
        manifest['variants']['public']['install'] = 'public/lava-install'
        public_src = public / 'src'
        public_src.mkdir()
        with tarfile.open(output / manifest['source']) as archive:
            try:
                archive.extractall(public_src, filter='data')
            except TypeError:
                archive.extractall(public_src)
        public_src = public_src / lp.tar_source_root
        from .replace_macros import strip_tree
        strip_tree(public_src)
        write_json(public / 'challenge.json', {k: manifest[k] for k in
                   ('format', 'project', 'command', 'architecture', 'library_path',
                    'timeout', 'expected_exit_code')})

        private_internal = private / 'lava-install-internal'
        shutil.copytree(output / manifest['variants']['internal']['install'],
                        private_internal, symlinks=False)
        manifest['variants']['internal']['install'] = 'private/lava-install-internal'
        shutil.copytree(answers, private / 'answers', dirs_exist_ok=True)
        write_answer_key(private / 'answer-key.json', lp.name, manifest['bugs'])
        shutil.copy2(output / manifest['source'], private / 'source.tar.gz')
        private_src = private / 'src'
        private_src.mkdir()
        with tarfile.open(output / manifest['source']) as archive:
            try:
                archive.extractall(private_src, filter='data')
            except TypeError:
                archive.extractall(private_src)

        write_json(public / 'challenge.json', {k: manifest[k] for k in
                   ('format', 'project', 'command', 'architecture', 'library_path',
                    'timeout', 'expected_exit_code')})
        manifest['hashes'] = {str(p.relative_to(output)): digest(p)
            for folder in (public, private_internal, private_src, private / 'answers', answers, seed_dir)
            for p in sorted(folder.rglob('*')) if p.is_file()}
        manifest['hashes']['private/source.tar.gz'] = digest(private / 'source.tar.gz')
        manifest['hashes']['private/answer-key.json'] = digest(private / 'answer-key.json')
        manifest['complete'] = True
        public_archive = output / f'{lp.name}-public.tar.gz'
        private_archive = output / f'{lp.name}-private.tar.gz'
        manifest['public_archive'] = public_archive.name
        manifest['private_archive'] = private_archive.name
        # Reuse the private manifest as the release metadata/answer-key contract.
        write_json(private / 'manifest.json', manifest)
        with tarfile.open(public_archive, 'w:gz') as archive:
            archive.add(public, arcname='public')
        with tarfile.open(private_archive, 'w:gz') as archive:
            archive.add(private, arcname='private')
        print(f'Competition ready: {output} ({len(selected)} validated bugs)')
    except BaseException as error:
        manifest['error'] = str(error)
        manifest['complete'] = False
        write_json(private / 'manifest.json', manifest)
        raise


def parse_bug_ids(value: str) -> list[int]:
    """Parse an explicit JSON array of integer bug IDs for argparse."""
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
    """CLI entry point for offline Rode0day corpus generation."""
    parser = argparse.ArgumentParser(
        prog="lava-competition",
        description="Generate and package an offline Rode0day-style corpus "
                    "from an already tainted/mined LAVA project.",
    )
    parser.add_argument('-p', '--project', required=True,
                        help='Mined LAVA project name')
    parser.add_argument('--output-dir',
                        help='New output directory (default: ~/rode0day/<date>/<project>)')
    parser.add_argument('--candidate-count', '-m', type=int, default=200,
                        help='Maximum fresh candidates to sample per validation round')
    parser.add_argument('--min-validated', '-n', type=int, default=1,
                        help='Required validated bugs after final reinjection')
    parser.add_argument('--bugtypes', default='ptr_add,rel_write',
                        help='Comma-separated supported crash bug types')
    parser.add_argument('--bug-ids', type=parse_bug_ids,
                        help='Explicit JSON array of candidate IDs')
    parser.add_argument('--seed', type=int, default=1,
                        help='Deterministic candidate and lavaTool seed')
    parser.add_argument('--max-attempts', type=int, default=3,
                        help='Maximum injection, validation and refill rounds')
    parser.add_argument('--exit-code', type=int, default=0,
                        help='Expected clean-seed exit status')
    args = parser.parse_args(argv)
    if Path(args.project).name in {'', '.', '..'}:
        parser.error('--project must be a project name')
    if args.candidate_count < 1:
        parser.error('--candidate-count must be positive')
    if args.min_validated < 1:
        parser.error('--min-validated must be positive')
    if args.max_attempts < 1:
        parser.error('--max-attempts must be positive')
    max_candidates = (
        len(args.bug_ids) if args.bug_ids is not None
        else args.candidate_count * args.max_attempts
    )
    if args.min_validated > max_candidates:
        parser.error('--min-validated exceeds the number of requested candidates')
    if args.seed < 1:
        parser.error('--seed must be positive')
    if args.output_dir is None:
        args.output_dir = str(default_output_dir(args.project))
    output = Path(args.output_dir).expanduser().resolve()
    if output.exists():
        parser.error(f'Output directory already exists: {output}')
    args.output_dir = str(output)
    generate(args)


if __name__ == '__main__':
    main()
