"""Rank generated inputs against frozen original seeds using regions or CFG blocks.

LLVM region novelty remains the default. Block mode supports configurable depth
and cost heuristics before tainting. Neither mode builds targets or promotes seeds.
Run ``python -m pyroclastic.magmalyze.coverage_distance.input_ranking --help``.
"""
from __future__ import annotations

import argparse
from collections.abc import Iterable
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile

from .analysis_common import RunSpec, check_output_path, execute, identity, input_files, sha256, write_json
from .artifacts import load_competition_manifest, competition_seed_inputs
from .cache import AnalysisCache, execution_identity, fingerprint


@dataclass
class Coverage:
    regions: set[tuple] = field(default_factory=set)
    lines: set[tuple] = field(default_factory=set)
    functions: set[tuple] = field(default_factory=set)
    branches: set[tuple] = field(default_factory=set)

    def update(self, other: 'Coverage') -> None:
        for name in ('regions', 'lines', 'functions', 'branches'):
            getattr(self, name).update(getattr(other, name))

    def delta(self, baseline: 'Coverage') -> dict:
        return {f'new_{name}': sorted(getattr(self, name) - getattr(baseline, name))
                for name in ('regions', 'lines', 'functions', 'branches')}

    def counts(self) -> dict:
        return {name: len(getattr(self, name)) for name in ('regions', 'lines', 'functions', 'branches')}


def parse_coverage(export: dict, source_root: str | Path) -> Coverage:
    """Read LLVM export v2 regions, segments, and branch outcomes within source_root."""
    if export.get('type') != 'llvm.coverage.json.export' or not str(export.get('version', '')).startswith('2.'):
        raise ValueError('Unsupported llvm-cov export schema (expected version 2)')
    root = Path(source_root).resolve()
    result = Coverage()

    def filename(name):
        path = Path(name)
        path = (root / path).resolve() if not path.is_absolute() else path.resolve()
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            return None

    for data in export['data']:
        for function in data.get('functions', []):
            files = function['filenames']
            for region in function.get('regions', []):
                # start/end line/column, count, file id, expanded file id, kind.
                if len(region) < 8:
                    raise ValueError('Malformed LLVM coverage region')
                name = filename(files[region[5]])
                if name is not None and region[4] > 0 and region[7] == 0:
                    result.regions.add((name, function['name'], *region[:4]))
                    result.functions.add((name, function['name']))
        for file in data.get('files', []):
            name = filename(file['filename'])
            if name is None:
                continue
            segments = file.get('segments', [])
            # Segments describe intervals; gap and uncounted intervals aren't code.
            for current, following in zip(segments, segments[1:]):
                if len(current) < 6:
                    raise ValueError('Malformed LLVM coverage segment')
                if current[2] <= 0 or not current[3] or current[5]:
                    continue
                last = following[0] - (following[1] == 1)
                result.lines.update((name, line) for line in range(current[0], last + 1))
            for branch in file.get('branches', []):
                if len(branch) < 6:
                    raise ValueError('Malformed LLVM coverage branch')
                for outcome, count in enumerate(branch[4:6]):
                    if count > 0:
                        result.branches.add((name, *branch[:4], outcome))
    return result


class LLVMCollector:
    """Collect isolated per-input LLVM profiles for one unchanged coverage build.

    Args:
        binary: Coverage-instrumented executable path.
        source_root: Source tree used to normalize and restrict measured regions.
        run: Argv, environment, exit policy and timeout shared by all inputs.
        llvm_cov: Matching llvm-cov executable.
        llvm_profdata: Matching llvm-profdata executable.
        objects: Additional instrumented application libraries to export.
        cache_directory: Optional persistent per-input coverage cache.
    """
    def __init__(self, binary: str | Path, source_root: str | Path, run: RunSpec,
                 *, llvm_cov='llvm-cov', llvm_profdata='llvm-profdata', objects=(),
                 cache_directory: str | Path | None = None):
        self.binary = Path(binary).resolve()
        self.source_root = Path(source_root).resolve()
        self.run = run
        self.llvm_cov = str(llvm_cov)
        self.llvm_profdata = str(llvm_profdata)
        self.objects = [str(Path(p).resolve()) for p in objects]
        if Path(run.argv[0]).resolve() != self.binary:
            raise ValueError('argv[0] must be the analyzed coverage binary (use an absolute path)')
        self.cache = {}
        self.persistent_cache = AnalysisCache(cache_directory)
        self._artifact_paths = [self.binary, *map(Path, self.objects)]
        self._artifact_stats = self._stats()
        self._build_identity = {'binary': identity(self.binary), 'objects': [identity(p) for p in self.objects]}
        self._tool_identity = None

    def _stats(self) -> list[tuple]:
        return [(path.stat().st_size, path.stat().st_mtime_ns, path.stat().st_ctime_ns)
                for path in self._artifact_paths]

    def _persistent_parameters(self, item: dict) -> dict:
        if self._tool_identity is None:
            self._tool_identity = {}
            for tool in (self.llvm_cov, self.llvm_profdata):
                executable = shutil.which(tool)
                if executable is None:
                    raise ValueError(f'Coverage tool not found: {tool}')
                self._tool_identity[tool] = identity(executable)
        return {'build': self._build_identity, 'tools': self._tool_identity,
                'source_root': str(self.source_root), 'execution': execution_identity(self.run),
                'input': item, 'reader_sha256': sha256(Path(__file__))}

    def metadata(self) -> dict:
        """Return build/tool/run identities used by the collected profiles."""
        names = {region[0] for coverage, _ in self.cache.values() if coverage is not None
                 for region in coverage.regions}
        return {'binary': identity(self.binary), 'objects': [identity(p) for p in self.objects],
                'source_root': str(self.source_root), 'run': self.run.metadata(),
                'cache': self.persistent_cache.metadata(),
                'sources': [identity(self.source_root / name) for name in sorted(names)
                            if (self.source_root / name).is_file()],
                'tools': {
                    self.llvm_cov: subprocess.check_output(
                        [self.llvm_cov, '--version'], text=True, timeout=self.run.timeout).strip(),
                    self.llvm_profdata: subprocess.check_output(
                        [self.llvm_profdata, 'merge', '--version'], text=True,
                        timeout=self.run.timeout).strip()}}

    def collect(self, path: str | Path) -> tuple[Coverage | None, dict]:
        """Execute one input and collect target coverage without touching its bytes.

        Args:
            path: Concrete input file to replay using this collector's run settings.
        Returns:
            Coverage and provenance, or None and an explicit failure diagnostic.
        """
        item = identity(path)
        if self._stats() != self._artifact_stats:
            raise ValueError('Coverage build changed during collection; construct a new collector')
        parameters = self._persistent_parameters(item) if self.persistent_cache.directory else None
        cache_key = fingerprint(parameters or {'input': item, 'execution': execution_identity(self.run)})
        if cache_key in self.cache:
            coverage, info = self.cache[cache_key]
            return coverage, {**info, 'cache_hit': True}
        if parameters is not None:
            saved = self.persistent_cache.load('llvm-coverage', parameters)
            if saved is not None:
                coverage = Coverage(**{name: {tuple(unit) for unit in units}
                                       for name, units in saved['coverage'].items()})
                info = {**saved['info'], 'cache_hit': True}
                self.cache[cache_key] = coverage, info
                return coverage, info
        info = {'input': item, 'status': 'error'}
        with tempfile.TemporaryDirectory(prefix='lava-coverage-') as directory:
            directory = Path(directory)
            env = {**os.environ, **self.run.env,
                   'LLVM_PROFILE_FILE': str(directory / 'run-%p-%m.profraw')}
            try:
                process = execute(self.run.command(path), cwd=self.run.cwd, env=env,
                                  timeout=self.run.timeout)
                info.update(exit_code=process.returncode,
                            stderr=process.stderr.decode(errors='replace')[-4000:])
                if process.returncode != self.run.expected_exit:
                    raise ValueError(f'Unexpected exit {process.returncode}; expected {self.run.expected_exit}')
                profiles = sorted(directory.glob('*.profraw'))
                if not profiles:
                    raise ValueError('No LLVM raw profiles; compile/link with coverage instrumentation')
                merged = directory / 'run.profdata'
                subprocess.run([self.llvm_profdata, 'merge', '-sparse', *map(str, profiles),
                                '-o', str(merged)], check=True, capture_output=True, timeout=self.run.timeout)
                command = [self.llvm_cov, 'export', str(self.binary), f'-instr-profile={merged}']
                command.extend(f'-object={p}' for p in self.objects)
                exported = subprocess.run(command, check=True, capture_output=True,
                                          timeout=self.run.timeout)
                coverage = parse_coverage(json.loads(exported.stdout), self.source_root)
                if not coverage.regions:
                    raise ValueError('No executed regions under source_root; check source paths and build')
                info.update(status='ok', counts=coverage.counts())
            except subprocess.TimeoutExpired:
                coverage = None
                info.update(status='timeout', error='Execution or coverage tool timed out')
            except (OSError, ValueError, KeyError, IndexError, subprocess.CalledProcessError) as error:
                coverage = None
                info['error'] = str(error)
                if isinstance(error, subprocess.CalledProcessError):
                    info['error'] += ': ' + error.stderr.decode(errors='replace')[-4000:]
        if coverage is not None and parameters is not None:
            self.persistent_cache.store('llvm-coverage', parameters, {
                'coverage': {name: sorted(getattr(coverage, name))
                             for name in ('regions', 'lines', 'functions', 'branches')}, 'info': info})
        info['cache_hit'] = False
        self.cache[cache_key] = coverage, info
        return coverage, info


def rank_generated_inputs(generated_inputs: Iterable[str | Path],
                          original_seed_inputs: Iterable[str | Path],
                          collector: LLVMCollector, *, budget: int | None = None) -> dict:
    """Score candidates independently against one frozen original-seed union.

    Args:
        generated_inputs: Concrete generated files to evaluate, without moving them.
        original_seed_inputs: The original seed suite defining baseline coverage.
        collector: LLVM coverage collector for one fixed instrumented build.
        budget: Optional maximum files in greedy marginal-region selection.
    Returns:
        Per-input novelty, baseline provenance, and an injection-only selection.
    """
    if budget is not None and budget < 0:
        raise ValueError('budget must be nonnegative')
    original_seed_inputs = sorted(map(Path, original_seed_inputs))
    if not original_seed_inputs:
        raise ValueError('At least one original seed is required')
    baseline, records = Coverage(), []
    for path in original_seed_inputs:
        coverage, info = collector.collect(path)
        records.append(info)
        if coverage is None:
            raise ValueError(f'Baseline collection failed for {path}: {info}')
        baseline.update(coverage)
    candidates, coverages = [], {}
    for path in sorted(map(Path, generated_inputs)):
        coverage, info = collector.collect(path)
        row = {**info, 'adds_coverage': None, 'score': None}
        if coverage is not None:
            delta = coverage.delta(baseline)
            row.update(delta, adds_coverage=any(delta.values()), score=len(delta['new_regions']))
            coverages[info['input']['path']] = coverage
        candidates.append(row)
    candidates.sort(key=lambda row: (row['score'] is None, -(row['score'] or 0),
                                      row['input']['sha256'], row['input']['path']))
    selected, union = [], Coverage()
    union.update(baseline)
    remaining = [row for row in candidates if row['status'] == 'ok']
    while remaining and (budget is None or len(selected) < budget):
        best = min(remaining, key=lambda row: (
            -len(coverages[row['input']['path']].regions - union.regions),
            row['input']['sha256'], row['input']['path']))
        gain = len(coverages[best['input']['path']].regions - union.regions)
        if not gain:
            break
        selected.append({'input': best['input'], 'marginal_new_regions': gain})
        union.update(coverages[best['input']['path']])
        remaining.remove(best)
    return {'format': 1, 'metric': 'original-seed-region-novelty',
            'build': collector.metadata(), 'baseline': records, 'baseline_counts': baseline.counts(),
            'candidates': candidates, 'injection_only_selection': selected,
            'selection_budget': budget, 'complete': all(row['status'] == 'ok' for row in candidates),
            'note': 'Novelty is not CFG distance or a prediction of fuzzer discovery time. Inputs were not moved.'}


def score_generated_input(generated_input: str | Path, original_seed_inputs: Iterable[str | Path],
                          collector: LLVMCollector) -> dict:
    """Score one file against the original seed suite.

    Args:
        generated_input: Concrete file to evaluate.
        original_seed_inputs: All original seeds defining the baseline.
        collector: Collector using the same instrumented binary for all inputs.
    Returns:
        A complete provenance report with exactly one candidate entry.
    """
    return rank_generated_inputs([generated_input], original_seed_inputs, collector)


def rank_competition_inputs(competition_manifest_path: str | Path,
                            generated_inputs: Iterable[str | Path],
                            collector: LLVMCollector, *, variant_name: str = 'public',
                            budget: int | None = None) -> dict:
    """Rank generated files against the competition's hash-verified original seeds.

    Args:
        competition_manifest_path: Completed competition root/private manifest.
        generated_inputs: Candidate inputs, kept separate from the original suite.
        collector: Collector for a separate coverage-enabled build of that target.
        variant_name: Seed-package fallback when only one variant is extracted.
        budget: Optional size limit for greedy injection-only selection.
    Returns:
        Novelty scores, selected files, and competition/coverage-build identities.
    """
    competition_manifest, competition_output_directory = load_competition_manifest(competition_manifest_path)
    if collector.run.expected_exit != competition_manifest['expected_exit_code']:
        raise ValueError('Coverage exit policy differs from the competition manifest')
    original_seed_inputs = competition_seed_inputs(competition_manifest, competition_output_directory, variant_name)
    report = rank_generated_inputs(generated_inputs, original_seed_inputs, collector, budget=budget)
    report['competition_manifest'] = identity(competition_manifest_path)
    return report


def main(argv: list[str] | None = None) -> None:
    """Rank generated inputs with LLVM regions or same-binary CFG blocks.

    Args:
        argv: Optional CLI arguments; defaults to process arguments.
    Returns:
        None. Failed collection or unknown weighted distances set a nonzero status.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True)
    parser.add_argument('--source-root', help='Required for LLVM region ranking')
    parser.add_argument('--argv-json', required=True, help='JSON argv array containing {input_file}')
    parser.add_argument('--competition-manifest', help='Optional completed competition; not needed before tainting')
    parser.add_argument('--baseline', help='Original seed directory; required without a competition manifest')
    parser.add_argument('--variant', choices=('public', 'private'), default='public')
    parser.add_argument('--generated', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--cwd', default=os.getcwd())
    parser.add_argument('--timeout', type=float, default=30)
    parser.add_argument('--expected-exit', type=int, default=0)
    parser.add_argument('--metric', choices=('regions', 'blocks'), default='regions')
    parser.add_argument('--weighting', choices=('uniform', 'linear', 'quadratic'), default='uniform')
    parser.add_argument('--cost-model', choices=('none', 'log-size', 'steps', 'runtime'), default='none')
    parser.add_argument('--cache-dir', help='Persistent JSON coverage/CFG/trace cache; opt-in')
    parser.add_argument('--max-steps', type=int, default=100000)
    parser.add_argument('--llvm-cov', default='llvm-cov')
    parser.add_argument('--llvm-profdata', default='llvm-profdata')
    parser.add_argument('--object', action='append', default=[])
    parser.add_argument('--budget', type=int, default=30)
    args = parser.parse_args(argv)
    try:
        competition_manifest = None
        protected_directories = [args.generated]
        if args.competition_manifest:
            competition_manifest, competition_output_directory = load_competition_manifest(args.competition_manifest)
            original_seed_inputs = competition_seed_inputs(competition_manifest, competition_output_directory, args.variant)
            protected_directories.extend(competition_output_directory / prefix / 'inputs'
                                         for prefix in ('', 'public', 'private'))
            if args.baseline:
                raise ValueError('Use --baseline or --competition-manifest, not both')
        elif args.baseline:
            original_seed_inputs = input_files(args.baseline)
            protected_directories.append(args.baseline)
        else:
            raise ValueError('Supply --baseline for pre-taint ranking or --competition-manifest')
        check_output_path(args.output, protected_directories)
        protected_files = [args.binary, *args.object] + ([args.competition_manifest] if args.competition_manifest else [])
        if Path(args.output).resolve() in {Path(path).resolve() for path in protected_files}:
            raise ValueError('Report cannot overwrite an analyzed binary, library or manifest')
        if args.cache_dir:
            check_output_path(Path(args.cache_dir) / 'cache', protected_directories)
        run = RunSpec(tuple(json.loads(args.argv_json)), args.cwd, timeout=args.timeout,
                      expected_exit=competition_manifest['expected_exit_code'] if competition_manifest else args.expected_exit)
        generated_inputs = input_files(args.generated)
        if args.metric == 'blocks':
            if args.object:
                raise ValueError('Block ranking currently models the main executable only')
            from .seed_ranker import rank_target_inputs
            report = rank_target_inputs(args.binary, original_seed_inputs, generated_inputs, run,
                                        top_k=args.budget, weighting=args.weighting, cost_model=args.cost_model,
                                        cache_directory=args.cache_dir, max_steps=args.max_steps)
        else:
            if not args.source_root or args.weighting != 'uniform' or args.cost_model != 'none':
                raise ValueError('Region ranking requires --source-root; depth/cost policies require --metric blocks')
            collector = LLVMCollector(args.binary, args.source_root, run, llvm_cov=args.llvm_cov,
                                      llvm_profdata=args.llvm_profdata, objects=args.object,
                                      cache_directory=args.cache_dir)
            report = rank_generated_inputs(generated_inputs, original_seed_inputs, collector, budget=args.budget)
        if competition_manifest is not None:
            report['competition_manifest'] = identity(args.competition_manifest)
        write_json(args.output, report)
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f'{error}\n')
    print(f"Ranked {len(report['candidates'])} inputs; selected {len(report['injection_only_selection'])}: {args.output}")
    if not report['complete']:
        parser.exit(1)


if __name__ == '__main__':
    main()
