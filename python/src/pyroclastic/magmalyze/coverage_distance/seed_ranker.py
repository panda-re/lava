"""Pre-taint block selection using explicit CFG-depth and execution-cost policies."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
import math
from pathlib import Path

from .analysis_common import RunSpec, identity, write_json
from .cfg import AngrCFG


@dataclass(frozen=True)
class SelectionPolicy:
    """An experimental selection strategy, not a calibrated difficulty estimate.

    Args:
        weighting: Uniform, linear, or quadratic shortest CFG-distance weight.
        cost_model: No penalty, log(file size + 2), replay steps, or replay seconds.
    """
    weighting: str = 'uniform'
    cost_model: str = 'none'

    def __post_init__(self):
        if self.weighting not in {'uniform', 'linear', 'quadratic'}:
            raise ValueError('weighting must be uniform, linear, or quadratic')
        if self.cost_model not in {'none', 'log-size', 'steps', 'runtime'}:
            raise ValueError('cost_model must be none, log-size, steps, or runtime')

    def weight(self, distance: int | None) -> int:
        """Calculate one block's configured value.

        Args:
            distance: Known shortest CFG distance, or None for unknown depth.
        Returns:
            Unit novelty weight or the explicitly chosen distance power.
        """
        if self.weighting == 'uniform':
            return 1
        if distance is None or distance < 0:
            raise ValueError('Missing CFG distance cannot receive an invented depth weight')
        return distance ** (1 if self.weighting == 'linear' else 2)

    def cost(self, record: dict) -> float | None:
        """Read the configured positive cost proxy for one candidate.

        Args:
            record: Input identity and optional replay step/time observations.
        Returns:
            The divisor, or None if that cost observation is unavailable.
        """
        if self.cost_model == 'none':
            return 1.0
        if self.cost_model == 'log-size':
            return math.log(record['input']['size'] + 2)
        value = record.get('steps' if self.cost_model == 'steps' else 'elapsed_seconds')
        return float(value) if value is not None and math.isfinite(value) and value > 0 else None


def select_block_seeds(candidate_records: list[dict], original_seed_blocks: set[int],
                       distance_from_original_seeds: dict[int, int], *,
                       top_k: int = 30, policy: SelectionPolicy = SelectionPolicy()) -> dict:
    """Greedily maximize marginal block value under a fixed corpus-size budget.

    Args:
        candidate_records: Complete trace records using one graph's object-relative blocks.
        original_seed_blocks: Frozen union of all original-seed executed blocks.
        distance_from_original_seeds: Shortest directed distances on that same graph.
        top_k: Maximum number of selected files; zero selects none.
        policy: Explicit distance weighting and cost normalization.
    Returns:
        Independent candidate scores, greedy marginal scores, and unknown/failure diagnostics.
    """
    if top_k < 0:
        raise ValueError('top_k must be nonnegative')
    if any(not isinstance(value, int) or value < 0 for value in distance_from_original_seeds.values()):
        raise ValueError('Known CFG distances must be nonnegative integers')
    candidates = []
    eligible = []
    seen = set()
    for observation in candidate_records:
        input_identity = observation['input']
        path = input_identity['path']
        if path in seen:
            continue
        seen.add(path)
        row = {**observation, 'score': None, 'adds_coverage': None}
        if observation['status'] != 'ok' or observation.get('unmapped_addresses'):
            row['status'] = 'incomplete_trace'
            candidates.append(row)
            continue
        novel = set(observation['blocks']) - original_seed_blocks
        unknown = novel - distance_from_original_seeds.keys()
        known_depths = [distance_from_original_seeds[block] for block in novel if block not in unknown]
        cost = policy.cost(observation)
        row.update(novel_blocks=sorted(novel), total_novel_blocks=len(novel),
                   unknown_distance_blocks=sorted(unknown),
                   distance_status='unknown' if unknown else 'known',
                   max_cfg_dist=max(known_depths) if known_depths and not unknown else None,
                   adds_coverage=bool(novel), cost=cost)
        if unknown and policy.weighting != 'uniform':
            row['status'] = 'unknown_distance'
        elif cost is None:
            row['status'] = 'unknown_cost'
        else:
            value = sum(policy.weight(distance_from_original_seeds.get(block)) for block in novel)
            row.update(status='ok', score=value / cost)
            if value:
                eligible.append(row)
        candidates.append(row)
    selected, claimed = [], set()
    while eligible and len(selected) < top_k:
        def marginal(row):
            return sum(policy.weight(distance_from_original_seeds.get(block))
                       for block in set(row['novel_blocks']) - claimed) / row['cost']

        best = min(eligible, key=lambda row: (-marginal(row), row['input']['size'],
                                             row['input']['sha256'], row['input']['path']))
        score = marginal(best)
        if score <= 0:
            break
        unclaimed = set(best['novel_blocks']) - claimed
        selected.append({'rank': len(selected) + 1, 'input': best['input'], 'score': score,
                         'new_blocks_claimed': len(unclaimed), 'claimed_blocks': sorted(unclaimed),
                         'total_novel_blocks': best['total_novel_blocks'],
                         'max_cfg_dist': best['max_cfg_dist'], 'cost': best['cost']})
        claimed.update(unclaimed)
        eligible.remove(best)
    candidates.sort(key=lambda row: (row['score'] is None, -(row['score'] or 0),
                                      row['input']['size'], row['input']['sha256'], row['input']['path']))
    return {'format': 1, 'metric': 'original-seed-block-novelty',
            'selection_policy': {'weighting': policy.weighting, 'cost_model': policy.cost_model,
                                 'tie_break': 'smaller-file-then-content-hash-then-path'},
            'selection_budget': top_k, 'candidates': candidates,
            'injection_only_selection': selected, 'claimed_block_count': len(claimed),
            'complete': all(row['status'] == 'ok' for row in candidates),
            'note': 'Depth weighting and cost normalization are experimental heuristics. Unknown depth is never replaced with one.'}


def rank_concolic_seeds(candidate_paths: list[Path], main_path_blocks: set[int],
                        dist_from_main: dict[int, int],
                        trace_fn: Callable[[Path], set[int]], top_k: int = 30,
                        output_json: Path | None = None, *, weighting: str = 'uniform',
                        cost_model: str = 'none') -> dict:
    """Rank caller-supplied block coverage without requiring competition or angr.

    Args:
        candidate_paths: Generated inputs to evaluate without modifying their contents.
        main_path_blocks: Original-seed block union in the SAME build/address convention.
        dist_from_main: Distances on that build's CFG, omitting unknown distances.
        trace_fn: Callback returning block coverage; LLVM source regions are not valid here.
        top_k: Corpus size budget.
        output_json: Optional report path outside all input paths.
        weighting: Uniform, linear, or quadratic block value.
        cost_model: None or log-size; step/runtime penalties require richer trace records.
    Returns:
        Full ranking report, including unselected/unknown candidates and greedy selections.
    """
    policy = SelectionPolicy(weighting, cost_model)
    paths = sorted({Path(path).resolve() for path in candidate_paths})
    if output_json is not None and Path(output_json).resolve() in paths:
        raise ValueError('Report cannot overwrite a candidate input')
    records = []
    for path in paths:
        try:
            input_identity = identity(path)
        except OSError as error:
            records.append({'input': {'path': str(path), 'sha256': '', 'size': 0},
                            'status': 'error', 'error': str(error)})
            continue
        try:
            records.append({'input': input_identity, 'status': 'ok', 'blocks': sorted(trace_fn(path))})
        except Exception as error:
            records.append({'input': input_identity, 'status': 'error', 'error': str(error)})
    report = select_block_seeds(records, main_path_blocks, dist_from_main, top_k=top_k, policy=policy)
    if output_json is not None:
        write_json(output_json, report)
    return report


def rank_target_inputs(target_binary_path: str | Path, original_seed_inputs: Iterable[str | Path],
                       generated_inputs: Iterable[str | Path], run: RunSpec, *, top_k: int = 30,
                       weighting: str = 'uniform', cost_model: str = 'none',
                       cache_directory: str | Path | None = None, max_steps: int = 100000) -> dict:
    """Pre-taint ranking on one unchanged binary's recovered CFG and concrete replay.

    Args:
        target_binary_path: Target executable; no injected bugs or manifest are required.
        original_seed_inputs: Complete original suite defining the baseline union.
        generated_inputs: Concolic candidates to measure on that same executable.
        run: Matching argv, environment, timeout, and expected exit.
        top_k: Maximum selected files.
        weighting: Uniform baseline, linear distance, or quadratic distance.
        cost_model: Explicit cost penalty; steps/runtime are emulation proxies for PANDA cost.
        cache_directory: Optional reusable JSON graph/trace/distance cache.
        max_steps: Per-input replay instruction-step budget.
    Returns:
        Block ranking plus graph/build/baseline provenance and explicit failed observations.
    """
    policy = SelectionPolicy(weighting, cost_model)
    binary = Path(target_binary_path).resolve()
    if Path(run.argv[0]).resolve() != binary or max_steps <= 0 or top_k < 0:
        raise ValueError('Matching argv[0], positive replay steps and a nonnegative budget are required')
    original_inputs = sorted({Path(path).resolve() for path in original_seed_inputs})
    if not original_inputs:
        raise ValueError('At least one original seed is required')
    graph = AngrCFG(binary, cache_directory=cache_directory)
    baseline = [graph.trace(path, run, max_steps=max_steps) for path in original_inputs]
    if any(row['status'] != 'ok' or row.get('unmapped_addresses') for row in baseline):
        raise ValueError(f'Incomplete original-seed replay; refusing a biased baseline: {baseline}')
    covered = {block for row in baseline for block in row['blocks']}
    distances, _ = graph.baseline_distances(baseline)
    records = [graph.trace(Path(path).resolve(), run, max_steps=max_steps)
               for path in sorted({Path(path).resolve() for path in generated_inputs})]
    report = select_block_seeds(records, covered, {graph.relative(addr): value for addr, value in distances.items()},
                                top_k=top_k, policy=policy)
    report.update(binary=identity(binary), run=run.metadata(), backend='angr-concrete-emulated',
                  versions=graph.versions, graph_key=graph.graph_key, baseline=baseline,
                  baseline_blocks=sorted(covered), cache=graph.cache.metadata())
    return report
