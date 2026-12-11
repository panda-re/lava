"""Selection experiments and cache correctness using real traces and LLVM profiles."""
from pathlib import Path
import json
import shutil
import subprocess

import pytest

from pyroclastic.magmalyze.coverage_distance.analysis_common import RunSpec, identity
from pyroclastic.magmalyze.coverage_distance.cache import AnalysisCache, execution_identity
from pyroclastic.magmalyze.coverage_distance.cfg import AngrCFG
from pyroclastic.magmalyze.coverage_distance.input_ranking import LLVMCollector, main as ranking_main
from pyroclastic.magmalyze.coverage_distance.seed_ranker import (
    SelectionPolicy, rank_concolic_seeds, rank_target_inputs, select_block_seeds,
)


def observation(path: Path, blocks: set[int], **extra) -> dict:
    return {'input': identity(path), 'blocks': sorted(blocks), 'status': 'ok', **extra}


def test_linear_and_quadratic_are_distinct_experimental_policies(tmp_path):
    broad, deep, duplicate = (tmp_path / name for name in ('broad', 'deep', 'duplicate'))
    for path in (broad, deep, duplicate):
        path.write_bytes(b'x')
    records = [observation(broad, {0, 1, 2}), observation(deep, {0, 3}), observation(duplicate, {0, 1, 2})]
    distances = {0: 0, 1: 3, 2: 3, 3: 5}
    for weighting in ('uniform', 'linear'):
        result = select_block_seeds(records, {0}, distances, top_k=1, policy=SelectionPolicy(weighting))
        assert result['injection_only_selection'][0]['total_novel_blocks'] == 2
    result = select_block_seeds(records, {0}, distances, policy=SelectionPolicy('quadratic'))
    chosen = result['injection_only_selection']
    assert chosen[0]['input']['path'] == str(deep)
    assert [row['score'] for row in chosen] == [25, 18]
    assert [row['new_blocks_claimed'] for row in chosen] == [1, 2]
    assert result['claimed_block_count'] == 3
    assert len(chosen) == 2  # An overlapping input cannot claim the same novelty twice.


def test_cost_penalty_is_optional_and_not_merely_a_tiebreak(tmp_path):
    small, large = tmp_path / 'small', tmp_path / 'large'
    small.write_bytes(b'x')
    large.write_bytes(b'x' * 10000)
    rows = [observation(small, {1}), observation(large, {2})]
    distances = {1: 2, 2: 4}
    unpenalized = select_block_seeds(rows, set(), distances, top_k=1, policy=SelectionPolicy('quadratic'))
    penalized = select_block_seeds(rows, set(), distances, top_k=1, policy=SelectionPolicy('quadratic', 'log-size'))
    assert unpenalized['injection_only_selection'][0]['input']['path'] == str(large)
    assert penalized['injection_only_selection'][0]['input']['path'] == str(small)
    missing_cost = select_block_seeds(rows, set(), distances, policy=SelectionPolicy('uniform', 'steps'))
    assert not missing_cost['injection_only_selection']
    assert all(row['status'] == 'unknown_cost' for row in missing_cost['candidates'])


def test_unknown_distance_is_never_given_an_invented_weight(tmp_path):
    path = tmp_path / 'candidate'
    path.write_bytes(b'x')
    rows = [observation(path, {0, 1, 2})]
    result = select_block_seeds(rows, {0}, {0: 0, 1: 2}, policy=SelectionPolicy('quadratic'))
    assert not result['complete']
    assert not result['injection_only_selection']
    assert result['candidates'][0]['status'] == 'unknown_distance'
    assert result['candidates'][0]['score'] is None
    assert result['candidates'][0]['max_cfg_dist'] is None
    # Uniform novelty can still count coverage, while explicitly reporting unknown depth.
    uniform = select_block_seeds(rows, {0}, {0: 0, 1: 2})
    assert uniform['injection_only_selection'][0]['score'] == 2
    assert uniform['candidates'][0]['unknown_distance_blocks'] == [2]


def test_zero_budget_and_zero_novelty_and_failed_callbacks(tmp_path):
    path = tmp_path / 'candidate'
    path.write_bytes(b'x')
    result = rank_concolic_seeds([path], {0}, {0: 0}, lambda _: {0})
    assert result['candidates'][0]['score'] == 0
    assert not result['injection_only_selection']
    result = rank_concolic_seeds([path], {0}, {0: 0, 1: 1}, lambda _: {0, 1}, top_k=0)
    assert not result['injection_only_selection']
    with pytest.raises(ValueError, match='nonnegative'):
        select_block_seeds([], set(), {}, top_k=-1)
    with pytest.raises(ValueError, match='overwrite'):
        rank_concolic_seeds([path], set(), {}, lambda _: set(), output_json=path)


def test_json_cache_corruption_is_a_miss_and_environment_is_fingerprinted(tmp_path, monkeypatch):
    cache = AnalysisCache(tmp_path / 'cache')
    parameters = {'build': 'hash', 'version': 1}
    assert cache.load('cfg', parameters) is None
    cache.store('cfg', parameters, {'edges': [[1, 2]]})
    assert cache.load('cfg', parameters) == {'edges': [[1, 2]]}
    file = next((tmp_path / 'cache/cfg').glob('*.json'))
    corrupted = json.loads(file.read_text())
    corrupted['payload']['edges'] = [[2, 1]]
    file.write_text(json.dumps(corrupted))
    assert cache.load('cfg', parameters) is None
    assert cache.events[-1]['status'] == 'invalid'
    run = RunSpec(('/binary', '{input_file}'))
    monkeypatch.setenv('LAVA_CACHE_TEST_SECRET', 'do-not-persist-this-value')
    first = execution_identity(run)
    assert 'do-not-persist-this-value' not in json.dumps(first)
    monkeypatch.setenv('LAVA_CACHE_TEST_SECRET', 'changed')
    assert execution_identity(run) != first


@pytest.fixture
def executable(tmp_path):
    compiler = shutil.which('clang-14') or shutil.which('clang')
    if not compiler:
        pytest.skip('Clang required for real graph/cache regression')
    source = tmp_path / 'target.c'
    source.write_text('''#include <stdio.h>
volatile int total;
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    int c = fgetc(f); fclose(f);
    if (c == 'B') { total += 1; } else { total += 2; }
    return 0;
}
''')
    binary = tmp_path / 'target'
    subprocess.run([compiler, '-O0', '-g', str(source), '-o', str(binary)], check=True)
    original = tmp_path / 'original'
    generated = tmp_path / 'generated'
    original.mkdir()
    generated.mkdir()
    (original / 'a').write_bytes(b'A')
    (generated / 'b').write_bytes(b'B')
    return source, binary, original / 'a', generated / 'b', compiler


def test_warm_cache_skips_cfg_recovery_and_replay_and_reweights_without_retracing(executable, tmp_path, monkeypatch):
    _, binary, original, generated, _ = executable
    run = RunSpec((str(binary), '{input_file}'), timeout=30)
    cache_directory = tmp_path / 'cache'
    first = rank_target_inputs(binary, [original], [generated], run, cache_directory=cache_directory)
    assert first['complete']
    assert first['injection_only_selection']
    graph = AngrCFG(binary, cache_directory=cache_directory)
    assert graph._project is None
    # Change policy/K only: a warm run must perform neither CFG recovery nor emulation.
    monkeypatch.setattr(AngrCFG, '_recover', lambda _: pytest.fail('unexpected graph recovery'))
    monkeypatch.setattr(AngrCFG, '_trace_uncached', lambda *args, **kwargs: pytest.fail('unexpected replay'))
    second = rank_target_inputs(binary, [original], [generated], run, weighting='quadratic',
                                top_k=1, cache_directory=cache_directory)
    assert second['complete']
    assert all(row['cache_hit'] for row in second['baseline'] + second['candidates'])
    assert {'cfg', 'traces', 'distances'} <= {row['namespace'] for row in second['cache']['events'] if row['status'] == 'hit'}


def test_trace_cache_invalidates_changed_input_environment_and_budget(executable, tmp_path, monkeypatch):
    _, binary, original, generated, _ = executable
    cache_directory = tmp_path / 'cache'
    run = RunSpec((str(binary), '{input_file}'), timeout=30)
    graph = AngrCFG(binary, cache_directory=cache_directory)
    assert graph.trace(original, run)['status'] == 'ok'
    assert graph.trace(original, run)['cache_hit']
    changed_run = RunSpec(run.argv, env={'LAVA_TRACE_TEST': 'new'}, timeout=30)
    assert not graph.trace(original, changed_run)['cache_hit']
    original.write_bytes(b'B')
    assert not graph.trace(original, run)['cache_hit']
    incomplete = graph.trace(generated, run, max_steps=1)
    assert incomplete['status'] == 'incomplete'
    assert not graph.trace(generated, run, max_steps=1)['cache_hit']  # Failures aren't persisted.
    first_key = graph.graph_key
    with binary.open('ab') as stream:
        stream.write(b'\0')  # Still a valid ELF; different build identity.
    assert AngrCFG(binary, cache_directory=cache_directory).graph_key != first_key


def test_llvm_profiles_are_reused_across_collectors_and_invalidated_by_input(executable, tmp_path, monkeypatch):
    source, binary, original, _, compiler = executable
    cov = shutil.which('llvm-cov-14') or shutil.which('llvm-cov')
    profdata = shutil.which('llvm-profdata-14') or shutil.which('llvm-profdata')
    resource_dir = Path(subprocess.check_output([compiler, '-print-resource-dir'], text=True).strip())
    if not cov or not profdata or not list(resource_dir.rglob('libclang_rt.profile*.a')):
        pytest.skip('LLVM tools and profiling runtime required')
    subprocess.run([compiler, '-O0', '-g', '-fprofile-instr-generate', '-fcoverage-mapping',
                    str(source), '-o', str(binary)], check=True)
    run = RunSpec((str(binary), '{input_file}'))
    options = dict(llvm_cov=cov, llvm_profdata=profdata, cache_directory=tmp_path / 'cache')
    first = LLVMCollector(binary, source.parent, run, **options)
    coverage, info = first.collect(original)
    assert info['status'] == 'ok'
    second = LLVMCollector(binary, source.parent, run, **options)
    import pyroclastic.magmalyze.coverage_distance.input_ranking as ranking
    real_execute = ranking.execute
    monkeypatch.setattr(ranking, 'execute', lambda *args, **kwargs: pytest.fail('unexpected native replay'))
    reused, info = second.collect(original)
    assert info['cache_hit']
    assert reused == coverage
    monkeypatch.setattr(ranking, 'execute', real_execute)
    original.write_bytes(b'B')
    assert not LLVMCollector(binary, source.parent, run, **options).collect(original)[1]['cache_hit']


def test_pre_taint_cli_does_not_need_a_competition_manifest(executable, tmp_path):
    _, binary, original, generated, _ = executable
    output = tmp_path / 'reports' / 'ranking.json'
    ranking_main(['--binary', str(binary), '--baseline', str(original.parent),
                  '--generated', str(generated.parent), '--argv-json', json.dumps([str(binary), '{input_file}']),
                  '--metric', 'blocks', '--weighting', 'linear', '--cache-dir', str(tmp_path / 'cache'),
                  '--output', str(output)])
    report = json.loads(output.read_text())
    assert report['complete']
    assert report['selection_policy']['weighting'] == 'linear'
    assert report['injection_only_selection']
    assert 'competition_manifest' not in report
