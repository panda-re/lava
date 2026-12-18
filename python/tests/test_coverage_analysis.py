"""Independent coverage novelty and CFG placement, using tiny real binaries."""
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from pyroclastic.magmalyze.coverage_distance.analysis_common import RunSpec, check_output_path, execute, identity, manifest_argv
from pyroclastic.magmalyze.coverage_distance.atp_mapping import dwarf_ranges, competition_source_metadata, resolve_atp
from pyroclastic.magmalyze.coverage_distance.input_ranking import Coverage, LLVMCollector, parse_coverage, rank_generated_inputs, rank_competition_inputs
from pyroclastic.competition.replace_macros import cleanup, replace_wrappers, strip_definitions, wrapper_calls
from pyroclastic.magmalyze.coverage_distance.artifacts import collect_competition_metadata
from pyroclastic.magmalyze.coverage_distance.bug_distance import AngrCFG, report_bug_placement, shortest_paths, witness


@pytest.fixture(params=[('fixed', 'value'), ('pie', 'value'),
                        ('fixed', 'payload'), ('pie', 'payload')])
def target(tmp_path, request):
    compiler = shutil.which('clang-14') or shutil.which('clang')
    if not compiler:
        pytest.skip('Clang required for real coverage and debug mapping')
    private_source_directory = tmp_path / 'private/src/fixture'
    public_source_directory = tmp_path / 'public/src/fixture'
    private_source_directory.mkdir(parents=True)
    public_source_directory.mkdir(parents=True)
    private_source = private_source_directory / 'target.c'
    private_source.write_text('''#include <stdio.h>
#ifdef LAVA_LOGGING
#define LAVALOG(id, x, trigger) ({ if (trigger) fprintf(stderr, "LAVALOG: %d\\n", id); (x); })
#else
#define LAVALOG(id, x, trigger) (x)
#endif
volatile int total;
__attribute__((noinline)) void deeper(int c) {
    if (c == 'B') {
        LAVALOG(1041, total += 1, 0);
    }
}
int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    int c = fgetc(f);
    fclose(f);
    if (c == 'A') { total += 2; } else { deeper(c); }
    return 0;
}
''')
    if request.param[1] == 'payload':
        private_source.write_text(private_source.read_text().replace(
            'LAVALOG(1041, total += 1, 0);', 'LAVALOG(1041, 1, 1); total += 1;'))
    source = public_source_directory / 'target.c'
    source.write_text(cleanup(private_source.read_text()))
    original = tmp_path / 'inputs'
    generated = tmp_path / 'generated inputs'
    original.mkdir()
    generated.mkdir()
    (original / 'a').write_bytes(b'A')
    (generated / 'b').write_bytes(b'B')
    (generated / 'b duplicate').write_bytes(b'B')
    (generated / 'a').write_bytes(b'A')
    binary = tmp_path / 'public/lava-install/bin/target'
    private_binary = tmp_path / 'private/lava-install/bin/target'
    binary.parent.mkdir(parents=True)
    private_binary.parent.mkdir(parents=True)
    link_flags = ['-fno-pie', '-no-pie'] if request.param[0] == 'fixed' else ['-fPIE', '-pie']
    subprocess.run([compiler, '-g', '-O0', *link_flags, str(source), '-o', str(binary)], check=True)
    subprocess.run([compiler, '-g', '-O0', *link_flags, '-DLAVA_LOGGING', str(private_source), '-o', str(private_binary)], check=True)
    for variant_name in ('public', 'private'):
        shutil.copytree(original, tmp_path / variant_name / 'inputs')
    manifest = {'format': 'lava-competition-1', 'complete': True, 'expected_exit_code': 0,
                'source': 'private/src/fixture', 'command': '{install_dir}/bin/target {input_file}',
                'variants': {variant: {'install': f'{variant}/lava-install'} for variant in ('public', 'private')},
                'seeds': ['inputs/a'], 'hashes': {prefix + 'inputs/a': identity(original / 'a')['sha256']
                                                 for prefix in ('', 'public/', 'private/')},
                'bugs': [{'id': 1041, 'key': 'test1041', 'tested': True, 'validated': True,
                          'atp': {'file': 'target.c', 'line': 5, 'column': 1}}]}
    manifest['coverage_distance'] = collect_competition_metadata(tmp_path, manifest)
    (tmp_path / 'manifest.json').write_text(json.dumps(manifest))
    (tmp_path / 'private/manifest.json').write_text(json.dumps(manifest))
    return source, binary, original, generated


def test_argv_does_not_split_substituted_paths(tmp_path):
    argv = manifest_argv('"{install_dir}/bin/my tool" --input "{input_file}"', tmp_path)
    spec = RunSpec(argv)
    assert spec.command(tmp_path / 'a b') == [str(tmp_path / 'bin/my tool'), '--input', str(tmp_path / 'a b')]
    with pytest.raises(ValueError, match='[Ss]hell'):
        manifest_argv('cat {input_file} | tool', tmp_path)
    with pytest.raises(ValueError, match='format fields'):
        RunSpec(('tool', '{unexpected}'))


def test_graph_distance_is_directed_and_has_witness():
    graph = {1: {2, 4}, 2: {3}, 3: {2}, 4: {3}, 5: {1}}
    distances, parents = shortest_paths(graph, {1})
    assert distances == {1: 0, 2: 1, 4: 1, 3: 2}
    assert witness(3, parents) == [1, 2, 3]
    assert 5 not in distances


def test_fixed_baseline_and_greedy_selection(tmp_path):
    paths = [tmp_path / name for name in ('seed', 'b', 'c', 'duplicate')]
    for path in paths:
        path.write_bytes(path.name.encode())
    coverages = [Coverage(regions={(0,)}), Coverage(regions={(0,), (1,), (2,)}),
                 Coverage(regions={(0,), (2,), (3,)}), Coverage(regions={(0,), (1,), (2,)})]

    class Collector:
        def collect(self, path):
            return coverages[paths.index(path)], {'input': identity(path), 'status': 'ok'}

        def metadata(self):
            return {}

    report = rank_generated_inputs(paths[1:], paths[:1], Collector())
    assert all(row['score'] == 2 for row in report['candidates'])
    assert [row['marginal_new_regions'] for row in report['injection_only_selection']] == [2, 1]
    assert report['baseline_counts']['regions'] == 1


def test_failed_collection_is_not_zero_gain(tmp_path):
    class Collector:
        def collect(self, path):
            return (Coverage(), {'input': identity(path), 'status': 'ok'}) if path.name == 'seed' else (
                None, {'input': identity(path), 'status': 'timeout'})

        def metadata(self):
            return {}

    seed, bad = tmp_path / 'seed', tmp_path / 'bad'
    seed.write_bytes(b'a')
    bad.write_bytes(b'b')
    report = rank_generated_inputs([bad], [seed], Collector())
    assert not report['complete']
    assert report['candidates'][0]['score'] is None
    assert report['candidates'][0]['adds_coverage'] is None
    with pytest.raises(ValueError, match='Baseline collection failed'):
        rank_generated_inputs([seed], [bad], Collector())


def test_gap_segments_are_not_executed_lines(tmp_path):
    data = {'type': 'llvm.coverage.json.export', 'version': '2.0.1', 'data': [{
        'functions': [], 'files': [{'filename': str(tmp_path / 'x.c'),
            'segments': [[1, 1, 1, True, True, False], [2, 1, 1, True, False, True],
                         [5, 1, 0, False, False, False]], 'branches': []}]}]}
    assert parse_coverage(data, tmp_path).lines == {('x.c', 1)}
    with pytest.raises(ValueError, match='schema'):
        parse_coverage({'version': '1'}, tmp_path)


def test_real_llvm_novelty_and_input_preservation(target):
    source, binary, original, generated = target
    cov = shutil.which('llvm-cov-14') or shutil.which('llvm-cov')
    profdata = shutil.which('llvm-profdata-14') or shutil.which('llvm-profdata')
    compiler = shutil.which('clang-14') or shutil.which('clang')
    if not cov or not profdata:
        pytest.skip('LLVM coverage tools required')
    resource_dir = Path(subprocess.check_output([compiler, '-print-resource-dir'], text=True).strip())
    if not list(resource_dir.rglob('libclang_rt.profile*.a')):
        pytest.skip('Clang profiling runtime required (Ubuntu LLVM 14: libclang-rt-14-dev)')
    subprocess.run([compiler, '-g', '-O0', '-fprofile-instr-generate', '-fcoverage-mapping',
                    str(source), '-o', str(binary)], check=True)
    before = {p: p.read_bytes() for root in (original, generated) for p in root.iterdir()}
    run = RunSpec((str(binary), '{input_file}'), timeout=10)
    collector = LLVMCollector(binary, source.parent, run, llvm_cov=cov, llvm_profdata=profdata)
    report = rank_generated_inputs(list(generated.iterdir()), list(original.iterdir()), collector)
    assert report['complete']
    rows = {Path(row['input']['path']).name: row for row in report['candidates']}
    assert rows['a']['score'] == 0
    assert rows['b']['score'] > 0
    assert rows['b']['score'] == rows['b duplicate']['score']
    assert rows['b']['new_branches']  # Both branches share a source line.
    assert len(report['injection_only_selection']) == 1
    assert before == {p: p.read_bytes() for p in before}
    # No stale raw profiles can make a new collector report a duplicate as novel.
    again = LLVMCollector(binary, source.parent, run, llvm_cov=cov, llvm_profdata=profdata)
    assert rank_generated_inputs([generated / 'a'], [original / 'a'], again)['candidates'][0]['score'] == 0


def test_lavalog_value_maps_in_its_own_public_binary(target):
    source, binary, original, _ = target
    manifest = json.loads((original.parent / 'manifest.json').read_text())
    mapping = manifest['coverage_distance']['variants']['public']['atp_mappings']['1041']
    assert len(mapping) == 1
    assert mapping[0]['target_kind'] in {'value-expression', 'post-logger-payload'}
    rows = resolve_atp(mapping[0], dwarf_ranges(binary))
    assert rows
    assert all(row['file'] == str(source) for row in rows)


def test_uninstrumented_binary_is_not_zero_coverage(target):
    source, binary, original, _ = target
    collector = LLVMCollector(binary, source.parent, RunSpec((str(binary), '{input_file}')))
    coverage, info = collector.collect(original / 'a')
    assert coverage is None
    assert info['status'] == 'error'
    assert 'No LLVM raw profiles' in info['error']


def test_line_directives_are_preserved(tmp_path):
    private_source_directory, public_source_directory = tmp_path / 'private', tmp_path / 'public'
    private_source_directory.mkdir()
    public_source_directory.mkdir()
    source = '# 40 "original.c"\nLAVALOG(1, x++, 0);\n'
    (private_source_directory / 'preprocessed.c').write_text(source)
    (public_source_directory / 'preprocessed.c').write_text(cleanup(source))
    metadata = competition_source_metadata(private_source_directory, public_source_directory, [1])
    row = metadata['public']['atp_mappings']['1'][0]
    assert row['line'] == 40
    assert row['file'] == str(public_source_directory / 'original.c')


def test_report_cannot_overwrite_an_input(tmp_path):
    with pytest.raises(ValueError, match='outside'):
        check_output_path(tmp_path / 'inputs' / 'seed', [tmp_path / 'inputs'])
    check_output_path(tmp_path / 'reports' / 'out.json', [tmp_path / 'inputs'])


def test_target_timeout_kills_children_holding_pipes(tmp_path):
    import os
    import sys
    command = [sys.executable, '-c',
               'import os,time; child=os.fork(); time.sleep(30) if child == 0 else None']
    with pytest.raises(subprocess.TimeoutExpired):
        execute(command, cwd=tmp_path, env=os.environ.copy(), timeout=0.2)


def test_real_cfg_distance_and_incomplete_replay(target):
    pytest.importorskip('angr')
    source, binary, original, generated = target
    path = original.parent / 'manifest.json'
    manifest = json.loads(path.read_text())
    run = RunSpec((str(binary), '{input_file}'), timeout=30)
    report = report_bug_placement(path, binary, [original / 'a'], run, max_steps=10000)
    assert report['baseline_complete'], report['baseline']
    assert report['backend'] == 'angr-concrete-emulated'
    bug = report['bugs'][0]
    assert bug['status'] == 'finite', bug
    assert bug['distance'] > 0
    assert len(bug['witness']) == bug['distance'] + 1
    assert subprocess.run(run.command(original / 'a')).returncode == report['baseline'][0]['exit_codes'][0]
    report = report_bug_placement(path, binary, [generated / 'b'], run, max_steps=10000)
    assert report['bugs'][0]['status'] == 'covered', report['bugs']
    report = report_bug_placement(path, binary, [original / 'a'], run, max_steps=1)
    assert not report['baseline_complete']
    assert report['bugs'][0]['distance'] is None
    manifest['coverage_distance']['variants']['public']['binaries'][0]['sha256'] = 'wrong'
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='hash'):
        report_bug_placement(path, binary, [original / 'a'], run)



def test_public_and_private_identities_cannot_be_interchanged(target):
    source, binary, original, _ = target
    path = original.parent / 'manifest.json'
    run = RunSpec((str(binary), '{input_file}'))
    with pytest.raises(ValueError, match='private variant'):
        report_bug_placement(path, binary, None, run, variant_name='private')


def test_comment_and_string_calls_are_not_source_anchors():
    source = ('#define LAVALOG(id, x, t) (x)\n'
              '// LAVALOG(99, bad, 1)\n'
              'char *s = "LAVALOG(98, bad, 1)";\n'
              'int x = LAVALOG /* gap */ (42, f(1, "a,b"), 0);\n')
    locations = []
    stripped = replace_wrappers(strip_definitions(source), locations=locations)
    assert len(locations) == 1
    assert locations[0]['bug_id'] == 42
    assert stripped[locations[0]['start']:locations[0]['end']] == 'f(1, "a,b")'
    assert len(wrapper_calls(source)) == 1


def test_nested_wrapper_offsets_match_stripped_values():
    locations = []
    source = 'return LAVALOG(1, f(LAVALOG(2, a + b, 0)), 0);'
    stripped = replace_wrappers(source, locations=locations)
    values = {item['bug_id']: stripped[item['start']:item['end']] for item in locations}
    assert values == {1: 'f((a + b))', 2: 'a + b'}
    assert stripped == cleanup(source)


def test_payload_logger_maps_payload_not_constant_one(tmp_path):
    private_source_directory, public_source_directory = tmp_path / 'private', tmp_path / 'public'
    private_source_directory.mkdir()
    public_source_directory.mkdir()
    source = 'void f(void) { if (ready) { LAVALOG(7, 1, 1); target += 1; } }\n'
    (private_source_directory / 'target.c').write_text(source)
    public_source = cleanup(source)
    (public_source_directory / 'target.c').write_text(public_source)
    metadata = competition_source_metadata(private_source_directory, public_source_directory, [7])
    row = metadata['public']['atp_mappings']['7'][0]
    assert row['target_kind'] == 'post-logger-payload'
    assert public_source[row['column'] - 1:row['end_column'] - 1].strip() == 'target += 1;'


def test_mismatched_public_source_is_not_guessed(tmp_path):
    private_source_directory, public_source_directory = tmp_path / 'private', tmp_path / 'public'
    private_source_directory.mkdir()
    public_source_directory.mkdir()
    (private_source_directory / 'target.c').write_text('LAVALOG(7, target++, 0);')
    (public_source_directory / 'target.c').write_text('some_other_code();')
    metadata = competition_source_metadata(private_source_directory, public_source_directory, [7])
    assert not metadata['public']['atp_mappings']['7']
    assert metadata['public']['diagnostics']


def test_competition_ranking_verifies_the_original_suite(target):
    source, binary, original, generated = target
    class Collector:
        run = RunSpec((str(binary), '{input_file}'))
        def collect(self, path):
            coverage = Coverage(regions={(0,)} if path.read_bytes() == b'A' else {(0,), (1,)})
            return coverage, {'input': identity(path), 'status': 'ok'}
        def metadata(self):
            return {}
    path = original.parent / 'manifest.json'
    report = rank_competition_inputs(path, [generated / 'b'], Collector())
    assert report['candidates'][0]['score'] == 1
    assert report['competition_manifest']['sha256'] == identity(path)['sha256']
    (original / 'a').write_bytes(b'changed')
    with pytest.raises(ValueError, match='seed hash mismatch'):
        rank_competition_inputs(path, [generated / 'b'], Collector())


def test_extracted_private_archive_keeps_its_own_mapping_and_seed_hashes(target, tmp_path):
    source, _, original, _ = target
    competition_output_directory = original.parent
    extracted_private_directory = tmp_path / 'extracted/private'
    shutil.copytree(competition_output_directory / 'private', extracted_private_directory)
    private_binary_path = extracted_private_directory / 'lava-install/bin/target'
    report = report_bug_placement(
        extracted_private_directory / 'manifest.json', private_binary_path, None,
        RunSpec((str(private_binary_path), '{input_file}'), timeout=30), variant_name='private',
    )
    assert report['variant'] == 'private'
    assert report['baseline_kind'] == 'packaged-original-suite'
    assert report['baseline_complete'], report['baseline']
    assert report['bugs'][0]['status'] == 'finite', report['bugs']
    assert all(str(extracted_private_directory) in row['input']['path'] for row in report['baseline'])


def test_nonliteral_nested_ids_can_still_be_stripped_without_metadata():
    assert cleanup('LAVALOG(id, LAVALOG(other_id, x, 0), 0)') == '((x))'


def test_nested_payload_wrapper_offsets_include_call_end():
    source = 'LAVALOG(1, ({ LAVALOG(2, 1, 1); target++; }), 0)'
    locations = []
    public_source = replace_wrappers(source, locations=locations)
    nested = next(item for item in locations if item['bug_id'] == 2)
    assert public_source[nested['call_end']:] .startswith('; target++')


def test_cached_placement_reuses_graph_trace_dwarf_and_distance_tables(target, tmp_path, monkeypatch):
    import pyroclastic.magmalyze.coverage_distance.bug_distance as placement
    _, binary, original, _ = target
    run = RunSpec((str(binary), '{input_file}'), timeout=30)
    arguments = (original.parent / 'manifest.json', binary, None, run)
    cache_directory = tmp_path / 'analysis-cache'
    first = placement.report_bug_placement(*arguments, cache_directory=cache_directory)
    assert first['bugs'][0]['status'] == 'finite'
    monkeypatch.setattr(AngrCFG, '_recover', lambda _: pytest.fail('unexpected CFG recovery'))
    monkeypatch.setattr(AngrCFG, '_trace_uncached', lambda *args, **kwargs: pytest.fail('unexpected seed replay'))
    monkeypatch.setattr(placement, 'dwarf_ranges', lambda _: pytest.fail('unexpected DWARF parsing'))
    second = placement.report_bug_placement(*arguments, cache_directory=cache_directory)
    assert second['bugs'] == first['bugs']
    assert second['graph'] == first['graph']
    hits = {item['namespace'] for item in second['cache']['events'] if item['status'] == 'hit'}
    assert {'cfg', 'traces', 'dwarf', 'distances'} <= hits
