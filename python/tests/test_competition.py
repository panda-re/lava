"""Competition policy and real-process grading, independent of mining infrastructure."""
from types import SimpleNamespace as NS
import json
import pytest

from pyroclastic.competition.competition import (main,
                                                select_candidates)
import pyroclastic.competition.competition as competition
from pyroclastic.competition.test_crash import execute, process_crash
from pyroclastic.competition.replace_macros import cleanup


def bug(ident, filename, line, column=1):
    return NS(id=ident, atp_relationship=NS(loc=NS(filename=filename, begin=NS(line=line, column=column))))


def test_selection_is_seeded_and_limits_lines_across_types_and_columns():
    candidates = [bug(1, 'a/../a/x.c', 5), bug(2, 'a/x.c', 5, 12),
                  bug(3, 'b/x.c', 5), bug(4, 'a/x.c', 6)]
    first = select_candidates(iter(candidates), 100, 7)
    assert first == select_candidates(iter(candidates), 100, 7)
    assert len(first) == 3
    assert not {1, 2} <= set(first)
    assert {3, 4} <= set(first)
    assert len(select_candidates(iter(candidates), 1, 7)) == 1


def test_refill_selection_skips_attempted_ids_and_occupied_lines():
    candidates = [
        bug(1, 'src/old.c', 2),
        bug(2, 'src/new.c', 3),
        bug(3, 'src/../src/new.c', 3, 10),
        bug(4, 'src/other.c', 4),
    ]
    selected = competition.select_refill_candidates(
        candidates,
        count=10,
        seed=3,
        attempted_ids={1},
        occupied_lines={('src/new.c', 3)},
    )
    assert selected == [4]


def test_crash_runner_parses_timeout_and_logging(tmp_path):
    install = tmp_path / "install"
    install.mkdir()
    target = install / "target"
    target.write_text(
        '#!/bin/bash\n'
        'id=$(cat "$1")\n'
        'if [ "$id" = timeout ]; then sleep 10; fi\n'
        'echo "LAVALOG: 42: target.c:1" >&2\n'
        'kill -SEGV $$\n'
    )
    target.chmod(0o755)
    answer = tmp_path / "answer"
    answer.write_text("42")
    run = execute("{install_dir}/target {input_file}", install, answer, .05)
    assert run["timeout"]
    assert not run["crashed"]


def test_replace_macros_removes_logging_wrappers_and_definitions():
    source = (
        "#ifdef LAVA_LOGGING\n"
        '#define LAVALOG(bugid, x, trigger) ({ fprintf(stderr, "x"); (x); })\n'
        "#endif\n"
        "int main(void) { return LAVALOG(42, value + 1, 1); }\n"
    )
    cleaned = cleanup(source)
    assert "LAVA_LOGGING" not in cleaned
    assert "LAVALOG" not in cleaned
    assert "value + 1" in cleaned


def test_logging_parser_accepts_bytes():
    assert process_crash(b'noise\nLAVALOG: 42: x.c:5\n') == [42]


def test_logging_parser_deduplicates_and_sorts_ids():
    assert process_crash(
        'LAVALOG: 99: x.c:1\nLAVALOG: 42: x.c:2\nLAVALOG: 42: x.c:3\n'
    ) == [42, 99]


def test_cli_uses_project_named_default_output(monkeypatch, tmp_path):
    captured = {}
    monkeypatch.setattr(competition, 'generate', lambda args: captured.update(vars(args)))
    default_dir = tmp_path / 'rode0day' / '2026-12-01' / 'toy'
    monkeypatch.setattr(competition, 'default_output_dir', lambda project: default_dir)
    main(['-p', 'toy'])
    assert captured['project'] == 'toy'
    assert captured['output_dir'] == str(default_dir.resolve())
    assert captured['candidate_count'] == 200
    assert captured['min_validated'] == 1
    assert captured['bugtypes'] == 'ptr_add,rel_write'
    assert captured['seed'] == 1
    assert captured['max_attempts'] == 3
    assert 'timeout' not in captured


def test_cli_validation_happens_before_generation(monkeypatch):
    monkeypatch.setattr(competition, 'generate', lambda args: pytest.fail('generation should not run'))
    with pytest.raises(SystemExit):
        main(['-p', 'toy', '--candidate-count', '0'])
    with pytest.raises(SystemExit):
        main(['-p', 'toy', '--candidate-count', '2', '--max-attempts', '1',
              '--min-validated', '3'])


def test_cli_allows_refill_yield_above_one_round_capacity(monkeypatch, tmp_path):
    captured = {}
    monkeypatch.setattr(competition, 'generate', lambda args: captured.update(vars(args)))
    output = tmp_path / 'challenge'
    main([
        '-p', 'toy',
        '--output-dir', str(output),
        '--candidate-count', '2',
        '--max-attempts', '2',
        '--min-validated', '3',
    ])
    assert captured['min_validated'] == 3
    assert captured['candidate_count'] * captured['max_attempts'] == 4


def test_cli_does_not_accept_removed_generate_subcommand():
    with pytest.raises(SystemExit):
        main(['generate', '-p', 'toy'])


def test_default_output_dir_uses_date_and_project_name(tmp_path, monkeypatch):
    monkeypatch.setattr(competition.Path, 'home', lambda: tmp_path)
    assert competition.default_output_dir('toy', competition.date(2026, 12, 1)) == (
        tmp_path / 'rode0day' / '2026-12-01' / 'toy'
    )


def test_variant_build_helpers_make_logging_roles_explicit(monkeypatch, tmp_path):
    calls = []

    def fake_build_variant(lp, source_tar, destination, logging):
        calls.append((destination, logging))
        return destination / 'lava-install'

    monkeypatch.setattr(competition, 'build_variant', fake_build_variant)
    competition.build_validation_variant(None, 'source.tar.gz', tmp_path / 'internal')
    competition.build_public_variant(None, 'source.tar.gz', tmp_path / 'public')
    assert calls == [(tmp_path / 'internal', True), (tmp_path / 'public', False)]


def test_write_answer_key_contains_only_validated_bugs(tmp_path):
    path = tmp_path / 'answer-key.json'
    bugs = [
        {
            'id': 42, 'key': 'stable-key', 'type': 'PTR_ADD',
            'atp': {'file': 'src/a.c', 'line': 12}, 'answer': 'private/answers/42.input',
            'answer_sha256': 'abc', 'validated': True,
        },
        {
            'id': 43, 'key': 'rejected-key', 'type': 'REL_WRITE',
            'atp': {'file': 'src/b.c', 'line': 8}, 'answer': 'private/answers/43.input',
            'answer_sha256': 'def', 'validated': False,
        },
    ]
    competition.write_answer_key(path, 'toy', bugs)
    result = json.loads(path.read_text())
    assert result['project'] == 'toy'
    assert result['bugs'] == [{
        'id': 42, 'key': 'stable-key', 'type': 'PTR_ADD',
        'atp': {'file': 'src/a.c', 'line': 12},
        'answer': 'answers/42.input', 'answer_sha256': 'abc',
    }]


def test_cleanup_preserves_application_conditionals_and_macro_like_data():
    source = '''#ifdef FEATURE
int value = 7;
#else
int value = 9;
#endif
#ifdef MY_LAVA_LOGGING_OPTION
int unrelated = 1;
#endif
const char *text = "LAVALOG(7, a, b)";
/* LAVALOG(8, c, d) */
'''
    assert cleanup(source) == source


def test_cleanup_preserves_precedence_and_multiline_nested_calls():
    assert cleanup('2 * LAVALOG(7, a + b, flag)') == '2 * (a + b)'
    assert cleanup('LAVALOG(7,\n LAVALOG(8, a + b, flag),\n flag)') == '((a + b))'
    assert cleanup('DFLOG(2, a + b)') == '(data_flow[2] = (a + b))'
    assert cleanup('OTHER_LAVALOG(7, a, b)') == 'OTHER_LAVALOG(7, a, b)'


def test_cleanup_preserves_statements_in_grading_named_conditions():
    source = '#ifdef LAVA_LOGGING\napplication_call();\n#endif\n'
    assert cleanup(source) == source


def test_cleaned_source_compiles_and_preserves_expression_result(tmp_path):
    import shutil
    import subprocess
    import pytest
    compiler = shutil.which('cc')
    if not compiler:
        pytest.skip('C compiler unavailable')
    source = '''#define LAVALOG(id, value, trigger) (value)
#ifdef FEATURE
int a = 2, b = 3;
#endif
int main(void) { return 2 * LAVALOG(7,
 a + b, 1) == 10 ? 0 : 1; }
'''
    path = tmp_path / 'cleaned.c'
    path.write_text(cleanup(source))
    binary = tmp_path / 'check'
    subprocess.run([compiler, '-DFEATURE', str(path), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
