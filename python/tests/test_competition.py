"""Competition policy and real-process grading, independent of mining infrastructure."""
import hashlib
import json
import os
from types import SimpleNamespace as NS
import pytest

from pyroclastic.competition.competition import (main,
                                                sample_candidate_bugs,
                                                limit_atp_by_line)
import pyroclastic.competition.competition as competition
from pyroclastic.competition.grade_competition import (
    execute,
    process_crash,
    verify_clean_input,
    verify_pair,
)
from pyroclastic.competition.replace_macros import cleanup


def bug(ident, filename, line, column=1):
    return NS(id=ident, atp_relationship=NS(loc=NS(filename=filename, begin=NS(line=line, column=column))))


def test_candidate_sampling_is_seeded_and_atp_limit_is_one_per_line():
    candidates = [bug(1, 'a/../a/x.c', 5), bug(2, 'a/x.c', 5, 12),
                  bug(3, 'b/x.c', 5), bug(4, 'a/x.c', 6)]
    first = sample_candidate_bugs(iter(candidates), None, 7)
    assert first == sample_candidate_bugs(iter(candidates), None, 7)
    assert set(first) == {1, 2, 3, 4}
    accepted, rejected = limit_atp_by_line(candidates)
    assert accepted == [1, 3, 4]
    assert rejected == [2]
    assert len(sample_candidate_bugs(iter(candidates), 1, 7)) == 1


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


def test_competition_allows_crashable_chaff_and_warns_for_heap_chaff():
    supported = [
        competition.BugKind.BUG_PTR_ADD.value,
        competition.BugKind.BUG_REL_WRITE.value,
        competition.BugKind.BUG_RET_BUFFER.value,
        competition.BugKind.BUG_CHAFF_STACK_CONST.value,
        competition.BugKind.BUG_CHAFF_DIVZERO.value,
    ]
    competition.validate_competition_bugtypes(supported)
    with pytest.warns(RuntimeWarning, match="historical reasons.*WIP"):
        competition.validate_competition_bugtypes([
            competition.BugKind.BUG_CHAFF_HEAP_CONST.value,
        ])
    with pytest.raises(ValueError, match="chaff_stack_unused requires force_div_zero"):
        competition.validate_competition_bugtypes([
            competition.BugKind.BUG_CHAFF_STACK_UNUSED.value,
        ])
    with pytest.raises(ValueError, match="crash attribution"):
        competition.validate_competition_bugtypes([
            competition.BugKind.BUG_PRINTF_LEAK.value,
        ])


def test_crash_runner_reports_timeout_without_crash(tmp_path):
    target = tmp_path / "target"
    target.write_text("#!/bin/bash\nsleep 10\n")
    target.chmod(0o755)

    run = execute("{install_dir}/target", tmp_path, tmp_path / "unused", timeout=0.1)

    assert run["timeout"]
    assert not run["crashed"]


def test_crash_runner_captures_log_on_crash(tmp_path):
    target = tmp_path / "target"
    target.write_text(
        '#!/bin/bash\n'
        'echo "LAVALOG: 42: target.c:1" >&2\n'
        'kill -SEGV $$\n'
    )
    target.chmod(0o755)

    run = execute("{install_dir}/target", tmp_path, tmp_path / "unused")

    assert run["crashed"]
    assert not run["timeout"]
    assert "LAVALOG: 42: target.c:1" in run["stderr"]


def test_final_pair_verification_requires_public_crash_and_exact_internal_id(tmp_path):
    public = tmp_path / "public"
    internal = tmp_path / "internal"
    public.mkdir()
    internal.mkdir()
    for install, logs in ((public, False), (internal, True)):
        target = install / "target"
        target.write_text(
            "#!/bin/bash\n"
            "if [ \"$(cat \"$1\")\" = clean ]; then exit 0; fi\n"
            + ('echo "LAVALOG: 42: target.c:1"\n' if logs else "")
            + "kill -SEGV $$\n"
        )
        target.chmod(0o755)
    crashing = tmp_path / "crash"
    crashing.write_text("answer")
    result = verify_pair(
        "{install_dir}/target {input_file}", public, internal, crashing, 42,
    )
    assert result["accepted"]
    assert result["observed_ids"] == [42]


def test_clean_seed_verification_rejects_lavalog_output(tmp_path):
    public = tmp_path / "public"
    internal = tmp_path / "internal"
    public.mkdir()
    internal.mkdir()
    for install, logs in ((public, False), (internal, True)):
        target = install / "target"
        target.write_text(
            "#!/bin/bash\n"
            + ('echo "LAVALOG: 42: target.c:1" >&2\n' if logs else "")
            + "exit 0\n"
        )
        target.chmod(0o755)
    seed = tmp_path / "seed"
    seed.write_text("clean")
    result = verify_clean_input(
        "{install_dir}/target {input_file}", public, internal, seed, 0,
    )
    assert not result["accepted"]


def test_seed_copy_keeps_original_relative_paths(tmp_path):
    source = tmp_path / "source"
    (source / "nested").mkdir(parents=True)
    (source / "alpha").write_text("a")
    (source / "nested" / "beta.seed").write_text("b")
    copied = competition.copy_seed_corpus(source, tmp_path / "inputs")
    assert [path.relative_to(tmp_path / "inputs").as_posix() for path in copied] == [
        "alpha", "nested/beta.seed",
    ]


def test_archive_tree_contains_only_the_selected_package(tmp_path):
    public = tmp_path / "public"
    public.mkdir()
    (public / "challenge.json").write_text("{}")
    (tmp_path / ".work").mkdir()
    (tmp_path / ".work" / "secret").write_text("not packaged")
    archive_path = tmp_path / "challenge-public.tar.gz"
    competition.archive_tree(public, archive_path, "public")
    import tarfile
    with tarfile.open(archive_path) as archive:
        assert archive.getnames() == ["public", "public/challenge.json"]


def test_build_recipe_configures_logging_only_for_private_variant(tmp_path):
    config_dir = tmp_path / "target-config"
    config_dir.mkdir()
    (config_dir / "target.json").write_text("{}")
    lp = NS(
        config_dir=config_dir,
        config={
            "make": "make",
            "install": "make install",
            "default": {"CFLAGS": "-O0", "CXXFLAGS": "-O0"},
            "inject": {"CFLAGS": "-O0", "CXXFLAGS": "-O0"},
        },
    )
    public = tmp_path / "public"
    private = tmp_path / "private"
    competition.write_build_recipe(public, lp, "public", "toy", logging=False)
    competition.write_build_recipe(private, lp, "private", "toy", logging=True)
    public_recipe = json.loads((public / "build-config.json").read_text())
    private_recipe = json.loads((private / "build-config.json").read_text())
    assert "LAVA_LOGGING" not in public_recipe["project_config"]["inject"]["CFLAGS"]
    assert "LAVA_LOGGING" in private_recipe["project_config"]["inject"]["CFLAGS"]
    assert (public / "build.sh").stat().st_mode & 0o111


def test_packaged_build_script_runs_without_installed_pyroclastic(tmp_path):
    config_dir = tmp_path / "target-config"
    config_dir.mkdir()
    package = tmp_path / "public"
    source = package / "src" / "toy"
    source.mkdir(parents=True)
    (source / "Makefile").write_text("all:\n\t@true\n")
    lp = NS(
        config_dir=config_dir,
        config={
            "make": "make",
            "install": 'mkdir -p {install_dir}/bin && printf "binary" > {install_dir}/bin/toy',
            "default": {"CFLAGS": "-O0", "CXXFLAGS": "-O0"},
            "inject": {"CFLAGS": "-O0", "CXXFLAGS": "-O0"},
        },
    )
    competition.write_build_recipe(package, lp, "public", "toy", logging=False)
    import subprocess
    subprocess.run(
        [str(package / "build.sh")], check=True, env={"PATH": os.environ["PATH"]},
    )
    assert (package / "lava-install" / "bin" / "toy").read_text() == "binary"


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
    assert captured['batch_size'] is None
    assert captured['min_validated'] == 1
    assert captured['bugtypes'] == 'ptr_add,rel_write,ret_buffer'
    assert captured['seed'] == 1
    assert captured['max_attempts'] == 3
    assert 'timeout' not in captured


def test_cli_validation_happens_before_generation(monkeypatch):
    monkeypatch.setattr(competition, 'generate', lambda args: pytest.fail('generation should not run'))
    with pytest.raises(SystemExit):
        main(['-p', 'toy', '--batch-size', '0'])
    with pytest.raises(SystemExit):
        main(['-p', 'toy', '--batch-size', '2', '--max-attempts', '1',
              '--min-validated', '3'])


def test_cli_allows_refill_yield_across_candidate_batches(monkeypatch, tmp_path):
    captured = {}
    monkeypatch.setattr(competition, 'generate', lambda args: captured.update(vars(args)))
    output = tmp_path / 'challenge'
    main([
        '-p', 'toy',
        '--output-dir', str(output),
        '--batch-size', '2',
        '--max-attempts', '2',
        '--min-validated', '3',
    ])
    assert captured['min_validated'] == 3
    assert captured['batch_size'] * captured['max_attempts'] == 4


def test_cli_does_not_accept_removed_generate_subcommand():
    with pytest.raises(SystemExit):
        main(['generate', '-p', 'toy'])


def test_default_output_dir_uses_date_and_project_name(tmp_path, monkeypatch):
    monkeypatch.setattr(competition.Path, 'home', lambda: tmp_path)
    assert competition.default_output_dir('toy', competition.date(2026, 12, 1)) == (
        tmp_path / 'rode0day' / '2026-12-01' / 'toy'
    )


def test_json_and_digest_helpers_accept_strings(tmp_path):
    path = tmp_path / 'manifest.json'
    competition.write_json(str(path), {'project': 'toy'})
    assert json.loads(path.read_text()) == {'project': 'toy'}
    assert competition.digest(str(path)) == hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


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
            'atp': {'file': 'src/a.c', 'line': 12},             'answer': 'crashes/42',
            'answer_sha256': 'abc', 'validated': True,
        },
        {
            'id': 43, 'key': 'rejected-key', 'type': 'REL_WRITE',
            'atp': {'file': 'src/b.c', 'line': 8},             'answer': 'crashes/43',
            'answer_sha256': 'def', 'validated': False,
        },
    ]
    competition.write_answer_key(path, 'toy', bugs)
    result = json.loads(path.read_text())
    assert result['project'] == 'toy'
    assert result['bugs'] == [{
        'id': 42, 'key': 'stable-key', 'type': 'PTR_ADD',
        'atp': {'file': 'src/a.c', 'line': 12},
        'answer': 'crashes/42', 'answer_sha256': 'abc',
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
