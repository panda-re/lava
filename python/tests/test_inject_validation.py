"""Validation accepts the bug IDs returned by selection and resolves them once."""
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from pyroclastic.inject import inject
from pyroclastic.utils.database_types import AtpKind, Bug, BugKind, FileTaint


def test_seed_input_resolves_relative_and_legacy_paths_under_local_root(tmp_path):
    import hashlib

    input_root = tmp_path / "target_configs" / "toy" / "inputs"
    seed = input_root / "nested" / "seed"
    seed.parent.mkdir(parents=True)
    seed.write_bytes(b"seed contents")
    digest = hashlib.sha256(seed.read_bytes()).hexdigest()
    project = {"config_dir": str(input_root.parent)}

    def bug(filename):
        file_taint = SimpleNamespace(filename=filename, sha256=digest)
        return SimpleNamespace(
            id=42,
            trigger_relationship=SimpleNamespace(
                dua_relationship=SimpleNamespace(file_taint=file_taint)
            ),
        )

    assert inject.seed_input_for_bug(project, bug("nested/seed")) == str(seed)
    assert inject.seed_input_for_bug(
        project, bug("/hpc/work/target_configs/toy/inputs/nested/seed")
    ) == str(seed)


def test_unvalidated_manifest_entry_uses_local_relative_seed_path(tmp_path):
    import hashlib

    input_root = tmp_path / "target_configs" / "toy" / "inputs"
    seed = input_root / "nested" / "seed"
    seed.parent.mkdir(parents=True)
    seed.write_bytes(b"portable seed")
    digest = hashlib.sha256(seed.read_bytes()).hexdigest()
    location = SimpleNamespace(filename="source.c", begin=SimpleNamespace(line=3, column=4))
    file_taint = SimpleNamespace(
        filename="/hpc/work/target_configs/toy/inputs/nested/seed",
        sha256=digest,
        architecture="x86_64",
    )
    dua = SimpleNamespace(file_taint=file_taint, fake_dua=False)
    trigger = SimpleNamespace(
        dua_relationship=dua,
        selected=SimpleNamespace(low=0, high=4),
    )
    bug = SimpleNamespace(
        id=7,
        atp_relationship=SimpleNamespace(loc=location, type=AtpKind.FUNCTION_ARG),
        trigger_relationship=trigger,
        lval_relationship=SimpleNamespace(loc=location, ast_name="value"),
        type=BugKind.BUG_PTR_ADD,
        magic=1,
    )

    entry = inject.bug_manifest_entry(
        bug, None, {"config_dir": str(input_root.parent)}
    )

    assert entry["seed"] == "nested/seed"
    assert "/hpc/" not in entry["key"]


def test_seed_input_rejects_paths_outside_local_input_root(tmp_path):
    input_root = tmp_path / "inputs"
    input_root.mkdir()

    with pytest.raises(ValueError, match="escapes configured input directory"):
        FileTaint.resolve_input_path("../outside", input_root)


@pytest.mark.parametrize('original_exit', [0, 1])
def test_validate_bug_ids_resolves_objects_and_checks_each_seed_once(tmp_path, original_exit):
    import hashlib

    input_root = tmp_path / 'inputs'
    input_root.mkdir()
    seeds = [input_root / 'one', input_root / 'two']
    for seed in seeds:
        seed.write_bytes(b'input')
    inputs = [SimpleNamespace(filename=seed.name, command='tool {input_file}',
                              architecture='aarch64', complete=True,
                              sha256=hashlib.sha256(seed.read_bytes()).hexdigest())
              for index, seed in enumerate(seeds)]
    bugs = [SimpleNamespace(id=bug_id, extra_duas=[], execution=None, trigger_relationship=SimpleNamespace(
        dua_relationship=SimpleNamespace(inputfile=input_id + 1, file_taint=inputs[input_id])))
        for bug_id, input_id in [(11, 0), (12, 0), (13, 1)]]
    database = SimpleNamespace(session=Mock(), project=dict(qemu='aarch64', command='tool {input_file}'))
    database.session.query.return_value.filter.return_value.all.return_value = bugs
    paths = SimpleNamespace(bugs_install='/install')
    project = {'config_dir': str(tmp_path)}
    arguments = SimpleNamespace(exitCode=0)
    build = object()
    results = {}
    output = (b'normal output', b'')

    with patch.object(inject, 'run_modified_program', return_value=(original_exit, output)) as run, \
         patch.object(inject, 'Run'), \
         patch.object(inject, 'validate_bug', side_effect=lambda db, lp, project, bug, *args, **kwargs:
                      {'validated': bug.id != 12}) as validate:
        if original_exit:
            with pytest.raises(AssertionError):
                inject.validate_bugs([11, 12, 13], database, paths, project, [], build,
                                     arguments, bug_results=results)
            validate.assert_not_called()
            database.session.commit.assert_not_called()
            assert results == {}
        else:
            validated = inject.validate_bugs([11, 12, 13], database, paths, project, [], build,
                                            arguments, bug_results=results)
            assert validated == [11, 13]
            assert list(results) == [11, 12, 13]
            assert [call.args[3] for call in validate.call_args_list] == bugs
            assert all(call.args[6] == {1: output, 2: output} for call in validate.call_args_list)
            assert run.call_count == 2  # Two bugs share the first seed and command.
            assert [call.args[2] for call in run.call_args_list] == [str(seed) for seed in seeds]
            assert [call.kwargs['command'] for call in run.call_args_list] == [item.command for item in inputs]
            database.session.commit.assert_called_once()
        database.session.query.assert_called_once_with(Bug)
