"""Regression checks for input identity and repeat parsing."""
import json
import shlex
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from sqlalchemy.orm import configure_mappers
from pyroclastic.utils.database_types import Dua, FileTaint, SourceTrace
from pyroclastic.taint import find_bug_injection as fbi


@pytest.fixture
def inline_workers(monkeypatch):
    """Keep collaborator mocks visible while preserving child exit semantics.

    Real process isolation is exercised separately below.
    """
    from pyroclastic.taint import bug_mining
    workers = []

    class Worker:
        def __init__(self, *, target):
            self.target = target
            self.exitcode = None
            self.error = None
            workers.append(self)

        def start(self):
            try:
                self.target()
            except BaseException as exc:
                self.error = exc
                self.exitcode = 1
            else:
                self.exitcode = 0

        def join(self):
            assert self.exitcode is not None

    monkeypatch.setattr(bug_mining.multiprocessing, 'get_context',
                        lambda method: SimpleNamespace(Process=Worker))
    return workers


def test_trace_relationship_is_scoped_to_file_taint():
    configure_mappers()
    join = str(Dua.source_trace_relationship.property.primaryjoin)
    assert 'dua.inputfile = sourcetrace.file_taint' in join
    constraint = next(c for c in SourceTrace.__table__.constraints if c.name == 'SourceTraceUniq')
    assert {c.name for c in constraint.columns} == {'file_taint', 'index'}


def test_input_identity_includes_path_hash_and_command():
    constraint = next(c for c in FileTaint.__table__.constraints if c.name == 'FileTaintUniq')
    assert {c.name for c in constraint.columns} == {'filename', 'sha256', 'command', 'architecture'}


def test_input_identity_is_relative_and_stable_across_workspace_roots(tmp_path):
    roots = [tmp_path / "server" / "inputs", tmp_path / "laptop" / "inputs"]
    for root in roots:
        (root / "nested").mkdir(parents=True)
        (root / "nested" / "seed").write_bytes(b"same seed")
        (root / "other").mkdir()
        (root / "other" / "seed").write_bytes(b"same seed")

    identities = [
        FileTaint.identity(root / "nested" / "seed", "tool {input_file}", "x86_64", root)
        for root in roots
    ]

    assert identities[0] == identities[1]
    assert identities[0]["filename"] == "nested/seed"
    other = FileTaint.identity(
        roots[0] / "other" / "seed", "tool {input_file}", "x86_64", roots[0]
    )
    assert other["filename"] == "other/seed"
    assert other["sha256"] == identities[0]["sha256"]


def test_legacy_absolute_filetaint_is_found_after_workspace_relocation(tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    engine = create_engine("sqlite://")
    FileTaint.__table__.create(engine)
    input_root = tmp_path / "laptop" / "target_configs" / "toy" / "inputs"
    seed = input_root / "nested" / "seed"
    seed.parent.mkdir(parents=True)
    seed.write_bytes(b"same seed")
    identity = FileTaint.identity(seed, "tool {input_file}", "x86_64", input_root)
    legacy = FileTaint(
        id=1,
        **{
            **identity,
            "filename": "/hpc/work/target_configs/toy/inputs/nested/seed",
        },
        complete=True,
    )

    with Session(engine) as session:
        session.add(legacy)
        session.commit()
        found = FileTaint.find_existing(session, identity, input_root)
        assert found is not None
        assert found.id == 1
        assert session.query(FileTaint).count() == 1


def test_labelset_lookup_includes_input():
    fbi.ptr_to_labelset.clear()
    try:
        with patch.object(fbi, 'get_or_create', return_value=Mock()) as lookup:
            fbi.update_unique_taint_sets({'ptr': '0x12', 'label': ['0x1']}, Mock(),
                                         {'file_taint_id': 7, 'debug': False})
            assert lookup.call_args.kwargs['inputfile'] == 7
            assert 'inputfile' not in lookup.call_args.kwargs['defaults']
    finally:
        fbi.ptr_to_labelset.clear()


def test_snapshots_keep_first_equal_instruction_checkpoint():
    fbi.liveness_by_file.clear()
    fbi.last_snapshotted_instr = -1
    fbi.liveness_by_file['/seed/one'] = fbi.LivenessCounts({3: 2})
    try:
        session = Mock(info={})
        fbi.save_liveness_to_db(session, 10)
        fbi.save_liveness_to_db(session, 10)
        session.connection.return_value.execute.assert_called_once()
        assert session.connection.return_value.execute.call_args.args[1] == [
            dict(inputfile='/seed/one', label=3, atp_instr=10, liveness_count=2)]
    finally:
        fbi.liveness_by_file.clear()
        fbi.last_snapshotted_instr = -1


def test_completed_input_skips_panda_and_copy(tmp_path):
    from pyroclastic.taint import bug_mining
    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    (inputs / 'seed').write_bytes(b'input')
    database = Mock()
    database.session.query.return_value.filter_by.return_value.first.return_value = Mock(complete=True)
    project = {'config_dir': str(tmp_path), 'output_dir': str(tmp_path / 'output'),
               'command': '{install_dir}/bin/tool --input {input_file} --flag', 'qemu': 'i386'}
    with patch.object(bug_mining, 'LavaDatabase') as db, patch.object(bug_mining, 'Panda') as panda:
        db.return_value.__enter__.return_value = database
        bug_mining.run_taint_pipeline(project)
        panda.assert_not_called()
        database.session.add.assert_not_called()
        assert not (tmp_path / 'output').exists()


def test_new_input_tracks_path_hash_and_raw_command_without_archiving(tmp_path, monkeypatch, inline_workers):
    import hashlib
    from pyroclastic.taint import bug_mining
    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    source = inputs / 'seed with spaces'
    source.write_bytes(b'input')
    output = tmp_path / 'output'
    output.mkdir()
    database = Mock()
    database.session.query.return_value.filter_by.return_value.first.return_value = None
    database.session.query.return_value.filter_by.return_value.all.return_value = []
    project = {'config_dir': str(tmp_path), 'output_dir': str(output), 'name': 'test',
               'tarfile': 'target.tar', 'command': '{install_dir}/bin/tool --input {input_file} --flag',
               'qemu': 'i386'}
    monkeypatch.chdir(tmp_path)
    with patch.object(bug_mining, 'LavaDatabase') as db, \
         patch.object(bug_mining.subprocess, 'check_output', return_value=b'target/\n'), \
         patch.object(bug_mining, 'Panda', side_effect=RuntimeError('stop before recording')):
        db.return_value.__enter__.return_value = database
        with pytest.raises(RuntimeError, match=r'Taint pipeline failed.*exit 1'):
            bug_mining.run_taint_pipeline(project)
    assert str(inline_workers[0].error) == 'stop before recording'
    row = database.session.add.call_args.args[0]
    assert row.filename == 'seed with spaces'
    assert row.sha256 == hashlib.sha256(b'input').hexdigest()
    assert row.command == project['command']
    assert row.complete is False
    assert not (output / 'mined-inputs').exists()
    assert source.read_bytes() == b'input'


def test_record_filters_inputs_and_parse_reuses_log_without_panda(tmp_path, monkeypatch, inline_workers):
    from pyroclastic.taint import bug_mining
    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    (inputs / 'done').write_bytes(b'old')
    source = inputs / 'new input'
    source.write_bytes(b'new')
    output = tmp_path / 'output'
    output.mkdir()
    database = Mock()

    def query_for_identity(**identity):
        query = Mock()
        query.first.return_value = Mock(complete=True) if identity.get('filename') == 'done' else None
        query.all.return_value = []
        return query

    database.session.query.return_value.filter_by.side_effect = query_for_identity
    project = dict(config_dir=str(tmp_path), output_dir=str(output), name='test',
                   tarfile='target.tar', command='{install_dir}/bin/tool --input {input_file} --flag',
                   qemu='i386', complete_rr=False, lava_mode='lava1', delete_panda_log=False)
    panda = Mock()
    panda.run.side_effect = lambda: panda.queue_blocking.call_args.args[0]()
    monkeypatch.chdir(tmp_path)
    with patch.object(bug_mining, 'LavaDatabase') as db, \
         patch.object(bug_mining.subprocess, 'check_output', return_value=b'target/\n'), \
         patch.object(bug_mining, 'Panda', return_value=panda) as factory, \
         patch.object(bug_mining, 'parse_panda_log') as parse, \
         patch.object(bug_mining, 'dua_sanitize'), \
         patch.object(bug_mining, 'record_injectable_bugs_offline'), \
         patch.object(bug_mining, 'print_bug_stats'), patch.object(bug_mining, 'print_phase2_stats'):
        db.return_value.__enter__.return_value = database
        bug_mining.run_taint_pipeline(project, steps=['record'])
        factory.assert_called_once()
        command = panda.record_cmd.call_args.kwargs['guest_command']
        guest_input = output / 'target' / 'lava-install' / 'inputs' / source.name
        assert shlex.split(command) == [str(output / 'target/lava-install/bin/tool'),
                                        '--input', str(guest_input), '--flag']
        assert panda.record_cmd.call_args.kwargs['recording_name'] == str(
            output / 'panda_logs/i386-new_input')
        assert guest_input.read_bytes() == b'new'
        assert not (guest_input.parent / 'done').exists()
        log = output / 'panda_logs/i386-new_input.json'
        log.write_text('[]')
        bug_mining.run_taint_pipeline(project, steps=['parse'])
        factory.assert_called_once()  # Parsing must not open PANDA's QCOW.
        log_path = parse.call_args.args[0]
        bug_mining.run_taint_pipeline(project, steps=['parse'])
        assert parse.call_args.args[0] == log_path

        assert log_path == str(log)
        assert panda.run.call_count == 1
        panda.run_replay.assert_not_called()
        assert len(inline_workers) == 3



@pytest.mark.parametrize('malformed', [False, True])
def test_import_marks_only_observed_inputs_complete_atomically(tmp_path, monkeypatch, malformed):
    import json
    from contextlib import contextmanager
    from types import SimpleNamespace
    import ijson
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    engine = create_engine('sqlite://')
    FileTaint.__table__.create(engine)
    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    (inputs / 'nested').mkdir()
    for key in ('nested/one', 'two', 'unseen'):
        (inputs / key).write_text(key)
    with Session(engine) as session:
        session.add_all([FileTaint(id=i, **FileTaint.identity(
            inputs / key, 'tool {input_file}', 'i386', inputs), complete=False)
                         for i, key in enumerate(('nested/one', 'two', 'unseen'), start=1)])
        session.commit()
    frame = dict(fileCallee='/src/tool.c', functionNameCallee='tool!parse')
    events = [dict(dwarf2Call=frame)] + [
        dict(fileTaintMatch=dict(filename='/guest/lava-install/inputs/nested/one'))
    ] * 20 + [
              dict(sourceTraceId={}), dict(fileTaintMatch=dict(filename='/guest/two')),
              dict(sourceTraceId={}), dict(dwarf2Ret=frame), dict(sourceTraceId={})]
    encoded = json.dumps(events)
    log = tmp_path / 'queries.json'
    log.write_text(encoded[:-1] + ', {' if malformed else encoded)
    (tmp_path / 'lavadb').write_text('')
    monkeypatch.setenv('POSTGRES_USER', 'test')
    monkeypatch.setenv('POSTGRES_PASSWORD', 'test')
    scopes = []
    stacks = []
    # A new import must discard any stack left by a previous parse.
    fbi.current_call_stack[:] = [('/stale.c', 'stale')]

    def capture_trace(ple, lava_db, session, index, scope):
        scopes.append((index, scope))
        stacks.append(list(fbi.current_call_stack))

    monkeypatch.setattr(fbi, 'record_trace', capture_trace)

    @contextmanager
    def database(project):
        with Session(engine) as session:
            yield SimpleNamespace(session=session)

    monkeypatch.setattr(fbi, 'LavaDatabase', database)
    identity = Mock(wraps=FileTaint.identity)
    monkeypatch.setattr(FileTaint, 'identity', identity)
    project = dict(output_dir=str(tmp_path), config_dir=str(tmp_path), command='tool {input_file}', qemu='i386')
    if malformed:
        with pytest.raises(ijson.JSONError):
            fbi.parse_panda_log(str(log), project)
    else:
        fbi.parse_panda_log(str(log), project)
    with Session(engine) as session:
        completed = dict(session.execute(select(FileTaint.id, FileTaint.complete)).all())
    assert completed == {1: not malformed, 2: not malformed, 3: False}
    assert scopes == [(0, 1), (0, 2), (1, 2)]
    assert stacks == [[('/src/tool.c', 'tool!parse')]] * 2 + [[]]
    assert project["file_taint_id"] == 2
    assert "input_file" not in project
    assert identity.call_count == 2  # Repeated opens must not rehash the corpus.


def test_atp_identity_is_static_and_execution_owns_context():
    from pyroclastic.utils.database_types import AttackPoint, AtpExecution, CallTrace
    constraint = next(c for c in AttackPoint.__table__.constraints if c.name == 'AttackPointUniq')
    assert {c.name for c in constraint.columns} == {
        'loc_filename', 'loc_begin_line', 'loc_begin_column',
        'loc_end_line', 'loc_end_column', 'type'}
    for field in ('calltrace', 'stack_offset', 'trace_index'):
        assert field not in AttackPoint.__table__.columns
        assert field in AtpExecution.__table__.columns
    assert 'file_taint' not in AttackPoint.__table__.columns
    assert {c.name for c in CallTrace.__table__.columns} == {'id', 'caller', 'file'}


def test_chaff_injection_uses_the_selected_execution_call_stack(tmp_path):
    from types import SimpleNamespace
    from pyroclastic.inject.dataflow import genFnTraceHelper
    from pyroclastic.utils.database_types import Bug, CallTrace
    bugs = [SimpleNamespace(atp=1, execution=SimpleNamespace(calltrace=[11, 22])),
            SimpleNamespace(atp=1, execution=SimpleNamespace(calltrace=[33]))]
    traces = {
        11: SimpleNamespace(caller='target!second'),
        22: SimpleNamespace(caller='target!first'),
        33: SimpleNamespace(caller='target!indirect'),
    }
    bug_query = Mock()
    bug_query.filter.return_value = bug_query
    bug_query.all.return_value = bugs
    db = SimpleNamespace(session=SimpleNamespace(query=lambda model:
        bug_query if model is Bug else SimpleNamespace(get=traces.get)))
    whitelist = tmp_path / 'whitelist'
    whitelist.write_text('NOFILENAME df baseline\n')
    combined = {
        'fundefs': ['first', 'second'],
        'fpas': ['indirect'],
        'calls': {'first': ['static_caller']},
    }
    genFnTraceHelper(db, [1, 2], str(whitelist), combined)
    assert whitelist.read_text().splitlines() == [
        'NOFILENAME df baseline',
        'NOFILENAME df first',
        'NOFILENAME root second', 'NOFILENAME root indirect',
        'NOFILENAME root static_caller', 'NOFILENAME addvar first']


@pytest.mark.parametrize('mode', ['lava1', 'lava2'])
@pytest.mark.parametrize('architecture', ['i386', 'x86_64', 'arm', 'aarch64'])
def test_generation_filters_current_command_without_option(mode, architecture):
    from types import SimpleNamespace
    from pyroclastic.taint import generate_bugs
    query = Mock()
    for method in ('join', 'filter', 'distinct', 'order_by', 'options'):
        getattr(query, method).return_value = query
    query.all.return_value = []
    session = Mock()
    session.query.return_value = query
    with patch.object(generate_bugs, 'LavaDatabase') as database:
        database.return_value.__enter__.return_value = SimpleNamespace(session=session)
        getattr(generate_bugs, '_record_injectable_bugs_offline_' + mode)(
            {'command': 'tool {input_file}', 'qemu': architecture})
    predicates = query.filter.call_args.args
    assert any('filetaint.command' in str(predicate) and
               predicate.right.value == 'tool {input_file}' for predicate in predicates)
    assert any('filetaint.complete IS true' in str(predicate) for predicate in predicates)
    assert any('filetaint.architecture' in str(predicate) and
               predicate.right.value == architecture for predicate in predicates)


@pytest.mark.parametrize('steps', [None, ['parse'], ['record'], ['replay']])
def test_precomputed_json_requires_explicit_parse_to_avoid_qcow_download(tmp_path, monkeypatch, steps, inline_workers):
    from pyroclastic.taint import bug_mining
    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    (inputs / 'seed').write_bytes(b'input')
    output = tmp_path / 'output'
    output.mkdir()
    log = output / 'panda_logs/x86_64-seed.json'
    log.parent.mkdir()
    log.write_text('[]')
    database = Mock()
    database.session.query.return_value.filter_by.return_value.first.return_value = None
    database.session.query.return_value.filter_by.return_value.all.return_value = []
    project = dict(config_dir=str(tmp_path), output_dir=str(output), name='test',
                   tarfile='target.tar', command='tool {input_file}', qemu='x86_64', lava_mode='lava1', delete_panda_log=False)
    monkeypatch.chdir(tmp_path)
    with patch.object(bug_mining, 'LavaDatabase') as db, \
         patch.object(bug_mining.subprocess, 'check_output', return_value=b'target/\n'), \
         patch.object(bug_mining, 'Panda', side_effect=RuntimeError('PANDA would download QCOW')) as panda, \
         patch.object(bug_mining, 'parse_panda_log') as parse, \
         patch.object(bug_mining, 'dua_sanitize'), \
         patch.object(bug_mining, 'record_injectable_bugs_offline'), \
         patch.object(bug_mining, 'print_bug_stats'), patch.object(bug_mining, 'print_phase2_stats'):
        db.return_value.__enter__.return_value = database
        if steps != ['parse']:
            with pytest.raises(RuntimeError, match=r'Taint pipeline failed.*exit 1'):
                bug_mining.run_taint_pipeline(project, steps=steps)
            panda.assert_called_once()
            assert str(inline_workers[0].error) == 'PANDA would download QCOW'
            parse.assert_not_called()
        else:
            bug_mining.run_taint_pipeline(project, steps=steps)
            panda.assert_not_called()
            parse.assert_called_once_with(str(log), project)


def test_each_recording_uses_a_fresh_child_process(tmp_path, monkeypatch):
    """Use real forks: VM construction must happen in distinct child PIDs."""
    import os
    from pyroclastic.taint import bug_mining

    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    for name in ('seed one.bin', 'seed-two.bin'):
        (inputs / name).write_bytes(name.encode())
    output = tmp_path / 'output'
    output.mkdir()
    events = tmp_path / 'recordings.jsonl'
    project = dict(config_dir=str(tmp_path), output_dir=str(output), name='test',
                   tarfile='target.tar', command='{install_dir}/bin/tool {input_file}',
                   qemu='x86_64', complete_rr=False)
    database = Mock()
    database.session.query.return_value.filter_by.return_value.first.return_value = None
    database.session.query.return_value.filter_by.return_value.all.return_value = []

    def create_panda(**kwargs):
        panda = Mock()
        panda.run.side_effect = lambda: panda.queue_blocking.call_args.args[0]()

        def record(**record_args):
            with events.open('a') as stream:
                stream.write(json.dumps(dict(pid=os.getpid(), **record_args)) + '\n')
        panda.record_cmd.side_effect = record
        return panda

    with patch.object(bug_mining, 'LavaDatabase') as db, \
         patch.object(bug_mining.subprocess, 'check_output', return_value=b'target/\n'), \
         patch.object(bug_mining, 'Panda', side_effect=create_panda) as factory:
        db.return_value.__enter__.return_value = database
        bug_mining.run_taint_pipeline(project, steps=['record'])
        factory.assert_not_called()  # PANDA is never constructed in the parent.

    records = [json.loads(line) for line in events.read_text().splitlines()]
    assert len(records) == 2
    assert len({record['pid'] for record in records}) == 2
    assert all(record['pid'] != os.getpid() for record in records)
    assert {record['recording_name'] for record in records} == {
        str(output / 'panda_logs/x86_64-seed_one'),
        str(output / 'panda_logs/x86_64-seed-two'),
    }
    for record in records:
        command = shlex.split(record['guest_command'])
        assert command[0] == str(output / 'target/lava-install/bin/tool')
        assert command[1] in {str(output / 'target/lava-install/inputs' / name)
                              for name in ('seed one.bin', 'seed-two.bin')}


def test_missing_per_input_json_stops_worker(tmp_path, inline_workers):
    from pyroclastic.taint import bug_mining

    inputs = tmp_path / 'inputs'
    inputs.mkdir()
    (inputs / 'seed.bin').write_bytes(b'input')
    output = tmp_path / 'output'
    output.mkdir()
    database = Mock()
    database.session.query.return_value.filter_by.return_value.first.return_value = None
    database.session.query.return_value.filter_by.return_value.all.return_value = []
    project = dict(config_dir=str(tmp_path), output_dir=str(output), name='test',
                   tarfile='target.tar', command='tool {input_file}', qemu='x86_64')
    with patch.object(bug_mining, 'LavaDatabase') as db, \
         patch.object(bug_mining.subprocess, 'check_output', return_value=b'target/\n'), \
         patch.object(bug_mining, 'Panda') as panda, \
         patch.object(bug_mining, 'parse_panda_log') as parse:
        db.return_value.__enter__.return_value = database
        with pytest.raises(RuntimeError, match=r'Taint pipeline failed.*exit 1'):
            bug_mining.run_taint_pipeline(project, steps=['parse'])
        assert isinstance(inline_workers[0].error, FileNotFoundError)
        panda.assert_not_called()
        parse.assert_not_called()
