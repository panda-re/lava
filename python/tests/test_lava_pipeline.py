from contextlib import nullcontext
from types import SimpleNamespace

from pyroclastic import lava


def test_all_pipeline_resets_database_before_add_queries(monkeypatch, tmp_path):
    events = []
    args = SimpleNamespace(
        project_name="toy",
        reset=True,
        clean=True,
        add_queries=True,
        make=True,
        taint=True,
        sanitize=True,
        inject=None,
        force=True,
        atp_type=None,
    )
    paths = SimpleNamespace(
        config={"qemu": "x86_64"},
        output_dir=str(tmp_path / "target_injections"),
        logs_directory=tmp_path / "target_injections" / "toy" / "logs",
    )

    monkeypatch.chdir(tmp_path)
    (tmp_path / "host.json").touch()
    monkeypatch.setenv("POSTGRES_USER", "lava")
    monkeypatch.setenv("POSTGRES_PASSWORD", "test")
    monkeypatch.setattr(lava, "parse_lava_args", lambda: args)
    monkeypatch.setattr(lava, "LavaPaths", lambda _args: paths)
    monkeypatch.setattr(lava, "validate_input_transport", lambda _config: None)
    monkeypatch.setattr(lava, "reset", lambda *_args: events.append("reset"))
    monkeypatch.setattr(lava, "reset_database", lambda *_args: events.append("clean"))
    monkeypatch.setattr(lava, "step_add_queries", lambda *_args, **_kwargs: events.append("queries"))
    monkeypatch.setattr(lava, "make_panda", lambda *_args: events.append("make"))
    monkeypatch.setattr(lava.bug_mining, "run_taint_pipeline", lambda *_args: events.append("taint"))
    monkeypatch.setattr(lava, "log_to_file", lambda _log: nullcontext())
    monkeypatch.setattr(lava, "progress", lambda *_args: None)
    monkeypatch.setattr(lava, "tick", lambda: 0)
    monkeypatch.setattr(lava, "tock", lambda _start: 0)
    monkeypatch.setattr(lava, "print_tail", lambda *_args: None)

    lava.main()

    assert events == ["reset", "queries", "make", "taint"]
