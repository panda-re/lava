"""Artifact and execution utilities shared by the independent analysis helpers."""
from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import shlex
import signal
import string
import subprocess

from ...utils.artifacts import digest as sha256, write_json_atomic


def input_files(directory: str | Path) -> list[Path]:
    """Recursive, deterministic enumeration; manifests and temporary files aren't inputs."""
    directory = Path(directory).resolve()
    if not directory.is_dir():
        raise ValueError(f'Input directory does not exist: {directory}')
    return sorted(p for p in directory.rglob('*') if p.is_file()
                  and p.name != 'generated_inputs.jsonl' and not p.name.endswith('.tmp'))


def identity(path: str | Path) -> dict:
    path = Path(path).resolve()
    return {'path': str(path), 'sha256': sha256(path), 'size': path.stat().st_size}


def write_json(path: str | Path, value: dict) -> None:
    path = Path(path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(path, value, indent=2)


def check_output_path(path: str | Path, input_directories) -> None:
    """A report may never overwrite or become part of an analyzed input suite."""
    path = Path(path).resolve()
    for directory in input_directories:
        if path.is_relative_to(Path(directory).resolve()):
            raise ValueError('Write reports outside the original/generated input directories')


def execute(command, *, cwd, env, timeout):
    """Bound a target and its children, including children holding output pipes open."""
    with subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass  # The whole group may have exited at the timeout boundary.
            process.communicate()
            raise
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


@dataclass(frozen=True)
class RunSpec:
    """An argv template, never a shell command. Only {input_file} is substituted."""
    argv: tuple[str, ...]
    cwd: str = field(default_factory=os.getcwd)
    env: dict[str, str] = field(default_factory=dict)
    timeout: float = 30.0
    expected_exit: int = 0

    def __post_init__(self):
        if not self.argv or not all(isinstance(arg, str) for arg in self.argv) or self.timeout <= 0:
            raise ValueError('An argv and positive timeout are required')
        fields = [name for arg in self.argv for _, name, _, _ in string.Formatter().parse(arg)
                  if name is not None]
        if not fields or any(name != 'input_file' for name in fields):
            raise ValueError('argv must contain {input_file}; other format fields are unsupported')
        if any(arg in {'|', '||', '&&', ';', '>', '>>', '<'} for arg in self.argv):
            raise ValueError('Use an argv or explicit wrapper executable, not shell operators')
        if not Path(self.cwd).is_dir():
            raise ValueError(f'Working directory does not exist: {self.cwd}')

    def command(self, path: str | Path) -> list[str]:
        return [arg.format(input_file=str(Path(path).resolve())) for arg in self.argv]

    def metadata(self) -> dict:
        return {'argv': list(self.argv), 'cwd': str(Path(self.cwd).resolve()),
                'env': self.env, 'timeout': self.timeout, 'expected_exit': self.expected_exit}


def manifest_argv(command: str, install_dir: str | Path) -> tuple[str, ...]:
    """Split before substitution, so paths with spaces remain single arguments."""
    args = shlex.split(command)
    if any(any(op in arg for op in ('|', '>', '<', ';', '&&', '`', '$(')) for arg in args):
        raise ValueError('Shell command unsupported; supply --argv-json for a wrapper executable')
    return tuple(arg.replace('{install_dir}', str(Path(install_dir).resolve())) for arg in args)
