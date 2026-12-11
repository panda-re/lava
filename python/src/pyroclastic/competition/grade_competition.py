"""Grade competition inputs against the final public/private binaries."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
from typing import Any, Mapping

from ..utils.artifacts import digest


def process_crash(buf: str | bytes) -> list[int]:
    """
    Parse unique integer bug IDs from LAVALOG stderr or stdout text.
    Args:
        buf: The text buffer to parse for LAVALOG lines.
    Returns:
        A sorted list of unique integer bug IDs found in the buffer.
    """
    if isinstance(buf, bytes):
        buf = buf.decode("utf-8", errors="replace")
    ids = set()
    for line in buf.splitlines():
        match = re.match(r"^LAVALOG:\s*(\d+):", line)
        if match:
            ids.add(int(match.group(1)))
    return sorted(ids)


def execute(
    command: str,
    install_dir: str | Path,
    input_file: str | Path,
    timeout: float = 10,
    library_path: str = "",
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    """
    Run one target invocation with a process-group timeout.
    Args:
        command: The shell command to run, with placeholders for install_dir and input_file.
        install_dir: The path to the lava-install directory.
        input_file: The path to the input file to execute.
        timeout: The maximum time in seconds to allow the process to run.
        library_path: An optional LD_LIBRARY_PATH to set for the process.
        cwd: The working directory to run the command in. If None, defaults to install_dir.
    Returns:
        A dictionary containing the exit code, timeout status, crash status, stdout, and stderr of
    """
    install_dir = str(Path(install_dir).resolve())
    input_path = str(Path(input_file).resolve())
    rendered = command.format(
        install_dir=shlex.quote(install_dir),
        input_file=shlex.quote(input_path),
    )
    env = os.environ.copy()
    if library_path:
        env["LD_LIBRARY_PATH"] = library_path.format(install_dir=install_dir)
    process = subprocess.Popen(
        ["/bin/bash", "-c", rendered],
        cwd=cwd or install_dir,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate()

    return {
        "exit_code": process.returncode,
        "timeout": timed_out,
        "crashed": not timed_out and (process.returncode < 0 or 129 <= process.returncode <= 192),
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
    }


def verify_pair(
    command: str,
    public_install: str | Path,
    internal_install: str | Path,
    input_file: str | Path,
    expected_bug_id: int,
    timeout: float = 10,
    library_path: str = "",
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    """
    Require a public crash and matching private LAVALOG attribution.
    Args:
        command: The shell command to run, with placeholders for install_dir and input_file.
        public_install: The path to the public lava-install directory.
        internal_install: The path to the internal lava-install directory.
        input_file: The path to the input file to execute.
        expected_bug_id: The expected bug ID to match.  
        timeout: The maximum time in seconds to allow the process to run.
        library_path: An optional LD_LIBRARY_PATH to set for the process.
        cwd: The working directory to run the command in. If None, defaults to install_dir.
    Returns:
        A dictionary containing the verification results.
    """
    public_run = execute(command, public_install, input_file, timeout, library_path)
    internal_run = execute(command, internal_install, input_file, timeout, library_path)
    bug_ids = process_crash(internal_run["stdout"] + "\n" + internal_run["stderr"])
    accepted = (
        public_run["crashed"]
        and internal_run["crashed"]
        and bug_ids == [expected_bug_id]
    )
    return {
        "input_sha256": digest(input_file),
        "expected_bug_id": expected_bug_id,
        "public": public_run,
        "internal": internal_run,
        "observed_ids": bug_ids,
        "accepted": accepted,
    }


def verify_clean_input(
    command: str,
    public_install: str | Path,
    internal_install: str | Path,
    input_file: str | Path,
    expected_exit_code: int,
    timeout: float = 10,
    library_path: str = "",
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    """
    Require both variants to run a seed cleanly without a LAVALOG event.
    Args:
        command: The shell command to run, with placeholders for install_dir and input_file.
        public_install: The path to the public lava-install directory.
        internal_install: The path to the internal lava-install directory.
        input_file: The path to the input file to execute.
        expected_exit_code: The expected exit code to match.
        timeout: The maximum time in seconds to allow the process to run.
        library_path: An optional LD_LIBRARY_PATH to set for the process.
        cwd: The working directory to run the command in. If None, defaults to install_dir.
    Returns:
        A dictionary containing the verification results.
    """
    runs = {
        "public": execute(command, public_install, input_file, timeout, library_path, cwd),
        "internal": execute(command, internal_install, input_file, timeout, library_path, cwd),
    }
    valid = all(
        not run["timeout"]
        and run["exit_code"] == expected_exit_code
        and not process_crash(run["stdout"] + "\n" + run["stderr"])
        for run in runs.values()
    )
    return {
        "input_sha256": digest(input_file),
        "expected_exit_code": expected_exit_code,
        "runs": runs,
        "accepted": valid,
    }


def grade(
    project: Mapping[str, Any],
    install_dir: str | Path,
    input_file: str | Path,
    timeout: float = 10,
    library_path: str = "",
    manifest: Mapping[str, Any] | None = None,
    cwd: str | Path | None = None,
) -> dict[str, Any]:
    """
    Grade one input using its LAVALOG canary and optional private metadata.
    Args:
        project: The project configuration dictionary from the JSON file.
        install_dir: The path to the lava-install directory.
        input_file: The path to the input file to execute.
        timeout: The maximum time in seconds to allow the process to run.
        library_path: An optional LD_LIBRARY_PATH to set for the process.
        manifest: An optional private manifest for bug metadata.
        cwd: The working directory to run the command in. If None, defaults to install_dir.
    Returns:
        A dictionary containing the grading results, including observed bug IDs and credited bug ID.
    """
    run = execute(project["command"], install_dir, input_file, timeout, library_path, cwd)
    ids = sorted(set(process_crash(run["stdout"] + "\n" + run["stderr"])))
    bugs = {}
    if manifest:
        bugs = {bug["id"]: bug for bug in manifest.get("bugs", [])}
    known_ids = set(bugs) if bugs else None
    credited = ids[0] if (run["crashed"] and len(ids) == 1 and
                          (known_ids is None or ids[0] in known_ids)) else None
    return {
        "input_sha256": digest(input_file),
        "run": run,
        "observed_ids": ids,
        "credited_id": credited,
        "bug": bugs.get(credited),
    }


def main(argv: list[str] | argparse.Namespace | None = None) -> int:
    """CLI entry point; return zero only for exactly one credited known bug."""
    if isinstance(argv, argparse.Namespace):
        args = argv
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("project", type=Path, help="JSON project/challenge file")
        parser.add_argument("install_dir", help="Logging-enabled lava-install directory")
        parser.add_argument("input", type=Path, help="Input file to execute")
        parser.add_argument("--timeout", type=float)
        parser.add_argument("--library-path")
        parser.add_argument("--manifest", type=Path, help="Optional private manifest for bug metadata")
        args = parser.parse_args(argv)
    project = json.loads(args.project.read_text())
    manifest = json.loads(args.manifest.read_text()) if args.manifest else None
    timeout = args.timeout if args.timeout is not None else project.get("timeout", 10)
    library_path = args.library_path if args.library_path is not None else project.get("library_path", "")
    install_dir = args.install_dir
    result = grade(project, install_dir, args.input, timeout, library_path, manifest)
    print(json.dumps(result, indent=2))
    return 0 if result["credited_id"] is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
