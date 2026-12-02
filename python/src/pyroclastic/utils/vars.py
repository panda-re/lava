import json
import os
import argparse
import shlex
import subprocess
import sys
from pathlib import Path


class LavaPaths(object):
    def __init__(self, args: argparse.Namespace):
        self.config = parse_vars(args.project_name)
        self.name = self.config["name"] # Project name
        # Note that "output_dir" already includes the project name,
        # so we don't need to append it again here.
        self.project_dir = Path(self.config["output_dir"])
        self.config_dir = Path(self.config["config_dir"]).resolve()
        self.bugs_directory = self.project_dir / "bugs"
        self.logs_directory = self.project_dir / "logs"
        self.sql_file = Path(__file__).parent.parent / "data" / "lava.sql"
        tar_files = subprocess.check_output(['tar', 'tf', self.config['tarfile']], stderr=sys.stderr)
        self.tar_source_root = tar_files.decode().splitlines()[0].split(os.path.sep)[0]
        self.source_directory = self.project_dir / self.tar_source_root
        self.tar_to_unzip_path = Path(self.config["tarfile"])
        self.llvm_path = Path(self.config["llvm-dir"])

        # Used by the Coverage/Generate Inputs step
        self.generate_project_root_directory = Path(self.config['generation_dir']) / self.name
        self.generate_project_root_unpacked_tar_directory = self.generate_project_root_directory / self.tar_source_root
        self.generate_executable_install_dir = ''
        self.generate_directory_inputs_path = ''

        # Injection
        self.output_dir = self.config["output_dir"]
        self.lavadb = os.path.join(self.output_dir, 'lavadb')
        self.lava_tool = 'lavaTool'
        self.queries_build = os.path.join(self.output_dir, self.tar_source_root)
        self.bugs_top_dir = os.path.join(self.output_dir, 'bugs')
        self.bugs_parent = ''
        self.bugs_build = ''
        self.bugs_install = ''

    def set_bugs_parent(self, bugs_parent: str):
        assert self.bugs_top_dir == os.path.dirname(bugs_parent)
        self.bugs_parent = bugs_parent
        self.bugs_build = os.path.join(self.bugs_parent, self.tar_source_root)
        self.bugs_install = os.path.join(str(self.bugs_build), "lava-install")


def get_valid_architectures() -> list[str]:
    return ["x86_64", "aarch64", "arm", "i386"]


def validate_host(host: dict):
    # Path to binaries
    assert "tar_dir" in host
    # Path to configs
    assert "config_dir" in host
    # path to qemu exec (correct guest)
    assert "qemu" in host
    # path for input generation/coverage testing
    assert "generation_dir" in host
    assert host["qemu"] in get_valid_architectures()


def validate_project(project_dict: dict):
    # name of project
    assert "name" in project_dict
    # command line to run the target program (already instrumented with taint and attack queries)
    assert "command" in project_dict
    # path to tarfile for target (original source)
    assert "tarfile" in project_dict
    # namespace in db for prospective bugs
    assert "db" in project_dict


def get_project_env(llvm_dir: str, arch: str = "x86_64", mode: str = "default") -> dict:
    """
    Generate one of four build environments for the target architecture:
    default: base LAVA compiler/debug flags.
    inject: default plus relaxed pointer/integer conversion diagnostics.
    panda: default plus static compilation/linking for the guest.
    llvm_cov: default plus LLVM coverage instrumentation and runtime linking.

    "panda" mode's LDFLAGS carry both "-static" and "-all-static". Confirmed
    live: libtool's --mode=link silently swallows a bare "-static" -- it uses
    it internally to prefer a dependency's .a over its .la/.so (which DOES
    work), but never forwards "-static" itself to the real compiler/linker
    invocation, so system libraries (libc, libm, libpthread, ...) stay
    dynamically linked regardless. libtool's actual "statically link
    everything, including system libs" flag is "-all-static". For a
    non-libtool build "-all-static" is meaningless -- but confirmed live,
    clang treats it as a harmless unused-argument warning, not an error
    ("clang: warning: argument unused during compilation: '-all-static'",
    exit 0), so adding it unconditionally is safe for every target, libtool
    or not, without needing to track which is which. The point of any of
    this: the "panda" build step needs a genuinely static binary (PANDA guest
    VMs can't be assumed to have the target's shared libraries, and in
    practice usually run an older glibc than the host toolchain -- a
    dynamically-linked binary fails at the dynamic linker with "version
    'GLIBC_2.34' not found" before main() ever runs, silently: neither
    pandare's record_cmd() nor this project's own error checks recognize
    that message as a failure).
    """
    clang = os.path.join(llvm_dir, 'bin' , 'clang')
    clang_pp = os.path.join(llvm_dir, 'bin', 'clang++')

    # 1. Base flags common to ALL architectures
    base_cflags = [
        "-O0", "-DHAVE_CONFIG_H", "-g", "-gdwarf-2",
        "-fno-stack-protector", "-D_FORTIFY_SOURCE=0",
        "-I.", "-I..", "-I../include", "-I./src/",
        "-D_GNU_SOURCE",
        "-Wno-implicit-function-declaration",
        "-fno-omit-frame-pointer"
    ]

    # 2. Architecture-Specific Flags
    arch_flags = {
        "x86_64": [],
        "i386": ["-m32"],
        "arm": ["--target=arm-linux-gnueabi", "-marm", "-march=armv5t", "--gcc-toolchain=/usr"],
        "aarch64": ["--target=aarch64-linux-gnu", "-march=armv8-a", "--gcc-toolchain=/usr"]
    }

    # 3. Mode-Specific Flags
    mode_extras = {
        "default": [],
        # On injection step, we will mess with points, so we need this flag
        "inject": ["-Wno-int-conversion"],
        # When compiling for PANDA, we need to ensure static linking
        "panda": ["-static"],
        # Modern LLVM coverage (uses llvm_cov/llvm-profdata)
        "llvm_cov": ["-fprofile-instr-generate", "-fcoverage-mapping"]
    }

    # Build the final CFLAGS string
    if mode not in mode_extras:
        raise ValueError(f"Unknown build mode {mode!r}; expected one of {tuple(mode_extras)}")
    selected_mode_flags = mode_extras[mode]
    final_cflags = base_cflags + arch_flags.get(arch, []) + selected_mode_flags

    env = {
        'LAVA_PYTHON': sys.executable,
        'CC': clang,
        'CXX': clang_pp,
        'CFLAGS': " ".join(final_cflags),
        'CXXFLAGS': " ".join(final_cflags)
    }

    # If we are doing coverage, we often need to pass the same flags to the linker
    ldflags = []
    if mode == "llvm_cov":
        ldflags.extend(selected_mode_flags)
    elif mode == "panda":
        # Force the linker to strictly build a non-PIE, static executable (Add PIE later...?)
        # "-all-static" is what actually makes libtool-based builds static
        # (see the docstring above); unconditional because it's a no-op
        # warning, not an error, for non-libtool builds.
        ldflags.extend(["-static", "-all-static"])

    if ldflags:
        env['LDFLAGS'] = " ".join(ldflags)
    return env


def validate_build_flags(flags: dict) -> dict:
    """Project flags are trusted additions, appended after each phase's defaults."""
    if not isinstance(flags, dict):
        raise ValueError("build_flags must be an object of flag arrays")
    for key, values in flags.items():
        if key not in ("CFLAGS", "CXXFLAGS", "LDFLAGS"):
            raise ValueError(f"Unsupported build_flags key: {key}")
        if not isinstance(values, list) or any(not isinstance(v, str) or not v for v in values):
            raise ValueError(f"build_flags.{key} must be an array of nonempty strings")
    return flags


def append_build_flags(env: dict, flags: dict) -> dict:
    """Return a fresh environment; preserve compiler-token quoting and ordering."""
    result = env.copy()
    for key, values in flags.items():
        if values:
            result[key] = " ".join(filter(None, (result.get(key, ""), shlex.join(values))))
    return result


def prepare_project(project_data: dict, config_path: Path):
    """Run the project's own idempotent preflight before LavaPaths lists its tarball.

    The script owns target-specific decisions and may do nothing. No preparation
    is cached globally by LAVA. All paths passed to the script are absolute, and
    neither a database nor a compiler is required by this hook itself.
    """
    config_dir = Path(project_data["config_dir"]).resolve()
    script = config_dir / "prepare.sh"
    if not script.is_file():
        return
    tarfile = Path(project_data["tarfile"]).resolve()
    env = os.environ.copy()
    env.update(
        LAVA_PYTHON=sys.executable,
        LAVA_PROJECT_CONFIG=str(config_path.resolve()),
        LAVA_CONFIG_DIR=str(config_dir),
        LAVA_TARFILE=str(tarfile),
        LAVA_TAR_DIR=str(tarfile.parent),
        LAVA_INPUTS_DIR=str(config_dir / "inputs"),
    )
    print(f"Preparing project: {script}", flush=True)
    subprocess.run(["bash", str(script)], cwd=config_dir, env=env, check=True)


def parse_vars(project_name: str) -> dict:
    host_json_path = Path.cwd() / "host.json"
    with open(host_json_path, 'r') as f:
        host = json.load(f)

    try:
        validate_host(host)
    except AssertionError:
        print("Your host.json file is missing a required field")
        raise

    config_path = "{0}/{1}/{1}.json".format(host['config_dir'], project_name)
    if not os.path.isfile(config_path):
        raise RuntimeError("Could not find project config file at {}".format(config_path))

    with open(config_path, 'r') as host_f:
        project_data = json.load(host_f)

    build_flags = validate_build_flags(project_data.get("build_flags", {}))

    try:
        validate_project(project_data)
    except AssertionError as e:
        print("Your project config file is missing a required field:\n{}".format(e))
        raise

    project_data["host_path"] = host_json_path
    for field, prefix in [("tarfile", "tar_dir")]:
        project_data[field] = str(Path(host[prefix], project_data[field]).resolve())

    for field, suffix in [("db", "db_suffix")]:
        project_data[field] = project_data[field] + host[suffix]

    for field in ["inputs"]:
        if field not in project_data.keys():
            continue
        target_val = []
        for inp in project_data["inputs"]:
            target_val.append("{config_dir}/{name}/{field}".format(config_dir=host["config_dir"],
                                                                   name=project_data["name"], field=inp))
        project_data["inputs"] = target_val

    for field in ["injfixupsscript", "fixupsscript"]:
        if field not in project_data.keys():
            continue
        project_data[field] = ("{config_dir}/{name}/{field}".format(config_dir=host["config_dir"],
                                                                    name=project_data["name"], field=project_data[field]))

    # Database config
    project_data["database"] = host.get("host", "database")
    project_data["database_port"] = host.get("port", 5432)

    # Other config
    project_data["qemu"] = host["qemu"]
    project_data["generation_dir"] = host["generation_dir"]
    project_data["output_dir"] = os.path.join(host["output_dir"], project_data["name"])
    project_data["config_dir"] = str(Path(config_path).resolve().parent)
    project_data["debug"] = host.get("debug", False)
    if type(project_data["debug"]) is not bool:
        raise ValueError("debug must be a JSON boolean")

    # Replace format strings in project configs
    # the "install", if it needs an 'install_dir', gets set at run-time with configure step
    project_data["make"] = project_data.get("make", "make -j$(nproc)")
    project_data["install"] = project_data.get("install", "make install")
    project_data["llvm-dir"] = host.get("llvm", "/usr/lib/llvm-14")
    project_data["complete_rr"] = host.get("complete_rr", False)
    if type(project_data["complete_rr"]) is not bool:
        raise ValueError("complete_rr must be a JSON boolean")

    for mode in ("default", "inject", "panda", "llvm_cov"):
        project_data[mode] = append_build_flags(
            get_project_env(project_data["llvm-dir"], host["qemu"], mode), build_flags)
        if any(build_flags.values()):
            print(f"Project build flags ({mode}): " + " ".join(
                f"{flag}={project_data[mode].get(flag, '')!r}" for flag in build_flags))

    mining_defaults = {
        "max_liveness": 100000,
        "max_cardinality": 100,
        "max_tcn": 100,
        "max_lval_size": 100,
        "curtail": 0,  # DUA limit, with 0 for unlimited.
        "max_inputs": 0,  # Input file limit, with 0 for unlimited.
    }
    for key, default in mining_defaults.items():
        value = project_data.get(key, default)
        if type(value) is not int or value < 0:
            raise ValueError(f"{key} must be a non-negative integer")
        project_data[key] = value

    # Requires a later version of PANDA, allows for longer recording times
    recording_timeout = project_data.get("recording_timeout", 180)
    if recording_timeout is not None and (
        isinstance(recording_timeout, bool)
        or not isinstance(recording_timeout, (int, float))
        or recording_timeout <= 0
    ):
        raise ValueError("recording_timeout must be a positive number of seconds or null")
    project_data["recording_timeout"] = recording_timeout

    # By default LAVA uses file_taint, but some projects might use tainted_network.
    # So, this can capture that change
    project_data["network_taint"] = project_data.get("network_taint", False)
    if type(project_data["network_taint"]) is not bool:
        raise ValueError("network_taint must be a JSON boolean")

    # Force all chaff-bugs to DIV_ZERO for testing
    project_data["force_div_zero"] = project_data.get("force_div_zero", False)
    if type(project_data["force_div_zero"]) is not bool:
        raise ValueError("force_div_zero must be a JSON boolean")

    # Delete the PANDA Log/JSON upon finishing Database Insert
    project_data["delete_panda_log"] = project_data.get("delete_panda_log", False)
    if type(project_data["delete_panda_log"]) is not bool:
        raise ValueError("delete_panda_log must be a JSON boolean")

    # For now use 'lava1' to mean original LAVA
    project_data["lava_mode"] = host.get("lava_mode", "lava1")

    # Raw Makefile text appended (by configure_project(), before pre_make runs)
    # right after "./configure" produces a real Makefile. For targets whose own
    # build links multiple sources directly in one command with no per-file -c
    # (e.g. sqlite3: shell.c sqlite3.c -> one clang invocation, no object files)
    # -- compiledb can only record that as a single, multi-source
    # compile_commands.json entry, which clang tooling then refuses to process
    # ("expected exactly one compiler job"). Use this to add a target-specific
    # rule that compiles each leaf file to its own object first, then point
    # "make"/"pre_make" at that new target instead of the project's own.
    project_data["makefile_append"] = project_data.get("makefile_append", "")

    # Alternation-regex filter applied to the files read_compile_db() returns,
    # AFTER the real build -- matches either a directory component
    # (.../tool/...) or an exact trailing filename (.../pnglibconf.c), so one
    # setting covers both shapes of "this isn't real target source." compiledb
    # traces the *entire* dependency chain of whatever "make" target you give
    # it, including host-side build tools (sqlite's tool/lemon.c) and codegen
    # templates that were never meant to be parsed as standalone C (libpng's
    # pnglibconf.c, consumed by an awk script after -E, not compilable on its
    # own) -- neither is part of the compiled target program and neither
    # should get LAVA query/inject instrumentation. Empty by default (no
    # filtering).
    project_data["instrument_exclude_dirs"] = project_data.get("instrument_exclude_dirs", "")
    prepare_project(project_data, Path(config_path))
    return project_data
