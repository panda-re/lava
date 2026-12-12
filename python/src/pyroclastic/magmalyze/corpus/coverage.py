"""
This module provides functionality to calculate code coverage for a given LAVA project using LLVM's coverage tools.
It assumes that the project has been compiled with coverage instrumentation and that the necessary LLVM tools are available
in the system's PATH. The coverage is calculated by executing the instrumented binary with all provided inputs,
collecting the coverage data, and generating a report. The overall line coverage percentage is extracted from
the report and returned.
"""
import os
import sys
import argparse
from pathlib import Path
import shutil
import shlex
import re
import subprocess
from ...utils.vars import LavaPaths
from ...utils.funcs import unpack_tar, configure_project, make_and_install


def setup(lava_path: LavaPaths) -> None:
    """
    Copy the inputs folder from the config_dir into the `target_generation`/<project> folder.
    We use this so when we generate new inputs, it is in target_generation/<project>/inputs folder
    Args:
        lava_path: a Class holding all paths in the LAVA project
    Returns:
        None.
    """
    # 1. Setup Directories
    if not lava_path.generate_project_root_directory.exists():
        lava_path.generate_project_root_directory.mkdir(parents=True)

    os.chdir(lava_path.generate_project_root_directory)
    unpack_tar(lava_path)

    print(f"Changing to source directory to {lava_path.generate_project_root_unpacked_tar_directory}")
    os.chdir(lava_path.generate_project_root_unpacked_tar_directory)


def compile(lava_path: LavaPaths, coverage: bool = False) -> None:
    """
    Compiles the project using `make` and installs it.
    Args:
        lava_path: a Class holding all paths in the LAVA project
        coverage: if True, use coverage environment variables for compilation.
    Returns:
        None.
    """
    if coverage:
        lava_path.generate_executable_install_dir = configure_project(lava_path, environment='llvm_cov', main_directory=str(lava_path.generate_project_root_unpacked_tar_directory))
        make_and_install(lava_path, environment='llvm_cov', main_directory=str(lava_path.generate_project_root_unpacked_tar_directory))
    else:
        lava_path.generate_executable_install_dir = configure_project(lava_path, main_directory=str(lava_path.generate_project_root_unpacked_tar_directory))
        make_and_install(lava_path, main_directory=str(lava_path.generate_project_root_unpacked_tar_directory))

    # Copy the inputs from the original project to the generation folder to make new inputs
    input_file_directory = os.path.abspath(os.path.join(lava_path.config["config_dir"], "inputs"))
    lava_path.generate_directory_inputs_path = os.path.join(lava_path.generate_executable_install_dir, 'inputs')
    if os.path.exists(lava_path.generate_directory_inputs_path):
        shutil.rmtree(lava_path.generate_directory_inputs_path)
    shutil.copytree(input_file_directory, lava_path.generate_directory_inputs_path)


def get_coverage(lava_path: LavaPaths) -> float:
    """
    Build with LLVM coverage instrumentation and summarize the input corpus with llvm-cov.

    Args:
        lava_path: a Class holding all paths in the LAVA project
    Returns:
        float: The calculated overall line coverage percentage, or -1.0 if calculation fails.
    """
    compile(lava_path, coverage=True)
    print(f"[*] Executing binary with inputs to collect LLVM coverage data...")

    # Modern LLVM coverage uses environment variables to define output paths
    # We'll collect all raw profiles in a temporary folder
    raw_profile_dir = os.path.join(lava_path.generate_project_root_directory, "profraw")
    if os.path.exists(raw_profile_dir):
        shutil.rmtree(raw_profile_dir)
    os.makedirs(raw_profile_dir)

    # Set the pattern for raw profile output
    # %p expands to the process ID for each run.
    profile_env = os.environ.copy()
    profile_env["LLVM_PROFILE_FILE"] = os.path.join(raw_profile_dir, "data-%p.profraw")

    # --- Step 1: Execute binary with all inputs to generate .profraw files ---
    for input_filename in os.listdir(lava_path.generate_directory_inputs_path):
        input_path = os.path.join(lava_path.generate_directory_inputs_path, input_filename)
        if os.path.isfile(input_path):
            # Using the compiled binary from the installation path
            target_command = lava_path.config['command'].format(
                install_dir=shlex.quote(str(lava_path.generate_executable_install_dir)),
                input_file=shlex.quote(input_path)
            ).strip()

            print(f"    - Running {target_command}")
            try:
                subprocess.run(target_command.split(),
                                cwd=lava_path.generate_project_root_directory,
                                env=profile_env,
                                capture_output=True, text=True, check=False)
            except Exception as error:
                print(f"[-] Error running coverage execution: {error}")

    # --- Step 2: Merge raw profiles using llvm-profdata ---
    llvm_profdata_path = os.path.join(lava_path.config['llvm-dir'], "bin", "llvm-profdata")
    llvm_cov_path = os.path.join(lava_path.config['llvm-dir'], "bin", "llvm-cov")
    merged_profile_path = os.path.join(lava_path.generate_project_root_directory, "coverage.profdata")

    print(f"[*] Merging profraw files into {merged_profile_path}...")
    try:
        # Note: globbing *.profraw needs a shell or manual expansion
        import glob
        raw_profile_paths = glob.glob(os.path.join(raw_profile_dir, "*.profraw"))

        if not raw_profile_paths:
            print("[-] Error: No .profraw files were generated. Did the binary run correctly?")
            return -1.0

        # Construct command list: [tool, merge, -sparse, file1, file2, ..., -o, output]
        merge_profiles_command = [llvm_profdata_path, "merge", "-sparse"] + raw_profile_paths + ["-o", merged_profile_path]

        # Execute without shell=True for a list of arguments
        subprocess.run(merge_profiles_command, check=True, capture_output=True, text=True)
    except subprocess.CalledProcessError as error:
        print(f"[-] Error merging profile data: {error}")
        return -1.0

    # --- Step 3: Generate HTML report using llvm-cov ---
    # We need the path to the actual instrumented binary to read coverage mapping
    instrumented_binary = lava_path.config['command'].format(
        install_dir=str(lava_path.generate_executable_install_dir),
        input_file=""
        ).split()[0].strip()

    html_report_dir = os.path.join(lava_path.generate_project_root_directory, "html")
    html_report_command = [
        llvm_cov_path, "show",
        instrumented_binary,
        "-instr-profile=" + merged_profile_path,
        "-format=html",
        "-output-dir=" + html_report_dir,
        "-show-line-counts-or-regions",
        "-show-instantiations"
    ]

    print(f"[*] Generating HTML report via llvm-cov...")
    try:
        subprocess.run(html_report_command, check=True)
        print(f"[+] HTML coverage report generated: file://{os.path.abspath(os.path.join(html_report_dir, 'index.html'))}")
    except subprocess.CalledProcessError as error:
        print(f"[-] Error generating HTML report: {error}")
        return -1.0

    # --- Step 4: Parse overall coverage percentage ---
    summary_command = [
        llvm_cov_path, "report",
        instrumented_binary,
        "-instr-profile=" + merged_profile_path
    ]

    try:
        report_result = subprocess.run(summary_command, capture_output=True, text=True, check=True)
        print(report_result.stdout)

        # Extract TOTAL percentage from the last line of the report
        # Usually looks like: TOTAL 23 12 52.17%
        report_lines = report_result.stdout.strip().split('\n')
        if report_lines:
            summary_line = report_lines[-1]
            percentage_match = re.search(r'(\d+\.\d+)%', summary_line)
            if percentage_match:
                line_coverage = float(percentage_match.group(1))
                return line_coverage
    except Exception as error:
        print(f"[-] Could not parse coverage summary: {error}")

    return -1.0


def main() -> None:
    """
    Main function to handle command-line arguments and initiate the coverage calculation process.
    This function expects a LAVA project name to be provided via command-line arguments.
    It checks for the existence of a local host.json configuration file, sets up the necessary paths
    And directories, compiles the project with coverage instrumentation, executes the binary with all inputs,
    and finally calculates and reports the overall line coverage percentage.
    Args:
        None.
    Returns:
        None.
    """
    parser = argparse.ArgumentParser(description="Calculate code coverage using LLVM-COV.")
    parser.add_argument("--project", "-p", required=True, dest="project_name", help="Provide the LAVA project name")
    args = parser.parse_args()

    # Check for existence of local host.json. If it doesn't exist, prompt the user to create one and exit.
    current_workspace = Path.cwd()
    local_config_path = current_workspace / "host.json"
    if not local_config_path.is_file():
        print(f"[!] No local host.json found in {current_workspace}. Run `lava-init` on this workspace.")
        sys.exit(1)

    lava_paths = LavaPaths(args)
    setup(lava_paths)
    coverage_percentage = get_coverage(lava_paths)

    if coverage_percentage >= 0:
        print(f"\nFinal calculated coverage: {coverage_percentage:.2f}%")
    else:
        print("\nCoverage calculation failed.")


if __name__ == '__main__':
    main()
