#!/usr/bin/env bash
#SBATCH --job-name=lava-query-make
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=12:00:00
#SBATCH --output=lava-query-make-%j.log

set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$script_dir/lava-hpc-submit.sh"
lava_hpc_submit query-make "$@"
