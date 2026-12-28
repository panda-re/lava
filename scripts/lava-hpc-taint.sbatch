#!/usr/bin/env bash
#SBATCH --job-name=lava-taint
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=2
#SBATCH --mem=100G
#SBATCH --time=1-00:00:00
#SBATCH --output=lava-taint-%j.log

set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$script_dir/lava-hpc-submit.sh"
lava_hpc_submit taint "$@"
