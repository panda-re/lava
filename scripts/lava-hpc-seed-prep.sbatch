#!/usr/bin/env bash
#SBATCH --job-name=lava-seed-prep
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=1
#SBATCH --mem=48G
#SBATCH --time=1-00:00:00
#SBATCH --output=lava-seed-prep-%j.log

set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
source "$script_dir/lava-hpc-magmalyze-submit.sh"
lava_hpc_magmalyze_submit seed-prep "$@"
