#!/usr/bin/env bash
#SBATCH --job-name=lava-query-make
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=12:00:00
#SBATCH --output=lava-query-make-%j.log

set -euo pipefail

submit_dir=${SLURM_SUBMIT_DIR:-$PWD}
if [[ -f "$submit_dir/scripts/lava-hpc-submit.sh" ]]; then
    script_dir="$submit_dir/scripts"
elif [[ -f "$submit_dir/lava-hpc-submit.sh" ]]; then
    script_dir=$submit_dir
else
    echo "Cannot find lava-hpc-submit.sh; submit from the LAVA checkout root or scripts/." >&2
    exit 2
fi
source "$script_dir/lava-hpc-submit.sh"
lava_hpc_submit query-make "$@"
