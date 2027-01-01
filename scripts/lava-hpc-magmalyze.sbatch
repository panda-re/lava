#!/usr/bin/env bash
#SBATCH --job-name=lava-magmalyze
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=1
#SBATCH --mem=32G
#SBATCH --time=1-00:00:00
#SBATCH --signal=TERM@300
#SBATCH --output=lava-magmalyze-%j.log

set -euo pipefail

submit_dir=${SLURM_SUBMIT_DIR:-$PWD}
if [[ -f "$submit_dir/scripts/lava-hpc-magmalyze-submit.sh" ]]; then
    script_dir="$submit_dir/scripts"
elif [[ -f "$submit_dir/lava-hpc-magmalyze-submit.sh" ]]; then
    script_dir=$submit_dir
else
    echo "Cannot find lava-hpc-magmalyze-submit.sh; submit from the LAVA checkout root or scripts/." >&2
    exit 2
fi
source "$script_dir/lava-hpc-magmalyze-submit.sh"
lava_hpc_magmalyze_submit magmalyze "$@"
