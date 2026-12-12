#!/bin/bash
#SBATCH --job-name=magmalyze-smoke
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=1
#SBATCH --mem=2G
#SBATCH --time=00:10:00
#SBATCH --output=magmalyze-smoke-%j.log

set -euo pipefail

if [[ $# -ne 1 || ! -r "$1" ]]; then
    echo 'Usage: sbatch /path/to/magmalyze-smoke.sbatch /path/to/lava.sif' >&2
    exit 2
fi

exec apptainer exec --cleanenv --pwd / "$1" /opt/lava-venv/bin/magmalyze --help
