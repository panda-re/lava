#!/usr/bin/env bash

lava_hpc_magmalyze_submit() {
    local stage=${1-}
    if (($#)); then
        shift
    fi

    local usage="Usage: sbatch [Slurm options] $0 /path/to/lava.sif PROJECT [MAGMALYZE_OPTIONS...]"
    if [[ $stage != seed-prep && $stage != magmalyze ]]; then
        echo "Internal error: unknown Magmalyze stage '$stage'." >&2
        return 2
    fi
    if (($# < 2)) || [[ $stage == seed-prep && $# -ne 2 ]]; then
        echo "$usage" >&2
        return 2
    fi

    local sif_arg=$1 project=$2
    shift 2
    if [[ ! $project =~ ^[A-Za-z0-9_.-]+$ || $project == . || $project == .. ]]; then
        echo "Project must be a simple target name, not a path: $project" >&2
        return 2
    fi

    local script_dir lava_dir scratch sif runner
    script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
    lava_dir=$(cd -- "$script_dir/.." && pwd -P)
    scratch=${SCRATCH-}
    if [[ -z $scratch || ! -d $scratch ]]; then
        echo "SCRATCH must be set to an existing directory." >&2
        return 2
    fi
    scratch=$(cd -- "$scratch" && pwd -P)

    if [[ ! -r $sif_arg ]]; then
        echo "Cannot read SIF image: $sif_arg" >&2
        return 2
    fi
    sif=$(realpath -- "$sif_arg")
    if [[ ! -r "$lava_dir/host.json" ]]; then
        echo "Missing $lava_dir/host.json; initialize this LAVA workspace first." >&2
        return 2
    fi
    if [[ ! -d "$lava_dir/target_bins" || ! -d "$lava_dir/target_configs/$project" ]]; then
        echo "Workspace must contain target_bins/ and target_configs/$project/." >&2
        return 2
    fi
    if ! command -v apptainer >/dev/null 2>&1; then
        echo "apptainer is not on PATH." >&2
        return 127
    fi

    local -a bind_args=(--bind "$scratch:$scratch")
    case "$lava_dir/" in
        "$scratch/"*) ;;
        *) bind_args+=(--bind "$lava_dir:$lava_dir") ;;
    esac

    runner="$lava_dir/scripts/lava-hpc-magmalyze-runner.sh"
    if apptainer exec --cleanenv "$sif" test -x /opt/lava-venv/bin/lava-hpc-magmalyze-runner.sh; then
        runner=/opt/lava-venv/bin/lava-hpc-magmalyze-runner.sh
    fi

    export APPTAINERENV_USER=${USER:-$(id -un)}
    export APPTAINERENV_LAVA_HPC_STAGE=$stage
    export APPTAINERENV_LAVA_HPC_PROJECT=$project
    export APPTAINERENV_LAVA_HPC_DIR=$lava_dir
    export APPTAINERENV_LAVA_HPC_JOB_ID=${SLURM_JOB_ID:-manual}
    export APPTAINERENV_LAVA_SEED_COVERAGE_TIMEOUT=${LAVA_SEED_COVERAGE_TIMEOUT:-43200}
    export APPTAINERENV_LAVA_MAGMALYZE_TIMEOUT=${LAVA_MAGMALYZE_TIMEOUT:-85800}

    exec apptainer exec --cleanenv "${bind_args[@]}" --pwd "$lava_dir" "$sif" \
        /bin/bash "$runner" "$@"
}
