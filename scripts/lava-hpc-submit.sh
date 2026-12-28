#!/usr/bin/env bash

lava_hpc_submit() {
    local stage=${1-}
    if (($#)); then
        shift
    fi

    local usage="Usage: sbatch [Slurm options] $0 /path/to/lava.sif PROJECT [--reset]"
    if [[ $stage != query-make && $stage != taint ]]; then
        echo "Internal error: unknown LAVA stage '$stage'." >&2
        return 2
    fi
    if (($# < 2 || $# > 3)) || [[ $stage == taint && $# -ne 2 ]]; then
        echo "$usage" >&2
        return 2
    fi

    local sif_arg=$1 project=$2 reset_arg=${3-}
    if [[ -n $reset_arg && ($stage != query-make || $reset_arg != --reset) ]]; then
        echo "$usage" >&2
        return 2
    fi
    if [[ ! $project =~ ^[A-Za-z0-9_.-]+$ || $project == . || $project == .. ]]; then
        echo "Project must be a simple target name, not a path: $project" >&2
        return 2
    fi

    local script_dir lava_dir scratch sif pgdata dump_dir runner
    script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
    lava_dir=$(cd -- "$script_dir/.." && pwd -P)
    if [[ -z ${POSTGRES_USER-} || -z ${POSTGRES_PASSWORD-} ]]; then
        local env_file=${LAVA_ENV_FILE:-"$lava_dir/.env"}
        if [[ -r $env_file ]]; then
            local mode line key value
            mode=$(stat -c '%a' -- "$env_file")
            if (( (8#$mode & 077) != 0 )); then
                echo "Credentials file must not be group/world accessible: $env_file (run chmod 600)." >&2
                return 2
            fi
            while IFS= read -r line || [[ -n $line ]]; do
                line=${line%$'\r'}
                [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
                if [[ $line != *=* ]]; then
                    echo "Invalid credentials file line in $env_file; expected KEY=value." >&2
                    return 2
                fi
                key=${line%%=*}
                value=${line#*=}
                case $key in
                    POSTGRES_USER)
                        if [[ -z ${POSTGRES_USER-} ]]; then
                            POSTGRES_USER=$value
                        fi
                        ;;
                    POSTGRES_PASSWORD)
                        if [[ -z ${POSTGRES_PASSWORD-} ]]; then
                            POSTGRES_PASSWORD=$value
                        fi
                        ;;
                esac
            done < "$env_file"
            export POSTGRES_USER POSTGRES_PASSWORD
        fi
    fi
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
    if [[ -z ${POSTGRES_USER-} || -z ${POSTGRES_PASSWORD-} ]]; then
        echo "Export POSTGRES_USER and POSTGRES_PASSWORD before submitting the job." >&2
        return 2
    fi
    if ! command -v apptainer >/dev/null 2>&1; then
        echo "apptainer is not on PATH." >&2
        return 127
    fi

    pgdata=${LAVA_PGDATA:-"$scratch/lava-pgdata"}
    dump_dir=${LAVA_DB_DUMP_DIR:-"$scratch/lava-db-dumps"}
    case "$pgdata/" in
        "$scratch/"*) ;;
        *) echo "LAVA_PGDATA must be inside SCRATCH." >&2; return 2 ;;
    esac
    case "$dump_dir/" in
        "$scratch/"*) ;;
        *) echo "LAVA_DB_DUMP_DIR must be inside SCRATCH." >&2; return 2 ;;
    esac
    mkdir -p -- "$pgdata" "$dump_dir"
    pgdata=$(realpath -- "$pgdata")
    dump_dir=$(realpath -- "$dump_dir")

    local -a bind_args=(--bind "$scratch:$scratch")
    case "$lava_dir/" in
        "$scratch/"*) ;;
        *) bind_args+=(--bind "$lava_dir:$lava_dir") ;;
    esac

    runner="$lava_dir/scripts/lava-hpc-runner.sh"
    if apptainer exec --cleanenv "$sif" test -x /opt/lava-venv/bin/lava-hpc-runner.sh; then
        runner=/opt/lava-venv/bin/lava-hpc-runner.sh
    fi

    export APPTAINERENV_POSTGRES_USER=$POSTGRES_USER
    export APPTAINERENV_POSTGRES_PASSWORD=$POSTGRES_PASSWORD
    export APPTAINERENV_LAVA_HPC_STAGE=$stage
    export APPTAINERENV_LAVA_HPC_PROJECT=$project
    export APPTAINERENV_LAVA_HPC_DIR=$lava_dir
    export APPTAINERENV_LAVA_HPC_PGDATA=$pgdata
    export APPTAINERENV_LAVA_HPC_DUMP_DIR=$dump_dir
    export APPTAINERENV_LAVA_HPC_JOB_ID=${SLURM_JOB_ID:-manual}
    local reset_value=0
    if [[ $reset_arg == --reset ]]; then
        reset_value=1
    fi
    export APPTAINERENV_LAVA_HPC_RESET=$reset_value
    export APPTAINERENV_LAVA_HPC_PGPORT=${LAVA_PGPORT:-$((20000 + UID % 20000))}
    export APPTAINERENV_USER=${USER:-$(id -un)}

    exec apptainer exec --cleanenv "${bind_args[@]}" --pwd "$lava_dir" "$sif" \
        /bin/bash "$runner"
}
