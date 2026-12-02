#!/usr/bin/env bash
# This target is self-contained: source stage first, seed stage second.
# Source provenance: fuzzbench_prepare.py; seed provenance: fuzzbench_inputs.py.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_args=()
input_args=()
mode=all
while (($#)); do
    case "$1" in
        --tar-dir|--tarfile)
            (($# >= 2)) || { echo "$1 requires a value" >&2; exit 2; }
            source_args+=("$1" "$2"); shift 2 ;;
        --inputs-dir|--output|--jobs)
            (($# >= 2)) || { echo "$1 requires a value" >&2; exit 2; }
            input_args+=("$1" "$2"); shift 2 ;;
        --work-dir)
            (($# >= 2)) || { echo "$1 requires a value" >&2; exit 2; }
            source_args+=("$1" "$2"); input_args+=("$1" "$2"); shift 2 ;;
        --tar-dir=*|--tarfile=*) source_args+=("$1"); shift ;;
        --inputs-dir=*|--output=*|--jobs=*) input_args+=("$1"); shift ;;
        --work-dir=*) source_args+=("$1"); input_args+=("$1"); shift ;;
        --source-only)
            [[ "$mode" == all ]] || { echo "Choose only one preparation mode" >&2; exit 2; }
            mode=source; source_args+=("$1"); shift ;;
        --setup-tree|--setup-tree=*)
            [[ "$mode" == all ]] || { echo "Choose only one preparation mode" >&2; exit 2; }
            mode=setup
            if [[ "$1" == --setup-tree ]]; then
                (($# >= 2)) || { echo "$1 requires a value" >&2; exit 2; }
                source_args+=("$1" "$2"); shift 2
            else
                source_args+=("$1"); shift
            fi ;;
        -h|--help)
            echo 'prepare.sh: source/archive setup followed by input preparation; --source-only or --setup-tree skips inputs.'
            python3 "$script_dir/fuzzbench_prepare.py" --help
            exec python3 "$script_dir/fuzzbench_inputs.py" --help ;;
        *) echo "Unknown argument: $1 (see --help)" >&2; exit 2 ;;
    esac
done
if [[ "$mode" != all ]]; then
    exec python3 "$script_dir/fuzzbench_prepare.py" "${source_args[@]}"
fi
# Source logs go to stderr; stdout contains only the verified archive path.
archive=$(python3 "$script_dir/fuzzbench_prepare.py" --print-archive "${source_args[@]}")
# Auto-discovery can decline a JSON selecting another source/CLI workload.
[[ -n "$archive" ]] || exit 0
exec python3 "$script_dir/fuzzbench_inputs.py" --tarfile "$archive" "${input_args[@]}"
