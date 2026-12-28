#!/usr/bin/env bash
set -euo pipefail

stage=${LAVA_HPC_STAGE:?Missing stage from the Slurm submit script}
project=${LAVA_HPC_PROJECT:?Missing project from the Slurm submit script}
lava_dir=${LAVA_HPC_DIR:?Missing workspace path from the Slurm submit script}
seed_coverage_timeout=${LAVA_SEED_COVERAGE_TIMEOUT:-43200}
magmalyze_timeout=${LAVA_MAGMALYZE_TIMEOUT:-85800}

if [[ $stage != seed-prep && $stage != magmalyze ]]; then
    echo "Unknown Magmalyze stage: $stage" >&2
    exit 2
fi
if [[ ! $project =~ ^[A-Za-z0-9_.-]+$ || $project == . || $project == .. ]]; then
    echo "Invalid project name: $project" >&2
    exit 2
fi
timeout=$seed_coverage_timeout
if [[ $stage == magmalyze ]]; then
    timeout=$magmalyze_timeout
fi
if [[ ! $timeout =~ ^[0-9]+$ ]] || ((timeout < 1)); then
    echo "Magmalyze timeouts must be positive integer seconds." >&2
    exit 2
fi

cd -- "$lava_dir"
if [[ ! -r host.json || ! -d target_bins || ! -f "target_configs/$project/$project.json" ]]; then
    echo "Workspace is missing host.json, target_bins/, or this target's config." >&2
    exit 2
fi

seed_minimize=/opt/lava-venv/bin/lava-seed-minimize
seed_coverage=/opt/lava-venv/bin/lava-seed-coverage
magmalyze=/opt/lava-venv/bin/magmalyze
for tool in "$seed_minimize" "$seed_coverage" "$magmalyze"; do
    if [[ ! -x $tool ]]; then
        echo "Magmalyze tool is missing from the image: $tool" >&2
        exit 127
    fi
done

case "$stage" in
    seed-prep)
        echo "Minimizing inputs for $project"
        "$seed_minimize" --project "$project"

        echo "Precomputing seed edge coverage for $project (timeout ${seed_coverage_timeout}s)"
        "$seed_coverage" --project "$project" --timeout "$seed_coverage_timeout"

        cache_root=$(/opt/lava-venv/bin/python - "$lava_dir/host.json" "$project" <<'PY'
import json
import sys
from pathlib import Path

with open(sys.argv[1], encoding="utf-8") as stream:
    host = json.load(stream)
print((Path(host["generation_dir"]) / sys.argv[2] / "seed_edges").resolve())
PY
)
        /opt/lava-venv/bin/python - "$cache_root" <<'PY'
import json
import sys
from pathlib import Path

cache_root = Path(sys.argv[1])
manifests = list(cache_root.glob("*/manifest.json"))
if not manifests:
    raise SystemExit(f"Seed-coverage did not produce a manifest under {cache_root}.")
manifest_path = max(manifests, key=lambda path: path.stat().st_mtime_ns)
with manifest_path.open(encoding="utf-8") as stream:
    manifest = json.load(stream)
if manifest.get("timed_out") or manifest.get("remaining_seeds", 0) != 0:
    raise SystemExit(
        "Seed coverage is incomplete; increase LAVA_SEED_COVERAGE_TIMEOUT and rerun "
        "lava-seed-coverage before Magmalyze."
    )
print(f"Seed coverage complete ({manifest_path}): {manifest['seed_count']} seeds, "
      f"{manifest['unique_edge_count']} unique edges.")
PY
        ;;
    magmalyze)
        echo "Running Magmalyze for $project (timeout ${magmalyze_timeout}s)"
        exec "$magmalyze" --project "$project" --no-build --timeout "$magmalyze_timeout" "$@"
        ;;
esac
