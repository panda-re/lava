#!/usr/bin/env bash
set -euo pipefail

stage=${LAVA_HPC_STAGE:?Missing stage from the Slurm submit script}
project=${LAVA_HPC_PROJECT:?Missing project from the Slurm submit script}
lava_dir=${LAVA_HPC_DIR:?Missing workspace path from the Slurm submit script}
pgdata=${LAVA_HPC_PGDATA:?Missing PostgreSQL data directory}
dump_dir=${LAVA_HPC_DUMP_DIR:?Missing database dump directory}
job_id=${LAVA_HPC_JOB_ID:-manual}
pgport=${LAVA_HPC_PGPORT:?Missing PostgreSQL port}
reset=${LAVA_HPC_RESET:-0}

if [[ $stage != query-make && $stage != taint ]]; then
    echo "Unknown LAVA stage: $stage" >&2
    exit 2
fi
if [[ ! $project =~ ^[A-Za-z0-9_.-]+$ || $project == . || $project == .. ]]; then
    echo "Invalid project name: $project" >&2
    exit 2
fi
if [[ ! $pgport =~ ^[0-9]+$ ]] || ((pgport < 1024 || pgport > 65535)); then
    echo "LAVA PostgreSQL port must be between 1024 and 65535." >&2
    exit 2
fi
if [[ $pgdata == *[[:space:]]* ]]; then
    echo "PostgreSQL data directory must not contain whitespace: $pgdata" >&2
    exit 2
fi

cd -- "$lava_dir"
if [[ ! -r host.json || ! -d target_bins || ! -f "target_configs/$project/$project.json" ]]; then
    echo "Workspace is missing host.json, target_bins/, or this target's config." >&2
    exit 2
fi

pg_bin=$(pg_config --bindir)
for tool in initdb pg_ctl pg_isready psql; do
    if [[ ! -x "$pg_bin/$tool" ]]; then
        echo "PostgreSQL tool not found: $pg_bin/$tool" >&2
        exit 127
    fi
done

export PGHOST=127.0.0.1
export PGPORT=$pgport
export PGUSER=${POSTGRES_USER:?POSTGRES_USER was not passed into the container}
export PGPASSWORD=${POSTGRES_PASSWORD:?POSTGRES_PASSWORD was not passed into the container}

mkdir -p -- "$pgdata" "$dump_dir"
chmod 700 "$pgdata"
echo "LAVA stage: $stage ($project)"
echo "PostgreSQL data: $pgdata"
echo "PostgreSQL port: $pgport"
if ! command -v flock >/dev/null 2>&1; then
    echo "flock is required to prevent concurrent jobs from using the same database." >&2
    exit 127
fi
exec 9>"${pgdata}.lava-hpc.lock"
if ! flock -n 9; then
    echo "Another LAVA job is using PostgreSQL data directory $pgdata." >&2
    exit 1
fi

server_started=0
password_file=
cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n $password_file ]]; then
        rm -f -- "$password_file"
    fi
    if ((server_started)); then
        if ! "$pg_bin/pg_ctl" --pgdata="$pgdata" --mode=fast --wait stop; then
            echo "Failed to stop PostgreSQL cleanly; inspect $pgdata/postgresql.log." >&2
            status=1
        fi
    fi
    exit "$status"
}
trap cleanup EXIT

if [[ -f "$pgdata/PG_VERSION" ]]; then
    data_major=$(<"$pgdata/PG_VERSION")
    server_major=$("$pg_bin/postgres" --version | awk '{print $3}' | cut -d. -f1)
    if [[ $data_major != "$server_major" ]]; then
        echo "PostgreSQL data is version $data_major but this image provides version $server_major." >&2
        exit 1
    fi
elif find "$pgdata" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
    echo "Refusing to initialize non-empty PostgreSQL directory without PG_VERSION: $pgdata" >&2
    exit 1
else
    password_file=$(mktemp "${pgdata}.initdb-password.XXXXXX")
    chmod 600 "$password_file"
    printf '%s\n' "$PGPASSWORD" > "$password_file"
    "$pg_bin/initdb" --pgdata="$pgdata" --username="$PGUSER" \
        --pwfile="$password_file" --auth-local=scram-sha-256 --auth-host=scram-sha-256
    rm -f -- "$password_file"
    password_file=
fi

python3 - "$lava_dir/host.json" "$pgport" <<'PY'
import json
import os
import sys
import tempfile

host_path, port = sys.argv[1], int(sys.argv[2])
with open(host_path, encoding="utf-8") as stream:
    config = json.load(stream)
config["host"] = "127.0.0.1"
config["port"] = port
fd, temporary = tempfile.mkstemp(prefix=".host.json.", dir=os.path.dirname(host_path))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(config, stream, indent=4)
        stream.write("\n")
    os.replace(temporary, host_path)
except BaseException:
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
    raise
PY

"$pg_bin/pg_ctl" --pgdata="$pgdata" --log="$pgdata/postgresql.log" \
    --options="-h 127.0.0.1 -p $pgport -c unix_socket_directories=$pgdata" --wait start
server_started=1
"$pg_bin/pg_isready" --host="$PGHOST" --port="$PGPORT" --username="$PGUSER" --dbname=postgres
"$pg_bin/psql" --no-password --dbname=postgres --command='SELECT 1' >/dev/null

lava=/opt/lava-venv/bin/lava
if [[ ! -x $lava ]]; then
    echo "LAVA CLI is missing from the image: $lava" >&2
    exit 127
fi

case "$stage" in
    query-make)
        if [[ $reset == 1 ]]; then
            "$lava" --reset --force --add-queries --make "$project"
        else
            "$lava" --add-queries --make "$project"
        fi
        ;;
    taint)
        "$lava" --taint "$project"
        ;;
esac

database=$(/opt/lava-venv/bin/python - "$lava_dir/host.json" "$project" <<'PY'
import json
import os
import sys

host_path, project = sys.argv[1:]
with open(host_path, encoding="utf-8") as stream:
    host = json.load(stream)
config_path = os.path.join(host["config_dir"], project, f"{project}.json")
with open(config_path, encoding="utf-8") as stream:
    config = json.load(stream)
print(config["db"] + host.get("db_suffix", ""))
PY
)
dump="$dump_dir/${project}-${stage}-${job_id}.dump"
echo "Saving database backup to $dump"
if command -v lava-db-dump >/dev/null 2>&1; then
    lava-db-dump "$database" "$dump"
else
    bash "$lava_dir/scripts/lava-db-dump" "$database" "$dump"
fi
