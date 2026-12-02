#!/usr/bin/env bash
# Use the installed shared runner; local Python subclasses own the source/seed rules.
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
exec "${LAVA_PYTHON:-python3}" -m pyroclastic.targets --config-dir "$script_dir" "$@"
