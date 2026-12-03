#!/usr/bin/env bash
# One-command acceptance scenario for detect-secrets evidence binding.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"
PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
if [[ ! -x "$PYTHON_BIN" ]]; then
    PYTHON_BIN="$(command -v python3)"
fi
cd "$REPO_ROOT"
exec "$PYTHON_BIN" "$HERE/run_scenario.py" --out "$HERE/runtime" "$@"
