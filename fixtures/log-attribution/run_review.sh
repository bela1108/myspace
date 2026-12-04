#!/usr/bin/env bash
# Regenerate the offline attribution reports for the two-package fixture.
# This only parses Java with javalang; it never compiles or runs fixtures.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"
cd "$REPO_ROOT"

PYTHON_BIN="${PYTHON:-python3}"
if [ -x "$REPO_ROOT/.venv/bin/python" ]; then
    PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
fi

"$PYTHON_BIN" -m javalang.attribution "$SCRIPT_DIR/src" \
    --annotation LogRoute \
    --json "$SCRIPT_DIR/review-report.json" \
    --md "$SCRIPT_DIR/review-report.md"

echo "Wrote $SCRIPT_DIR/review-report.json and review-report.md"
