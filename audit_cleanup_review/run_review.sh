#!/usr/bin/env bash
set -eo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

if [ -n "$PYTHON_BIN" ]; then
    PYTHON="$PYTHON_BIN"
elif [ -x "$HERE/../.venv/bin/python" ]; then
    PYTHON="$HERE/../.venv/bin/python"
else
    PYTHON="$(command -v python3)"
fi

"$PYTHON" "$HERE/audit_review.py" \
    "$HERE/samples/delegate.c" \
    "$HERE/samples/manual.c" \
    "$HERE/samples/unknown_binding.c" \
    --md "$HERE/review_report.md" \
    --json "$HERE/review_result.json" \
    "$@"
