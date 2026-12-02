#!/usr/bin/env bash
# Regenerate deterministic evidence and run the offline TUF audit.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PYTHON="${PYTHON:-${REPO_ROOT}/.venv/bin/python}"
if [[ ! -x "${PYTHON}" ]]; then
  PYTHON="$(command -v python3)"
fi

"${PYTHON}" "${SCRIPT_DIR}/build_evidence.py"
"${PYTHON}" "${SCRIPT_DIR}/audit_offline.py"
