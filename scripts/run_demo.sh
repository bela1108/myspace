#!/usr/bin/env bash
# Regenerate the dual-point synthetic fixture, run the evidence service and
# execute the pytest suite.  Works with the repository .venv when present.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="${PYTHON:-python3}"
fi

echo "==> Generating dual-point synthetic fixture into fixtures/dual_point"
"$PY" -m session_merge.cli generate --out fixtures/dual_point

echo "==> Analysing both collection points with explicit mapping events"
"$PY" -m session_merge.cli analyze \
  --point cp-lan=fixtures/dual_point/cp_lan.pcap \
  --point cp-wan=fixtures/dual_point/cp_wan.pcap \
  --mappings fixtures/dual_point/mapping_events.jsonl \
  --json output/evidence_report.json \
  --markdown output/evidence_report.md

echo "==> Running the test suite"
"$PY" -m pytest -q

echo "==> Done. See output/evidence_report.md and output/evidence_report.json"
