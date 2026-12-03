#!/usr/bin/env bash
# 一键运行来源溯源端到端验证：建 baseline -> 建案 -> 三阶段重审
# （含源路径失效、独立进程 CLI 重审、补录材料、保密检查）。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3)"
fi

cd "$REPO_ROOT"
echo "== 使用 Python: $PYTHON_BIN =="
"$PYTHON_BIN" -m provenance_review.demo "$@"

echo ""
echo "== 演示结束后，对最终案件再做一次独立进程 CLI 重审 =="
"$PYTHON_BIN" -m provenance_review.cli review \
  --case-store "$SCRIPT_DIR/demo/runtime/case_store/CASE-DEMO-096" \
  --note "run_demo.sh 收尾重审"

echo ""
echo "== 人工核实入口 =="
echo "  验证记录: $SCRIPT_DIR/demo/VERIFICATION.md"
echo "  重审报告: $SCRIPT_DIR/demo/runtime/case_store/CASE-DEMO-096/reports/latest.md"
echo "  案件数据: $SCRIPT_DIR/demo/runtime/case_store/CASE-DEMO-096/case.json"
