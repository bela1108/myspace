#!/usr/bin/env bash
# 归档抽查裁决的一键复现：160 组回放 + 全量 pytest 回归。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"

echo "[1/2] 回放 160 组离线数据并渲染归档报告"
"$PYTHON" -m archive_audit replay

echo "[2/2] 运行 tests/ 回归套件"
"$PYTHON" -m pytest tests -q --confcutdir=tests
