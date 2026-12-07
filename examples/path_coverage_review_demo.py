#!/usr/bin/env python3
# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Synthetic three-chain demonstration for optional path coverage review.

Run from the repository root with::

    .venv/bin/python examples/path_coverage_review_demo.py

The script builds three signed, very short chains in a temporary directory:

* third-party packaging without internal acceptance is ``blocked``;
* the complete third-party branch with internal acceptance is ``allowed``;
* the branch with missing acceptance/release evidence is ``pending``.

It then adds late evidence to the pending chain and shows the transition to
``allowed``.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from in_toto.path_coverage import (
    STATUS_ALLOWED,
    STATUS_BLOCKED,
    STATUS_PENDING,
)
from tests.path_coverage_scenario import (
    add_late_evidence,
    build_three_chains,
    status_label,
)


def print_chain_summary(chain) -> None:
    """Print one chain's Chinese operator-facing review summary."""
    report = chain.report
    print(f"\n[{chain.name}]")
    print(f"  审查状态: {report.status}（{status_label(report.status)}）")
    print(f"  链目录: {chain.directory}")

    for target in report.targets:
        print(f"  制品: {target['artifact']} -> {target['status']}")
        for route in target["routes"]:
            selection = "已选中" if route["selected"] else "未选中"
            print(
                f"  路由 {route['name']} ({route.get('branch') or 'default'},"
                f" {selection}): {route['status']}"
            )
            print("  合法路径: " + " -> ".join(route["path"]))
            for reason in route.get("reasons", []):
                print(f"  依据: {reason}")

    report_path = chain.directory / "path-coverage-report.json"
    report_path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"  报告: {report_path}")


def main(argv: list[str] | None = None) -> int:
    """Build and review the three demonstration chains."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="directory for generated chains (default: temporary directory)",
    )
    args = parser.parse_args(argv)

    output_root = args.output_dir or Path(
        tempfile.mkdtemp(prefix="in-toto-path-coverage-")
    )
    scenario = build_three_chains(output_root)

    expected = [
        (scenario.blocked, STATUS_BLOCKED),
        (scenario.allowed, STATUS_ALLOWED),
        (scenario.pending, STATUS_PENDING),
    ]
    for chain, expected_status in expected:
        if chain.report.status != expected_status:
            raise AssertionError(
                f"{chain.name}: expected {expected_status}, got"
                f" {chain.report.status}"
            )
        print_chain_summary(chain)

    initial_pending_report = scenario.pending.report.to_dict()
    late_report = add_late_evidence(scenario.pending)
    late_report_path = (
        scenario.pending.directory / "late-path-coverage-report.json"
    )
    late_report_path.write_text(
        json.dumps(late_report.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print("\n[晚到证明状态迁移]")
    print(f"  初始缺证报告: {initial_pending_report['status']}（仍待核）")
    print(f"  补齐验收与发布证明后: {late_report.status}（正常放行）")
    print(f"  晚到报告: {late_report_path}")

    if late_report.status != STATUS_ALLOWED:
        raise AssertionError("Late evidence did not transition pending chain")

    print("\n三条链合成审查完成：1 条扣下，1 条放行，1 条初始待核。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
