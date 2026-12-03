#!/usr/bin/env python3
#
# SPDX-License-Identifier: Apache-2.0
"""Run the test probe and write source-free audit grouping output."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

from bandit.core import config as bandit_config
from bandit.core import constants
from bandit.core import manager as bandit_manager
from bandit.core.audit_groups import render_audit_summary
from bandit.formatters import audit as audit_formatter

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_ROOT = Path(__file__).resolve().parent
PROBE_PATH = (
    REPO_ROOT
    / "tests"
    / "unit"
    / "formatters"
    / "fixtures"
    / "audit_case_probe.py"
)


def load_audit_probe():
    """Load the test-only plugin without registering it globally."""
    spec = importlib.util.spec_from_file_location(
        "audit_case_probe_demo", PROBE_PATH
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.audit_case_probe


class ProbeTestSet:
    """Minimal test set containing only the demonstration probe."""

    def __init__(self, plugin):
        self._plugin = plugin

    def get_tests(self, checktype):
        if checktype == "Call":
            return [self._plugin]
        return []


def run_demo_scan():
    probe = load_audit_probe()
    b_mgr = bandit_manager.BanditManager(bandit_config.BanditConfig(), "file")
    b_mgr.b_ts = ProbeTestSet(probe)
    b_mgr.discover_files([str(DEMO_ROOT)], recursive=True)
    b_mgr.run_tests()
    return b_mgr


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Demonstrate Bandit audit case grouping."
    )
    parser.add_argument(
        "--json-output",
        default=None,
        help="path for the JSON audit report (default: temporary file)",
    )
    parser.add_argument(
        "--json-stdout",
        action="store_true",
        help="write the audit JSON report directly to stdout",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    b_mgr = run_demo_scan()

    if args.json_stdout:
        audit_formatter.report(b_mgr, sys.stdout, constants.LOW, constants.LOW)
        return 0

    output_path = Path(
        args.json_output
        or Path(tempfile.gettempdir()) / "bandit-audit-case-report.json"
    )
    with output_path.open("w", encoding="utf-8") as output_file:
        audit_formatter.report(
            b_mgr, output_file, constants.LOW, constants.LOW
        )

    report = json.loads(output_path.read_text(encoding="utf-8"))
    print(render_audit_summary(report))
    print(f"JSON audit report: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
