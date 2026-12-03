Audit Case Grouping Demo
========================

This directory contains harmless Python functions and a test-only Bandit
plugin that emit the same alert text for four audit_touch calls.

Topology
--------

* shared_entry.py defines one shared audit_touch entry.
* modules/orders.py and modules/billing.py import and call that same entry.
  Their two findings form one shared_call_entry case with two events; Bandit
  still reports two findings.
* copies/alpha_copy.py and copies/beta_copy.py each define and call their own
  module-local audit_touch. They can be placed side by side in one
  duplicate_copies comparison family, but each module remains its own case
  and one finding.

Run the demo
------------

From the repository root::

    .venv/bin/python examples/audit_case_grouping/run_audit_demo.py

Write the source-free JSON report to a chosen path::

    .venv/bin/python examples/audit_case_grouping/run_audit_demo.py --json-output "$TMPDIR/bandit-audit-case-report.json"

The registered formatter can also be used on ordinary Bandit scans::

    .venv/bin/bandit -r examples/audit_case_grouping --format audit

The audit JSON intentionally has no code or source-line snippet fields.
Each event carries its relative file, module hierarchy, enclosing scope,
resolved operation entry, line position, rule version, and ordered span.
