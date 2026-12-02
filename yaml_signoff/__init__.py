"""Selectable sign-off round-trip audit for PyYAML resolver/representer/emitter.

This package is an additive inspection tool.  It never changes PyYAML's
default dump style: every round-trip uses the ordinary ``yaml.dump`` path
with the caller-selected dumper/loader profiles and default formatting
options unless the caller explicitly overrides an option.

Public entry points:

* :func:`run_roundtrip` -- dump a Python object with a selected dumper and
  read it back with a selected target loader, then diff the two objects
  with type awareness.
* :func:`run_yaml_text` / :func:`run_yaml_file` -- load a YAML document with
  a selected loader and optionally compare it against the approved object.
* :func:`build_ticket_report` -- run the full release-ticket scenario
  (the two look-alike YAMLs plus string/tag/composite-key/exception cases)
  and produce a :class:`~yaml_signoff.model.SignoffReport`.
* :func:`render_signoff_markdown` / :func:`render_audit_markdown` -- render
  ticket-facing Chinese reports.

Command line::

    python -m yaml_signoff ticket \
        --fixtures-dir examples/yaml_signoff \
        --out-json examples/yaml_signoff/roundtrip_report.json \
        --out-md examples/yaml_signoff/SIGNOFF_REPORT.md
"""

from .model import (
    AuditResult,
    Finding,
    FindingKind,
    Severity,
    SignoffReport,
)
from .audit import (
    build_ticket_report,
    run_roundtrip,
    run_yaml_file,
    run_yaml_text,
    scalar_resolution_table,
)
from .report import render_audit_markdown, render_signoff_markdown
from .rules import DELIVERY_RULES, get_rule

__all__ = [
    "AuditResult",
    "Finding",
    "FindingKind",
    "Severity",
    "SignoffReport",
    "DELIVERY_RULES",
    "build_ticket_report",
    "get_rule",
    "render_audit_markdown",
    "render_signoff_markdown",
    "run_roundtrip",
    "run_yaml_file",
    "run_yaml_text",
    "scalar_resolution_table",
]

__version__ = "1.0.0"
