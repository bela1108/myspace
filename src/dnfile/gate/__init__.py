# -*- coding: utf-8 -*-
"""
dnfile.gate: explainable offline release-gate acceptance for .NET packages.

The gate scans a package of .NET assemblies, extracts build-configuration
evidence (assembly flags and DebuggableAttribute) with dnfile, and evaluates
it against a named policy profile ("dev" or "release") plus an explicit
allowlist.  Findings are reported in three buckets:

* introduction sources - which packaged assembly pulled a component in
  (via AssemblyRef declarations),
* confirmed violations - hard debug-build evidence not covered by the
  allowlist,
* missing information  - components whose build configuration cannot be
  determined offline (e.g. no DebuggableAttribute, or a dependency
  declaration retained by a packaging stage without its payload).
"""

from .evidence import (
    DebuggingModes,
    AssemblyRefDecl,
    AssemblyEvidence,
    PackageEvidence,
    extract_assembly,
    extract_package,
)
from .policy import AllowRule, Policy
from .evaluate import Finding, GateReport, evaluate
from .report import render_text

__all__ = [
    "DebuggingModes",
    "AssemblyRefDecl",
    "AssemblyEvidence",
    "PackageEvidence",
    "extract_assembly",
    "extract_package",
    "AllowRule",
    "Policy",
    "Finding",
    "GateReport",
    "evaluate",
    "render_text",
]
