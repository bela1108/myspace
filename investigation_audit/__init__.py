# -*- coding: utf-8 -*-
"""Offline consistency auditing for signed-JSON evidence copies.

The package distinguishes:

* external carrier differences (indentation, key order, escaping, ...);
* differences of the canonical object covered by the signature;
* incomplete declared-material bundles.

It builds on the installed ``signedjson`` library, so verification uses the
same canonicalization and Ed25519 checks as the proofs themselves.
"""

from investigation_audit.core import (
    VERDICT_MATERIALS_INCOMPLETE,
    VERDICT_NOT_REUSABLE,
    VERDICT_SAME_PROOF,
    audit_pair,
    render_markdown_report,
)

__all__ = [
    "audit_pair",
    "render_markdown_report",
    "VERDICT_SAME_PROOF",
    "VERDICT_NOT_REUSABLE",
    "VERDICT_MATERIALS_INCOMPLETE",
]

__version__ = "1.0.0"
