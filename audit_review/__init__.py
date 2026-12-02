"""Audit-service scenario: three local plugins behind a capability gate.

This package is a self-contained demonstration of the optional
:class:`pluggy.CapabilityPolicy` constraint. It models an audit service that
accepts business-team plugins but only hands financial projections to
implementations approved in the registration ledger.

Run the full six-order verification with::

    python -m audit_review

The entry point writes ``audit_checklist.json`` and ``AUDIT_CHECKLIST.md``
next to this package and exits non-zero if any order's checklist disagrees
with the independently recorded actual calls.
"""

from __future__ import annotations

from .policy import APPROVAL_LEDGER
from .policy import build_policy
from .policy import PLUGIN_NAMES
from .service import OrderRun
from .service import run_all_orders
from .service import run_order


__all__ = [
    "APPROVAL_LEDGER",
    "PLUGIN_NAMES",
    "OrderRun",
    "build_policy",
    "run_all_orders",
    "run_order",
]
