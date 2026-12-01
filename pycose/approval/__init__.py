"""Offline responsibility verification for COSE approval countersigning.

This sub-package builds a role/version/ledger responsibility layer on top of
the existing pycose COSE signature verification.  It is intentionally offline:
all materials (COSE packages, public keys, roster, receipts, hash-chained
ledger) are supplied locally and no network access is required.

Main entry points:

* :class:`~pycose.approval.auditor.OfflineAuditor` /
  :class:`~pycose.approval.auditor.AuditInput` - run the audit.
* :class:`~pycose.approval.roster.Roster` /
  :class:`~pycose.approval.roster.ApprovalPolicy` - role policy.
* :class:`~pycose.approval.ledger.HashChainLedger` - append-only history.
* :func:`~pycose.approval.scenario.build_synthetic_scenario` - construct the
  two-team duplicate-role / old-receipt synthetic case.
* ``python -m pycose.approval`` - build the scenario and write reports.
"""

from .auditor import ArchivedPackage, AuditInput, OfflineAuditor
from .canonical import (
    digest_bytes,
    digest_json,
    canonical_bytes,
    signature_ref,
)
from .keyring import Keyring, public_ec2_key
from .ledger import HashChainLedger, LedgerEvent
from .model import (
    AuditReport,
    SignatureFinding,
    SlotDecision,
    Verdict,
)
from .receipts import Receipt, build_receipt, verify_receipt
from .roster import ApprovalPolicy, Identity, RoleGrant, RoleSlot, Roster
from .report import render_markdown

__all__ = [
    "OfflineAuditor",
    "AuditInput",
    "ArchivedPackage",
    "HashChainLedger",
    "LedgerEvent",
    "Keyring",
    "public_ec2_key",
    "Roster",
    "Identity",
    "RoleGrant",
    "RoleSlot",
    "ApprovalPolicy",
    "Receipt",
    "build_receipt",
    "verify_receipt",
    "AuditReport",
    "SignatureFinding",
    "SlotDecision",
    "Verdict",
    "render_markdown",
    "canonical_bytes",
    "digest_bytes",
    "digest_json",
    "signature_ref",
]
