"""Compatibility entry point for replayable view receipts.

The canonical implementation lives in :mod:`regipy.view_identity`; this
module re-exports its public API so ``from regipy.view_receipt import ...``
works as a natural alternative import path.
"""

from regipy.view_identity import (
    RECEIPT_SCHEMA,
    REGISTRY_INDEX_SCHEMA,
    VIEW_ID_PREFIX,
    AppliedScope,
    FileFingerprint,
    Gap,
    LogScope,
    ReplayOutcome,
    ResultView,
    ViewIdentity,
    ViewReceipt,
    ViewReceiptStore,
    ViewRegistry,
    build_receipt,
    build_view_receipt,
    build_view_set,
    create_view_receipt,
    issue_view_receipt,
    load_receipt,
    load_view_receipt,
    replay_receipt,
    replay_view_receipt,
    verify_receipt_file,
)

__all__ = [
    "REGISTRY_INDEX_SCHEMA",
    "RECEIPT_SCHEMA",
    "VIEW_ID_PREFIX",
    "AppliedScope",
    "FileFingerprint",
    "Gap",
    "LogScope",
    "ReplayOutcome",
    "ResultView",
    "ViewIdentity",
    "ViewReceipt",
    "ViewReceiptStore",
    "ViewRegistry",
    "build_receipt",
    "build_view_receipt",
    "build_view_set",
    "create_view_receipt",
    "issue_view_receipt",
    "load_receipt",
    "load_view_receipt",
    "replay_receipt",
    "replay_view_receipt",
    "verify_receipt_file",
]
