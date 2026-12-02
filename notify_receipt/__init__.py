"""Low-sensitivity action receipts for notification-page link review.

This package wires three Bleach stages together:

1. ``bleach.linkifier.Linker`` recognizes plain URLs (and re-visits existing
   ``<a>`` tags);
2. a recorded callback chain classifies each link, enforces the editor-reason
   / protocol / local-domain / approval gates and keeps the source of every
   rejection;
3. a final ``bleach.clean`` serialization pass produces the publication-safe
   HTML that the receipt is reconciled against.

The resulting :class:`~notify_receipt.model.ActionReceipt` is a small,
JSON-serializable audit record that a publishing system can query with
:class:`~notify_receipt.store.ReceiptStore`.
"""

from notify_receipt.model import (
    DEFAULT_ALLOWED_HOST_SUFFIXES,
    DEFAULT_ALLOWED_SCHEMES,
    DEFAULT_LOCAL_TLDS,
    RECEIPT_VERSION,
    ActionReceipt,
    ApprovalLedger,
    ApprovalRecord,
    CallbackDecision,
    LinkAction,
)
from notify_receipt.pipeline import NotifyLinkPipeline, ProcessResult
from notify_receipt.store import ReceiptStore

__all__ = [
    "DEFAULT_ALLOWED_HOST_SUFFIXES",
    "DEFAULT_ALLOWED_SCHEMES",
    "DEFAULT_LOCAL_TLDS",
    "RECEIPT_VERSION",
    "ActionReceipt",
    "ApprovalLedger",
    "ApprovalRecord",
    "CallbackDecision",
    "LinkAction",
    "NotifyLinkPipeline",
    "ProcessResult",
    "ReceiptStore",
]
