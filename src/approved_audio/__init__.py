"""Approved-range delivery for reviewed audio entities.

The package implements a WSGI application that only serves byte ranges of an
audio file whose bytes are covered by review approvals for the current entity
version. It is built on Werkzeug's :class:`~werkzeug.datastructures.Range`,
file wrapping and conditional-request entry points.

The public entry point is :class:`~approved_audio.app.ApprovedRangeDelivery`.
"""

from __future__ import annotations

from .app import ApprovedRangeDelivery
from .app import StaticFilesApp
from .ledger import ALLOW
from .ledger import DeliveryLedger
from .ledger import DeliveryRecord
from .ledger import DeliverySession
from .ledger import DENY
from .model import Approval
from .model import ApprovalRegistry
from .model import compute_content_version
from .model import CoverageDecision

__all__ = [
    "ALLOW",
    "DENY",
    "Approval",
    "ApprovalRegistry",
    "ApprovedRangeDelivery",
    "CoverageDecision",
    "DeliveryLedger",
    "DeliveryRecord",
    "DeliverySession",
    "StaticFilesApp",
    "compute_content_version",
]

__version__ = "1.0.0"
