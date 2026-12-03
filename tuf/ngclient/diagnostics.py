# Copyright 2026, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Diagnostic types for ngclient target searches."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum


class DelegationSearchStopReason(Enum):
    """Reason why a delegation search stopped."""

    TERMINATING = "terminating"
    METADATA_UNAVAILABLE = "metadata_unavailable"
    EXHAUSTED = "exhausted"
    MAX_DELEGATIONS_REACHED = "max_delegations_reached"


@dataclass(frozen=True)
class DelegationSearchDiagnostic:
    """Information about where a delegation search stopped.

    The diagnostic contains no target path or metadata contents.
    """

    role: str
    stop_reason: DelegationSearchStopReason
    timestamp: datetime

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")

    @classmethod
    def create(
        cls,
        role: str,
        stop_reason: DelegationSearchStopReason,
    ) -> DelegationSearchDiagnostic:
        return cls(role, stop_reason, datetime.now(UTC))
