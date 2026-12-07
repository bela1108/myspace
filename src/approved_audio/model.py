"""Approval records and byte-range coverage evaluation.

A review approval authorizes one contiguous half-open byte interval
``[start, end)`` of one specific version of an audio entity. A requested
fragment is deliverable only when it is fully contained in the union of the
intervals approved for that exact entity version.
"""

from __future__ import annotations

import hashlib
import os
import threading
import typing as t
from dataclasses import dataclass

#: Coverage was evaluated against approvals for a different entity version.
REASON_NO_APPROVAL = "no_approval_for_version"

#: The requested span crosses bytes that no approval covers.
REASON_COVERAGE_GAP = "coverage_gap"


def compute_content_version(
    path: str | os.PathLike[str], *, chunk_size: int = 1024 * 1024
) -> str:
    """Return a strong version token bound to the exact file bytes.

    The token is a ``sha256`` digest of the entity content. Approvals created
    for one version never apply to different bytes, even if the path and size
    are unchanged.
    """
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


@dataclass(frozen=True, slots=True)
class Approval:
    """A single reviewed interval grant.

    :param approval_id: Stable identifier used to trace deliveries.
    :param entity_id: The audio entity the interval belongs to.
    :param version: Entity version (content token) the grant applies to.
    :param start: First readable byte (inclusive).
    :param end: One past the last readable byte (exclusive).
    :param reviewer: The review officer who issued the grant.
    :param note: Optional review note.
    """

    approval_id: str
    entity_id: str
    version: str
    start: int
    end: int
    reviewer: str = "review-officer"
    note: str = ""

    def covers(self, start: int, end: int) -> bool:
        """Return whether this approval contains the whole ``[start, end)``."""
        return self.start <= start and end <= self.end


@dataclass(frozen=True, slots=True)
class CoverageDecision:
    """Result of evaluating a requested byte span against approvals."""

    allowed: bool
    entity_id: str
    version: str
    start: int
    end: int
    #: Approvals whose intervals cover the requested span (traceability).
    approvals: tuple[Approval, ...] = ()
    #: Uncovered sub-intervals inside the requested span, ``(start, end)``.
    missing: tuple[tuple[int, int], ...] = ()
    #: Machine-readable denial reason when :attr:`allowed` is false.
    reason: str | None = None


class ApprovalRegistry:
    """Thread-safe store of review approvals grouped by entity version."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._approvals: dict[tuple[str, str], list[Approval]] = {}

    def add(self, approval: Approval) -> Approval:
        if not (0 <= approval.start < approval.end):
            raise ValueError(
                f"invalid approval interval [{approval.start}, {approval.end})"
            )
        with self._lock:
            self._approvals.setdefault(
                (approval.entity_id, approval.version), []
            ).append(approval)
        return approval

    def grant(
        self,
        approval_id: str,
        entity_id: str,
        version: str,
        start: int,
        end: int,
        *,
        reviewer: str = "review-officer",
        note: str = "",
    ) -> Approval:
        """Create and register an approval for ``[start, end)``."""
        return self.add(
            Approval(
                approval_id=approval_id,
                entity_id=entity_id,
                version=version,
                start=start,
                end=end,
                reviewer=reviewer,
                note=note,
            )
        )

    def approvals_for(self, entity_id: str, version: str) -> tuple[Approval, ...]:
        """Return the version's approvals ordered by interval start."""
        with self._lock:
            approvals = self._approvals.get((entity_id, version), ())
            return tuple(
                sorted(approvals, key=lambda approval: (approval.start, approval.end))
            )

    def evaluate(
        self, entity_id: str, version: str, start: int, end: int
    ) -> CoverageDecision:
        """Decide whether ``[start, end)`` is fully covered by approvals.

        Coverage is evaluated against the union of the approved intervals for
        the exact entity version. A span that crosses an unapproved gap is
        rejected even when both sides are individually approved.
        """
        if end <= start:
            raise ValueError(f"invalid requested span [{start}, {end})")

        approvals = self.approvals_for(entity_id, version)

        if not approvals:
            return CoverageDecision(
                allowed=False,
                entity_id=entity_id,
                version=version,
                start=start,
                end=end,
                reason=REASON_NO_APPROVAL,
            )

        contributing: list[Approval] = []
        covered_until = start

        for approval in approvals:
            if approval.end <= covered_until:
                # Already covered by an earlier overlapping interval.
                continue
            if approval.start > covered_until:
                # Sorted intervals: every later interval starts after the gap.
                break
            contributing.append(approval)
            if approval.end > covered_until:
                covered_until = approval.end
            if covered_until >= end:
                break

        if covered_until >= end:
            return CoverageDecision(
                allowed=True,
                entity_id=entity_id,
                version=version,
                start=start,
                end=end,
                approvals=tuple(contributing),
            )

        return CoverageDecision(
            allowed=False,
            entity_id=entity_id,
            version=version,
            start=start,
            end=end,
            approvals=tuple(contributing),
            missing=self._missing_intervals(approvals, start, end),
            reason=REASON_COVERAGE_GAP,
        )

    @staticmethod
    def _missing_intervals(
        approvals: t.Sequence[Approval], start: int, end: int
    ) -> tuple[tuple[int, int], ...]:
        """Sub-intervals of ``[start, end)`` not covered by any approval."""
        overlaps = sorted(
            (approval.start, approval.end)
            for approval in approvals
            if approval.end > start and approval.start < end
        )
        missing: list[tuple[int, int]] = []
        cursor = start

        for interval_start, interval_end in overlaps:
            if interval_end <= cursor:
                continue
            if interval_start > cursor:
                missing.append((cursor, min(interval_start, end)))
            cursor = max(cursor, interval_end)
            if cursor >= end:
                break

        if cursor < end:
            missing.append((cursor, end))

        return tuple(
            (missing_start, missing_end)
            for missing_start, missing_end in missing
            if missing_end > missing_start
        )
