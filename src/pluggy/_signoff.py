"""Sign-off aggregation helpers."""

from __future__ import annotations

from collections.abc import Hashable
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import final


class SignoffDecision(str, Enum):
    """Decision made by a reviewing department."""

    APPROVED = "approved"
    ABSTAINED = "abstained"
    REJECTED = "rejected"


@final
@dataclass(frozen=True, slots=True)
class Signoff:
    """A department's decision for a sign-off hook."""

    department: Hashable
    decision: SignoffDecision
    reason: str | None = None

    @classmethod
    def approve(cls, department: Hashable) -> Signoff:
        return cls(department, SignoffDecision.APPROVED)

    @classmethod
    def abstain(cls, department: Hashable) -> Signoff:
        return cls(department, SignoffDecision.ABSTAINED)

    @classmethod
    def reject(cls, department: Hashable, reason: str | None = None) -> Signoff:
        return cls(department, SignoffDecision.REJECTED, reason)

    @property
    def is_approved(self) -> bool:
        return self.decision is SignoffDecision.APPROVED

    @property
    def is_abstention(self) -> bool:
        return self.decision is SignoffDecision.ABSTAINED

    @property
    def is_rejection(self) -> bool:
        return self.decision is SignoffDecision.REJECTED


@final
@dataclass(frozen=True, slots=True)
class SignoffResult:
    """Aggregated decisions from a sign-off hook."""

    approved: bool
    departments: tuple[Hashable, ...]
    signoffs: tuple[Signoff, ...]


class SignoffRejected(Exception):
    """An exception-based rejection from a sign-off hook implementation."""

    def __init__(self, signoff: Signoff) -> None:
        if not signoff.is_rejection:
            raise ValueError("SignoffRejected requires a rejection sign-off")
        self.signoff = signoff
        message = signoff.reason or f"Department {signoff.department!r} rejected"
        super().__init__(message)


def aggregate_signoffs(results: Sequence[object]) -> SignoffResult:
    """Aggregate sign-offs, keeping the first decision from each department."""

    signoffs: list[Signoff] = []
    departments: list[Hashable] = []
    seen_departments: set[Hashable] = set()

    for result in results:
        if not isinstance(result, Signoff):
            raise TypeError(
                "dual-sign-off hooks must return None or a Signoff instance, "
                f"got {type(result).__name__}"
            )
        if result.department in seen_departments:
            continue
        seen_departments.add(result.department)
        departments.append(result.department)
        signoffs.append(result)

    approved_departments = {
        signoff.department for signoff in signoffs if signoff.is_approved
    }
    has_rejection = any(signoff.is_rejection for signoff in signoffs)
    approved = not has_rejection and len(approved_departments) >= 2

    return SignoffResult(
        approved=approved,
        departments=tuple(departments),
        signoffs=tuple(signoffs),
    )
