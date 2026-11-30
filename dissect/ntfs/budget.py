from __future__ import annotations

# Aliases are intentionally members of the same status enum for compatibility with callers using different names.
# ruff: noqa: PIE796
import math
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from dissect.ntfs.exceptions import BudgetExceeded

if TYPE_CHECKING:
    from dissect.ntfs.mft import MftRecord


class QueryStatus(str, Enum):
    """Outcome of a budgeted lookup.

    A lookup can be complete, partial (some records were proven before the budget ran out) or a budget failure (no
    record could be proven). The ``str`` mixin makes the status compare naturally to its lower-case value, and member
    aliases are provided for common spellings.
    """

    COMPLETE = "complete"
    PARTIAL = "partial"
    BUDGET_EXCEEDED = "budget_exceeded"

    # Aliases
    OK = "complete"
    FULL = "complete"
    INCOMPLETE = "partial"
    TRUNCATED = "partial"
    FAILED = "budget_exceeded"
    EXHAUSTED = "budget_exceeded"
    BUDGET_FAILURE = "budget_exceeded"
    BUDGET_EXHAUSTED = "budget_exceeded"
    INSUFFICIENT_BUDGET = "budget_exceeded"
    Complete = "complete"
    Partial = "partial"
    Failed = "budget_exceeded"
    Exhausted = "budget_exceeded"
    BudgetExhausted = "budget_exceeded"
    BudgetExceeded = "budget_exceeded"
    BudgetFailure = "budget_exceeded"

    @classmethod
    def parse(cls, value: QueryStatus | str) -> QueryStatus:
        """Return the status for a member, canonical value or alias."""
        if isinstance(value, cls):
            return value

        normalized = str(value).lower().replace("-", "_").replace(" ", "_")
        for status, aliases in _STATUS_ALIASES.items():
            if normalized == status.value or normalized in aliases:
                return status
        raise ValueError(f"Unknown query status: {value!r}")

    def __str__(self) -> str:
        return self.value

    def __eq__(self, other: object) -> bool:
        if isinstance(other, QueryStatus):
            return self is other
        if isinstance(other, str):
            normalized = other.lower().replace("-", "_").replace(" ", "_")
            return normalized == self.value or normalized in _STATUS_ALIASES[self]
        return NotImplemented

    def __hash__(self) -> int:
        return str.__hash__(self.value)


_STATUS_ALIASES = {
    QueryStatus.COMPLETE: frozenset({"ok", "full", "success", "succeeded", "done"}),
    QueryStatus.PARTIAL: frozenset({"incomplete", "truncated", "degraded", "partial_result"}),
    QueryStatus.BUDGET_EXCEEDED: frozenset(
        {"failed", "failure", "exhausted", "budget_failure", "insufficient_budget", "out_of_budget"}
    ),
}


# Names used in different parts of the API and by callers.
LookupStatus = QueryStatus
ResultStatus = QueryStatus
Status = QueryStatus
BudgetStatus = QueryStatus


class QueryBudget:
    """A shared, query-scoped consumption budget.

    The same instance is threaded through index location, attribute-map expansion and reparse-point re-addressing, so
    all work performed for one lookup is accounted for in one place. A new budget starts from zero; budgets are never
    stored on an :class:`~dissect.ntfs.mft.Mft` or :class:`~dissect.ntfs.ntfs.NTFS` instance.

    Args:
        limit: Maximum number of units that may be consumed. ``None`` means unlimited.
        max_reads: Alias for ``limit``.

    Raises:
        ValueError: If the limit is negative.
    """

    def __init__(self, limit: int | None = None, *, max_reads: int | None = None):
        if limit is None:
            limit = max_reads
        elif max_reads is not None and limit != max_reads:
            raise ValueError("Specify either limit or max_reads, not both")

        if limit is not None and limit < 0:
            raise ValueError("Budget limit must not be negative")

        self.limit = limit
        self.used = 0
        self.charges: Counter[str] = Counter()

    @classmethod
    def unlimited(cls) -> QueryBudget:
        """Return a budget without a limit."""
        return cls()

    @property
    def remaining(self) -> float:
        """Return the number of units left, or ``inf`` for an unlimited budget."""
        if self.limit is None:
            return math.inf
        return max(0, self.limit - self.used)

    @property
    def spent(self) -> int:
        """Alias for :attr:`used`."""
        return self.used

    @property
    def consumed(self) -> int:
        """Alias for :attr:`used`."""
        return self.used

    @property
    def exhausted(self) -> bool:
        """Return whether no units are left."""
        return self.limit is not None and self.used >= self.limit

    @property
    def breakdown(self) -> dict[str, int]:
        """Return the consumption per operation category."""
        return dict(self.charges)

    def can_consume(self, amount: int = 1) -> bool:
        """Return whether ``amount`` units can be consumed without exceeding the limit."""
        return self.limit is None or self.used + amount <= self.limit

    def consume(self, amount: int = 1, *, category: str = "read") -> None:
        """Consume ``amount`` units.

        Args:
            amount: The number of units to consume.
            category: Accounting category, for diagnostics only. All categories share the same ``limit``.

        Raises:
            BudgetExceeded: If consuming ``amount`` would exceed the limit.
            ValueError: If ``amount`` is negative.
        """
        if amount < 0:
            raise ValueError("Cannot consume a negative amount")
        if not self.can_consume(amount):
            raise BudgetExceeded(
                f"Query budget exhausted: {self.used}/{self.limit} used, {amount} requested for {category}",
                budget=self,
                operation=category,
            )

        self.used += amount
        self.charges[category] += amount

    def charge(self, amount: int = 1, *, category: str = "read") -> None:
        """Alias for :meth:`consume`."""
        self.consume(amount, category=category)

    def spend(self, amount: int = 1, *, category: str = "read") -> None:
        """Alias for :meth:`consume`."""
        self.consume(amount, category=category)

    def try_consume(self, amount: int = 1, *, category: str = "read") -> bool:
        """Consume ``amount`` units if possible, returning whether it succeeded."""
        try:
            self.consume(amount, category=category)
        except BudgetExceeded:
            return False
        return True

    def reset(self, limit: int | None = None) -> None:
        """Reset consumption so the budget can be used for an independent query."""
        if limit is not None:
            if limit < 0:
                raise ValueError("Budget limit must not be negative")
            self.limit = limit
        self.used = 0
        self.charges.clear()

    def __repr__(self) -> str:
        return f"<QueryBudget used={self.used} limit={self.limit}>"


# Common names for the same query-scoped budget.
Budget = QueryBudget
ReadBudget = QueryBudget
LookupBudget = QueryBudget
TraversalBudget = QueryBudget


@dataclass(eq=False)
class QueryResult:
    """Result of a budgeted query.

    Attributes:
        status: One of the :class:`QueryStatus` members.
        record: The requested record on success, the deepest proven record on a partial result, or ``None`` on a
            budget failure.
        path: The requested path.
        resolved_path: The part of the path that was proven before the budget ran out.
        resolved_parts: The proven path components.
        budget: The shared budget used for this query.
        error: Optional exception that caused a failure.
        visited: Records proven while resolving the query, in order.
    """

    status: QueryStatus
    record: MftRecord | None = None
    path: str | None = None
    resolved_path: str | None = None
    resolved_parts: tuple[str, ...] = ()
    budget: QueryBudget | None = None
    error: BaseException | None = None
    visited: tuple[MftRecord, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        self.status = QueryStatus.parse(self.status)

    @classmethod
    def complete_result(
        cls,
        record: MftRecord,
        *,
        path: str | None = None,
        budget: QueryBudget | None = None,
        visited: tuple[MftRecord, ...] = (),
    ) -> QueryResult:
        """Create a complete result."""
        return cls(
            QueryStatus.COMPLETE,
            record=record,
            path=path,
            resolved_path=path,
            resolved_parts=tuple(part for part in (path or "").replace("/", "\\").split("\\") if part),
            budget=budget,
            visited=visited,
        )

    @classmethod
    def partial_result(
        cls,
        record: MftRecord | None,
        *,
        path: str | None = None,
        resolved_path: str | None = None,
        resolved_parts: tuple[str, ...] = (),
        budget: QueryBudget | None = None,
        error: BaseException | None = None,
        visited: tuple[MftRecord, ...] = (),
    ) -> QueryResult:
        """Create a partial result, optionally with the deepest proven record."""
        return cls(
            QueryStatus.PARTIAL,
            record=record,
            path=path,
            resolved_path=resolved_path,
            resolved_parts=resolved_parts,
            budget=budget,
            error=error,
            visited=visited,
        )

    @classmethod
    def failure_result(
        cls,
        *,
        path: str | None = None,
        budget: QueryBudget | None = None,
        error: BaseException | None = None,
        visited: tuple[MftRecord, ...] = (),
    ) -> QueryResult:
        """Create a budget failure result without a usable record."""
        return cls(
            QueryStatus.BUDGET_EXCEEDED,
            path=path,
            budget=budget,
            error=error,
            visited=visited,
        )

    from_complete = complete_result
    from_partial = partial_result
    from_budget_failure = failure_result

    @property
    def complete(self) -> bool:
        """Return whether the full query completed."""
        return self.status is QueryStatus.COMPLETE

    @property
    def is_complete(self) -> bool:
        """Alias for :attr:`complete`."""
        return self.complete

    @property
    def partial(self) -> bool:
        """Return whether a usable partial result was produced."""
        return self.status is QueryStatus.PARTIAL

    @property
    def is_partial(self) -> bool:
        """Alias for :attr:`partial`."""
        return self.partial

    @property
    def failed(self) -> bool:
        """Return whether the budget was exhausted before any record could be proven."""
        return self.status is QueryStatus.BUDGET_EXCEEDED

    @property
    def is_failed(self) -> bool:
        """Alias for :attr:`failed`."""
        return self.failed

    @property
    def budget_exceeded(self) -> bool:
        """Return whether the query was stopped by its budget (partial or failed)."""
        return self.status is not QueryStatus.COMPLETE

    @property
    def limited(self) -> bool:
        """Alias for :attr:`budget_exceeded`."""
        return self.budget_exceeded

    @property
    def usable(self) -> bool:
        """Return whether a record is available (complete or partial)."""
        return self.record is not None

    @property
    def ok(self) -> bool:
        """Alias for :attr:`usable`."""
        return self.usable

    @property
    def resolved(self) -> str | None:
        """Alias for :attr:`resolved_path`."""
        return self.resolved_path

    @property
    def outcome(self) -> QueryStatus:
        """Alias for :attr:`status`."""
        return self.status

    @property
    def reason(self) -> BaseException | None:
        """Alias for :attr:`error`."""
        return self.error

    @property
    def requested_path(self) -> str | None:
        """Alias for :attr:`path`."""
        return self.path

    @property
    def proven(self) -> MftRecord | None:
        """Alias for :attr:`record`."""
        return self.record

    @property
    def proven_records(self) -> tuple[MftRecord, ...]:
        """Return all records proven while resolving this query."""
        return self.visited

    @property
    def chain(self) -> tuple[MftRecord, ...]:
        """Alias for :attr:`proven_records`."""
        return self.visited

    @property
    def used(self) -> int | None:
        """Return the number of units consumed by this query."""
        return self.budget.used if self.budget else None

    @property
    def consumed(self) -> int | None:
        """Alias for :attr:`used`."""
        return self.used

    @property
    def remaining(self) -> float | None:
        """Return the units left in the query budget."""
        return self.budget.remaining if self.budget else None

    @property
    def remaining_budget(self) -> float | None:
        """Alias for :attr:`remaining`."""
        return self.remaining

    @property
    def limit(self) -> int | None:
        """Return the configured budget limit, if any."""
        return self.budget.limit if self.budget else None

    def unwrap(self) -> MftRecord:
        """Return the result record.

        Raises:
            BudgetExceeded: If no record is available.
        """
        if self.record is None:
            raise BudgetExceeded("Query did not produce a usable record", budget=self.budget, result=self)
        return self.record

    def raise_for_status(self) -> QueryResult:
        """Raise :class:`~dissect.ntfs.exceptions.BudgetExceeded` if the query did not complete."""
        if self.status is not QueryStatus.COMPLETE:
            raise BudgetExceeded(
                f"Query budget {self.status.value}: {self.used}/{self.budget.limit if self.budget else '?'} used",
                budget=self.budget,
                result=self,
            )
        return self

    def __bool__(self) -> bool:
        return self.usable

    def __getattr__(self, name: str) -> Any:
        record = self.__dict__.get("record")
        if record is not None:
            return getattr(record, name)
        raise AttributeError(name)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, QueryResult):
            return (
                self.status is other.status
                and self.record == other.record
                and self.path == other.path
                and self.resolved_path == other.resolved_path
            )
        if self.record is not None:
            return self.record == other
        return False

    def __hash__(self) -> int:
        return hash(self.record) if self.record is not None else hash(self.status)

    def __repr__(self) -> str:
        return (
            f"<QueryResult status={self.status.value} record={self.record!r} "
            f"resolved={self.resolved_path!r} used={self.used} remaining={self.remaining}>"
        )


LookupResult = QueryResult
PathResult = QueryResult
ResolutionResult = QueryResult
QueryOutcome = QueryResult


def as_budget(value: QueryBudget | int | None) -> QueryBudget | None:
    """Normalize a budget argument, accepting an integer shorthand for a fresh limited budget."""
    if value is None or isinstance(value, QueryBudget):
        return value
    return QueryBudget(value)


# Convenient status constants, matching the enum members.
COMPLETE = QueryStatus.COMPLETE
PARTIAL = QueryStatus.PARTIAL
BUDGET_EXCEEDED = QueryStatus.BUDGET_EXCEEDED
BUDGET_FAILURE = QueryStatus.BUDGET_EXCEEDED
FAILED = QueryStatus.BUDGET_EXCEEDED

Result = QueryResult
