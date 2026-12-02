"""Explainable notification arbitration for correlation matches.

The correlation matchers in :mod:`sigma.matching` decide whether the detection
condition of a correlation rule is satisfied.  This module deliberately does not
change that decision.  Instead, it takes the resulting :class:`SigmaMatch`
objects and produces an explainable :class:`CorrelationVerdict` that separates
the offline detection outcome from the notification publication outcome:

* a match that is silenced remains a recorded alert and can be traced later;
* silence is scoped to a department and evaluated against fixed timestamps;
* every verdict records the correlation window and the configuration generation
  that was used to form the underlying alert;
* repeated consumption of the same event/match is idempotent for notification.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from sigma.correlations import SigmaCorrelationRule
from sigma.matching.match import SigmaMatch


class NotificationDecision(Enum):
    """Publication decision made after a correlation condition already matched."""

    NOTIFY = "notify"
    SILENCED = "silenced"


@dataclass(frozen=True)
class SilenceWindow:
    """Department-scoped work handover silence interval.

    The interval is half-open: ``start <= timestamp < end``.  A silence that ends
    at ``end`` therefore does not affect an alert whose match timestamp is exactly
    ``end``; the next alert is notifiable again.
    """

    department: str
    start: datetime
    end: datetime
    reason: str = "work handover"

    def __post_init__(self) -> None:
        if self.end <= self.start:
            raise ValueError("Silence window end must be after its start")

    def contains(self, timestamp: datetime) -> bool:
        """Return whether ``timestamp`` falls into the half-open silence window."""
        return self.start <= timestamp < self.end


@dataclass(frozen=True)
class SilencePolicy:
    """Immutable silence configuration with a monotonically increasing generation."""

    windows: frozenset[SilenceWindow] = frozenset()
    generation: int = 1

    def __post_init__(self) -> None:
        if self.generation < 1:
            raise ValueError("Silence policy generation must be a positive integer")

    @classmethod
    def create(
        cls,
        windows: list[SilenceWindow] | frozenset[SilenceWindow] | None = None,
        generation: int = 1,
    ) -> "SilencePolicy":
        return cls(windows=frozenset(windows or ()), generation=generation)

    def active_window(self, department: str, timestamp: datetime) -> SilenceWindow | None:
        """Return the silence window active for a department at a fixed timestamp."""
        for window in self.windows:
            if window.department == department and window.contains(timestamp):
                return window
        return None


@dataclass(frozen=True)
class CorrelationWindowInfo:
    """Window metadata that explains how a correlation alert was formed."""

    rule_name: str | None
    timespan_spec: str
    window_seconds: int
    group_values: dict[str, Any] | None
    event_count: int
    window_start: datetime
    window_end: datetime
    match_timestamp: datetime


@dataclass(frozen=True)
class CorrelationVerdict:
    """Explainable arbitration result attached to a real correlation match.

    ``match`` is always the unmodified detection hit.  ``decision`` only governs
    notification publication; the alert itself is retained in the audit trail.
    """

    match: SigmaMatch
    correlation_key: str
    department: str | None
    decision: NotificationDecision
    window_info: CorrelationWindowInfo
    policy_generation: int
    silenced_by: SilenceWindow | None = None
    reasons: tuple[str, ...] = field(default=())

    @property
    def notify(self) -> bool:
        """Whether the notification may be published."""
        return self.decision is NotificationDecision.NOTIFY

    def to_dict(self) -> dict[str, Any]:
        """Serialize the verdict for durable, post-hoc inspection."""
        return {
            "correlation_key": self.correlation_key,
            "rule_name": self.window_info.rule_name,
            "department": self.department,
            "decision": self.decision.value,
            "policy_generation": self.policy_generation,
            "silenced_by": (
                {
                    "department": self.silenced_by.department,
                    "start": self.silenced_by.start.isoformat(),
                    "end": self.silenced_by.end.isoformat(),
                    "reason": self.silenced_by.reason,
                }
                if self.silenced_by is not None
                else None
            ),
            "reasons": list(self.reasons),
            "window": {
                "timespan": self.window_info.timespan_spec,
                "window_seconds": self.window_info.window_seconds,
                "group_values": self.window_info.group_values,
                "event_count": self.window_info.event_count,
                "window_start": self.window_info.window_start.isoformat(),
                "window_end": self.window_info.window_end.isoformat(),
                "match_timestamp": self.window_info.match_timestamp.isoformat(),
            },
        }


@dataclass(frozen=True)
class _PolicySnapshot:
    """Policy and rule metadata used for a single arbitration pass."""

    policy: SilencePolicy
    rules_by_name: dict[str, SigmaCorrelationRule]


class NotificationGate:
    """Arbitrates correlation matches without altering their detection result.

    The gate accepts a :class:`SilencePolicy`, keeps an immutable verdict audit log
    and deduplicates notification decisions by a stable correlation key.  Replaying
    the same match therefore never publishes a second notification and always
    returns the original verdict.
    """

    def __init__(
        self,
        rules: list[SigmaCorrelationRule] | dict[str, SigmaCorrelationRule],
        policy: SilencePolicy | None = None,
        department_field: str = "department",
    ) -> None:
        if isinstance(rules, dict):
            rules_by_name = dict(rules)
        else:
            rules_by_name = {rule.name: rule for rule in rules}
        self._rules_by_name = rules_by_name
        self._department_field = department_field
        self._snapshot = _PolicySnapshot(
            policy=policy or SilencePolicy(),
            rules_by_name=rules_by_name,
        )
        self._verdicts_by_key: dict[str, CorrelationVerdict] = {}
        self._audit: list[CorrelationVerdict] = []

    @property
    def policy_generation(self) -> int:
        return self._snapshot.policy.generation

    def update_policy(self, policy: SilencePolicy) -> None:
        """Replace the silence policy as a new immutable configuration generation.

        Existing verdicts remain untouched and retain the generation that was active
        when they were decided.
        """
        self._snapshot = _PolicySnapshot(
            policy=policy,
            rules_by_name=self._rules_by_name,
        )

    def process(self, match: SigmaMatch) -> CorrelationVerdict:
        """Arbitrate one correlation match idempotently."""
        correlation_key = self.build_correlation_key(match)
        existing = self._verdicts_by_key.get(correlation_key)
        if existing is not None:
            return existing

        verdict = self._decide(match, correlation_key)
        self._verdicts_by_key[correlation_key] = verdict
        self._audit.append(verdict)
        return verdict

    def process_many(self, matches: list[SigmaMatch]) -> list[CorrelationVerdict]:
        return [self.process(match) for match in matches]

    def notifications(self) -> list[CorrelationVerdict]:
        """Return all verdicts that may be published as notifications."""
        return [verdict for verdict in self._audit if verdict.notify]

    def audit_log(self) -> list[CorrelationVerdict]:
        """Return the append-only offline audit trail, including silenced alerts."""
        return list(self._audit)

    def get_verdict(self, correlation_key: str) -> CorrelationVerdict | None:
        """Recover the original verdict state for a correlation key."""
        return self._verdicts_by_key.get(correlation_key)

    def build_correlation_key(self, match: SigmaMatch) -> str:
        """Build a stable identity from rule, window, group and contributing events.

        The identity is independent of publication state and deterministic for the
        same event set, so re-consuming identical events resolves to one verdict.
        """
        event_ids = [
            event.get_raw() for event in sorted(match.events, key=lambda event: event.get_raw())
        ]
        group = match.group_values or {}
        group_part = ",".join(f"{key}={group[key]!r}" for key in sorted(group.keys()))
        rule_name = getattr(match.rule, "name", None) or type(match.rule).__name__
        return "|".join(
            [
                rule_name,
                match.timestamp.isoformat(),
                group_part,
                *event_ids,
            ]
        )

    def _decide(self, match: SigmaMatch, correlation_key: str) -> CorrelationVerdict:
        rule_name = getattr(match.rule, "name", None)
        rule = self._rules_by_name.get(rule_name) if rule_name is not None else None
        window_info = self._build_window_info(match, rule)
        department = self._extract_department(match)
        policy = self._snapshot.policy

        reasons: list[str] = [
            "correlation condition matched; detection hit retained independently of silence"
        ]
        silenced_by: SilenceWindow | None = None
        if department is None:
            decision = NotificationDecision.NOTIFY
            reasons.append("no department field present; silence cannot be scoped")
        else:
            silenced_by = policy.active_window(department, match.timestamp)
            if silenced_by is None:
                decision = NotificationDecision.NOTIFY
                reasons.append(
                    f"no active silence window for department '{department}' "
                    f"under policy generation {policy.generation}"
                )
            else:
                decision = NotificationDecision.SILENCED
                reasons.append(
                    f"department '{department}' is silenced until {silenced_by.end.isoformat()} "
                    f"by policy generation {policy.generation}: {silenced_by.reason}"
                )

        return CorrelationVerdict(
            match=match,
            correlation_key=correlation_key,
            department=department,
            decision=decision,
            window_info=window_info,
            policy_generation=policy.generation,
            silenced_by=silenced_by,
            reasons=tuple(reasons),
        )

    def _build_window_info(
        self,
        match: SigmaMatch,
        rule: SigmaCorrelationRule | None,
    ) -> CorrelationWindowInfo:
        if rule is None:
            timespan_spec = "unknown"
            window_seconds = 0
        else:
            timespan_spec = rule.timespan.spec
            window_seconds = rule.timespan.seconds
        event_timestamps = [event.timestamp for event in match.events]
        window_start = min(event_timestamps) if event_timestamps else match.timestamp
        return CorrelationWindowInfo(
            rule_name=getattr(match.rule, "name", None),
            timespan_spec=timespan_spec,
            window_seconds=window_seconds,
            group_values=dict(match.group_values) if match.group_values is not None else None,
            event_count=len(match.events),
            window_start=window_start,
            window_end=match.timestamp,
            match_timestamp=match.timestamp,
        )

    def _extract_department(self, match: SigmaMatch) -> str | None:
        departments: set[Any] = set()
        for event in match.events:
            value = event.data.get(self._department_field)
            if value is not None:
                departments.add(value)
        if not departments:
            return None
        if len(departments) > 1:
            ordered = sorted(str(department) for department in departments)
            return ",".join(ordered)
        return str(next(iter(departments)))
