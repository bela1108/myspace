"""
Time-bounded CSP exemption state machine.

A grant is a short-lived, auditable exemption that withholds the
Content-Security-Policy header for a segment-scoped set of paths during a fixed
time window. The same state machine is shared by the two integration points:

* csp.middleware.CSPMiddleware evaluates grants declared in
  CONTENT_SECURITY_POLICY["EXEMPTIONS"] /
  CONTENT_SECURITY_POLICY_REPORT_ONLY["EXEMPTIONS"] and grants issued at runtime
  through ExemptionRegistry.
* csp.decorators.csp_exemption attaches a grant to the decorated view's
  response, which the middleware evaluates with the very same machine.

The lifecycle is driven by an injectable clock and uses the half-open window
[valid_from, valid_until):

    PENDING --now >= valid_from--> ACTIVE --now >= valid_until--> EXPIRED
       |                               |
       +------------ revoke -----------+--> REVOKED

PENDING and EXPIRED both keep the long-term CSP configuration in force; only
ACTIVE (and not REVOKED) withholds the header. Because expiry is evaluated on
every request, protection recovers naturally when the window ends without any
manual cleanup.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from datetime import timezone as utc_timezone
from enum import Enum
from typing import Any, Protocol

from django.utils import timezone as django_timezone
from django.utils.dateparse import parse_datetime

from csp.exceptions import CSPExemptionError, CSPExemptionIssuanceError

logger = logging.getLogger("csp.exemptions")

#: Grants longer than this produce a pre-deployment review warning.
DEFAULT_MAX_EXEMPTION_DURATION = timedelta(days=7)

TARGET_ENFORCED = "enforced"
TARGET_REPORT_ONLY = "report_only"
TARGET_BOTH = "both"
VALID_TARGETS = (TARGET_ENFORCED, TARGET_REPORT_ONLY, TARGET_BOTH)

#: Stable reason codes recorded on every decision and in the audit trail.
REASON_PENDING = "exemption_pending"
REASON_ACTIVE = "exemption_active"
REASON_EXPIRED = "exemption_expired"
REASON_REVOKED = "exemption_revoked"

SOURCE_SETTINGS = "settings"
SOURCE_DECORATOR = "decorator"
SOURCE_REGISTRY = "registry"


class ExemptionState(str, Enum):
    """States of an exemption grant at a given clock instant."""

    PENDING = "pending"  # Before valid_from: issued for review, not yet in force.
    ACTIVE = "active"  # Inside [valid_from, valid_until): exemption applies.
    EXPIRED = "expired"  # At/after valid_until: long-term CSP is restored.
    REVOKED = "revoked"  # Manually withdrawn (e.g. during an alert investigation).


class Clock(Protocol):
    """Protocol for the clock used by the state machine."""

    def now(self) -> datetime: ...


class SystemClock:
    """Clock backed by Django's timezone-aware django.utils.timezone.now."""

    def now(self) -> datetime:
        return django_timezone.now()


class FakeClock:
    """Deterministic clock for tests and the three-point verification demo."""

    def __init__(self, current: datetime | str) -> None:
        self.current = coerce_datetime(current)

    def now(self) -> datetime:
        return self.current

    def set(self, value: datetime | str) -> datetime:
        self.current = coerce_datetime(value)
        return self.current

    def advance(
        self,
        *,
        seconds: float = 0,
        minutes: float = 0,
        hours: float = 0,
        days: float = 0,
    ) -> datetime:
        self.current = self.current + timedelta(seconds=seconds, minutes=minutes, hours=hours, days=days)
        return self.current


def coerce_datetime(value: datetime | str) -> datetime:
    """Normalize a datetime/ISO-8601 string to a timezone-aware UTC datetime."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        parsed = parse_datetime(value)
        if parsed is None:
            raise CSPExemptionIssuanceError(f"Could not parse datetime {value!r}; use ISO-8601, e.g. '2026-12-05T10:00:00+08:00'.")
    else:
        raise CSPExemptionIssuanceError(f"Expected a datetime or ISO-8601 string, got {type(value).__name__}.")
    if django_timezone.is_aware(parsed):
        return parsed.astimezone(utc_timezone.utc)
    # Naive values are interpreted in the active Django timezone.
    return django_timezone.make_aware(parsed, django_timezone.get_current_timezone()).astimezone(utc_timezone.utc)


def normalize_path_prefix(prefix: str) -> str:
    """Validate and normalize a scope prefix (trailing slash removed except /)."""
    if not isinstance(prefix, str) or not prefix.strip():
        raise CSPExemptionIssuanceError("Exemption path scope must be a non-empty string.")
    if not prefix.startswith("/"):
        raise CSPExemptionIssuanceError(f"Exemption path scope {prefix!r} must start with '/'.")
    if len(prefix) > 1 and prefix.endswith("/"):
        prefix = prefix.rstrip("/")
    return prefix


def path_matches_prefix(path: str, prefix: str) -> bool:
    """Segment-aware prefix matching.

    /support/callback matches /support/callback itself and
    /support/callback/voice (and a trailing-slash prefix form), but never
    /support/callback-evil.
    """
    normalized = normalize_path_prefix(prefix)
    if normalized == "/":
        return True
    if path == normalized:
        return True
    return path.startswith(normalized + "/")


@dataclass(frozen=True)
class ExemptionGrant:
    """An issued, time-bounded exemption rule.

    Issuance rules enforced here:

    * id and reason are required so every decision can be audited.
    * valid_until must be strictly after valid_from.
    * paths (when given) are absolute, segment-aware URL prefixes; an empty
      tuple means the grant is scoped to the view that attached it.
    * target selects the enforced header, the report-only header, or both.
    """

    id: str
    valid_from: datetime | str
    valid_until: datetime | str
    reason: str
    paths: tuple[str, ...] = ()
    ticket: str = ""
    issued_by: str = ""
    target: str = TARGET_ENFORCED
    issued_at: datetime | str | None = None
    revoked: bool = False
    revoke_reason: str = ""
    source: str = SOURCE_SETTINGS

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise CSPExemptionIssuanceError("Exemption grant requires a non-empty 'id' (use the change/ticket reference).")
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise CSPExemptionIssuanceError(f"Exemption grant {self.id!r} requires a non-empty 'reason' for the audit trail.")
        valid_from = coerce_datetime(self.valid_from)
        valid_until = coerce_datetime(self.valid_until)
        if valid_until <= valid_from:
            raise CSPExemptionIssuanceError(
                f"Exemption grant {self.id!r} has invalid window: valid_until "
                f"({valid_until.isoformat()}) must be strictly after valid_from "
                f"({valid_from.isoformat()})."
            )
        object.__setattr__(self, "valid_from", valid_from)
        object.__setattr__(self, "valid_until", valid_until)
        object.__setattr__(self, "paths", tuple(normalize_path_prefix(p) for p in self.paths))
        if self.target not in VALID_TARGETS:
            raise CSPExemptionIssuanceError(f"Exemption grant {self.id!r} has invalid target {self.target!r}; expected one of {VALID_TARGETS}.")
        if self.issued_at is not None:
            object.__setattr__(self, "issued_at", coerce_datetime(self.issued_at))

    @property
    def duration(self) -> timedelta:
        return self.valid_until - self.valid_from

    def applies_to(self, target: str) -> bool:
        return self.target == TARGET_BOTH or self.target == target

    def state_at(self, now: datetime | str) -> ExemptionState:
        """Return the state at now using the half-open [from, until) boundary."""
        moment = coerce_datetime(now)
        if self.revoked:
            return ExemptionState.REVOKED
        if moment < self.valid_from:
            return ExemptionState.PENDING
        if moment < self.valid_until:
            return ExemptionState.ACTIVE
        return ExemptionState.EXPIRED

    def matched_scope(self, path: str) -> str | None:
        """Return the matched normalized prefix for path, or None."""
        if not self.paths:
            # View-scoped grant attached by the decorator: it applies to the request
            # whose response carries it.
            return path
        for prefix in self.paths:
            if path_matches_prefix(path, prefix):
                return normalize_path_prefix(prefix)
        return None

    def revoked_copy(self, reason: str) -> ExemptionGrant:
        return replace(self, revoked=True, revoke_reason=reason)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "reason": self.reason,
            "paths": list(self.paths),
            "valid_from": self.valid_from.isoformat(),
            "valid_until": self.valid_until.isoformat(),
            "duration_seconds": int(self.duration.total_seconds()),
            "ticket": self.ticket,
            "issued_by": self.issued_by,
            "target": self.target,
            "source": self.source,
            "revoked": self.revoked,
            "revoke_reason": self.revoke_reason,
        }


@dataclass(frozen=True)
class ExemptionDecision:
    """The machine's verdict for one request, correlated with the response header."""

    exempt: bool
    state: ExemptionState | None
    reason_code: str
    reason: str
    grant_id: str | None
    source: str
    path: str
    target: str
    evaluated_at: datetime
    matched_prefix: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "exempt": self.exempt,
            "state": self.state.value if self.state is not None else None,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "grant_id": self.grant_id,
            "source": self.source,
            "path": self.path,
            "target": self.target,
            "evaluated_at": self.evaluated_at.isoformat(),
            "matched_prefix": self.matched_prefix,
        }


ReasonSink = Callable[[ExemptionDecision], None]


def _build_reason(grant: ExemptionGrant, state: ExemptionState) -> tuple[str, str]:
    """Return (reason_code, human_readable_reason) for a grant state."""
    issuer = grant.issued_by or grant.ticket or "unspecified issuer"
    if state is ExemptionState.ACTIVE:
        return (
            REASON_ACTIVE,
            f"Grant {grant.id!r} issued by {issuer} is ACTIVE for its scope until "
            f"{grant.valid_until.isoformat()} ({grant.reason}); CSP header is withheld.",
        )
    if state is ExemptionState.PENDING:
        return (
            REASON_PENDING,
            f"Grant {grant.id!r} issued by {issuer} is PENDING and starts at {grant.valid_from.isoformat()} ({grant.reason}); CSP stays enforced.",
        )
    if state is ExemptionState.EXPIRED:
        return (
            REASON_EXPIRED,
            f"Grant {grant.id!r} expired at {grant.valid_until.isoformat()} ({grant.reason}); the long-term CSP header is restored.",
        )
    return (
        REASON_REVOKED,
        f"Grant {grant.id!r} was REVOKED" + (f": {grant.revoke_reason}" if grant.revoke_reason else "") + "; CSP stays enforced.",
    )


def _coerce_clock(clock: Clock | Callable[[], datetime] | None) -> Callable[[], datetime] | None:
    if clock is None:
        return None
    if callable(clock):
        return clock
    now_method = getattr(clock, "now", None)
    if callable(now_method):
        return now_method
    raise CSPExemptionError("A clock must be callable or expose a now() method.")


_system_clock = SystemClock()
_clock_lock = threading.RLock()
_clock: Callable[[], datetime] = _system_clock.now


def set_clock(clock: Clock | Callable[[], datetime] | None) -> None:
    """Replace the process-wide clock used by the default registry/middleware.

    Pass None to restore the system clock. Tests and the fake-clock demo use
    FakeClock here.
    """
    global _clock
    with _clock_lock:
        _clock = _coerce_clock(clock) or _system_clock.now


def clock_now() -> datetime:
    with _clock_lock:
        return _clock()


class override_clock:
    """Context manager temporarily installing a clock (or FakeClock)."""

    def __init__(self, clock: Clock | Callable[[], datetime]) -> None:
        self._clock = clock
        self._previous: Callable[[], datetime] | None = None

    def __enter__(self) -> Clock | Callable[[], datetime]:
        global _clock
        with _clock_lock:
            self._previous = _clock
            _clock = _coerce_clock(self._clock) or _system_clock.now
        return self._clock

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        global _clock
        with _clock_lock:
            if self._previous is not None:
                _clock = self._previous


class ExemptionRegistry:
    """Holds issued grants and the append-only audit trail of decisions.

    The middleware uses the process-wide exemption_registry; settings and
    decorator grants are passed per evaluation as candidates while grants issued
    through the registry live here.
    """

    def __init__(
        self,
        grants: Iterable[ExemptionGrant] = (),
        clock: Clock | Callable[[], datetime] | None = None,
    ) -> None:
        self._grants: dict[str, ExemptionGrant] = {}
        self.records: list[ExemptionDecision] = []
        self.sinks: list[ReasonSink] = []
        self._clock = _coerce_clock(clock)
        for grant in grants:
            self.add(grant)

    def add(self, grant: ExemptionGrant, *, replace: bool = False) -> ExemptionGrant:
        if grant.id in self._grants and not replace:
            raise CSPExemptionIssuanceError(f"Duplicate exemption grant id {grant.id!r}; pass replace=True to supersede it.")
        self._grants[grant.id] = grant
        return grant

    def issue(self, **kwargs: Any) -> ExemptionGrant:
        """Validate and register a grant from keyword arguments (issuance API)."""
        return self.add(ExemptionGrant(**kwargs))

    def revoke(self, grant_id: str, reason: str = "") -> ExemptionGrant:
        grant = self._grants.get(grant_id)
        if grant is None:
            raise CSPExemptionError(f"Unknown exemption grant {grant_id!r}.")
        revoked = grant.revoked_copy(reason)
        self._grants[grant_id] = revoked
        return revoked

    def get(self, grant_id: str) -> ExemptionGrant:
        return self._grants[grant_id]

    def all(self) -> tuple[ExemptionGrant, ...]:
        return tuple(self._grants.values())

    def clear(self) -> None:
        """Remove all registered grants and audit records (test helper)."""
        self._grants.clear()
        self.records.clear()

    def add_sink(self, sink: ReasonSink) -> None:
        """Register a callback invoked with every decision (audit forwarding)."""
        self.sinks.append(sink)

    def now(self) -> datetime:
        return self._clock() if self._clock is not None else clock_now()

    def evaluate(
        self,
        path: str,
        *,
        target: str = TARGET_ENFORCED,
        now: datetime | str | None = None,
        grants: Sequence[ExemptionGrant] = (),
    ) -> ExemptionDecision | None:
        """Evaluate all candidate grants for path and return the winning decision.

        Returns None when no grant matches the path/target; the caller then falls
        back to the ordinary CSP configuration chain.
        """
        moment = coerce_datetime(now) if now is not None else self.now()
        matching: list[tuple[ExemptionGrant, ExemptionState, str]] = []
        for grant in (*self._grants.values(), *grants):
            if not grant.applies_to(target):
                continue
            scope = grant.matched_scope(path)
            if scope is None:
                continue
            matching.append((grant, grant.state_at(moment), scope))

        if not matching:
            return None

        active = [item for item in matching if item[1] is ExemptionState.ACTIVE]
        # An active exemption always wins; otherwise report the highest-precedence
        # matching grant so pending/expired reasons stay actionable.
        pool = active if active else matching
        grant, state, scope = self._select_winner(pool)
        exempt = state is ExemptionState.ACTIVE
        reason_code, reason_text = _build_reason(grant, state)
        decision = ExemptionDecision(
            exempt=exempt,
            state=state,
            reason_code=reason_code,
            reason=reason_text,
            grant_id=grant.id,
            source=grant.source,
            path=path,
            target=target,
            evaluated_at=moment,
            matched_prefix=scope,
        )
        self._record(decision)
        return decision

    @staticmethod
    def _select_winner(
        items: Sequence[tuple[ExemptionGrant, ExemptionState, str]],
    ) -> tuple[ExemptionGrant, ExemptionState, str]:
        def precedence(item: tuple[ExemptionGrant, ExemptionState, str]) -> tuple[int, int, datetime, str]:
            grant, _state, scope = item
            # View-decorator grants are explicit per-view declarations; then the
            # most specific (longest) scope wins; newer windows and ids break ties.
            source_score = 1 if grant.source == SOURCE_DECORATOR else 0
            return (source_score, len(scope), grant.valid_from, grant.id)

        return max(items, key=precedence)

    def _record(self, decision: ExemptionDecision) -> None:
        self.records.append(decision)
        for sink in self.sinks:
            sink(decision)
        logger.info(
            "CSP exemption decision for %s [%s]: %s",
            decision.path,
            decision.target,
            decision.reason,
            extra={"csp_exemption_decision": decision.as_dict()},
        )


#: Process-wide registry used by CSPMiddleware and the default audit trail.
exemption_registry = ExemptionRegistry()


_SETTING_KEYS: tuple[tuple[str, str], ...] = (
    ("CONTENT_SECURITY_POLICY", TARGET_ENFORCED),
    ("CONTENT_SECURITY_POLICY_REPORT_ONLY", TARGET_REPORT_ONLY),
)


def grant_from_dict(
    data: Mapping[str, Any],
    *,
    source: str = SOURCE_SETTINGS,
    target: str = TARGET_ENFORCED,
) -> ExemptionGrant:
    """Build a grant from a settings/serialized mapping (accepts UPPER_CASE keys)."""
    if not isinstance(data, Mapping):
        raise CSPExemptionIssuanceError("Exemption grant must be a mapping/dict.")

    def pick(*names: str, default: Any = None) -> Any:
        for name in names:
            if name in data and data[name] is not None:
                return data[name]
        return default

    raw_paths = pick("paths", "PATHS", "path_prefixes", "PATH_PREFIXES", "path", "PATH", default=())
    if isinstance(raw_paths, str):
        paths: tuple[str, ...] = (raw_paths,)
    else:
        paths = tuple(raw_paths)

    raw_report_only = pick("REPORT_ONLY", "report_only", default=False)
    raw_target = pick("target", "TARGET", default=None)
    if raw_target:
        grant_target = str(raw_target)
    elif raw_report_only:
        grant_target = TARGET_REPORT_ONLY
    else:
        grant_target = target

    return ExemptionGrant(
        id=str(pick("id", "ID", "grant_id", "GRANT_ID", default="")),
        valid_from=pick("valid_from", "VALID_FROM", "starts_at", "START_AT", "start"),
        valid_until=pick(
            "valid_until",
            "VALID_UNTIL",
            "ends_at",
            "END_AT",
            "end",
            "expires_at",
            "expires",
        ),
        reason=str(pick("reason", "REASON", default="")),
        paths=paths,
        ticket=str(pick("ticket", "TICKET", "change_ticket", default="") or ""),
        issued_by=str(pick("issued_by", "ISSUED_BY", "issuer", default="") or ""),
        target=grant_target,
        issued_at=pick("issued_at", "ISSUED_AT", default=None),
        source=source,
    )


def grants_from_policy_config(config: Any, *, target: str) -> tuple[ExemptionGrant, ...]:
    """Parse the EXEMPTIONS list of a CONTENT_SECURITY_POLICY* dict."""
    if not isinstance(config, Mapping):
        return ()
    raw_exemptions = config.get("EXEMPTIONS")
    if raw_exemptions is None:
        return ()
    if isinstance(raw_exemptions, Mapping):
        raw_exemptions = [raw_exemptions]
    if isinstance(raw_exemptions, (str, bytes)) or not isinstance(raw_exemptions, (list, tuple)):
        raise CSPExemptionIssuanceError("'EXEMPTIONS' must be a list of grant mappings.")
    grants: list[ExemptionGrant] = []
    for index, item in enumerate(raw_exemptions):
        try:
            grants.append(grant_from_dict(item, source=SOURCE_SETTINGS, target=target))
        except CSPExemptionIssuanceError as exc:
            raise CSPExemptionIssuanceError(f"EXEMPTIONS[{index}] is invalid: {exc}") from exc
    return tuple(grants)


def settings_exemption_grants() -> tuple[ExemptionGrant, ...]:
    """Load every grant declared in the two CSP policy settings (checks/commands)."""
    from django.conf import settings

    collected: list[ExemptionGrant] = []
    for setting_name, target in _SETTING_KEYS:
        config = getattr(settings, setting_name, None)
        collected.extend(grants_from_policy_config(config, target=target))
    return tuple(collected)


def evaluate_exemption(
    path: str,
    *,
    target: str = TARGET_ENFORCED,
    now: datetime | str | None = None,
    grants: Sequence[ExemptionGrant] = (),
    registry: ExemptionRegistry | None = None,
) -> ExemptionDecision | None:
    """Convenience wrapper around ExemptionRegistry.evaluate.

    Uses the process-wide exemption_registry unless registry is given.
    """
    active_registry = registry or exemption_registry
    return active_registry.evaluate(path, target=target, now=now, grants=grants)
