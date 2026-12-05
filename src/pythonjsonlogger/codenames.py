"""Quarterly, purpose-scoped codenames for log records.

This module provides a small, dependency-free policy layer for turning a
private event subject (for example an incident participant or an internal
event identifier) into a public codename.

The important properties are:

* selection is based on the event date, not on the time the record happens
  to reach a formatter;
* codes are scoped by purpose and by quarter;
* rotating a key never makes an old code acceptable as a new code;
* a missing or revoked key still produces a deterministic, searchable token,
  but that token is explicitly not attributable to a person;
* the only way back to the private subject is an explicitly enabled, bounded
  in-memory audit bridge.

The module deliberately does not store the private subject on public result
objects. This keeps accidental logging of a result object safe.
"""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
import base64
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta, timezone
import enum
import hashlib
import hmac
import logging
import secrets
import threading
import time as _time
from typing import Any, TypeAlias
import uuid

## Installed

## Application
from .json import JsonFormatter

### CONSTANTS
### ============================================================================
CODE_VERSION = "cn1"
"""Prefix of an attributable codename."""

UNATTRIBUTABLE_VERSION = "anon1"
"""Prefix of a deterministic but non-attributable codename."""

PRIVATE_PLACEHOLDER = "[private-identifier]"
"""Safe replacement used when a private value reaches a formatter fallback."""

REDACTED = "[redacted]"
"""Safe replacement used for private fields removed from log data."""

_CODE_DOMAIN = b"pythonjsonlogger-codename-v1"
_FALLBACK_DOMAIN = b"pythonjsonlogger-unattributable-v1"
_DEFAULT_FALLBACK_SECRET = hashlib.sha256(_FALLBACK_DOMAIN).digest()
_MISSING_SUBJECT = b"\x00missing-subject\x00"


### TYPE ALIASES
### ============================================================================
TimeLike: TypeAlias = datetime | date | int | float | str
KeySecret: TypeAlias = bytes | bytearray | str


### TIME HELPERS
### ============================================================================
def as_utc(value: TimeLike, *, default: datetime | None = None) -> datetime:
    """Return value as an aware UTC datetime.

    Numeric values are interpreted as Unix timestamps. Strings are parsed with
    datetime.fromisoformat; a trailing Z is accepted. A naive datetime is
    treated as UTC, which keeps quarterly boundaries deterministic regardless
    of the process time zone.
    """
    if value is None:
        if default is not None:
            return default
        raise TypeError("event time is required")
    if isinstance(value, bool):
        raise TypeError("boolean is not a valid event time")
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise TypeError("empty event time")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    raise TypeError("unsupported event time type")


def _now_utc(clock: Callable[[], float] | None = None) -> datetime:
    return datetime.fromtimestamp((clock or _time.time)(), tz=timezone.utc)


### QUARTERS
### ============================================================================
@dataclass(frozen=True, order=True)
class Quarter:
    """A UTC calendar quarter.

    Quarter intervals are half-open: the first instant of a quarter belongs to
    the new quarter. This is what lets a late record whose event time is just
    before the boundary keep using the old key.
    """

    year: int
    number: int

    def __post_init__(self) -> None:
        if not 1 <= self.number <= 4:
            raise ValueError("quarter number must be between 1 and 4")
        if self.year < 1:
            raise ValueError("year must be positive")

    @classmethod
    def from_event(cls, event_at: TimeLike) -> Quarter:
        """Return the UTC quarter containing event_at."""
        moment = as_utc(event_at)
        return cls(moment.year, (moment.month - 1) // 3 + 1)

    @classmethod
    def parse(cls, text: str) -> Quarter:
        """Parse a string in the form 2026Q1."""
        raw = str(text).strip().upper()
        if "Q" not in raw:
            raise ValueError("quarter must use YYYYQn form")
        year_text, number_text = raw.split("Q", 1)
        return cls(int(year_text), int(number_text))

    @property
    def start(self) -> datetime:
        return datetime(self.year, (self.number - 1) * 3 + 1, 1, tzinfo=timezone.utc)

    @property
    def end(self) -> datetime:
        if self.number == 4:
            return datetime(self.year + 1, 1, 1, tzinfo=timezone.utc)
        return datetime(self.year, self.number * 3 + 1, 1, tzinfo=timezone.utc)

    def contains(self, event_at: TimeLike) -> bool:
        moment = as_utc(event_at)
        return self.start <= moment < self.end

    def __str__(self) -> str:
        return f"{self.year}Q{self.number}"


KeyPeriod: TypeAlias = Quarter


def quarter_for(event_at: TimeLike) -> Quarter:
    """Return the UTC quarter containing event_at."""
    return Quarter.from_event(event_at)


quarter_of = quarter_for
event_quarter = quarter_for


### PRIVATE VALUES
### ============================================================================
class PrivateIdentifier:
    """A wrapper for a private value that has a safe string representation.

    Use this when a private event identifier may accidentally be handed to a
    JSON encoder's fallback. The real value remains available to explicit
    internal code through reveal(), but str, repr and the formatter fallbacks
    only see PRIVATE_PLACEHOLDER.
    """

    __slots__ = ("_value", "_placeholder")

    __json_logger_private__ = True
    json_logger_placeholder = PRIVATE_PLACEHOLDER

    def __init__(self, value: Any, *, placeholder: str = PRIVATE_PLACEHOLDER) -> None:
        object.__setattr__(self, "_value", value)
        object.__setattr__(self, "_placeholder", placeholder or PRIVATE_PLACEHOLDER)

    def reveal(self) -> Any:
        """Return the wrapped value. Intended only for trusted internal callers."""
        return self._value

    def __str__(self) -> str:
        return self._placeholder

    def __repr__(self) -> str:
        return f"PrivateIdentifier({self._placeholder})"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, PrivateIdentifier):
            return self._value == other._value
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self._value)

    def __reduce__(self):
        return (_new_private_identifier, (self._value, self._placeholder))


def _new_private_identifier(value: Any, placeholder: str) -> PrivateIdentifier:
    return PrivateIdentifier(value, placeholder=placeholder)


PrivateValue = PrivateIdentifier
EventPrivateIdentifier = PrivateIdentifier
private_identifier = PrivateIdentifier


def reveal_private(value: Any) -> Any:
    """Return a wrapped private value, or value unchanged."""
    if isinstance(value, PrivateIdentifier):
        return value.reveal()
    return value


def private_placeholder(value: Any) -> str | None:
    """Return the safe placeholder for a private-marked object, if any."""
    marker = getattr(value, "__json_logger_private__", False)
    if not marker:
        return None
    placeholder = getattr(value, "json_logger_placeholder", PRIVATE_PLACEHOLDER)
    try:
        return str(placeholder)
    except Exception:  # pylint: disable=broad-exception-caught
        return PRIVATE_PLACEHOLDER


### KEYS
### ============================================================================
KEY_ACTIVE = "active"
KEY_RETIRED = "retired"
KEY_REVOKED = "revoked"
_KEY_STATUSES = frozenset({KEY_ACTIVE, KEY_RETIRED, KEY_REVOKED})


def _secret_bytes(secret: KeySecret | None, *, generate: bool = False) -> bytes | None:
    if secret is None:
        return secrets.token_bytes(32) if generate else None
    if isinstance(secret, (bytes, bytearray)):
        return bytes(secret)
    if isinstance(secret, str):
        return secret.encode("utf-8")
    raise TypeError("key secret must be bytes, bytearray, str or None")


def _purpose_text(purpose: Any, default: str = "incident") -> str:
    if purpose is None:
        return default
    if isinstance(purpose, enum.Enum):
        value = purpose.value
        return str(value) if value is not None else purpose.name
    text = str(purpose).strip()
    return text or default


@dataclass(frozen=True)
class RotationKey:
    """A key covering a purpose and a bounded event-time interval."""

    key_id: str
    secret: bytes | None
    purpose: str | None
    valid_from: datetime
    valid_until: datetime
    status: str = KEY_ACTIVE
    external: bool = True
    created_at: datetime | None = None
    retired_at: datetime | None = None
    retain_until: datetime | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def __post_init__(self) -> None:
        if not self.key_id:
            raise ValueError("key_id must not be empty")
        if self.status not in _KEY_STATUSES:
            raise ValueError(f"unsupported key status: {self.status!r}")
        start = as_utc(self.valid_from)
        end = as_utc(self.valid_until)
        if end <= start:
            raise ValueError("valid_until must be after valid_from")
        object.__setattr__(self, "valid_from", start)
        object.__setattr__(self, "valid_until", end)
        if self.purpose is not None:
            object.__setattr__(self, "purpose", _purpose_text(self.purpose))
        if self.created_at is not None:
            object.__setattr__(self, "created_at", as_utc(self.created_at))
        if self.retired_at is not None:
            object.__setattr__(self, "retired_at", as_utc(self.retired_at))
        if self.retain_until is not None:
            object.__setattr__(self, "retain_until", as_utc(self.retain_until))

    @property
    def period(self) -> Quarter:
        return Quarter.from_event(self.valid_from)

    @property
    def period_start(self) -> datetime:
        return self.valid_from

    @property
    def period_end(self) -> datetime:
        return self.valid_until

    @property
    def active(self) -> bool:
        return self.status == KEY_ACTIVE

    @property
    def revoked(self) -> bool:
        return self.status == KEY_REVOKED

    def covers(self, event_at: TimeLike, purpose: str | None = None) -> bool:
        moment = as_utc(event_at)
        if purpose is not None and self.purpose is not None:
            if self.purpose != _purpose_text(purpose):
                return False
        return self.valid_from <= moment < self.valid_until

    def public_metadata(self) -> dict[str, Any]:
        """Return key metadata without the secret material."""
        return {
            "key_id": self.key_id,
            "purpose": self.purpose,
            "valid_from": self.valid_from.isoformat(),
            "valid_until": self.valid_until.isoformat(),
            "status": self.status,
            "external": self.external,
            "retain_until": self.retain_until.isoformat() if self.retain_until else None,
            "metadata": dict(self.metadata),
        }

    def __repr__(self) -> str:
        secret = "<unset>" if self.secret is None else "<redacted>"
        return (
            f"RotationKey(key_id={self.key_id!r}, purpose={self.purpose!r}, "
            f"period={self.period!s}, status={self.status!r}, secret={secret})"
        )


QuarterKey = RotationKey
CodeKey = RotationKey
KeyEpoch = RotationKey


class KeyRing:
    """Thread-safe collection of rotation keys.

    A key can be purpose-specific, or it can apply to all purposes when its
    purpose is None. Rotation closes an older active interval at the rotation
    instant. The older key stays available for late events inside its old
    interval until it is explicitly revoked, removed or pruned.
    """

    def __init__(
        self,
        keys: Iterable[RotationKey] | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._keys: dict[str, RotationKey] = {}
        self._clock = clock or _time.time
        if keys:
            for key in keys:
                self.add(key)

    @property
    def clock(self) -> Callable[[], float]:
        return self._clock

    def add(
        self,
        key: RotationKey | KeySecret | None = None,
        **kwargs: Any,
    ) -> RotationKey:
        if not isinstance(key, RotationKey):
            if kwargs:
                return self.add_material(key, **kwargs)
            raise TypeError("key must be a RotationKey or key material")
        with self._lock:
            if key.key_id in self._keys:
                raise ValueError(f"duplicate key_id: {key.key_id}")
            self._keys[key.key_id] = key
            return key

    install = add
    add_key = add

    def add_material(
        self,
        secret: KeySecret | None = None,
        *,
        purpose: str | None = None,
        valid_from: TimeLike | None = None,
        valid_until: TimeLike | None = None,
        period: Quarter | TimeLike | None = None,
        key_id: str | None = None,
        status: str = KEY_ACTIVE,
        external: bool = True,
        retain_until: TimeLike | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> RotationKey:
        """Create and install a key without going through rotate()."""
        if period is not None:
            parsed = period if isinstance(period, Quarter) else Quarter.from_event(period)
            if valid_from is None:
                valid_from = parsed.start
            if valid_until is None:
                valid_until = parsed.end
        if valid_from is None:
            valid_from = _now_utc(self._clock)
        if valid_until is None:
            valid_until = Quarter.from_event(valid_from).end
        now = _now_utc(self._clock)
        key = RotationKey(
            key_id=key_id or self._new_key_id(purpose, valid_from),
            secret=_secret_bytes(secret, generate=True),
            purpose=_purpose_text(purpose) if purpose is not None else None,
            valid_from=as_utc(valid_from),
            valid_until=as_utc(valid_until),
            status=status,
            external=external,
            created_at=now,
            retain_until=as_utc(retain_until) if retain_until is not None else None,
            metadata=dict(metadata or {}),
        )
        return self.add(key)

    def rotate(
        self,
        purpose: str | None = None,
        *,
        at: TimeLike | None = None,
        event_at: TimeLike | None = None,
        secret: KeySecret | None = None,
        key_id: str | None = None,
        period: Quarter | TimeLike | None = None,
        late_retention: timedelta | float | None = None,
        external: bool = True,
        metadata: Mapping[str, Any] | None = None,
    ) -> RotationKey:
        """Close the active interval at at and install a new key.

        The new key starts at the rotation instant. Retired keys stay usable
        for event dates in their old interval. That is what makes a late
        pre-boundary record keep its old codename.
        """
        moment = as_utc(
            at if at is not None else (event_at if event_at is not None else _now_utc(self._clock))
        )
        if period is not None:
            parsed_period = period if isinstance(period, Quarter) else Quarter.from_event(period)
            end = parsed_period.end
        else:
            end = Quarter.from_event(moment).end

        retention = late_retention
        if isinstance(retention, (int, float)):
            retention = timedelta(seconds=float(retention))
        retain_until = moment + retention if retention is not None else None

        purpose_text = _purpose_text(purpose) if purpose is not None else None
        with self._lock:
            for old_id, old in list(self._keys.items()):
                if not old.active:
                    continue
                if purpose_text is not None and old.purpose not in (None, purpose_text):
                    continue
                if not (old.valid_from < end and moment <= old.valid_until):
                    continue
                closed_until = moment
                if closed_until <= old.valid_from:
                    closed_until = old.valid_from + timedelta(microseconds=1)
                self._keys[old_id] = replace(
                    old,
                    valid_until=closed_until,
                    status=KEY_RETIRED,
                    retired_at=moment,
                    retain_until=retain_until or old.retain_until,
                )

            new_key = RotationKey(
                key_id=key_id or self._new_key_id(purpose_text, moment),
                secret=_secret_bytes(secret, generate=True),
                purpose=purpose_text,
                valid_from=moment,
                valid_until=end,
                status=KEY_ACTIVE,
                external=external,
                created_at=_now_utc(self._clock),
                retain_until=retain_until,
                metadata=dict(metadata or {}),
            )
            if new_key.key_id in self._keys:
                raise ValueError(f"duplicate key_id: {new_key.key_id}")
            self._keys[new_key.key_id] = new_key
            return new_key

    def get(self, key_id: str) -> RotationKey | None:
        with self._lock:
            return self._keys.get(key_id)

    def select(
        self,
        purpose: str | None,
        event_at: TimeLike,
        *,
        include_retired: bool = True,
    ) -> RotationKey | None:
        """Return the most specific usable key for an event date."""
        moment = as_utc(event_at)
        purpose_text = _purpose_text(purpose) if purpose is not None else None
        with self._lock:
            candidates = [
                key
                for key in self._keys.values()
                if key.status != KEY_REVOKED
                and key.secret is not None
                and (include_retired or key.status == KEY_ACTIVE)
                and key.covers(moment, purpose_text)
            ]
            if not candidates:
                return None
            candidates.sort(
                key=lambda key: (
                    key.status == KEY_ACTIVE,
                    key.valid_from,
                    key.purpose is not None,
                    key.key_id,
                )
            )
            return candidates[-1]

    select_key = select
    key_for = select

    def current(
        self,
        purpose: str | None = None,
        *,
        at: TimeLike | None = None,
    ) -> RotationKey | None:
        moment = as_utc(at if at is not None else _now_utc(self._clock))
        return self.select(purpose, moment, include_retired=False)

    current_key = current

    def revoke(self, key_id: str) -> RotationKey:
        with self._lock:
            try:
                key = self._keys[key_id]
            except KeyError as exc:
                raise KeyError(f"unknown key_id: {key_id}") from exc
            revoked = replace(
                key,
                secret=None,
                status=KEY_REVOKED,
                retired_at=_now_utc(self._clock),
            )
            self._keys[key_id] = revoked
            return revoked

    revoke_key = revoke

    def remove(self, key_id: str) -> RotationKey:
        with self._lock:
            try:
                return self._keys.pop(key_id)
            except KeyError as exc:
                raise KeyError(f"unknown key_id: {key_id}") from exc

    purge = remove

    def prune(
        self,
        *,
        before: TimeLike | None = None,
        now: TimeLike | None = None,
    ) -> list[RotationKey]:
        """Remove retired or revoked keys whose retention has ended."""
        moment = as_utc(now if now is not None else _now_utc(self._clock))
        cutoff = as_utc(before) if before is not None else moment
        removed: list[RotationKey] = []
        with self._lock:
            for key_id, key in list(self._keys.items()):
                if key.status == KEY_ACTIVE:
                    continue
                expiry = key.retain_until or key.valid_until
                if expiry <= cutoff:
                    removed.append(self._keys.pop(key_id))
        return removed

    def keys(self) -> tuple[RotationKey, ...]:
        with self._lock:
            return tuple(self._keys.values())

    def __len__(self) -> int:
        with self._lock:
            return len(self._keys)

    def __contains__(self, key_id: str) -> bool:
        with self._lock:
            return key_id in self._keys

    def _new_key_id(self, purpose: str | None, valid_from: TimeLike) -> str:
        period = Quarter.from_event(valid_from)
        purpose_part = purpose or "all"
        return f"{period}-{purpose_part}-{uuid.uuid4().hex[:8]}"


CodenameKeyRing = KeyRing
Keyring = KeyRing
QuarterKeyRing = KeyRing


### OUTCOMES
### ============================================================================
@dataclass(frozen=True)
class CodenameOutcome:
    """The public result of a codename selection.

    The private subject is intentionally absent. An internal audit bridge may
    hold the subject separately, but copying or logging this object cannot
    reveal it.
    """

    code: str
    purpose: str
    period: Quarter | None
    key_id: str | None = None
    attributable: bool = False
    status: str = "unattributable"
    reason: str | None = None
    lookup_id: str | None = None
    external_allowed: bool = False

    def __post_init__(self) -> None:
        if not self.code:
            raise ValueError("code must not be empty")
        if self.period is None:
            object.__setattr__(self, "period", None)
        elif not isinstance(self.period, Quarter):
            object.__setattr__(self, "period", Quarter.parse(str(self.period)))
        if self.lookup_id is None:
            object.__setattr__(self, "lookup_id", self.code)

    @property
    def is_attributable(self) -> bool:
        return self.attributable

    @property
    def period_text(self) -> str | None:
        return str(self.period) if self.period is not None else None

    def as_dict(self) -> dict[str, Any]:
        """Return the public fields that are safe to serialize."""
        return {
            "code": self.code,
            "purpose": self.purpose,
            "period": self.period_text,
            "attributable": self.attributable,
            "status": self.status,
            "reason": self.reason,
            "lookup_id": self.lookup_id,
            "external_allowed": self.external_allowed,
        }

    def __str__(self) -> str:
        return self.code

    def __repr__(self) -> str:
        return (
            f"CodenameOutcome(code={self.code!r}, purpose={self.purpose!r}, "
            f"period={self.period_text!r}, attributable={self.attributable!r})"
        )


CodeSelectionResult = CodenameOutcome
CodeResult = CodenameOutcome
SelectionResult = CodenameOutcome


### INTERNAL AUDIT BRIDGE
### ============================================================================
@dataclass(frozen=True)
class AuditEntry:
    """A bounded, internal-only mapping from a code to a private subject."""

    code: str
    lookup_id: str
    subject: str | None
    attributable: bool
    purpose: str
    period: str | None
    key_id: str | None
    created_at: float
    expires_at: float | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def reveal_subject(self) -> str | None:
        """Explicitly return the private subject to trusted audit code."""
        return self.subject

    def __str__(self) -> str:
        return self.code

    def __repr__(self) -> str:
        subject = "<redacted>" if self.subject is not None else None
        return (
            f"AuditEntry(code={self.code!r}, attributable={self.attributable!r}, "
            f"purpose={self.purpose!r}, period={self.period!r}, subject={subject})"
        )


class InternalAuditBridge:
    """A small, time-limited in-memory bridge for internal audit only.

    The bridge is bounded by entry count and optional TTL. It is never
    serialized into log output. When a key is revoked the selector can forget
    the subject while leaving the code searchable; such an entry remains
    discoverable through lookup but is no longer attributable to a person.
    """

    def __init__(
        self,
        *,
        max_entries: int = 256,
        ttl: timedelta | float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_entries < 0:
            raise ValueError("max_entries must not be negative")
        self.max_entries = max_entries
        if isinstance(ttl, timedelta):
            ttl_seconds = ttl.total_seconds()
        elif ttl is None:
            ttl_seconds = None
        else:
            ttl_seconds = float(ttl)
        self.ttl = ttl_seconds
        self._clock = clock or _time.time
        self._lock = threading.RLock()
        self._entries: OrderedDict[str, AuditEntry] = OrderedDict()

    def remember(
        self,
        outcome: CodenameOutcome,
        subject: Any = None,
        *,
        now: float | None = None,
        metadata: Mapping[str, Any] | None = None,
        attributable: bool | None = None,
    ) -> AuditEntry | None:
        """Remember an outcome, retaining the subject only if attributable."""
        if self.max_entries == 0:
            return None
        moment = self._clock() if now is None else float(now)
        can_attribute = outcome.attributable if attributable is None else bool(attributable)
        if can_attribute and outcome.attributable and subject is not None:
            subject_text: str | None = _subject_text(subject)
        else:
            subject_text = None
        entry = AuditEntry(
            code=outcome.code,
            lookup_id=outcome.lookup_id or outcome.code,
            subject=subject_text,
            attributable=bool(can_attribute and subject_text is not None),
            purpose=outcome.purpose,
            period=outcome.period_text,
            key_id=outcome.key_id,
            created_at=moment,
            expires_at=moment + self.ttl if self.ttl is not None else None,
            metadata=dict(metadata or {}),
        )
        with self._lock:
            self._expire(moment)
            self._entries.pop(entry.code, None)
            self._entries[entry.code] = entry
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
        return entry

    add = remember

    def lookup(
        self,
        code: str,
        *,
        now: float | None = None,
        internal: bool = True,
        require_attributable: bool = False,
    ) -> AuditEntry | None:
        """Look up a code inside the internal bridge."""
        if not internal:
            return None
        moment = self._clock() if now is None else float(now)
        with self._lock:
            self._expire(moment)
            entry = self._entries.get(code)
            if entry is None:
                return None
            if require_attributable and not entry.attributable:
                return None
            return entry

    def forget_subject(
        self,
        *,
        code: str | None = None,
        key_id: str | None = None,
        purpose: str | None = None,
        period: str | Quarter | None = None,
        reason: str = "subject_forgotten",
    ) -> int:
        """Turn matching entries into non-attributable, still searchable entries."""
        period_text = str(period) if isinstance(period, Quarter) else period
        changed = 0
        with self._lock:
            for old_code, entry in list(self._entries.items()):
                matches = (
                    (code is None or entry.code == code)
                    and (key_id is None or entry.key_id == key_id)
                    and (purpose is None or entry.purpose == purpose)
                    and (period_text is None or entry.period == period_text)
                )
                if not matches:
                    continue
                metadata = dict(entry.metadata)
                metadata["forget_reason"] = reason
                self._entries[old_code] = replace(
                    entry,
                    subject=None,
                    attributable=False,
                    metadata=metadata,
                )
                changed += 1
        return changed

    forget_key = forget_subject

    def purge(self, *, now: float | None = None) -> int:
        moment = self._clock() if now is None else float(now)
        with self._lock:
            before = len(self._entries)
            self._expire(moment)
            return before - len(self._entries)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def _expire(self, now: float) -> None:
        expired = [
            code
            for code, entry in self._entries.items()
            if entry.expires_at is not None and entry.expires_at <= now
        ]
        for code in expired:
            self._entries.pop(code, None)


AuditBridge = InternalAuditBridge
CodenameAuditBridge = InternalAuditBridge


### EXTERNAL PRESENTATION
### ============================================================================
@dataclass(frozen=True)
class ExternalDecision:
    """The result of checking whether an external channel may present a code."""

    accepted: bool
    reason: str
    code: str
    key_id: str | None = None
    period: str | None = None

    def __bool__(self) -> bool:
        return self.accepted


ExternalCodeDecision = ExternalDecision


### SELECTOR
### ============================================================================
def _subject_text(subject: Any) -> str:
    value = reveal_private(subject)
    if value is None:
        return PRIVATE_PLACEHOLDER
    try:
        return str(value)
    except Exception:  # pylint: disable=broad-exception-caught
        return PRIVATE_PLACEHOLDER


def _subject_bytes(subject: Any) -> bytes:
    value = reveal_private(subject)
    if value is None:
        return _MISSING_SUBJECT
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    try:
        return str(value).encode("utf-8")
    except Exception:  # pylint: disable=broad-exception-caught
        return _MISSING_SUBJECT


def _encode_key_id(key_id: str) -> str:
    raw = key_id.encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_key_id(text: str) -> str | None:
    try:
        padded = text + "=" * (-len(text) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    except Exception:  # pylint: disable=broad-exception-caught
        return None


def _derive_codename(
    key: RotationKey,
    subject: Any,
    purpose: str,
    period: Quarter,
) -> str:
    if key.secret is None:
        raise ValueError("key has no secret")
    purpose_key = hmac.new(
        key.secret,
        _CODE_DOMAIN + b"\x00purpose\x00" + purpose.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    digest = hmac.new(
        purpose_key,
        b"period\x00" + str(period).encode("utf-8") + b"\x00subject\x00" + _subject_bytes(subject),
        hashlib.sha256,
    ).hexdigest()
    return f"{CODE_VERSION}.{_encode_key_id(key.key_id)}.{period}.{digest}"


def _derive_unattributable(
    fallback_secret: bytes,
    subject: Any,
    purpose: str,
    period: Quarter | None,
) -> tuple[str, str]:
    period_text = str(period) if period is not None else "unknown"
    digest = hmac.new(
        fallback_secret,
        _FALLBACK_DOMAIN
        + b"\x00purpose\x00"
        + purpose.encode("utf-8")
        + b"\x00period\x00"
        + period_text.encode("utf-8")
        + b"\x00subject\x00"
        + _subject_bytes(subject),
        hashlib.sha256,
    ).hexdigest()
    code = f"{UNATTRIBUTABLE_VERSION}.{period_text}.{digest}"
    return code, code


def parse_codename(code: str) -> tuple[str, str, Quarter | None, str] | None:
    """Parse a codename into (version, key_id, period, digest).

    Non-attributable codes return version anon1 and a key_id of None. The
    parser is intentionally tolerant only about the key-id transport encoding;
    an invalid token returns None.
    """
    if not isinstance(code, str):
        return None
    parts = code.split(".")
    if len(parts) == 3 and parts[0] == UNATTRIBUTABLE_VERSION:
        version, period_text, digest = parts
        key_text = ""
        if not digest or any(char.isspace() for char in code):
            return None
        if period_text == "unknown":
            period = None
        else:
            try:
                period = Quarter.parse(period_text)
            except ValueError:
                return None
        return version, "", period, digest
    if len(parts) != 4:
        return None
    version, key_text, period_text, digest = parts
    if not digest or any(char.isspace() for char in code):
        return None
    if version == CODE_VERSION:
        key_id = _decode_key_id(key_text)
        if key_id is None:
            return None
        try:
            period = Quarter.parse(period_text)
        except ValueError:
            return None
        return version, key_id, period, digest
    if version == UNATTRIBUTABLE_VERSION:
        if period_text == "unknown":
            period = None
        else:
            try:
                period = Quarter.parse(period_text)
            except ValueError:
                return None
        return version, "", period, digest
    return None


class CodenameSelector:
    """Select public codenames from purpose-scoped, quarterly keys."""

    def __init__(
        self,
        keyring: KeyRing | Iterable[RotationKey] | None = None,
        *,
        purpose: str | None = None,
        default_purpose: str | None = None,
        bridge: InternalAuditBridge | None = None,
        audit_bridge: InternalAuditBridge | None = None,
        audit: bool = True,
        unattributable_key: KeySecret | None = None,
        fallback_secret: KeySecret | None = None,
        clock: Callable[[], float] | None = None,
        external_purposes: Iterable[str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        if keyring is None:
            keyring = KeyRing(clock=clock)
        elif not isinstance(keyring, KeyRing):
            keyring = KeyRing(keyring, clock=clock)
        self.keyring = keyring
        self.default_purpose = _purpose_text(
            default_purpose if default_purpose is not None else purpose
        )
        self.bridge = bridge if bridge is not None else audit_bridge
        if self.bridge is None:
            self.bridge = InternalAuditBridge(clock=clock)
        self.audit = audit
        secret = fallback_secret if fallback_secret is not None else unattributable_key
        self._fallback_secret = (
            _secret_bytes(secret) if secret is not None else _DEFAULT_FALLBACK_SECRET
        )
        if self._fallback_secret is None:
            self._fallback_secret = _DEFAULT_FALLBACK_SECRET
        self._clock = clock or _time.time
        self.external_purposes = (
            frozenset(_purpose_text(item) for item in external_purposes)
            if external_purposes is not None
            else None
        )

    def select(
        self,
        subject: Any = None,
        purpose: str | None = None,
        event_at: TimeLike | None = None,
        *,
        subject_id: Any = None,
        private_id: Any = None,
        event_date: TimeLike | None = None,
        now: TimeLike | None = None,
        audience: str = "external",
        audit: bool | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> CodenameOutcome:
        """Select a codename for a subject and event date.

        The event date, not the current time, chooses the key. If the old key
        is unavailable, the result is a stable non-attributable token and a
        constrained audit entry that can be found by its code but not tied to
        a person.
        """
        if subject is None:
            subject = subject_id if subject_id is not None else private_id
        purpose_text = _purpose_text(purpose if purpose is not None else self.default_purpose)
        raw_time = event_at if event_at is not None else event_date
        if raw_time is None:
            raw_time = now
        try:
            moment = as_utc(raw_time if raw_time is not None else _now_utc(self._clock))
            period: Quarter | None = Quarter.from_event(moment)
            time_reason: str | None = None
        except (TypeError, ValueError, OverflowError):
            moment = None
            period = None
            time_reason = "invalid_event_time"

        if subject is None:
            reason = "subject_missing"
            key = None
        elif moment is None:
            reason = time_reason or "invalid_event_time"
            key = None
        else:
            reason = None
            key = self.keyring.select(purpose_text, moment)
            if key is None:
                reason = self._missing_key_reason(purpose_text, moment)

        if key is None and subject is not None and period is not None and self.bridge is not None:
            # Losing a key also removes the ability to attribute codes already
            # stored for that purpose and quarter. The codes stay searchable.
            self.bridge.forget_subject(
                purpose=purpose_text,
                period=period,
                reason=reason or "key_unavailable",
            )

        if key is not None and key.secret is not None and period is not None:
            code = _derive_codename(key, subject, purpose_text, period)
            outcome = CodenameOutcome(
                code=code,
                purpose=purpose_text,
                period=period,
                key_id=key.key_id,
                attributable=True,
                status="attributable",
                reason=None,
                lookup_id=code,
                external_allowed=self._external_allowed(key, purpose_text, moment),
            )
        else:
            if period is None:
                fallback_period: Quarter | None = None
            else:
                fallback_period = period
            code, lookup_id = _derive_unattributable(
                self._fallback_secret or _DEFAULT_FALLBACK_SECRET,
                subject,
                purpose_text,
                fallback_period,
            )
            outcome = CodenameOutcome(
                code=code,
                purpose=purpose_text,
                period=period,
                key_id=None,
                attributable=False,
                status="unattributable",
                reason=reason or "key_unavailable",
                lookup_id=lookup_id,
                external_allowed=False,
            )

        should_audit = self.audit if audit is None else bool(audit)
        if should_audit and self.bridge is not None:
            self.bridge.remember(
                outcome,
                subject if outcome.attributable else None,
                metadata=metadata,
                attributable=outcome.attributable,
            )
        _ = audience
        return outcome

    resolve = select
    select_code = select
    code_for = select
    choose = select

    def select_record(
        self,
        record: logging.LogRecord,
        *,
        subject_field: str = "event_private_id",
        purpose_field: str | None = None,
        event_time_field: str | None = None,
        purpose: str | None = None,
        audit: bool | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> CodenameOutcome:
        """Select a codename for a LogRecord using its event date."""
        subject = _record_value(record, subject_field)
        purpose_value = _record_value(record, purpose_field) if purpose_field else None
        event_value = _record_value(record, event_time_field) if event_time_field else None
        if event_value is None:
            event_value = getattr(record, "created", None)
        return self.select(
            subject,
            purpose=purpose_value if purpose_value is not None else purpose,
            event_at=event_value,
            audit=audit,
            metadata=metadata,
        )

    def rotate(self, *args, **kwargs) -> RotationKey:
        return self.keyring.rotate(*args, **kwargs)

    def revoke_key(self, key_id: str, *, forget: bool = True) -> RotationKey:
        key = self.keyring.revoke(key_id)
        if forget and self.bridge is not None:
            self.bridge.forget_subject(key_id=key_id, reason="key_revoked")
        return key

    def remove_key(self, key_id: str, *, forget: bool = True) -> RotationKey:
        key = self.keyring.remove(key_id)
        if forget and self.bridge is not None:
            self.bridge.forget_subject(key_id=key_id, reason="key_removed")
        return key

    def lookup(self, code: str, *, require_attributable: bool = False) -> AuditEntry | None:
        if self.bridge is None:
            return None
        parsed = parse_codename(code)
        if parsed is not None and parsed[0] == CODE_VERSION:
            key = self.keyring.get(parsed[1])
            if key is None or key.status == KEY_REVOKED or key.secret is None:
                self.bridge.forget_subject(code=code, key_id=parsed[1], reason="key_unavailable")
        return self.bridge.lookup(code, require_attributable=require_attributable)

    def external_decision(
        self,
        code: str,
        *,
        purpose: str | None = None,
        event_at: TimeLike | None = None,
        event_date: TimeLike | None = None,
    ) -> ExternalDecision:
        """Check whether an external channel may present a code for an event.

        The embedded key id and quarter must match the event. A code minted
        under an old key therefore cannot be presented as a new code just
        because the channel possesses the old string.
        """
        parsed = parse_codename(code)
        if parsed is None:
            return ExternalDecision(False, "invalid_code", code)
        version, key_id, code_period, _digest = parsed
        if version == UNATTRIBUTABLE_VERSION:
            return ExternalDecision(
                False, "unattributable", code, None, str(code_period) if code_period else None
            )

        raw_time = event_at if event_at is not None else event_date
        if raw_time is None:
            raw_time = _now_utc(self._clock)
        try:
            moment = as_utc(raw_time)
            event_period = Quarter.from_event(moment)
        except (TypeError, ValueError, OverflowError):
            return ExternalDecision(
                False, "invalid_event_time", code, key_id, str(code_period) if code_period else None
            )

        purpose_text = _purpose_text(purpose if purpose is not None else self.default_purpose)
        key = self.keyring.get(key_id)
        if key is None:
            return ExternalDecision(
                False, "key_missing", code, key_id, str(code_period) if code_period else None
            )
        if key.status == KEY_REVOKED or key.secret is None:
            return ExternalDecision(
                False, "key_revoked", code, key_id, str(code_period) if code_period else None
            )
        if key.purpose is not None and key.purpose != purpose_text:
            return ExternalDecision(
                False, "purpose_mismatch", code, key_id, str(code_period) if code_period else None
            )
        if self.external_purposes is not None and purpose_text not in self.external_purposes:
            return ExternalDecision(
                False,
                "purpose_not_external",
                code,
                key_id,
                str(code_period) if code_period else None,
            )
        if code_period != event_period:
            return ExternalDecision(
                False, "period_mismatch", code, key_id, str(code_period) if code_period else None
            )
        if not key.covers(moment, purpose_text):
            return ExternalDecision(
                False,
                "key_not_valid_for_event",
                code,
                key_id,
                str(code_period) if code_period else None,
            )
        if not key.external:
            return ExternalDecision(
                False, "external_disabled", code, key_id, str(code_period) if code_period else None
            )
        return ExternalDecision(
            True, "accepted", code, key_id, str(code_period) if code_period else None
        )

    def external_accepts(self, code: str, **kwargs: Any) -> bool:
        return self.external_decision(code, **kwargs).accepted

    is_external = external_accepts

    def _missing_key_reason(self, purpose: str, moment: datetime) -> str:
        any_purpose = any(
            key.purpose in (None, purpose) and key.covers(moment, purpose)
            for key in self.keyring.keys()
        )
        if any_purpose:
            return "key_revoked"
        return "key_missing"

    def _external_allowed(
        self,
        key: RotationKey,
        purpose: str,
        moment: datetime | None,
    ) -> bool:
        if moment is None or not key.external or key.status == KEY_REVOKED:
            return False
        if key.purpose is not None and key.purpose != purpose:
            return False
        if self.external_purposes is not None and purpose not in self.external_purposes:
            return False
        return key.covers(moment, purpose)


CodenameSelection = CodenameSelector
CodeSelector = CodenameSelector
AliasSelector = CodenameSelector
PseudonymSelector = CodenameSelector
Codebook = CodenameSelector
CodenamePolicy = CodenameSelector
CodePolicy = CodenameSelector
ExternalCodePolicy = CodenameSelector
ExternalCodeVerifier = CodenameSelector
ExternalChannelPolicy = CodenameSelector


def select_codename(
    keyring: KeyRing, subject: Any, purpose: str, event_at: TimeLike, **kwargs: Any
) -> CodenameOutcome:
    """Convenience wrapper around CodenameSelector.select."""
    return CodenameSelector(keyring, purpose=purpose).select(
        subject, purpose=purpose, event_at=event_at, **kwargs
    )


choose_codename = select_codename
derive_codename = select_codename


### LOG RECORD INTEGRATION
### ============================================================================
def _record_value(record: logging.LogRecord, field: str | None) -> Any:
    if field is None:
        return None
    current: Any = record
    for part in str(field).split("."):
        if isinstance(current, Mapping):
            if part not in current:
                return None
            current = current[part]
            continue
        if hasattr(current, part):
            current = getattr(current, part)
            continue
        if isinstance(getattr(record, "msg", None), Mapping) and part in record.msg:
            current = record.msg[part]
            continue
        return None
    return current


_DEFAULT_SUBJECT_FIELDS = ("event_private_id", "private_id", "subject_id", "subject")
_DEFAULT_EVENT_TIME_FIELDS = ("event_at", "event_date", "created")
_SENSITIVE_ATTRIBUTE_NAMES = (
    "event_private_id",
    "private_id",
    "private_identifier",
    "subject_id",
    "event_id",
)


def _record_subject(record: logging.LogRecord, subject_field: str | None) -> Any:
    field = subject_field or _DEFAULT_SUBJECT_FIELDS[0]
    value = _record_value(record, field)
    if value is not None:
        return value
    if subject_field is None or subject_field == _DEFAULT_SUBJECT_FIELDS[0]:
        for candidate in _DEFAULT_SUBJECT_FIELDS[1:]:
            value = _record_value(record, candidate)
            if value is not None:
                return value
    if isinstance(getattr(record, "msg", None), Mapping):
        for candidate in _DEFAULT_SUBJECT_FIELDS:
            if candidate in record.msg:
                return record.msg[candidate]
    return None


def _record_event_time(record: logging.LogRecord, event_time_field: str | None) -> Any:
    if event_time_field is not None:
        value = _record_value(record, event_time_field)
        if value is not None:
            return value
        return getattr(record, "created", None)
    for candidate in _DEFAULT_EVENT_TIME_FIELDS:
        value = _record_value(record, candidate)
        if value is not None:
            return value
    return getattr(record, "created", None)


def _object_has_private_attribute(value: Any) -> bool:
    attributes = getattr(value, "__dict__", None)
    if isinstance(attributes, Mapping):
        if any(name in attributes for name in _SENSITIVE_ATTRIBUTE_NAMES):
            return True
    return any(hasattr(value, name) for name in _SENSITIVE_ATTRIBUTE_NAMES)


def sanitize_log_data(
    data: Any,
    *,
    private_fields: Iterable[str] | None = None,
    placeholder: str = PRIVATE_PLACEHOLDER,
    drop_private_fields: bool = True,
) -> Any:
    """Recursively remove private fields and safely encode private values.

    This is used as a last line of defence by the codename formatter. It is
    deliberately conservative: a configured private field is removed entirely
    rather than replaced by the private value, and any marked private object
    is represented by a safe placeholder.
    """
    private = set(private_fields or ())
    if isinstance(data, Mapping):
        result: dict[Any, Any] = {}
        for key, value in data.items():
            if drop_private_fields and key in private:
                continue
            if isinstance(value, PrivateIdentifier):
                result[key] = placeholder
                continue
            safe_placeholder = private_placeholder(value)
            if safe_placeholder is not None:
                result[key] = safe_placeholder
                continue
            result[key] = sanitize_log_data(
                value,
                private_fields=private,
                placeholder=placeholder,
                drop_private_fields=drop_private_fields,
            )
        return result
    if isinstance(data, list):
        return [
            sanitize_log_data(
                item,
                private_fields=private,
                placeholder=placeholder,
                drop_private_fields=drop_private_fields,
            )
            for item in data
        ]
    if isinstance(data, tuple):
        return tuple(
            sanitize_log_data(
                item,
                private_fields=private,
                placeholder=placeholder,
                drop_private_fields=drop_private_fields,
            )
            for item in data
        )
    if isinstance(data, set):
        return {
            sanitize_log_data(
                item,
                private_fields=private,
                placeholder=placeholder,
                drop_private_fields=drop_private_fields,
            )
            for item in data
        }
    if isinstance(data, PrivateIdentifier):
        return placeholder
    safe_placeholder = private_placeholder(data)
    if safe_placeholder is not None:
        return safe_placeholder
    if _object_has_private_attribute(data):
        return placeholder
    return data


@dataclass
class _RecordBinding:
    selector: CodenameSelector
    subject_field: str | None = "event_private_id"
    private_fields: tuple[str, ...] = ()
    purpose: str | None = None
    purpose_field: str | None = None
    event_time_field: str | None = None
    audit: bool = False
    snapshot: bool = True
    output_field: str = "codename"
    status_field: str | None = "codename_status"
    reason_field: str | None = "codename_reason"
    attributable_field: str | None = "codename_attributable"
    period_field: str | None = None
    key_id_field: str | None = None
    lookup_field: str | None = None
    drop_private_fields: bool = True
    _outcome_attr: str = "_pythonjsonlogger_codename_outcome"

    def bind(self, record: logging.LogRecord) -> CodenameOutcome:
        existing = record.__dict__.get(self._outcome_attr)
        if self.snapshot and isinstance(existing, CodenameOutcome):
            self.apply(record, existing)
            self._drop_record_private_fields(record)
            return existing
        subject = _record_subject(record, self.subject_field)
        purpose_value = _record_value(record, self.purpose_field) if self.purpose_field else None
        event_value = _record_event_time(record, self.event_time_field)
        outcome = self.selector.select(
            subject,
            purpose=purpose_value if purpose_value is not None else self.purpose,
            event_at=event_value,
            audit=self.audit,
            metadata={
                "logger": getattr(record, "name", None),
                "level": getattr(record, "levelname", None),
            },
        )
        record.__dict__[self._outcome_attr] = outcome
        self.apply(record, outcome)
        self._drop_record_private_fields(record)
        return outcome

    def _drop_record_private_fields(self, record: logging.LogRecord) -> None:
        if not self.drop_private_fields:
            return
        for field in self.private_fields:
            record.__dict__.pop(field, None)
        if self.subject_field:
            record.__dict__.pop(self.subject_field, None)

    def existing(self, record: logging.LogRecord) -> CodenameOutcome | None:
        value = record.__dict__.get(self._outcome_attr)
        return value if isinstance(value, CodenameOutcome) else None

    def apply(self, record: logging.LogRecord, outcome: CodenameOutcome) -> None:
        if self.output_field:
            setattr(record, self.output_field, outcome.code)
        if self.status_field:
            setattr(record, self.status_field, outcome.status)
        if self.reason_field and outcome.reason is not None:
            setattr(record, self.reason_field, outcome.reason)
        if self.attributable_field:
            setattr(record, self.attributable_field, outcome.attributable)
        if self.period_field:
            setattr(record, self.period_field, outcome.period_text)
        if self.key_id_field:
            setattr(record, self.key_id_field, outcome.key_id)
        if self.lookup_field:
            setattr(record, self.lookup_field, outcome.lookup_id)

    def apply_data(
        self,
        log_data: dict[str, Any],
        outcome: CodenameOutcome,
        rename: Callable[[str], str] | None = None,
    ) -> None:
        rename = rename or (lambda value: value)
        if self.output_field:
            log_data[rename(self.output_field)] = outcome.code
        if self.status_field:
            log_data[rename(self.status_field)] = outcome.status
        if self.reason_field and outcome.reason is not None:
            log_data[rename(self.reason_field)] = outcome.reason
        if self.attributable_field:
            log_data[rename(self.attributable_field)] = outcome.attributable
        if self.period_field:
            log_data[rename(self.period_field)] = outcome.period_text
        if self.key_id_field:
            log_data[rename(self.key_id_field)] = outcome.key_id
        if self.lookup_field:
            log_data[rename(self.lookup_field)] = outcome.lookup_id

    def sanitize(self, data: Any) -> Any:
        return sanitize_log_data(
            data,
            private_fields=self.private_fields,
            drop_private_fields=self.drop_private_fields,
        )


def _make_binding(
    selector: CodenameSelector | None,
    *,
    keyring: KeyRing | Iterable[RotationKey] | None,
    purpose: str | None,
    subject_field: str | None,
    private_fields: Iterable[str] | None,
    event_time_field: str | None,
    purpose_field: str | None,
    audit: bool,
    snapshot: bool,
    output_field: str,
    status_field: str | None,
    reason_field: str | None,
    attributable_field: str | None,
    period_field: str | None,
    key_id_field: str | None,
    lookup_field: str | None,
    drop_private_fields: bool,
    selector_kwargs: Mapping[str, Any] | None,
) -> _RecordBinding:
    if selector is None:
        selector = CodenameSelector(keyring, purpose=purpose, **(dict(selector_kwargs or {})))
    elif keyring is not None:
        raise TypeError("pass either selector or keyring, not both")
    field_list = list(private_fields or ())
    if subject_field and subject_field not in field_list:
        field_list.append(subject_field)
    if subject_field is None or subject_field == _DEFAULT_SUBJECT_FIELDS[0]:
        for candidate in _DEFAULT_SUBJECT_FIELDS:
            if candidate not in field_list:
                field_list.append(candidate)
    fields = tuple(field_list)
    return _RecordBinding(
        selector=selector,
        subject_field=subject_field,
        private_fields=fields,
        purpose=purpose,
        purpose_field=purpose_field,
        event_time_field=event_time_field,
        audit=audit,
        snapshot=snapshot,
        output_field=output_field,
        status_field=status_field,
        reason_field=reason_field,
        attributable_field=attributable_field,
        period_field=period_field,
        key_id_field=key_id_field,
        lookup_field=lookup_field,
        drop_private_fields=drop_private_fields,
    )


class CodenameFilter(logging.Filter):
    """Attach a selected codename to a LogRecord at emit time.

    The filter reads the event time from the record (event_at, event_date or
    created) rather than from the formatter's wall clock. The outcome is
    snapshot onto the record so a queue consumer cannot re-select under a
    newer key.
    """

    def __init__(
        self,
        selector: CodenameSelector | None = None,
        *,
        keyring: KeyRing | Iterable[RotationKey] | None = None,
        purpose: str | None = None,
        subject_field: str | None = "event_private_id",
        private_field: str | None = None,
        private_fields: Iterable[str] | None = None,
        purpose_field: str | None = None,
        event_time_field: str | None = None,
        event_date_field: str | None = None,
        output_field: str = "codename",
        code_field: str | None = None,
        status_field: str | None = "codename_status",
        reason_field: str | None = "codename_reason",
        attributable_field: str | None = "codename_attributable",
        period_field: str | None = None,
        key_id_field: str | None = None,
        lookup_field: str | None = None,
        audit: bool = False,
        drop_private_fields: bool = True,
        snapshot: bool = True,
        selector_kwargs: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__()
        if kwargs:
            unknown = ", ".join(sorted(kwargs))
            raise TypeError(f"unexpected CodenameFilter arguments: {unknown}")
        if private_field and not private_fields:
            private_fields = (private_field,)
        if event_date_field and not event_time_field:
            event_time_field = event_date_field
        if code_field:
            output_field = code_field
        self.binding = _make_binding(
            selector,
            keyring=keyring,
            purpose=purpose,
            subject_field=subject_field,
            private_fields=private_fields,
            event_time_field=event_time_field,
            purpose_field=purpose_field,
            audit=audit,
            snapshot=snapshot,
            output_field=output_field,
            status_field=status_field,
            reason_field=reason_field,
            attributable_field=attributable_field,
            period_field=period_field,
            key_id_field=key_id_field,
            lookup_field=lookup_field,
            drop_private_fields=drop_private_fields,
            selector_kwargs=selector_kwargs,
        )

    def filter(self, record: logging.LogRecord) -> bool:
        self.binding.bind(record)
        return True


AliasFilter = CodenameFilter
PseudonymFilter = CodenameFilter


class CodenameJsonFormatter(JsonFormatter):
    """A JsonFormatter that emits only the public result of code selection.

    The private subject is never written to the JSON document. The formatter
    can also be used with a CodenameFilter; the record snapshot then wins over
    any later configuration change.
    """

    def __init__(
        self,
        *args: Any,
        selector: CodenameSelector | None = None,
        keyring: KeyRing | Iterable[RotationKey] | None = None,
        purpose: str | None = None,
        subject_field: str | None = "event_private_id",
        private_field: str | None = None,
        private_fields: Iterable[str] | None = None,
        purpose_field: str | None = None,
        event_time_field: str | None = None,
        event_date_field: str | None = None,
        output_field: str = "codename",
        code_field: str | None = None,
        status_field: str | None = "codename_status",
        reason_field: str | None = "codename_reason",
        attributable_field: str | None = "codename_attributable",
        period_field: str | None = None,
        key_id_field: str | None = None,
        lookup_field: str | None = None,
        audit: bool = False,
        drop_private_fields: bool = True,
        snapshot: bool = True,
        selector_kwargs: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        if private_field and not private_fields:
            private_fields = (private_field,)
        if event_date_field and not event_time_field:
            event_time_field = event_date_field
        if code_field:
            output_field = code_field
        self.binding = _make_binding(
            selector,
            keyring=keyring,
            purpose=purpose,
            subject_field=subject_field,
            private_fields=private_fields,
            event_time_field=event_time_field,
            purpose_field=purpose_field,
            audit=audit,
            snapshot=snapshot,
            output_field=output_field,
            status_field=status_field,
            reason_field=reason_field,
            attributable_field=attributable_field,
            period_field=period_field,
            key_id_field=key_id_field,
            lookup_field=lookup_field,
            drop_private_fields=drop_private_fields,
            selector_kwargs=selector_kwargs,
        )
        super().__init__(*args, **kwargs)

    def format(self, record: logging.LogRecord) -> str:
        self.binding.bind(record)
        return super().format(record)

    def add_fields(
        self,
        log_data: dict[str, Any],
        record: logging.LogRecord,
        message_dict: dict[str, Any],
    ) -> None:
        super().add_fields(log_data, record, message_dict)
        outcome = self.binding.existing(record)
        if outcome is not None:
            self.binding.apply_data(log_data, outcome, self._get_rename)
        return

    def process_log_record(self, log_data: dict[str, Any]) -> dict[str, Any]:
        return self.binding.sanitize(super().process_log_record(log_data))


AliasJsonFormatter = CodenameJsonFormatter
PseudonymJsonFormatter = CodenameJsonFormatter


### MODULE EXPORTS
### ============================================================================
__all__ = [
    "AuditBridge",
    "AuditEntry",
    "AliasFilter",
    "AliasJsonFormatter",
    "AliasSelector",
    "CODE_VERSION",
    "CodeKey",
    "CodeResult",
    "CodeSelector",
    "CodePolicy",
    "CodeSelectionResult",
    "Codebook",
    "CodenameAuditBridge",
    "CodenameFilter",
    "CodenameJsonFormatter",
    "CodenameKeyRing",
    "CodenameOutcome",
    "CodenamePolicy",
    "CodenameSelection",
    "CodenameSelector",
    "EventPrivateIdentifier",
    "ExternalCodeDecision",
    "ExternalCodePolicy",
    "ExternalCodeVerifier",
    "ExternalChannelPolicy",
    "ExternalDecision",
    "InternalAuditBridge",
    "KEY_ACTIVE",
    "KEY_RETIRED",
    "KEY_REVOKED",
    "KeyEpoch",
    "KeyPeriod",
    "KeyRing",
    "KeySecret",
    "Keyring",
    "PRIVATE_PLACEHOLDER",
    "PrivateIdentifier",
    "PrivateValue",
    "PseudonymFilter",
    "PseudonymJsonFormatter",
    "PseudonymSelector",
    "Quarter",
    "QuarterKey",
    "QuarterKeyRing",
    "REDACTED",
    "RotationKey",
    "SelectionResult",
    "TimeLike",
    "UNATTRIBUTABLE_VERSION",
    "as_utc",
    "choose_codename",
    "derive_codename",
    "event_quarter",
    "parse_codename",
    "private_identifier",
    "private_placeholder",
    "quarter_for",
    "quarter_of",
    "reveal_private",
    "sanitize_log_data",
    "select_codename",
]
