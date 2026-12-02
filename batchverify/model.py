"""Domain model for trade-batch approval verification.

All instants are timezone-aware datetime objects. Naive ISO-8601
strings found in documents are interpreted in the verification
context's local timezone so that duty windows and deadlines can be
expressed in business-local time.
"""

import datetime as dt
from dataclasses import dataclass
from typing import Optional, Tuple

from signedjson.types import VerifyKey

#: Role allowed to take a position on planned publish times.
ROLE_SUPERVISOR = "supervisor"

#: Viewer roles allowed to see signer identity details on receipts.
DETAIL_ROLES = frozenset({"auditor", "security-officer"})


def parse_instant(value, local_tz):
    # type: (object, dt.tzinfo) -> dt.datetime
    """Parse an ISO-8601 instant; naive values are read as local time."""
    if isinstance(value, dt.datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(text)
    else:
        raise ValueError("not an ISO-8601 instant: %r" % (value,))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=local_tz)
    return parsed


def format_instant(instant):
    # type: (dt.datetime) -> str
    return instant.isoformat()


@dataclass(frozen=True)
class PlanItem:
    """One business entry of a trade-batch manifest."""

    item_id: str
    planned_publish_at: dt.datetime
    business_deadline: dt.datetime


@dataclass(frozen=True)
class BatchPlan:
    """A versioned batch manifest plan."""

    batch_id: str
    plan_version: int
    items: Tuple[PlanItem, ...] = ()

    def item(self, item_id):
        # type: (str) -> Optional[PlanItem]
        for plan_item in self.items:
            if plan_item.item_id == item_id:
                return plan_item
        return None


@dataclass(frozen=True)
class TrustedKeyWindow:
    """A verify key that is only trusted inside its own validity window."""

    entity: str
    verify_key: VerifyKey
    valid_from: dt.datetime
    valid_until: dt.datetime

    @property
    def key_id(self):
        # type: () -> str
        return "%s:%s" % (self.verify_key.alg, self.verify_key.version)

    def covers(self, instant):
        # type: (dt.datetime) -> bool
        return self.valid_from <= instant < self.valid_until


@dataclass(frozen=True)
class DutyWindow:
    """An absolute on-duty interval; may cross local midnight."""

    start: dt.datetime
    end: dt.datetime

    def contains(self, instant):
        # type: (dt.datetime) -> bool
        return self.start <= instant < self.end


@dataclass(frozen=True)
class RoleGrant:
    """Binds a role (and its duty windows) to a signing entity."""

    entity: str
    role: str
    duty_windows: Tuple[DutyWindow, ...] = ()


class FakeClock:
    """A manually advanced clock, used to pin time boundaries in tests."""

    def __init__(self, now):
        # type: (dt.datetime) -> None
        self._now = now

    def now(self):
        # type: () -> dt.datetime
        return self._now

    def set(self, now):
        # type: (dt.datetime) -> None
        self._now = now

    def advance(self, delta):
        # type: (dt.timedelta) -> None
        self._now = self._now + delta
