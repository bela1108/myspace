import calendar
from datetime import date, datetime, timedelta, timezone, tzinfo
from email.utils import formatdate, mktime_tz, parsedate_tz
import time

from webob.util import text_

__all__ = [
    "UTC",
    "timedelta_to_seconds",
    "year",
    "month",
    "week",
    "day",
    "hour",
    "minute",
    "second",
    "parse_date",
    "serialize_date",
    "parse_date_delta",
    "serialize_date_delta",
    "utcnow",
    "PRECISION_SECOND",
    "PRECISION_DAY",
    "SECOND_PRECISION",
    "DAY_PRECISION",
    "DatePrecision",
    "ConditionalDate",
    "parse_conditional_date",
    "normalize_utc_datetime",
    "date_evidence_interval",
    "evaluate_unmodified_since",
    "is_unmodified_since",
]


def utcnow():
    """
    replacement of deprecated datetime.datetime.utcnow
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


# Hook point for unit tests. This is UTC based, not local: the values derived
# from it are serialized as GMT, so adding a delta to a local "now" would put
# the result out by the machine's UTC offset. See
# https://github.com/Pylons/webob/issues/430
_now = utcnow


class _UTC(tzinfo):
    def dst(self, dt):
        return timedelta(0)

    def utcoffset(self, dt):
        return timedelta(0)

    def tzname(self, dt):
        return "UTC"

    def __repr__(self):
        return "UTC"


UTC = _UTC()


def timedelta_to_seconds(td):
    """
    Converts a timedelta instance to seconds.
    """

    return td.seconds + (td.days * 24 * 60 * 60)


day = timedelta(days=1)
week = timedelta(weeks=1)
hour = timedelta(hours=1)
minute = timedelta(minutes=1)
second = timedelta(seconds=1)
# Estimate, I know; good enough for expirations
month = timedelta(days=30)
year = timedelta(days=365)

PRECISION_SECOND = "second"
PRECISION_DAY = "day"
SECOND_PRECISION = PRECISION_SECOND
DAY_PRECISION = PRECISION_DAY
_PRECISIONS = {PRECISION_SECOND, PRECISION_DAY}

UNMODIFIED = "unmodified"
MODIFIED = "modified"
UNCERTAIN = "uncertain"


class DatePrecision:
    """Evidence granularity supported by conditional date checks."""

    SECOND = PRECISION_SECOND
    DAY = PRECISION_DAY


def normalize_utc_datetime(value):
    """Return a date/time value as an aware UTC datetime.

    Naive datetimes and plain dates are interpreted as UTC, matching WebOb's
    historical handling of HTTP dates.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=UTC)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, UTC)
    if isinstance(value, str):
        parsed = parse_date(value)
        if parsed is not None:
            return parsed
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            pass
        else:
            return normalize_utc_datetime(parsed)
    raise TypeError("Unsupported date/time evidence: %r" % (value,))


def date_evidence_interval(value, precision=PRECISION_SECOND, *, timezone=None):
    """Return the UTC interval covered by date evidence.

    Second precision is treated as one known instant. Day precision covers the
    whole calendar day in the evidence's own timezone (or timezone for a
    naive value/plain date), converted to the half-open UTC interval
    [start, end).
    """
    if precision not in _PRECISIONS:
        raise ValueError("Unsupported date precision: %r" % (precision,))

    if precision == PRECISION_SECOND:
        moment = normalize_utc_datetime(value)
        return moment, moment

    if isinstance(value, datetime):
        wall_value = (
            value if value.tzinfo is not None else value.replace(tzinfo=timezone or UTC)
        )
        if timezone is not None:
            evidence_tz = timezone
            calendar_day = value.astimezone(timezone).date()
        else:
            evidence_tz = wall_value.tzinfo
            calendar_day = wall_value.date()
    elif isinstance(value, date):
        calendar_day = value
        evidence_tz = timezone or UTC
    else:
        moment = normalize_utc_datetime(value)
        calendar_day = moment.date()
        evidence_tz = UTC

    start = datetime(
        calendar_day.year,
        calendar_day.month,
        calendar_day.day,
        tzinfo=evidence_tz,
    )
    end = start + day
    return start.astimezone(UTC), end.astimezone(UTC)


def evaluate_unmodified_since(
    modified,
    if_unmodified_since,
    precision=PRECISION_SECOND,
    *,
    timezone=None,
):
    """Evaluate an If-Unmodified-Since precondition.

    Returns UNMODIFIED, MODIFIED, or UNCERTAIN. Day-granular evidence is
    uncertain when the condition falls inside the registered day; callers
    implementing an overwrite guard must treat UNCERTAIN as a failed
    precondition.
    """
    if modified is None or if_unmodified_since is None:
        return None

    condition = normalize_utc_datetime(if_unmodified_since)
    start, end = date_evidence_interval(modified, precision, timezone=timezone)

    if precision == PRECISION_DAY:
        if end <= condition:
            return UNMODIFIED
        if start > condition:
            return MODIFIED
        return UNCERTAIN

    return UNMODIFIED if start <= condition else MODIFIED


def is_unmodified_since(
    modified,
    if_unmodified_since,
    precision=PRECISION_SECOND,
    *,
    timezone=None,
):
    """Return whether date evidence safely satisfies an IMS condition.

    None is returned when either side is missing. Day precision only returns
    true when every instant in the registered day is at or before the
    condition; an in-day condition is conservatively rejected.
    """
    result = evaluate_unmodified_since(
        modified,
        if_unmodified_since,
        precision,
        timezone=timezone,
    )
    return None if result is None else result == UNMODIFIED


class ConditionalDate(datetime):
    """A timezone-aware datetime carrying its evidence precision."""

    precision = PRECISION_SECOND

    def __new__(cls, value=None, *, precision=PRECISION_SECOND, **kwargs):
        if value is None:
            raise TypeError("ConditionalDate requires a date/time value")
        normalized = normalize_utc_datetime(value)
        obj = super().__new__(
            cls,
            normalized.year,
            normalized.month,
            normalized.day,
            normalized.hour,
            normalized.minute,
            normalized.second,
            normalized.microsecond,
            tzinfo=UTC,
            **kwargs,
        )
        obj.precision = precision
        return obj

    @classmethod
    def parse(cls, value):
        return parse_conditional_date(value)

    def with_precision(self, precision):
        return ConditionalDate(self, precision=precision)

    @property
    def evidence_interval(self):
        return date_evidence_interval(self, self.precision)

    def allows_resource(
        self,
        modified,
        resource_precision=PRECISION_SECOND,
        *,
        timezone=None,
    ):
        return is_unmodified_since(
            modified,
            self,
            resource_precision,
            timezone=timezone,
        )

    matches = allows_resource
    is_unmodified = allows_resource

    def __repr__(self):
        return (
            f"{self.__class__.__name__}("
            f"{self.year}, {self.month}, {self.day}, "
            f"{self.hour}, {self.minute}, {self.second}, "
            f"tzinfo=UTC, precision={self.precision!r})"
        )


def parse_conditional_date(value, precision=PRECISION_SECOND):
    parsed = parse_date(value)
    if parsed is None:
        return None
    return ConditionalDate(parsed, precision=precision)


def parse_date(value):
    if not value:
        return None
    try:
        if not isinstance(value, str):
            value = str(value, "latin-1")
    except Exception:
        return None
    t = parsedate_tz(value)

    if t is None:
        # Could not parse

        return None

    t = mktime_tz(t)

    return datetime.fromtimestamp(t, UTC)


def serialize_date(dt):
    if isinstance(dt, (bytes, str)):
        return text_(dt)

    if isinstance(dt, timedelta):
        # The result is serialized as GMT (``usegmt=True`` below) via
        # ``calendar.timegm``, which reads the time tuple as UTC, so the "now"
        # the delta is added to must be UTC too.
        dt = _now() + dt

    if isinstance(dt, datetime) and dt.tzinfo is not None:
        # HTTP dates are serialized as GMT. Convert aware values to UTC
        # instead of formatting their local wall-clock components.
        dt = dt.astimezone(UTC)

    if isinstance(dt, (datetime, date)):
        dt = dt.timetuple()

    if isinstance(dt, (tuple, time.struct_time)):
        dt = calendar.timegm(dt)

    if not (isinstance(dt, float) or isinstance(dt, int)):
        raise ValueError(
            "You must pass in a datetime, date, time tuple, or integer object, "
            "not %r" % dt
        )

    return formatdate(dt, usegmt=True)


def parse_date_delta(value):
    """
    like parse_date, but also handle delta seconds
    """

    if not value:
        return None
    try:
        value = int(value)
    except ValueError:
        return parse_date(value)
    else:
        return _now() + timedelta(seconds=value)


def serialize_date_delta(value):
    if isinstance(value, (float, int)):
        return str(int(value))
    else:
        return serialize_date(value)
