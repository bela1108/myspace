"""Recovery of encoded date and time values from display strings.

The date and time values in this module are always recovered from a display
string and an explicit migration profile. A migration profile defines the
resolution of the display value and whether the display value was truncated or
rounded to that resolution. Without these constraints a display string can be
consistent with more than one encoded value.

A display string is interpreted in the literal time scale used by
CopyToDateTimeString() of the date and time values. A time zone offset in the
display string is reported but does not alter the recovered raw value.
"""

import dataclasses
import decimal
import hashlib
import re

from dfdatetime import fat_date_time
from dfdatetime import filetime
from dfdatetime import time_elements


STATUS_AFTER_RANGE = "after_range"
STATUS_BEFORE_RANGE = "before_range"
STATUS_MULTIPLE = "multiple"
STATUS_NO_CANDIDATE = "no_candidate"
STATUS_UNIQUE = "unique"

ROUNDING_NEAREST = "round"
ROUNDING_TRUNCATE = "truncate"

_DISPLAY_RE = re.compile(
    r"^(?P<year>[0-9]{4})-(?P<month>[0-9]{2})-(?P<day>[0-9]{2})"
    r"(?:[ T](?P<hours>[0-9]{2}):(?P<minutes>[0-9]{2}):(?P<seconds>[0-9]{2})"
    r"(?:\.(?P<fraction>[0-9]{1,9}))?"
    r"(?P<time_zone>[+-][0-9]{2}:[0-9]{2})?)?$"
)

_RESOLUTION_RE = re.compile(r"^(?P<value>[0-9]+(?:\.[0-9]+)?)(?P<unit>ns|us|ms|s)$")

_MAX_LISTED_CANDIDATES = 16

_TIME_ELEMENTS = time_elements.TimeElements()


def _CeilDiv(numerator, denominator):
    """Calculates the ceiling of a division."""
    return -((-numerator) // denominator)


def _GetPosixSeconds(year, month, day_of_month, hours, minutes, seconds):
    """Retrieves the number of POSIX seconds for date and time elements."""
    # pylint: disable=protected-access
    return _TIME_ELEMENTS._GetNumberOfSecondsFromElements(
        year, month, day_of_month, hours, minutes, seconds
    )


def _GetMaxFATDateTimeTick():
    """Retrieves the maximum FAT date time tick, which is 2 seconds."""
    number_of_seconds = _GetPosixSeconds(2107, 12, 31, 23, 59, 58)
    number_of_seconds -= fat_date_time.FATDateTime._FAT_DATE_TO_POSIX_BASE
    return number_of_seconds // 2


def _GetMaxFATTimestampTick():
    """Retrieves the maximum FAT timestamp tick, which is 10 milliseconds."""
    number_of_seconds = _GetPosixSeconds(2107, 12, 31, 23, 59, 58)
    number_of_seconds -= fat_date_time.FATTimestamp._FAT_DATE_TO_POSIX_BASE
    return (number_of_seconds * 100) + 99


def _EncodeFATDateTime(tick):
    """Encodes a FAT date time tick into a FAT date time value."""
    fat_date_time_object = fat_date_time.FATDateTime()

    # pylint: disable=protected-access
    number_of_days, hours, minutes, seconds = fat_date_time_object._GetTimeValues(
        tick * 2
    )
    year, month, day_of_month = fat_date_time_object._GetDateValuesWithEpoch(
        number_of_days, fat_date_time_object._EPOCH
    )

    date_value = ((year - 1980) << 9) | (month << 5) | day_of_month
    time_value = (hours << 11) | (minutes << 5) | (seconds // 2)
    return date_value | (time_value << 16)


def _DecodeFATDateTime(raw_value):
    """Decodes a FAT date time value into a display string."""
    return fat_date_time.FATDateTime(fat_date_time=raw_value).CopyToDateTimeString()


def _DecodeFATTimestamp(raw_value):
    """Decodes a FAT timestamp value into a display string."""
    return fat_date_time.FATTimestamp(timestamp=raw_value).CopyToDateTimeString()


def _DecodeFiletime(raw_value):
    """Decodes a FILETIME value into a display string."""
    return filetime.Filetime(timestamp=raw_value).CopyToDateTimeString()


class _EncodingModel:
    """Encoding model.

    Attributes:
      epoch_nanoseconds (int): number of nanoseconds between the POSIX epoch and
          the epoch of the encoding.
      max_tick (int): maximum tick value.
      name (str): name of the encoding.
      tick_nanoseconds (int): number of nanoseconds per tick.
    """

    def __init__(self, name, tick_nanoseconds, epoch_nanoseconds, max_tick):
        """Initializes an encoding model."""
        self.epoch_nanoseconds = epoch_nanoseconds
        self.max_tick = max_tick
        self.name = name
        self.tick_nanoseconds = tick_nanoseconds

    def Decode(self, raw_value):
        """Decodes a raw value into a display string."""
        if self.name == "FATDateTime":
            return _DecodeFATDateTime(raw_value)
        if self.name == "FATTimestamp":
            return _DecodeFATTimestamp(raw_value)
        return _DecodeFiletime(raw_value)

    def Encode(self, tick):
        """Encodes a tick into a raw value."""
        if self.name == "FATDateTime":
            return _EncodeFATDateTime(tick)
        return tick


_FAT_EPOCH_NANOSECONDS = fat_date_time.FATDateTime._FAT_DATE_TO_POSIX_BASE * 1000000000
_FILETIME_EPOCH_NANOSECONDS = -filetime.Filetime._FILETIME_TO_POSIX_BASE * 1000000000

_ENCODING_MODELS = {
    "FATDateTime": _EncodingModel(
        "FATDateTime",
        2000000000,
        _FAT_EPOCH_NANOSECONDS,
        _GetMaxFATDateTimeTick(),
    ),
    "FATTimestamp": _EncodingModel(
        "FATTimestamp",
        10000000,
        _FAT_EPOCH_NANOSECONDS,
        _GetMaxFATTimestampTick(),
    ),
    "Filetime": _EncodingModel(
        "Filetime",
        100,
        _FILETIME_EPOCH_NANOSECONDS,
        (1 << 64) - 1,
    ),
}

_ENCODING_ALIASES = {
    "fat": "FATDateTime",
    "fat_date_time": "FATDateTime",
    "fatdatetime": "FATDateTime",
    "fat_timestamp": "FATTimestamp",
    "fattimestamp": "FATTimestamp",
    "filetime": "Filetime",
    "file_time": "Filetime",
    "ntfs": "Filetime",
}


@dataclasses.dataclass
class CandidateSet:  # pylint: disable=too-many-arguments,too-many-instance-attributes
    """Candidate set for a specific encoding.

    Attributes:
      count (int): number of candidate raw values.
      date_span (list[str]): first and last date, if these differ.
      displays (list[str]): display strings of the listed raw values.
      encoding (str): name of the encoding.
      first_display (str): display string of the first candidate.
      first_raw (int): first candidate raw value.
      first_tick (int): first candidate tick.
      last_display (str): display string of the last candidate.
      last_raw (int): last candidate raw value.
      last_tick (int): last candidate tick.
      range_status (str): status relative to the representable range.
      raw_values (list[int]): listed candidate raw values.
      reason (str): human readable reason for the status.
      status (str): candidate status.
      tick_nanoseconds (int): number of nanoseconds per tick.
    """

    encoding: str
    status: str
    count: int
    first_raw: int = None
    first_tick: int = None
    last_raw: int = None
    last_tick: int = None
    first_display: str = None
    last_display: str = None
    range_status: str = "within"
    tick_nanoseconds: int = None
    raw_values: list = dataclasses.field(default_factory=list)
    displays: list = dataclasses.field(default_factory=list)
    date_span: list = dataclasses.field(default_factory=list)
    reason: str = ""


@dataclasses.dataclass
class RecoveryResult:  # pylint: disable=too-many-arguments,too-many-instance-attributes
    """Recovery result.

    Attributes:
      candidate_count (int): total number of candidate raw values.
      candidate_sets (list[CandidateSet]): candidate sets per encoding.
      crosses_midnight (bool): True if the candidate values span multiple dates.
      date_span (list[str]): first and last date of all candidates.
      display (str): display string that was recovered from.
      display_resolution (str): resolution of the display value.
      original_fingerprint (str): fingerprint of the original value, only set
          if exactly one candidate exists.
      reason (str): human readable reason for the status.
      rounding (str): rounding applied to the display value.
      status (str): recovery status.
      time_zone_offset (int): time zone offset in minutes or None if not set.
    """

    display: str
    display_resolution: str
    rounding: str
    status: str
    candidate_count: int
    candidate_sets: list
    crosses_midnight: bool
    date_span: list
    original_fingerprint: str
    reason: str
    time_zone_offset: int = None


@dataclasses.dataclass
class _DisplayValue:
    """Parsed display value."""

    display: str
    fraction_digits: int
    posix_nanoseconds: int
    time_zone_offset: int = None


def _FormatResolution(nanoseconds):
    """Formats a number of nanoseconds as a resolution string."""
    if nanoseconds % 1000000000 == 0:
        return f"{nanoseconds // 1000000000:d}s"
    if nanoseconds % 1000000 == 0:
        return f"{nanoseconds // 1000000:d}ms"
    if nanoseconds % 1000 == 0:
        return f"{nanoseconds // 1000:d}us"
    return f"{nanoseconds:d}ns"


def _GetResolutionNanoseconds(display_resolution, fraction_digits):
    """Determines the display resolution in nanoseconds."""
    if display_resolution is None:
        return 10 ** (9 - fraction_digits)

    if isinstance(display_resolution, (decimal.Decimal, int, float)):
        display_resolution = str(display_resolution)

    if not isinstance(display_resolution, str):
        raise ValueError(f"Unsupported display resolution: {display_resolution!r}")

    match = _RESOLUTION_RE.match(display_resolution.strip())
    if not match:
        raise ValueError(f"Unsupported display resolution: {display_resolution!s}")

    value = decimal.Decimal(match.group("value"))
    unit = match.group("unit")
    multiplier = {
        "ns": 1,
        "us": 1000,
        "ms": 1000000,
        "s": 1000000000,
    }[unit]

    nanoseconds = value * multiplier
    if nanoseconds <= 0 or nanoseconds != int(nanoseconds):
        raise ValueError(f"Unsupported display resolution: {display_resolution!s}")

    return int(nanoseconds)


def _ParseDisplayString(display):  # pylint: disable=too-many-locals
    """Parses a display string into date and time values."""
    if not isinstance(display, str) or not display:
        raise ValueError("Invalid display string.")

    match = _DISPLAY_RE.match(display.strip())
    if not match:
        raise ValueError(f"Unsupported display string: {display!s}")

    year = int(match.group("year"), 10)
    month = int(match.group("month"), 10)
    day_of_month = int(match.group("day"), 10)
    hours = int(match.group("hours") or "0", 10)
    minutes = int(match.group("minutes") or "0", 10)
    seconds = int(match.group("seconds") or "0", 10)

    fraction = match.group("fraction") or ""
    fraction_digits = len(fraction)
    fraction_nanoseconds = int(fraction.ljust(9, "0"), 10) if fraction else 0

    time_zone_offset = None
    time_zone_string = match.group("time_zone")
    if time_zone_string:
        sign = -1 if time_zone_string[0] == "-" else 1
        time_zone_hours = int(time_zone_string[1:3], 10)
        time_zone_minutes = int(time_zone_string[4:6], 10)
        if time_zone_hours > 14 or time_zone_minutes > 59:
            raise ValueError(f"Invalid time zone offset: {time_zone_string!s}")
        time_zone_offset = sign * ((time_zone_hours * 60) + time_zone_minutes)

    posix_seconds = _GetPosixSeconds(year, month, day_of_month, hours, minutes, seconds)
    if posix_seconds is None:
        raise ValueError(f"Invalid display string: {display!s}")
    posix_nanoseconds = (posix_seconds * 1000000000) + fraction_nanoseconds

    return _DisplayValue(
        display=display,
        fraction_digits=fraction_digits,
        posix_nanoseconds=posix_nanoseconds,
        time_zone_offset=time_zone_offset,
    )


def _GetCandidateSet(  # pylint: disable=too-many-locals
    encoding_model, display_nanoseconds, resolution_nanoseconds
):
    """Determines the candidate set for an encoding model."""
    relative_start = display_nanoseconds - encoding_model.epoch_nanoseconds
    relative_end = relative_start + resolution_nanoseconds

    maximum_start = (encoding_model.max_tick + 1) * encoding_model.tick_nanoseconds

    if relative_end <= 0:
        return CandidateSet(
            encoding=encoding_model.name,
            status=STATUS_BEFORE_RANGE,
            count=0,
            range_status=STATUS_BEFORE_RANGE,
            tick_nanoseconds=encoding_model.tick_nanoseconds,
            reason="display interval precedes the encoding epoch",
        )

    if relative_start >= maximum_start:
        return CandidateSet(
            encoding=encoding_model.name,
            status=STATUS_AFTER_RANGE,
            count=0,
            range_status=STATUS_AFTER_RANGE,
            tick_nanoseconds=encoding_model.tick_nanoseconds,
            reason="display interval exceeds the encoding range",
        )

    range_status = "within"
    if relative_start < 0:
        relative_start = 0
        range_status = "partial_minimum"
    if relative_end > maximum_start:
        relative_end = maximum_start
        range_status = "partial_maximum"

    first_tick = _CeilDiv(relative_start, encoding_model.tick_nanoseconds)
    last_tick = _CeilDiv(relative_end, encoding_model.tick_nanoseconds) - 1
    if first_tick < 0:
        first_tick = 0
    if last_tick > encoding_model.max_tick:
        last_tick = encoding_model.max_tick

    if last_tick < first_tick:
        return CandidateSet(
            encoding=encoding_model.name,
            status=STATUS_NO_CANDIDATE,
            count=0,
            range_status=range_status,
            tick_nanoseconds=encoding_model.tick_nanoseconds,
            reason="display interval does not contain an encoded quantum",
        )

    count = last_tick - first_tick + 1
    first_raw = encoding_model.Encode(first_tick)
    last_raw = encoding_model.Encode(last_tick)
    first_display = encoding_model.Decode(first_raw)
    last_display = encoding_model.Decode(last_raw)

    status = STATUS_UNIQUE if count == 1 else STATUS_MULTIPLE
    if status == STATUS_UNIQUE:
        reason = "one encoded value is consistent with the display"
    else:
        reason = f"{count:d} encoded values are consistent with the display"

    raw_values = []
    displays = []
    if count <= _MAX_LISTED_CANDIDATES:
        for tick in range(first_tick, last_tick + 1):
            raw_value = encoding_model.Encode(tick)
            raw_values.append(raw_value)
            displays.append(encoding_model.Decode(raw_value))

    date_span = []
    if first_display[:10] != last_display[:10]:
        date_span = [first_display[:10], last_display[:10]]

    return CandidateSet(
        encoding=encoding_model.name,
        status=status,
        count=count,
        first_raw=first_raw,
        first_tick=first_tick,
        last_raw=last_raw,
        last_tick=last_tick,
        first_display=first_display,
        last_display=last_display,
        range_status=range_status,
        tick_nanoseconds=encoding_model.tick_nanoseconds,
        raw_values=raw_values,
        displays=displays,
        date_span=date_span,
        reason=reason,
    )


def ComputeOriginalFingerprint(encoding, raw_value):
    """Computes a fingerprint of an original encoded value.

    Args:
      encoding (str): name of the encoding, such as "FATDateTime" or "Filetime".
      raw_value (int): raw encoded value.

    Returns:
      str: SHA-256 fingerprint of the original encoded value.
    """
    canonical_value = f"{encoding:s}:{raw_value:d}".encode("ascii")
    return "sha256:" + hashlib.sha256(canonical_value).hexdigest()


def NormalizeEncoding(encoding):
    """Normalizes an encoding name.

    Args:
      encoding (str): encoding name or alias.

    Returns:
      str: canonical encoding name.

    Raises:
      ValueError: if the encoding is not supported.
    """
    if isinstance(encoding, str):
        if encoding in _ENCODING_MODELS:
            return encoding

        alias = _ENCODING_ALIASES.get(encoding.strip().lower().replace("-", "_"))
        if alias:
            return alias

    raise ValueError(f"Unsupported encoding: {encoding!r}")


def RecoverRawValues(
    display, encodings, display_resolution=None, rounding=ROUNDING_TRUNCATE
):  # pylint: disable=too-many-branches,too-many-locals
    """Recovers raw encoded values from a display string.

    Args:
      display (str): display string, formatted as "YYYY-MM-DD hh:mm:ss" with an
          optional 1 to 9 digit fraction of second and time zone offset.
      encodings (list[str]): encoding names, such as "FATDateTime" and
          "Filetime".
      display_resolution (Optional[str]): resolution of the display value, such
          as "1s", "10ms" or "100ns". If not set the resolution is derived from
          the number of digits of the fraction of second.
      rounding (Optional[str]): rounding applied to the display value, either
          "truncate" or "round".

    Returns:
      RecoveryResult: recovery result.

    Raises:
      ValueError: if the display string, encoding, resolution or rounding is not
          supported.
    """
    if not encodings:
        raise ValueError("Missing encodings.")

    canonical_encodings = []
    for encoding in encodings:
        canonical_encoding = NormalizeEncoding(encoding)
        if canonical_encoding not in canonical_encodings:
            canonical_encodings.append(canonical_encoding)

    display_value = _ParseDisplayString(display)
    resolution_nanoseconds = _GetResolutionNanoseconds(
        display_resolution, display_value.fraction_digits
    )

    normalized_rounding = (rounding or ROUNDING_TRUNCATE).strip().lower()
    if normalized_rounding in ("floor", "truncate", "down"):
        normalized_rounding = ROUNDING_TRUNCATE
        display_nanoseconds = display_value.posix_nanoseconds
    elif normalized_rounding in ("nearest", "round"):
        normalized_rounding = ROUNDING_NEAREST
        display_nanoseconds = display_value.posix_nanoseconds - (
            resolution_nanoseconds // 2
        )
    else:
        raise ValueError(f"Unsupported rounding: {rounding!s}")

    candidate_sets = []
    for encoding in canonical_encodings:
        candidate_sets.append(
            _GetCandidateSet(
                _ENCODING_MODELS[encoding],
                display_nanoseconds,
                resolution_nanoseconds,
            )
        )

    candidate_count = sum(candidate_set.count for candidate_set in candidate_sets)
    all_first_displays = [
        candidate_set.first_display
        for candidate_set in candidate_sets
        if candidate_set.first_display
    ]
    all_last_displays = [
        candidate_set.last_display
        for candidate_set in candidate_sets
        if candidate_set.last_display
    ]

    date_span = []
    if all_first_displays and all_last_displays:
        first_date = min(display[:10] for display in all_first_displays)
        last_date = max(display[:10] for display in all_last_displays)
        if first_date != last_date:
            date_span = [first_date, last_date]

    original_fingerprint = None
    if candidate_count == 1:
        status = STATUS_UNIQUE
        for candidate_set in candidate_sets:
            if candidate_set.count == 1:
                raw_value = candidate_set.raw_values[0]
                original_fingerprint = ComputeOriginalFingerprint(
                    candidate_set.encoding, raw_value
                )
                break
        reason = "exactly one encoded value is consistent with the display"
    elif candidate_count > 1:
        status = STATUS_MULTIPLE
        reason = f"{candidate_count:d} encoded values are consistent with the display"
    else:
        statuses = {candidate_set.status for candidate_set in candidate_sets}
        if STATUS_BEFORE_RANGE in statuses:
            status = STATUS_BEFORE_RANGE
            reason = (
                "display interval precedes the representable range of at least one "
                "encoding"
            )
        elif STATUS_AFTER_RANGE in statuses:
            status = STATUS_AFTER_RANGE
            reason = "display interval exceeds the representable range"
        else:
            status = STATUS_NO_CANDIDATE
            reason = "no encoded value is consistent with the display"

    return RecoveryResult(
        display=display,
        display_resolution=_FormatResolution(resolution_nanoseconds),
        rounding=normalized_rounding,
        status=status,
        candidate_count=candidate_count,
        candidate_sets=candidate_sets,
        crosses_midnight=bool(date_span),
        date_span=date_span,
        original_fingerprint=original_fingerprint,
        reason=reason,
        time_zone_offset=display_value.time_zone_offset,
    )
