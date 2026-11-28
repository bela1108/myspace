# Copyright 2026 Ryan Benson
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Offline link provenance and evidence comparison.

Email clients often give an investigator more than one copy of the same link:
a copy rewritten by Microsoft Defender Safe Links, and a copy the user saved
without rewriting. The two copies can resolve to exactly the same destination,
but they are separate observations and must stay separate evidence. This module
unwraps the copies locally (it never follows a redirect), records which layer
carried each timestamp, and reports the timezone confidence of every value.

The graph parsers use the same vocabulary through parse_evidence. Keeping this
module independent of the graph also means the comparison can be produced with
remote lookups disabled, which is the only mode this module implements.
"""

from __future__ import annotations

import datetime as _datetime
import json
import re
import textwrap
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterable, Mapping, Sequence


SAFE_LINKS_SUFFIX = 'safelinks.protection.outlook.com'

# Timezone confidence is deliberately separate from the confidence that a value
# is the right time. A Safe Links data timestamp can be decoded perfectly and
# still be the wrong field semantically; the click time can remain unknown.
TZ_EXPLICIT = 'explicit'
TZ_UTC_BY_FORMAT = 'utc-by-format'
TZ_ASSUMED_UTC = 'assumed-utc'
TZ_UNKNOWN = 'unknown'

CONFIDENCE_HIGH = 'high'
CONFIDENCE_MEDIUM = 'medium'
CONFIDENCE_LOW = 'low'
CONFIDENCE_UNKNOWN = 'unknown'

ROLE_WRAPPER = 'wrapper'
ROLE_WRAPPER_REWRITE = 'wrapper-rewrite'
ROLE_TARGET = 'target'

_ISO8601_RE = re.compile(
    r'^(?P<date>\d{4}-\d{2}-\d{2})'
    r'(?:(?P<sep>[Tt ])(?P<hour>\d{2}):(?P<minute>\d{2})'
    r'(?::(?P<second>\d{2})(?:\.(?P<fraction>\d{1,9}))?)?)?'
    r'(?P<tz>[Zz]|[+-]\d{2}:?\d{2})?$')

_EPOCH_RE = re.compile(r'^-?\d+(?:\.\d+)?$')

# Query parameter names that conventionally carry a time. A value only gets a
# target-time reading when its name says it is a time (or when the value is an
# unambiguous ISO 8601 date/time), so an opaque numeric ID is not turned into a
# timestamp just because it happens to be ten digits long.
_TIME_PARAMETERS = {
    'ts', 't', 'time', 'timestamp', 'datetime', 'date', 'when',
    'created', 'createdat', 'created_at', 'created-on',
    'updated', 'updatedat', 'updated_at', 'modified', 'mtime', 'ctime',
    'sent', 'sentat', 'sent_at', 'received', 'receivedat', 'received_at',
    'expires', 'expiry', 'expiration', 'exp', 'expiresat', 'expires_at',
    'scan', 'scanned', 'scanat', 'scan_at', 'rewrite', 'rewritten',
    'rewriteat', 'rewrite_at', 'click', 'clicked', 'clickat', 'clickedat',
    'clicked_at', 'clk', 'clck', 'at', 'start', 'starttime', 'start_time',
    'end', 'endtime', 'end_time', 'published', 'publishedat', 'published_at',
    'tstamp', 'asof', 'as_of', 'occurred', 'occurredat', 'occurred_at',
    'eventtime', 'event_time', 'lastmodified', 'last_modified', 'lastmod',
}

# Wrapper parameters that point at another absolute URL. Only names that are
# unambiguously redirectors are followed, and only on hosts that look like a
# redirector; a target page's own next= link is not a wrapper layer.
_REDIRECT_PARAMETERS = {
    'url', 'u', 'target', 'dest', 'destination', 'redirect', 'redirect_uri',
    'redirect_url', 'return', 'returnurl', 'continue', 'goto', 'out',
}


def _normalise_parameter(name: str | None) -> str:
    if not name:
        return ''
    return re.sub(r'[^a-z0-9_-]+', '', str(name).strip().lower())


normalise_parameter = _normalise_parameter


def is_time_parameter(name: str | None) -> bool:
    """Whether a query/path parameter name conventionally means a time."""

    normalised = _normalise_parameter(name)
    if not normalised:
        return False
    if normalised in _TIME_PARAMETERS:
        return True
    # Common vendor variants such as utm_timestamp, x-created-at, tstamp.
    return any(token in normalised for token in (
        'timestamp', 'datetime', 'createdat', 'updatedat', 'modifiedat',
        'clicktime', 'clickedat', 'sentat', 'receivedat'))


def _tz_label(basis: str, confidence: str) -> str:
    if basis == TZ_EXPLICIT:
        return f'explicit offset ({confidence} confidence)'
    if basis == TZ_UTC_BY_FORMAT:
        return f'UTC by format ({confidence} confidence)'
    if basis == TZ_ASSUMED_UTC:
        return f'assumed UTC from a zone-less value ({confidence} confidence)'
    return f'{basis} ({confidence} confidence)'


def _format_datetime(value: _datetime.datetime) -> str:
    """Render a datetime the way the rest of Unfurl's timestamps are written."""

    return str(value).replace('T', ' ', 1)


def decode_iso8601(raw) -> dict | None:
    """Decode an ISO 8601 date/time and say how trustworthy its zone is.

    A value with Z or an explicit offset has a high-confidence zone. A value
    with a time but no offset is still useful, but the reader is told that UTC
    was assumed rather than measured. A date with no time is weaker still: its
    midnight is a convention, not an observed instant.
    """

    if not isinstance(raw, str):
        return None

    value = raw.strip().strip('"\'')
    match = _ISO8601_RE.fullmatch(value)
    if not match:
        return None

    has_time = match.group('hour') is not None
    fraction = match.group('fraction') or ''
    if len(fraction) > 6:
        fraction = fraction[:6]

    normalised = (
        f"{match.group('date')}T{match.group('hour') or '00'}:"
        f"{match.group('minute') or '00'}:{match.group('second') or '00'}")
    if fraction:
        normalised += f'.{fraction}'

    raw_zone = match.group('tz')
    if raw_zone:
        if raw_zone.upper() == 'Z':
            normalised += '+00:00'
            zone = '+00:00'
        else:
            sign = raw_zone[0]
            digits = raw_zone[1:].replace(':', '')
            zone = f'{sign}{digits[:2]}:{digits[2:]}'
            normalised += zone
        basis = TZ_EXPLICIT
        timezone_confidence = CONFIDENCE_HIGH
    else:
        # Matches Unfurl's long-standing convention for zone-less values:
        # display them as UTC, but never claim the source supplied a zone.
        normalised += '+00:00'
        zone = None
        basis = TZ_ASSUMED_UTC if has_time else 'date-only'
        timezone_confidence = CONFIDENCE_LOW

    try:
        parsed = _datetime.datetime.fromisoformat(normalised)
    except ValueError:
        return None

    if not has_time:
        precision = 'date'
    elif match.group('second') is None:
        precision = 'minute'
    elif fraction:
        precision = 'fractional-second'
    else:
        precision = 'second'

    return {
        'data_type': 'timestamp.iso8601',
        'display_type': 'ISO 8601 date/time',
        'timestamp_value': _format_datetime(parsed),
        'timezone': zone,
        'timezone_basis': basis,
        'timezone_confidence': timezone_confidence,
        'timezone_confidence_label': _tz_label(basis, timezone_confidence),
        'precision': precision,
        'has_time': has_time,
    }


def _decode_epoch(raw, *, unit: str | None = None) -> dict | None:
    """Decode an epoch-style number, refusing values outside 2000-2100."""

    if not isinstance(raw, str) or not _EPOCH_RE.fullmatch(raw.strip()):
        return None

    text = raw.strip()
    if '.' in text:
        number = float(text)
        integral_digits = len(text.split('.', 1)[0].lstrip('-'))
    else:
        number = int(text)
        integral_digits = len(text.lstrip('-'))

    candidates = []
    if unit:
        candidates.append(unit)
    else:
        if integral_digits == 10:
            candidates.append('seconds')
        elif integral_digits == 13:
            candidates.append('milliseconds')
        elif integral_digits == 16:
            candidates.append('microseconds')
        elif integral_digits == 19:
            candidates.append('nanoseconds')

    for candidate in candidates:
        divisor = {
            'seconds': 1,
            'milliseconds': 1_000,
            'microseconds': 1_000_000,
            'nanoseconds': 1_000_000_000,
        }[candidate]
        seconds = float(number) / divisor
        if not 946684800 <= seconds <= 4102444800:  # 2000-01-01 .. 2100-01-01
            continue
        parsed = _datetime.datetime.fromtimestamp(seconds, tz=_datetime.UTC)
        return {
            'data_type': f'timestamp.epoch-{candidate}',
            'display_type': f'Epoch {candidate}',
            'timestamp_value': _format_datetime(parsed),
            'timezone': '+00:00',
            'timezone_basis': TZ_UTC_BY_FORMAT,
            'timezone_confidence': CONFIDENCE_HIGH,
            'timezone_confidence_label': _tz_label(TZ_UTC_BY_FORMAT, CONFIDENCE_HIGH),
            'precision': candidate,
            'has_time': True,
        }
    return None


def decode_datetime_ticks(raw) -> dict | None:
    """Decode a .NET DateTime tick value (the Safe Links data field 7)."""

    if not isinstance(raw, str) or not raw.strip().isdigit():
        return None
    ticks = int(raw.strip())
    if not 621355968000000000 <= ticks <= 642815136000000000:
        return None
    seconds, fraction = divmod(ticks, 10 ** 7)
    parsed = _datetime.datetime(1, 1, 1, tzinfo=_datetime.UTC) + _datetime.timedelta(
        seconds=seconds)
    if fraction:
        rendered = f'{parsed:%Y-%m-%d %H:%M:%S}.{fraction:07d}+00:00'
    else:
        rendered = _format_datetime(parsed)
    return {
        'data_type': 'timestamp.datetime-ticks',
        'display_type': 'DateTime ticks',
        'timestamp_value': rendered,
        'timezone': '+00:00',
        'timezone_basis': TZ_UTC_BY_FORMAT,
        'timezone_confidence': CONFIDENCE_HIGH,
        'timezone_confidence_label': _tz_label(TZ_UTC_BY_FORMAT, CONFIDENCE_HIGH),
        'precision': '100-nanosecond tick',
        'has_time': True,
    }


def decode_time_value(raw, *, parameter=None, unit=None) -> dict | None:
    """Best-effort decode of one timestamp-shaped value.

    ISO 8601 is accepted without a hint because its shape is self-identifying.
    Numeric epochs require either a time-ish parameter name or an explicit unit.
    """

    if raw is None:
        return None
    if not isinstance(raw, str):
        raw = str(raw)

    text = urllib.parse.unquote(raw).strip()
    if not text:
        return None

    iso = decode_iso8601(text)
    if iso:
        if iso['has_time'] or is_time_parameter(parameter):
            return iso

    hinted = is_time_parameter(parameter)
    if hinted or unit:
        epoch = _decode_epoch(text, unit=unit)
        if epoch:
            return epoch

    return None


@dataclass(frozen=True)
class ObservedTime:
    """One timestamp, tied to the layer and source that supplied it."""

    value: str
    raw: str
    role: str
    layer: int
    source: str
    timezone: str | None
    timezone_basis: str
    timezone_confidence: str
    timezone_confidence_label: str
    confidence: str
    format: str
    parameter: str | None = None
    position: int | None = None
    note: str | None = None
    observation_id: str | None = None

    @property
    def kind(self) -> str:
        return ('wrapper-time' if self.role in (ROLE_WRAPPER, ROLE_WRAPPER_REWRITE)
                else 'target-time')

    @property
    def timestamp(self) -> str:
        return self.value

    def to_dict(self) -> dict:
        return {
            'value': self.value,
            'raw': self.raw,
            'role': self.role,
            'kind': self.kind,
            'layer': self.layer,
            'source': self.source,
            'timezone': self.timezone,
            'timezone_basis': self.timezone_basis,
            'timezone_confidence': self.timezone_confidence,
            'timezone_confidence_label': self.timezone_confidence_label,
            'confidence': self.confidence,
            'format': self.format,
            'parameter': self.parameter,
            'position': self.position,
            'note': self.note,
            'observation_id': self.observation_id,
        }


@dataclass
class LinkLayer:
    """One wrapper layer, or the final target (wrapper is None)."""

    layer: int
    url: str
    wrapper: str | None
    parameter: str | None
    source: str
    times: list[ObservedTime] = field(default_factory=list)
    target_url: str | None = None

    def to_dict(self) -> dict:
        return {
            'layer': self.layer,
            'url': self.url,
            'wrapper': self.wrapper,
            'parameter': self.parameter,
            'source': self.source,
            'target_url': self.target_url,
            'times': [time.to_dict() for time in self.times],
        }


@dataclass
class LinkObservation:
    """One link exactly as it appeared in one evidence source."""

    observation_id: str
    source: str
    input_url: str
    target_url: str
    layers: list[LinkLayer] = field(default_factory=list)
    times: list[ObservedTime] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    offline: bool = True

    @property
    def snapshot(self) -> str:
        """The original address the investigator would save, exactly as decoded."""

        return self.target_url

    @property
    def original_url(self) -> str:
        return self.target_url

    @property
    def original_snapshot(self) -> str:
        return self.target_url

    @property
    def snapshot_key(self) -> str:
        return snapshot_key(self.target_url)

    @property
    def wrapper_times(self) -> list[ObservedTime]:
        return [time for time in self.times
                if time.role in (ROLE_WRAPPER, ROLE_WRAPPER_REWRITE)]

    @property
    def target_times(self) -> list[ObservedTime]:
        return [time for time in self.times if time.role == ROLE_TARGET]

    @property
    def wrapper_rewrite_time(self) -> ObservedTime | None:
        for time in self.times:
            if time.role == ROLE_WRAPPER_REWRITE:
                return time
        return self.wrapper_times[0] if self.wrapper_times else None

    @property
    def rewrite_time(self) -> ObservedTime | None:
        return self.wrapper_rewrite_time

    @property
    def wrapper_time(self) -> ObservedTime | None:
        return self.wrapper_rewrite_time

    @property
    def target_time(self) -> ObservedTime | None:
        return self.target_times[0] if self.target_times else None

    @property
    def click_time(self):
        """A click time is not recorded by a wrapper; never invent one."""

        return None

    @property
    def clicked_at(self):
        return None

    @property
    def click_time_status(self) -> str:
        return 'unknown'

    @property
    def click_time_label(self) -> str:
        return 'unknown (not recorded in this observation)'

    @property
    def wrapper_depth(self) -> int:
        return len([layer for layer in self.layers if layer.wrapper])

    @property
    def wrapper_chain(self) -> list[LinkLayer]:
        return self.layers

    @property
    def timezone_confidence(self) -> str:
        """The weakest zone confidence among the times actually present."""

        order = {
            CONFIDENCE_HIGH: 0, CONFIDENCE_MEDIUM: 1,
            CONFIDENCE_LOW: 2, CONFIDENCE_UNKNOWN: 3}
        if not self.times:
            return CONFIDENCE_UNKNOWN
        return max(self.times,
                   key=lambda item: order.get(item.timezone_confidence, 3)).timezone_confidence

    @property
    def timezone_confidence_label(self) -> str:
        if not self.times:
            return 'unknown (no timestamp in this observation)'
        return ', '.join(dict.fromkeys(
            time.timezone_confidence_label for time in self.times))

    @property
    def testimony(self) -> dict:
        """The observation's non-mergeable evidence record."""

        return {
            'testimony_id': self.observation_id,
            'observation_id': self.observation_id,
            'source': self.source,
            'input_url': self.input_url,
            'snapshot': self.snapshot,
            'snapshot_key': self.snapshot_key,
            'wrapper_depth': self.wrapper_depth,
            'click_time': None,
            'click_time_status': self.click_time_status,
            'click_time_source': 'not-recorded',
            'click_time_timezone_confidence': CONFIDENCE_UNKNOWN,
        }

    def to_dict(self) -> dict:
        return {
            'observation_id': self.observation_id,
            'source': self.source,
            'input_url': self.input_url,
            'target_url': self.target_url,
            'snapshot': self.snapshot,
            'snapshot_key': self.snapshot_key,
            'original_url': self.original_url,
            'original_snapshot': self.original_snapshot,
            'wrapper_depth': self.wrapper_depth,
            'layers': [layer.to_dict() for layer in self.layers],
            'wrapper_chain': [layer.to_dict() for layer in self.wrapper_chain],
            'times': [time.to_dict() for time in self.times],
            'wrapper_times': [time.to_dict() for time in self.wrapper_times],
            'target_times': [time.to_dict() for time in self.target_times],
            'wrapper_rewrite_time': (
                self.wrapper_rewrite_time.to_dict()
                if self.wrapper_rewrite_time else None),
            'rewrite_time': (
                self.wrapper_rewrite_time.to_dict()
                if self.wrapper_rewrite_time else None),
            'target_time': self.target_time.to_dict() if self.target_time else None,
            'click_time': None,
            'click_time_source': 'not-recorded',
            'click_time_timezone_confidence': CONFIDENCE_UNKNOWN,
            'clicked_at': None,
            'click_time_status': self.click_time_status,
            'click_time_label': self.click_time_label,
            'timezone_confidence': self.timezone_confidence,
            'timezone_confidence_label': self.timezone_confidence_label,
            'testimony': self.testimony,
            'errors': list(self.errors),
            'metadata': dict(self.metadata),
            'offline': self.offline,
        }


@dataclass
class LinkSource:
    """A URL plus the evidence source it came from."""

    url: str
    source: str = 'input-1'
    observation_id: str | None = None
    metadata: dict = field(default_factory=dict)


def is_safe_links_url(value: str | None) -> bool:
    if not isinstance(value, str):
        return False
    try:
        host = (urllib.parse.urlsplit(value).hostname or '').lower()
    except ValueError:
        return False
    return host == SAFE_LINKS_SUFFIX or host.endswith(f'.{SAFE_LINKS_SUFFIX}')


def snapshot_key(url: str) -> str:
    """A comparison key for an original address, without changing the snapshot.

    Two copies can spell the same destination differently: one may percent-
    encode a plus in a timestamp offset and the other may carry it literally.
    The rows still show the exact strings; only overlap detection normalises
    encoding, scheme/host case, and query-pair order.
    """

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return url

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or '').lower()
    netloc = host
    if parsed.port:
        netloc = f'{host}:{parsed.port}'
    if parsed.username:
        credentials = parsed.username
        if parsed.password:
            credentials += f':{parsed.password}'
        netloc = f'{credentials}@{netloc}'

    path = urllib.parse.unquote(parsed.path)
    query_pairs = []
    for pair in parsed.query.split('&') if parsed.query else []:
        key, separator, value = pair.partition('=')
        query_pairs.append((
            urllib.parse.unquote(key),
            urllib.parse.unquote(value) if separator else None))
    query = '&'.join(
        key if value is None else f'{key}={value}'
        for key, value in sorted(query_pairs))
    fragment = urllib.parse.unquote(parsed.fragment)
    return urllib.parse.urlunsplit((scheme, netloc, path, query, fragment))


def _query_pairs(url: str) -> list[tuple[str, str]]:
    try:
        return urllib.parse.parse_qsl(
            urllib.parse.urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        return []


def _safe_links_field7(url: str) -> str | None:
    """Return the raw Safe Links data field 7 value, if present."""

    for key, value in _query_pairs(url):
        if key != 'data':
            continue
        raw = value
        if '|' not in raw and '%7c' in raw.lower():
            raw = urllib.parse.unquote(raw)
        parts = raw.split('|')
        if len(parts) > 7 and parts[7].strip():
            return parts[7].strip()
    return None


def _wrapper_target(url: str) -> tuple[str, str, str] | None:
    """Return (inner URL, wrapper type, parameter) without ever fetching."""

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return None

    host = (parsed.hostname or '').lower()
    pairs = _query_pairs(url)

    def absolute_url(value):
        candidate = value
        for _ in range(3):
            if candidate.lower().startswith(('http://', 'https://')):
                return candidate
            decoded = urllib.parse.unquote(candidate)
            if decoded == candidate:
                break
            candidate = decoded
        return None

    if host == SAFE_LINKS_SUFFIX or host.endswith(f'.{SAFE_LINKS_SUFFIX}'):
        for key, value in pairs:
            if key == 'url':
                target = absolute_url(value)
                if target:
                    return target, 'safe-links', key
        return None

    # Conservative support for other obvious redirectors. Following a target's
    # own url= parameter would invent a layer that was never a wrapper.
    for key, value in pairs:
        if _normalise_parameter(key) in _REDIRECT_PARAMETERS \
                and absolute_url(value):
            if any(token in host for token in (
                    'safelinks', 'urldefense', 'proofpoint', 'linkprotect',
                    'redirect', 'link.', 'links.', 'go.', 'out.', 'click.')):
                return absolute_url(value), 'redirect', key
    return None


def _iter_path_parameters(path: str):
    for position, segment in enumerate(path.split('/')):
        if not segment:
            continue
        if ';' in segment:
            for pair in segment.split(';'):
                if '=' in pair:
                    key, value = pair.split('=', 1)
                    yield key, value, position
        elif '=' in segment:
            key, value = segment.split('=', 1)
            yield key, value, position


def _times_from_url(
        url: str, *, role: str, layer: int, source: str,
        observation_id: str | None = None) -> list[ObservedTime]:
    """Find timestamps a URL carries itself, preserving occurrence order."""

    times: list[ObservedTime] = []
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return times

    if is_safe_links_url(url):
        field7 = _safe_links_field7(url)
        if field7:
            decoded = decode_datetime_ticks(field7)
            if decoded:
                times.append(ObservedTime(
                    value=decoded['timestamp_value'], raw=field7,
                    role=ROLE_WRAPPER_REWRITE, layer=layer, source=source,
                    timezone=decoded['timezone'],
                    timezone_basis=decoded['timezone_basis'],
                    timezone_confidence=decoded['timezone_confidence'],
                    timezone_confidence_label=decoded['timezone_confidence_label'],
                    confidence=CONFIDENCE_LOW,
                    format='datetime-ticks', parameter='data[7]', position=7,
                    note='Safe Links wrapper field 7; Microsoft does not document '
                         'whether it records scan, rewrite, or expiry time. The '
                         'zone is known, the field meaning is not.',
                    observation_id=observation_id))

    for position, (key, value) in enumerate(_query_pairs(url)):
        if is_safe_links_url(url) and _normalise_parameter(key) in (
                'url', 'data', 'sdata'):
            continue
        decoded = decode_time_value(value, parameter=key)
        if not decoded:
            continue
        times.append(ObservedTime(
            value=decoded['timestamp_value'], raw=value, role=role, layer=layer,
            source=source, timezone=decoded['timezone'],
            timezone_basis=decoded['timezone_basis'],
            timezone_confidence=decoded['timezone_confidence'],
            timezone_confidence_label=decoded['timezone_confidence_label'],
            confidence=decoded['timezone_confidence'],
            format=decoded['data_type'], parameter=key, position=position,
            observation_id=observation_id))

    for key, value, position in _iter_path_parameters(parsed.path):
        decoded = decode_time_value(value, parameter=key)
        if not decoded:
            continue
        times.append(ObservedTime(
            value=decoded['timestamp_value'], raw=value, role=role, layer=layer,
            source=source, timezone=decoded['timezone'],
            timezone_basis=decoded['timezone_basis'],
            timezone_confidence=decoded['timezone_confidence'],
            timezone_confidence_label=decoded['timezone_confidence_label'],
            confidence=decoded['timezone_confidence'],
            format=decoded['data_type'], parameter=key, position=position,
            observation_id=observation_id))

    # A full ISO timestamp can be a bare path segment (for example /2026-11-29T.../).
    for position, segment in enumerate(parsed.path.split('/')):
        if not segment or '=' in segment or ';' in segment:
            continue
        decoded = decode_iso8601(urllib.parse.unquote(segment))
        if not decoded or not decoded['has_time']:
            continue
        times.append(ObservedTime(
            value=decoded['timestamp_value'], raw=segment, role=role, layer=layer,
            source=source, timezone=decoded['timezone'],
            timezone_basis=decoded['timezone_basis'],
            timezone_confidence=decoded['timezone_confidence'],
            timezone_confidence_label=decoded['timezone_confidence_label'],
            confidence=decoded['timezone_confidence'],
            format=decoded['data_type'], parameter=None, position=position,
            observation_id=observation_id))

    # Fragment parameters are parsed the same way; a fragment is not a wrapper.
    fragment = parsed.fragment.split('?', 1)[-1] if '=' in parsed.fragment else ''
    if fragment:
        try:
            fragment_pairs = urllib.parse.parse_qsl(fragment, keep_blank_values=True)
        except ValueError:
            fragment_pairs = []
        for position, (key, value) in enumerate(fragment_pairs):
            decoded = decode_time_value(value, parameter=key)
            if not decoded:
                continue
            times.append(ObservedTime(
                value=decoded['timestamp_value'], raw=value, role=role, layer=layer,
                source=source, timezone=decoded['timezone'],
                timezone_basis=decoded['timezone_basis'],
                timezone_confidence=decoded['timezone_confidence'],
                timezone_confidence_label=decoded['timezone_confidence_label'],
                confidence=decoded['timezone_confidence'],
                format=decoded['data_type'], parameter=key, position=position,
                observation_id=observation_id))

    return times


def observe_url(
        url: str, *, source: str = 'input-1', observation_id: str | None = None,
        max_layers: int = 10, metadata: Mapping | None = None) -> LinkObservation:
    """Unwrap one URL offline and retain every layer as separate evidence.

    max_layers bounds a malicious self-referencing wrapper. The limit stops
    expansion; it never merges the layers already observed. A repeated value at
    layer three is still a third layer with its own source and time.
    """

    source = str(source)
    observation_id = observation_id or 'obs-1'
    original = str(url).strip()
    current = original
    layers: list[LinkLayer] = []
    errors: list[str] = []
    seen: set[str] = set()

    for depth in range(1, max_layers + 1):
        wrapper = _wrapper_target(current)
        layer_times = _times_from_url(
            current, role=ROLE_WRAPPER, layer=depth, source=source,
            observation_id=observation_id)
        if wrapper is None:
            target_times = _times_from_url(
                current, role=ROLE_TARGET, layer=0, source=source,
                observation_id=observation_id)
            layers.append(LinkLayer(
                layer=0, url=current, wrapper=None, parameter=None, source=source,
                times=target_times, target_url=current))
            break

        inner, wrapper_type, parameter = wrapper
        layers.append(LinkLayer(
            layer=depth, url=current, wrapper=wrapper_type,
            parameter=parameter, source=source, times=layer_times,
            target_url=inner))

        if inner == current:
            errors.append(f'Layer {depth} points to itself; expansion stopped.')
            current = inner
            break
        if inner in seen:
            errors.append(
                f'Layer {depth} repeats an earlier address; it is kept as a '
                f'separate layer, but expansion stopped to avoid a loop.')
            current = inner
            break
        seen.add(current)
        current = inner
    else:
        errors.append(
            f'Wrapper depth exceeded {max_layers}; the remaining address is '
            f'shown as-is.')
        target_times = _times_from_url(
            current, role=ROLE_TARGET, layer=0, source=source,
            observation_id=observation_id)
        layers.append(LinkLayer(
            layer=0, url=current, wrapper=None, parameter=None, source=source,
            times=target_times, target_url=current))

    target_url = current
    if not layers or layers[-1].wrapper is not None:
        # A loop/self-reference stops with a wrapper as the last layer. The
        # address it points at is still the best available snapshot; record it
        # without pretending the layer was expanded.
        layers.append(LinkLayer(
            layer=0, url=target_url, wrapper=None, parameter=None, source=source,
            times=_times_from_url(
                target_url, role=ROLE_TARGET, layer=0, source=source,
                observation_id=observation_id),
            target_url=target_url))

    times = [time for layer in layers for time in layer.times]
    return LinkObservation(
        observation_id=observation_id, source=source, input_url=original,
        target_url=target_url, layers=layers, times=times, errors=errors,
        metadata=dict(metadata or {}), offline=True)


def _coerce_source(item, index: int) -> LinkSource:
    default_source = f'copy-{index}'
    default_id = f'obs-{index}'
    if isinstance(item, LinkSource):
        return item
    if isinstance(item, str):
        return LinkSource(url=item, source=default_source, observation_id=default_id)
    if isinstance(item, Mapping):
        url = item.get('url') or item.get('address') or item.get('value') \
            or item.get('input_url')
        if not url:
            raise ValueError(f'Observation {index} has no URL')
        source = (item.get('source') or item.get('label') or item.get('origin')
                  or item.get('provenance') or default_source)
        observation_id = item.get('observation_id') or item.get('id') or default_id
        metadata = {key: value for key, value in item.items()
                    if key not in {'url', 'address', 'value', 'input_url',
                                   'source', 'label', 'origin', 'provenance',
                                   'observation_id', 'id'}}
        return LinkSource(url=str(url), source=str(source),
                          observation_id=str(observation_id), metadata=metadata)
    if isinstance(item, (tuple, list)) and len(item) == 2:
        first, second = item
        if isinstance(first, str) and first.lower().startswith(('http://', 'https://')):
            return LinkSource(url=str(first), source=str(second),
                              observation_id=default_id)
        return LinkSource(url=str(second), source=str(first),
                          observation_id=default_id)
    raise ValueError(f'Cannot interpret observation input: {item!r}')


def extract_observations(
        inputs: Iterable | str | Mapping | LinkSource, **kwargs) -> list[LinkObservation]:
    """Build one observation per input, preserving even identical snapshots."""

    if isinstance(inputs, (str, LinkSource, Mapping)):
        inputs = [inputs]
    elif isinstance(inputs, tuple) and len(inputs) == 2 \
            and isinstance(inputs[1], str) \
            and inputs[1].lower().startswith(('http://', 'https://')):
        # A single (source, URL) pair is one observation, not two inputs.
        inputs = [inputs]
    sources = [_coerce_source(item, index)
               for index, item in enumerate(inputs, start=1)]

    used_ids: set[str] = set()
    observations: list[LinkObservation] = []
    for index, source in enumerate(sources, start=1):
        observation_id = source.observation_id or f'obs-{index}'
        if observation_id in used_ids:
            suffix = 2
            while f'{observation_id}#{suffix}' in used_ids:
                suffix += 1
            observation_id = f'{observation_id}#{suffix}'
        used_ids.add(observation_id)
        observations.append(observe_url(
            source.url, source=source.source, observation_id=observation_id,
            metadata=source.metadata, **kwargs))
    return observations


class EvidenceComparison:
    """A side-by-side view that keeps every observation as its own row."""

    def __init__(self, observations: Sequence[LinkObservation]):
        self.observations = list(observations)

    @property
    def overlaps(self) -> dict[str, list[str]]:
        grouped: dict[str, dict] = {}
        for observation in self.observations:
            entry = grouped.setdefault(observation.snapshot_key, {
                'display': observation.snapshot, 'ids': []})
            entry['ids'].append(observation.observation_id)
        return {
            entry['display']: entry['ids']
            for entry in grouped.values() if len(entry['ids']) > 1}

    def rows(self) -> list[dict]:
        rows = []
        for observation in self.observations:
            rewrite = observation.wrapper_rewrite_time
            target_time = observation.target_time
            rows.append({
                'observation_id': observation.observation_id,
                'source': observation.source,
                'snapshot': observation.snapshot,
                'snapshot_key': observation.snapshot_key,
                'input_url': observation.input_url,
                'wrapper_depth': observation.wrapper_depth,
                'wrapper_rewrite_time': rewrite.value if rewrite else None,
                'wrapper_rewrite_time_raw': rewrite.raw if rewrite else None,
                'wrapper_rewrite_time_confidence': (
                    rewrite.timezone_confidence_label if rewrite else None),
                'wrapper_times': [time.to_dict()
                                  for time in observation.wrapper_times],
                'target_time': target_time.value if target_time else None,
                'target_time_raw': target_time.raw if target_time else None,
                'target_time_confidence': (
                    target_time.timezone_confidence_label if target_time else None),
                'target_times': [time.to_dict()
                                 for time in observation.target_times],
                'layers': [layer.to_dict() for layer in observation.layers],
                'click_time': None,
                'click_time_source': 'not-recorded',
                'click_time_timezone_confidence': CONFIDENCE_UNKNOWN,
                'click_time_status': observation.click_time_status,
                'click_time_label': observation.click_time_label,
                'timezone_confidence': observation.timezone_confidence,
                'timezone_confidence_label': observation.timezone_confidence_label,
            })
        return rows

    def to_dict(self) -> dict:
        return {
            'offline': True,
            'unmerged': True,
            'columns': [
                'observation', 'source', 'snapshot', 'wrapper_rewrite_time',
                'target_time', 'click_time', 'timezone_confidence'],
            'observations': [observation.to_dict()
                             for observation in self.observations],
            'rows': self.rows(),
            'overlaps': self.overlaps,
        }

    def to_json(self, **kwargs) -> str:
        return json.dumps(self.to_dict(), **kwargs)

    @staticmethod
    def _wrap_cell(value, width: int) -> list[str]:
        return textwrap.wrap(str(value), width=width, break_long_words=True,
                             break_on_hyphens=False) or ['']

    def render_side_by_side(self, max_url_width: int = 64) -> str:
        """Render the acceptance view: snapshot, rewrite time, click time.

        Repeated snapshots are intentionally shown once per observation. The
        overlap note names the observations rather than collapsing them.
        """

        columns = [
            ('Obs', 12),
            ('Source', 18),
            ('Original URL snapshot', max_url_width),
            ('Wrapper rewrite time', 28),
            ('Target-carried time', 28),
            ('Click time', 24),
            ('Timezone confidence', 32),
        ]
        rows = []
        for observation in self.observations:
            rewrite = observation.wrapper_rewrite_time
            target = observation.target_time
            rows.append([
                observation.observation_id,
                observation.source,
                observation.snapshot,
                (f'{rewrite.value} [wrapper layer {rewrite.layer}; '
                 f'{rewrite.timezone_confidence_label}]')
                if rewrite else '— (no wrapper in this copy)',
                (f'{target.value} [{target.timezone_confidence_label}]')
                if target else '— (none carried by target)',
                observation.click_time_label,
                observation.timezone_confidence_label,
            ])

        lines = []
        for snapshot, ids in self.overlaps.items():
            lines.append(
                f'Overlap: {len(ids)} observations resolve to the same original '
                f'URL; kept as separate testimony ({", ".join(ids)}).')
        if lines:
            lines.append('')

        rendered_rows = []
        for row in rows:
            cells = []
            height = 1
            for (_, width), value in zip(columns, row):
                wrapped = self._wrap_cell(value, width)
                cells.append(wrapped)
                height = max(height, len(wrapped))
            rendered_rows.append(
                [cell + [''] * (height - len(cell)) for cell in cells])

        def render_row(cells):
            return ' | '.join(
                value.ljust(width)
                for value, (_, width) in zip(cells, columns)).rstrip()

        header = render_row([name for name, _ in columns])
        lines.append(header)
        lines.append('-' * len(header))
        for cells in rendered_rows:
            for line_number in range(len(cells[0])):
                lines.append(render_row([cell[line_number] for cell in cells]))

        return '\n'.join(lines)

    # A few aliases make the comparison convenient from a REPL and from any
    # caller that reads more naturally with another name.
    render = render_side_by_side
    to_text = render_side_by_side


def compare_observations(inputs, **kwargs) -> EvidenceComparison:
    """Compare one or more evidence copies without deduplicating addresses."""

    if isinstance(inputs, EvidenceComparison):
        return inputs
    if not isinstance(inputs, (str, Mapping, LinkSource)):
        inputs = list(inputs)
    if isinstance(inputs, list) and all(
            isinstance(item, LinkObservation) for item in inputs):
        return EvidenceComparison(list(inputs))
    return EvidenceComparison(extract_observations(inputs, **kwargs))


def render_side_by_side(inputs, **kwargs) -> str:
    """Convenience wrapper for the acceptance view."""

    return compare_observations(inputs, **kwargs).render_side_by_side()


def provenance_json(inputs, *, indent=None, **kwargs) -> str:
    """Machine-readable comparison, including every unmerged observation."""

    comparison = compare_observations(inputs, **kwargs)
    if indent is None:
        return comparison.to_json()
    return comparison.to_json(indent=indent)


# Short, discoverable names for callers that are not thinking in terms of the
# graph classes. They are aliases, not separate implementations, so every path
# keeps the same observation identity and confidence rules.
Observation = LinkObservation
TimeObservation = ObservedTime
extract = extract_observations
compare = compare_observations
evidence_timeline = compare_observations
