# -*- coding: utf-8 -*-

from __future__ import absolute_import

# Python 2.7 workaround
try:
    import pathlib
except ImportError:
    pathlib = None

from .types import TYPES
from .utils import get_bytes, _NUM_SIGNATURE_BYTES

# Evidence statuses
CONFIRMED = 'confirmed'
LIMITED = 'limited'
NO_MATCH = 'no-match'

__all__ = ['Evidence', 'inspect', 'CONFIRMED', 'LIMITED', 'NO_MATCH']


class _Undecidable(Exception):
    """
    Raised when the observed bytes are not enough to
    let a matcher reach a decision.
    """


class _Maybe(object):
    """
    Placeholder for a value outside the observed range.
    Compares equal to anything, so matchers can only
    fail on bytes that were actually observed.
    """
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    def __lt__(self, other):
        return True

    def __le__(self, other):
        return True

    def __gt__(self, other):
        return True

    def __ge__(self, other):
        return True

    def __bool__(self):
        return True

    __nonzero__ = __bool__


_MAYBE = _Maybe()


def _coerce_bytes(value):
    return bytes(bytearray(value))


class _Partial(object):
    """
    Slice of a buffer that is only partially covered by the
    observed prefix. Comparisons succeed as long as the known
    region does not contradict the other operand.
    """
    def __init__(self, known, length):
        self._known = _coerce_bytes(known)
        self._length = length

    def __len__(self):
        return self._length

    def __eq__(self, other):
        try:
            other = _coerce_bytes(other)
        except Exception:
            return NotImplemented
        count = min(len(other), len(self._known))
        return other[:count] == self._known[:count]

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __contains__(self, sub):
        # The needle may live in the unobserved tail, unless it
        # simply does not fit in the requested slice.
        return len(sub) <= self._length

    def __bool__(self):
        return True

    __nonzero__ = __bool__

    def decode(self, *args, **kwargs):
        return _PartialStr(
            self._known.decode('utf-8', 'ignore'), self._length
        )


class _PartialStr(object):
    """
    String decoded from a partially observed slice. Only the
    known prefix is authoritative during comparisons.
    """
    def __init__(self, known, length):
        self._known = known
        self._length = length

    def __eq__(self, other):
        try:
            count = min(len(other), len(self._known))
            return other[:count] == self._known[:count]
        except TypeError:
            return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __bool__(self):
        return True

    __nonzero__ = __bool__


class _PrefixView(object):
    """
    Buffer-like view over an observed byte prefix.

    Reads inside the observed range return real data. Reads beyond
    it return wildcard placeholders that never contradict a
    matcher, so a matcher evaluated against this view fails only
    when the observed bytes themselves rule it out.
    """
    def __init__(self, buf, total=_NUM_SIGNATURE_BYTES):
        self._buf = buf
        self._observed = len(buf)
        self._total = max(total, self._observed)

    def __len__(self):
        return self._total

    def __getitem__(self, key):
        if isinstance(key, slice):
            start, stop, step = key.indices(self._total)
            if step != 1:
                raise _Undecidable('unsupported slice step')
            if stop <= self._observed:
                return _coerce_bytes(self._buf[start:stop])
            if start >= self._observed:
                return _Partial(b'', stop - start)
            return _Partial(self._buf[start:self._observed],
                            stop - start)
        if key < 0:
            key += self._total
        if 0 <= key < self._observed:
            return self._buf[key]
        if key >= self._total:
            raise IndexError(key)
        return _MAYBE

    def startswith(self, prefix, start=0, end=None):
        if end is None:
            end = self._total
        known = _coerce_bytes(self._buf[start:min(end, self._observed)])
        count = min(len(prefix), len(known))
        return _coerce_bytes(prefix)[:count] == known[:count]

    def find(self, sub, *args):
        index = _coerce_bytes(self._buf).find(sub, *args)
        if index > -1:
            return index
        # Not found in the observed range; it may still appear
        # in bytes that were never observed.
        if self._observed < self._total:
            return _MAYBE
        return -1

    def index(self, sub, *args):
        try:
            return _coerce_bytes(self._buf).index(sub, *args)
        except ValueError:
            if self._observed < self._total:
                raise _Undecidable(
                    'signature may continue beyond the observed range'
                )
            raise


def _safe_match(matcher, buf):
    try:
        return bool(matcher.match(buf))
    except Exception:
        return False


def _is_consistent(matcher, view):
    try:
        return bool(matcher.match(view))
    except _Undecidable:
        return True
    except Exception:
        # The matcher could not be evaluated against partial
        # data, so it cannot be ruled out either.
        return True


def _minimal_prefix(matcher, buf):
    # Signature checks are monotonic: once a matcher accepts a
    # prefix, it accepts any extension of that prefix.
    low, high = 1, len(buf)
    while low < high:
        mid = (low + high) // 2
        if _safe_match(matcher, buf[:mid]):
            high = mid
        else:
            low = mid + 1
    return low


def _describe_source(obj, observed):
    if isinstance(obj, bytearray):
        return 'bytearray prefix (in-memory, no file access)'
    if isinstance(obj, bytes):
        return 'bytes prefix (in-memory, no file access)'
    if isinstance(obj, memoryview):
        return 'memoryview prefix (in-memory, no file access)'
    if isinstance(obj, str):
        return "local file path '%s' (only the first %d bytes were read)" % (
            obj, observed)
    if pathlib is not None and isinstance(obj, pathlib.PurePath):
        return "local file path '%s' (only the first %d bytes were read)" % (
            str(obj), observed)
    if hasattr(obj, 'read'):
        return 'file-like object (only the first %d bytes were read)' % (
            observed)
    return 'unknown source'


class Evidence(object):
    """
    Type evidence collected from a locally observed byte prefix.

    The evidence records where the bytes came from, how much of
    the input was actually seen and which further checks could
    strengthen the conclusion, so consumers can tell a confirmed
    match apart from a limited, prefix-only one.
    """
    def __init__(self, source, observed, status, match=None,
                 candidates=(), verification_points=()):
        self._source = source
        self._observed = observed
        self._status = status
        self._match = match
        self._candidates = tuple(candidates)
        self._verification_points = tuple(verification_points)

    @property
    def source(self):
        return self._source

    @property
    def observed(self):
        return self._observed

    @property
    def observed_range(self):
        return (0, self._observed)

    @property
    def status(self):
        return self._status

    @property
    def match(self):
        return self._match

    @property
    def candidates(self):
        return self._candidates

    @property
    def verification_points(self):
        return self._verification_points

    def to_dict(self):
        def describe(kind):
            return {'mime': kind.mime, 'extension': kind.extension}

        return {
            'source': self._source,
            'observed': self._observed,
            'observed_range': list(self.observed_range),
            'status': self._status,
            'match': describe(self._match) if self._match else None,
            'candidates': [describe(kind) for kind in self._candidates],
            'verification_points': list(self._verification_points),
        }

    def __repr__(self):
        return '<Evidence status=%s observed=%d source=%s match=%s>' % (
            self._status, self._observed, self._source,
            self._match.mime if self._match else None)


def inspect(obj, matchers=TYPES):
    """
    Collects type evidence from the given input without ever
    reading the complete file: at most the first 8192 bytes are
    taken into account, exactly like filetype.guess().

    Args:
        obj: path to file, bytes, bytearray, memoryview or a
            readable file-like object. Prefixes of a file are
            valid inputs.
        matchers: type matchers to evaluate. Defaults to all
            supported types.

    Returns:
        An Evidence instance describing the source, the observed
        byte range, the conclusion status (confirmed, limited or
        no-match) and optional further verification points.

    Raises:
        TypeError: if obj is not a supported type.
    """
    buf = get_bytes(obj)
    observed = len(buf)
    source = _describe_source(obj, observed)
    view = _PrefixView(buf)

    matched = None
    candidates = []
    reported = set()
    for matcher in matchers:
        if matched is None and _safe_match(matcher, buf):
            matched = matcher
            reported.add((matcher.mime, matcher.extension))
        elif _is_consistent(matcher, view) and \
                (matcher.mime, matcher.extension) not in reported:
            reported.add((matcher.mime, matcher.extension))
            candidates.append(matcher)

    points = []
    if matched is not None:
        needed = _minimal_prefix(matched, buf)
        points.append(
            '%s signature is fully decided within the observed '
            'range [0, %d)' % (matched.mime, observed))
        if needed < observed:
            points.append(
                'matcher only required the first %d byte(s); bytes '
                '[%d, %d) were not needed' % (needed, needed, observed))
        points.append(
            'optional: acquire the complete file to validate the '
            'structure beyond the signature window')
        status = CONFIRMED
    elif candidates:
        status = LIMITED
    else:
        status = NO_MATCH

    for kind in candidates:
        points.append(
            'extend the observed prefix beyond byte %d to confirm '
            'or rule out %s (.%s)' % (observed, kind.mime, kind.extension))

    if not points:
        points.append(
            'observed prefix is inconsistent with every supported '
            'signature; no local conclusion is possible')

    return Evidence(source, observed, status, matched, candidates, points)
