'''
Offline projection contract checks for ijson's parse, items and kvitems APIs.

The security team only hands an allow-list of approved JSON paths to the
indexing service.  The development machine runs the pure-Python python
backend while production may run another already-installed backend (for
example yajl2_c).  This module turns that situation into an offline,
standard-library-only contract check:

* approved paths are parsed and compiled to the ijson prefix dialect
  (dot-separated segments, the literal item segment for array elements);
  paths outside the dialect's expressible scope are flagged;
* every projection is executed against every locally importable backend
  and compared with both the other backends and a small json-based oracle
  that encodes the documented prefix contract;
* number typing (int / Decimal / float) and early termination (break or
  close stops all further source reads) are probed and recorded as
  evidence;
* when the same approved path is exercised against two short fixtures
  whose array elements differ, an event-level alignment attributes each
  divergence to a concrete event class (e.g. number) and a concrete
  location (e.g. $.items[1].score).

The module doubles as a CLI: python -m ijson.projection_contract.
It never touches the network and only uses backends already installed.
'''

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from difflib import SequenceMatcher
from pathlib import Path

from ijson import __version__

BACKTICK = chr(96)


def code_span(text):
    return BACKTICK + str(text) + BACKTICK


# ---------------------------------------------------------------------------
# Approved-path grammar
# ---------------------------------------------------------------------------

ARRAY_ITEM_KIND = 'array_item'
KEY_KIND = 'key'
ARRAY_INDEX_KIND = 'array_index'
MEMBER_WILDCARD_KIND = 'member_wildcard'

_IDENT_RE = re.compile(r'^[A-Za-z_$][A-Za-z0-9_$]*$')


@dataclass(frozen=True)
class Segment:
    '''One path segment. name is a string for keys, an int for indices.'''

    kind: str
    name: object = None


@dataclass(frozen=True)
class ApprovedPath:
    '''An approved path together with its compiled ijson prefix.'''

    raw: str
    segments: tuple[Segment, ...]
    ijson_prefix: str
    canonical: str
    supported: bool
    reasons: tuple[str, ...] = ()

    def to_dict(self):
        return {
            'raw': self.raw,
            'canonical': self.canonical,
            'ijson_prefix': self.ijson_prefix,
            'supported': self.supported,
            'reasons': list(self.reasons),
            'segments': [
                {'kind': segment.kind, 'name': segment.name}
                for segment in self.segments
            ],
        }


def _render_canonical(segments):
    out = '$'
    for segment in segments:
        if segment.kind == ARRAY_ITEM_KIND:
            out += '[*]'
        elif segment.kind == ARRAY_INDEX_KIND:
            out += '[%d]' % segment.name
        elif segment.kind == MEMBER_WILDCARD_KIND:
            out += '.*'
        else:
            name = str(segment.name)
            if _IDENT_RE.fullmatch(name):
                out += '.' + name
            else:
                out += '[' + json.dumps(name, ensure_ascii=False) + ']'
    return out


def _compile_prefix(segments):
    parts = []
    for segment in segments:
        if segment.kind in (ARRAY_ITEM_KIND, ARRAY_INDEX_KIND):
            parts.append('item')
        elif segment.kind == KEY_KIND:
            parts.append(str(segment.name))
        else:
            parts.append('*')
    return '.'.join(parts)


def _build_path(raw, segments, reasons):
    reasons = tuple(reasons)
    supported = not reasons and all(
        segment.kind in (KEY_KIND, ARRAY_ITEM_KIND) for segment in segments
    )
    return ApprovedPath(
        raw=raw,
        segments=tuple(segments),
        ijson_prefix=_compile_prefix(segments),
        canonical=_render_canonical(segments),
        supported=supported,
        reasons=reasons,
    )


def parse_approved_path(raw):
    '''Parse an approved path into an ApprovedPath.

    Two input dialects are accepted:

    * the native ijson prefix dialect (dot-separated, a literal item
      segment marks array elements), e.g. docs.item.meta.key;
    * a small JSONPath-like dialect, e.g. $.items[*].score or
      $['a.b'].  [*] compiles to the ijson item segment.

    Numeric indices ($.items[0]) and object-member wildcards
    ($.store.*) are flagged as outside the exact-prefix support of
    items/kvitems: ijson collapses every array element to the same item
    prefix and only performs exact prefix matching.
    '''
    if not isinstance(raw, str):
        raise TypeError('approved path must be a string, got %r' % type(raw))
    text = raw.strip()
    if text == '' or text == '$':
        return _build_path(raw if raw == '' else '$', (), ())

    # Native ijson prefixes have no '$' marker and no bracket segments.
    if not text.startswith('$') and '[' not in text:
        segments = []
        reasons = []
        for part in text.split('.'):
            if part == '':
                reasons.append('empty segment in prefix %r' % raw)
            elif part in ('item', '*'):
                segments.append(Segment(ARRAY_ITEM_KIND))
            else:
                segments.append(Segment(KEY_KIND, part))
        return _build_path(raw, segments, reasons)

    segments = []
    reasons = []
    pos = 1 if text.startswith('$') else 0
    length = len(text)
    while pos < length:
        char = text[pos]
        if char.isspace():
            pos += 1
        elif char == '.':
            pos += 1
            if pos < length and text[pos] == '*':
                segments.append(Segment(MEMBER_WILDCARD_KIND))
                reasons.append(
                    'object-member wildcard .* has no exact ijson prefix '
                    'equivalent; use a concrete member name or parse events '
                    'and filter manually'
                )
                pos += 1
                continue
            start = pos
            while pos < length and text[pos] not in '.[':
                pos += 1
            name = text[start:pos].strip()
            if not name:
                reasons.append('empty member name in path %r' % raw)
            elif name == '*':
                segments.append(Segment(MEMBER_WILDCARD_KIND))
                reasons.append('wildcard member name is not an exact prefix')
            else:
                segments.append(Segment(KEY_KIND, name))
        elif char == '[':
            end = text.find(']', pos + 1)
            if end == -1:
                reasons.append('unterminated bracket segment in path %r' % raw)
                break
            inner = text[pos + 1:end].strip()
            if inner == '*':
                segments.append(Segment(ARRAY_ITEM_KIND))
            elif re.fullmatch(r'-?[0-9]+', inner):
                segments.append(Segment(ARRAY_INDEX_KIND, int(inner)))
                reasons.append(
                    'numeric array index %s is collapsed to the single '
                    'item prefix by ijson; approve [*] for projection '
                    'and use the contract diff location for per-index '
                    'attribution' % inner
                )
            elif len(inner) >= 2 and inner[0] in ('"', "'") and inner[-1] == inner[0]:
                try:
                    name = ast.literal_eval(inner)
                except (ValueError, SyntaxError):
                    reasons.append('invalid quoted bracket segment %r' % inner)
                else:
                    segments.append(Segment(KEY_KIND, str(name)))
            else:
                reasons.append('unsupported bracket segment %r in path %r' % (inner, raw))
            pos = end + 1
        else:
            start = pos
            while pos < length and text[pos] not in '.[':
                pos += 1
            name = text[start:pos].strip()
            if name == '*':
                segments.append(Segment(ARRAY_ITEM_KIND))
            elif name:
                segments.append(Segment(KEY_KIND, name))
    return _build_path(raw, segments, reasons)


# ---------------------------------------------------------------------------
# Value canonicalization and the stdlib oracle
# ---------------------------------------------------------------------------

def encode_document(document):
    '''Encode a fixture document (JSON value, str or bytes) to UTF-8 bytes.'''
    if isinstance(document, bytes):
        return document
    if isinstance(document, str):
        return document.encode('utf-8')
    return json.dumps(document, ensure_ascii=False).encode('utf-8')


def load_json_document(document):
    '''Parse a fixture with Decimal for non-integer numbers, like ijson.'''
    if isinstance(document, bytes):
        text = document.decode('utf-8')
    elif isinstance(document, str):
        text = document
    else:
        text = json.dumps(document, ensure_ascii=False)
    return json.loads(text, parse_float=Decimal)


def canonical(value):
    '''A JSON/Decimal-aware canonical form used for cross-run comparisons.'''
    if value is None:
        return ('null',)
    if isinstance(value, bool):
        return ('bool', value)
    if isinstance(value, int):
        return ('int', value)
    if isinstance(value, Decimal):
        return ('decimal', format(value, 'f'))
    if isinstance(value, float):
        return ('float', repr(value))
    if isinstance(value, str):
        return ('str', value)
    if isinstance(value, dict):
        return ('dict', tuple(
            sorted((canonical(key), canonical(subvalue))
                   for key, subvalue in value.items())
        ))
    if isinstance(value, (list, tuple)):
        return ('list', tuple(canonical(item) for item in value))
    return ('other', type(value).__name__, repr(value))


def json_safe(value):
    '''Convert canonical/ijson values into JSON-serializable data.'''
    if isinstance(value, Decimal):
        return {'__decimal__': str(value)}
    if isinstance(value, dict):
        return {str(key): json_safe(subvalue) for key, subvalue in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


def fingerprint(value):
    payload = json.dumps(json_safe(canonical(value)), sort_keys=True,
                         ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]


def describe_value(value):
    return {'type': type(value).__name__, 'repr': repr(value)}


def oracle_parse_events(document):
    '''Golden parse event stream derived from a short JSON document.

    The prefix rules mirror ijson.common.parse_basecoro exactly: root
    prefix is empty string, object members append their key and array
    elements append the literal item segment.
    '''
    root = load_json_document(document)
    events = []

    def prefix(parts):
        return '.'.join(parts)

    def walk(value, parts):
        if isinstance(value, dict):
            events.append((prefix(parts), 'start_map', None))
            for key, subvalue in value.items():
                events.append((prefix(parts), 'map_key', key))
                walk(subvalue, parts + [key])
            events.append((prefix(parts), 'end_map', None))
        elif isinstance(value, list):
            events.append((prefix(parts), 'start_array', None))
            for element in value:
                walk(element, parts + ['item'])
            events.append((prefix(parts), 'end_array', None))
        elif value is None:
            events.append((prefix(parts), 'null', None))
        elif isinstance(value, bool):
            events.append((prefix(parts), 'boolean', value))
        elif isinstance(value, (int, Decimal)):
            events.append((prefix(parts), 'number', value))
        elif isinstance(value, float):
            events.append((prefix(parts), 'number', Decimal(repr(value))))
        else:
            events.append((prefix(parts), 'string', value))

    walk(root, [])
    return events


def navigate(document, path):
    '''Return the nodes selected by an approved path (document order).'''
    nodes = [load_json_document(document)]
    for segment in path.segments:
        if segment.kind == KEY_KIND:
            following = []
            for node in nodes:
                if isinstance(node, dict) and segment.name in node:
                    following.append(node[segment.name])
            nodes = following
        elif segment.kind == ARRAY_ITEM_KIND:
            following = []
            for node in nodes:
                if isinstance(node, list):
                    following.extend(node)
            nodes = following
        else:
            raise ValueError('path segment %r is not navigable by the oracle'
                             % (segment,))
    return nodes


def oracle_items(document, path):
    return navigate(document, path)


def oracle_kvitems(document, path):
    pairs = []
    for node in navigate(document, path):
        if isinstance(node, dict):
            pairs.extend(node.items())
    return pairs


def compare_event_streams(actual, expected):
    '''Compare two (prefix, event, value) streams semantically.'''
    if len(actual) != len(expected):
        return False, {
            'reason': 'length_mismatch',
            'actual_length': len(actual),
            'expected_length': len(expected),
            'first_divergence_index': min(len(actual), len(expected)),
        }
    for event_index, (actual_event, expected_event) in enumerate(zip(actual, expected)):
        if canonical(actual_event) != canonical(expected_event):
            def describe_triple(event_tuple):
                return [
                    part if part_index != 2 else describe_value(part)
                    for part_index, part in enumerate(event_tuple)
                ]
            return False, {
                'reason': 'event_mismatch',
                'index': event_index,
                'actual': describe_triple(actual_event),
                'expected': describe_triple(expected_event),
            }
    return True, None


# ---------------------------------------------------------------------------
# Backend execution
# ---------------------------------------------------------------------------

def discover_backends(names=None):
    """Return requested backends, or all locally importable backends.

    Auto-discovery (names=None) skips backends whose optional native
    dependencies are missing, matching tests/conftest.py.  Explicit
    names are imported strictly so CLI typos surface as errors.
    """
    import ijson

    explicit = names is not None
    candidates = list(names) if explicit else list(ijson.ALL_BACKENDS)
    backends = []
    for name in candidates:
        try:
            backends.append(ijson.get_backend(name))
        except ImportError:
            if explicit:
                raise
    if not backends:
        raise ImportError('no ijson backend available')
    return backends


def run_projection(backend, api, document, prefix=None, use_float=False):
    '''Run one of parse/items/kvitems on encoded bytes.'''
    data = encode_document(document)
    config = {'use_float': True} if use_float else {}
    routine = getattr(backend, api)
    if api == 'parse':
        return list(routine(data, **config))
    return list(routine(data, prefix, **config))


# ---------------------------------------------------------------------------
# Event annotation and array-change attribution
# ---------------------------------------------------------------------------

def render_location(location):
    '''Render a concrete location tuple (keys and integer indices).'''
    rendered = '$'
    for segment in location:
        if isinstance(segment, int):
            rendered += '[%d]' % segment
        elif _IDENT_RE.fullmatch(str(segment)):
            rendered += '.' + str(segment)
        else:
            rendered += '[' + json.dumps(str(segment), ensure_ascii=False) + ']'
    return rendered


def annotate_parse_events(triples):
    '''Annotate (prefix, event, value) triples with concrete locations.

    The ijson prefix collapses every array element to item; this replay
    keeps an explicit per-array counter so diff reports can name the exact
    array element (e.g. $.items[1].score).
    '''
    annotated = []
    frames = []
    for ordinal, (prefix, event, value) in enumerate(triples):
        location = ()
        if event == 'map_key':
            location = frames[-1]['base']
            frames[-1]['pending_key'] = value
        elif event in ('start_map', 'start_array'):
            if frames:
                parent = frames[-1]
                if parent['kind'] == 'map':
                    segment = parent['pending_key']
                    parent['pending_key'] = None
                else:
                    segment = parent['index']
                    parent['index'] += 1
                base = parent['base'] + (segment,)
            else:
                base = ()
            location = base
            frames.append({
                'kind': 'map' if event == 'start_map' else 'array',
                'base': base,
                'index': 0,
                'pending_key': None,
            })
        elif event in ('end_map', 'end_array'):
            frame = frames.pop()
            location = frame['base']
        else:
            if frames:
                parent = frames[-1]
                if parent['kind'] == 'map':
                    segment = parent['pending_key']
                    parent['pending_key'] = None
                else:
                    segment = parent['index']
                    parent['index'] += 1
                location = parent['base'] + (segment,)
        array_index = next((part for part in location if isinstance(part, int)), None)
        annotated.append({
            'ordinal': ordinal,
            'prefix': prefix,
            'event': event,
            'value': value,
            'location': tuple(location),
            'location_path': render_location(location),
            'array_index': array_index,
        })
    return annotated


def _in_scope(prefix, compiled_prefix):
    if compiled_prefix == '':
        return True
    return prefix == compiled_prefix or prefix.startswith(compiled_prefix + '.')


def _attribution_message(code, raw_path, location_path, event_class,
                          other_event_class, baseline_desc, variant_desc,
                          array_index):
    index_hint = '（数组下标 %s）' % array_index if array_index is not None else ''
    if code == 'value_changed':
        return (
            '同一路径 %s 在位置 %s%s 的 %s 事件值发生变化：%s → %s；'
            '差异归因于 %s 事件。' % (
                raw_path, location_path, index_hint, event_class,
                baseline_desc, variant_desc, event_class)
        )
    if code == 'event_class_changed':
        return (
            '同一路径 %s 在位置 %s%s 的事件类不一致：基线为 %s 事件，'
            '变体为 %s 事件；差异来自 %s 与 %s 两类事件的替换。' % (
                raw_path, location_path, index_hint, event_class,
                other_event_class, event_class, other_event_class)
        )
    if code == 'event_added':
        return (
            '变体在同一路径 %s 的位置 %s%s 新增 %s 事件；差异来自新增的 '
            '%s 事件。' % (raw_path, location_path, index_hint, event_class,
                               event_class)
        )
    return (
        '基线在同一路径 %s 的位置 %s%s 存在 %s 事件，变体中该事件消失；'
        '差异来自被移除的 %s 事件。' % (
            raw_path, location_path, index_hint, event_class, event_class)
    )


def _difference(code, raw_path, baseline_event, variant_event):
    primary = baseline_event or variant_event
    baseline_desc = describe_value(baseline_event['value']) if baseline_event else None
    variant_desc = describe_value(variant_event['value']) if variant_event else None
    event_class = baseline_event['event'] if baseline_event else variant_event['event']
    # The "other" class is only meaningful for paired events; for pure
    # additions/removals there is no counterpart event class.
    other_class = (
        variant_event['event']
        if baseline_event is not None and variant_event is not None
        else None
    )
    message = _attribution_message(
        code, raw_path, primary['location_path'], event_class, other_class,
        baseline_desc['repr'] if baseline_desc else None,
        variant_desc['repr'] if variant_desc else None,
        primary['array_index'],
    )
    return {
        'code': code,
        'path': raw_path,
        'event_class': event_class,
        'variant_event_class': other_class,
        'prefix': primary['prefix'],
        'location': list(primary['location']),
        'location_path': primary['location_path'],
        'array_index': primary['array_index'],
        'baseline': baseline_desc,
        'variant': variant_desc,
        'message': message,
    }


def diff_documents(backend, path, baseline, variant):
    '''Align two fixtures at the same approved path and attribute differences.

    The comparison works on parse event streams restricted to the approved
    prefix subtree.  A difflib sequence alignment keeps array
    insertions/deletions from cascading; every reported difference names
    the event class (number, map_key, start_map ...) and the concrete
    location, including the array element index.
    '''
    approved = parse_approved_path(path) if isinstance(path, str) else path
    if not approved.supported:
        raise ValueError('cannot diff unsupported path %r: %s'
                         % (approved.raw, '; '.join(approved.reasons)))
    prefix = approved.ijson_prefix

    def annotated(document):
        triples = run_projection(backend, 'parse', document)
        events = annotate_parse_events(triples)
        return [event for event in events if _in_scope(event['prefix'], prefix)]

    baseline_events = annotated(baseline)
    variant_events = annotated(variant)
    baseline_signatures = [(event['prefix'], event['event'])
                           for event in baseline_events]
    variant_signatures = [(event['prefix'], event['event'])
                          for event in variant_events]
    matcher = SequenceMatcher(a=baseline_signatures, b=variant_signatures,
                             autojunk=False)
    differences = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == 'equal':
            for offset in range(i2 - i1):
                old = baseline_events[i1 + offset]
                new = variant_events[j1 + offset]
                if canonical(old['value']) != canonical(new['value']):
                    differences.append(_difference(
                        'value_changed', approved.raw, old, new))
        elif tag == 'replace':
            paired = min(i2 - i1, j2 - j1)
            for offset in range(paired):
                old = baseline_events[i1 + offset]
                new = variant_events[j1 + offset]
                if old['event'] == new['event'] and old['prefix'] == new['prefix']:
                    if canonical(old['value']) != canonical(new['value']):
                        differences.append(_difference(
                            'value_changed', approved.raw, old, new))
                else:
                    differences.append(_difference(
                        'event_class_changed', approved.raw, old, new))
            for event in baseline_events[i1 + paired:i2]:
                differences.append(_difference('event_removed', approved.raw,
                                                event, None))
            for event in variant_events[j1 + paired:j2]:
                differences.append(_difference('event_added', approved.raw,
                                                None, event))
        elif tag == 'delete':
            for event in baseline_events[i1:i2]:
                differences.append(_difference('event_removed', approved.raw,
                                                event, None))
        else:
            for event in variant_events[j1:j2]:
                differences.append(_difference('event_added', approved.raw,
                                                None, event))

    event_class_counts = Counter(diff['event_class'] for diff in differences)
    code_counts = Counter(diff['code'] for diff in differences)
    return {
        'path': approved.raw,
        'canonical_path': approved.canonical,
        'ijson_prefix': prefix,
        'backend': getattr(backend, 'backend_name', getattr(backend, '__name__', '?')),
        'baseline_event_count': len(baseline_events),
        'variant_event_count': len(variant_events),
        'difference_count': len(differences),
        'event_class_counts': dict(sorted(event_class_counts.items())),
        'code_counts': dict(sorted(code_counts.items())),
        'differences': differences,
    }


# ---------------------------------------------------------------------------
# Evidence probes: number types and early stopping
# ---------------------------------------------------------------------------

DEFAULT_NUMBER_LEXEMES = (
    '0', '-7', '42', '10000000000', '0.5', '1.0e+2', '1E-3',
)

INTEGER_LEXEME_RE = re.compile(r'^-?[0-9]+$')


def probe_number_value(backend, lexeme, use_float=False):
    '''Return the actual Python value produced for one number lexeme.'''
    document = b'{"n":' + lexeme.encode('ascii') + b'}'
    triples = run_projection(backend, 'parse', document,
                              use_float=use_float)
    for _prefix, event, value in triples:
        if event == 'number':
            return value
    raise AssertionError('no number event for lexeme %r' % lexeme)


def collect_number_evidence(backends, lexemes=DEFAULT_NUMBER_LEXEMES):
    runs = []
    default_contract_ok = True
    for backend in backends:
        backend_name = getattr(backend, 'backend_name', backend.__name__)
        for use_float in (False, True):
            rows = []
            for lexeme in lexemes:
                value = probe_number_value(backend, lexeme, use_float)
                is_integer_lexeme = bool(INTEGER_LEXEME_RE.fullmatch(lexeme))
                if not use_float:
                    expected_type = int if is_integer_lexeme else Decimal
                    contract_ok = type(value) is expected_type
                    default_contract_ok = default_contract_ok and contract_ok
                else:
                    contract_ok = None
                rows.append({
                    'lexeme': lexeme,
                    'type': type(value).__name__,
                    'repr': repr(value),
                    'expected_default_type': 'int' if is_integer_lexeme
                                             else 'Decimal',
                    'default_contract_ok': contract_ok if not use_float else None,
                })
            runs.append({
                'backend': backend_name,
                'use_float': use_float,
                'rows': rows,
            })
    return {
        'rule': (
            'With use_float=False (the default), integer lexemes map to '
            'int and lexemes containing . / e / E map to '
            'decimal.Decimal(raw lexeme), matching '
            'ijson.common.integer_or_decimal; use_float=True changes the '
            'mapping and is outside the cross-backend guarantee.'
        ),
        'runs': runs,
        'default_contract_ok': default_contract_ok,
    }


class CountingReader:
    '''File-like reader returning fixed-size chunks and counting reads.'''

    def __init__(self, data, chunk_size=7):
        self._data = bytes(data)
        self._pos = 0
        self._chunk_size = chunk_size
        self.read_count = 0

    def read(self, size=-1):
        self.read_count += 1
        if size == 0:
            return b''
        if size is None or size < 0:
            chunk_size = self._chunk_size
        else:
            chunk_size = min(self._chunk_size, size)
        chunk = self._data[self._pos:self._pos + chunk_size]
        self._pos += len(chunk)
        return chunk

    @property
    def remaining_bytes(self):
        return len(self._data) - self._pos


EARLY_STOP_DOC = json.dumps({
    'events': [
        {'seq': index, 'kind': 'open' if index % 2 else 'close'}
        for index in range(1, 7)
    ],
}, separators=(',', ':')).encode('utf-8')

EARLY_STOP_TARGETS = (
    ('parse', None, 4),
    ('items', 'events.item', 2),
    ('kvitems', 'events.item', 2),
)


def early_stop_probe(backend, api, prefix, stop_after,
                     document=EARLY_STOP_DOC, chunk_size=7):
    '''Consume stop_after results then close; count subsequent reads.'''
    reader = CountingReader(document, chunk_size=chunk_size)
    routine = getattr(backend, api)
    if api == 'parse':
        generator = routine(reader)
    else:
        generator = routine(reader, prefix)
    emitted = 0
    for _ in range(stop_after):
        next(generator)
        emitted += 1
    reads_at_stop = reader.read_count
    generator.close()
    reads_after_close = reader.read_count
    return {
        'api': api,
        'prefix': prefix,
        'stop_after': stop_after,
        'emitted': emitted,
        'read_calls_at_stop': reads_at_stop,
        'read_calls_during_close': reads_after_close - reads_at_stop,
        'read_calls_after_stop': reads_after_close,
        'bytes_remaining_at_close': reader.remaining_bytes,
        'ok': reads_after_close == reads_at_stop and emitted == stop_after,
    }


def collect_early_stop_evidence(backends):
    rows = []
    all_ok = True
    for backend in backends:
        backend_name = getattr(backend, 'backend_name', backend.__name__)
        for api, prefix, stop_after in EARLY_STOP_TARGETS:
            row = early_stop_probe(backend, api, prefix, stop_after)
            row['backend'] = backend_name
            rows.append(row)
            all_ok = all_ok and row['ok']
    return {
        'rule': (
            'ijson generators are pull-driven: breaking or calling close() '
            'tears down the coroutine pipeline without pulling more source '
            'chunks, so the counting reader must show zero read calls '
            'during/after close.'
        ),
        'rows': rows,
        'ok': all_ok,
    }


# ---------------------------------------------------------------------------
# Contract matrix (the human-readable guarantee map)
# ---------------------------------------------------------------------------

CONTRACT_MATRIX = (
    {
        'api': 'parse',
        'semantic': 'event tuple shape',
        'summary_zh': '三元组 (prefix, event, value) 与 8 类事件名',
        'status': 'guaranteed',
        'guarantee_zh': '所有后端输出相同的事件元组形状与事件词汇；prefix 由共享的 common.parse_basecoro 计算，yajl2_c 为 C 等价重写。',
        'basis': 'src/ijson/common.py:parse_basecoro; src/ijson/backends/ext/_yajl2/parse_basecoro.c; 后端经 common.enrich_backend 装配',
        'evidence': 'tests/test_parse.py::test_parse; tests/test_projection_contract.py::test_contract_check_report_passes',
    },
    {
        'api': 'parse',
        'semantic': 'prefix dialect and document order',
        'summary_zh': '点分前缀、数组元素固定为 item、根前缀为空串、事件按文档顺序',
        'status': 'guaranteed',
        'guarantee_zh': '前缀规则是投影契约本身；oracle_parse_events 用独立 json 遍历复现同一规则并在检查中逐事件比对。',
        'basis': 'README.rst prefix section; src/ijson/common.py:parse_basecoro',
        'evidence': 'tests/test_projection_contract.py::test_oracle_parse_events_matches_golden; tests/test_base.py:JSON_PARSE_EVENTS',
    },
    {
        'api': 'items',
        'semantic': 'exact-prefix selection and object construction',
        'summary_zh': '按前缀选中节点并增量构建完整 dict/list/标量',
        'status': 'guaranteed',
        'guarantee_zh': 'python/yajl2/yajl2_cffi/yajl 直接共用 common.items_basecoro 与 ObjectBuilder；yajl2_c 使用 C 版 items_basecoro，语义相同并由上游参数化测试覆盖。',
        'basis': 'src/ijson/common.py:items_basecoro,ObjectBuilder; src/ijson/backends/ext/_yajl2/items_basecoro.c',
        'evidence': 'tests/test_items.py::test_items; tests/test_projection_contract.py::test_contract_check_report_passes',
    },
    {
        'api': 'kvitems',
        'semantic': 'member (key, value) pairs',
        'summary_zh': '前缀指向对象（含 item 通配的多个对象）时按文档顺序产出成员对',
        'status': 'guaranteed',
        'guarantee_zh': '四个非 C 后端共用 common.kvitems_basecoro；yajl2_c 为 C 等价实现；oracle_kvitems 以 stdlib json 导航独立核对。',
        'basis': 'src/ijson/common.py:kvitems_basecoro; src/ijson/backends/ext/_yajl2/kvitems_basecoro.c',
        'evidence': 'tests/test_kvitems.py::test_kvitems; tests/test_projection_contract.py::test_contract_check_report_passes',
    },
    {
        'api': 'parse/items/kvitems',
        'semantic': 'number types under default use_float=False',
        'summary_zh': '整数词法 → int；含 . / e / E 的词法 → decimal.Decimal(原始词法)',
        'status': 'guaranteed-with-evidence',
        'guarantee_zh': '纯 Python 走 common.integer_or_decimal；ctypes yajl 回调显式调用同一函数；yajl2_c 的 number 回调按相同规则（含点/e 即 Decimal，否则 PyLong_FromString）实现。检查器对每个本地后端执行数字探针并写入报告。',
        'basis': 'src/ijson/common.py:integer_or_decimal; src/ijson/backends/_yajl2_ctypes_common.py:29; src/ijson/backends/ext/_yajl2/basic_parse_basecoro.c:70',
        'evidence': 'tests/test_projection_contract.py::test_number_types_default_contract; report.number_evidence',
    },
    {
        'api': 'parse/items/kvitems',
        'semantic': 'number types with use_float=True',
        'summary_zh': '可选浮点模式：python 整数仍为任意精度 int、小数为 float；yajl 系走 C long long/double（int64/float64，可能溢出）',
        'status': 'conditional',
        'guarantee_zh': '该选项改变数字表示且跨后端不完全一致（capabilities.int64 因后端而异）；投影契约只承诺默认配置，use_float 探针仅记录本地观测值，生产后端应运行同一检查。',
        'basis': 'README.rst options section; src/ijson/backends/ext/_yajl2/basic_parse_basecoro.c:210; src/ijson/common.py:integer_or_float',
        'evidence': 'tests/test_projection_contract.py::test_number_types_use_float_observation; report.number_evidence',
    },
    {
        'api': 'parse/items/kvitems',
        'semantic': 'early termination / lazy pull',
        'summary_zh': '消费方 break 或 close 后立即停止管线，不再读取源块，已产出结果不变',
        'status': 'guaranteed-with-evidence',
        'guarantee_zh': '所有同步生成器都是拉取式：coros2gen 捕获 GeneratorExit 并关闭协程链，file_source 不再调用 read；计数读取器探针证明 close 期间零额外 read。',
        'basis': 'src/ijson/utils.py:coros2gen; src/ijson/common.py:file_source',
        'evidence': 'tests/test_projection_contract.py::test_early_stop_does_not_read_beyond_close; report.early_stop_evidence',
    },
    {
        'api': 'path grammar',
        'semantic': 'approved-path expressibility',
        'summary_zh': '支持 $、点分键、[*]→item、引号括号键；数字下标与对象成员通配不在前缀方言内',
        'status': 'guaranteed-with-check',
        'guarantee_zh': '检查器先编译批准路径；越界路径标记 unsupported 并不进入投影一致性结论，数组具体下标由差异标注器在报告中给出。',
        'basis': 'README.rst prefix section; src/ijson/common.py:parse_basecoro',
        'evidence': 'tests/test_projection_contract.py::test_approved_path_grammar_and_scope',
    },
    {
        'api': 'all',
        'semantic': 'malformed input and non-standard JSON',
        'summary_zh': '注释、多顶层值、前导零、截断 token 等错误类型/消息不在契约内',
        'status': 'out-of-scope',
        'guarantee_zh': '后端能力矩阵（BackendCapabilities）不同，异常类型与消息可能不同；契约检查只使用合法短夹具，生产环境如需这些特性应按 capabilities 单独核对。',
        'basis': 'src/ijson/common.py:BackendCapabilities; src/ijson/backends/python.py:basic_parse_basecoro; README.rst capabilities section',
        'evidence': 'tests/test_generators.py（非法/截断夹具）; tests/conftest.py 后端参数化',
    },
)


# ---------------------------------------------------------------------------
# Default offline scenario (used by the CLI with no arguments)
# ---------------------------------------------------------------------------

DEFAULT_PATHS = [
    '$',
    '$.service',
    '$.items[*].id',
    '$.items[*].score',
    '$.events[*].seq',
    '$.events[*].kind',
]

DEFAULT_DOCUMENT = {
    'service': 'search-index',
    'items': [
        {'id': 1, 'score': 10},
        {'id': 2, 'score': 20},
        {'id': 3, 'score': 30},
    ],
    'events': [
        {'seq': 1, 'kind': 'open'},
        {'seq': 2, 'kind': 'close'},
    ],
}

DEFAULT_CASES = [
    {
        'id': 'default_snapshot',
        'path': '$',
        'paths': DEFAULT_PATHS,
        'document': DEFAULT_DOCUMENT,
    },
    {
        'id': 'default_array_value_change',
        'path': '$.items[*].score',
        'baseline': {'items': [{'id': 1, 'score': 10}, {'id': 2, 'score': 20}]},
        'variant': {'items': [{'id': 1, 'score': 10}, {'id': 2, 'score': 21}]},
    },
    {
        'id': 'default_array_type_change',
        'path': '$.items[*].score',
        'baseline': {'items': [{'id': 1, 'score': 10}, {'id': 2, 'score': 20}]},
        'variant': {'items': [{'id': 1, 'score': 10}, {'id': 2, 'score': 'twenty'}]},
    },
]


# ---------------------------------------------------------------------------
# Report assembly and rendering
# ---------------------------------------------------------------------------

def load_paths_file(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if isinstance(data, list):
        return data
    return list(data['paths'])


def load_cases_file(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if isinstance(data, list):
        return data
    return list(data['cases'])


def run_contract_check(paths=None, cases=None, backends=None):
    '''Run the full offline contract check and return a JSON-safe report.'''
    if paths is None:
        paths = list(DEFAULT_PATHS)
    if cases is None:
        cases = [dict(case) for case in DEFAULT_CASES]
    if backends is None:
        backends = discover_backends()

    all_available = discover_backends()
    checked_names = [getattr(backend, 'backend_name', backend.__name__)
                     for backend in backends]
    available_names = [getattr(backend, 'backend_name', backend.__name__)
                      for backend in all_available]

    path_strings = [
        raw.raw if isinstance(raw, ApprovedPath) else raw for raw in paths
    ]
    path_records = [parse_approved_path(raw).to_dict() for raw in path_strings]
    compiled_by_raw = {
        record['raw']: record['ijson_prefix'] for record in path_records
    }
    approved_raw = set(path_strings)
    approved_prefixes = {
        record['ijson_prefix'] for record in path_records if record['supported']
    }
    used_path_strings = []
    for case in cases:
        for used in (case.get('paths') or [case.get('path', '$')]):
            if used not in used_path_strings:
                used_path_strings.append(used)
    allowlist_checks = []
    for used in used_path_strings:
        used_path = parse_approved_path(used)
        allowed = used in approved_raw or (
            used_path.supported
            and used_path.ijson_prefix in approved_prefixes
        )
        allowlist_checks.append({
            'path': used,
            'canonical': used_path.canonical,
            'ijson_prefix': used_path.ijson_prefix,
            'supported': used_path.supported,
            'allowed': allowed,
        })
    allowlist_ok = all(entry['allowed'] for entry in allowlist_checks)

    checks = []
    diff_reports = []
    diff_errors = []

    def add_check(case_id, side, api, path_raw, backend_name, outcome,
                  oracle_match=None, fingerprint_value=None, error=None):
        checks.append({
            'case_id': case_id,
            'side': side,
            'api': api,
            'path': path_raw,
            'ijson_prefix': compiled_by_raw.get(path_raw),
            'backend': backend_name,
            'oracle_match': oracle_match,
            'fingerprint': fingerprint_value,
            'error': error,
            'outcome': outcome,
        })

    for case_index, case in enumerate(cases):
        case_id = case.get('id', 'case-%d' % (case_index + 1))
        primary_path = case.get('path', '$')
        case_paths = case.get('paths') or [primary_path]
        allowlist_match = any(
            entry['path'] == primary_path and entry['allowed']
            for entry in allowlist_checks
        )

        if 'document' in case:
            sides = [('document', case['document'])]
        else:
            sides = [('baseline', case['baseline']), ('variant', case['variant'])]

        for side_name, document in sides:
            for backend in backends:
                backend_name = getattr(backend, 'backend_name', backend.__name__)
                try:
                    actual_parse = run_projection(backend, 'parse', document)
                    expected_parse = oracle_parse_events(document)
                    parse_ok, mismatch = compare_event_streams(
                        actual_parse, expected_parse)
                    add_check(case_id, side_name, 'parse', '$', backend_name,
                              'ok' if parse_ok else 'mismatch',
                              oracle_match=parse_ok,
                              fingerprint_value=fingerprint(actual_parse),
                              error=None if parse_ok else json_safe(mismatch))
                except Exception as exc:
                    add_check(case_id, side_name, 'parse', '$', backend_name,
                              'error', error='%s: %s' % (type(exc).__name__, exc))

                for path_raw in case_paths:
                    approved = parse_approved_path(path_raw)
                    if not approved.supported:
                        add_check(case_id, side_name, 'items', path_raw,
                                  backend_name, 'skipped_unsupported_path',
                                  error='; '.join(approved.reasons))
                        add_check(case_id, side_name, 'kvitems', path_raw,
                                  backend_name, 'skipped_unsupported_path',
                                  error='; '.join(approved.reasons))
                        continue
                    for api, oracle in (
                        ('items', oracle_items),
                        ('kvitems', oracle_kvitems),
                    ):
                        try:
                            actual = run_projection(
                                backend, api, document, approved.ijson_prefix)
                            expected = oracle(document, approved)
                            match = canonical(actual) == canonical(expected)
                            add_check(
                                case_id, side_name, api, path_raw,
                                backend_name,
                                'ok' if match else 'mismatch',
                                oracle_match=match,
                                fingerprint_value=fingerprint(actual),
                                error=None if match else {
                                    'reason': 'projection_mismatch',
                                    'actual': json_safe(actual),
                                    'expected': json_safe(expected),
                                },
                            )
                        except Exception as exc:
                            add_check(case_id, side_name, api, path_raw,
                                      backend_name, 'error',
                                      error='%s: %s' % (type(exc).__name__, exc))

        if 'baseline' in case and 'variant' in case:
            for backend in backends:
                backend_name = getattr(backend, 'backend_name', backend.__name__)
                try:
                    report_diff = diff_documents(
                        backend, primary_path, case['baseline'], case['variant'])
                    report_diff['case_id'] = case_id
                    report_diff['allowlist_match'] = allowlist_match
                    diff_reports.append(report_diff)
                except Exception as exc:
                    diff_errors.append({
                        'case_id': case_id,
                        'path': primary_path,
                        'backend': backend_name,
                        'error': '%s: %s' % (type(exc).__name__, exc),
                    })

    # Cross-backend agreement for identical (case, side, api, path) checks.
    groups = {}
    for check in checks:
        if check['outcome'] == 'error' or check['fingerprint'] is None:
            continue
        key = (check['case_id'], check['side'], check['api'], check['path'])
        groups.setdefault(key, []).append(check)
    for group_checks in groups.values():
        fingerprints = {check['fingerprint'] for check in group_checks}
        agreement = len(fingerprints) == 1
        for check in group_checks:
            check['cross_backend_agreement'] = agreement if len(group_checks) > 1 else None

    number_evidence = collect_number_evidence(backends)
    early_stop_evidence = collect_early_stop_evidence(backends)

    failed_checks = [
        check for check in checks
        if check['outcome'] in ('mismatch', 'error')
    ]
    paths_supported = all(record['supported'] for record in path_records)
    status = 'pass' if (
        paths_supported
        and allowlist_ok
        and not failed_checks
        and not diff_errors
        and number_evidence['default_contract_ok']
        and early_stop_evidence['ok']
    ) else 'fail'

    return {
        'tool': 'ijson.projection_contract',
        'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
        'offline': True,
        'ijson_version': __version__,
        'python_version': sys.version.split()[0],
        'backends_available': available_names,
        'backends_checked': checked_names,
        'config': {
            'use_float': False,
            'multiple_values': False,
            'allow_comments': False,
            'note': 'Contract scope is the default, standards-compliant '
                    'configuration; use_float=True is probed separately.',
        },
        'matrix': list(CONTRACT_MATRIX),
        'paths': path_records,
        'allowlist_checks': allowlist_checks,
        'checks': checks,
        'number_evidence': number_evidence,
        'early_stop_evidence': early_stop_evidence,
        'diffs': diff_reports,
        'diff_errors': diff_errors,
        'summary': {
            'status': status,
            'paths_total': len(path_records),
            'paths_supported': sum(1 for record in path_records if record['supported']),
            'allowlist_ok': allowlist_ok,
            'checks_total': len(checks),
            'checks_failed': len(failed_checks),
            'diff_cases': len(diff_reports),
            'diff_differences': sum(report_diff['difference_count']
                                    for report_diff in diff_reports),
            'number_default_contract_ok': number_evidence['default_contract_ok'],
            'early_stop_ok': early_stop_evidence['ok'],
        },
    }


def _md_table(headers, rows):
    def cell(value):
        text = '' if value is None else str(value)
        return text.replace('|', chr(92) + '|').replace(chr(10), ' ')
    lines = ['| ' + ' | '.join(headers) + ' |',
             '| ' + ' | '.join('---' for _ in headers) + ' |']
    for row in rows:
        lines.append('| ' + ' | '.join(cell(value) for value in row) + ' |')
    return chr(10).join(lines)


def render_markdown(report):
    '''Render the report as a Chinese-facing Markdown document.'''
    summary = report['summary']
    fence = BACKTICK * 3
    lines = [
        '# ijson 投影契约检查报告 / Projection contract report',
        '',
        '- 生成时间 Generated at: ' + code_span(report['generated_at']),
        '- ijson 版本: ' + code_span(report['ijson_version'])
        + '; Python: ' + code_span(report['python_version']),
        '- 离线运行 Offline: ' + code_span(report['offline']),
        '- 本地可用后端 Available backends: '
        + code_span(', '.join(report['backends_available'])),
        '- 本次核对后端 Checked backends: '
        + code_span(', '.join(report['backends_checked'])),
        '- 结论 Status: **' + summary['status'].upper() + '**',
        '',
        '## 1. 契约矩阵：parse / items / kvitems 哪些语义保证一致',
        '',
        _md_table(
            ['API', '语义 Semantic', '结论 Status', '保证内容', '依据 Basis', '证据 Evidence'],
            [
                [row['api'], row['semantic'], row['status'],
                 row['summary_zh'] + '；' + row['guarantee_zh'],
                 row['basis'], row['evidence']]
                for row in report['matrix']
            ],
        ),
        '',
        '## 2. 批准路径核对 / Approved paths',
        '',
        _md_table(
            ['批准路径 Raw', '规范形式 Canonical', 'ijson 前缀', '支持', '原因'],
            [
                [record['raw'], record['canonical'], record['ijson_prefix'],
                 'yes' if record['supported'] else 'NO',
                 '; '.join(record['reasons'])]
                for record in report['paths']
            ],
        ),
        '',
        '用例路径授权 / Case-path allowlist（False 表示该路径不在安全批准白名单内）:',
        '',
        _md_table(
            ['Case path', 'Canonical', 'ijson prefix', 'Supported', 'Approved'],
            [
                [entry['path'], entry['canonical'], entry['ijson_prefix'],
                 entry['supported'], entry['allowed']]
                for entry in report.get('allowlist_checks', [])
            ],
        ),
        '',
        '## 3. 投影一致性核对 / Projection checks',
        '',
        'oracle_match 表示与 stdlib json 独立契约预言机一致；'
        'cross_backend_agreement 表示多个本地后端输出指纹一致（仅一个后端时为空）。',
        '',
        _md_table(
            ['Case', 'Side', 'API', 'Path', 'Backend', 'Oracle', 'Cross-backend', 'Outcome'],
            [
                [check['case_id'], check['side'], check['api'],
                 check['path'], check['backend'],
                 None if check['oracle_match'] is None else check['oracle_match'],
                 check.get('cross_backend_agreement'),
                 check['outcome']]
                for check in report['checks']
            ],
        ),
        '',
        '## 4. 数字类型证据 / Number type evidence',
        '',
        report['number_evidence']['rule'],
        '',
    ]
    for run in report['number_evidence']['runs']:
        lines.append('### backend=' + run['backend'] + ' use_float=' + str(run['use_float']))
        lines.append('')
        lines.append(_md_table(
            ['词法 Lexeme', '实际类型 Type', '表示 Repr', '默认契约期望', '默认契约'],
            [
                [row['lexeme'], row['type'], row['repr'],
                 row['expected_default_type'],
                 '' if row['default_contract_ok'] is None else row['default_contract_ok']]
                for row in run['rows']
            ],
        ))
        lines.append('')
    lines += [
        '默认配置数字契约全部满足: **' + str(report['number_evidence']['default_contract_ok']) + '**',
        '',
        '## 5. 早停证据 / Early-stop evidence',
        '',
        report['early_stop_evidence']['rule'],
        '',
        _md_table(
            ['Backend', 'API', 'Prefix', 'Stop after', 'Emitted',
             'Reads at stop', 'Reads during close', 'Bytes remaining', 'OK'],
            [
                [row['backend'], row['api'], row['prefix'] or '',
                 row['stop_after'], row['emitted'], row['read_calls_at_stop'],
                 row['read_calls_during_close'], row['bytes_remaining_at_close'],
                 row['ok']]
                for row in report['early_stop_evidence']['rows']
            ],
        ),
        '',
        '## 6. 数组元素变化的事件归因 / Array-change event attribution',
        '',
    ]
    if not report['diffs']:
        lines.append('（本次运行没有 baseline/variant 差异用例。）')
        lines.append('')
    for diff in report['diffs']:
        lines += [
            '### case ' + code_span(diff.get('case_id', '?'))
            + ' — path ' + code_span(diff['path'])
            + ' (prefix ' + code_span(diff['ijson_prefix'])
            + ', backend ' + code_span(diff['backend']) + ')',
            '',
            '差异总数 %d；按事件类统计 %s；按类型统计 %s。' % (
                diff['difference_count'], diff['event_class_counts'],
                diff['code_counts']),
            '',
        ]
        for difference in diff['differences']:
            class_hint = difference['event_class']
            if (difference['variant_event_class']
                    and difference['variant_event_class'] != difference['event_class']):
                class_hint += ' -> ' + difference['variant_event_class']
            lines.append('- [' + difference['code'] + '] 归因事件类 **'
                         + class_hint + '** @ ' + difference['location_path']
                         + ' — ' + difference['message'])
        lines.append('')
    if report['diff_errors']:
        lines += ['### Diff errors', '']
        for error in report['diff_errors']:
            lines.append('- ' + error['case_id'] + ' ' + error['backend']
                         + ': ' + error['error'])
        lines.append('')
    lines += [
        '## 7. 复现方式 / Reproduce',
        '',
        fence + 'bash',
        'python -m ijson.projection_contract --paths tests/fixtures/projection_contract/approved_paths.json --cases tests/fixtures/projection_contract/contract_cases.json --report-json notes/projection_contract_report.json --report-md notes/projection_contract_report.md',
        fence,
        '',
        '生产环境安装了其他后端时，同一命令会自动发现并交叉比对；也可用 '
        '--backend yajl2_c 限定。整个检查离线运行，仅使用已安装后端与标准库。',
        '',
    ]
    return chr(10).join(lines)


def _print_summary(report):
    summary = report['summary']
    print('ijson projection contract: %s' % summary['status'].upper())
    print('backends checked: %s' % ', '.join(report['backends_checked']))
    print('paths: %d supported / %d total' % (
        summary['paths_supported'], summary['paths_total']))
    print('checks: %d total, %d failed' % (
        summary['checks_total'], summary['checks_failed']))
    print('number default contract ok: %s; early-stop ok: %s' % (
        summary['number_default_contract_ok'], summary['early_stop_ok']))
    for diff in report['diffs']:
        print('')
        print('diff case %s path=%s backend=%s differences=%d classes=%s' % (
            diff.get('case_id'), diff['path'], diff['backend'],
            diff['difference_count'], diff['event_class_counts']))
        for difference in diff['differences']:
            print('  - [%s] %s' % (difference['code'], difference['message']))
    for error in report['diff_errors']:
        print('diff error: %s %s: %s' % (
            error['case_id'], error['backend'], error['error']), file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='python -m ijson.projection_contract',
        description='Offline projection contract checks for ijson parse/items/kvitems.',
    )
    parser.add_argument('--paths', help='JSON file with approved paths (list or object with paths)')
    parser.add_argument('--cases', help='JSON file with cases (object with cases or a list)')
    parser.add_argument('--backend', action='append', default=None,
                        help='Restrict to a backend name (repeatable). Default: all installed.')
    parser.add_argument('--report-json', dest='report_json', default=None)
    parser.add_argument('--report-md', dest='report_md', default=None)
    parser.add_argument('--strict', action='store_true',
                        help='Exit with code 1 when the contract status is not pass.')
    args = parser.parse_args(argv)

    paths = load_paths_file(args.paths) if args.paths else list(DEFAULT_PATHS)
    cases = load_cases_file(args.cases) if args.cases else [dict(case) for case in DEFAULT_CASES]
    try:
        backends = discover_backends(args.backend)
    except ImportError as exc:
        print('cannot load requested backend: %s' % exc, file=sys.stderr)
        return 2

    report = run_contract_check(paths=paths, cases=cases, backends=backends)
    if args.report_json:
        Path(args.report_json).write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    if args.report_md:
        Path(args.report_md).write_text(render_markdown(report), encoding='utf-8')
    _print_summary(report)
    if args.report_json or args.report_md:
        print('')
        if args.report_json:
            print('JSON report: %s' % args.report_json)
        if args.report_md:
            print('Markdown report: %s' % args.report_md)
    if args.strict and report['summary']['status'] != 'pass':
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
