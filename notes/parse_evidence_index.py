#!/usr/bin/env python3
'''
Offline cross-backend parse-evidence index for ijson.

The corpus below contains only legal JSON.  Each document is fed to every
importable backend through ``ijson.from_iter`` in fixed-size byte chunks, and
the resulting ``ijson.parse`` events are the comparison basis.  Backends that
cannot be imported are reported as unavailable and are never counted as
inconsistencies.
'''

import argparse
import hashlib
import json
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

import ijson


DEFAULT_CHUNK_SIZE = 3
DEFAULT_OUTPUT = Path(__file__).with_name('parse_evidence_index.json')


@dataclass(frozen=True)
class Case:
    id: str
    text: str
    expected: tuple


CASES = (
    Case(
        id='exact_integers',
        text='[0,42,-17,9007199254740993]',
        expected=(
            ('', 'start_array', None),
            ('item', 'number', 0),
            ('item', 'number', 42),
            ('item', 'number', -17),
            ('item', 'number', 9007199254740993),
            ('', 'end_array', None),
        ),
    ),
    Case(
        id='decimals',
        text='[1.5,-0.125,1e2,1.0e+2,1E-3]',
        expected=(
            ('', 'start_array', None),
            ('item', 'number', Decimal('1.5')),
            ('item', 'number', Decimal('-0.125')),
            ('item', 'number', Decimal('1e2')),
            ('item', 'number', Decimal('1.0e+2')),
            ('item', 'number', Decimal('1E-3')),
            ('', 'end_array', None),
        ),
    ),
    Case(
        id='utf8_cross_chunk',
        text='{"文本":"跨块中文","em":"café"}',
        expected=(
            ('', 'start_map', None),
            ('', 'map_key', '文本'),
            ('文本', 'string', '跨块中文'),
            ('', 'map_key', 'em'),
            ('em', 'string', 'café'),
            ('', 'end_map', None),
        ),
    ),
    Case(
        id='nested_structure',
        text='{"a":[1,{"b":"x"}],"c":true}',
        expected=(
            ('', 'start_map', None),
            ('', 'map_key', 'a'),
            ('a', 'start_array', None),
            ('a.item', 'number', 1),
            ('a.item', 'start_map', None),
            ('a.item', 'map_key', 'b'),
            ('a.item.b', 'string', 'x'),
            ('a.item', 'end_map', None),
            ('a', 'end_array', None),
            ('', 'map_key', 'c'),
            ('c', 'boolean', True),
            ('', 'end_map', None),
        ),
    ),
)


CONTRACT = {
    'scope': {
        'api': 'ijson.parse',
        'event_shape': '[prefix, event, value]',
        'event_index_base': 0,
        'use_float': False,
    },
    'must_match_across_available_backends': {
        'structure': {
            'applies_to': 'start/end container, null and boolean events',
            'match': ['prefix', 'event', 'boolean value'],
        },
        'exact_integer': {
            'applies_to': 'number events whose value is int',
            'match': ['prefix', 'event', 'int value exactly'],
        },
        'decimal': {
            'applies_to': 'number events whose value is decimal.Decimal',
            'match': ['prefix', 'event', 'Decimal sign', 'Decimal digits', 'Decimal exponent'],
        },
        'utf8_text': {
            'applies_to': 'string and map_key events',
            'match': ['prefix', 'event', 'decoded str codepoints'],
        },
    },
    'not_allowed': {
        'float_for_decimal': 'no float coercion or float-to-Decimal conversion',
        'int_for_decimal': 'no collapsing decimal/exponent tokens into int',
        'text_normalisation': 'no Unicode normalisation or escaping/unescaping differences',
    },
    'backend_absence': 'an unavailable backend is reported separately and is not an output difference',
}


def compact_reason(exc):
    '''Keep only the first line, without an absolute path in trailing parens.'''
    reason = str(exc).splitlines()[0]
    if reason.endswith(')') and ' (' in reason:
        reason = reason.rsplit(' (', 1)[0]
    return reason


def classify(event, value):
    if event in ('string', 'map_key'):
        return 'utf8_text'
    if event == 'number':
        if isinstance(value, bool):
            return 'invalid'
        if isinstance(value, int):
            return 'exact_integer'
        if isinstance(value, Decimal):
            return 'decimal'
        return 'invalid'
    return 'structure'


def canonical_value(value):
    if value is None:
        return ['null']
    if isinstance(value, bool):
        return ['boolean', value]
    if isinstance(value, Decimal):
        sign, digits, exponent = value.as_tuple()
        return ['decimal', sign, list(digits), exponent]
    if isinstance(value, int):
        return ['integer', str(value)]
    if isinstance(value, str):
        return ['string', value]
    return ['unexpected', type(value).__name__, repr(value)]


def canonical_events(events):
    return [
        [prefix, event, classify(event, value), canonical_value(value)]
        for prefix, event, value in events
    ]


def digest(events):
    payload = json.dumps(
        canonical_events(events), ensure_ascii=False, sort_keys=True,
        separators=(',', ':'),
    ).encode('utf-8')
    return 'sha256:' + hashlib.sha256(payload).hexdigest()


def chunks_for(text, chunk_size):
    data = text.encode('utf-8')
    return [data[offset:offset + chunk_size] for offset in range(0, len(data), chunk_size)]


def first_difference(expected, observed):
    for index, (left, right) in enumerate(zip(expected, observed)):
        if left != right:
            return index, left, right
    if len(expected) != len(observed):
        index = min(len(expected), len(observed))
        left = expected[index] if index < len(expected) else None
        right = observed[index] if index < len(observed) else None
        return index, left, right
    return None


def loaded_backends():
    rows = []
    loaded = {}
    for name in ijson.ALL_BACKENDS:
        try:
            module = ijson.get_backend(name)
        except Exception as exc:
            rows.append({
                'name': name,
                'status': 'unavailable',
                'error_type': type(exc).__name__,
                'reason': compact_reason(exc),
            })
        else:
            rows.append({'name': name, 'status': 'available'})
            loaded[name] = module
    return rows, loaded


def event_location(event, index):
    if event is None:
        return {'index': index, 'event': None, 'prefix': None, 'value': None}
    prefix, event_name = event[0], event[1]
    value = event[3] if len(event) == 4 else event[2]
    return {
        'index': index,
        'event': event_name,
        'prefix': prefix,
        'value': value,
    }


def discrepancy(case, kind, index, expected, observed, backends):
    return {
        'kind': kind,
        'case': case.id,
        'input': case.text,
        'event': event_location(expected or observed, index),
        'expected': expected,
        'observed': observed,
        'backends': backends,
    }


def run_case(case, chunk_size, backends):
    expected = canonical_events(case.expected)
    observed = {}
    backend_rows = {}
    discrepancies = []

    for name, module in backends.items():
        try:
            events = list(
                module.parse(ijson.from_iter(chunks_for(case.text, chunk_size)))
            )
        except Exception as exc:
            backend_rows[name] = {
                'status': 'error',
                'error_type': type(exc).__name__,
                'reason': compact_reason(exc),
            }
            discrepancies.append({
                'kind': 'backend_error',
                'case': case.id,
                'input': case.text,
                'backend': name,
                'error_type': type(exc).__name__,
                'reason': compact_reason(exc),
            })
            continue

        observed[name] = canonical_events(events)
        backend_rows[name] = {
            'status': 'ok',
            'event_count': len(events),
            'event_digest': digest(events),
        }
        difference = first_difference(expected, observed[name])
        if difference is not None:
            index, left, right = difference
            discrepancies.append(discrepancy(
                case, 'reference_mismatch', index, left, right, [name],
            ))

    names = list(observed)
    for left_index, left_name in enumerate(names):
        for right_name in names[left_index + 1:]:
            difference = first_difference(observed[left_name], observed[right_name])
            if difference is not None:
                index, left, right = difference
                discrepancies.append(discrepancy(
                    case, 'backend_mismatch', index, left, right,
                    [left_name, right_name],
                ))

    if not backend_rows:
        verdict = 'not_evaluable'
    elif any(row['status'] == 'error' for row in backend_rows.values()):
        verdict = 'error'
    elif discrepancies:
        verdict = 'inconsistent'
    else:
        verdict = 'consistent'

    return {
        'id': case.id,
        'json': case.text,
        'chunk_size': chunk_size,
        'expected_event_count': len(case.expected),
        'expected_event_digest': digest(case.expected),
        'backends': backend_rows,
        'verdict': verdict,
        'discrepancies': discrepancies,
    }, observed


def pass_evidence(observed, available, chunk_size):
    case = next((item for item in CASES if item.id == 'utf8_cross_chunk'), None)
    if case is None:
        return {'status': 'not_evaluable', 'reason': 'case missing'}

    value = '跨块中文'
    encoded = value.encode('utf-8')
    data = case.text.encode('utf-8')
    start = data.index(encoded)
    end = start + len(encoded)
    boundaries_inside = [
        boundary for boundary in range(chunk_size, len(data), chunk_size)
        if start < boundary < end
    ]

    locations = {}
    for name, events in observed.items():
        for index, event in enumerate(case.expected):
            prefix, event_name, event_value = event
            if event_name == 'string' and event_value == value:
                observed_event = events[index] if index < len(events) else None
                locations[name] = {
                    'index': index,
                    'prefix': prefix,
                    'matched': observed_event == canonical_events((event,))[0],
                }

    if not boundaries_inside:
        status = 'failed'
    elif set(locations) != set(available):
        status = 'failed'
    elif not all(item['matched'] for item in locations.values()):
        status = 'failed'
    else:
        status = 'pass'

    return {
        'status': status,
        'case': case.id,
        'value': value,
        'event_index': locations[next(iter(locations))]['index'] if locations else None,
        'prefix': locations[next(iter(locations))]['prefix'] if locations else None,
        'event': 'string',
        'chunk_size': chunk_size,
        'chunk_boundaries_inside_value': boundaries_inside,
        'observed_identical_in': sorted(name for name, item in locations.items() if item['matched']),
    }


def build_index(chunk_size):
    backend_rows, backends = loaded_backends()
    cases = []
    all_observed = {}
    all_discrepancies = []
    for case in CASES:
        result, observed = run_case(case, chunk_size, backends)
        cases.append(result)
        all_observed.update({case.id: observed})
        all_discrepancies.extend(result['discrepancies'])

    available = [row['name'] for row in backend_rows if row['status'] == 'available']
    unavailable = [row['name'] for row in backend_rows if row['status'] == 'unavailable']
    evidence = pass_evidence(
        all_observed.get('utf8_cross_chunk', {}), available, chunk_size,
    )

    if not available:
        verdict = 'no_backend_available'
    elif all_discrepancies:
        verdict = 'fail_true_inconsistency'
    else:
        verdict = 'pass_available_backends'

    return {
        'schema': 'ijson.offline_parse_evidence_index.v1',
        'comparison_basis': 'ijson.parse events (prefix, event, value)',
        'chunking': {
            'kind': 'fixed-byte-chunks',
            'chunk_size': chunk_size,
            'adapter': 'ijson.from_iter',
        },
        'equivalence_contract': CONTRACT,
        'backends': backend_rows,
        'summary': {
            'available_backends': available,
            'unavailable_backends': unavailable,
            'comparison': 'multi_backend' if len(available) >= 2 else 'single_backend_reference_only',
            'cases_total': len(cases),
            'cases_consistent': sum(case['verdict'] == 'consistent' for case in cases),
            'cases_not_evaluable': sum(case['verdict'] == 'not_evaluable' for case in cases),
            'true_inconsistencies': len(all_discrepancies),
            'backend_absence_is_not_inconsistency': True,
            'verdict': verdict,
        },
        'cases': cases,
        'pass_evidence': evidence,
        'true_inconsistencies': all_discrepancies,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--chunk-size', type=int, default=DEFAULT_CHUNK_SIZE)
    parser.add_argument('--output', type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    if args.chunk_size < 1:
        parser.error('--chunk-size must be positive')

    index = build_index(args.chunk_size)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(index, ensure_ascii=False, indent=2) + '\n',
        encoding='utf-8',
    )

    summary = index['summary']
    print(f'wrote {args.output}')
    print(f"verdict={summary['verdict']} "
          f"comparison={summary['comparison']} "
          f"available={','.join(summary['available_backends']) or '-'} "
          f"unavailable={','.join(summary['unavailable_backends']) or '-'}")
    print(f"cases_consistent={summary['cases_consistent']}/{summary['cases_total']} "
          f"cases_not_evaluable={summary['cases_not_evaluable']} "
          f"true_inconsistencies={summary['true_inconsistencies']} "
          f"unicode_pass={index['pass_evidence']['status']}")
    return 0 if not summary['true_inconsistencies'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
