"""Tests for the offline projection contract checker.

The tests only rely on locally importable backends (the pure-Python
python backend in this worker) and short JSON fixtures under
tests/fixtures/projection_contract.  The checker itself discovers any
other installed backend automatically.
"""

import io
import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

import ijson
from ijson import projection_contract as pc

from .test_base import JSON as REPO_JSON


FIXTURE_DIR = Path(__file__).parent / 'fixtures' / 'projection_contract'
REPO_ROOT = Path(__file__).parents[1]


@pytest.fixture(scope='module')
def approved_paths():
    return pc.load_paths_file(FIXTURE_DIR / 'approved_paths.json')


@pytest.fixture(scope='module')
def contract_cases():
    return pc.load_cases_file(FIXTURE_DIR / 'contract_cases.json')


@pytest.fixture(scope='module')
def python_backend():
    return ijson.get_backend('python')


def _case_by_id(cases, case_id):
    return next(case for case in cases if case['id'] == case_id)


# ---------------------------------------------------------------------------
# Approved-path grammar and support scope
# ---------------------------------------------------------------------------

def test_approved_path_grammar_and_scope():
    wildcard = pc.parse_approved_path('$.items[*].score')
    assert wildcard.supported
    assert wildcard.ijson_prefix == 'items.item.score'
    assert wildcard.canonical == '$.items[*].score'
    assert [segment.kind for segment in wildcard.segments] == [
        'key', 'array_item', 'key']

    native = pc.parse_approved_path('docs.item.meta.key')
    assert native.supported
    assert native.ijson_prefix == 'docs.item.meta.key'
    assert native.segments[1].kind == 'array_item'

    assert pc.parse_approved_path('$').ijson_prefix == ''
    assert pc.parse_approved_path('').ijson_prefix == ''

    dotted_key = pc.parse_approved_path("$['a.b']")
    assert dotted_key.supported
    assert dotted_key.ijson_prefix == 'a.b'
    assert dotted_key.segments[0].name == 'a.b'

    indexed = pc.parse_approved_path('$.items[0].id')
    assert not indexed.supported
    assert any('numeric array index' in reason for reason in indexed.reasons)

    member_wildcard = pc.parse_approved_path('$.store.*')
    assert not member_wildcard.supported
    assert any('wildcard' in reason for reason in member_wildcard.reasons)

    malformed = pc.parse_approved_path('$.a..b')
    assert not malformed.supported


def test_fixture_allowlist_is_fully_supported(approved_paths):
    parsed = [pc.parse_approved_path(raw) for raw in approved_paths]
    assert all(path.supported for path in parsed), [
        (path.raw, path.reasons) for path in parsed if not path.supported]


# ---------------------------------------------------------------------------
# The stdlib oracle must agree with the real backend event stream
# ---------------------------------------------------------------------------

def test_oracle_matches_python_parse_on_repo_golden_fixture(python_backend):
    actual = list(python_backend.parse(REPO_JSON))
    expected = pc.oracle_parse_events(REPO_JSON)
    ok, mismatch = pc.compare_event_streams(actual, expected)
    assert ok, mismatch


def test_oracle_navigation_matches_items_and_kvitems(python_backend):
    document = {'docs': [{'meta': {'key': 'value'}}, {'meta': None}]}
    path = pc.parse_approved_path('docs.item.meta.key')
    assert pc.oracle_items(document, path) == ['value']
    assert list(python_backend.items(
        json.dumps(document).encode(), path.ijson_prefix)) == ['value']

    object_path = pc.parse_approved_path('docs.item')
    pairs = pc.oracle_kvitems(document, object_path)
    assert pairs == [('meta', {'key': 'value'}), ('meta', None)]
    assert list(python_backend.kvitems(
        json.dumps(document).encode(), object_path.ijson_prefix)) == pairs


# ---------------------------------------------------------------------------
# Full report against the shipped short fixtures
# ---------------------------------------------------------------------------

def test_contract_check_report_passes(approved_paths, contract_cases,
                                      python_backend):
    report = pc.run_contract_check(
        paths=approved_paths, cases=contract_cases,
        backends=[python_backend])

    assert report['summary']['status'] == 'pass'
    assert report['backends_checked'] == ['python']
    assert report['backends_available'] == ['python']
    assert report['summary']['paths_supported'] == len(approved_paths)
    assert report['summary']['allowlist_ok'] is True
    assert all(entry['allowed'] for entry in report['allowlist_checks'])

    bad_checks = [
        check for check in report['checks']
        if check['outcome'] in ('mismatch', 'error')
    ]
    assert bad_checks == []
    assert report['number_evidence']['default_contract_ok'] is True
    assert report['early_stop_evidence']['ok'] is True
    assert report['diff_errors'] == []

    # Every check is JSON-serializable (the report is an offline artifact).
    json.dumps(report, ensure_ascii=False)


def test_case_path_outside_allowlist_fails_gate(python_backend):
    report = pc.run_contract_check(
        paths=['$'],
        cases=[{
            'id': 'rogue_path',
            'path': '$.secret[*].name',
            'document': {'secret': [{'name': 'x'}]},
        }],
        backends=[python_backend],
    )
    assert report['summary']['allowlist_ok'] is False
    assert report['summary']['status'] == 'fail'
    rogue = next(
        entry for entry in report['allowlist_checks']
        if entry['path'] == '$.secret[*].name')
    assert rogue['allowed'] is False
    assert rogue['supported'] is True


def test_auto_discovery_finds_python_backend():
    backends = pc.discover_backends()
    assert [backend.backend_name for backend in backends] == ['python']
    report = pc.run_contract_check()
    assert report['summary']['status'] == 'pass'


def test_markdown_report_records_guarantees_and_evidence(
        approved_paths, contract_cases, python_backend):
    report = pc.run_contract_check(
        paths=approved_paths, cases=contract_cases,
        backends=[python_backend])
    markdown = pc.render_markdown(report)
    assert '契约矩阵' in markdown
    assert 'parse' in markdown and 'items' in markdown and 'kvitems' in markdown
    assert 'Decimal' in markdown
    assert '早停证据' in markdown
    assert '数组元素变化的事件归因' in markdown
    assert '$.items[1].score' in markdown
    assert '归因事件类' in markdown


# ---------------------------------------------------------------------------
# Number type evidence (default contract and use_float observation)
# ---------------------------------------------------------------------------

def test_number_types_default_contract(python_backend):
    assert type(pc.probe_number_value(python_backend, '0')) is int
    assert type(pc.probe_number_value(python_backend, '-7')) is int
    long_integer = pc.probe_number_value(python_backend, '10000000000')
    assert type(long_integer) is int
    assert long_integer == 10_000_000_000

    double = pc.probe_number_value(python_backend, '0.5')
    assert type(double) is Decimal
    assert double == Decimal('0.5')

    exponent = pc.probe_number_value(python_backend, '1.0e+2')
    assert type(exponent) is Decimal
    assert exponent == Decimal('100')

    items_value = list(python_backend.items(b'{"n": 0.25}', 'n'))
    assert items_value == [Decimal('0.25')]
    assert type(items_value[0]) is Decimal

    evidence = pc.collect_number_evidence([python_backend])
    assert evidence['default_contract_ok'] is True
    default_run = next(run for run in evidence['runs'] if not run['use_float'])
    assert all(row['default_contract_ok'] for row in default_run['rows'])


def test_number_types_use_float_observation(python_backend):
    floating = pc.probe_number_value(python_backend, '0.5', use_float=True)
    assert type(floating) is float
    assert floating == 0.5

    # The pure-Python backend keeps arbitrary-precision ints even with
    # use_float=True; C/yajl backends instead use C long long/double
    # callbacks. The contract therefore scopes its guarantee to the
    # default configuration and records this observation in the report.
    integer = pc.probe_number_value(python_backend, '42', use_float=True)
    assert type(integer) is int


# ---------------------------------------------------------------------------
# Early stopping: close after a few results must not read more source
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('api,prefix,stop_after', pc.EARLY_STOP_TARGETS,
                         ids=['parse', 'items', 'kvitems'])
def test_early_stop_does_not_read_beyond_close(
        python_backend, api, prefix, stop_after):
    document = pc.EARLY_STOP_DOC
    reader = pc.CountingReader(document, chunk_size=7)
    routine = getattr(python_backend, api)
    generator = routine(reader) if api == 'parse' else routine(reader, prefix)

    emitted = [next(generator) for _ in range(stop_after)]
    reads_at_stop = reader.read_count
    remaining_at_stop = reader.remaining_bytes
    generator.close()

    assert reader.read_count == reads_at_stop
    assert reader.remaining_bytes == remaining_at_stop
    assert remaining_at_stop > 0

    full_routine = getattr(python_backend, api)
    if api == 'parse':
        full = list(full_routine(io.BytesIO(document)))
    else:
        full = list(full_routine(io.BytesIO(document), prefix))
    assert emitted == full[:stop_after]


def test_early_stop_evidence_probe_all_ok(python_backend):
    evidence = pc.collect_early_stop_evidence([python_backend])
    assert evidence['ok'] is True
    for row in evidence['rows']:
        assert row['ok'] is True
        assert row['read_calls_during_close'] == 0
        assert row['bytes_remaining_at_close'] > 0


# ---------------------------------------------------------------------------
# Array-element change attribution must name the event class
# ---------------------------------------------------------------------------

def test_array_value_change_attributes_number_event(contract_cases, python_backend):
    case = _case_by_id(contract_cases, 'array_leaf_value_change')
    diff = pc.diff_documents(
        python_backend, case['path'], case['baseline'], case['variant'])

    assert diff['difference_count'] == 1
    difference = diff['differences'][0]
    assert difference['code'] == 'value_changed'
    assert difference['event_class'] == 'number'
    assert difference['prefix'] == 'items.item.score'
    assert difference['location_path'] == '$.items[1].score'
    assert difference['array_index'] == 1
    assert difference['baseline'] == {'type': 'int', 'repr': '20'}
    assert difference['variant'] == {'type': 'int', 'repr': '21'}
    assert 'number' in difference['message']
    assert '$.items[1].score' in difference['message']
    assert diff['event_class_counts'] == {'number': 1}


def test_array_type_change_attributes_event_class_swap(contract_cases, python_backend):
    case = _case_by_id(contract_cases, 'array_leaf_type_change')
    diff = pc.diff_documents(
        python_backend, case['path'], case['baseline'], case['variant'])

    assert diff['difference_count'] == 1
    difference = diff['differences'][0]
    assert difference['code'] == 'event_class_changed'
    assert difference['event_class'] == 'number'
    assert difference['variant_event_class'] == 'string'
    assert difference['location_path'] == '$.items[1].score'
    assert 'number' in difference['message']
    assert 'string' in difference['message']


def test_array_element_added_names_new_element_events(contract_cases, python_backend):
    case = _case_by_id(contract_cases, 'array_element_added')
    diff = pc.diff_documents(
        python_backend, case['path'], case['baseline'], case['variant'])

    assert diff['code_counts'].get('event_added', 0) > 0
    added_score = next(
        difference for difference in diff['differences']
        if difference['location_path'] == '$.items[2].score'
        and difference['event_class'] == 'number')
    assert added_score['code'] == 'event_added'
    assert added_score['array_index'] == 2
    assert 'number' in added_score['message']

    added_map_start = next(
        difference for difference in diff['differences']
        if difference['location_path'] == '$.items[2]'
        and difference['event_class'] == 'start_map')
    assert added_map_start['code'] == 'event_added'


def test_nested_array_change_reports_full_index_path(contract_cases, python_backend):
    case = _case_by_id(contract_cases, 'nested_array_element_change')
    diff = pc.diff_documents(
        python_backend, case['path'], case['baseline'], case['variant'])

    assert diff['difference_count'] == 1
    difference = diff['differences'][0]
    assert difference['event_class'] == 'number'
    assert difference['location_path'] == '$.groups[1].members[1].id'
    assert difference['baseline']['repr'] == '12'
    assert difference['variant']['repr'] == '99'


def test_report_diff_section_contains_attribution_lines(
        approved_paths, contract_cases, python_backend):
    report = pc.run_contract_check(
        paths=approved_paths, cases=contract_cases,
        backends=[python_backend])
    by_case = {diff['case_id']: diff for diff in report['diffs']}
    assert set(by_case) == {
        'array_leaf_value_change', 'array_leaf_type_change',
        'array_element_added', 'nested_array_element_change'}
    for diff in report['diffs']:
        assert diff['differences']
        for difference in diff['differences']:
            assert difference['event_class']
            assert difference['location_path'].startswith('$')
            assert difference['message']


# ---------------------------------------------------------------------------
# CLI: fully offline run against the shipped fixtures
# ---------------------------------------------------------------------------

def test_cli_offline_report_written(tmp_path):
    result = subprocess.run(
        [
            sys.executable, '-m', 'ijson.projection_contract',
            '--paths', str(FIXTURE_DIR / 'approved_paths.json'),
            '--cases', str(FIXTURE_DIR / 'contract_cases.json'),
            '--report-json', str(tmp_path / 'contract.json'),
            '--report-md', str(tmp_path / 'contract.md'),
            '--strict',
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr

    report = json.loads((tmp_path / 'contract.json').read_text(encoding='utf-8'))
    assert report['summary']['status'] == 'pass'
    assert report['offline'] is True
    markdown = (tmp_path / 'contract.md').read_text(encoding='utf-8')
    assert '数组元素变化的事件归因' in markdown
    assert '$.items[1].score' in markdown


def test_cli_rejects_unknown_backend(capsys):
    exit_code = pc.main(['--backend', 'no_such_backend'])
    assert exit_code == 2
    captured = capsys.readouterr()
    assert 'cannot load requested backend' in captured.err
