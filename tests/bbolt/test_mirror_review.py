'''Tests for the bbolt mirror review tool and its generated scenario.'''

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from mirror_review import review_mirrors
from mirror_review.cli import main as cli_main
from mirror_review.scenario import generate_fixtures
from tests._util import absolute_path

MIRROR_DATA_DIR = absolute_path('_data/bbolt/mirror')


def _build(tmp_path: Path):
    generate_fixtures(tmp_path)
    previous = tmp_path / 'prev_export.db'
    current = tmp_path / 'current_export.db'
    report = review_mirrors(previous, current)
    return report, previous, current


def _relations(report, kind=None, status=None):
    return [
        relation
        for relation in report['relations']
        if (kind is None or relation['kind'] == kind)
        and (status is None or relation['status'] == status)
    ]


def _find_pair(report, previous_path: str, current_path: str, kind: str):
    for relation in report['relations']:
        if relation['kind'] != kind:
            continue
        previous_party = relation.get('previous', {})
        current_party = relation.get('current', {})
        prev_path = previous_party.get('path_text') or previous_party.get('bucket_path')
        curr_path = current_party.get('path_text') or current_party.get('bucket_path')
        if prev_path == previous_path and curr_path == current_path:
            return relation
    return None


def test_generated_fixtures_are_valid_bbolt_for_dissect(tmp_path: Path) -> None:
    from dissect.database.bbolt import Bbolt

    generate_fixtures(tmp_path)
    previous = Bbolt(tmp_path / 'prev_export.db')
    current = Bbolt(tmp_path / 'current_export.db')

    assert previous.keys('/', sep='/') == ['app', 'system']
    assert current.keys('/', sep='/') == ['app', 'legacy', 'ops', 'platform', 'system']
    assert previous.keys('app/events', sep='/') == [f'evt-100{i}' for i in range(1, 7)]
    assert current.keys('platform/audit/events', sep='/') == [f'evt-100{i}' for i in range(1, 7)]
    assert current.keys('legacy/events', sep='/') == [
        'evt-1001', 'evt-1002', 'evt-1003', 'evt-2001', 'evt-2002',
    ]
    assert current.keys('app/events', sep='/') is None
    assert (
        previous.get('app/events/evt-1002', sep='/')
        == current.get('platform/audit/events/evt-1002', sep='/')
    )


def test_whole_bucket_move_is_confirmed_with_page_evidence(tmp_path: Path) -> None:
    report, _previous, _current = _build(tmp_path)

    moves = _relations(report, kind='confirmed_bucket_move', status='confirmed')
    assert len(moves) == 1
    move = moves[0]
    assert move['previous']['path_text'] == 'app/events'
    assert move['current']['path_text'] == 'platform/audit/events'
    assert move['previous']['root_pgid'] == 4
    assert move['current']['root_pgid'] == 5
    assert move['record_count'] == 6
    assert all(link['identity_equal'] for link in move['record_links'])
    for link in move['record_links']:
        assert link['previous']['evidence']['page_pgid'] == 4
        assert link['current']['evidence']['page_pgid'] == 5
        assert link['previous']['evidence']['key_offset'] >= 0
        assert link['current']['evidence']['value_offset'] > 0

    assert report['verdict']['confirmed_moves'][0]['records_linked'] == 6

    events_group = next(group for group in report['name_groups'] if group['name'] == 'events')
    assert len(events_group['occurrences']) == 3
    assert events_group['distinct_record_fingerprints'] == 2
    assert len(events_group['exact_identity_edges']) == 1
    assert events_group['exact_identity_edges'][0]['previous_path'] == 'app/events'
    assert events_group['exact_identity_edges'][0]['current_path'] == 'platform/audit/events'


def test_same_name_later_bucket_stays_independent(tmp_path: Path) -> None:
    report, _previous, _current = _build(tmp_path)

    collision = _find_pair(
        report, 'app/events', 'legacy/events', 'unresolved_bucket_name_collision'
    )
    assert collision is not None
    assert collision['status'] == 'unresolved'
    assert collision['disposition'] == 'keep_buckets_independent_pending_review'
    assert collision['comparison']['fingerprint_equal'] is False

    independent = report['verdict']['independent_same_name_buckets']
    decoy = [item for item in independent if item['current_path'] == 'legacy/events']
    assert len(decoy) == 1
    assert decoy[0]['current_is_confirmed_move_target'] is False
    assert all(
        item['current_path'] != 'platform/audit/events'
        for item in independent
    )

    partial = _find_pair(report, 'app/events', 'legacy/events', 'unresolved_partial_mirror')
    assert partial is not None
    comparison = partial['comparison']
    assert [record['key'] for record in comparison['shared_identical_records']] == ['evt-1002']
    assert [item['key'] for item in comparison['same_key_divergent_values']] == ['evt-1001', 'evt-1003']
    assert comparison['current_only_keys'] == ['evt-2001', 'evt-2002']


def test_partial_mirror_bucket_pair_is_unresolved(tmp_path: Path) -> None:
    report, _previous, _current = _build(tmp_path)

    partial = _find_pair(report, 'app/rollup', 'ops/rollup', 'unresolved_partial_mirror')
    assert partial is not None
    comparison = partial['comparison']
    assert [record['key'] for record in comparison['shared_identical_records']] == ['r-001', 'r-002']
    assert [item['key'] for item in comparison['same_key_divergent_values']] == ['r-003']
    assert comparison['previous_only_keys'] == ['r-004']
    assert comparison['current_only_keys'] == ['r-009']

    collisions = _relations(report, kind='unresolved_record_key_collision', status='unresolved')
    collision_keys = {
        (item['previous']['bucket_path'], item['current']['bucket_path'], item['previous']['key'])
        for item in collisions
    }
    assert collision_keys == {
        ('app/events', 'legacy/events', 'evt-1001'),
        ('app/events', 'legacy/events', 'evt-1003'),
        ('app/rollup', 'ops/rollup', 'r-003'),
    }
    assert len(collisions) == 3


def test_page_evidence_offsets_replay_to_bytes(tmp_path: Path) -> None:
    report, previous_path, current_path = _build(tmp_path)

    assert report['evidence_verification']['previous']['ok'] is True
    assert report['evidence_verification']['current']['ok'] is True
    assert report['summary']['evidence_verification_ok'] is True

    previous_bytes = previous_path.read_bytes()
    current_bytes = current_path.read_bytes()
    move = _relations(report, kind='confirmed_bucket_move')[0]

    for link in move['record_links']:
        previous_evidence = link['previous']['evidence']
        current_evidence = link['current']['evidence']
        previous_value = previous_bytes[
            previous_evidence['value_offset'] :
            previous_evidence['value_offset'] + previous_evidence['value_size']
        ]
        current_value = current_bytes[
            current_evidence['value_offset'] :
            current_evidence['value_offset'] + current_evidence['value_size']
        ]
        assert hashlib.sha256(previous_value).hexdigest() == link['previous']['value_sha256']
        assert hashlib.sha256(current_value).hexdigest() == link['current']['value_sha256']
        assert bytes.fromhex(link['previous']['key_hex']) == bytes.fromhex(link['current']['key_hex'])


def test_cli_compare_writes_json_and_text(tmp_path: Path) -> None:
    generate_fixtures(tmp_path)
    json_path = tmp_path / 'report.json'
    text_path = tmp_path / 'report.txt'

    return_code = cli_main([
        'compare',
        '--prev', str(tmp_path / 'prev_export.db'),
        '--curr', str(tmp_path / 'current_export.db'),
        '--out', str(json_path),
        '--txt', str(text_path),
    ])

    assert return_code == 0
    report = json.loads(json_path.read_text(encoding='utf-8'))
    assert report['summary']['confirmed_bucket_moves'] == 1
    assert report['summary']['unresolved_relations'] == 7
    assert '镜像复核报告' in text_path.read_text(encoding='utf-8')


def test_committed_scenario_fixtures_match_manifest() -> None:
    if not (MIRROR_DATA_DIR / 'prev_export.db').is_file():
        pytest.skip('committed mirror fixtures have not been generated')

    report = review_mirrors(MIRROR_DATA_DIR / 'prev_export.db', MIRROR_DATA_DIR / 'current_export.db')
    assert report['summary']['confirmed_bucket_moves'] == 1
    assert report['summary']['confirmed_bucket_unchanged'] == 3
    assert report['summary']['unresolved_relations'] == 7
    assert report['summary']['evidence_verification_ok'] is True

    manifest = json.loads((MIRROR_DATA_DIR / 'scenario_manifest.json').read_text(encoding='utf-8'))
    intended = {item['id']: item for item in manifest['intended_relations']}
    assert intended['EXPECT-MOVE-1']['current_path'] == ['platform', 'audit', 'events']
    assert intended['EXPECT-DECOY-1']['disposition'] == 'current_same_name_bucket_remains_independent'
