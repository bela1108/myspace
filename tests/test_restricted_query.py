"""
Tests for the restricted, audited query entry point.

The fixture uses ordinary documents with nested mappings and list fields.
Each test compares the three artifacts called out by the feature:

* query results against a direct reference evaluation of the same predicate
  on deep copies,
* the ordered allowed-access log (nested paths, short-circuit effects and
  exception-time records), and
* the JSON storage file (bytes and re-read contents) after predicates that
  attempt normal mutations.
"""

import copy
import json
from types import SimpleNamespace

import pytest

from tinydb import Query, TinyDB
from tinydb.restricted import (
    AccessLog,
    FieldAllowlist,
    RestrictedAccessError,
    RestrictedDocument,
    RestrictedQuery,
    _Context,
    restricted_query,
)
from tinydb.restricted_query import AccessLog as ShimAccessLog
import tinydb.restricted_query as restricted_query_shim
from tinydb.storages import JSONStorage, MemoryStorage


FIXTURE_DOCS = [
    {
        'kind': 'plugin',
        'status': 'active',
        'name': 'alpha',
        'profile': {'level': 5, 'city': 'Shanghai'},
        'tags': ['python', 'tinydb'],
        'scores': [10, 20, 30],
        'meta': {'owner': {'team': 'platform', 'region': 'cn'}},
    },
    {
        'kind': 'plugin',
        'status': 'inactive',
        'name': 'beta',
        'profile': {'level': 1, 'city': 'Beijing'},
        'tags': ['other'],
        'scores': [5],
        'meta': {'owner': {'team': 'support', 'region': 'cn'}},
    },
    {
        'kind': 'plugin',
        'status': 'active',
        'name': 'gamma',
        'profile': {'level': 8, 'city': 'Shenzhen'},
        'tags': ['python', 'ops'],
        'scores': [100, 200],
        'meta': {'owner': {'team': 'platform', 'region': 'us'}},
    },
    {
        'kind': 'broken',
        'status': 'active',
        'name': 'delta',
        'profile': {'level': 2, 'city': 'Shanghai'},
        'tags': [],
        'scores': [],
        'meta': {'owner': {'team': 'unknown', 'region': 'xx'}},
    },
]


@pytest.fixture
def plugin_db(tmp_path):
    path = tmp_path / 'plugins-nested-lists.db'
    db = TinyDB(str(path), storage=JSONStorage)
    table = db.table('plugins')
    table.insert_multiple(copy.deepcopy(FIXTURE_DOCS))
    yield SimpleNamespace(db=db, table=table, path=path)
    db.close()


def reference_match_ids(table, predicate):
    """Evaluate the predicate on independent deep copies, like the host."""
    ids = []
    for raw_id, raw_doc in table._read_table().items():
        if predicate(copy.deepcopy(raw_doc)):
            ids.append(int(raw_id))
    return ids


def and_short_circuit_predicate(doc):
    # The chained ands short-circuit: docs failing an earlier clause never
    # touch the later fields.
    return (
        doc['status'] == 'active'
        and doc['profile']['level'] >= 5
        and doc['tags'][0] == 'python'
    )


LEVEL_TAG_ALLOWED = ['status', 'profile.level', 'tags']


# Exact ordered read trail produced by and_short_circuit_predicate.
EXPECTED_READ_PATHS = {
    1: ['status', 'profile', 'profile.level', 'tags', 'tags[0]'],
    2: ['status'],
    3: ['status', 'profile', 'profile.level', 'tags', 'tags[0]'],
    4: ['status', 'profile', 'profile.level'],
}


def test_restricted_results_match_reference(plugin_db):
    result = plugin_db.table.search_restricted(
        and_short_circuit_predicate, LEVEL_TAG_ALLOWED
    )

    assert result.doc_ids == [1, 3]
    assert [doc.doc_id for doc in result.matches] == [1, 3]
    assert list(result) == result.matches
    assert len(result) == 2

    # Same result as running the plugin predicate on plain deep copies.
    assert result.doc_ids == reference_match_ids(
        plugin_db.table, and_short_circuit_predicate
    )

    # Returned documents carry the unchanged stored content.
    assert [dict(doc) for doc in result.matches] == [
        FIXTURE_DOCS[0],
        FIXTURE_DOCS[2],
    ]


def test_access_log_records_nested_reads_and_short_circuit(plugin_db):
    log = AccessLog()
    result = plugin_db.table.search_restricted(
        and_short_circuit_predicate, LEVEL_TAG_ALLOWED, access_log=log
    )

    assert result.access_log is log
    assert result.log is log

    # Per-document trails make the short-circuit behaviour explicit.
    for doc_id, expected_paths in EXPECTED_READ_PATHS.items():
        assert log.paths(doc_id=doc_id) == expected_paths

    # The full structured event stream is exactly the expected read order.
    expected_events = [
        (doc_id, 'read', path_text)
        for doc_id, paths in EXPECTED_READ_PATHS.items()
        for path_text in paths
    ]
    actual_events = [
        (event.doc_id, event.kind, event.path_text) for event in log.events
    ]
    assert actual_events == expected_events

    # AccessLog compares conveniently against the flattened read paths.
    flattened = [
        path_text
        for paths in EXPECTED_READ_PATHS.values()
        for path_text in paths
    ]
    assert log == flattened

    # Every record is JSON serializable for the support console.
    serialized = json.dumps(log.records())
    assert 'profile.level' in serialized

    evaluations = {item.doc_id: item for item in result.evaluations}
    assert evaluations[1].matched is True
    assert evaluations[2].matched is False
    assert evaluations[4].matched is False
    assert evaluations[4].read_paths == tuple(EXPECTED_READ_PATHS[4])
    assert evaluations[2].event_count == 1


TEAM_ALLOWED = ['meta.owner.team', 'kind', 'profile.level']


def raising_predicate(doc):
    team = doc['meta']['owner']['team']
    if doc['kind'] == 'broken':
        raise RuntimeError('plugin predicate boom')
    return team == 'platform' and doc['profile']['level'] >= 5


def test_exception_keeps_partial_access_log_and_records_error(plugin_db):
    log = AccessLog()
    result = plugin_db.table.search_restricted(
        raising_predicate, TEAM_ALLOWED, access_log=log
    )

    # The failing document is recorded as non-matching; the rest proceed.
    assert result.doc_ids == [1, 3]
    assert len(result.errors) == 1
    failed = result.errors[0]
    assert failed.doc_id == 4
    assert failed.error_type == 'RuntimeError'
    assert 'boom' in (failed.error_message or '')

    # Reads up to the exception are retained in order.
    assert log.paths(doc_id=4) == [
        'meta',
        'meta.owner',
        'meta.owner.team',
        'kind',
    ]

    error_events = [event for event in log.events if event.kind == 'error']
    assert len(error_events) == 1
    assert error_events[0].doc_id == 4
    assert error_events[0].error_type == 'RuntimeError'
    assert error_events[0].path_text == 'kind'

    # Matching documents logged the full nested chain.
    assert log.paths(doc_id=1) == [
        'meta',
        'meta.owner',
        'meta.owner.team',
        'kind',
        'profile',
        'profile.level',
    ]
    assert log.paths(doc_id=2) == [
        'meta',
        'meta.owner',
        'meta.owner.team',
        'kind',
    ]


def test_on_error_raise_propagates_but_preserves_log(plugin_db):
    log = AccessLog()
    with pytest.raises(RuntimeError, match='boom'):
        plugin_db.table.search_restricted(
            raising_predicate,
            TEAM_ALLOWED,
            on_error='raise',
            access_log=log,
        )

    assert log.paths(doc_id=4) == [
        'meta',
        'meta.owner',
        'meta.owner.team',
        'kind',
    ]
    assert any(
        event.kind == 'error' and event.error_type == 'RuntimeError'
        for event in log.events
    )


def mutating_predicate(doc):
    # Exercise ordinary mutation syntax on the document the plugin gets.
    doc['name'] = 'TAMPERED'
    doc['new_field'] = {'nested': [1, 2]}
    doc['profile']['level'] = 9999
    doc['profile']['city'] = 'NOWHERE'
    doc['tags'].append('injected-tag')
    doc['tags'][0] = 'rewritten'
    doc['scores'].extend([999])
    doc['meta']['owner']['team'] = 'hacked'
    del doc['status']
    del doc['meta']['owner']['region']
    return True


def test_predicate_mutations_never_reach_storage_file(plugin_db):
    before_bytes = plugin_db.path.read_bytes()
    log = AccessLog()
    result = plugin_db.table.search_restricted(
        mutating_predicate, allowed_fields=None, access_log=log
    )

    # The predicate ran to completion for every document.
    assert result.doc_ids == [1, 2, 3, 4]

    # The storage file is byte-for-byte unchanged.
    assert plugin_db.path.read_bytes() == before_bytes

    # The parsed file still contains the original fixture data.
    on_disk = json.loads(plugin_db.path.read_text(encoding='utf-8'))
    assert [on_disk['plugins'][str(i)] for i in range(1, 5)] == FIXTURE_DOCS

    # Reopening the database through a fresh handle proves persistence.
    reopened = TinyDB(str(plugin_db.path), storage=JSONStorage)
    try:
        reopened_docs = [
            dict(doc) for doc in reopened.table('plugins').all()
        ]
        assert reopened_docs == FIXTURE_DOCS
    finally:
        reopened.close()

    # Mutation attempts are audited as well.
    mutations = {
        (event.path_text, event.message)
        for event in log.events
        if event.kind == 'mutation'
    }
    assert ('name', 'setitem') in mutations
    assert ('profile.level', 'setitem') in mutations
    assert ('profile.city', 'setitem') in mutations
    assert ('tags', 'append') in mutations
    assert ('scores', 'extend') in mutations
    assert ('status', 'delitem') in mutations
    assert ('meta.owner.region', 'delitem') in mutations
    assert ('meta.owner.team', 'setitem') in mutations


def secret_reader(doc):
    return doc['secret']['token'] == 'topsecret'


def test_unapproved_field_is_denied_and_logged(plugin_db):
    log = AccessLog()
    result = plugin_db.table.search_restricted(
        secret_reader, ['name'], access_log=log
    )

    assert result.doc_ids == []
    assert len(result.errors) == 4
    assert all(
        evaluation.error_type == 'RestrictedAccessError'
        for evaluation in result.errors
    )

    denied = [event for event in log.events if event.kind == 'denied']
    assert [(event.doc_id, event.path_text, event.allowed) for event in denied] == [
        (1, 'secret', False),
        (2, 'secret', False),
        (3, 'secret', False),
        (4, 'secret', False),
    ]

    for doc_id in range(1, 5):
        doc_kinds = [event.kind for event in log.events if event.doc_id == doc_id]
        assert 'denied' in doc_kinds
        assert doc_kinds[-1] == 'error'

    # The storage file is untouched by denied reads too.
    on_disk = json.loads(plugin_db.path.read_text(encoding='utf-8'))
    assert on_disk['plugins']['1']['name'] == 'alpha'


def test_denial_in_raise_mode_uses_dedicated_error(plugin_db):
    log = AccessLog()
    with pytest.raises(RestrictedAccessError) as exc_info:
        plugin_db.table.search_restricted(
            secret_reader, ['name'], on_error='raise', access_log=log
        )
    assert exc_info.value.path_text == 'secret'
    assert any(
        event.kind == 'denied' and event.path_text == 'secret'
        for event in log.events
    )


def test_approved_simple_field_selects_all(plugin_db):
    result = plugin_db.table.search_restricted(
        lambda doc: bool(doc['name']), ['name']
    )
    assert result.doc_ids == [1, 2, 3, 4]
    assert result.access_log.paths() == ['name'] * 4


def test_path_normalization_and_rendering():
    from tinydb.restricted import format_path, normalize_path

    assert normalize_path('profile.city') == ('profile', 'city')
    assert normalize_path('tags[0]') == ('tags', 0)
    assert normalize_path('items[2].name') == ('items', 2, 'name')
    assert normalize_path(('meta', 'owner', 'team')) == (
        'meta', 'owner', 'team'
    )
    assert format_path(('profile', 'city')) == 'profile.city'
    assert format_path(('tags', 0, 'name')) == 'tags[0].name'
    assert format_path(()) == '<root>'


def test_tuple_path_allowlist(plugin_db):
    result = plugin_db.table.search_restricted(
        lambda doc: doc['profile']['city'] == 'Shanghai',
        [('profile', 'city')],
    )
    assert result.doc_ids == [1, 4]
    assert result.access_log.paths(doc_id=1) == ['profile', 'profile.city']


def test_bracket_index_allowlist_and_out_of_range_record(plugin_db):
    result = plugin_db.table.search_restricted(
        lambda doc: doc['tags'][0] == 'python',
        ['tags[0]'],
    )
    assert result.doc_ids == [1, 3]

    missing = [event for event in result.access_log.events if event.kind == 'missing']
    assert [event.doc_id for event in missing] == [4]
    assert missing[0].path_text == 'tags[0]'

    assert [evaluation.doc_id for evaluation in result.errors] == [4]
    assert result.errors[0].error_type == 'IndexError'


def test_guarded_containers_are_independent_copies():
    source = {'profile': {'level': 1}, 'tags': ['a', 'b']}
    log = AccessLog()
    context = _Context(log=log, allowlist=FieldAllowlist(None), doc_id=1)

    guarded = RestrictedDocument(source, context)
    guarded['profile']['level'] = 42
    guarded['tags'].append('c')
    guarded['new'] = {'k': 1}
    del guarded['profile']

    # The source document is completely untouched.
    assert source == {'profile': {'level': 1}, 'tags': ['a', 'b']}
    # The guarded copy behaves like a normal mutable document.
    assert guarded['tags'] == ['a', 'b', 'c']
    assert 'profile' not in guarded
    assert isinstance(guarded['new'], RestrictedDocument)


def test_memory_storage_tinydb_forwarding_and_reusable_query():
    db = TinyDB(storage=MemoryStorage)
    db.insert_multiple([
        {'name': 'a', 'nested': {'v': 1}, 'items': [1]},
        {'name': 'b', 'nested': {'v': 2}, 'items': [2]},
    ])

    log = AccessLog()
    result = db.search_restricted(
        lambda doc: doc['nested']['v'] > 1,
        ['nested.v'],
        access_log=log,
    )
    assert result.doc_ids == [2]
    assert log.paths(doc_id=1) == ['nested', 'nested.v']
    assert log.paths(doc_id=2) == ['nested', 'nested.v']
    assert log.paths() == ['nested', 'nested.v'] * 2

    # TinyDB forwards the method to the default table; the alias exists too.
    assert callable(db.restricted_search)

    # Standalone entry point and the tinydb.restricted_query shim module.
    standalone = restricted_query(
        db.table('_default'),
        lambda doc: doc['name'] == 'a',
        ['name'],
    )
    assert standalone.doc_ids == [1]
    assert ShimAccessLog is AccessLog
    # The compatibility module is itself callable and forwards the entry.
    shim_result = restricted_query_shim(
        db.table('_default'),
        lambda doc: doc['name'] == 'b',
        ['name'],
    )
    assert shim_result.doc_ids == [2]
    assert isinstance(shim_result, list)
    assert shim_result[0].doc_id == 2

    reusable = RestrictedQuery(
        lambda doc: doc['items'][0] == 2, ['items[0]']
    )
    assert reusable.search(db.table('_default')).doc_ids == [2]
    assert reusable(db.table('_default')).doc_ids == [2]

    db.close()


def test_existing_query_api_and_cache_unaffected(plugin_db):
    table = plugin_db.table

    active = Query().status == 'active'
    assert [doc.doc_id for doc in table.search(active)] == [1, 3, 4]

    high_level = Query().profile.level >= 5
    assert [doc.doc_id for doc in table.search(high_level)] == [1, 3]

    first = table.search(active)
    second = table.search(active)
    assert [doc.doc_id for doc in first] == [doc.doc_id for doc in second]

    # The restricted entry does not use or populate the Query cache.
    assert len(table._query_cache) == 2

    # The original Query API still evaluates directly as before.
    assert active(FIXTURE_DOCS[0]) is True
    assert high_level(FIXTURE_DOCS[1]) is False
