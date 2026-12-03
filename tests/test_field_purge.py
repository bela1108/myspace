"""
Tests for optional field-level purging with persisted tombstones.

Covers the archive-service scenario: entries are recorded before the purge,
public status is updated afterwards (including stale default values), and
the state is inspected again through the caching middleware and after
reopening the storage.
"""

import json

import pytest

from tinydb import TinyDB, TombstoneViolation, where
from tinydb.middlewares import CachingMiddleware
from tinydb.storages import JSONStorage, MemoryStorage
from tinydb.table import Document


ALICE_SSN = '110101199001011234'
ALICE_EMAIL = 'alice.secret@example.com'
BOB_SSN = '220202199202022234'
BOB_PHONE = '13900000002'

OLD_DEFAULT_SSN = '000-00-0000'
OLD_DEFAULT_EMAIL = 'default@archive.invalid'
HOLD_MARKER = '[LEGAL-HOLD-REDACTED]'


def _insert_archive(table):
    alice_id = table.insert({
        'name': 'Alice',
        'status': 'active',
        'ssn': ALICE_SSN,
        'email': ALICE_EMAIL,
        'phone': '13800000001',
    })
    bob_id = table.insert({
        'name': 'Bob',
        'status': 'active',
        'ssn': BOB_SSN,
        'phone': BOB_PHONE,
        'email': 'bob@example.com',
    })
    return alice_id, bob_id


def test_purge_fields_removes_values_and_records_tombstones():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('archive')
    alice_id, _ = _insert_archive(table)

    affected = table.purge_fields(
        ['ssn', 'email'], doc_ids=[alice_id], reason='privacy-request'
    )
    assert affected == [alice_id]

    document = table.get(doc_id=alice_id)
    assert 'ssn' not in document
    assert 'email' not in document
    # Public fields and non-purged sensitive-adjacent fields stay visible.
    assert document['name'] == 'Alice'
    assert document['status'] == 'active'
    assert document['phone'] == '13800000001'

    ledger = table.tombstones()
    assert list(ledger) == [alice_id]
    records = ledger[alice_id]
    assert list(records) == ['ssn', 'email']
    assert records['ssn']['mode'] == 'remove'
    assert records['ssn']['reason'] == 'privacy-request'
    assert records['ssn']['legal_hold'] is False
    assert records['ssn']['blocked_resurrections'] == 0
    assert records['ssn']['last_blocked_at'] is None
    assert isinstance(records['ssn']['purged_at'], str)

    assert table.is_tombstoned(alice_id, 'ssn')
    assert table.is_tombstoned(alice_id, 'email')
    assert not table.is_tombstoned(alice_id, 'phone')
    assert table.tombstone_fields(alice_id) == ['ssn', 'email']

    # A query-scoped purge works as well.
    table.purge_fields('phone', cond=where('name') == 'Alice')
    assert 'phone' not in table.get(doc_id=alice_id)
    assert table.is_tombstoned(alice_id, 'phone')


def test_purge_fields_validates_arguments():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('archive')
    doc_id = table.insert({'ssn': 'x'})

    with pytest.raises(ValueError, match='at least one'):
        table.purge_fields([])
    with pytest.raises(ValueError, match='at least one'):
        table.purge_fields('')
    with pytest.raises(ValueError, match='reserved'):
        table.purge_fields('__tinydb_tombstones__', doc_ids=[doc_id])
    # Missing document IDs are silently skipped.
    assert table.purge_fields('ssn', doc_ids=[999]) == []
    assert table.is_tombstoned(doc_id, 'ssn') is False


def test_legal_hold_records_placeholder():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('archive')
    _, bob_id = _insert_archive(table)

    table.purge_fields(
        ['ssn', 'phone'],
        doc_ids=[bob_id],
        reason='retention-case-2026-007',
        legal_hold=True,
        placeholder=HOLD_MARKER,
    )

    document = table.get(doc_id=bob_id)
    assert document['ssn'] == HOLD_MARKER
    assert document['phone'] == HOLD_MARKER
    assert document['status'] == 'active'

    records = table.tombstones(doc_ids=[bob_id])[bob_id]
    for field_name in ('ssn', 'phone'):
        record = records[field_name]
        assert record['legal_hold'] is True
        assert record['mode'] == 'placeholder'
        assert record['placeholder'] == HOLD_MARKER
        assert record['reason'] == 'retention-case-2026-007'

    # An explicit ``None`` placeholder is preserved as a null placeholder.
    table.purge_fields(['email'], doc_ids=[bob_id], placeholder=None)
    assert table.get(doc_id=bob_id)['email'] is None
    records_email = table.tombstones(doc_ids=[bob_id])[bob_id]['email']
    assert records_email['mode'] == 'placeholder'
    assert records_email['placeholder'] is None


def test_update_with_stale_defaults_cannot_restore_sensitive_fields():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('archive')
    alice_id, _ = _insert_archive(table)
    table.purge_fields(['ssn', 'email'], doc_ids=[alice_id])

    updated = table.update(
        {
            'status': 'published',
            'ssn': OLD_DEFAULT_SSN,
            'email': OLD_DEFAULT_EMAIL,
        },
        doc_ids=[alice_id],
    )
    assert updated == [alice_id]

    document = table.get(doc_id=alice_id)
    # Public status is updated normally...
    assert document['status'] == 'published'
    # ...while the old default sensitive values never come back.
    assert 'ssn' not in document
    assert 'email' not in document

    records = table.tombstones(doc_ids=[alice_id])[alice_id]
    assert records['ssn']['blocked_resurrections'] == 1
    assert records['email']['blocked_resurrections'] == 1
    assert records['ssn']['last_blocked_at'] is not None

    # A second, query-scoped attempt is blocked again and audited.
    table.update(
        {'status': 'archived', 'ssn': 'another-old-value'},
        cond=where('name') == 'Alice',
    )
    document = table.get(doc_id=alice_id)
    assert document['status'] == 'archived'
    assert 'ssn' not in document
    assert table.tombstones(doc_ids=[alice_id])[alice_id]['ssn'][
        'blocked_resurrections'
    ] == 2


def test_upsert_cannot_restore_purged_fields():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('archive')
    alice_id, bob_id = _insert_archive(table)
    table.purge_fields(['ssn', 'phone'], doc_ids=[bob_id],
                       legal_hold=True, placeholder=HOLD_MARKER)
    table.purge_fields(['ssn'], doc_ids=[alice_id])

    # Upsert matching an existing document updates public fields but the
    # sealed fields stay at their placeholder / absent state.
    table.upsert(
        {
            'name': 'Bob',
            'status': 'retained-public',
            'ssn': '999-99-9999',
            'phone': '1234567890',
            'email': 'bob-new@example.com',
        },
        cond=where('name') == 'Bob',
    )
    bob = table.get(doc_id=bob_id)
    assert bob['status'] == 'retained-public'
    assert bob['ssn'] == HOLD_MARKER
    assert bob['phone'] == HOLD_MARKER
    # A non-tombstoned field in the upsert payload is applied.
    assert bob['email'] == 'bob-new@example.com'
    bob_records = table.tombstones(doc_ids=[bob_id])[bob_id]
    assert bob_records['ssn']['blocked_resurrections'] == 1
    assert bob_records['phone']['blocked_resurrections'] == 1

    # Upsert via a Document carrying a doc_id routes through update too.
    table.upsert(Document(
        {'status': 'document-upsert', 'ssn': OLD_DEFAULT_SSN},
        doc_id=alice_id,
    ))
    alice = table.get(doc_id=alice_id)
    assert alice['status'] == 'document-upsert'
    assert 'ssn' not in alice

    # Upsert without a match still inserts a fresh public document.
    new_ids = table.upsert({'name': 'Carol', 'status': 'new'},
                           cond=where('name') == 'Carol')
    assert new_ids == [3]
    assert table.get(doc_id=3)['name'] == 'Carol'


def test_callable_update_and_update_multiple_are_guarded():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('archive')
    alice_id, _ = _insert_archive(table)
    table.purge_fields(['ssn'], doc_ids=[alice_id])

    # Callable updates mutate the raw document in place; the final sweep
    # still removes the restored field.
    table.update(
        lambda document: document.update({
            'ssn': 'callable-restore',
            'status': 'callable-updated',
        }),
        doc_ids=[alice_id],
    )
    document = table.get(doc_id=alice_id)
    assert document['status'] == 'callable-updated'
    assert 'ssn' not in document
    assert table.tombstones(doc_ids=[alice_id])[alice_id]['ssn'][
        'blocked_resurrections'
    ] == 1

    table.update_multiple([
        ({'ssn': 'multi-restore', 'status': 'multi-updated'},
         where('name') == 'Alice'),
    ])
    document = table.get(doc_id=alice_id)
    assert document['status'] == 'multi-updated'
    assert 'ssn' not in document
    assert table.tombstones(doc_ids=[alice_id])[alice_id]['ssn'][
        'blocked_resurrections'
    ] == 2


def test_tombstone_ledger_filters():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('archive')
    alice_id, bob_id = _insert_archive(table)
    table.purge_fields(['ssn'], doc_ids=[alice_id, bob_id])

    assert set(table.tombstones(doc_ids=[alice_id])) == {alice_id}
    assert set(table.tombstones(cond=where('status') == 'active')) == {
        alice_id, bob_id,
    }
    table.update({'status': 'published'}, doc_ids=[alice_id])
    assert set(table.tombstones(cond=where('status') == 'published')) == {
        alice_id,
    }


@pytest.mark.parametrize('storage_factory', [
    lambda: TinyDB(storage=MemoryStorage),
    lambda: TinyDB(storage=CachingMiddleware(MemoryStorage)),
])
def test_lifecycle_with_memory_and_caching_middleware(storage_factory):
    db = storage_factory()
    table = db.table('archive')
    alice_id, bob_id = _insert_archive(table)

    table.purge_fields(['ssn', 'email'], doc_ids=[alice_id],
                       reason='erasure')
    table.purge_fields(['ssn', 'phone'], doc_ids=[bob_id],
                       legal_hold=True, placeholder=HOLD_MARKER)
    table.update(
        {'status': 'published', 'ssn': OLD_DEFAULT_SSN,
         'email': OLD_DEFAULT_EMAIL},
        doc_ids=[alice_id],
    )
    table.upsert(
        {'name': 'Bob', 'status': 'retained', 'ssn': 'x', 'phone': 'y'},
        cond=where('name') == 'Bob',
    )

    # The caching middleware may hold the whole database graph; it must not
    # contain any original or default sensitive value.
    cache = getattr(db._storage, 'cache', None)
    if cache is not None:
        cache_blob = json.dumps(cache, ensure_ascii=False, default=str)
        for secret in (ALICE_SSN, ALICE_EMAIL, BOB_SSN, BOB_PHONE,
                       OLD_DEFAULT_SSN, OLD_DEFAULT_EMAIL):
            assert secret not in cache_blob

    assert table.get(doc_id=alice_id)['status'] == 'published'
    assert 'ssn' not in table.get(doc_id=alice_id)
    assert table.get(doc_id=bob_id)['ssn'] == HOLD_MARKER
    ledger = table.tombstones()
    assert ledger[alice_id]['ssn']['blocked_resurrections'] == 1
    assert ledger[bob_id]['phone']['legal_hold'] is True
    db.close()


def test_json_cached_lifecycle_survives_close_and_reopen(tmp_path):
    path = tmp_path / 'archive.db'
    db = TinyDB(path, storage=CachingMiddleware(JSONStorage))
    table = db.table('archive')
    alice_id, bob_id = _insert_archive(table)

    # Clear before the later update, exactly like the archive runbook.
    table.purge_fields(['ssn', 'email'], doc_ids=[alice_id],
                       reason='privacy-request')
    table.purge_fields(['ssn', 'phone'], doc_ids=[bob_id],
                       reason='legal-retention', legal_hold=True,
                       placeholder=HOLD_MARKER)

    # Post-clear update carrying old defaults + an upsert.
    table.update(
        {'status': 'published', 'ssn': OLD_DEFAULT_SSN,
         'email': OLD_DEFAULT_EMAIL},
        doc_ids=[alice_id],
    )
    table.upsert(
        {'name': 'Bob', 'status': 'retained-public',
         'ssn': '999-99-9999', 'phone': '1234567890'},
        cond=where('name') == 'Bob',
    )
    db.close()  # flushes the CachingMiddleware to the JSON file

    raw = path.read_text(encoding='utf-8')
    for secret in (ALICE_SSN, ALICE_EMAIL, BOB_SSN, BOB_PHONE,
                   OLD_DEFAULT_SSN, OLD_DEFAULT_EMAIL, '999-99-9999',
                   '1234567890'):
        assert secret not in raw
    assert HOLD_MARKER in raw
    assert 'privacy-request' in raw and 'legal-retention' in raw

    # Reopen with the caching middleware (the production-style setup).
    reopened = TinyDB(path, storage=CachingMiddleware(JSONStorage))
    reopened_table = reopened.table('archive')

    alice = reopened_table.get(doc_id=alice_id)
    bob = reopened_table.get(doc_id=bob_id)
    assert alice['status'] == 'published'
    assert 'ssn' not in alice and 'email' not in alice
    assert bob['status'] == 'retained-public'
    assert bob['ssn'] == HOLD_MARKER and bob['phone'] == HOLD_MARKER

    ledger = reopened_table.tombstones()
    assert ledger[alice_id]['ssn']['mode'] == 'remove'
    assert ledger[alice_id]['ssn']['blocked_resurrections'] == 1
    assert ledger[bob_id]['ssn']['legal_hold'] is True

    # Enforcement stays active after restart: another stale write is blocked.
    reopened_table.update(
        {'status': 'archived-final', 'ssn': 'post-restart-secret'},
        doc_ids=[alice_id],
    )
    assert reopened_table.get(doc_id=alice_id)['status'] == 'archived-final'
    assert 'ssn' not in reopened_table.get(doc_id=alice_id)
    reopened.close()

    assert 'post-restart-secret' not in path.read_text(encoding='utf-8')

    # A plain JSONStorage reopen reads the same tombstones.
    plain = TinyDB(path, storage=JSONStorage)
    plain_table = plain.table('archive')
    assert plain_table.is_tombstoned(alice_id, 'ssn')
    assert plain_table.is_tombstoned(bob_id, 'phone')
    assert 'ssn' not in plain_table.get(doc_id=alice_id)
    plain.close()


def test_strict_guard_raises_without_persisting_restore(tmp_path):
    path = tmp_path / 'strict.db'
    db = TinyDB(path, storage=JSONStorage)
    table = db.table('archive', tombstone_guard='raise')
    doc_id = table.insert({'name': 'Alice', 'status': 'active',
                          'ssn': ALICE_SSN})
    table.purge_fields(['ssn'], doc_ids=[doc_id])

    with pytest.raises(TombstoneViolation) as exc_info:
        table.update({'status': 'published', 'ssn': OLD_DEFAULT_SSN},
                     doc_ids=[doc_id])
    assert exc_info.value.doc_id == doc_id
    assert exc_info.value.fields == ['ssn']
    db.close()

    reopened = TinyDB(path, storage=JSONStorage)
    reopened_table = reopened.table('archive')
    document = reopened_table.get(doc_id=doc_id)
    assert document['status'] == 'active'
    assert 'ssn' not in document
    reopened.close()


def test_invalid_guard_value_rejected():
    db = TinyDB(storage=MemoryStorage)
    with pytest.raises(ValueError, match='tombstone_guard'):
        db.table('archive', tombstone_guard='bogus')
