import pytest

from tinydb import TinyDB, where
from tinydb.table import Document, Table
from tinydb.scopes import AccessScope
from tinydb.scopes import ADMIN_SCOPE, PUBLIC_SCOPE
from tinydb.storages import MemoryStorage


class SharedMemoryStorage:
    def __init__(self, shared):
        self.shared = shared

    def read(self):
        return self.shared.memory

    def write(self, data):
        self.shared.memory = data

    def close(self):
        pass


def make_databases():
    shared = MemoryStorage()

    def storage_factory():
        return SharedMemoryStorage(shared)

    admin_db = TinyDB(storage=storage_factory)
    catalog_db = TinyDB(storage=storage_factory)
    return admin_db, catalog_db


def test_public_scope_cannot_match_or_overwrite_private_document():
    admin_db, catalog_db = make_databases()
    admin_table = admin_db.table('docs', access_scope=ADMIN_SCOPE)
    catalog_table = catalog_db.table('docs', access_scope=PUBLIC_SCOPE)
    catalog_admin_table = admin_db.table('docs', access_scope=PUBLIC_SCOPE)
    query = where('name') == 'catalog'

    admin_table.insert({
        'name': 'catalog',
        'body': 'public body',
        'visibility': 'public',
    })
    admin_table.insert({
        'name': 'catalog',
        'body': 'private body',
        'visibility': 'private',
    })

    expected_public_document = {
        'name': 'catalog',
        'body': 'public body',
        'visibility': 'public',
    }

    assert len(catalog_table) == 1
    assert catalog_table.search(query) == [expected_public_document]
    assert catalog_table.get(doc_id=2) is None
    assert catalog_table.get(doc_ids=[1, 2]) == [expected_public_document]
    assert catalog_table.contains(query)
    assert catalog_admin_table.all() == catalog_table.all()

    result = catalog_table.upsert({
        'name': 'catalog',
        'body': 'public body updated',
        'owner': 'cataloger',
    }, query)

    assert result == [1]
    expected_public_document.update({
        'name': 'catalog',
        'body': 'public body updated',
        'visibility': 'public',
        'owner': 'cataloger',
    })
    assert catalog_table.get(query) == expected_public_document
    assert catalog_admin_table.get(query) == expected_public_document
    assert admin_table.get(doc_id=2) == {
        'name': 'catalog',
        'body': 'private body',
        'visibility': 'private',
    }
    assert catalog_table.remove(doc_ids=[2]) == []
    assert admin_table.get(doc_id=2) is not None


def test_private_only_match_keeps_public_insert_behavior():
    admin_db, catalog_db = make_databases()
    admin_table = admin_db.table('docs', access_scope=ADMIN_SCOPE)
    catalog_table = catalog_db.table('docs', access_scope=PUBLIC_SCOPE)
    query = where('name') == 'catalog'

    admin_table.insert({
        'name': 'catalog',
        'body': 'private body',
        'visibility': 'private',
    })

    assert not catalog_table.contains(query)
    result = catalog_table.upsert({
        'name': 'catalog',
        'body': 'public body',
        'owner': 'cataloger',
    }, query)

    assert result == [2]
    assert catalog_table.all() == [{
        'name': 'catalog',
        'body': 'public body',
        'owner': 'cataloger',
    }]
    assert admin_table.get(doc_id=1) == {
        'name': 'catalog',
        'body': 'private body',
        'visibility': 'private',
    }

    with pytest.raises(
        ValueError,
        match='Document with ID 1 already exists',
    ):
        catalog_table.insert(Document({
            'name': 'catalog',
            'body': 'duplicate id',
            'visibility': 'public',
        }, 1))


def test_scoped_query_cache_is_partitioned_and_invalidated_together():
    admin_db, catalog_db = make_databases()
    admin_table = admin_db.table('docs', access_scope=ADMIN_SCOPE)
    catalog_table = admin_db.table('docs', access_scope=PUBLIC_SCOPE)
    other_catalog_table = catalog_db.table(
        'docs', access_scope=PUBLIC_SCOPE
    )
    query = where('name') == 'catalog'

    admin_table.insert({
        'name': 'catalog',
        'body': 'public body',
        'visibility': 'public',
    })
    admin_table.insert({
        'name': 'catalog',
        'body': 'private body',
        'visibility': 'private',
    })

    assert catalog_table.search(query) == [{
        'name': 'catalog',
        'body': 'public body',
        'visibility': 'public',
    }]
    assert admin_table.search(query) == [
        {
            'name': 'catalog',
            'body': 'public body',
            'visibility': 'public',
        },
        {
            'name': 'catalog',
            'body': 'private body',
            'visibility': 'private',
        },
    ]
    assert catalog_table._query_cache is admin_table._query_cache
    assert (PUBLIC_SCOPE, query) in catalog_table._query_cache
    assert (ADMIN_SCOPE, query) in admin_table._query_cache
    assert other_catalog_table.search(query) == catalog_table.search(query)

    catalog_table.update({'body': 'cached update'}, query)
    assert catalog_table._query_cache == {}
    assert admin_table._query_cache == {}
    assert admin_table.get(doc_id=2)['body'] == 'private body'


def test_admin_upsert_report_explains_hidden_match():
    admin_db, catalog_db = make_databases()
    admin_table = admin_db.table('docs', access_scope=ADMIN_SCOPE)
    catalog_table = catalog_db.table('docs', access_scope=PUBLIC_SCOPE)
    query = where('name') == 'catalog'

    admin_table.insert({
        'name': 'catalog',
        'body': 'private body',
        'visibility': 'private',
    })

    report = admin_table.explain_upsert(
        {'name': 'catalog', 'body': 'imported'},
        query,
    )

    assert report.action == 'insert'
    assert report.doc_ids == [1]
    assert report.reasons[0].visible is False
    assert report.reasons[0].reason == 'hidden from observed scope'

    with pytest.raises(PermissionError):
        catalog_table.explain_upsert(
            {'name': 'catalog', 'body': 'imported'},
            query,
        )

    report = admin_table.explain_upsert(Document({
        'name': 'catalog',
        'body': 'imported',
    }, 1))

    assert report.action == 'insert'
    assert report.doc_ids == [1]
    assert report.reasons[0].visible is False


def test_scope_keyword_alias_uses_the_same_table_view():
    db = TinyDB(storage=MemoryStorage)

    table = db.table('docs', scope=PUBLIC_SCOPE)

    assert table is db.table('docs', access_scope=PUBLIC_SCOPE)
    assert table.access_scope is PUBLIC_SCOPE

    with pytest.raises(ValueError, match='not both'):
        db.table('docs', scope=PUBLIC_SCOPE, access_scope=PUBLIC_SCOPE)


def test_custom_scope_predicate():
    db = TinyDB(storage=MemoryStorage)
    internal = AccessScope(
        name='internal',
        predicate=lambda document: (
            document.get('confidential') is not True
        ),
    )
    table = db.table('docs', scope=internal)

    table.insert({'name': 'visible', 'confidential': False})
    table.insert({'name': 'hidden', 'confidential': True})

    assert [document['name'] for document in table.all()] == ['visible']


def test_direct_table_construction_accepts_scope():
    storage = MemoryStorage()
    table = Table(storage, 'docs', scope=PUBLIC_SCOPE)

    table.insert({'name': 'public', 'visibility': 'public'})
    table.insert({'name': 'private', 'visibility': 'private'})

    assert [document['name'] for document in table.all()] == ['public']
