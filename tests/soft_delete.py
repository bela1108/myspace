import threading

from peewee import JOIN
from peewee import CharField
from peewee import ForeignKeyField
from peewee import SqliteDatabase
from peewee import TextField
from playhouse.soft_delete import RETENTION_LEGAL
from playhouse.soft_delete import RETENTION_STANDARD
from playhouse.soft_delete import RetentionError
from playhouse.soft_delete import SoftDeleteModel

from .base import ModelTestCase
from .base import get_in_memory_db


db = get_in_memory_db()


class SDBase(SoftDeleteModel):
    class Meta:
        database = db


class SDUser(SDBase):
    username = CharField()


class SDDoc(SDBase):
    title = CharField()
    content = TextField(default='')
    owner = ForeignKeyField(SDUser, backref='docs')


class SDNote(SDBase):
    doc = ForeignKeyField(SDDoc, backref='notes')
    text = TextField(default='')


class TestSoftDeleteQueryGeneration(ModelTestCase):
    requires = [SDUser, SDDoc, SDNote]

    def setUp(self):
        super(TestSoftDeleteQueryGeneration, self).setUp()
        self.user = SDUser.create(username='alice')
        self.active = SDDoc.create(title='active', content='public',
                                   owner=self.user)
        self.revoked = SDDoc.create(title='revoked', content='secret',
                                    owner=self.user)
        self.note = SDNote.create(doc=self.revoked, text='note on revoked')
        self.revoked.revoke()

    def test_public_select_hides_revoked(self):
        self.assertEqual([d.title for d in SDDoc.select()], ['active'])
        self.assertEqual(SDDoc.select().count(), 1)
        self.assertRaises(SDDoc.DoesNotExist,
                             lambda: SDDoc.get_by_id(self.revoked.id))
        self.assertEqual(SDDoc.get_with_revoked(self.revoked.id).title,
                         'revoked')

    def test_select_with_revoked_sees_everything(self):
        titles = sorted(d.title for d in SDDoc.select_with_revoked())
        self.assertEqual(titles, ['active', 'revoked'])

    def test_retained_view_masks_revoked_content(self):
        rows = {d.id: d for d in SDDoc.select_retained()}
        active, revoked = rows[self.active.id], rows[self.revoked.id]

        self.assertFalse(active.is_content_masked)
        self.assertEqual(active.content, 'public')

        self.assertTrue(revoked.is_content_masked)
        self.assertIsNone(revoked.title)
        self.assertIsNone(revoked.content)
        self.assertIsNone(revoked.owner_id)
        self.assertIsNotNone(revoked.revoked_at)
        self.assertEqual(len(revoked.revoked_digest), 64)

        ident = revoked.minimal_identifier()
        self.assertEqual(ident['pk'], self.revoked.id)
        self.assertEqual(ident['retention'], RETENTION_STANDARD)
        self.assertEqual(ident['digest'], revoked.revoked_digest)

    def test_backref_excludes_revoked(self):
        self.assertEqual([d.id for d in self.user.docs], [self.active.id])
        all_docs = (SDDoc.select_with_revoked()
                    .where(SDDoc.owner == self.user))
        self.assertEqual(sorted(d.id for d in all_docs),
                         sorted([self.active.id, self.revoked.id]))

    def test_inner_join_excludes_revoked(self):
        notes = list(SDNote.select().join(SDDoc))
        self.assertEqual(notes, [])
        notes = list(SDNote.select_with_revoked().join(SDDoc))
        self.assertEqual([n.id for n in notes], [self.note.id])

    def test_left_join_keeps_source_hides_revoked_target(self):
        query = (SDNote.select(SDNote, SDDoc)
                 .join(SDDoc, JOIN.LEFT_OUTER))
        (note,) = list(query)
        self.assertEqual(note.id, self.note.id)
        self.assertIsNone(note.doc)

    def test_fk_lazy_load_hides_revoked(self):
        note = SDNote.get_by_id(self.note.id)
        self.assertRaises(SDDoc.DoesNotExist, lambda: note.doc)
        # The raw foreign-key value is still available.
        self.assertEqual(note.doc_id, self.revoked.id)

    def test_join_on_clause_contains_revoked_predicate(self):
        query = SDNote.select().join(SDDoc)
        sql, _ = query.sql()
        self.assertIn('"t2"."revoked_at" IS NULL', sql)


class TestSoftDeleteTransitions(ModelTestCase):
    requires = [SDUser, SDDoc, SDNote]

    def setUp(self):
        super(TestSoftDeleteTransitions, self).setUp()
        self.user = SDUser.create(username='alice')
        self.doc = SDDoc.create(title='doc', content='secret',
                                owner=self.user)

    def test_revoke_is_atomic_compare_and_set(self):
        self.assertTrue(self.doc.revoke())
        self.assertIsNotNone(self.doc.revoked_at)
        self.assertIsNotNone(self.doc.revoked_digest)
        # A second revoke (e.g. a racing connection) loses the race.
        self.assertFalse(self.doc.revoke())

    def test_restore_is_atomic_compare_and_set(self):
        self.doc.revoke()
        self.assertTrue(self.doc.restore())
        self.assertIsNone(self.doc.revoked_at)
        self.assertIsNone(self.doc.revoked_digest)
        self.assertFalse(self.doc.restore())
        self.assertEqual([d.id for d in SDDoc.select()], [self.doc.id])

    def test_revoke_unsaved_raises(self):
        self.assertRaises(RetentionError, SDDoc(title='x').revoke)
        self.assertRaises(RetentionError, SDDoc(title='x').restore)

    def test_revoke_with_retention_class(self):
        self.assertTrue(self.doc.revoke(retention=RETENTION_LEGAL))
        self.assertEqual(self.doc.retention, RETENTION_LEGAL)
        self.assertRaises(ValueError,
                             lambda: SDDoc.create(
                                 title='y', owner=self.user).revoke('bogus'))

    def test_legal_hold_roundtrip(self):
        self.assertTrue(self.doc.place_legal_hold())
        self.assertEqual(SDDoc.get_with_revoked(self.doc.id).retention,
                         RETENTION_LEGAL)
        self.assertTrue(self.doc.release_legal_hold())
        self.assertEqual(SDDoc.get_with_revoked(self.doc.id).retention,
                         RETENTION_STANDARD)

    def test_concurrent_restore_two_connections(self):
        import tempfile
        path = tempfile.mktemp(suffix='.db', prefix='peewee-sd-')
        race_db = SqliteDatabase(path, pragmas={'busy_timeout': 30000})
        results = []
        barrier = threading.Barrier(2)

        with SDDoc.bind_ctx(race_db):
            race_db.create_tables([SDUser, SDDoc])
            owner = SDUser.create(username='racer')
            doc = SDDoc.create(title='race', owner=owner)
            doc.revoke()
            doc_id = doc.id

            def worker():
                # Each thread gets its own SQLite connection.
                with race_db.connection_context():
                    barrier.wait()
                    results.append(SDDoc.get_with_revoked(doc_id).restore())

            threads = [threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            # Exactly one of the racing restores wins.
            self.assertEqual(sorted(results), [False, True])
            self.assertIsNone(SDDoc.get_with_revoked(doc_id).revoked_at)
        race_db.close()


class TestSoftDeleteWriteGuards(ModelTestCase):
    requires = [SDUser, SDDoc, SDNote]

    def setUp(self):
        super(TestSoftDeleteWriteGuards, self).setUp()
        self.user = SDUser.create(username='alice')
        self.doc = SDDoc.create(title='doc', content='secret',
                                owner=self.user)

    def test_direct_update_of_policy_fields_rejected(self):
        for field in ('revoked_at', 'retention', 'revoked_digest'):
            self.assertRaises(
                RetentionError,
                lambda: SDDoc.update(**{field: None}))
        # Ordinary fields are unaffected.
        query = SDDoc.update(title='renamed')
        self.assertEqual(query.execute(), 1)

    def test_bulk_delete_rejected(self):
        self.assertRaises(RetentionError, SDDoc.delete)
        self.assertRaises(RetentionError,
                             lambda: SDDoc.delete_by_id(self.doc.id))

    def test_delete_instance_revokes_instead(self):
        self.assertEqual(self.doc.delete_instance(), 1)
        self.assertEqual(SDDoc.select().count(), 0)
        self.assertEqual(SDDoc.select_with_revoked().count(), 1)
        # Deleting an already-revoked instance is a no-op.
        self.assertEqual(self.doc.delete_instance(), 0)

    def test_save_rejects_policy_field_changes(self):
        doc = SDDoc.get_by_id(self.doc.id)
        doc.retention = RETENTION_LEGAL
        self.assertRaises(RetentionError, doc.save)

        doc = SDDoc.get_by_id(self.doc.id)
        doc.title = 'fine'
        self.assertEqual(doc.save(), 1)

    def test_save_rejects_masked_instance(self):
        self.doc.revoke()
        (masked,) = [d for d in SDDoc.select_retained()
                     if d.id == self.doc.id]
        self.assertRaises(RetentionError, masked.save)


class TestSoftDeletePurge(ModelTestCase):
    requires = [SDUser, SDDoc, SDNote]

    def setUp(self):
        super(TestSoftDeletePurge, self).setUp()
        self.user = SDUser.create(username='alice')
        self.chain_doc = SDDoc.create(title='chain-doc', owner=self.user)
        self.plain_doc = SDDoc.create(title='plain-doc', owner=self.user)
        self.note = SDNote.create(doc=self.chain_doc, text='legal note')
        self.user.revoke()
        self.chain_doc.revoke()
        self.plain_doc.revoke()
        self.note.revoke()

    def test_purge_removes_unprotected_revoked_rows(self):
        self.assertEqual(SDDoc.purge(), 2)
        self.assertEqual(SDDoc.select_with_revoked().count(), 0)
        # Other models are never touched.
        self.assertEqual(SDNote.select_with_revoked().count(), 1)

    def test_purge_dry_run(self):
        self.assertEqual(SDDoc.purge(dry_run=True), 2)
        self.assertEqual(SDDoc.select_with_revoked().count(), 2)

    def test_committed_legal_chain_survives_purge(self):
        self.note.place_legal_hold()

        # The legal note anchors the chain: note -> doc -> user.
        self.assertEqual(SDDoc.purge(), 1)  # only plain_doc is erased
        self.assertEqual(SDUser.purge(), 0)
        self.assertEqual(SDNote.purge(), 0)

        remaining = sorted(d.title for d in SDDoc.select_with_revoked())
        self.assertEqual(remaining, ['chain-doc'])
        self.assertEqual(SDUser.select_with_revoked().count(), 1)

        # Once the legal duty is explicitly released, cleanup proceeds.
        self.note.release_legal_hold()
        self.assertEqual(SDDoc.purge(), 1)
        self.assertEqual(SDUser.purge(), 1)
        self.assertEqual(SDNote.purge(), 1)
        self.assertEqual(SDDoc.select_with_revoked().count(), 0)

    def test_uncommitted_legal_hold_does_not_protect(self):
        try:
            with self.database.atomic():
                self.note.place_legal_hold()
                raise RuntimeError('rollback')
        except RuntimeError:
            pass
        # The rolled-back legal hold anchors nothing.
        self.assertEqual(SDDoc.purge(), 2)
        self.assertEqual(SDNote.purge(), 1)

    def test_legal_row_itself_is_never_purged(self):
        self.note.place_legal_hold()
        self.assertEqual(SDNote.purge(), 0)
        self.assertEqual(SDNote.select_with_revoked().count(), 1)
