import unittest

from peewee import (
    BooleanField,
    CharField,
    ForeignKeyField,
    SqliteDatabase,
    Model,
)

from playhouse.retention import RetentionConflict, RetentionPlan


database = SqliteDatabase(':memory:')


class BaseModel(Model):
    class Meta:
        database = database


class Document(BaseModel):
    """An archived document whose retention period may have expired."""
    name = CharField()
    body = CharField()
    frozen = BooleanField(default=False)


class Testimony(BaseModel):
    """A statement that the review group can freeze."""
    document = ForeignKeyField(Document, backref='testimonies')
    body = CharField()
    frozen = BooleanField(default=False)


class CaseFile(BaseModel):
    """A review case; provides a second required (hard) foreign-key edge."""
    label = CharField()
    frozen = BooleanField(default=False)


class Reference(BaseModel):
    """Association row exercising nullable / required / cyclic FKs."""
    # Nullable: can be detached when the target is deleted.
    document = ForeignKeyField(Document, null=True, backref='references')
    # Required: either both survive together or both are deleted.
    testimony = ForeignKeyField(Testimony, backref='references')
    # Required second hard edge, used to anchor a row in a frozen component
    # while another hard edge points at a deletable component.
    case_file = ForeignKeyField(CaseFile, backref='references')
    # Self-referential, nullable: models cyclic graphs that must be retained.
    parent = ForeignKeyField('self', null=True, backref='children')


class ArchiveEntry(BaseModel):
    """A single archive can point at both an expired and a frozen object."""
    label = CharField()
    expired_document = ForeignKeyField(
        Document, null=True, backref='archive_slots')
    frozen_testimony = ForeignKeyField(
        Testimony, null=True, backref='archive_slots')


MODELS = [Document, Testimony, Reference, ArchiveEntry, CaseFile]


class RetentionTestCase(unittest.TestCase):
    def setUp(self):
        database.bind(MODELS, bind_refs=False, bind_backrefs=False)
        database.connect()
        database.create_tables(MODELS)

    def tearDown(self):
        database.drop_tables(MODELS)
        database.close()

    # -- helpers ----------------------------------------------------------
    def ids(self, model):
        return set(model.select().scalars())

    def build_fixture(self):
        # Expired document: plain content, eligible for deletion.
        expired_doc = Document.create(
            name='expired', body='expired body', frozen=False)
        # Frozen document whose body must survive.
        frozen_doc = Document.create(
            name='frozen-doc', body='frozen body', frozen=True)

        # A frozen testimony still pointing back at the expired document. The
        # testimony and the document it needs for review are both retained.
        frozen_tes = Testimony.create(
            document=expired_doc, body='frozen testimony', frozen=True)
        # A non-frozen testimony on the expired document: deleted with it.
        stale_tes = Testimony.create(
            document=expired_doc, body='stale', frozen=False)
        case_file = CaseFile.create(label='case', frozen=False)

        # Required-FK row on the frozen testimony: kept via the closure.
        kept_ref = Reference.create(
            document=expired_doc, testimony=frozen_tes,
            case_file=case_file, parent=None)
        # Required-FK row on the stale testimony: deleted with its testimony.
        stale_ref = Reference.create(
            document=expired_doc, testimony=stale_tes,
            case_file=case_file, parent=None)
        # Nullable cyclic edge retained because the root is frozen indirectly.
        cyclic_ref = Reference.create(
            document=frozen_doc, testimony=frozen_tes,
            case_file=case_file, parent=kept_ref)
        kept_ref.parent = cyclic_ref
        kept_ref.save()

        # An archive entry holding the expired object. Its nullable FK must be
        # detached once the expired document is removed.
        archive = ArchiveEntry.create(
            label='expired-only',
            expired_document=expired_doc,
            frozen_testimony=None)
        return {
            'expired_doc': expired_doc,
            'frozen_doc': frozen_doc,
            'frozen_tes': frozen_tes,
            'stale_tes': stale_tes,
            'kept_ref': kept_ref,
            'stale_ref': stale_ref,
            'cyclic_ref': cyclic_ref,
            'archive': archive,
        }

    # -- tests ------------------------------------------------------------
    def test_plan_distinguishes_delete_detach_retain(self):
        data = self.build_fixture()
        plan = RetentionPlan(database, expired=[data['expired_doc']])

        # The frozen testimony requires the expired document through a hard
        # edge, so the document is retained and the deletion request conflicts.
        self.assertIn((Testimony, data['frozen_tes'].id), plan.retain)
        self.assertIn((Document, data['expired_doc'].id), plan.retain)
        self.assertEqual(plan.delete, set())
        self.assertFalse(plan.is_executable)
        self.assertTrue(any(
            conflict.field is Testimony.document
            and conflict.source.id == data['frozen_tes'].id
            for conflict in plan.conflicts))

        # Once the hard dependency moves onto the frozen document, the expired
        # document becomes deletable and the plan is executable again.
        data['frozen_tes'].document = data['frozen_doc']
        data['frozen_tes'].save()
        data['stale_tes'].document = data['frozen_doc']
        data['stale_tes'].save()
        movable = RetentionPlan(database, expired=[data['expired_doc']])
        self.assertEqual(movable.conflicts, [])
        self.assertTrue(movable.is_executable)

    def test_archive_pointing_at_expired_and_frozen_object(self):
        data = self.build_fixture()
        # Move the frozen testimony's hard dependency off the expired document
        # so the expired document is deletable on its own.
        data['frozen_tes'].document = data['frozen_doc']
        data['frozen_tes'].save()
        data['stale_tes'].document = data['frozen_doc']
        data['stale_tes'].save()
        # Make the archive point at both an expired object and a frozen one.
        archive = data['archive']
        archive.frozen_testimony = data['frozen_tes']
        archive.save()

        plan = RetentionPlan(database, expired=[data['expired_doc']])

        # Both archive FKs are nullable soft edges, so the archive itself is
        # not part of the hard-edge closure. The frozen testimony is retained
        # by its frozen flag; the archive survives by detaching its pointer at
        # the deleted expired document while keeping the link to the frozen
        # testimony.
        self.assertIn((Testimony, data['frozen_tes'].id), plan.retain)
        self.assertIn((Document, data['expired_doc'].id), plan.delete)
        self.assertTrue(any(
            key == (ArchiveEntry, archive.id)
            and field is ArchiveEntry.expired_document
            for key, field in plan.detach))

        applied = plan.apply()
        row = ArchiveEntry.get_by_id(archive.id)
        self.assertIsNone(row.expired_document_id)
        self.assertEqual(row.frozen_testimony_id, data['frozen_tes'].id)
        self.assertEqual(
            Testimony.get_by_id(data['frozen_tes'].id).body,
            'frozen testimony')
        self.assertNotIn(data['expired_doc'].id, self.ids(Document))

    def test_delete_with_nullable_detach_and_cyclic_closure(self):
        data = self.build_fixture()
        # Drop the frozen testimony's link to the expired document and freeze
        # it standalone: now the expired document becomes deletable, while the
        # archive's nullable FK must be detached and cyclic refs retained.
        frozen_tes = data['frozen_tes']
        frozen_tes.document = data['frozen_doc']
        frozen_tes.save()
        data['kept_ref'].document = data['frozen_doc']
        data['kept_ref'].save()
        # Move every remaining hard dependency off the expired document so
        # only nullable (soft) pointers still reference it.
        data['stale_tes'].document = data['frozen_doc']
        data['stale_tes'].save()

        plan = RetentionPlan(database, expired=[data['expired_doc']])
        preview = plan.preview()

        # Only the expired document is deleted; every row that referenced it
        # did so through a nullable pointer that can be detached.
        self.assertIn((Document, data['expired_doc'].id), plan.delete)
        self.assertNotIn((Testimony, data['stale_tes'].id), plan.delete)
        self.assertNotIn((Reference, data['stale_ref'].id), plan.delete)

        # Both nullable pointers at the expired document are detached rather
        # than cascading into deletes.
        detach_fields = {(model, pk, name)
                         for model, pk, name in preview['detach']}
        self.assertIn(
            (ArchiveEntry.__name__, data['archive'].id,
             'expired_document'),
            detach_fields)
        self.assertIn(
            (Reference.__name__, data['stale_ref'].id, 'document'),
            detach_fields)

        # Frozen body and the cyclic relationship needed for review survive.
        for key in ((Document, data['frozen_doc'].id),
                    (Testimony, data['frozen_tes'].id),
                    (Reference, data['kept_ref'].id),
                    (Reference, data['cyclic_ref'].id)):
            self.assertIn(key, plan.retain)

        applied = plan.apply()
        self.assertEqual(applied.delete, plan.delete)

        # Verify the actually committed contents, not just the plan.
        self.assertEqual(self.ids(Document), {data['frozen_doc'].id})
        self.assertEqual(
            self.ids(Testimony),
            {data['frozen_tes'].id, data['stale_tes'].id})
        self.assertEqual(
            self.ids(Reference),
            {data['kept_ref'].id, data['cyclic_ref'].id,
             data['stale_ref'].id})

        archive = ArchiveEntry.get_by_id(data['archive'].id)
        self.assertIsNone(archive.expired_document_id)
        self.assertIsNone(archive.frozen_testimony_id)

        kept = Reference.get_by_id(data['kept_ref'].id)
        cyclic = Reference.get_by_id(data['cyclic_ref'].id)
        self.assertEqual(kept.parent_id, cyclic.id)
        self.assertEqual(cyclic.parent_id, kept.id)
        self.assertEqual(
            Testimony.get_by_id(data['frozen_tes'].id).body,
            'frozen testimony')
        self.assertEqual(
            Document.get_by_id(data['frozen_doc'].id).body, 'frozen body')

    def test_non_nullable_fk_from_retained_row_is_conflict(self):
        case_file = CaseFile.create(label='case', frozen=False)
        expired_doc = Document.create(name='expired', body='b', frozen=False)
        # A frozen testimony requires the expired document through the
        # non-nullable document FK, so the document is pinned inside the
        # hard-edge retention closure and cannot be deleted or detached.
        anchor = Testimony.create(
            document=expired_doc, body='anchor', frozen=True)
        Reference.create(
            document=None, testimony=anchor, case_file=case_file,
            parent=None)

        plan = RetentionPlan(database, expired=[expired_doc])
        self.assertIn((Testimony, anchor.id), plan.retain)
        self.assertIn((Document, expired_doc.id), plan.retain)
        self.assertNotIn((Document, expired_doc.id), plan.delete)
        self.assertTrue(any(
            conflict.field is Testimony.document
            and conflict.target.id == expired_doc.id
            for conflict in plan.conflicts))
        self.assertFalse(plan.is_executable)
        with self.assertRaises(RetentionConflict):
            plan.check()
        with self.assertRaises(RetentionConflict):
            plan.apply()
        self.assertIn(expired_doc.id, self.ids(Document))

    def test_apply_reevaluates_frozen_version_update(self):
        # Isolated fixture: an expired document, a non-frozen testimony and a
        # reference whose only link to the expired document is the nullable
        # Reference.document pointer. Nothing here is initially frozen.
        expired_doc = Document.create(name='expired', body='b', frozen=False)
        keep_doc = Document.create(name='keep', body='b', frozen=False)
        case_file = CaseFile.create(label='case', frozen=False)
        stale_tes = Testimony.create(
            document=keep_doc, body='stale', frozen=False)
        stale_ref = Reference.create(
            document=expired_doc, testimony=stale_tes,
            case_file=case_file, parent=None)

        plan = RetentionPlan(database, expired=[expired_doc])
        self.assertIn((Document, expired_doc.id), plan.delete)
        # The reference is kept alive by detaching its nullable pointer; the
        # testimony is untouched and therefore not part of any action.
        self.assertIn((Reference, stale_ref.id), {k for k, _ in plan.detach})
        self.assertNotIn((Testimony, stale_tes.id), plan.delete)

        observed = {}

        def freeze_stale(fresh, changed):
            # Reviewer freezes the testimony exactly once while applying.
            observed.setdefault('changes', []).append(changed)
            if not observed.get('froze'):
                row = Testimony.get_by_id(stale_tes.id)
                row.frozen = True
                row.save()
                observed['froze'] = True

        applied = plan.apply(recheck=freeze_stale)

        # First adjudication matches the pre-check (changed=False); after the
        # freeze the rebuilt plan differs, then stabilizes (changed=True).
        self.assertEqual(observed['changes'], [False, True])
        self.assertIn((Testimony, stale_tes.id), applied.retain)
        self.assertIn((Reference, stale_ref.id), applied.retain)
        self.assertNotIn((Document, expired_doc.id), applied.retain)
        self.assertTrue(any(
            key == (Reference, stale_ref.id)
            and field is Reference.document
            for key, field in applied.detach))

        # Committed content: expired document gone, frozen testimony kept and
        # the reference retained with its nullable back-reference detached.
        self.assertEqual(self.ids(Document), {keep_doc.id})
        self.assertIn(stale_tes.id, self.ids(Testimony))
        self.assertTrue(Testimony.get_by_id(stale_tes.id).frozen)
        ref = Reference.get_by_id(stale_ref.id)
        self.assertIsNone(ref.document_id)
        self.assertEqual(ref.testimony_id, stale_tes.id)

    def test_apply_respects_caller_transaction(self):
        data = self.build_fixture()
        frozen_tes = data['frozen_tes']
        frozen_tes.document = data['frozen_doc']
        frozen_tes.save()
        data['kept_ref'].document = data['frozen_doc']
        data['kept_ref'].save()
        data['stale_tes'].document = data['frozen_doc']
        data['stale_tes'].save()

        # The caller owns the outer transaction; apply() nests a savepoint.
        depth_before = database.transaction_depth()
        with database.atomic() as outer:
            self.assertEqual(database.transaction_depth(), depth_before + 1)
            plan = RetentionPlan(database, expired=[data['expired_doc']])
            plan.apply()
            self.assertEqual(database.transaction_depth(), depth_before + 1)
            self.assertEqual(self.ids(Document), {data['frozen_doc'].id})
            outer.rollback()

        self.assertIn(data['expired_doc'].id, self.ids(Document))

        # Without a caller transaction, apply() commits on its own.
        plan = RetentionPlan(database, expired=[data['expired_doc']])
        plan.apply()
        self.assertEqual(self.ids(Document), {data['frozen_doc'].id})

    def test_committed_plan_matches_database_contents(self):
        data = self.build_fixture()
        frozen_tes = data['frozen_tes']
        frozen_tes.document = data['frozen_doc']
        frozen_tes.save()
        data['kept_ref'].document = data['frozen_doc']
        data['kept_ref'].save()
        data['stale_tes'].document = data['frozen_doc']
        data['stale_tes'].save()

        plan = RetentionPlan(database, expired=[data['expired_doc']])
        applied = plan.apply()

        committed = set()
        for model in plan.models:
            for pk in model.select().scalars():
                committed.add((model, pk))
        # Deleted keys are gone; every retained key is present.
        self.assertTrue(committed.isdisjoint(plan.delete))
        self.assertTrue(committed.issuperset(plan.retain))
        # Rows surviving outside the closure are detached rows not pulled into
        # the closure; detached rows inside the closure also survive. In every
        # case the detached column is NULL in the committed row.
        surviving = committed - plan.retain
        detached_rows = {key for key, _field in applied.detach}
        self.assertEqual(surviving, detached_rows - plan.retain)
        for (model, pk), field in applied.detach:
            if (model, pk) in committed:
                self.assertIsNone(
                    getattr(model.get_by_id(pk), field.object_id_name))


if __name__ == '__main__':
    unittest.main()
