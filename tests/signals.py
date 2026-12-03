from peewee import *
from playhouse import signals

from .base import IS_MYSQL
from .base import ModelTestCase


class BaseSignalModel(signals.Model):
    pass

class A(BaseSignalModel):
    a = TextField(default='')

class B(BaseSignalModel):
    b = TextField(default='')

class SubB(B): pass


class BulkItem(signals.Model):
    name = TextField(default='')

class AuditRecord(signals.Model):
    event = TextField()
    target = TextField()
    status = TextField()


class TestSignals(ModelTestCase):
    requires = [A, B, SubB]

    def tearDown(self):
        super(TestSignals, self).tearDown()
        signals.pre_save._flush()
        signals.post_save._flush()
        signals.pre_delete._flush()
        signals.post_delete._flush()
        signals.pre_init._flush()
        signals.pre_bulk_insert._flush()
        signals.post_bulk_insert._flush()
        signals.pre_bulk_update._flush()
        signals.post_bulk_update._flush()
        signals.pre_bulk_delete._flush()
        signals.post_bulk_delete._flush()

    def test_pre_save(self):
        state = []
        @signals.pre_save()
        def pre_save(sender, instance, created):
            state.append((sender, instance, instance._pk, created))

        a = A()
        self.assertEqual(a.save(), 1)
        self.assertEqual(state, [(A, a, None, True)])

        # MySQL reports changed rows, so a save that changes nothing is 0.
        self.assertEqual(a.save(), 0 if IS_MYSQL else 1)
        self.assertTrue(a.id is not None)
        self.assertEqual(len(state), 2)
        self.assertEqual(state[-1], (A, a, a.id, False))

    def test_post_save(self):
        state = []
        @signals.post_save()
        def post_save(sender, instance, created):
            state.append((sender, instance, instance._pk, created))
        a = A()
        a.save()

        self.assertTrue(a.id is not None)
        self.assertEqual(state, [(A, a, a.id, True)])

        a.save()
        self.assertEqual(len(state), 2)
        self.assertEqual(state[-1], (A, a, a.id, False))

    def test_save_positional_force_insert(self):
        state = []
        @signals.post_save()
        def post_save(sender, instance, created):
            state.append(created)

        a = A(id=10, a='x')
        a.save(True)
        self.assertEqual(state, [True])

    def test_pre_delete(self):
        state = []
        @signals.pre_delete()
        def pre_delete(sender, instance):
            state.append((sender, instance, A.select().count()))

        a = A.create()
        self.assertEqual(a.delete_instance(), 1)
        self.assertEqual(state, [(A, a, 1)])

    def test_post_delete(self):
        state = []
        @signals.post_delete()
        def post_delete(sender, instance):
            state.append((sender, instance, A.select().count()))

        a = A.create()
        a.delete_instance()
        self.assertEqual(state, [(A, a, 0)])

    def test_pre_init(self):
        state = []
        A.create(a='a')

        @signals.pre_init()
        def pre_init(sender, instance):
            state.append((sender, instance.a))

        A.get()
        self.assertEqual(state, [(A, 'a')])

    def test_sender(self):
        state = []

        @signals.post_save(sender=A)
        def post_save(sender, instance, created):
            state.append(instance)

        m = A.create()
        self.assertEqual(state, [m])

        m2 = B.create()
        self.assertEqual(state, [m])

    def test_connect_disconnect(self):
        state = []

        @signals.post_save(sender=A)
        def post_save(sender, instance, created):
            state.append(instance)

        a = A.create()
        self.assertEqual(state, [a])

        # Signal was registered with a specific sender, so this fails.
        self.assertRaises(ValueError, signals.post_save.disconnect, post_save)

        # Disconnect signal, specifying sender.
        signals.post_save.disconnect(post_save, sender=A)

        # Signal handler has been unregistered.
        a2 = A.create()
        self.assertEqual(state, [a])

        # Re-connect without specifying sender.
        signals.post_save.connect(post_save)
        a3 = A.create()
        self.assertEqual(state, [a, a3])

        # Signal was not registered with a sender, so this fails.
        self.assertRaises(ValueError, signals.post_save.disconnect, post_save,
                          sender=A)
        signals.post_save.disconnect(post_save)

    def test_function_reuse(self):
        state = []

        @signals.post_save(sender=A)
        def post_save(sender, instance, created):
            state.append(instance)

        # Connect function for sender=B as well.
        signals.post_save(sender=B)(post_save)

        a = A.create()
        b = B.create()
        self.assertEqual(state, [a, b])

    def test_subclass_instance_receive_signals(self):
        state = []

        @signals.post_save(sender=B)
        def post_save(sender, instance, created):
            state.append(instance)

        b = SubB.create()
        assert b in state

    def test_disconnect_issue_2687(self):
        state = []

        # Same sender.
        @signals.post_save(sender=A)
        def sig1(sender, instance, created):
            state.append((1, instance.a))

        @signals.post_save(sender=A)
        def sig2(sender, instance, created):
            state.append((2, instance.a))

        A.create(a='a1')
        self.assertEqual(state, [(1, 'a1'), (2, 'a1')])
        signals.post_save.disconnect(name='sig1', sender=A)

        A.create(a='a2')
        self.assertEqual(state, [(1, 'a1'), (2, 'a1'), (2, 'a2')])
        signals.post_save.disconnect(name='sig2', sender=A)

        A.create(a='a3')
        self.assertEqual(state, [(1, 'a1'), (2, 'a1'), (2, 'a2')])

        signals.post_save(name='s1')(sig1)
        signals.post_save(name='s2', sender=A)(sig2)
        state = state[:0]  # Clear state, 2.7 compat.

        A.create(a='a4')
        self.assertEqual(state, [(1, 'a4'), (2, 'a4')])
        signals.post_save.disconnect(name='s1')

        A.create(a='a5')
        self.assertEqual(state, [(1, 'a4'), (2, 'a4'), (2, 'a5')])
        signals.post_save.disconnect(name='s2', sender=A)

        A.create(a='a6')
        self.assertEqual(state, [(1, 'a4'), (2, 'a4'), (2, 'a5')])


class TestBulkSignals(ModelTestCase):
    requires = [BulkItem, AuditRecord]

    def tearDown(self):
        super(TestBulkSignals, self).tearDown()
        for signal in (signals.pre_bulk_insert, signals.post_bulk_insert,
                       signals.pre_bulk_update, signals.post_bulk_update,
                       signals.pre_bulk_delete, signals.post_bulk_delete,
                       signals.post_save):
            signal._flush()

    def test_bulk_insert(self):
        state = []

        @signals.post_bulk_insert(sender=BulkItem)
        def on_insert(sender, query, result):
            state.append((sender, len(query._insert), result))

        BulkItem.insert_many([{'name': 'a'}, {'name': 'b'}]).execute()
        self.assertEqual(len(state), 1)
        sender, nrows, result = state[0]
        self.assertIs(sender, BulkItem)
        self.assertEqual(nrows, 2)
        self.assertEqual(BulkItem.select().count(), 2)

    def test_bulk_update_and_delete(self):
        BulkItem.insert_many([{'name': 'a'}, {'name': 'b'}]).execute()
        state = []

        @signals.post_bulk_update(sender=BulkItem)
        def on_update(sender, query, result):
            state.append(('update', result))

        @signals.post_bulk_delete(sender=BulkItem)
        def on_delete(sender, query, result):
            state.append(('delete', result))

        (BulkItem.update(name='z')
         .where(BulkItem.name == 'a')
         .execute())
        BulkItem.delete().where(BulkItem.name == 'b').execute()
        self.assertEqual(state, [('update', 1), ('delete', 1)])

    def test_model_save_does_not_emit_bulk_signal(self):
        state = []

        @signals.post_bulk_insert(sender=BulkItem)
        def on_bulk(sender, query, result):
            state.append('bulk')

        @signals.post_save(sender=BulkItem)
        def on_save(sender, instance, created):
            state.append(('save', instance.name))

        BulkItem.create(name='a')
        self.assertEqual(state, [('save', 'a')])

    def test_deferred_bulk_until_commit(self):
        state = []

        @signals.post_bulk_insert(sender=BulkItem, after_commit=True)
        def on_insert(sender, query, result):
            state.append('committed')

        with self.database.atomic():
            BulkItem.insert_many([{'name': 'a'}, {'name': 'b'}]).execute()
            self.assertEqual(state, [])
        self.assertEqual(state, ['committed'])

        state[:] = []
        try:
            with self.database.atomic():
                BulkItem.insert_many([{'name': 'c'}]).execute()
                raise ValueError('rollback')
        except ValueError:
            pass
        self.assertEqual(state, [])
        self.assertEqual(BulkItem.select().count(), 2)


class TestTransactionalAudit(ModelTestCase):
    requires = [BulkItem, AuditRecord]

    def tearDown(self):
        super(TestTransactionalAudit, self).tearDown()
        for signal in (signals.post_save, signals.post_bulk_insert):
            signal._flush()

    def test_commit_and_savepoint_evidence(self):
        def record(event, target, status):
            AuditRecord.create(event=event, target=target, status=status)

        @signals.post_save(sender=BulkItem, name='audit_save',
                           after_commit=True,
                           on_rollback=lambda sender, obj, created:
                               record('save', obj.name, 'rolled_back'))
        def audit_save(sender, obj, created):
            record('save', obj.name, 'committed')

        @signals.post_bulk_insert(sender=BulkItem, name='audit_bulk',
                                  after_commit=True,
                                  on_rollback=lambda sender, query, result:
                                      record('bulk_insert', 'batch',
                                             'rolled_back'))
        def audit_bulk(sender, query, result):
            record('bulk_insert', 'batch', 'committed')

        with self.database.atomic():
            BulkItem.create(name='normal')
            BulkItem.insert_many([{'name': 'batch1'},
                                  {'name': 'batch2'}]).execute()
            try:
                with self.database.atomic():
                    BulkItem.create(name='discarded')
                    raise ValueError('savepoint')
            except ValueError:
                pass
            BulkItem.create(name='after')

        names = [item.name for item in
                 BulkItem.select().order_by(BulkItem.id)]
        self.assertEqual(names, ['normal', 'batch1', 'batch2', 'after'])

        records = [(audit.event, audit.target, audit.status)
                   for audit in AuditRecord.select().order_by(AuditRecord.id)]
        self.assertEqual(records, [
            ('save', 'discarded', 'rolled_back'),
            ('save', 'normal', 'committed'),
            ('bulk_insert', 'batch', 'committed'),
            ('save', 'after', 'committed'),
        ])


class NoPK(BaseSignalModel):
    val = IntegerField(index=True)
    class Meta:
        primary_key = False


class TestSaveNoPrimaryKey(ModelTestCase):
    requires = [NoPK]

    def test_save_no_pk(self):
        accum = [0]

        @signals.pre_save(sender=NoPK)
        @signals.post_save(sender=NoPK)
        def save_hook(sender, instance, created):
            accum[0] += 1

        obj = NoPK.create(val=1)
        self.assertEqual(obj.val, 1)

        obj_db = NoPK.get(NoPK.val == 1)
        self.assertEqual(obj_db.val, 1)
        self.assertEqual(accum[0], 2)
