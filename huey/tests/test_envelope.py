import datetime
import pickle
import unittest

from huey.exceptions import SerializationPermissionError
from huey.exceptions import UnsupportedSerialization
from huey.serializer import PURPOSE_BACKUP
from huey.serializer import PURPOSE_CONSUMER
from huey.serializer import PURPOSE_PUBLIC
from huey.serializer import PURPOSE_RESULT
from huey.serializer import Serializer
from huey.serializer import SignedSerializer
from huey.serializer import TaskEnvelope
from huey.tests.base import BaseTestCase


UNPICKLED = []


def _tripwire_mark():
    UNPICKLED.append(1)


class Tripwire(object):
    """Payload that announces itself whenever it is unpickled."""
    def __reduce__(self):
        return (_tripwire_mark, ())


class EnvelopeTestCase(BaseTestCase):
    def setUp(self):
        super(EnvelopeTestCase, self).setUp()
        del UNPICKLED[:]

    def test_public_listing_does_not_decode_payload(self):
        @self.huey.task()
        def consume(value, n):
            return n

        result = consume(Tripwire(), 10)
        self.assertEqual(UNPICKLED, [])

        pending = self.huey.pending()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0].id, result.id)
        self.assertEqual(type(pending[0]).__name__, 'consume')
        self.assertEqual(UNPICKLED, [])

        metadata = self.huey.pending_metadata()
        self.assertEqual(metadata[0]['id'], result.id)
        self.assertEqual(metadata[0]['name'], 'consume')
        self.assertEqual(UNPICKLED, [])

        backup = self.huey.backup_list()
        self.assertEqual(backup[0]['id'], result.id)
        self.assertEqual(UNPICKLED, [])

    def test_scheduled_listing_does_not_decode_payload(self):
        @self.huey.task()
        def consume(value):
            return value

        task = consume.s(Tripwire(), eta=datetime.datetime.now() +
                         datetime.timedelta(seconds=60))
        self.huey.add_schedule(task)
        self.assertEqual(UNPICKLED, [])
        scheduled = self.huey.scheduled()
        self.assertEqual(len(scheduled), 1)
        self.assertEqual(scheduled[0].id, task.id)
        self.assertEqual(type(scheduled[0]).__name__, 'consume')
        self.assertIsInstance(scheduled[0].eta, datetime.datetime)
        self.assertEqual(UNPICKLED, [])

        metadata = self.huey.scheduled_metadata()
        self.assertEqual(metadata[0]['id'], task.id)
        self.assertEqual(UNPICKLED, [])

    def test_formal_consumer_decodes_payload(self):
        @self.huey.task()
        def consume(value, n):
            return n

        result = consume(Tripwire(), 10)
        task = self.huey.dequeue()
        self.assertEqual(task.id, result.id)
        self.assertEqual(len(UNPICKLED), 1)
        self.assertEqual(task.execute(), 10)

    def test_restricted_purposes_survive_retry(self):
        @self.huey.task(retries=1, retry_delay=60)
        def boom(value):
            raise ValueError('boom')

        task = boom.s(Tripwire())
        task.purposes = {'consumer'}
        self.huey.enqueue(task)
        raw = self.huey.storage.enqueued_items()[0]
        envelope = self.huey.serializer.read(raw)
        self.assertEqual(envelope.purposes, frozenset(('consumer',)))

        for purpose in (PURPOSE_PUBLIC, PURPOSE_BACKUP):
            with self.assertRaises(SerializationPermissionError):
                self.huey.serializer.deserialize(raw, purpose=purpose)

        task = self.huey.dequeue()
        self.assertEqual(task.purposes, frozenset(('consumer',)))
        self.huey.execute(task)

        # The failed attempt was re-scheduled without widening the scope.
        raw = self.huey.storage.scheduled_items()[0]
        envelope = self.huey.serializer.read(raw)
        self.assertEqual(envelope.purposes, frozenset(('consumer',)))
        self.assertEqual(envelope.metadata['retries'], 0)

    def test_backup_restore_preserves_purposes(self):
        @self.huey.task()
        def noop(n):
            return n

        task = noop.s(1)
        task.purposes = {'consumer'}
        self.huey.enqueue(task)
        raw = self.huey.backup_items()
        self.assertEqual(len(raw), 1)
        self.huey.storage.flush_queue()
        self.huey.restore_items(raw)
        envelope = self.huey.serializer.read(self.huey.storage.enqueued_items()[0])
        self.assertEqual(envelope.purposes, frozenset(('consumer',)))

    def test_legacy_summary_and_registered_channel(self):
        @self.huey.task(name='legacy_task')
        def legacy_task(n=None):
            return n
        task = legacy_task.s()
        message = self.huey._registry.create_message(task)
        raw = pickle.dumps(message)

        summary = self.huey.read_task_metadata(raw)
        self.assertEqual(summary['format'], 'legacy')
        self.assertTrue(summary['legacy'])
        self.assertIsNone(summary['id'])
        self.assertEqual(summary['channel'], 'pickle')

        with self.assertRaises(SerializationPermissionError):
            self.huey.serializer.deserialize(raw, purpose=PURPOSE_PUBLIC)

        # Registered legacy channels can still be consumed internally.
        self.huey.storage.enqueue(raw)
        task = self.huey.dequeue()
        self.assertEqual(task.id, message.id)

    def test_unknown_legacy_channel_summarizes_only(self):
        raw = b'not-a-registered-format'
        summary = self.huey.read_task_metadata(raw)
        self.assertEqual(summary['format'], 'legacy')
        self.assertEqual(summary['channel'], 'unknown')
        with self.assertRaises(UnsupportedSerialization):
            self.huey.serializer.deserialize(raw, purpose=PURPOSE_CONSUMER)

    def test_result_recovery_is_purpose_scoped(self):
        self.huey.put_result('result-key', {'value': 42})
        raw = self.huey.storage.peek_data('result-key')
        envelope = self.huey.serializer.read(raw)
        self.assertEqual(envelope.metadata['kind'], 'result')
        self.assertEqual(self.huey.serializer.deserialize(
            raw, purpose=PURPOSE_RESULT), {'value': 42})
        with self.assertRaises(SerializationPermissionError):
            self.huey.serializer.deserialize(raw, purpose=PURPOSE_PUBLIC)

    def test_result_inherits_task_purposes(self):
        @self.huey.task()
        def boom():
            raise ValueError('boom')

        task = boom.s()
        task.purposes = {'consumer'}
        self.huey.enqueue(task)
        self.huey.execute(self.huey.dequeue())
        raw = self.huey.storage.peek_data(task.id)
        envelope = self.huey.serializer.read(raw)
        self.assertEqual(envelope.metadata['kind'], 'result')
        self.assertEqual(envelope.purposes, frozenset(('consumer',)))
        with self.assertRaises(SerializationPermissionError):
            self.huey.serializer.deserialize(raw, purpose=PURPOSE_PUBLIC)
        # Formal result recovery still succeeds.
        self.assertEqual(self.huey.serializer.deserialize(
            raw, purpose=PURPOSE_CONSUMER).__class__.__name__, 'Error')

    def test_signed_envelope_roundtrip(self):
        self.huey.serializer = SignedSerializer(secret='test secret')

        @self.huey.task()
        def add(a, b):
            return a + b

        raw = self.huey.serialize_task(add.s(1, 2))
        envelope = self.huey.serializer.read(raw)
        self.assertFalse(envelope.legacy)
        task = self.huey.deserialize_task(raw, purpose=PURPOSE_CONSUMER)
        self.assertEqual(task.args, (1, 2))

class SerializerEnvelopeTestCase(unittest.TestCase):
    def test_metadata_is_plain_and_stable(self):
        s = Serializer()
        raw = s.serialize({'ok': 1},
                          metadata={'kind': 'task', 'id': 'abc',
                                    'name': 'demo'},
                          purposes={'consumer'})
        envelope = s.read(raw)
        self.assertIsInstance(envelope, TaskEnvelope)
        self.assertEqual(envelope.metadata['id'], 'abc')
        self.assertEqual(s.deserialize(raw, purpose='consumer'), {'ok': 1})
        summary = envelope.summary()
        self.assertEqual(summary['id'], 'abc')
        self.assertEqual(summary['purposes'], ['consumer'])
        self.assertEqual(s.safe_deserialize(raw, purpose='public')['id'],
                         'abc')

    def test_plain_serializer_is_unchanged(self):
        s = Serializer()
        for value in (None, 1, 'x', [1, 2], {'a': 1}):
            self.assertEqual(s.deserialize(s.serialize(value)), value)


if __name__ == '__main__':
    unittest.main()
