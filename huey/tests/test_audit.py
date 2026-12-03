import os
import tempfile
import unittest

from huey.api import MemoryHuey
from huey.audit import AuditRecord
from huey.audit import ExecutionAuditor
from huey.audit import ParameterAuditLog
from huey.audit import ParameterRegistry
from huey.audit import REDACTED
from huey.audit import redact_secrets
from huey.exceptions import RetryTask
from huey.tests.base import BaseTestCase


class RedactionTests(unittest.TestCase):
    def test_redact_nested_and_suffixed_secret_fields(self):
        params = {
            'threshold': 0.8,
            'api_token': 'abc123',
            'nested': {'password': 'hunter2', 'ok': 1},
            'items': [{'client_secret': 'shh', 'name': 'x'}],
            'db_password_ro': 'ro-secret',
        }
        clean = redact_secrets(params)
        self.assertEqual(clean['threshold'], 0.8)
        self.assertEqual(clean['api_token'], REDACTED)
        self.assertEqual(clean['nested']['password'], REDACTED)
        self.assertEqual(clean['nested']['ok'], 1)
        self.assertEqual(clean['items'][0]['client_secret'], REDACTED)
        self.assertEqual(clean['items'][0]['name'], 'x')
        self.assertEqual(clean['db_password_ro'], REDACTED)
        # The original object and its secrets are untouched by redaction.
        self.assertEqual(params['api_token'], 'abc123')

    def test_registry_never_stores_secret_values(self):
        registry = ParameterRegistry()
        snapshot = registry.publish(
            'v1', {'mode': 'strict', 'token': 'do-not-keep'},
            approved_at='2026-12-01T00:00:00Z')
        self.assertEqual(snapshot.parameters['token'], REDACTED)
        self.assertEqual(snapshot.checksum,
                         registry.resolve('v1').checksum)
        serialized = repr(snapshot.to_dict())
        self.assertNotIn('do-not-keep', serialized)

    def test_registry_keeps_immutable_history(self):
        registry = ParameterRegistry()
        first = registry.publish('v1', {'threshold': 0.5})
        second = registry.publish('v2', {'threshold': 0.9})
        self.assertEqual(registry.resolve('v1').parameters['threshold'], 0.5)
        self.assertEqual(registry.resolve().version, 'v2')
        self.assertNotEqual(first.checksum, second.checksum)
        with self.assertRaises(KeyError):
            registry.resolve('missing')


class AuditLogTests(unittest.TestCase):
    def setUp(self):
        self.registry = ParameterRegistry()
        self.registry.publish('v1', {'threshold': 0.5},
                              approved_at='2026-12-01T00:00:00Z')

    def test_record_survives_result_expiry_and_deletion(self):
        huey = MemoryHuey(utc=False)
        log = ParameterAuditLog()
        ExecutionAuditor(huey, self.registry, log)

        @huey.task()
        def compliance_check():
            return 'ok'

        result = compliance_check()
        task = huey.dequeue()
        self.assertEqual(huey.execute(task), 'ok')
        self.assertEqual(result.get(preserve=True), 'ok')

        # The support desk can no longer see the task result, either because
        # it expired or because it was consumed/deleted.
        self.assertTrue(huey.delete(task.id))
        self.assertEqual(huey.result_count(), 0)

        records = log.for_task(task.id)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record.version, 'v1')
        self.assertEqual(record.status, 'complete')
        self.assertEqual(record.parameters['threshold'], 0.5)
        self.assertEqual(record.checksum,
                         self.registry.resolve('v1').checksum)

    def test_archive_rebuilds_after_process_restart(self):
        tmpdir = tempfile.mkdtemp(dir=os.environ.get('TMPDIR'))
        archive_path = os.path.join(tmpdir, 'audit.journal')
        snapshot = self.registry.resolve('v1')

        log = ParameterAuditLog(archive_path=archive_path)
        log.record_attempt('task-1', 'compliance_check', 1, snapshot,
                           '2026-12-04T10:00:00Z', 'retrying')
        log.update_status('task-1', 1, 'complete')

        # A brand-new log instance stands in for the restarted archiver: only
        # the append-only journal exists, all in-memory state was lost.
        recovered = ParameterAuditLog(archive_path=archive_path)
        record = recovered.get_attempt('task-1', 1)
        self.assertIsInstance(record, AuditRecord)
        self.assertEqual(record.version, 'v1')
        self.assertEqual(record.status, 'complete')
        self.assertEqual(recovered.latest_for_task('task-1').checksum,
                         snapshot.checksum)

        # Replaying the same journal again must not create duplicate records.
        again = ParameterAuditLog(archive_path=archive_path)
        self.assertEqual(len(again.for_task('task-1')), 1)

    def test_archive_excludes_secret_values(self):
        tmpdir = tempfile.mkdtemp(dir=os.environ.get('TMPDIR'))
        archive_path = os.path.join(tmpdir, 'audit.journal')
        registry = ParameterRegistry()
        registry.publish('v1', {'token': 'topsecret'})
        log = ParameterAuditLog(archive_path=archive_path)
        log.record_attempt('task-1', 'check', 1, registry.resolve('v1'),
                           '2026-12-04T10:00:00Z', 'complete')
        with open(archive_path, encoding='utf-8') as handle:
            contents = handle.read()
        self.assertIn(REDACTED, contents)
        self.assertNotIn('topsecret', contents)


class ExecutionAuditTests(BaseTestCase):
    def get_huey(self):
        return MemoryHuey(utc=False)

    def setUp(self):
        super(ExecutionAuditTests, self).setUp()
        self.registry = ParameterRegistry()
        self.registry.publish('v1', {'threshold': 0.5, 'token': 'old-secret'},
                              approved_at='2026-12-01T00:00:00Z')
        self.log = ParameterAuditLog()
        self.auditor = ExecutionAuditor(self.huey, self.registry, self.log)

    def test_audit_record_pinned_at_execution_instant(self):
        @self.huey.task()
        def compliance_check():
            return 'pass'

        result = compliance_check()
        task = self.huey.dequeue()
        # A newer approved version is published while the task is queued; the
        # running task must still be audited against the version resolved when
        # its execution actually starts (the latest approved one at that time).
        self.registry.publish('v2', {'threshold': 0.9},
                              approved_at='2026-12-03T00:00:00Z')
        self.assertEqual(self.huey.execute(task), 'pass')
        self.assertEqual(result.get(), 'pass')

        record = self.log.latest_for_task(task.id)
        self.assertEqual(record.version, 'v2')
        self.assertEqual(record.attempt, 1)
        self.assertEqual(record.status, 'complete')
        self.assertEqual(record.parameters['threshold'], 0.9)

    def test_retry_records_per_attempt_with_config_update(self):
        state = {'fail': True}

        @self.huey.task(retries=1)
        def compliance_check():
            if state['fail']:
                raise RetryTask('retrying with updated config')
            return 'pass'

        result = compliance_check()
        first_task = self.huey.dequeue()
        task_id = first_task.id

        # First attempt fails and is requeued; it used v1.
        self.assertIsNone(self.huey.execute(first_task))
        first = self.log.get_attempt(task_id, 1)
        self.assertEqual(first.version, 'v1')
        self.assertEqual(first.status, 'retrying')
        self.assertEqual(first.parameters['token'], REDACTED)

        # The approved configuration is updated while the retry is in flight.
        self.registry.publish('v2', {'threshold': 0.9, 'token': 'new-secret'},
                              approved_at='2026-12-04T00:00:00Z')
        state['fail'] = False

        second_task = self.huey.dequeue()
        self.assertEqual(second_task.id, task_id)
        self.assertEqual(self.huey.execute(second_task), 'pass')
        self.assertEqual(result.get(), 'pass')

        records = self.log.for_task(task_id)
        self.assertEqual([r.attempt for r in records], [1, 2])
        self.assertEqual([r.version for r in records], ['v1', 'v2'])
        self.assertEqual([r.status for r in records],
                         ['retrying', 'complete'])
        # Each attempt keeps the full redacted snapshot of its own version.
        self.assertEqual(records[0].parameters['threshold'], 0.5)
        self.assertEqual(records[1].parameters['threshold'], 0.9)
        self.assertEqual(records[1].parameters['token'], REDACTED)
        serialized = repr([r.to_dict() for r in records])
        self.assertNotIn('old-secret', serialized)
        self.assertNotIn('new-secret', serialized)

    def test_audit_available_after_result_expired_acceptance(self):
        @self.huey.task()
        def compliance_check():
            return {'violations': 0}

        result = compliance_check()
        task = self.huey.dequeue()
        self.huey.execute(task)
        self.assertEqual(result.get(), {'violations': 0})

        # Result expires / is removed; the audit trail must remain.
        self.huey.storage.flush_results()
        self.assertEqual(self.huey.result_count(), 0)

        record = self.log.latest_for_task(task.id)
        self.assertIsNotNone(record)
        self.assertEqual(record.task_name, 'compliance_check')
        self.assertEqual(record.version, 'v1')
        self.assertEqual(record.checksum,
                         self.registry.resolve('v1').checksum)
        self.assertEqual(record.status, 'complete')
        self.assertIsNotNone(record.executed_at)

    def test_attempt_numbering_continues_after_auditor_restart(self):
        @self.huey.task(retries=2)
        def compliance_check():
            raise RetryTask('boom')

        result = compliance_check()
        first_task = self.huey.dequeue()
        task_id = first_task.id
        self.huey.execute(first_task)
        self.assertEqual(self.log.get_attempt(task_id, 1).version, 'v1')

        # Simulate an archiver process restart: new in-memory counters, same
        # durable log and registry.
        restarted = ExecutionAuditor(self.huey, self.registry, self.log)
        self.registry.publish('v2', {'threshold': 0.9})
        second_task = self.huey.dequeue()
        self.huey.execute(second_task)

        records = self.log.for_task(task_id)
        self.assertEqual([r.attempt for r in records], [1, 2])
        self.assertEqual(records[1].version, 'v2')
        self.assertIsNotNone(restarted)

    def test_missing_approved_version_does_not_block_execution(self):
        registry = ParameterRegistry()
        log = ParameterAuditLog()
        ExecutionAuditor(self.huey, registry, log)

        @self.huey.task()
        def compliance_check():
            return 'still-runs'

        result = compliance_check()
        task = self.huey.dequeue()
        self.assertEqual(self.huey.execute(task), 'still-runs')
        self.assertEqual(result.get(), 'still-runs')
        self.assertEqual(log.for_task(task.id), [])

    def test_version_resolver_pins_explicit_version(self):
        self.registry.publish('v2', {'threshold': 0.9})
        log = ParameterAuditLog()
        ExecutionAuditor(self.huey, self.registry, log,
                         version_resolver=lambda task: 'v1')

        @self.huey.task()
        def compliance_check():
            return 'ok'

        compliance_check()
        task = self.huey.dequeue()
        self.huey.execute(task)
        self.assertEqual(log.latest_for_task(task.id).version, 'v1')
