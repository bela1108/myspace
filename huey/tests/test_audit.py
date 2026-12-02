import contextlib
import datetime
import io
import json
import os
import shutil
import tempfile
import unittest

from huey.api import MemoryHuey
from huey.api import crontab
from huey.audit import FINANCIAL
from huey.audit import OPERATIONAL
from huey.audit import PROJECTION_VERSION
from huey.audit import REDACTION_PLACEHOLDER
from huey.audit import UNKNOWN
from huey.audit import AuditAccessDenied
from huey.audit import AuditEvidenceLedger
from huey.audit import AuditPolicy
from huey.audit import AuditProjector
from huey.audit import AuditProjection
from huey.audit import AuditReport
from huey.audit import FieldConfig
from huey.audit import FailureProjection
from huey.audit import audit_queue
from huey.audit import format_failure
from huey.audit import main as audit_main
from huey.audit import project_message
from huey.registry import Message
from huey.serializer import Serializer
from huey.tests.base import BaseTestCase


FIN_STRUCTURE = {
    'order_ref': 'ORD-1001',
    'account_id': 'ACCT-9001',
    'amount': 12850.50,
    'currency': 'CNY',
    'bank_card': '6222021234567890123',
}

OPS_STRUCTURE = {
    'job_id': 'JOB-77',
    'region': 'cn-east-1',
    'status': 'queued',
    'worker': 'w-3',
    'attempt': 2,
}


def tmp_dir():
    return tempfile.mkdtemp(prefix='huey-audit-', dir=os.environ.get('TMPDIR') or None)


class TestFieldClassification(BaseTestCase):
    def test_default_vocabulary_categories(self):
        config = FieldConfig(version='cfg-default')
        expectations = {
            'amount': FINANCIAL,
            'account_id': FINANCIAL,
            'bankCard': FINANCIAL,
            'invoice_no': FINANCIAL,
            'currency': FINANCIAL,
            'customer_email': 'pii',
            'phone_number': 'pii',
            'password': 'secret',
            'api_key': 'secret',
            'order_id': OPERATIONAL,
            'region': OPERATIONAL,
            'status': OPERATIONAL,
            'job_id': OPERATIONAL,
            'unknown_field_xyz': UNKNOWN,
        }
        for field_name, expected in expectations.items():
            self.assertEqual(config.category_for(field_name), expected,
                             field_name)

    def test_explicit_override_is_versioned(self):
        config = FieldConfig(version='cfg-v2',
                             field_categories={'region': FINANCIAL})
        self.assertEqual(config.version, 'cfg-v2')
        self.assertEqual(config.category_for('region'), FINANCIAL)
        self.assertEqual(FieldConfig(version='cfg-v1').category_for('region'),
                         OPERATIONAL)

    def test_recursive_object_redaction(self):
        policy = AuditPolicy()
        projected = policy.redact_object({
            'order': 'O1',
            'nested': {'amount': 10, 'keep': 'x'},
            'items': [{'card_no': '6222021234567890123'}],
        })
        self.assertEqual(projected['order'], 'O1')
        self.assertEqual(projected['nested']['amount'], REDACTION_PLACEHOLDER)
        self.assertEqual(projected['nested']['keep'], 'x')
        self.assertEqual(projected['items'][0]['card_no'],
                         REDACTION_PLACEHOLDER)

    def test_text_redaction_masks_assignments_and_literals(self):
        policy = AuditPolicy()
        text = ('boom amount=999.99 account_id=ACCT-SECRET-1 '
                'token=abcdef123456')
        redacted, info = policy.redact_text(
            text,
            sensitive_values=['999.99', 'ACCT-SECRET-1'],
            field_names=['amount', 'account_id'])
        self.assertNotIn('999.99', redacted)
        self.assertNotIn('ACCT-SECRET-1', redacted)
        self.assertNotIn('abcdef123456', redacted)
        self.assertIn(REDACTION_PLACEHOLDER, redacted)
        self.assertIn('amount', info['fields_masked'])

    def test_compressed_serializer_blob(self):
        serializer = Serializer(compression=True)
        blob = serializer.serialize(Message(
            id='compressed-1', name='billing.settle', args=(),
            kwargs={'amount': 3}))
        projection = AuditProjector(serializer=serializer).project_bytes(blob)
        self.assertEqual(projection.parameters['kwargs']['amount'],
                         REDACTION_PLACEHOLDER)
        self.assertTrue(projection.document['queue']['compression'])


class TestAuditProjectionScenario(BaseTestCase):
    def make_jobs(self, huey=None):
        huey = huey or self.huey
        received = []

        @huey.task(name='billing.settle')
        def settle(**kwargs):
            received.append(dict(kwargs))
            if kwargs.get('amount') == 999.99:
                raise ValueError('settle failed amount=%s account=%s' % (
                    kwargs.get('amount'), kwargs.get('account_id')))
            return {'settled': True}

        @huey.task(name='billing.notify')
        def notify(payload=None):
            return payload

        @huey.task(name='billing.alert')
        def alert(exc=None):
            return 'alert'

        @huey.task(name='billing.audit_log')
        def audit_log(entry=None):
            return entry

        return settle, notify, alert, audit_log, received

    def test_two_structures_share_job_name_with_different_categories(self):
        settle, _notify, _alert, _log, _received = self.make_jobs()
        projector = AuditProjector(
            huey=self.huey, policy=AuditPolicy(version='field-config-v1'))

        settle(**FIN_STRUCTURE)
        raw_fin = self.huey.storage.enqueued_items()[0]
        settle(**OPS_STRUCTURE)
        raw_ops = self.huey.storage.enqueued_items()[1]

        projection_fin = projector.project_bytes(raw_fin)
        projection_ops = projector.project_bytes(raw_ops)

        self.assertEqual(projection_fin.projection_version, PROJECTION_VERSION)
        self.assertEqual(projection_fin.field_config_version,
                         'field-config-v1')
        self.assertTrue(projection_fin.job_name.endswith('.billing.settle'))
        self.assertTrue(projection_fin.source['registered'])
        self.assertEqual(projection_fin.source['canonical_name'],
                         self.huey._registry.task_to_string(
                             settle.task_class))
        self.assertTrue(projection_fin.source['callable'].endswith('settle'))
        self.assertEqual(projection_fin.source['module'],
                         'huey.tests.test_audit')

        projected_fin = projection_fin.parameters['kwargs']
        for field_name in ('account_id', 'amount', 'currency', 'bank_card'):
            self.assertEqual(projected_fin[field_name], REDACTION_PLACEHOLDER,
                             field_name)
        self.assertEqual(projected_fin['order_ref'], 'ORD-1001')

        # Visibility is decidable from the message + policy alone.
        self.assertFalse(projection_fin.access.can_view('kwargs.amount'))
        self.assertTrue(projection_fin.access.can_view('kwargs.order_ref'))
        self.assertIn('kwargs.amount',
                      projection_fin.access.redacted_paths)
        self.assertTrue(projection_fin.access.result_read['allowed'])
        self.assertEqual(projection_fin.access.categories[FINANCIAL], 4)

        # The serialized evidence itself still carries the original values;
        # projection never rewrites Huey's payload.
        original = self.huey.serializer.deserialize(raw_fin)
        self.assertEqual(original.kwargs['amount'], 12850.50)
        self.assertEqual(original.kwargs['bank_card'],
                         FIN_STRUCTURE['bank_card'])

        projected_ops = projection_ops.parameters['kwargs']
        self.assertEqual(projected_ops['region'], 'cn-east-1')
        self.assertEqual(projection_ops.access.categories.get(FINANCIAL, 0),
                         0)
        self.assertNotEqual(
            projection_fin.parameters['structure']['schema_digest'],
            projection_ops.parameters['structure']['schema_digest'])

        report = AuditReport([projection_fin, projection_ops])
        views = report.job_views()
        self.assertEqual(len(views), 1)
        view = views[projection_fin.job_name]
        self.assertEqual(view['structure_count'], 2)
        financial_counts = [
            structure['categories'].get(FINANCIAL, 0)
            for structure in view['structures']]
        self.assertEqual(sum(financial_counts), 4)
        self.assertEqual(min(financial_counts), 0)

        payload = json.loads(report.to_json())
        self.assertEqual(payload['projection_version'], PROJECTION_VERSION)
        self.assertEqual(payload['count'], 2)

    def test_execution_path_receives_original_parameters(self):
        settle, _n, _a, _l, received = self.make_jobs()
        settle(**FIN_STRUCTURE)
        queued = self.huey.dequeue()
        self.assertIsNotNone(queued)
        result = self.huey.execute(queued)

        self.assertEqual(received, [dict(FIN_STRUCTURE)])
        self.assertEqual(queued.kwargs, FIN_STRUCTURE)
        self.assertEqual(result, {'settled': True})

        # Immediate mode exercises the same function with the same values.
        immediate_huey = MemoryHuey(utc=False, immediate=True)
        immediate_received = []

        @immediate_huey.task(name='billing.immediate_settle')
        def immediate_settle(**kwargs):
            immediate_received.append(dict(kwargs))
            return kwargs

        immediate_settle(**FIN_STRUCTURE)
        self.assertEqual(immediate_received, [dict(FIN_STRUCTURE)])

        task_copy = immediate_settle.s(**FIN_STRUCTURE)
        raw = immediate_huey.serialize_task(task_copy)
        projection = AuditProjector(huey=immediate_huey).project_bytes(raw)
        self.assertEqual(projection.parameters['kwargs']['amount'],
                         REDACTION_PLACEHOLDER)
        self.assertEqual(task_copy.kwargs['amount'], 12850.50)
        roundtrip = immediate_huey.serializer.deserialize(raw)
        self.assertEqual(roundtrip.kwargs, FIN_STRUCTURE)

    def test_alias_chain_is_followed_to_registration(self):
        settle, _n, _a, _l, _r = self.make_jobs()
        canonical = self.huey._registry.task_to_string(settle.task_class)
        projector = AuditProjector(
            huey=self.huey,
            aliases={'ops.ingest': canonical, 'alias.one': 'ops.ingest'})
        message = Message(
            id='alias-1', name='alias.one', args=(),
            kwargs={'amount': 5, 'account_id': 'ACCT-A'})

        projection = projector.project_message(message)
        self.assertEqual(projection.source['alias_path'],
                         ['alias.one', 'ops.ingest', canonical])
        self.assertTrue(projection.source['registered'])
        self.assertTrue(projection.source['callable'].endswith('settle'))
        self.assertEqual(projection.parameters['kwargs']['amount'],
                         REDACTION_PLACEHOLDER)

        with self.assertRaises(Exception):
            AuditProjector(aliases={'a': 'b', 'b': 'a'}).project_message(
                Message(id='cycle', name='a', args=(), kwargs={}))

    def test_chain_successors_and_error_handlers_are_followed(self):
        settle, notify, alert, audit_log, _r = self.make_jobs()
        projector = AuditProjector(huey=self.huey)

        head = settle.s(order_ref='ORD-CHAIN', amount=100)
        middle = notify.s('mid-arg')
        tail = audit_log.s('tail-entry')
        middle.then(tail)
        head.then(middle)
        head.error(alert)

        projection = projector.project_bytes(self.huey.serialize_task(head))
        chain = projection.chain
        notify_name = self.huey._registry.task_to_string(notify.task_class)
        log_name = self.huey._registry.task_to_string(audit_log.task_class)
        alert_name = self.huey._registry.task_to_string(alert.task_class)

        self.assertEqual([node.job_name for node in chain],
                         [notify_name, log_name])
        self.assertEqual(chain[0].trigger['kind'], 'chain_successor')
        self.assertEqual(chain[0].parameters['args'], ['mid-arg'])
        self.assertEqual(chain[0].fields[0]['name'], 'payload')
        self.assertEqual(chain[1].parameters['args'], ['tail-entry'])
        self.assertEqual(chain[1].trigger['depth'], 2)
        self.assertEqual(chain[1].trigger['parent_task_id'],
                         chain[0].task['id'])

        self.assertEqual([node.job_name for node in projection.error_handlers],
                         [alert_name])
        self.assertEqual(projection.error_handlers[0].trigger['kind'],
                         'error_handler')
        self.assertEqual(len(list(projection.walk())), 4)

    def test_failure_formatting_is_redacted_and_execution_keeps_values(self):
        settle, _n, _a, _l, received = self.make_jobs()
        projector = AuditProjector(
            huey=self.huey, policy=AuditPolicy(version='field-config-v1'))
        fail_kwargs = {
            'amount': 999.99,
            'account_id': 'ACCT-SECRET-1',
            'currency': 'CNY',
        }
        settle(**fail_kwargs)
        raw = self.huey.storage.enqueued_items()[0]
        projection = projector.project_bytes(raw)

        queued = self.huey.dequeue()
        self.assertIsNotNone(queued)
        self.huey.execute(queued)
        self.assertEqual(received[-1], dict(fail_kwargs))

        failure = projector.read_result(queued.id, projection=projection)
        self.assertIsInstance(failure, FailureProjection)
        combined = failure.error + '\n' + failure.traceback
        self.assertNotIn('999.99', combined)
        self.assertNotIn('ACCT-SECRET-1', combined)
        self.assertIn(REDACTION_PLACEHOLDER, failure.traceback)
        self.assertEqual(failure.task_id, queued.id)
        self.assertTrue(failure.redaction['applied'])
        self.assertIn('amount', failure.redaction['traceback']['fields_masked'])

        try:
            raise RuntimeError('kaboom token=abcdef123456')
        except RuntimeError as exc:
            standalone = format_failure(exc=exc, policy=AuditPolicy())
            self.assertIn('kaboom', standalone.error)
            self.assertNotIn('abcdef123456',
                             standalone.error + standalone.traceback)

    def test_visibility_gate_runs_before_result_read(self):
        settle, *_rest = self.make_jobs()
        gated = AuditProjector(
            huey=self.huey,
            policy=AuditPolicy(version='cfg-gated', allow_result_read=False))
        settle(**FIN_STRUCTURE)
        raw = self.huey.storage.enqueued_items()[0]

        plan = gated.view_plan(raw)
        self.assertFalse(plan.can_view('kwargs.amount'))
        self.assertFalse(plan.result_read['allowed'])
        with self.assertRaises(AuditAccessDenied):
            gated.read_result('does-not-matter')

        # Planning a message needs no Huey/result store at all.
        plan = AuditProjector(policy=AuditPolicy()).view_plan(
            Message(id='standalone', name='some.job', args=(),
                    kwargs={'amount': 1}))
        self.assertFalse(plan.can_view('kwargs.amount'))

        projector = AuditProjector()
        projected, events = projector.project_result_value({
            'order': 'O1',
            'payment': {'amount': 10, 'currency': 'CNY'},
            'items': [{'fee': 2}],
        })
        self.assertEqual(projected['order'], 'O1')
        self.assertEqual(projected['payment'], REDACTION_PLACEHOLDER)
        self.assertEqual(projected['items'][0]['fee'], REDACTION_PLACEHOLDER)
        self.assertTrue(events)

    def test_versioned_evidence_keeps_its_own_config_version(self):
        settle, *_rest = self.make_jobs()
        ledger = AuditEvidenceLedger()

        projector_v1 = AuditProjector(
            huey=self.huey,
            policy=AuditPolicy(version='field-config-v1'))
        settle(**FIN_STRUCTURE)
        projection_v1 = projector_v1.project_bytes(
            self.huey.storage.enqueued_items()[0])
        record_v1 = ledger.record(projection_v1)
        self.assertEqual(record_v1['field_config_version'],
                         'field-config-v1')
        self.assertEqual(record_v1['projection_version'], PROJECTION_VERSION)

        projector_v2 = AuditProjector(
            huey=self.huey,
            policy=AuditPolicy(version='field-config-v2',
                                field_categories={'region': FINANCIAL}))
        settle(**OPS_STRUCTURE)
        projection_v2 = projector_v2.project_bytes(
            self.huey.storage.enqueued_items()[1])
        record_v2 = ledger.record(projection_v2)
        self.assertEqual(record_v2['field_config_version'],
                         'field-config-v2')
        self.assertEqual(record_v2['parameters']['kwargs']['region'],
                         REDACTION_PLACEHOLDER)

        # The historical record is untouched and still uses the v1 projection.
        self.assertEqual(len(ledger), 2)
        self.assertEqual(ledger.records[0]['field_config_version'],
                         'field-config-v1')
        self.assertEqual(ledger.records[0]['parameters']['kwargs']['amount'],
                         REDACTION_PLACEHOLDER)
        self.assertNotIn('field-config-v2',
                         json.dumps(ledger.records[0]))

        directory = tmp_dir()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, 'evidence.jsonl')
        file_ledger = AuditEvidenceLedger(path)
        file_ledger.record(projection_v1)
        file_ledger.record(projection_v2)
        reloaded = AuditEvidenceLedger(path)
        self.assertEqual(len(reloaded), 2)
        self.assertEqual(
            [record['field_config_version'] for record in reloaded],
            ['field-config-v1', 'field-config-v2'])

    def test_queue_scan_groups_shared_job_name(self):
        settle, *_rest = self.make_jobs()
        settle(**FIN_STRUCTURE)
        settle(**OPS_STRUCTURE)

        report = audit_queue(self.huey,
                             policy=AuditPolicy(version='scan-v1'))
        self.assertEqual(len(report.projections), 2)
        views = report.job_views()
        self.assertEqual(len(views), 1)
        view = next(iter(views.values()))
        self.assertEqual(view['structure_count'], 2)
        self.assertTrue(all(p.field_config_version == 'scan-v1'
                            for p in report.projections))

    def test_cli_projects_serialized_blob_file(self):
        settle, *_rest = self.make_jobs()
        settle(**FIN_STRUCTURE)
        raw = self.huey.storage.enqueued_items()[0]
        blob = tempfile.NamedTemporaryFile(
            prefix='huey-msg-', suffix='.blob', delete=False, dir=tmp_dir())
        try:
            blob.write(raw)
            blob.close()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                return_code = audit_main(
                    [blob.name, '--config-version', 'cli-cfg-v1'])
            self.assertEqual(return_code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload['count'], 1)
            document = payload['projections'][0]
            self.assertEqual(document['field_config_version'], 'cli-cfg-v1')
            self.assertEqual(
                document['parameters']['kwargs']['amount'],
                REDACTION_PLACEHOLDER)
        finally:
            if os.path.exists(blob.name):
                os.unlink(blob.name)

    def test_trigger_source_kinds(self):
        settle, *_rest = self.make_jobs()
        canonical = self.huey._registry.task_to_string(settle.task_class)

        @self.huey.periodic_task(crontab(minute='0'), name='billing.nightly')
        def nightly():
            return None

        projector = AuditProjector(huey=self.huey)
        periodic_projection = projector.project_task(nightly.s())
        self.assertEqual(periodic_projection.trigger['kind'], 'periodic')

        scheduled = Message(
            id='scheduled-1', name=canonical, args=(), kwargs={'amount': 1},
            eta=datetime.datetime(2030, 1, 1, 0, 0, 0))
        self.assertEqual(projector.project_message(scheduled).trigger['kind'],
                         'scheduled')

        direct = Message(id='direct-1', name=canonical, args=(), kwargs={})
        self.assertEqual(projector.project_message(direct).trigger['kind'],
                         'enqueue')

    def test_functional_api_and_package_exports(self):
        message = Message(id='fn-1', name='some.job', args=(1,),
                          kwargs={'amount': 9})
        projection = project_message(message, policy=AuditPolicy(version='fn-v1'))
        self.assertEqual(projection.field_config_version, 'fn-v1')

        import huey
        from huey.audit_projection import AuditProjection as ShimProjection
        from huey.contrib.audit import AuditProjector as ContribProjector
        self.assertIs(huey.AuditProjector, AuditProjector)
        self.assertIs(ShimProjection, AuditProjection)
        self.assertIs(ContribProjector, AuditProjector)


if __name__ == '__main__':
    unittest.main()
