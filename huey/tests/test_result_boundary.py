from huey import ResultBoundary
from huey.exceptions import TaskException
from huey.tests.base import BaseTestCase
from huey.utils import Error


DEMO_RAW = 'AUDIT-RAW-DEMO-7F3A'
SAFE_REASON = 'audit-integrity'


class AuditFailure(Exception):
    safe_reason = SAFE_REASON

    def __init__(self, raw):
        self.raw = raw
        super(AuditFailure, self).__init__(raw)


class AuditBoundary(ResultBoundary):
    def project(self, value):
        if isinstance(value, dict) and 'raw_detail' in value:
            value = dict(value)
            value.pop('raw_detail')
        return value


class FailingProjectionBoundary(AuditBoundary):
    def project(self, value):
        raise AuditFailure(value)


class TestResultBoundary(BaseTestCase):
    def test_result_contract_alias_accepts_callable(self):
        @self.huey.task(result_contract=lambda value: {
                'safe': value['safe']})
        def task_a():
            return {'safe': 'clean', 'raw': DEMO_RAW}

        result = self.huey.enqueue(task_a.s())
        self.execute_next()
        self.assertNotIn(DEMO_RAW.encode(),
                         self.huey.all_results()[result.id])
        self.assertEqual(result.get(), {'safe': 'clean'})

    def test_sanitizer_completes_and_downstream_is_clean(self):
        calls = []

        @self.huey.task()
        def extract():
            return {'case_id': 'audit-1', 'raw_detail': DEMO_RAW}

        @self.huey.task(result_boundary=AuditBoundary())
        def sanitize(case_id=None, raw_detail=None):
            calls.append(raw_detail)
            return {'case_id': case_id, 'summary': 'matched',
                    'raw_detail': raw_detail}

        @self.huey.task()
        def consume(case_id=None, summary=None, **kwargs):
            calls.append(('consume', case_id, summary, kwargs))
            self.assertNotIn('raw_detail', kwargs)
            return {'case_id': case_id, 'summary': summary}

        # Dict results are expanded into keyword arguments by default.
        pipe = extract.s().then(sanitize).then(consume)
        results = self.huey.enqueue(pipe)
        result_handles = list(results)
        for _ in range(len(result_handles)):
            self.execute_next()

        self.assertEqual(calls[0], DEMO_RAW)
        self.assertEqual(calls[1], ('consume', 'audit-1', 'matched', {}))

        sanitized = result_handles[1].get_raw_result(preserve=True)
        self.assertEqual(sanitized, {'case_id': 'audit-1',
                                     'summary': 'matched'})
        self.assertEqual(result_handles[2].get_raw_result(preserve=True),
                         sanitized)

        result_items = self.huey.all_results()
        self.assertNotIn(DEMO_RAW.encode(), result_items[result_handles[1].id])
        self.assertNotIn(DEMO_RAW.encode(), result_items[result_handles[2].id])

    def test_failure_reason_is_kept_without_raw_exception_payload(self):
        calls = []

        @self.huey.task(result_boundary=AuditBoundary())
        def sanitize(case_id):
            return {'case_id': case_id, 'summary': 'matched',
                    'raw_detail': DEMO_RAW}

        @self.huey.task()
        def audit(case_id=None, summary=None):
            calls.append(('audit', case_id, summary))
            raise AuditFailure(DEMO_RAW)

        @self.huey.task()
        def record_failure(err):
            calls.append(('failure', type(err).__name__, dict(err.metadata)))

        pipe = sanitize.s('audit-2').then(audit)
        pipe.error(record_failure)
        sanitized_result, audit_result = self.huey.enqueue(pipe)

        self.execute_next()  # Sanitizer completes normally once.
        self.assertEqual(len(self.huey), 1)  # Audit stage is queued.

        self.assertTrue(self.execute_next() is None)
        self.assertEqual(len(self.huey), 1)  # Failure handler is queued.

        queued = b'\n'.join(self.huey.storage.enqueued_items())
        self.assertNotIn(DEMO_RAW.encode(), queued)

        error = audit_result.get_raw_result(preserve=True)
        self.assertTrue(isinstance(error, Error))
        self.assertEqual(error.metadata['task_id'], audit_result.id)
        self.assertEqual(error.metadata['error'], SAFE_REASON)
        self.assertIn('AuditFailure', error.metadata['error_type'])
        self.assertNotIn(DEMO_RAW, repr(error.metadata))

        error_bytes = self.huey.all_results()[audit_result.id]
        self.assertNotIn(DEMO_RAW.encode(), error_bytes)

        self.assertTrue(self.execute_next() is None)  # Run handler.
        self.assertEqual(len(self.huey), 0)

        failure = calls[-1]
        self.assertEqual(failure[0], 'failure')
        self.assertEqual(failure[1], 'TaskException')
        self.assertEqual(failure[2]['task_id'], audit_result.id)
        self.assertEqual(failure[2]['error'], SAFE_REASON)
        self.assertNotIn(DEMO_RAW, repr(failure))

        with self.assertRaises(TaskException) as ctx:
            audit_result.get()
        self.assertEqual(ctx.exception.metadata['task_id'], audit_result.id)
        self.assertNotIn(DEMO_RAW, str(ctx.exception))

        # The successful sanitizer result was safe as well.
        self.assertEqual(sanitized_result.get_raw_result(preserve=True),
                         {'case_id': 'audit-2', 'summary': 'matched'})

    def test_projection_callback_error_is_sanitized(self):
        state = []

        @self.huey.task(result_boundary=FailingProjectionBoundary())
        def sanitize(raw):
            return {'raw_detail': raw}

        @self.huey.task()
        def record_failure(err):
            state.append((type(err).__name__, dict(err.metadata)))

        task = sanitize.s(DEMO_RAW)
        task.error(record_failure)
        result = self.huey.enqueue(task)

        self.assertTrue(self.execute_next() is None)
        self.assertEqual(len(self.huey), 1)
        self.execute_next()

        error = result.get_raw_result(preserve=True)
        self.assertTrue(isinstance(error, Error))
        self.assertEqual(error.metadata['task_id'], result.id)
        self.assertEqual(error.metadata['error'], SAFE_REASON)
        self.assertNotIn(DEMO_RAW, repr(error.metadata))

        self.assertEqual(len(state), 1)
        self.assertEqual(state[0][0], 'TaskException')
        self.assertEqual(state[0][1]['task_id'], result.id)
        self.assertNotIn(DEMO_RAW, repr(state))

    def test_retry_keeps_projected_input(self):
        state = []

        @self.huey.task(result_boundary=AuditBoundary())
        def sanitize():
            return {'case_id': 'audit-3', 'summary': 'matched',
                    'raw_detail': DEMO_RAW}

        @self.huey.task(retries=1)
        def consume(case_id=None, summary=None):
            state.append((case_id, summary))
            if len(state) == 1:
                raise AuditFailure(DEMO_RAW)
            return {'case_id': case_id, 'summary': summary}

        @self.huey.task()
        def record_failure(err):
            state.append(('failure', dict(err.metadata)))

        pipe = sanitize.s().then(consume)
        pipe.error(record_failure)
        sanitized_result, consume_result = self.huey.enqueue(pipe)

        self.execute_next()
        self.assertTrue(self.execute_next() is None)  # First attempt fails.
        self.assertEqual(len(self.huey), 2)  # Handler + retry.
        self.execute_next()  # Run handler for the retried attempt.
        self.assertEqual(self.execute_next(), {'case_id': 'audit-3',
                                               'summary': 'matched'})

        self.assertEqual(state[0], ('audit-3', 'matched'))
        self.assertEqual(state[1][0], 'failure')
        self.assertEqual(state[1][1]['task_id'], consume_result.id)
        self.assertEqual(state[1][1]['error'], SAFE_REASON)
        self.assertEqual(state[2], ('audit-3', 'matched'))
        self.assertNotIn(DEMO_RAW, repr(state))

        # The retry's message and final success result remain safe.
        queued = b'\n'.join(self.huey.storage.enqueued_items())
        self.assertNotIn(DEMO_RAW.encode(), queued)
        self.assertEqual(consume_result.get_raw_result(preserve=True),
                         {'case_id': 'audit-3', 'summary': 'matched'})
        self.assertEqual(sanitized_result.get_raw_result(preserve=True),
                         {'case_id': 'audit-3', 'summary': 'matched'})
