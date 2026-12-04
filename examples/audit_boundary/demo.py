"""Offline-audit pipeline demonstrating explicit result boundaries.

Run from the repository root::

    python examples/audit_boundary/demo.py
"""
import logging

from huey import MemoryHuey
from huey import ResultBoundary
from huey.exceptions import TaskException
from huey.utils import Error


DEMO_RAW = 'AUDIT-RAW-DEMO-7F3A'
SAFE_REASON = 'audit-integrity'


class AuditFailure(Exception):
    safe_reason = SAFE_REASON


class AuditBoundary(ResultBoundary):
    def project(self, value):
        if isinstance(value, dict) and 'raw_detail' in value:
            value = dict(value)
            value.pop('raw_detail')
        return value


huey = MemoryHuey('offline-audit-demo', utc=False)
logging.getLogger('huey').disabled = True
events = []


@huey.task()
def collect_audit(case_id, raw_detail):
    return {'case_id': case_id, 'raw_detail': raw_detail}


@huey.task(result_boundary=AuditBoundary())
def sanitize_audit(case_id=None, raw_detail=None):
    return {'case_id': case_id, 'summary': 'matched',
            'raw_detail': raw_detail}


@huey.task()
def consume_audit(case_id=None, summary=None, **kwargs):
    assert 'raw_detail' not in kwargs
    events.append(('consume', case_id, summary))
    return {'case_id': case_id, 'summary': summary}


@huey.task()
def fail_audit(case_id=None, summary=None):
    events.append(('fail', case_id, summary))
    raise AuditFailure(DEMO_RAW)


@huey.task()
def record_failure(err):
    events.append(('failure', type(err).__name__, dict(err.metadata)))


def run_until_empty():
    steps = 0
    while len(huey):
        huey.execute(huey.dequeue())
        steps += 1
    return steps


def queued_bytes_are_safe():
    queued = b'\n'.join(huey.storage.enqueued_items())
    return DEMO_RAW.encode() not in queued


def check(name, condition):
    if not condition:
        raise AssertionError(name)
    print('PASS: %s' % name)


def main():
    # Normal path: the sanitizer completes once and the next stage only sees
    # the projected payload. The default dict -> kwargs expansion still applies.
    normal = (collect_audit.s('A-100', DEMO_RAW)
              .then(sanitize_audit)
              .then(consume_audit))
    normal_results = huey.enqueue(normal)
    normal_handles = list(normal_results)
    run_until_empty()

    check('normal pipeline completed',
          events[-1] == ('consume', 'A-100', 'matched'))
    sanitized = normal_handles[1].get_raw_result(preserve=True)
    check('sanitizer stored only projected fields',
          'raw_detail' not in sanitized)

    # Error path: the same sanitizer succeeds first, then a downstream stage
    # raises an exception carrying the recognizable demo value.
    failing = (collect_audit.s('A-200', DEMO_RAW)
               .then(sanitize_audit)
               .then(fail_audit))
    failing.error(record_failure)
    failing_results = huey.enqueue(failing)
    failing_handles = list(failing_results)

    # collect, sanitize and fail execute one at a time. The failure leaves
    # only the error handler queued, so inspect its serialized message too.
    for index in range(3):
        # The collector receives raw input and the sanitizer receives the
        # collector's raw result. Only messages queued after sanitization are
        # required to be free of the demo value.
        if index == 2 and not queued_bytes_are_safe():
            raise AssertionError('raw value leaked into a queued message')
        huey.execute(huey.dequeue())

    check('exactly the failure handler remains queued', len(huey) == 1)
    check('failure handler message is safe', queued_bytes_are_safe())
    huey.execute(huey.dequeue())

    check('sanitizer ran once before the failing stage',
          ('fail', 'A-200', 'matched') in events)
    failure = [event for event in events if event[0] == 'failure'][-1]
    check('failure handler received safe metadata',
          failure[1] == 'TaskException' and
          failure[2]['error'] == SAFE_REASON and
          failure[2]['task_id'] == failing_handles[2].id)
    check('raw value absent from failure handler payload',
          DEMO_RAW not in repr(failure))

    error = failing_handles[2].get_raw_result(preserve=True)
    check('failed result stores a safe Error object',
          isinstance(error, Error) and DEMO_RAW not in repr(error.metadata))

    stored = huey.all_results()
    for result in (failing_handles[1], failing_handles[2]):
        check('result %s has no raw bytes' % result.id[:8],
              DEMO_RAW.encode() not in stored[result.id])
    check('sanitizer result is safe',
          DEMO_RAW.encode() not in stored[failing_handles[1].id])

    try:
        failing_handles[2].get()
    except TaskException as exc:
        check('caller receives a safe TaskException',
              DEMO_RAW not in str(exc) and
              exc.metadata['task_id'] == failing_handles[2].id)
    else:
        raise AssertionError('expected the failing stage to raise')

    print('\nDemo complete. The raw producer result is intentionally retained; '
          'the projected stages, error-handler message and failure result are '
          'free of the demo raw value.')


if __name__ == '__main__':
    main()
