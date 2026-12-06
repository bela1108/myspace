"""Internal inspection queue: the controlled high-priority Huey queue.

The authoritative priority for internal inspection work is declared here,
on the task registration (``priority=CONTROLLED_PRIORITY``).  Inbound data
can never override it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from typing import Dict

from huey import MemoryHuey
from huey.contrib.intake import CONTROLLED_PRIORITY


INTERNAL_QUEUE_NAME = 'internal-inspection'
INTERNAL_INSPECT_IDENTITY = 'intake_gateway.tasks_internal.inspect_record'
INTERNAL_AUDIT_IDENTITY = 'intake_gateway.tasks_internal.routine_audit'


@dataclass
class QueueBundle(object):
    channel: str
    huey: MemoryHuey
    tasks: Dict[str, Any]
    state: Dict[str, Any]


def build_internal_queue(log):
    """Create the internal Huey instance and its registered tasks."""
    huey = MemoryHuey(name=INTERNAL_QUEUE_NAME, results=False)
    # ref -> number of induced transient failures still to raise.
    failure_schedule = {'INT-FLAKY-1': 2}

    @huey.task(name='inspect_record', priority=CONTROLLED_PRIORITY,
               retries=2, retry_delay=0, context=True)
    def inspect_record(record, task=None):
        ref = record.get('ref') if isinstance(record, dict) else None
        remaining = failure_schedule.get(ref, 0)
        if remaining > 0:
            failure_schedule[ref] = remaining - 1
            log.business(
                channel='internal', queue=huey.name,
                identity=huey._registry.task_to_string(type(task)),
                public_name='inspect_record', priority=task.priority,
                task_id=task.id,
                payload={'ref': ref, 'phase': 'transient-failure',
                         'failures_left': remaining - 1},
                detail='raising to exercise Huey retry')
            raise RuntimeError('internal inspection backend transient failure')

        log.business(
            channel='internal', queue=huey.name,
            identity=huey._registry.task_to_string(type(task)),
            public_name='inspect_record', priority=task.priority,
            task_id=task.id,
            payload={'ref': ref, 'phase': 'completed',
                     'record': record})
        return {'status': 'internal-inspected', 'ref': ref}

    @huey.task(name='routine_audit', priority=1, context=True)
    def routine_audit(record, task=None):
        ref = record.get('ref') if isinstance(record, dict) else None
        log.business(
            channel='internal', queue=huey.name,
            identity=huey._registry.task_to_string(type(task)),
            public_name='routine_audit', priority=task.priority,
            task_id=task.id,
            payload={'ref': ref, 'phase': 'completed', 'record': record})
        return {'status': 'routine-audited', 'ref': ref}

    log.attach_signals(huey, 'internal')
    return QueueBundle(
        channel='internal', huey=huey,
        tasks={'inspect_record': inspect_record,
               'routine_audit': routine_audit},
        state={'failure_schedule': failure_schedule})
