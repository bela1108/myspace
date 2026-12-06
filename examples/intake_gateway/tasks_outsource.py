"""Outsourcing intake queue: ordinary vendor records converted to Huey tasks.

This deployment independently registers a task with the same public name
``inspect_record`` as the internal queue.  It is a separate Huey instance
with its own registry and its own (standard) priority, so the two same-named
registrations never share identity or budget.
"""

from __future__ import annotations

from huey import MemoryHuey
from huey.contrib.intake import STANDARD_PRIORITY

from intake_gateway.tasks_internal import QueueBundle


OUTSOURCE_QUEUE_NAME = 'outsource-intake'
OUTSOURCE_INSPECT_IDENTITY = 'intake_gateway.tasks_outsource.inspect_record'
OUTSOURCE_NORMALIZE_IDENTITY = 'intake_gateway.tasks_outsource.normalize_record'


def build_outsource_queue(log):
    """Create the outsourcing Huey instance and its registered tasks."""
    huey = MemoryHuey(name=OUTSOURCE_QUEUE_NAME, results=False)

    @huey.task(name='inspect_record', priority=STANDARD_PRIORITY,
               retries=0, context=True)
    def inspect_record(record, task=None):
        ref = record.get('ref') if isinstance(record, dict) else None
        log.business(
            channel='outsource', queue=huey.name,
            identity=huey._registry.task_to_string(type(task)),
            public_name='inspect_record', priority=task.priority,
            task_id=task.id,
            payload={'ref': ref, 'phase': 'completed', 'record': record})
        return {'status': 'outsource-accepted', 'ref': ref}

    @huey.task(name='normalize_record', priority=None, context=True)
    def normalize_record(record, task=None):
        raw = record.get('raw', '') if isinstance(record, dict) else ''
        normalized = str(raw).strip()
        ref = record.get('ref') if isinstance(record, dict) else None
        log.business(
            channel='outsource', queue=huey.name,
            identity=huey._registry.task_to_string(type(task)),
            public_name='normalize_record', priority=task.priority,
            task_id=task.id,
            payload={'ref': ref, 'phase': 'completed',
                     'normalized': normalized})
        return {'status': 'normalized', 'ref': ref, 'value': normalized}

    log.attach_signals(huey, 'outsource')
    return QueueBundle(
        channel='outsource', huey=huey,
        tasks={'inspect_record': inspect_record,
               'normalize_record': normalize_record},
        state={})
