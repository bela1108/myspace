"""Thread-safe execution audit log for the intake scenario.

The log combines Huey lifecycle signals (executing / complete / retrying /
error) with business-level records emitted by the example tasks.  It is the
observability surface used by the demo report and the tests to verify which
identity and priority each attempt actually ran under -- including retries.
"""

from __future__ import annotations

import threading
import time

from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Callable
from typing import Dict
from typing import List
from typing import Optional

from huey import signals as huey_signals


@dataclass
class LogEvent:
    seq: int
    kind: str
    channel: Optional[str]
    queue: Optional[str]
    identity: Optional[str]
    public_name: Optional[str]
    priority: Optional[int]
    task_id: Optional[str]
    attempt: Optional[int] = None
    detail: Optional[str] = None
    payload: Dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)


class ExecutionLog(object):
    def __init__(self):
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._seq = 0
        self.events: List[LogEvent] = []
        self.business_records: List[Dict[str, Any]] = []

    def _add(self, **kwargs) -> LogEvent:
        with self._condition:
            self._seq += 1
            event = LogEvent(seq=self._seq, **kwargs)
            self.events.append(event)
            self._condition.notify_all()
            return event

    def business(self, channel, queue, identity, public_name, priority,
                 task_id, payload=None, detail=None):
        record = {
            'channel': channel,
            'queue': queue,
            'identity': identity,
            'public_name': public_name,
            'priority': priority,
            'task_id': task_id,
            'payload': payload or {},
            'ts': time.time(),
        }
        with self._lock:
            self.business_records.append(record)
        return self._add(kind='business', channel=channel, queue=queue,
                         identity=identity, public_name=public_name,
                         priority=priority, task_id=task_id,
                         detail=detail, payload=record)

    def gateway_audit(self, event, payload):
        return self._add(
            kind='gateway:' + event,
            channel=payload.get('channel'),
            queue=payload.get('queue'),
            identity=payload.get('identity'),
            public_name=payload.get('public_name'),
            priority=payload.get('priority'),
            task_id=payload.get('task_id'),
            payload=payload)

    def attach_signals(self, huey, channel):
        """Record Huey task lifecycle events for one queue/channel."""

        def receiver(signal_name, task, *args, **kwargs):
            identity = huey._registry.task_to_string(type(task))
            default_retries = getattr(type(task), 'default_retries', 0) or 0
            attempt = max(1, default_retries - task.retries + 1)
            detail = None
            if signal_name == huey_signals.SIGNAL_ERROR and args:
                error = args[0]
                detail = '%s: %s' % (type(error).__name__, error)
            self._add(
                kind=signal_name,
                channel=channel,
                queue=huey.name,
                identity=identity,
                public_name=type(task).__name__,
                priority=task.priority,
                task_id=task.id,
                attempt=attempt,
                detail=detail)

        huey._signal.connect(
            receiver,
            huey_signals.SIGNAL_EXECUTING,
            huey_signals.SIGNAL_COMPLETE,
            huey_signals.SIGNAL_RETRYING,
            huey_signals.SIGNAL_ERROR)
        return receiver

    def wait_for(self, predicate: Callable[[], bool], timeout=15.0,
                 interval=0.01) -> bool:
        deadline = time.monotonic() + timeout
        with self._condition:
            while not predicate():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._condition.wait(min(interval, remaining))
            return True

    def events_for(self, kind=None, channel=None, task_id=None,
                   identity=None):
        with self._lock:
            events = list(self.events)
        result = []
        for event in events:
            if kind is not None and event.kind != kind:
                continue
            if channel is not None and event.channel != channel:
                continue
            if task_id is not None and event.task_id != task_id:
                continue
            if identity is not None and event.identity != identity:
                continue
            result.append(event)
        return result

    def count(self, kind=None, channel=None, task_id=None, identity=None):
        return len(self.events_for(kind=kind, channel=channel,
                                   task_id=task_id, identity=identity))

    def execution_priorities(self, identity=None, channel=None):
        return [event.priority for event in
                self.events_for(kind=huey_signals.SIGNAL_EXECUTING,
                                channel=channel, identity=identity)]
