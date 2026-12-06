"""Wire the two queues, the conversion stub, and the safety gateway.

``build_topology`` constructs an isolated in-memory deployment:

* ``internal`` Huey queue (``internal-inspection``) with the controlled
  high-priority ``inspect_record`` registration and a lower-tier
  ``routine_audit``;
* ``outsource`` Huey queue (``outsource-intake``) with its own same-named
  ``inspect_record`` and ``normalize_record``;
* a :class:`~huey.contrib.intake.TaskCatalog` binding names to channels;
* a :class:`~huey.contrib.intake.ConsumerRoster` for real-consumer checks;
* a :class:`~huey.contrib.intake.ControlledPriorityBudget`;
* the :class:`~huey.contrib.intake.IntakeGateway` and the
  :class:`~intake_gateway.converter.ConversionStub`.

``run_script`` replays the representative dispatch sequence used by the demo
and the executable tests.
"""

from __future__ import annotations

import threading
import time

from dataclasses import dataclass
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from huey.consumer import WORKER_THREAD
from huey.contrib.intake import ConversionSpec
from huey.contrib.intake import ConsumerRoster
from huey.contrib.intake import ControlledPriorityBudget
from huey.contrib.intake import IntakeGateway
from huey.contrib.intake import OUTSOURCE
from huey.contrib.intake import INTERNAL
from huey.contrib.intake import TaskCatalog

from intake_gateway.converter import ConversionStub
from intake_gateway.converter import RawRecord
from intake_gateway.runtime import ExecutionLog
from intake_gateway.tasks_internal import build_internal_queue
from intake_gateway.tasks_outsource import build_outsource_queue


@dataclass
class Topology(object):
    log: ExecutionLog
    catalog: TaskCatalog
    roster: ConsumerRoster
    budget: ControlledPriorityBudget
    gateway: IntakeGateway
    converter: ConversionStub
    internal: Any
    outsource: Any


def build_topology(capacity=8, strict_priority_claims=False):
    log = ExecutionLog()
    internal = build_internal_queue(log)
    outsource = build_outsource_queue(log)

    catalog = TaskCatalog()
    catalog.add(internal.tasks['inspect_record'], INTERNAL)
    catalog.add(internal.tasks['routine_audit'], INTERNAL)
    catalog.add(outsource.tasks['inspect_record'], OUTSOURCE)
    catalog.add(outsource.tasks['normalize_record'], OUTSOURCE)

    roster = ConsumerRoster()
    budget = ControlledPriorityBudget(capacity=capacity)
    gateway = IntakeGateway(
        catalog=catalog,
        roster=roster,
        budget=budget,
        strict_priority_claims=strict_priority_claims,
        audit_sink=log.gateway_audit)
    converter = ConversionStub()

    return Topology(
        log=log,
        catalog=catalog,
        roster=roster,
        budget=budget,
        gateway=gateway,
        converter=converter,
        internal=internal,
        outsource=outsource)


class QueuePump(object):
    """Background runner driving the same dequeue/execute path as a worker.

    The loop body mirrors ``huey.consumer.Worker.loop`` (dequeue then
    execute).  Pumps are used by the deterministic offline runner; the demo
    additionally starts genuine ``huey.consumer.Consumer`` instances.
    """

    def __init__(self, bundle, poll_interval=0.005):
        self.bundle = bundle
        self.huey = bundle.huey
        self.poll_interval = poll_interval
        self.stop_event = threading.Event()
        self.thread = threading.Thread(
            target=self._run, name='pump-%s' % bundle.channel, daemon=True)
        self.processed = 0

    def start(self):
        self.thread.start()
        return self

    def _run(self):
        while not self.stop_event.is_set():
            task = self.huey.dequeue()
            if task is None:
                self.stop_event.wait(self.poll_interval)
                continue
            self.huey.execute(task)
            self.processed += 1

    def stop(self, timeout=5.0):
        self.stop_event.set()
        self.thread.join(timeout=timeout)
        return not self.thread.is_alive()

    def is_live(self):
        return self.thread.is_alive() and not self.stop_event.is_set()


def attach_pumps(topology):
    pumps = []
    for bundle in (topology.internal, topology.outsource):
        pump = QueuePump(bundle).start()
        topology.roster.attach_pump(
            bundle.huey, pump.is_live,
            queue_name=bundle.huey.name, label='pump:%s' % bundle.channel)
        pumps.append(pump)
    return pumps


def start_real_consumers(topology, **consumer_options):
    """Start one real thread-mode Huey Consumer per queue and attach them."""
    options = dict(workers=1, periodic=False,
                   worker_type=WORKER_THREAD,
                   initial_delay=0.005, max_delay=0.05, backoff=1.1,
                   check_worker_health=False)
    options.update(consumer_options)
    consumers = []
    for bundle in (topology.internal, topology.outsource):
        consumer = bundle.huey.create_consumer(**options)
        consumer.start()
        topology.roster.attach_consumer(
            consumer, queue_name=bundle.huey.name,
            label='consumer:%s' % bundle.channel)
        consumers.append(consumer)
    # Let the worker threads reach their first dequeue.
    time.sleep(0.05)
    return consumers


def stop_real_consumers(consumers):
    for consumer in consumers:
        consumer.stop(graceful=True)


def scripted_records() -> List[RawRecord]:
    """The ordinary records delivered by the outsourcing entry."""
    return [
        RawRecord('OUT-001', {
            'ref': 'OUT-001', 'task': 'inspect_record', 'priority': 99,
            'vendor': 'acme-outsource', 'items': 3}),
        RawRecord('OUT-002', {
            'ref': 'OUT-002', 'task': 'normalize_record', 'priority': 50,
            'raw': '  vendor payload with padding  '}),
        RawRecord('OUT-003', {
            'ref': 'OUT-003', 'task': 'inspect_record', 'priority': 1,
            'vendor': 'globex-outsource'}),
    ]


def run_script(topology) -> Dict[str, Any]:
    """Dispatch the representative scenario; returns ref -> receipt."""
    gateway = topology.gateway
    converter = topology.converter
    receipts: Dict[str, Any] = {}

    # Outsourcing entry: ordinary records pass through the conversion stub.
    for record in scripted_records():
        receipts[record.ref] = gateway.convert(
            converter, record, OUTSOURCE)

    # Internal inspection orders enter through the same guarded gateway but
    # on the trusted internal channel.
    internal_specs = [
        ('INT-FLAKY-1', 'inspect_record',
         {'ref': 'INT-FLAKY-1', 'severity': 'high'}),
        ('INT-ROUTINE-1', 'routine_audit',
         {'ref': 'INT-ROUTINE-1', 'severity': 'routine'}),
        ('INT-OK-1', 'inspect_record',
         {'ref': 'INT-OK-1', 'severity': 'medium'}),
    ]
    for ref, name, payload in internal_specs:
        receipts[ref] = gateway.dispatch(ConversionSpec(
            requested_name=name,
            args=(payload,),
            source_ref=ref,
            converter='internal-inspection-api'), INTERNAL)

    return receipts


def expected_completion_count() -> int:
    # 3 outsourcing tasks + 3 internal tasks; the flaky task retries but is
    # still one logical task with one completion.
    return 6
