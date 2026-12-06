#!/usr/bin/env python
"""End-to-end walkthrough: two small Huey queues + one conversion stub.

Run from the repository root with the project interpreter::

    .venv/bin/python examples/intake_gateway/run_demo.py

The script starts one real thread-mode Huey consumer per queue, routes the
scripted outsourcing records through the deterministic conversion stub and
the controlled intake gateway, exercises the same-name registration
collision and the retried internal task, performs negative eligibility /
cross-channel / budget checks, and exits non-zero if any invariant fails.
"""

from __future__ import annotations

import logging
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES_DIR = os.path.dirname(HERE)
REPO_ROOT = os.path.dirname(EXAMPLES_DIR)
for _path in (EXAMPLES_DIR, REPO_ROOT):
    if _path not in sys.path:
        sys.path.insert(0, _path)

logging.getLogger('huey').addHandler(logging.NullHandler())

from huey import MemoryHuey  # noqa: E402
from huey.contrib.intake import CrossChannelIdentityError  # noqa: E402
from huey.contrib.intake import ConsumerNotEligible  # noqa: E402
from huey.contrib.intake import ControlledPriorityBudget  # noqa: E402
from huey.contrib.intake import ConversionSpec  # noqa: E402
from huey.contrib.intake import OUTSOURCE  # noqa: E402
from huey.contrib.intake import OutsourcingBudgetViolation  # noqa: E402
from huey.contrib.intake import CONTROLLED_PRIORITY  # noqa: E402

from intake_gateway.converter import RawRecord  # noqa: E402
from intake_gateway.scenario import build_topology  # noqa: E402
from intake_gateway.scenario import expected_completion_count  # noqa: E402
from intake_gateway.scenario import run_script  # noqa: E402
from intake_gateway.scenario import start_real_consumers  # noqa: E402
from intake_gateway.scenario import stop_real_consumers  # noqa: E402
from intake_gateway.tasks_internal import INTERNAL_INSPECT_IDENTITY  # noqa: E402
from intake_gateway.tasks_outsource import OUTSOURCE_INSPECT_IDENTITY  # noqa: E402


def main() -> int:
    print('=' * 78)
    print('Controlled intake demo: internal high-priority queue + outsourcing')
    print('intake queue + deterministic conversion stub')
    print('=' * 78)

    topology = build_topology(capacity=8)
    log = topology.log
    checks = []

    def check(label, condition, detail=''):
        ok = bool(condition)
        checks.append((label, ok))
        print('  [%s] %s%s' % ('PASS' if ok else 'FAIL', label,
                                '' if ok or not detail else ' -- %s' % detail))

    consumers = []
    try:
        # --- Boot the two real queues/consumers and register eligibility. --
        consumers = start_real_consumers(topology)
        check('live consumer attached to internal-inspection',
              bool(topology.roster.live_for(topology.internal.huey.name)))
        check('live consumer attached to outsource-intake',
              bool(topology.roster.live_for(topology.outsource.huey.name)))

        # --- Replay the representative conversion/dispatch sequence. -------
        receipts = run_script(topology)
        check('six scenario dispatches produced receipts',
              len(receipts) == 6, 'got %d' % len(receipts))

        completed = log.wait_for(
            lambda: log.count(kind='complete') >= expected_completion_count(),
            timeout=20.0)
        check('all six logical tasks reached completion', completed,
              'complete events=%d' % log.count(kind='complete'))

        # --- Receipt-level routing and priority provenance. ---------------
        out_001 = receipts['OUT-001']
        check('OUT-001 same-name task resolves to outsource registration',
              out_001.identity == OUTSOURCE_INSPECT_IDENTITY and
              out_001.queue_name == topology.outsource.huey.name,
              out_001.identity)
        check('OUT-001 spoofed priority=99 discarded; registered p=0 used',
              out_001.effective_priority == 0 and
              out_001.claimed_priority_discarded == 99 and
              out_001.slot is None,
              'effective=%r claimed=%r slot=%r' % (
                  out_001.effective_priority,
                  out_001.claimed_priority_discarded, out_001.slot))
        check('OUT-002 normalize uses its registration (priority unset)',
              receipts['OUT-002'].identity.endswith('.normalize_record') and
              receipts['OUT-002'].effective_priority is None and
              receipts['OUT-002'].slot is None)
        check('OUT-003 spoofed priority=1 discarded; registered p=0 used',
              receipts['OUT-003'].effective_priority == 0 and
              receipts['OUT-003'].claimed_priority_discarded == 1)

        flaky = receipts['INT-FLAKY-1']
        ok_int = receipts['INT-OK-1']
        routine = receipts['INT-ROUTINE-1']
        check('INT-FLAKY resolves to internal controlled registration p=20',
              flaky.identity == INTERNAL_INSPECT_IDENTITY and
              flaky.effective_priority == CONTROLLED_PRIORITY and
              flaky.priority_source == 'task_registration:%s' %
              INTERNAL_INSPECT_IDENTITY and flaky.slot is not None)
        check('INT-OK uses the same controlled registration and slot budget',
              ok_int.identity == INTERNAL_INSPECT_IDENTITY and
              ok_int.effective_priority == CONTROLLED_PRIORITY and
              ok_int.slot is not None)
        check('INT-ROUTINE uses lower registered tier p=1 and no controlled slot',
              routine.identity.endswith('.routine_audit') and
              routine.effective_priority == 1 and routine.slot is None)

        # --- Same-name registrations both executed, with distinct identity. -
        internal_exec = log.events_for(kind='executing',
                                       identity=INTERNAL_INSPECT_IDENTITY)
        outsource_exec = log.events_for(
            kind='executing', identity=OUTSOURCE_INSPECT_IDENTITY)
        check('internal inspect attempts all ran at registered p=20',
              len(internal_exec) == 4 and
              all(e.priority == CONTROLLED_PRIORITY for e in internal_exec),
              'priorities=%r' % [e.priority for e in internal_exec])
        check('outsource inspect attempts ran at registered p=0',
              len(outsource_exec) == 2 and
              all(e.priority == 0 for e in outsource_exec),
              'priorities=%r' % [e.priority for e in outsource_exec])
        check('same public name did not alias across registries',
              {e.task_id for e in internal_exec}.isdisjoint(
                  {e.task_id for e in outsource_exec}))

        # --- Retry handling: same task id/identity/priority across attempts. --
        flaky_attempts = log.events_for(kind='executing',
                                       task_id=flaky.task_id)
        check('retried internal task made three execution attempts',
              len(flaky_attempts) == 3,
              'attempts=%d' % len(flaky_attempts))
        check('every retry kept the explicitly registered internal priority',
              [e.priority for e in flaky_attempts] == [20, 20, 20],
              'priorities=%r' % [e.priority for e in flaky_attempts])
        check('retry lifecycle emitted two retrying and two error events',
              log.count(kind='retrying', task_id=flaky.task_id) == 2 and
              log.count(kind='error', task_id=flaky.task_id) == 2)
        check('retried task completed once',
              log.count(kind='complete', task_id=flaky.task_id) == 1)
        flaky_slots = [t for t in topology.budget.granted_tokens()
                       if t.task_id == flaky.task_id]
        check('controlled slot reserved once at admission, not per retry',
              len(flaky_slots) == 1)

        # --- Budget isolation: outsourcing never occupies controlled slots. -
        check('controlled ledger holds only internal tokens',
              topology.budget.assert_only_internal_occupancy() and
              all(t.channel == 'internal'
                  for t in topology.budget.granted_tokens()) and
              topology.budget.granted_count == 2,
              'granted=%d' % topology.budget.granted_count)
        outsource_entry = topology.catalog.get(OUTSOURCE, 'inspect_record')
        try:
            topology.budget.reserve(outsource_entry)
            check('budget rejects an outsource registration reservation', False)
        except OutsourcingBudgetViolation:
            check('budget rejects an outsource registration reservation', True)

        # --- Negative: cross-channel identity attack via outsource entry. --
        attack = RawRecord('ATTACK-CROSS', {
            'ref': 'ATTACK-CROSS', 'task': INTERNAL_INSPECT_IDENTITY,
            'priority': 99})
        internal_q_before = topology.internal.huey.storage.queue_size()
        outsource_q_before = topology.outsource.huey.storage.queue_size()
        try:
            topology.gateway.convert(topology.converter, attack, OUTSOURCE)
            check('outsource entry cannot dispatch internal identity', False)
        except CrossChannelIdentityError:
            check('outsource entry cannot dispatch internal identity', True)
        check('cross-channel rejection enqueued nothing',
              topology.internal.huey.storage.queue_size() == internal_q_before
              and topology.outsource.huey.storage.queue_size() ==
              outsource_q_before)
        check('rejection audited on the gateway',
              any(r['error_type'] == 'CrossChannelIdentityError'
                  for r in topology.gateway.rejections))

        # --- Negative: real consumer eligibility for an unstaffed queue. ----
        standby = MemoryHuey(name='internal-inspection-standby', results=False)

        @standby.task(name='standby_check', priority=CONTROLLED_PRIORITY)
        def standby_check(record, task=None):
            return {'status': 'standby'}

        topology.catalog.add(standby_check, 'internal')
        try:
            topology.gateway.dispatch(ConversionSpec(
                requested_name='standby_check', args=({'ref': 'STANDBY'},),
                source_ref='STANDBY'), 'internal')
            check('dispatch to queue without live consumer is refused', False)
        except ConsumerNotEligible:
            check('dispatch to queue without live consumer is refused', True)

        check('conversion stub handled the three records plus the attack',
              len(topology.converter.conversions) == 4,
              'conversions=%d' % len(topology.converter.conversions))

        # --- Print the audited timeline for the human operator. -------------
        _print_report(topology, receipts)

    finally:
        stop_real_consumers(consumers)
        check('both real consumers stopped cleanly',
              not topology.roster.live_for(topology.internal.huey.name) and
              not topology.roster.live_for(topology.outsource.huey.name))

    failed = [label for label, ok in checks if not ok]
    print('-' * 78)
    if failed:
        print('DEMO RESULT: FAIL (%d check(s) failed)' % len(failed))
        for label in failed:
            print('  - %s' % label)
        return 1
    print('DEMO RESULT: PASS — %d invariant checks passed' % len(checks))
    print('Outsourcing dispatch stayed on the standard queue with registered')
    print('priority; controlled internal slots were used only by internal')
    print('registrations; retries kept the explicit internal priority.')
    return 0


def _print_report(topology, receipts):
    print('-' * 78)
    print('Dispatch receipts (priority authority = task registration):')
    print('  %-12s %-10s %-24s %-22s %-8s %-6s %-8s' % (
        'ref', 'channel', 'queue', 'task', 'priority', 'slot', 'claimed'))
    for ref, receipt in receipts.items():
        print('  %-12s %-10s %-24s %-22s %-8r %-6s %-8r' % (
            ref, receipt.channel, receipt.queue_name, receipt.public_name,
            receipt.effective_priority,
            receipt.slot.token_id if receipt.slot else '-',
            receipt.claimed_priority_discarded))

    print('-' * 78)
    print('Internal retried task timeline (INT-FLAKY-1):')
    flaky_id = receipts['INT-FLAKY-1'].task_id
    for event in topology.log.events_for(task_id=flaky_id):
        print('  #%02d %-9s attempt=%s priority=%r %s' % (
            event.seq, event.kind, event.attempt, event.priority,
            event.detail or ''))

    print('-' * 78)
    print('Execution order per queue (signal timeline):')
    for channel, identity in (
            ('internal', INTERNAL_INSPECT_IDENTITY),
            ('outsource', OUTSOURCE_INSPECT_IDENTITY)):
        seq = ['%s(p=%r)' % (e.kind, e.priority)
               for e in topology.log.events_for(channel=channel)
               if e.kind in ('executing', 'retrying', 'complete', 'error')]
        print('  [%s] %s' % (channel, ' -> '.join(seq)))


if __name__ == '__main__':
    sys.exit(main())
