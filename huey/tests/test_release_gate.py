import os
import subprocess
import sys
import unittest

# Allow direct execution (``python huey/tests/test_release_gate.py``) as well
# as ``python -m unittest huey.tests.test_release_gate`` from the repo root.
if __package__ in (None, ''):
    sys.path.insert(0, os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))

import logging

from huey.exceptions import TaskException
from huey.storage import MemoryStorage
from huey.contrib.release_gate import ActionSuspended
from huey.contrib.release_gate import AuditLog
from huey.contrib.release_gate import ConfigGate
from huey.contrib.release_gate import GatedResult
from huey.contrib.release_gate import GatedHuey
from huey.contrib.release_gate import GateSpec
from huey.contrib.release_gate import LineageRegistry
from huey.contrib.release_gate import POINT_EXECUTION
from huey.contrib.release_gate import POINT_REPLAY
from huey.contrib.release_gate import POINT_SCHEDULE
from huey.contrib.release_gate import QuarantineLedger
from huey.contrib.release_gate import ReleaseCoordinator
from huey.contrib.release_gate import ROLE_CLEANUP
from huey.contrib.release_gate import ROLE_ERROR
from huey.contrib.release_gate import ROLE_OUTBOUND
from huey.contrib.release_gate import ROLE_PARENT
from huey.contrib.release_gate import ROLE_REFRESH
from huey.contrib.release_gate import ROLE_RETRY
from huey.contrib.release_gate import ROLE_CALLBACK
from huey.contrib.release_gate import TaskArchive
from huey.contrib.release_gate import drain_queue


class _NullHandler(logging.Handler):
    def emit(self, record):
        pass


logging.getLogger('huey').addHandler(_NullHandler())

CFG_OLD = 'cfg-20261120-stable'
CFG_NEW = 'cfg-20261205-release'

REPO_ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
SCENARIO_SCRIPT = os.path.join(REPO_ROOT, 'release_gate_scenario.py')


class GateHarness(object):
    """Wire a fresh in-memory gated Huey plus coordinator for one test."""

    def __init__(self, hold_primary=False, store_intermediate_errors=True):
        self.events = []
        self.gate = ConfigGate(hold_primary=hold_primary)
        self.coordinator = ReleaseCoordinator(
            gate=self.gate,
            lineage=LineageRegistry(),
            quarantine=QuarantineLedger(),
            archive=TaskArchive(),
            audit=AuditLog())
        self.huey = GatedHuey(
            'release-gate-test',
            coordinator=self.coordinator,
            storage_class=MemoryStorage,
            utc=False,
            results=True,
            store_intermediate_errors=store_intermediate_errors)

    def drain(self):
        return drain_queue(self.huey)

    def spec(self, version=CFG_NEW, lane='release', role=ROLE_PARENT,
             root_id=None, parent_id=None, action=''):
        return GateSpec(version, lane, role,
                         root_id=root_id,
                         parent_id=parent_id,
                         action=action)


class ConfigGatePolicyTests(unittest.TestCase):
    def test_approved_versions_pass(self):
        gate = ConfigGate()
        old = GateSpec(CFG_OLD, 'public', ROLE_REFRESH)
        self.assertTrue(gate.decide(old).approved)
        self.assertTrue(gate.decide(GateSpec()).approved)

    def test_suspension_isolates_continuations_but_admits_primary(self):
        gate = ConfigGate()
        new_parent = GateSpec(CFG_NEW, 'release', ROLE_PARENT,
                              root_id='rel-1')
        new_callback = GateSpec(CFG_NEW, 'release', ROLE_CALLBACK,
                                parent_id='rel-1')
        new_error = GateSpec(CFG_NEW, 'release', ROLE_ERROR)
        new_retry = GateSpec(CFG_NEW, 'release', ROLE_RETRY)

        gate.suspend(CFG_NEW, reason='on-call pin')

        self.assertTrue(gate.decide(
            GateSpec(CFG_OLD, 'public', ROLE_REFRESH)).approved)
        # The admitted parent still runs so its failure is observable.
        self.assertTrue(gate.decide(new_parent).approved)
        for spec in (new_callback, new_error, new_retry):
            decision = gate.decide(spec)
            self.assertFalse(decision.approved, spec)
            self.assertIn('suspended', decision.reason)

    def test_hold_primary_mode_blocks_parents_too(self):
        gate = ConfigGate(hold_primary=True)
        gate.suspend(CFG_NEW)
        decision = gate.decide(GateSpec(CFG_NEW, 'release', ROLE_PARENT))
        self.assertFalse(decision.approved)

    def test_resume_re_approves_version(self):
        gate = ConfigGate()
        gate.suspend(CFG_NEW)
        self.assertTrue(gate.is_suspended(CFG_NEW))
        self.assertTrue(gate.resume(CFG_NEW))
        self.assertFalse(gate.is_suspended(CFG_NEW))
        self.assertTrue(gate.decide(
            GateSpec(CFG_NEW, 'release', ROLE_OUTBOUND)).approved)


class SchedulingFunnelTests(unittest.TestCase):
    def setUp(self):
        self.h = GateHarness()

    def test_held_enqueue_diverts_task_and_handle_shares_decision(self):
        h = self.h

        @h.huey.task()
        def external_dispatch(release_id):
            h.events.append(('dispatch', release_id))

        task = external_dispatch.s('rel-038')
        task.kwargs['gate'] = h.spec(
            role=ROLE_OUTBOUND, root_id='rel-038',
            action='external outbound').to_dict()

        h.gate.suspend(CFG_NEW)
        handle = h.coordinator.submit_task(task)

        self.assertTrue(handle.held)
        self.assertIsNotNone(handle.hold)
        self.assertEqual(handle.id, task.id)
        with self.assertRaises(ActionSuspended):
            handle.get()
        self.assertEqual(h.huey.pending_count(), 0)

        h.drain()
        self.assertEqual(h.events, [])
        self.assertEqual(len(h.coordinator.quarantine), 1)
        entry = h.coordinator.quarantine.entries()[0]
        self.assertEqual(entry.point, POINT_SCHEDULE)
        self.assertEqual(entry.spec['config_version'], CFG_NEW)
        self.assertEqual(entry.status, 'held')

        enqueue_events = h.coordinator.audit.of_kind('enqueue')
        self.assertEqual(len(enqueue_events), 1)
        self.assertFalse(enqueue_events[0]['decision']['approved'])
        self.assertEqual(enqueue_events[0]['decision']['reason'],
                         entry.reason)

    def test_untagged_task_passes_through_and_result_handle_works(self):
        h = self.h

        @h.huey.task()
        def plain_task(value):
            h.events.append(value)
            return value * 2

        handle = plain_task(21)
        self.assertIsInstance(handle, GatedResult)
        self.assertTrue(handle.approved)

        h.drain()
        self.assertEqual(h.events, [21])
        self.assertEqual(handle.get(), 42)
        self.assertEqual(len(h.coordinator.quarantine), 0)

    def test_execution_guard_holds_callback_already_queued(self):
        h = self.h

        @h.huey.task()
        def stale_callback(payload):
            h.events.append(('stale', payload))

        task = stale_callback.s('parent-result')
        task.kwargs['gate'] = h.spec(
            role=ROLE_CALLBACK, root_id='done-parent',
            parent_id='done-parent').to_dict()

        handle = h.coordinator.submit_task(task)  # gate open
        self.assertTrue(handle.approved)
        self.assertEqual(h.huey.pending_count(), 1)

        # On-call pins the version while the callback is still in the queue.
        h.gate.suspend(CFG_NEW, reason='freeze release config')
        h.drain()

        self.assertEqual(h.events, [])
        holds = h.coordinator.quarantine.for_task(task.id)
        self.assertEqual(len(holds), 1)
        self.assertEqual(holds[0].point, POINT_EXECUTION)
        self.assertEqual(h.huey.pending_count(), 0)
        execute_events = [e for e in h.coordinator.audit.for_task(task.id)
                          if e['kind'] == 'execute']
        self.assertFalse(execute_events[0]['decision']['approved'])

    def test_completed_parent_leaves_queued_callback_then_guard_isolates(self):
        # Exact story ordering: parent finishes while the old policy is in
        # force; its callback remains in the broker; suspension then catches
        # the callback at the execution checkpoint.
        h = self.h

        @h.huey.task()
        def finished_release_parent():
            h.events.append('parent-finished')
            return 'parent-value'

        @h.huey.task()
        def pending_outbound(payload):
            h.events.append(('pending-outbound', payload))

        parent = finished_release_parent.s(id='finished-parent-id')
        parent.kwargs['gate'] = h.spec(
            role=ROLE_PARENT, root_id='finished-parent-id').to_dict()
        h.coordinator.wire(
            parent, pending_outbound,
            gate=h.spec(role=ROLE_CALLBACK, root_id='finished-parent-id'))
        h.coordinator.submit_task(parent)

        parent_message = h.huey.dequeue()
        h.huey.execute(parent_message)

        self.assertEqual(h.events, ['parent-finished'])
        self.assertEqual(h.huey.pending_count(), 1)

        h.gate.suspend(CFG_NEW)
        h.drain()

        self.assertEqual(h.events, ['parent-finished'])
        entry = h.coordinator.quarantine.entries()[0]
        self.assertEqual(entry.task_name, 'pending_outbound')
        self.assertEqual(entry.point, POINT_EXECUTION)


class RetryAndErrorTests(unittest.TestCase):
    def setUp(self):
        self.h = GateHarness(store_intermediate_errors=False)

    def test_automatic_retry_of_suspended_lineage_is_held(self):
        h = self.h
        attempts = []

        @h.huey.task(retries=2, retry_delay=0)
        def flaky_restricted_parent():
            attempts.append(1)
            raise RuntimeError('persistent restricted failure')

        task = flaky_restricted_parent.s(id='retry-restricted-id')
        task.kwargs['gate'] = h.spec(
            role=ROLE_PARENT, root_id='retry-restricted-id').to_dict()

        h.gate.suspend(CFG_NEW)
        h.coordinator.submit_task(task)
        h.drain()

        # The admitted first attempt runs; the automatic retry is evaluated
        # as a continuation action and quarantined, never re-enqueued.
        self.assertEqual(len(attempts), 1)
        retry_holds = [e for e in h.coordinator.quarantine.entries()
                       if e.spec and e.spec['role'] == ROLE_RETRY]
        self.assertEqual(len(retry_holds), 1)
        self.assertEqual(retry_holds[0].point, POINT_SCHEDULE)
        self.assertEqual(h.huey.pending_count(), 0)

    def test_error_callback_does_not_replace_suspended_outbound(self):
        h = self.h

        @h.huey.task()
        def restricted_parent(release_id):
            h.events.append(('restricted-parent', release_id))
            raise RuntimeError('restricted release boom')

        @h.huey.task()
        def error_outbound(error):
            h.events.append(('error-outbound', str(error)))

        @h.huey.task()
        def release_outbound(release_id):
            h.events.append(('release-outbound', release_id))

        parent = restricted_parent.s('rel-038', id='restricted-parent-038')
        parent.kwargs['gate'] = h.spec(
            role=ROLE_PARENT, root_id='rel-038',
            action='restricted release parent').to_dict()

        error_child = h.coordinator.wire(
            parent, error_outbound,
            gate=h.spec(role=ROLE_ERROR, root_id='rel-038',
                        action='failure outbound'),
            on='error')

        suspended_dispatch = release_outbound.s('rel-038')
        suspended_dispatch.kwargs['gate'] = h.spec(
            role=ROLE_OUTBOUND, root_id='rel-038',
            action='suspended external dispatch').to_dict()

        h.gate.suspend(CFG_NEW, reason='freeze new release outbound')
        parent_handle = h.coordinator.submit_task(parent)
        dispatch_handle = h.coordinator.submit_task(suspended_dispatch)

        self.assertTrue(parent_handle.approved)
        self.assertTrue(dispatch_handle.held)

        h.drain()

        # The restricted parent runs exactly once and fails.
        self.assertEqual(h.events,
                         [('restricted-parent', 'rel-038')])

        # The error callback and the suspended outbound never fire.
        self.assertFalse(
            [event for event in h.events
             if event[0] in ('error-outbound', 'release-outbound')])

        # The result handle plane still observes the terminal failure.
        with self.assertRaises(TaskException):
            parent_handle.get(blocking=False)

        held_names = [(entry.task_name, entry.point)
                      for entry in h.coordinator.quarantine.entries()]
        self.assertIn(('error_outbound', POINT_SCHEDULE), held_names)
        self.assertIn(('release_outbound', POINT_SCHEDULE), held_names)

        # Parent relation is preserved on the error callback message.
        self.assertEqual(
            h.coordinator.lineage.parent_of(error_child.id), parent.id)
        self.assertEqual(h.coordinator.lineage.root_of(error_child.id),
                         'rel-038')

        # The error-handler scheduling decision is the same policy verdict.
        error_enqueue = [e for e in h.coordinator.audit.for_task(
            error_child.id) if e['kind'] == 'enqueue']
        self.assertTrue(error_enqueue)
        self.assertFalse(error_enqueue[-1]['decision']['approved'])


class PublicSiblingTests(unittest.TestCase):
    def setUp(self):
        self.h = GateHarness()

    def test_public_sibling_runs_and_triggers_cleanup(self):
        h = self.h

        @h.huey.task()
        def public_refresh():
            h.events.append('public-refresh')
            return 'refresh-result'

        @h.huey.task()
        def public_cleanup(payload):
            h.events.append(('public-cleanup', payload))

        sibling = public_refresh.s(id='public-sibling-038')
        sibling.kwargs['gate'] = GateSpec(
            CFG_OLD, 'public', ROLE_REFRESH, root_id='sib-038',
            action='old-config public refresh').to_dict()
        cleanup_child = h.coordinator.wire(
            sibling, public_cleanup,
            gate=GateSpec(CFG_OLD, 'public', ROLE_CLEANUP,
                          root_id='sib-038', action='cleanup'))

        # Suspending the new config must not affect the old public lane.
        h.gate.suspend(CFG_NEW)
        handle = h.coordinator.submit_task(sibling)

        self.assertTrue(handle.approved)
        h.drain()

        self.assertEqual(h.events,
                         ['public-refresh',
                          ('public-cleanup', 'refresh-result')])
        self.assertEqual(
            h.coordinator.lineage.parent_of(cleanup_child.id), sibling.id)
        self.assertEqual(len(h.coordinator.quarantine), 0)


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.h = GateHarness()

    def test_replay_old_task_id_preserves_parent_relation(self):
        h = self.h

        @h.huey.task()
        def legacy_public_refresh():
            h.events.append('legacy-refresh')
            return 'legacy-value'

        @h.huey.task()
        def legacy_cleanup(payload):
            h.events.append(('legacy-cleanup', payload))

        parent = legacy_public_refresh.s(id='legacy-refresh-old-id')
        parent.kwargs['gate'] = GateSpec(
            CFG_OLD, 'public', ROLE_REFRESH, root_id='legacy-1').to_dict()
        cleanup_child = h.coordinator.wire(
            parent, legacy_cleanup,
            gate=GateSpec(CFG_OLD, 'public', ROLE_CLEANUP,
                          root_id='legacy-1'))

        h.coordinator.submit_task(parent)
        h.drain()
        self.assertEqual(
            h.events,
            ['legacy-refresh', ('legacy-cleanup', 'legacy-value')])

        # Replay the old task id: the archived graph keeps the same id and
        # the parent/cleanup link.
        replay_handle = h.coordinator.replay('legacy-refresh-old-id')
        self.assertTrue(replay_handle.approved)
        self.assertEqual(replay_handle.id, 'legacy-refresh-old-id')

        h.drain()

        self.assertEqual(h.events.count('legacy-refresh'), 2)
        cleanup_runs = [e for e in h.events
                        if isinstance(e, tuple) and e[0] == 'legacy-cleanup']
        self.assertEqual(len(cleanup_runs), 2)
        self.assertEqual(cleanup_runs[-1], ('legacy-cleanup', 'legacy-value'))
        self.assertEqual(
            h.coordinator.lineage.parent_of(cleanup_child.id),
            'legacy-refresh-old-id')
        self.assertIn('legacy-refresh-old-id', h.coordinator.archive.ids())

    def test_replay_suspended_id_stays_gated_until_approval(self):
        h = self.h

        @h.huey.task()
        def held_outbound(release_id):
            h.events.append(('held-outbound', release_id))

        task = held_outbound.s('rel-held', id='held-outbound-old-id')
        task.kwargs['gate'] = GateSpec(
            CFG_NEW, 'release', ROLE_OUTBOUND, root_id='rel-held').to_dict()

        h.gate.suspend(CFG_NEW)
        first = h.coordinator.submit_task(task)
        self.assertTrue(first.held)

        replay_handle = h.coordinator.replay('held-outbound-old-id',
                                             point=POINT_REPLAY)
        self.assertTrue(replay_handle.held)
        h.drain()
        self.assertEqual(h.events, [])

        # Approval is the only way the quarantined actions may run.
        released = h.coordinator.approve_version(CFG_NEW)
        self.assertTrue(released)
        self.assertTrue(all(result.approved for result in released))
        h.drain()
        self.assertEqual(h.events,
                         [('held-outbound', 'rel-held'),
                          ('held-outbound', 'rel-held')])


class ScenarioScriptTests(unittest.TestCase):
    def test_acceptance_scenario_script_passes(self):
        self.assertTrue(os.path.exists(SCENARIO_SCRIPT))
        env = dict(os.environ)
        env['PYTHONPATH'] = REPO_ROOT + os.pathsep + env.get('PYTHONPATH', '')
        proc = subprocess.run(
            [sys.executable, SCENARIO_SCRIPT],
            cwd=REPO_ROOT, env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60)
        output = proc.stdout.decode('utf-8', 'replace')
        self.assertEqual(proc.returncode, 0, output)
        self.assertIn('SCENARIO PASS', output)


if __name__ == '__main__':
    unittest.main(verbosity=2)
