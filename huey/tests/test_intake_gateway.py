import logging
import os
import subprocess
import sys
import time
import unittest

from huey import MemoryHuey
from huey.consumer import WORKER_THREAD
from huey.contrib.intake import ConsumerNotEligible
from huey.contrib.intake import ConsumerRoster
from huey.contrib.intake import ControlledBudgetExhausted
from huey.contrib.intake import ControlledPriorityBudget
from huey.contrib.intake import ConversionSpec
from huey.contrib.intake import CrossChannelIdentityError
from huey.contrib.intake import IntakeGateway
from huey.contrib.intake import OUTSOURCE
from huey.contrib.intake import INTERNAL
from huey.contrib.intake import OutsourcingBudgetViolation
from huey.contrib.intake import PrioritySourceViolation
from huey.contrib.intake import TaskCatalog
from huey.contrib.intake import TaskIdentityNotFound
from huey.contrib.intake import drain_huey

logging.getLogger('huey').addHandler(logging.NullHandler())

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
EXAMPLES_DIR = os.path.join(REPO_ROOT, 'examples')
if EXAMPLES_DIR not in sys.path:
    sys.path.insert(0, EXAMPLES_DIR)

from intake_gateway.converter import RawRecord  # noqa: E402
from intake_gateway.scenario import attach_pumps  # noqa: E402
from intake_gateway.scenario import build_topology  # noqa: E402
from intake_gateway.scenario import run_script  # noqa: E402
from intake_gateway.tasks_internal import INTERNAL_INSPECT_IDENTITY  # noqa: E402
from intake_gateway.tasks_outsource import OUTSOURCE_INSPECT_IDENTITY  # noqa: E402


class GatewayCoreTestCase(unittest.TestCase):
    """Unit tests for the channel-scoped gateway primitives."""

    def setUp(self):
        self.internal = MemoryHuey(name='core-internal', results=False)
        self.outsource = MemoryHuey(name='core-outsource', results=False)
        self.internal_runs = []
        self.outsource_runs = []

        @self.internal.task(name='inspect_record', priority=20,
                            retries=0, context=True)
        def internal_inspect(record, task=None):
            identity = self.internal._registry.task_to_string(type(task))
            self.internal_runs.append(
                (record, task.priority, identity, task.id))
            return 'internal-ok'

        @self.outsource.task(name='inspect_record', priority=0,
                             retries=0, context=True)
        def outsource_inspect(record, task=None):
            identity = self.outsource._registry.task_to_string(type(task))
            self.outsource_runs.append(
                (record, task.priority, identity, task.id))
            return 'outsource-ok'

        self.internal_wrapper = internal_inspect
        self.outsource_wrapper = outsource_inspect

        self.catalog = TaskCatalog()
        self.internal_entry = self.catalog.add(
            internal_inspect, INTERNAL)
        self.outsource_entry = self.catalog.add(
            outsource_inspect, OUTSOURCE)

        self.roster = ConsumerRoster()
        self.roster.attach_pump(self.internal, lambda: True,
                                label='test-internal-pump')
        self.roster.attach_pump(self.outsource, lambda: True,
                                label='test-outsource-pump')
        self.budget = ControlledPriorityBudget(capacity=4)
        self.gateway = IntakeGateway(self.catalog, self.roster, self.budget)

    def test_priority_is_registered_authority_not_payload(self):
        receipt = self.gateway.dispatch(ConversionSpec(
            requested_name='inspect_record',
            args=({'ref': 'OUT-1'},),
            claimed_priority=99,
            source_ref='OUT-1'), OUTSOURCE)

        self.assertEqual(receipt.queue_name, 'core-outsource')
        self.assertEqual(receipt.effective_priority, 0)
        self.assertEqual(receipt.claimed_priority_discarded, 99)
        self.assertIsNone(receipt.slot)
        self.assertEqual(self.budget.granted_count, 0)

        internal_receipt = self.gateway.dispatch(ConversionSpec(
            requested_name='inspect_record',
            args=({'ref': 'INT-1'},),
            claimed_priority=None,
            source_ref='INT-1'), INTERNAL)
        self.assertEqual(internal_receipt.effective_priority, 20)
        self.assertEqual(
            internal_receipt.priority_source,
            'task_registration:%s' % internal_receipt.identity)
        self.assertIsNotNone(internal_receipt.slot)

        drain_huey(self.outsource)
        drain_huey(self.internal)

        self.assertEqual([run[1] for run in self.outsource_runs], [0])
        self.assertEqual([run[1] for run in self.internal_runs], [20])
        self.assertEqual(self.outsource_runs[0][3], receipt.task_id)
        self.assertEqual(self.internal_runs[0][3], internal_receipt.task_id)

    def test_same_public_name_is_channel_scoped(self):
        out_receipt = self.gateway.dispatch(ConversionSpec(
            'inspect_record', args=({'where': 'outsource'},)), OUTSOURCE)
        in_receipt = self.gateway.dispatch(ConversionSpec(
            'inspect_record', args=({'where': 'internal'},)), INTERNAL)

        self.assertEqual(out_receipt.queue_name, 'core-outsource')
        self.assertEqual(in_receipt.queue_name, 'core-internal')
        self.assertNotEqual(out_receipt.task_id, in_receipt.task_id)

        drain_huey(self.outsource)
        drain_huey(self.internal)

        self.assertEqual(self.outsource_runs[0][0], {'where': 'outsource'})
        self.assertEqual(self.internal_runs[0][0], {'where': 'internal'})

    def test_cross_channel_identity_and_unknown_name_rejected(self):
        @self.internal.task(name='secret_internal_check', priority=20)
        def secret_check(record):
            return record

        self.catalog.add(secret_check, INTERNAL)

        with self.assertRaises(CrossChannelIdentityError):
            self.gateway.dispatch(ConversionSpec(
                'secret_internal_check', args=({}), source_ref='attack'),
                OUTSOURCE)
        with self.assertRaises(TaskIdentityNotFound):
            self.gateway.dispatch(ConversionSpec(
                'does_not_exist', args=({})), OUTSOURCE)

        self.assertEqual(len(self.gateway.rejections), 2)
        self.assertEqual(self.internal.storage.queue_size(), 0)
        self.assertEqual(self.outsource.storage.queue_size(), 0)

    def test_consumer_eligibility_is_checked_against_live_consumer(self):
        empty_roster = ConsumerRoster()
        gateway = IntakeGateway(self.catalog, empty_roster,
                                ControlledPriorityBudget())
        with self.assertRaises(ConsumerNotEligible):
            gateway.dispatch(ConversionSpec('inspect_record', args=({})),
                             INTERNAL)

        # A live consumer attached to a different queue is not eligible for
        # the internal queue.
        wrong = ConsumerRoster()
        wrong.attach_pump(self.outsource, lambda: True)
        wrong_gateway = IntakeGateway(self.catalog, wrong,
                                      ControlledPriorityBudget())
        with self.assertRaises(ConsumerNotEligible):
            wrong_gateway.dispatch(ConversionSpec('inspect_record',
                                                  args=({})), INTERNAL)

        # A live lease under the right queue name but backed by a Huey
        # registry that does not know the task identity is not eligible.
        mismatched_huey = MemoryHuey(name='core-internal', results=False)
        mismatched = ConsumerRoster()
        mismatched.attach_pump(mismatched_huey, lambda: True)
        mismatched_gateway = IntakeGateway(self.catalog, mismatched,
                                           ControlledPriorityBudget())
        with self.assertRaises(ConsumerNotEligible):
            mismatched_gateway.dispatch(ConversionSpec('inspect_record',
                                                        args=({})), INTERNAL)

        # A lease whose liveness probe reports stopped is not eligible.
        stopped = ConsumerRoster()
        stopped.attach_pump(self.internal, lambda: False)
        stopped_gateway = IntakeGateway(self.catalog, stopped,
                                         ControlledPriorityBudget())
        with self.assertRaises(ConsumerNotEligible):
            stopped_gateway.dispatch(ConversionSpec('inspect_record',
                                                  args=({})), INTERNAL)

        # The roster also verifies the registry identity.
        with self.assertRaises(ConsumerNotEligible):
            self.roster.require_eligible(
                'core-internal', identity='no.such.Task')

        # A live lease for the exact queue and identity admits dispatch.
        receipt = self.gateway.dispatch(ConversionSpec(
            'inspect_record', args=({'ref': 'ok'},)), INTERNAL)
        self.assertIsNotNone(receipt.task_id)
        drain_huey(self.internal)
        self.assertEqual(len(self.internal_runs), 1)

    def test_strict_mode_rejects_inbound_priority_claim(self):
        strict = IntakeGateway(self.catalog, self.roster,
                               self.budget, strict_priority_claims=True)
        with self.assertRaises(PrioritySourceViolation):
            strict.dispatch(ConversionSpec(
                'inspect_record', args=({}), claimed_priority=7), OUTSOURCE)
        self.assertEqual(self.outsource.storage.queue_size(), 0)

    def test_controlled_budget_only_admits_internal_controlled(self):
        token = self.budget.reserve(self.internal_entry)
        self.assertEqual(self.budget.active_count, 1)

        with self.assertRaises(OutsourcingBudgetViolation):
            self.budget.reserve(self.outsource_entry)

        tiny = ControlledPriorityBudget(capacity=1)
        first = tiny.reserve(self.internal_entry)
        with self.assertRaises(ControlledBudgetExhausted):
            tiny.reserve(self.internal_entry)
        self.assertTrue(tiny.release(first))
        second = tiny.reserve(self.internal_entry)
        self.assertEqual(second.channel, INTERNAL)
        self.assertTrue(tiny.assert_only_internal_occupancy())

        # The gateway wires slot admission to controlled registrations.
        receipt = self.gateway.dispatch(ConversionSpec(
            'inspect_record', args=({}), ), INTERNAL)
        self.assertIsNotNone(receipt.slot)
        self.assertEqual(self.budget.granted_count, 2)
        drain_huey(self.internal)

    def test_message_roundtrip_preserves_registered_priority(self):
        task = self.internal_wrapper.s({'ref': 'roundtrip'})
        message = self.internal._registry.create_message(task)
        data = self.internal.serializer.serialize(message)
        restored_message = self.internal.serializer.deserialize(data)
        restored = self.internal._registry.create_task(restored_message)

        self.assertEqual(restored.priority, 20)
        self.assertEqual(restored_message.priority, 20)
        self.assertEqual(
            self.internal._registry.task_to_string(type(restored)),
            message.name)


class ScenarioTopologyTestCase(unittest.TestCase):
    """End-to-end checks against the two-queue conversion scenario."""

    def setUp(self):
        self.topology = build_topology()
        # Static live leases: dispatch eligibility is verified, while the
        # deterministic drain below drives the exact worker path.
        self.topology.roster.attach_pump(
            self.topology.internal.huey, lambda: True,
            label='test-internal-pump')
        self.topology.roster.attach_pump(
            self.topology.outsource.huey, lambda: True,
            label='test-outsource-pump')
        self.receipts = run_script(self.topology)
        drain_huey(self.topology.internal.huey)
        drain_huey(self.topology.outsource.huey)

    def test_script_routes_channels_and_priorities(self):
        self.assertEqual(set(self.receipts), {
            'OUT-001', 'OUT-002', 'OUT-003',
            'INT-FLAKY-1', 'INT-ROUTINE-1', 'INT-OK-1'})

        out_001 = self.receipts['OUT-001']
        self.assertEqual(out_001.identity, OUTSOURCE_INSPECT_IDENTITY)
        self.assertEqual(out_001.queue_name,
                         self.topology.outsource.huey.name)
        self.assertEqual(out_001.effective_priority, 0)
        self.assertEqual(out_001.claimed_priority_discarded, 99)
        self.assertIsNone(out_001.slot)

        self.assertEqual(self.receipts['OUT-002'].effective_priority,
                         None)
        self.assertEqual(self.receipts['OUT-003'].effective_priority, 0)

        flaky = self.receipts['INT-FLAKY-1']
        self.assertEqual(flaky.identity, INTERNAL_INSPECT_IDENTITY)
        self.assertEqual(flaky.effective_priority, 20)
        self.assertIsNotNone(flaky.slot)
        self.assertEqual(self.receipts['INT-OK-1'].effective_priority, 20)
        self.assertEqual(self.receipts['INT-ROUTINE-1'].effective_priority,
                         1)
        self.assertIsNone(self.receipts['INT-ROUTINE-1'].slot)

    def test_same_name_registrations_execute_under_distinct_identities(self):
        internal_exec = self.topology.log.events_for(
            kind='executing', identity=INTERNAL_INSPECT_IDENTITY)
        outsource_exec = self.topology.log.events_for(
            kind='executing', identity=OUTSOURCE_INSPECT_IDENTITY)

        # INT-FLAKY-1 runs 3 attempts plus INT-OK-1 once = 4 executions.
        self.assertEqual(len(internal_exec), 4)
        self.assertTrue(all(event.priority == 20 for event in internal_exec))
        # OUT-001 and OUT-003 each run once under the outsource name.
        self.assertEqual(len(outsource_exec), 2)
        self.assertTrue(all(event.priority == 0
                            for event in outsource_exec))

        internal_ids = {e.task_id for e in internal_exec}
        outsource_ids = {e.task_id for e in outsource_exec}
        self.assertTrue(internal_ids.isdisjoint(outsource_ids))

    def test_retry_keeps_registered_internal_priority_and_identity(self):
        flaky_id = self.receipts['INT-FLAKY-1'].task_id
        attempts = self.topology.log.events_for(
            kind='executing', task_id=flaky_id)

        self.assertEqual(len(attempts), 3)
        self.assertEqual([event.priority for event in attempts],
                         [20, 20, 20])
        self.assertTrue(all(event.identity == INTERNAL_INSPECT_IDENTITY
                            for event in attempts))
        self.assertEqual(
            self.topology.log.count(kind='retrying', task_id=flaky_id), 2)
        self.assertEqual(
            self.topology.log.count(kind='error', task_id=flaky_id), 2)
        self.assertEqual(
            self.topology.log.count(kind='complete', task_id=flaky_id), 1)

        business = [record for record in self.topology.log.business_records
                    if record['task_id'] == flaky_id]
        self.assertEqual(len(business), 3)
        self.assertEqual([record['priority'] for record in business],
                         [20, 20, 20])
        phases = [record['payload']['phase'] for record in business]
        self.assertEqual(phases, ['transient-failure', 'transient-failure',
                                  'completed'])

        # The gateway reserves one slot at admission; Huey retries do not
        # pass through the gateway and therefore do not consume new slots.
        slots = [token for token in self.topology.budget.granted_tokens()
                 if token.task_id == flaky_id]
        self.assertEqual(len(slots), 1)

        self.assertEqual(self.topology.internal.huey.storage.queue_size(), 0)
        self.assertEqual(self.topology.outsource.huey.storage.queue_size(), 0)

    def test_budget_never_holds_outsource_slots(self):
        tokens = self.topology.budget.granted_tokens()
        self.assertEqual(self.topology.budget.granted_count, 2)
        self.assertTrue(all(token.channel == INTERNAL for token in tokens))
        self.assertTrue(self.topology.budget.assert_only_internal_occupancy())

        outsource_entry = self.topology.catalog.get(OUTSOURCE,
                                                     'inspect_record')
        with self.assertRaises(OutsourcingBudgetViolation):
            self.topology.budget.reserve(outsource_entry)

    def test_cross_channel_conversion_attack_is_refused(self):
        attack = RawRecord('ATTACK-CROSS', {
            'ref': 'ATTACK-CROSS',
            'task': INTERNAL_INSPECT_IDENTITY,
            'priority': 99})
        with self.assertRaises(CrossChannelIdentityError):
            self.topology.gateway.convert(
                self.topology.converter, attack, OUTSOURCE)

        self.assertTrue(any(
            rejection['error_type'] == 'CrossChannelIdentityError'
            for rejection in self.topology.gateway.rejections))
        self.assertEqual(self.topology.internal.huey.storage.queue_size(), 0)
        self.assertEqual(self.topology.outsource.huey.storage.queue_size(), 0)

        # The bare same-name request on the outsource entry still resolves to
        # the outsource registration and runs normally.
        ok = RawRecord('OUT-LATE', {'ref': 'OUT-LATE',
                                     'task': 'inspect_record'})
        receipt = self.topology.gateway.convert(
            self.topology.converter, ok, OUTSOURCE)
        self.assertEqual(receipt.identity, OUTSOURCE_INSPECT_IDENTITY)
        drain_huey(self.topology.outsource.huey)
        self.assertEqual(
            self.topology.log.count(kind='complete',
                                    task_id=receipt.task_id), 1)

    def test_real_thread_consumer_is_accepted_as_eligible(self):
        topology = build_topology()
        consumer = topology.internal.huey.create_consumer(
            workers=1, periodic=False, worker_type=WORKER_THREAD,
            initial_delay=0.001, max_delay=0.001, backoff=1.1,
            check_worker_health=False)
        lease = topology.roster.attach_consumer(consumer)

        # A constructed-but-not-started consumer is not a live consumer.
        self.assertFalse(lease.is_live())

        consumer.start()
        try:
            self.assertTrue(topology.log.wait_for(
                lambda: lease.is_live(), timeout=5.0))
            receipt = topology.gateway.dispatch(ConversionSpec(
                requested_name='inspect_record',
                args=({'ref': 'REAL-CONSUMER'},),
                source_ref='REAL-CONSUMER'), INTERNAL)
            completed = topology.log.wait_for(
                lambda: topology.log.count(kind='complete',
                                          task_id=receipt.task_id) >= 1,
                timeout=10.0)
            self.assertTrue(completed)
        finally:
            consumer.stop(graceful=True)

        self.assertFalse(lease.is_live())


    def test_background_pumps_run_both_queues(self):
        topology = build_topology()
        pumps = attach_pumps(topology)
        try:
            deadline = time.monotonic() + 5.0
            while not all(pump.is_live() for pump in pumps) and \
                    time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(all(pump.is_live() for pump in pumps))

            receipts = run_script(topology)
            self.assertEqual(len(receipts), 6)
            finished = topology.log.wait_for(
                lambda: topology.log.count(kind='complete') >= 6,
                timeout=15.0)
            self.assertTrue(finished)
            self.assertEqual(
                topology.log.count(kind='complete',
                                   identity=INTERNAL_INSPECT_IDENTITY), 2)
            self.assertEqual(
                topology.log.count(kind='complete',
                                   identity=OUTSOURCE_INSPECT_IDENTITY), 2)
            flaky_id = receipts['INT-FLAKY-1'].task_id
            self.assertEqual(
                topology.log.count(kind='complete', task_id=flaky_id), 1)
            self.assertEqual(
                topology.log.count(kind='executing', task_id=flaky_id), 3)
        finally:
            for pump in pumps:
                self.assertTrue(pump.stop(timeout=5.0))
        self.assertTrue(all(not pump.is_live() for pump in pumps))


class DemoScriptTestCase(unittest.TestCase):
    def test_run_demo_end_to_end(self):
        demo_path = os.path.join(EXAMPLES_DIR, 'intake_gateway',
                                 'run_demo.py')
        proc = subprocess.run(
            [sys.executable, demo_path],
            cwd=REPO_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=90)
        self.assertEqual(
            proc.returncode, 0,
            msg='demo failed:\n%s' % proc.stdout)
        self.assertIn('DEMO RESULT: PASS', proc.stdout)
        self.assertIn('27 invariant checks passed', proc.stdout)


if __name__ == '__main__':
    unittest.main()
