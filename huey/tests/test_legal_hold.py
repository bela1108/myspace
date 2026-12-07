import os
import shutil
import tempfile
import threading
import unittest

from huey.api import FileHuey
from huey.api import MemoryHuey
from huey.constants import EmptyData
from huey.exceptions import ProtectedMaterialError
from huey.legal_hold import LegalHoldGate
from huey.legal_hold import PENDING_REVIEW
from huey.legal_hold import STATE_AUTHORIZED
from huey.legal_hold import STATE_CLAIMED
from huey.legal_hold import STATE_COMPLETED
from huey.legal_hold import STATE_PENDING_REVIEW
from huey.legal_hold import ProtectedCleanup
from huey.tests.base import BaseTestCase


class LegalHoldGateTestCase(BaseTestCase):
    def setUp(self):
        super(LegalHoldGateTestCase, self).setUp()
        self.cleaned = []

        @self.huey.task()
        def archive_case(case_id):
            self.cleaned.append(case_id)
            return 'cleaned:%s' % case_id

        @self.huey.task()
        def system_job(name):
            return 'done:%s' % name

        self.archive_case = archive_case
        self.system_job = system_job
        self.gate = LegalHoldGate(self.huey)

    def test_three_dummy_jobs_early_claim_freeze_unrelated(self):
        # Three dummy jobs in temporary storage:
        # 1. a case job that runs before any freeze is in effect,
        # 2. a case job that is claimed and then frozen,
        # 3. a job unrelated to any case.
        r1 = self.archive_case('case-1')
        r2 = self.archive_case('case-2')
        r3 = self.system_job('nightly-scan')

        # Job 1 executes early, while its case is still clear, and reports a
        # normal completion record.
        result1 = self.gate.process_next()
        self.assertEqual(result1, 'cleaned:case-1')
        self.assertEqual(self.huey.result(r1.id), 'cleaned:case-1')
        self.assertEqual(self.gate.task_state(r1.id), STATE_COMPLETED)

        # Job 2 is claimed (dequeued) but has not touched any content yet.
        task2 = self.gate.dequeue_task()
        self.assertEqual(task2.id, r2.id)
        claim2 = self.gate.get_claim(task2.id)
        self.assertEqual(claim2['state'], STATE_CLAIMED)
        self.assertEqual(claim2['case_id'], 'case-2')

        # The legal hold lands while the claim is open.
        self.gate.freeze_case('case-2', reason='litigation X')
        self.assertTrue(self.gate.is_frozen('case-2'))

        # Job 3 is unrelated to the frozen case and completes normally even
        # while the freeze is active.
        result3 = self.gate.process_next()
        self.assertEqual(result3, 'done:nightly-scan')
        self.assertEqual(self.huey.result(r3.id), 'done:nightly-scan')
        self.assertEqual(self.gate.task_state(r3.id), STATE_COMPLETED)

        # Job 2 reaches the execution boundary: the gate blocks the cleanup
        # action, so no protected material is touched and no result record is
        # produced - only the pending-review claim is registered.
        blocked = self.gate.run_authorized(task2)
        self.assertIs(blocked, PENDING_REVIEW)
        self.assertEqual(self.cleaned, ['case-1'])
        self.assertEqual(self.gate.task_state(task2.id), STATE_PENDING_REVIEW)
        self.assertIs(self.huey.get_raw(r2.id, peek=True), EmptyData)

    def test_restart_reclassifies_claimed_but_not_completed(self):
        r1 = self.archive_case('case-1')
        r2 = self.archive_case('case-2')
        r3 = self.system_job('nightly-scan')

        # Job 1 finishes before the outage; job 2 is merely claimed when the
        # consumer stops.
        self.gate.process_next()
        task2 = self.gate.dequeue_task()
        self.assertEqual(self.gate.task_state(task2.id), STATE_CLAIMED)

        completed = self.gate.claims_by_state(STATE_COMPLETED)
        self.assertEqual([item['task_id'] for item in completed], [r1.id])

        # Counsel freezes case-2 while the system is down. On restart the
        # durable claims are re-adjudicated.
        self.gate.freeze_case('case-2')
        recovered = self.gate.recover_claims()
        recovered_ids = {item['task_id']: item['state'] for item in recovered}
        self.assertEqual(recovered_ids.get(task2.id), STATE_PENDING_REVIEW)

        # The completed job keeps its completion state and result.
        self.assertEqual(self.gate.task_state(r1.id), STATE_COMPLETED)
        self.assertEqual(self.huey.result(r1.id), 'cleaned:case-1')

        # Re-running the blocked task still refuses the cleanup action.
        self.assertIs(self.gate.run_authorized(task2), PENDING_REVIEW)
        self.assertEqual(self.cleaned, ['case-1'])

        # The unrelated job, never claimed, still produces a result.
        result3 = self.gate.process_next()
        self.assertEqual(result3, 'done:nightly-scan')
        self.assertEqual(self.huey.result(r3.id), 'done:nightly-scan')

    def test_release_allows_reauthorized_task_to_complete(self):
        result = self.archive_case('case-9')
        task = self.gate.dequeue_task()
        self.gate.freeze_case('case-9')
        self.assertIs(self.gate.run_authorized(task), PENDING_REVIEW)
        self.assertEqual(self.gate.task_state(task.id), STATE_PENDING_REVIEW)

        # After counsel lifts the hold the same task can be re-adjudicated and
        # run, producing a normal result.
        self.gate.release_case('case-9')
        self.assertFalse(self.gate.is_frozen('case-9'))
        self.assertEqual(self.gate.run_authorized(task), 'cleaned:case-9')
        self.assertEqual(self.gate.task_state(task.id), STATE_COMPLETED)
        # run_authorized() guards the callback directly; result reporting is
        # only performed by the normal Huey execution path (process_next).
        self.assertIs(self.huey.get_raw(result.id, peek=True), EmptyData)

    def test_process_next_distinguishes_all_three_outcomes(self):
        # Exactly the required three-job scenario, driven only through the
        # durable gate: one finishes early, one is claimed then frozen, one is
        # unrelated to any case.
        early = self.archive_case('case-a')
        frozen = self.archive_case('case-b')
        unrelated = self.system_job('index-rebuild')

        # Job 1: completed before the hold, normal completion record.
        self.assertEqual(self.gate.process_next(), 'cleaned:case-a')

        # Job 2: claimed (content untouched), then frozen before execution.
        claimed = self.gate.dequeue_task()
        self.assertEqual(claimed.id, frozen.id)
        self.gate.freeze_case('case-b')

        # Job 3: unrelated work still completes and reports a result.
        self.assertEqual(self.gate.process_next(), 'done:index-rebuild')

        # Restart recovery: the open claim is re-adjudicated and blocked.
        recovered = self.gate.recover_claims()
        self.assertTrue(any(item['task_id'] == frozen.id and
                            item['state'] == STATE_PENDING_REVIEW
                            for item in recovered))

        # The blocked task is not sitting in the queue anymore; running it via
        # the gate again only registers the pending-review state.
        self.assertEqual(len(self.huey), 0)
        self.assertIs(self.gate.run_authorized(claimed), PENDING_REVIEW)

        states = {item['task_id']: item['state'] for item in self.gate.claims()}
        self.assertEqual(states[early.id], STATE_COMPLETED)
        self.assertEqual(states[frozen.id], STATE_PENDING_REVIEW)
        self.assertEqual(states[unrelated.id], STATE_COMPLETED)

        # Results exist only for the two jobs that actually ran.
        self.assertEqual(self.huey.result(early.id), 'cleaned:case-a')
        self.assertEqual(self.huey.result(unrelated.id), 'done:index-rebuild')
        self.assertIs(self.huey.get_raw(frozen.id, peek=True), EmptyData)
        self.assertEqual(self.cleaned, ['case-a'])

    def test_freeze_index_and_claim_lifecycle_are_consistent(self):
        result = self.archive_case('case-idx')
        task = self.gate.dequeue_task()
        self.assertEqual(self.gate.claims_by_state(STATE_CLAIMED)[0]['task_id'],
                         result.id)

        # An authorized run walks the claim through authorized -> completed.
        self.assertEqual(self.gate.run_authorized(task), 'cleaned:case-idx')
        self.assertEqual(self.gate.task_state(task.id), STATE_COMPLETED)

        # Freeze index reflects active holds only.
        self.gate.freeze_case('case-idx')
        self.gate.freeze_case('case-other')
        self.assertEqual(self.gate.frozen_cases(),
                         ['case-idx', 'case-other'])
        self.assertTrue(self.gate.release_case('case-other'))
        self.assertEqual(self.gate.frozen_cases(), ['case-idx'])

        # Forgetting a claim removes both its record and its index entry.
        self.assertTrue(self.gate.forget_claim(task.id))
        self.assertEqual(self.gate.claims(), [])
        self.assertIsNone(self.gate.task_state(task.id))

    def test_parallel_callbacks_cannot_touch_frozen_material(self):
        # A freeze installed while parallel workers are already running must
        # still stop every callback that handles protected material.
        self.gate.freeze_case('case-frozen')
        cleanup = ProtectedCleanup(
            self.gate, lambda case_id: self.cleaned.append(case_id))

        with self.assertRaises(ProtectedMaterialError):
            cleanup('case-frozen')
        self.assertEqual(self.cleaned, [])

        # An unrelated case still goes through, returning the inner result.
        self.assertIsNone(cleanup('case-open'))
        self.assertEqual(self.cleaned, ['case-open'])

    def test_parallel_pre_execute_blocks_frozen_task(self):
        self.gate.install_pre_execute()
        result = self.archive_case('case-locked')
        self.gate.freeze_case('case-locked')

        task = self.huey.dequeue()
        self.gate.register_claim(task)
        # CancelExecution inside a pre-execute hook aborts before the task
        # function runs; Huey reports no result.
        self.assertIsNone(self.huey.execute(task))
        self.assertEqual(self.cleaned, [])
        self.assertEqual(self.gate.task_state(result.id), STATE_PENDING_REVIEW)
        self.assertIs(self.huey.get_raw(result.id, peek=True), EmptyData)

    def test_race_freeze_during_execution_boundary(self):
        # Two parallel callbacks are already in flight when the freeze lands.
        # Each reads the persisted flag at the execution boundary, so neither
        # protected cleanup runs.
        reached = threading.Event()
        release = threading.Event()

        def delete_material(case_id):
            self.cleaned.append(case_id)

        cleanup = ProtectedCleanup(self.gate, delete_material)
        errors = []

        def worker():
            # Simulate work already dispatched and in flight before the hold.
            reached.set()
            release.wait(2)
            try:
                # The authorization boundary is crossed only after the wait,
                # i.e. after the freeze has become effective.
                cleanup('case-race')
            except ProtectedMaterialError as exc:
                errors.append(exc)

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        self.assertTrue(reached.wait(2))
        # Freeze becomes effective after dispatch but before the boundary.
        self.gate.freeze_case('case-race')
        release.set()
        t1.join(2)
        t2.join(2)
        self.assertEqual(self.cleaned, [])
        self.assertEqual(len(errors), 2)


class LegalHoldPersistenceTestCase(unittest.TestCase):
    """Gate state must survive a full consumer/storage restart."""

    def setUp(self):
        self.path = tempfile.mkdtemp(dir=os.environ.get('TMPDIR'))

    def tearDown(self):
        shutil.rmtree(self.path, ignore_errors=True)

    def _huey(self):
        huey = FileHuey('archive', path=self.path, utc=False)

        @huey.task()
        def archive_case(case_id):
            return 'cleaned:%s' % case_id

        @huey.task()
        def system_job(name):
            return 'done:%s' % name

        return huey, LegalHoldGate(huey), archive_case, system_job

    def test_claims_and_holds_survive_restart(self):
        huey, gate, archive_case, system_job = self._huey()
        r_early = archive_case('case-1')
        r_claimed = archive_case('case-2')
        r_unrelated = system_job('nightly-scan')

        self.assertEqual(gate.process_next(), 'cleaned:case-1')
        claimed_task = gate.dequeue_task()
        self.assertEqual(claimed_task.id, r_claimed.id)
        gate.freeze_case('case-2')
        huey.storage.close()

        # Simulate the outage: a brand new Huey instance opens the same store.
        huey2, gate2, archive_case2, _ = self._huey()
        recovered = gate2.recover_claims()
        states = {item['task_id']: item['state'] for item in recovered}
        self.assertEqual(states.get(r_claimed.id), STATE_PENDING_REVIEW)
        self.assertEqual(gate2.task_state(r_early.id), STATE_COMPLETED)
        self.assertTrue(gate2.is_frozen('case-2'))

        # The claimed, now-frozen job only registers pending review again. The
        # task itself is rebuilt through the new instance's registry.
        restored_task = archive_case2.s('case-2', id=claimed_task.id)
        self.assertIs(gate2.run_authorized(restored_task), PENDING_REVIEW)

        # The unrelated queued job still produces a completion record.
        self.assertEqual(gate2.process_next(), 'done:nightly-scan')
        self.assertEqual(huey2.result(r_unrelated.id), 'done:nightly-scan')

        # No result was ever written for the protected case job.
        self.assertIs(huey2.get_raw(r_claimed.id, peek=True), EmptyData)
        self.assertEqual(huey2.result(r_early.id), 'cleaned:case-1')
        huey2.storage.close()


if __name__ == '__main__':
    unittest.main()
