"""
Persistent legal-hold authorization gate for archive/cleanup jobs.

Archiving work is only legal while the affected case is still inside its
retention window and has not been placed under a legal hold. A consumer may be
stopped after a task has been dequeued but before any of its content has been
touched. When the queue is reopened the authorization that was granted at
enqueue time may no longer be valid: the case may have been frozen in the
meantime.

The :class:`LegalHoldGate` stores every authorization decision in the Huey
data-store, so the state survives consumer restarts and is shared by every
worker. A cleanup action is never handed protected material: the gate is
re-checked at the execution boundary, after the task has been claimed and
again immediately before the protected callback runs.
"""

from huey.constants import EmptyData
from huey.exceptions import CancelExecution
from huey.exceptions import ProtectedMaterialError
from huey.utils import utcnow


# Claim lifecycle states. ``claimed`` means a worker dequeued the task but has
# not opened any case material yet. The claim is the durable marker used during
# recovery to distinguish such tasks from work that already produced a result.
STATE_CLAIMED = 'claimed'
STATE_PENDING_REVIEW = 'pending_review'
STATE_AUTHORIZED = 'authorized'
STATE_COMPLETED = 'completed'

# Returned instead of running a task whose case is frozen. The cleanup action
# never executes, so no task result is written for it.
PENDING_REVIEW = object()


class LegalHoldGate(object):
    """
    Persistent authorization gate sitting between enqueue, scheduling and the
    reporting of task results.

    :param Huey huey: Huey instance whose data-store backs the gate. All state
        (frozen cases, claims, task status) is stored there, so it is shared
        between workers and survives a consumer restart.
    :param callable resolve_case_id: Optional callable taking a task and
        returning its case identifier. By default the first positional
        argument is used. Return ``None`` for work that is not tied to a case
        and therefore can never be frozen.
    """

    def __init__(self, huey, resolve_case_id=None):
        self.huey = huey
        self.resolve_case_id = resolve_case_id or self._default_case_id

    @staticmethod
    def _default_case_id(task):
        args = getattr(task, 'args', None) or ()
        return args[0] if args else None

    # -- key helpers -------------------------------------------------------

    def _freeze_key(self, case_id):
        return 'legalhold:freeze:%s' % case_id

    def _claim_key(self, task_id):
        return 'legalhold:claim:%s' % task_id

    def _index_key(self, kind):
        return 'legalhold:index:%s' % kind

    def _index_add(self, kind, identifier):
        key = self._index_key(kind)
        identifiers = self.huey.get(key, peek=True) or []
        if identifier not in identifiers:
            identifiers.append(identifier)
            self.huey.put(key, identifiers)

    def _index_remove(self, kind, identifier):
        key = self._index_key(kind)
        identifiers = self.huey.get(key, peek=True) or []
        if identifier in identifiers:
            identifiers.remove(identifier)
            self.huey.put(key, identifiers)

    def _index_values(self, kind):
        return list(self.huey.get(self._index_key(kind), peek=True) or [])

    # -- legal hold administration -----------------------------------------

    def freeze_case(self, case_id, reason=None):
        """Place a case under legal hold. Effective immediately for every
        worker, including tasks already claimed but not yet executed."""
        record = {
            'case_id': case_id,
            'frozen_at': utcnow().isoformat(),
            'reason': reason}
        self.huey.put(self._freeze_key(case_id), record)
        self._index_add('freezes', case_id)
        return record

    def release_case(self, case_id):
        """Lift a legal hold after counsel re-authorizes the case."""
        removed = self.huey.delete(self._freeze_key(case_id))
        if removed:
            self._index_remove('freezes', case_id)
        return removed

    def is_frozen(self, case_id):
        if case_id is None:
            return False
        return self.huey.get_raw(self._freeze_key(case_id), peek=True) \
            is not EmptyData

    def frozen_cases(self):
        return sorted(self._index_values('freezes'))

    # -- durable claims -----------------------------------------------------

    def register_claim(self, task, case_id=None):
        """Persist that a task was dequeued before any content is touched.

        The write is idempotent and atomic, so two workers racing on the same
        task cannot create conflicting claims. Returns the stored claim.
        """
        if case_id is None:
            case_id = self.resolve_case_id(task)
        claim = {
            'task_id': task.id,
            'task_name': task.name,
            'case_id': case_id,
            'state': STATE_CLAIMED,
            'claimed_at': utcnow().isoformat()}
        # put_if_empty preserves a claim (e.g. one already moved to pending
        # review) written by another worker or an earlier consumer run.
        created = self.huey.put_if_empty(self._claim_key(task.id), claim)
        if created:
            self._index_add('claims', task.id)
        stored = self.get_claim(task.id)
        return stored if stored is not None else claim

    def get_claim(self, task_id):
        return self.huey.get(self._claim_key(task_id), peek=True)

    def update_claim(self, task_id, **changes):
        claim = self.get_claim(task_id)
        if claim is None:
            return None
        claim.update(changes)
        self.huey.put(self._claim_key(task_id), claim)
        return claim

    def forget_claim(self, task_id):
        """Remove a claim and its index entry once retention for it expires."""
        removed = self.huey.delete(self._claim_key(task_id))
        if removed:
            self._index_remove('claims', task_id)
        return removed

    def claims(self):
        accum = []
        for task_id in self._index_values('claims'):
            claim = self.get_claim(task_id)
            if claim is not None:
                accum.append(claim)
        order = {STATE_CLAIMED: 0, STATE_PENDING_REVIEW: 1,
                 STATE_AUTHORIZED: 2, STATE_COMPLETED: 3}
        return sorted(accum, key=lambda item: (order.get(item['state'], 9),
                                               item['task_id']))

    def claims_by_state(self, state):
        return [claim for claim in self.claims() if claim['state'] == state]

    def task_state(self, task_id):
        claim = self.get_claim(task_id)
        return None if claim is None else claim['state']

    # -- authorization ------------------------------------------------------

    def authorize(self, task, case_id=None):
        """Return ``True`` only when the task's case is not frozen."""
        if case_id is None:
            case_id = self.resolve_case_id(task)
        return not self.is_frozen(case_id)

    def run_authorized(self, task, callback=None):
        """Execute a claimed task only while its authorization still holds.

        The freeze is re-read from the data-store at the execution boundary,
        so a hold placed after the claim (or while the task sat in the queue
        during a restart) is honored. When blocked the claim is moved to
        ``pending_review`` and the callback is never invoked.

        :returns: the callback result, or :data:`PENDING_REVIEW`.
        """
        case_id = self.resolve_case_id(task)
        claim = self.register_claim(task, case_id)
        if not self.authorize(task, case_id):
            if claim['state'] != STATE_PENDING_REVIEW:
                self.update_claim(task.id, state=STATE_PENDING_REVIEW,
                                  frozen_case=case_id)
            return PENDING_REVIEW

        self.update_claim(task.id, state=STATE_AUTHORIZED)
        if callback is None:
            callback = task.execute
        result = callback()
        self.update_claim(task.id, state=STATE_COMPLETED,
                          completed_at=utcnow().isoformat())
        return result

    # -- consumer integration ----------------------------------------------

    def dequeue_task(self):
        """Dequeue the next task and durably register its claim.

        Returns ``None`` when the queue is empty. The claim is written before
        any case content can be opened, which is what makes restart recovery
        possible.
        """
        task = self.huey.dequeue()
        if task is not None:
            self.register_claim(task)
        return task

    def process_next(self):
        """Claim, authorize, execute and report one queued task.

        Completed and case-free work runs through the normal Huey execution
        path and produces an ordinary result record. Frozen work never reaches
        the cleanup action and produces no result; only its pending-review
        claim is recorded. Returns :data:`PENDING_REVIEW`, the task result, or
        ``None`` when the queue was empty.
        """
        task = self.dequeue_task()
        if task is None:
            return None
        if not self.authorize(task):
            self.update_claim(task.id, state=STATE_PENDING_REVIEW,
                              frozen_case=self.resolve_case_id(task))
            return PENDING_REVIEW
        result = self.huey.execute(task)
        self.mark_completed(task)
        return result

    def recover_claims(self):
        """Re-adjudicate open claims after a consumer restart.

        Claims left in ``claimed`` by an interrupted run never touched their
        content. A claim whose case is now frozen becomes ``pending_review``;
        the rest remain ``claimed`` and may be processed again. Already
        completed and already flagged work is left untouched.
        """
        recovered = []
        for claim in self.claims():
            if claim['state'] != STATE_CLAIMED:
                continue
            if self.is_frozen(claim.get('case_id')):
                recovered.append(self.update_claim(
                    claim['task_id'], state=STATE_PENDING_REVIEW,
                    frozen_case=claim.get('case_id')))
            else:
                recovered.append(claim)
        return recovered

    def mark_completed(self, task):
        """Mark a claim completed once its result has been reported."""
        return self.update_claim(task.id, state=STATE_COMPLETED,
                                 completed_at=
                                 utcnow().isoformat())

    def install_pre_execute(self, name='legal-hold-gate'):
        """Install the gate as a Huey pre-execute hook.

        Any protected task reaching a worker is canceled before its task
        function runs and its claim is moved to ``pending_review``. This also
        guards parallel callbacks that bypassed the explicit gate workflow:
        Huey aborts execution and reports no result for the blocked task.
        """
        gate = self

        @self.huey.pre_execute(name=name)
        def _legal_hold_pre_execute(task):
            case_id = gate.resolve_case_id(task)
            if case_id is not None and gate.is_frozen(case_id):
                gate.register_claim(task, case_id)
                gate.update_claim(task.id, state=STATE_PENDING_REVIEW,
                                  frozen_case=case_id)
                raise CancelExecution(
                    'case %s is under legal hold; protected material cannot '
                    'be cleaned' % case_id)

        return _legal_hold_pre_execute

class ProtectedCleanup(object):
    """Callable wrapper that refuses to touch material from a frozen case.

    Use it for cleanup helpers invoked from parallel callbacks or retry paths
    that do not go through :meth:`LegalHoldGate.process_next` themselves.
    """

    def __init__(self, gate, cleanup):
        self.gate = gate
        self.cleanup = cleanup

    def __call__(self, *args, **kwargs):
        case_id = args[0] if args else kwargs.get('case_id')
        if case_id is not None and self.gate.is_frozen(case_id):
            raise ProtectedMaterialError(
                'case %s is under legal hold; refusing cleanup of protected '
                'material' % case_id)
        return self.cleanup(*args, **kwargs)
