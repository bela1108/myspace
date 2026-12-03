"""Optional publish gate and draft queue for TAXII Collection writes.

The gate wraps a :class:`taxii2client.v21.Collection` (or any object with the
same small surface: ``refresh``, ``id``, ``url``, ``can_write`` and
``add_objects``) and puts an explicit safety check in front of
``Collection.add_objects``.  It is opt-in: using the gate never changes the
behavior of the existing client API.

The Collection's already-read description (the Collection Resource returned by
the TAXII server) is the source of the publish permission.  Because the
server's writable state can change between the check and the upload -- and
again after an upload has been queued -- the gate classifies every assessment
into one of three verdicts:

* ``GATE_WRITABLE`` -- the description explicitly reports ``can_write=True``;
* ``GATE_UNWRITABLE`` -- the description explicitly reports ``can_write=False``
  (a read-only Collection);
* ``GATE_UNKNOWN`` -- the current state cannot be confirmed (the description
  could not be fetched or parsed, or the HTTP adapter raised).

A request that reaches the server is then classified from the TAXII Status
Resource returned by Add Objects: a non-terminal status (for example
``pending`` with ``pending_count > 0``) means the request is queued and is
still awaiting the server's receipt/processing (``PUBLISH_QUEUED``).

The gate never reroutes a draft to another Collection.  Every draft is bound
to the Collection the gate wraps (or to an explicit target that must match
it); revoking write permission after a draft was queued only blocks further
drafts and leaves the queued receipt bound to its original Collection.
"""
from __future__ import unicode_literals

import logging

import requests

from .exceptions import TAXIIServiceException

log = logging.getLogger(__name__)

__all__ = [
    "GATE_WRITABLE",
    "GATE_UNWRITABLE",
    "GATE_UNKNOWN",
    "PUBLISH_BLOCKED",
    "PUBLISH_ROUTING_MISMATCH",
    "PUBLISH_QUEUED",
    "PUBLISH_COMPLETE",
    "PUBLISH_COMPLETE_WITH_FAILURES",
    "PUBLISH_REQUEST_ERROR",
    "DRAFT_QUEUED",
    "DRAFT_PUBLISHING",
    "DRAFT_PENDING_RECEIPT",
    "DRAFT_DELIVERED",
    "DRAFT_BLOCKED",
    "DRAFT_FAILED",
    "DRAFT_ROUTING_MISMATCH",
    "GateDecision",
    "PublishReceipt",
    "PublishResult",
    "Draft",
    "DraftQueue",
    "RoutingAudit",
    "PublishGate",
    "classify_status",
    "normalize_endpoint_url",
]

# Verdicts for the pre-publish Collection writability assessment.
GATE_WRITABLE = "writable"
GATE_UNWRITABLE = "explicitly_unwritable"
GATE_UNKNOWN = "state_unconfirmed"

# Outcomes of a single publish attempt.
PUBLISH_BLOCKED = "blocked"
PUBLISH_ROUTING_MISMATCH = "routing_mismatch"
PUBLISH_QUEUED = "queued_pending"
PUBLISH_COMPLETE = "complete"
PUBLISH_COMPLETE_WITH_FAILURES = "complete_with_failures"
PUBLISH_REQUEST_ERROR = "request_error"

# Local draft lifecycle states.
DRAFT_QUEUED = "queued"
DRAFT_PUBLISHING = "publishing"
DRAFT_PENDING_RECEIPT = "pending_receipt"
DRAFT_DELIVERED = "delivered"
DRAFT_BLOCKED = "blocked"
DRAFT_FAILED = "failed"
DRAFT_ROUTING_MISMATCH = "routing_mismatch"

# Errors that mean the Collection description could not be read or interpreted.
# ``requests.RequestException`` already subclasses ``OSError``, but listing
# both keeps the intent explicit and covers adapter doubles raising plain
# ``OSError`` subclasses.
_STATE_READ_ERRORS = (
    TAXIIServiceException,
    requests.RequestException,
    OSError,
    ValueError,
)
_SUBMIT_ERRORS = (
    TAXIIServiceException,
    requests.RequestException,
    OSError,
)


def normalize_endpoint_url(url):
    """Normalize an endpoint URL for routing comparisons.

    TAXII endpoints are normalized to a trailing slash by the client, while
    callers may store targets without one.  Only the trailing slash is removed
    so endpoint identity comparisons stay faithful.
    """
    if url is None:
        return None
    return url.rstrip("/")


def _status_field(status, name, default=None):
    if isinstance(status, dict):
        return status.get(name, default)
    return getattr(status, name, default)


def classify_status(status):
    """Classify a TAXII Status resource (object or raw mapping) into an outcome.

    A non-``complete`` status means the Add Objects request was accepted and
    is still pending receipt/processing by the server.  A ``complete`` status
    with failures is reported separately from a fully successful one.
    """
    state = _status_field(status, "status")
    failure_count = _status_field(status, "failure_count", 0) or 0
    if state != "complete":
        return PUBLISH_QUEUED
    if failure_count > 0:
        return PUBLISH_COMPLETE_WITH_FAILURES
    return PUBLISH_COMPLETE


class GateDecision(object):
    """The result of assessing one Collection's publish permission.

    Attributes:
        verdict (str): One of ``GATE_WRITABLE``, ``GATE_UNWRITABLE`` or
            ``GATE_UNKNOWN``.
        allowed (bool): Whether the verdict itself authorizes a publish
            (only ``GATE_WRITABLE``).
        collection_id (str): The Collection id from the description, if known.
        url (str): The Collection endpoint URL.
        can_write (bool|None): The ``can_write`` value from the description,
            or ``None`` when it could not be confirmed.
        reason (str): Human-readable explanation of the verdict.
        error (Exception): The error that made the state unconfirmable, if any.
        descriptor (dict): The raw Collection resource used for the decision.
    """

    def __init__(self, verdict, collection=None, collection_id=None, url=None,
                 can_write=None, reason="", error=None, descriptor=None):
        self.verdict = verdict
        self.collection = collection
        self.collection_id = collection_id
        self.url = url
        self.can_write = can_write
        self.reason = reason
        self.error = error
        self.descriptor = descriptor

    @property
    def allowed(self):
        return self.verdict == GATE_WRITABLE

    def can_publish(self, allow_unknown=False):
        """Whether a publish may proceed under the gate policy.

        Explicitly unwritable Collections are never allowed.  Unconfirmable
        state is blocked by default; callers may opt into proceeding on
        ``GATE_UNKNOWN`` via ``allow_unknown=True`` when they have out-of-band
        knowledge that the Collection is writable.
        """
        if self.verdict == GATE_WRITABLE:
            return True
        if self.verdict == GATE_UNKNOWN and allow_unknown:
            return True
        return False

    @classmethod
    def writable(cls, collection, descriptor=None):
        return cls(
            GATE_WRITABLE,
            collection=collection,
            collection_id=getattr(collection, "_id", None),
            url=getattr(collection, "url", None),
            can_write=True,
            reason="Collection description explicitly allows writing "
                   "(can_write=true).",
            descriptor=descriptor,
        )

    @classmethod
    def unwritable(cls, collection, descriptor=None):
        return cls(
            GATE_UNWRITABLE,
            collection=collection,
            collection_id=getattr(collection, "_id", None),
            url=getattr(collection, "url", None),
            can_write=False,
            reason="Collection description explicitly denies writing "
                   "(can_write=false).",
            descriptor=descriptor,
        )

    @classmethod
    def unknown(cls, collection=None, error=None, reason="", descriptor=None,
               collection_id=None, url=None):
        return cls(
            GATE_UNKNOWN,
            collection=collection,
            collection_id=collection_id if collection_id is not None
            else getattr(collection, "_id", None),
            url=url if url is not None else getattr(collection, "url", None),
            can_write=None,
            reason=reason or "Collection writable state could not be confirmed.",
            error=error,
            descriptor=descriptor,
        )

    def __repr__(self):
        return "<GateDecision {} collection={!r}>".format(
            self.verdict, self.collection_id
        )


class PublishReceipt(object):
    """Binds one local draft to the exact Collection and TAXII Status.

    The receipt is the routing record used to prove a queued draft was
    accepted by the intended Collection and to track the server-side request
    while it is still pending.
    """

    def __init__(self, draft_id, collection_id, collection_url, status_id,
                 status_url, status_state, total_count=None,
                 success_count=None, failure_count=None, pending_count=None):
        self.draft_id = draft_id
        self.collection_id = collection_id
        self.collection_url = collection_url
        self.status_id = status_id
        self.status_url = status_url
        self.status_state = status_state
        self.total_count = total_count
        self.success_count = success_count
        self.failure_count = failure_count
        self.pending_count = pending_count

    @classmethod
    def from_status(cls, draft_id, decision, status):
        return cls(
            draft_id=draft_id,
            collection_id=decision.collection_id,
            collection_url=decision.url,
            status_id=_status_field(status, "id"),
            status_url=getattr(status, "url", None),
            status_state=_status_field(status, "status"),
            total_count=_status_field(status, "total_count"),
            success_count=_status_field(status, "success_count"),
            failure_count=_status_field(status, "failure_count"),
            pending_count=_status_field(status, "pending_count"),
        )

    def to_dict(self):
        return {
            "draft_id": self.draft_id,
            "collection_id": self.collection_id,
            "collection_url": self.collection_url,
            "status_id": self.status_id,
            "status_url": self.status_url,
            "status_state": self.status_state,
            "total_count": self.total_count,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "pending_count": self.pending_count,
        }

    def __repr__(self):
        return "<PublishReceipt draft={!r} collection={!r} status={!r}>" \
            .format(self.draft_id, self.collection_id, self.status_id)


class PublishResult(object):
    """Outcome of one :meth:`PublishGate.publish` attempt.

    Attributes:
        outcome (str): One of the ``PUBLISH_*`` constants.
        decision (GateDecision): The gate assessment made before the attempt.
        status: The TAXII Status object returned by Add Objects, when the
            request reached the server.
        receipt (PublishReceipt): Routing/status binding for an accepted
            request.
        draft_id (str): The local draft id, if any.
        error (Exception): The transport/service error for
            ``PUBLISH_REQUEST_ERROR``.
        message (str): Human-readable summary.
    """

    def __init__(self, outcome, decision=None, status=None, receipt=None,
                 draft_id=None, error=None, message=""):
        self.outcome = outcome
        self.decision = decision
        self.status = status
        self.receipt = receipt
        self.draft_id = draft_id
        self.error = error
        self.message = message

    @property
    def accepted(self):
        """Whether the server accepted the upload (regardless of completion)."""
        return self.outcome in (
            PUBLISH_QUEUED,
            PUBLISH_COMPLETE,
            PUBLISH_COMPLETE_WITH_FAILURES,
        )

    @property
    def blocked(self):
        return self.outcome in (PUBLISH_BLOCKED, PUBLISH_ROUTING_MISMATCH)

    @classmethod
    def blocked_result(cls, decision, draft_id=None):
        return cls(
            PUBLISH_BLOCKED,
            decision=decision,
            draft_id=draft_id,
            message=decision.reason if decision is not None
            else "Publish gate blocked the draft.",
        )

    @classmethod
    def routing_mismatch(cls, expected, actual, draft_id=None):
        return cls(
            PUBLISH_ROUTING_MISMATCH,
            draft_id=draft_id,
            message="Draft target {!r} does not match the gate Collection "
                    "{!r}; refusing to route the draft elsewhere.".format(
                        expected, actual
                    ),
        )

    @classmethod
    def request_error(cls, decision, draft_id, error):
        return cls(
            PUBLISH_REQUEST_ERROR,
            decision=decision,
            draft_id=draft_id,
            error=error,
            message="Add Objects request failed: {}".format(error),
        )

    def __repr__(self):
        return "<PublishResult {} draft={!r}>".format(
            self.outcome, self.draft_id
        )


class Draft(object):
    """A local intelligence draft awaiting publication.

    A draft may be bound to an explicit ``target_id``/``target_url`` (the
    Collection it is meant for).  The gate verifies that binding before any
    request is sent, so a draft can never be silently routed to a different
    Collection.
    """

    def __init__(self, envelope, draft_id=None, target_id=None,
                 target_url=None, metadata=None):
        self.id = draft_id
        self.envelope = envelope
        self.target_id = target_id
        self.target_url = target_url
        self.metadata = metadata or {}
        self.state = DRAFT_QUEUED
        self.attempts = 0
        self.result = None
        self.receipt = None
        self.history = []

    def record(self, state, note=""):
        self.state = state
        self.history.append((state, note))

    def __repr__(self):
        return "<Draft {} state={}>".format(self.id or "?", self.state)


class DraftQueue(object):
    """In-memory FIFO queue of :class:`Draft` objects."""

    def __init__(self):
        self._drafts = {}
        self._order = []
        self._counter = 0

    def add(self, envelope, draft_id=None, target_id=None, target_url=None,
            metadata=None):
        """Add a draft to the queue and return it."""
        if draft_id is None:
            self._counter += 1
            draft_id = "draft-{}".format(self._counter)
        if draft_id in self._drafts:
            raise ValueError("Duplicate draft id: {!r}".format(draft_id))
        draft = Draft(
            envelope,
            draft_id=draft_id,
            target_id=target_id,
            target_url=target_url,
            metadata=metadata,
        )
        self._drafts[draft_id] = draft
        self._order.append(draft_id)
        return draft

    def get(self, draft_id):
        return self._drafts[draft_id]

    def all(self):
        return [self._drafts[draft_id] for draft_id in self._order]

    def queued(self):
        """Drafts still in the initial ``queued`` state."""
        return [draft for draft in self.all() if draft.state == DRAFT_QUEUED]

    def by_state(self, state):
        return [draft for draft in self.all() if draft.state == state]

    def for_target(self, target_id=None, target_url=None):
        """Drafts bound to the given Collection id and/or URL."""
        matches = []
        for draft in self.all():
            if target_id is not None and draft.target_id != target_id:
                continue
            if (target_url is not None and
                    normalize_endpoint_url(draft.target_url) !=
                    normalize_endpoint_url(target_url)):
                continue
            matches.append(draft)
        return matches

    def requeue_blocked(self):
        """Move blocked drafts back to ``queued`` for a later retry tick."""
        for draft in self.by_state(DRAFT_BLOCKED):
            draft.record(DRAFT_QUEUED, "requeued for another gate check")

    def __len__(self):
        return len(self._order)

    def __contains__(self, draft_id):
        return draft_id in self._drafts


class RoutingAudit(object):
    """Result of checking that every queued delivery went to its bound Collection."""

    def __init__(self, queue, expected_collection_id=None, expected_url=None):
        self.deliveries = []
        self.violations = []
        for draft in queue.all():
            receipt = draft.receipt
            if receipt is None:
                continue
            self.deliveries.append(receipt)
            if (expected_collection_id is not None and
                    receipt.collection_id != expected_collection_id):
                self.violations.append((
                    draft.id,
                    "collection id {!r} != expected {!r}".format(
                        receipt.collection_id, expected_collection_id
                    ),
                ))
            if (expected_url is not None and
                    normalize_endpoint_url(receipt.collection_url) !=
                    normalize_endpoint_url(expected_url)):
                self.violations.append((
                    draft.id,
                    "collection url {!r} != expected {!r}".format(
                        receipt.collection_url, expected_url
                    ),
                ))

    @property
    def ok(self):
        return not self.violations


class PublishGate(object):
    """Optional safety gate around a TAXII Collection's Add Objects call.

    Args:
        collection: A ``taxii2client.v21.Collection`` (or compatible object).
        allow_unknown (bool): If ``False`` (the safe default), a Collection
            whose writable state cannot be confirmed blocks publication.
            If ``True``, an unconfirmable state is treated as allowed and the
            normal client call is attempted.
        refresh_on_check (bool): If ``True`` (the default), every
            :meth:`assess` re-reads the Collection Resource from the server
            so a revoked ``can_write`` is observed before each publish.
            If ``False``, the Collection's already-loaded description is
            used without a new request.
    """

    def __init__(self, collection, allow_unknown=False, refresh_on_check=True):
        self.collection = collection
        self.allow_unknown = bool(allow_unknown)
        self.refresh_on_check = bool(refresh_on_check)

    def assess(self, refresh=None):
        """Read and classify the Collection's current publish permission.

        Returns a :class:`GateDecision`; this method never raises for a
        failure to read the Collection description -- such a failure is
        reported as ``GATE_UNKNOWN``.
        """
        do_refresh = self.refresh_on_check if refresh is None else refresh
        collection = self.collection
        try:
            if do_refresh:
                collection.refresh()
            can_write = collection.can_write
            collection_id = collection.id
            url = collection.url
            descriptor = getattr(collection, "_raw", None)
        except _STATE_READ_ERRORS as exc:
            log.warning(
                "Publish gate could not confirm writable state for %s: %s",
                getattr(collection, "url", "<unknown>"), exc,
            )
            return GateDecision.unknown(
                collection=collection,
                error=exc,
                reason="Reading the Collection description failed: {}".format(exc),
            )

        if can_write is True:
            return GateDecision.writable(collection, descriptor=descriptor)
        if can_write is False:
            return GateDecision.unwritable(collection, descriptor=descriptor)
        return GateDecision.unknown(
            collection=collection,
            collection_id=collection_id,
            url=url,
            descriptor=descriptor,
            reason="Collection description did not report a boolean can_write.",
        )

    def _routing_mismatch(self, target_id, target_url, decision):
        if target_id is not None and decision.collection_id is not None and \
                target_id != decision.collection_id:
            return PublishResult.routing_mismatch(
                expected=(target_id or target_url),
                actual=decision.collection_id,
            )
        if target_url is not None and decision.url is not None and \
                normalize_endpoint_url(target_url) != \
                normalize_endpoint_url(decision.url):
            return PublishResult.routing_mismatch(
                expected=target_url,
                actual=decision.url,
            )
        return None

    def publish(self, envelope, draft_id=None, wait_for_completion=False,
                target_id=None, target_url=None, **add_objects_kwargs):
        """Assess the gate and, when allowed, submit one envelope.

        Returns a :class:`PublishResult`.  Gate denials and transport errors
        are returned as results rather than raised, so a queue worker can
        keep the draft and decide on a retry.  Errors from argument
        validation (for example an unsupported envelope type) are left to
        ``Collection.add_objects`` and may still raise.
        """
        decision = self.assess()

        mismatch = self._routing_mismatch(target_id, target_url, decision)
        if mismatch is not None:
            mismatch.draft_id = draft_id
            return mismatch

        if not decision.can_publish(self.allow_unknown):
            return PublishResult.blocked_result(
                decision=decision, draft_id=draft_id
            )

        try:
            status = self.collection.add_objects(
                envelope,
                wait_for_completion=wait_for_completion,
                **add_objects_kwargs
            )
        except _SUBMIT_ERRORS as exc:
            log.warning(
                "Publish gate Add Objects failed for collection %s: %s",
                decision.url, exc,
            )
            return PublishResult.request_error(
                decision=decision, draft_id=draft_id, error=exc
            )

        outcome = classify_status(status)
        receipt = PublishReceipt.from_status(draft_id, decision, status)
        return PublishResult(
            outcome,
            decision=decision,
            status=status,
            receipt=receipt,
            draft_id=draft_id,
        )

    def publish_draft(self, draft, wait_for_completion=False, **kwargs):
        """Publish one :class:`Draft`, updating its lifecycle state."""
        draft.attempts += 1
        draft.record(DRAFT_PUBLISHING,
                     "gate attempt {}".format(draft.attempts))
        result = self.publish(
            draft.envelope,
            draft_id=draft.id,
            target_id=draft.target_id,
            target_url=draft.target_url,
            wait_for_completion=wait_for_completion,
            **kwargs
        )
        draft.result = result
        draft.receipt = result.receipt

        if result.outcome == PUBLISH_QUEUED:
            state = DRAFT_PENDING_RECEIPT
            note = "Status {} is {}".format(
                result.receipt.status_id if result.receipt else None,
                result.receipt.status_state if result.receipt else "pending",
            )
        elif result.outcome in (PUBLISH_COMPLETE, PUBLISH_COMPLETE_WITH_FAILURES):
            state = DRAFT_DELIVERED
            note = result.outcome
        elif result.outcome == PUBLISH_BLOCKED:
            state = DRAFT_BLOCKED
            note = result.message
        elif result.outcome == PUBLISH_ROUTING_MISMATCH:
            state = DRAFT_ROUTING_MISMATCH
            note = result.message
        else:
            state = DRAFT_FAILED
            note = str(result.error)

        draft.record(state, note)
        return result

    def drain(self, queue, wait_for_completion=False, **kwargs):
        """Run every currently ``queued`` draft in ``queue`` through the gate.

        Drafts that are blocked or already accepted are not touched; use
        :meth:`DraftQueue.requeue_blocked` to simulate a later retry tick.
        """
        return [
            self.publish_draft(draft, wait_for_completion=wait_for_completion,
                               **kwargs)
            for draft in queue.queued()
        ]

    def refresh_status(self, status):
        """Re-fetch a TAXII Status object through the gate's transport.

        Returns the classified outcome after refresh.  This is how a queued
        request is followed while it is still awaiting the server; it never
        re-submits the envelope.
        """
        if hasattr(status, "refresh"):
            status.refresh()
        return classify_status(status)

    def audit(self, queue):
        """Audit a queue for drafts delivered to a Collection other than this gate's."""
        return RoutingAudit(
            queue,
            expected_collection_id=getattr(self.collection, "_id", None),
            expected_url=getattr(self.collection, "url", None),
        )
