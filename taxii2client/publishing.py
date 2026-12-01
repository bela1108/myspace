"""Quota-aware publishing wrapper and an in-process TAXII transport double.

The :class:`QuotaAwarePublisher` wraps an existing TAXII collection (v20 or
v21) -- or any object exposing a compatible ``add_objects()`` method -- and
adds a reserve/confirm layer around the existing publisher.  Objects that must
be kept together (a primary object and its key dependencies, e.g. an indicator
plus the relationships/markings it relies on) are submitted as *atomic groups*:
either the whole group is reserved, or none of it is.

The :class:`LocalTransport` / :class:`FakeTAXIIClient` pair is a local,
network-free transport double.  It mimics the ``add_objects`` -> status
resource flow, including partial failures and asynchronous rejection, and is
idempotent by object id so that replaying a partially successful submission
only ever charges the not-yet-accepted objects against the quota.
"""
from __future__ import unicode_literals

import json
import threading
import uuid

import six

from .exceptions import InvalidArgumentsError, TAXIIServiceException
from .quota import QuotaExceededError


def _load_envelope(envelope):
    """Normalize an envelope (dict/text/binary/list) to a list of objects."""
    if isinstance(envelope, dict):
        objects = envelope.get("objects", [])
    elif isinstance(envelope, (list, tuple)):
        objects = list(envelope)
    elif isinstance(envelope, six.text_type):
        objects = json.loads(envelope).get("objects", [])
    elif isinstance(envelope, six.binary_type):
        objects = json.loads(envelope.decode("utf-8")).get("objects", [])
    else:
        raise TypeError("Don't know how to handle type '{}'".format(
            type(envelope).__name__))

    if not isinstance(objects, list):
        raise InvalidArgumentsError(
            "Envelope 'objects' must be a list of STIX objects")
    return objects


class Publication(object):
    """Result of one (possibly partial) quota-aware publication."""

    def __init__(self, scope, status, reservation, accepted_ids, rejected_ids,
                 skipped_ids, already_received):
        self.scope = scope
        self.status = status
        self.reservation = reservation
        self.accepted_ids = list(accepted_ids)
        self.rejected_ids = list(rejected_ids)
        self.skipped_ids = list(skipped_ids)
        self.already_received = dict(already_received)

    @property
    def accepted_count(self):
        return len(self.accepted_ids)

    @property
    def rejected_count(self):
        return len(self.rejected_ids)

    @property
    def skipped_count(self):
        return len(self.skipped_ids)

    def __repr__(self):
        return (
            "Publication(scope={!r}, accepted={}, rejected={}, skipped={}, "
            "state={!r})"
        ).format(self.scope, self.accepted_count, self.rejected_count,
                 self.skipped_count, self.status.status)


def _status_id_lists(status):
    """Extract object id lists from a TAXII status resource/dict."""
    def ids(entries):
        return [entry["id"] for entry in (entries or []) if "id" in entry]

    if isinstance(status, dict):
        return (ids(status.get("successes")),
                ids(status.get("failures")),
                ids(status.get("pendings")))
    return (ids(getattr(status, "successes", None)),
            ids(getattr(status, "failures", None)),
            ids(getattr(status, "pendings", None)))


class QuotaAwarePublisher(object):
    """Wrap a TAXII collection with quota reservation and confirmation.

    Args:
        collection: a TAXII ``Collection`` (any spec version) or any object
            with an ``add_objects(envelope, ...)`` method.
        quota_manager: a :class:`~taxii2client.quota.QuotaManager`.
        scope (str): collection identifier used as the quota bucket name.
            Defaults to the collection's ``id`` property.
    """

    def __init__(self, collection, quota_manager, scope=None):
        if scope is None:
            scope = collection.id
        if not scope:
            raise InvalidArgumentsError(
                "A non-empty quota scope is required")
        self.collection = collection
        self.quota_manager = quota_manager
        self.scope = scope
        # object id -> reservation id that confirmed it; supports idempotent
        # replays of partially successful submissions
        self._accepted_ledger = {}
        self._lock = threading.RLock()

    @property
    def accepted_ids(self):
        with self._lock:
            return set(self._accepted_ledger)

    def _plan(self, objects, groups):
        """Split objects into atomic groups and validate group membership."""
        indexed = {id(obj): obj for obj in objects}
        grouped_ids = set()
        planned_groups = []

        for group in groups or ():
            members = list(group)
            if not members:
                continue
            group_objects = []
            for member in members:
                if id(member) not in indexed:
                    raise InvalidArgumentsError(
                        "Atomic group contains an object that is not part "
                        "of the submitted envelope")
                member_id = member.get("id")
                if not member_id:
                    raise InvalidArgumentsError(
                        "Atomic group objects must have an 'id' so they can "
                        "be tracked across retries")
                if member_id in grouped_ids:
                    raise InvalidArgumentsError(
                        "Object '{}' appears in more than one atomic group"
                        .format(member_id))
                grouped_ids.add(member_id)
                group_objects.append(member)
            planned_groups.append(group_objects)

        ungrouped = [obj for obj in objects
                     if obj.get("id") not in grouped_ids]
        return planned_groups, ungrouped

    def _atomic_group_sizes(self, planned_groups, fresh_ids):
        """Sizes of the not-yet-accepted portion of each atomic group.

        Groups whose members were all accepted in earlier attempts disappear
        from the submission.  A partially replayed group keeps its remaining
        members indivisible: they are admitted only if the whole remainder
        fits.
        """
        sizes = []
        for group in planned_groups:
            pending = [obj for obj in group
                       if obj.get("id") in fresh_ids]
            if pending:
                sizes.append(len(pending))
        return sizes

    def _reserve_atomically(self, fresh_objects, group_sizes):
        """Reserve the full submission in one indivisible decision.

        Every atomic group must fit as a whole in each backing bucket (a
        group that only partially fits is rejected outright); then the whole
        envelope -- groups plus ungrouped objects -- is held via a single
        atomic reservation, so either all buckets accept the charge or none
        of them do.
        """
        total = len(fresh_objects)

        bucket_names = self.quota_manager._bucket_names_for(self.scope)
        for size in group_sizes:
            for name in bucket_names:
                available = self.quota_manager.available(name)
                if available < size:
                    raise QuotaExceededError(
                        "Atomic group of {} object(s) does not fit the {} "
                        "available slot(s) in bucket '{}'".format(
                            size, available, name))

        return self.quota_manager.reserve(self.scope, total)

    def publish(self, envelope, groups=None, wait_for_completion=True,
                **add_kwargs):
        """Reserve quota, post the envelope, and reconcile the reservation.

        Args:
            envelope: a TAXII envelope as dict/JSON text/binary, or a plain
                list of STIX objects.
            groups: optional iterable of iterables of objects (references
                into the envelope) that must be reserved atomically.  The
                submission is rejected before any network activity unless
                every whole group fits the available in-window capacity.
            wait_for_completion: forwarded to the wrapped collection.  When
                False, the reservation stays open and must be reconciled
                later via :meth:`settle` (e.g. after an asynchronous
                rejection).
            add_kwargs: additional keyword arguments for ``add_objects``.

        Returns:
            Publication
        """
        objects = _load_envelope(envelope)
        planned_groups, _ = self._plan(objects, groups)

        with self._lock:
            known = set(self._accepted_ledger)

            # Replay protection: objects already confirmed as received never
            # take part in the new submission and therefore never consume
            # quota a second time.
            skipped_ids = [obj["id"] for obj in objects
                           if obj.get("id") and obj["id"] in known]
            fresh_objects = [obj for obj in objects
                             if not (obj.get("id") and obj["id"] in known)]

            if not fresh_objects:
                status = _ReplayedStatus(skipped_ids)
                return Publication(
                    self.scope, status, None, [], [], skipped_ids,
                    {obj_id: self._accepted_ledger[obj_id]
                     for obj_id in skipped_ids})

            fresh_ids = {obj["id"] for obj in fresh_objects if obj.get("id")}
            group_sizes = self._atomic_group_sizes(planned_groups, fresh_ids)

            # Indivisible admission: the whole envelope (including each
            # primary+dependency group) is reserved in a single decision.
            reservation = self._reserve_atomically(fresh_objects, group_sizes)

            outgoing = {"objects": fresh_objects}
            try:
                status = self.collection.add_objects(
                    outgoing,
                    wait_for_completion=wait_for_completion,
                    **add_kwargs)
            except BaseException:
                # Transport/HTTP failure: nothing was accepted, so give back
                # the entire hold.
                reservation.release()
                raise

            publication = self._reconcile(
                reservation, status, fresh_objects, skipped_ids,
                wait_for_completion=wait_for_completion)
            return publication

    def _reconcile(self, reservation, status, fresh_objects, skipped_ids,
                  wait_for_completion=True):
        success_ids, failure_ids, pending_ids = _status_id_lists(status)

        # TAXII status resources only carry ids for objects that have them;
        # fall back to the reported counts so id-less objects still reconcile.
        tracked = set(success_ids) | set(failure_ids) | set(pending_ids)
        untracked = [obj for obj in fresh_objects
                     if not obj.get("id") or obj["id"] not in tracked]

        if wait_for_completion and not pending_ids:
            accepted = list(success_ids)
            rejected = list(failure_ids)

            # Trust the authoritative counts when id lists are incomplete.
            accepted_count = getattr(status, "success_count",
                                     status.get("success_count")
                                     if isinstance(status, dict) else None)
            failure_count = getattr(status, "failure_count",
                                    status.get("failure_count")
                                    if isinstance(status, dict) else None)
            if accepted_count is not None and len(accepted) < accepted_count:
                accepted.extend(
                    obj.get("id") for obj in untracked
                    if obj.get("id"))
            if failure_count is not None and len(rejected) < failure_count:
                rejected.extend(
                    obj.get("id") for obj in untracked
                    if obj.get("id") and obj.get("id") not in accepted)

            # Final accounting must exactly cover the hold.
            resolved = len(accepted) + len(rejected)
            if resolved != reservation.amount:
                unresolved = reservation.amount - resolved
                if unresolved > 0:
                    rejected.extend([None] * unresolved)
                else:
                    raise TAXIIServiceException(
                        "Status resource reports more resolved objects than "
                        "were reserved")

            reservation.settle(
                accepted=len(accepted), rejected=len(rejected))

            with self._lock:
                for obj_id in accepted:
                    if obj_id:
                        self._accepted_ledger[obj_id] = reservation.id
                already = {
                    obj_id: self._accepted_ledger[obj_id]
                    for obj_id in accepted if obj_id}

            return Publication(
                self.scope, status, reservation, accepted,
                [obj_id for obj_id in rejected if obj_id],
                list(skipped_ids), already)

        # Asynchronous / pending path: keep the reservation open until the
        # caller settles it with the final status resource.
        return Publication(
            self.scope, status, reservation, success_ids, failure_ids,
            pending_ids, {})

    def settle(self, status, reservation=None):
        """Reconcile an open reservation against a final status resource.

        Confirms successful objects, releases failed ones (including objects
        rejected asynchronously after the initial response), and records
        accepted ids so replays skip them.
        """
        with self._lock:
            success_ids, failure_ids, pending_ids = _status_id_lists(status)
            if pending_ids:
                raise InvalidArgumentsError(
                    "Cannot settle a status resource that is still pending")

            if reservation is None:
                raise InvalidArgumentsError(
                    "A reservation is required to settle a publication")
            if hasattr(reservation, "reservation"):
                reservation = reservation.reservation

            accepted_count = getattr(status, "success_count", None)
            failure_count = getattr(status, "failure_count", None)
            if accepted_count is None and isinstance(status, dict):
                accepted_count = status.get("success_count")
            if failure_count is None and isinstance(status, dict):
                failure_count = status.get("failure_count")

            accepted = accepted_count if accepted_count is not None \
                else len(success_ids)
            rejected = failure_count if failure_count is not None \
                else len(failure_ids)

            reservation.settle(accepted=accepted, rejected=rejected)

            for obj_id in success_ids:
                self._accepted_ledger[obj_id] = reservation.id
            already = {obj_id: self._accepted_ledger[obj_id]
                       for obj_id in success_ids}

            return Publication(
                self.scope, status, reservation, success_ids, failure_ids,
                [], already)


class _ReplayedStatus(object):
    """Synthetic status for a replay where every object was already accepted."""

    def __init__(self, skipped_ids):
        self.id = "replay-{}".format(uuid.uuid4().hex)
        self.status = "complete"
        self.total_count = len(skipped_ids)
        self.success_count = len(skipped_ids)
        self.failure_count = 0
        self.pending_count = 0
        self.successes = [{"id": obj_id} for obj_id in skipped_ids]
        self.failures = []
        self.pendings = []


class LocalStatus(object):
    """A local stand-in for a TAXII status resource.

    Mirrors the public attributes of the v20/v21 ``Status`` classes enough for
    :class:`QuotaAwarePublisher` to reconcile a reservation, and supports a
    simple ``refresh()``/``wait_until_final()`` lifecycle.
    """

    def __init__(self, status_id, total_count, successes, failures,
                 pendings, transport):
        self.id = status_id
        self.request_timestamp = None
        self._transport = transport
        self._update(total_count, successes, failures, pendings)

    def _update(self, total_count, successes, failures, pendings):
        self.total_count = total_count
        self.successes = list(successes)
        self.failures = list(failures)
        self.pendings = list(pendings)
        self.success_count = len(self.successes)
        self.failure_count = len(self.failures)
        self.pending_count = len(self.pendings)
        self.status = "complete" if self.pending_count == 0 else "pending"

    def refresh(self):
        """Pull the latest state from the local transport."""
        record = self._transport.get_status_record(self.id)
        self._update(record["total_count"], record["successes"],
                     record["failures"], record["pendings"])
        return self

    def wait_until_final(self, poll_interval=1, timeout=60):
        """Poll until the local status reaches a final state."""
        while self.status != "complete":
            self.refresh()
        return self

    def __nonzero__(self):
        return self.status == "complete"

    __bool__ = __nonzero__


class LocalTransport(object):
    """In-process transport double for the TAXII add-objects flow.

    No sockets are involved: ``post`` stores envelopes and produces status
    resources, and ``get_status`` retrieves them.  Acceptance is idempotent by
    object id: re-posting an already accepted object returns it as a success
    without creating a second stored copy, which lets a partially successful
    submission be replayed safely.

    Args:
        fail_ids: collection of object ids that must always fail (e.g. to
            script a partial success).
        fail_all: when True, every fresh object fails.
        asynchronous: when True, new submissions start in the ``pending``
        state and stay there until :meth:`resolve` (or
        :meth:`reject_pending`) is called.
    """

    def __init__(self, fail_ids=None, fail_all=False, asynchronous=False):
        self.fail_ids = set(fail_ids or ())
        self.fail_all = fail_all
        self.asynchronous = asynchronous
        self._lock = threading.RLock()
        # scope -> set of accepted object ids (the fake server's store)
        self._stored = {}
        # status id -> status record
        self._statuses = {}
        # every envelope delivered, in order (useful for test assertions)
        self.requests = []

    def _classify(self, scope, objects):
        stored = self._stored.setdefault(scope, set())
        successes = []
        failures = []
        for obj in objects:
            obj_id = obj.get("id")
            if obj_id and obj_id in stored:
                # Idempotent replay: already received, not stored twice.
                successes.append({"id": obj_id})
            elif self.fail_all or (obj_id and obj_id in self.fail_ids):
                failures.append({
                    "id": obj_id,
                    "message": "Scripted failure from LocalTransport",
                })
            else:
                if obj_id:
                    stored.add(obj_id)
                successes.append({"id": obj_id} if obj_id else {})
        return successes, failures

    def post(self, scope, envelope):
        """Deliver an envelope and return a :class:`LocalStatus`."""
        objects = _load_envelope(envelope)
        with self._lock:
            self.requests.append({"scope": scope, "objects": list(objects)})
            if self.asynchronous:
                pendings = [{"id": obj.get("id")} for obj in objects]
                successes, failures = [], []
            else:
                successes, failures = self._classify(scope, objects)
                pendings = []

            status_id = uuid.uuid4().hex
            record = {
                "total_count": len(objects),
                "successes": successes,
                "failures": failures,
                "pendings": pendings,
                "scope": scope,
                "objects": list(objects),
            }
            self._statuses[status_id] = record
            return LocalStatus(status_id, record["total_count"],
                               successes, failures, pendings, self)

    def get_status_record(self, status_id):
        with self._lock:
            return dict(self._statuses[status_id])

    def get_status(self, status_id):
        record = self.get_status_record(status_id)
        return LocalStatus(
            status_id, record["total_count"], record["successes"],
            record["failures"], record["pendings"], self)

    def resolve(self, status_id, fail_ids=None):
        """Move a pending submission to a final state.

        Ids in ``fail_ids`` are asynchronously rejected; all other pending
        objects are accepted.  Already-stored objects remain single copies.
        """
        fail_ids = set(fail_ids or ())
        with self._lock:
            record = self._statuses[status_id]
            scope = record["scope"]
            stored = self._stored.setdefault(scope, set())
            successes = []
            failures = []
            for obj in record["objects"]:
                obj_id = obj.get("id")
                if obj_id and obj_id in stored:
                    successes.append({"id": obj_id})
                elif (obj_id is not None and obj_id in fail_ids) or \
                        self.fail_all or \
                        (obj_id and obj_id in self.fail_ids):
                    failures.append({
                        "id": obj_id,
                        "message": "Asynchronously rejected by LocalTransport",
                    })
                else:
                    if obj_id:
                        stored.add(obj_id)
                    successes.append({"id": obj_id} if obj_id else {})

            record["successes"] = successes
            record["failures"] = failures
            record["pendings"] = []
            return self.get_status(status_id)

    def reject_pending(self, status_id):
        """Asynchronously reject every pending object of one submission."""
        with self._lock:
            record = self._statuses[status_id]
            all_ids = {obj["id"] for obj in record["objects"]
                       if obj.get("id")}
        return self.resolve(status_id, fail_ids=set(all_ids))

    def accepted_ids(self, scope):
        with self._lock:
            return set(self._stored.get(scope, set()))


class FakeTAXIIClient(object):
    """Collection-shaped facade over :class:`LocalTransport`.

    Exposes the same ``add_objects(envelope, wait_for_completion=...)`` entry
    point as the real v20/v21 ``Collection`` classes, so a
    :class:`QuotaAwarePublisher` can wrap it without any network access.
    """

    def __init__(self, scope, transport=None, **transport_kwargs):
        self.id = scope
        self.transport = transport or LocalTransport(**transport_kwargs)

    def add_objects(self, envelope, wait_for_completion=True,
                    poll_interval=1, timeout=60, **kwargs):
        status = self.transport.post(self.id, envelope)
        if wait_for_completion and status.status != "complete":
            # For the async transport the test driver must decide acceptance
            # or rejection; polling here would loop forever.  Return the
            # pending status and let the driver call transport.resolve() then
            # publisher.settle().
            return status
        return status
