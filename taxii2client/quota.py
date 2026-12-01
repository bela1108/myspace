"""Client-side time-window object quotas for TAXII collections.

Cooperating TAXII partners may limit the number of objects a collection (or a
group of collections sharing a single allowance) is willing to accept inside a
sliding time window.  The :class:`QuotaManager` in this module makes those
limits usable from the client by separating admission from completion:

1. ``reserve()`` atomically deducts capacity *before* anything is posted, so
   two concurrent submissions can never both plan against the same remaining
   headroom.
2. ``confirm()`` turns a reservation (or part of it) into durable usage once
   the server reports the objects as accepted.
3. ``release()`` gives back any capacity that was reserved but not accepted,
   including capacity rejected asynchronously after the HTTP response.

Usage is tracked as events inside a sliding window per bucket; events older
than the window simply age out and automatically restore capacity.
"""
from __future__ import unicode_literals

import threading
import time
import uuid

from .exceptions import InvalidArgumentsError, QuotaExceededError

# Reservation lifecycle states.
RESERVED = "reserved"
PARTIAL = "partial"
CONFIRMED = "confirmed"
RELEASED = "released"
SETTLED = "settled"


class _WindowedBucket(object):
    """A sliding-window counter used for one collection or shared pool."""

    def __init__(self, name, limit, window_seconds, clock=time.monotonic):
        self.name = name
        self.limit = limit
        self.window_seconds = window_seconds
        self._clock = clock
        # Each entry is ``(timestamp, amount)`` representing charged capacity.
        self._events = []

    def _prune(self, now):
        cutoff = now - self.window_seconds
        if self._events and self._events[0][0] <= cutoff:
            self._events = [event for event in self._events
                            if event[0] > cutoff]

    def usage(self, now=None):
        if now is None:
            now = self._clock()
        self._prune(now)
        return sum(amount for _, amount in self._events)

    def available(self, now=None):
        if self.limit is None:
            return float("inf")
        return self.limit - self.usage(now)

    def try_charge(self, amount, now):
        self._prune(now)
        if self.limit is not None and self.usage(now) + amount > self.limit:
            return False
        self._events.append((now, amount))
        return True

    def release(self, amount, now):
        """Return previously charged capacity.

        Releasing more than the currently-charged amount (which can happen if
        some events already aged out) simply drains the bucket to zero.
        """
        self._prune(now)
        remaining = amount
        while remaining > 0 and self._events:
            timestamp, charged = self._events[0]
            if charged <= remaining:
                remaining -= charged
                self._events.pop(0)
            else:
                self._events[0] = (timestamp, charged - remaining)
                remaining = 0


class Reservation(object):
    """A quota hold created by :meth:`QuotaManager.reserve`.

    A reservation covers one or more buckets.  The same object count is held
    in every bucket (e.g. both a collection's own quota and a shared pool the
    collection belongs to), which mirrors the fact that an accepted object
    consumes capacity in all of them.
    """

    def __init__(self, reservation_id, scope, bucket_names, amount, manager):
        self.id = reservation_id
        self.scope = scope
        self.amount = amount
        self.confirmed = 0
        self.released = 0
        self.state = RESERVED
        self._bucket_names = tuple(bucket_names)
        self._manager = manager

    @property
    def bucket_names(self):
        return self._bucket_names

    @property
    def outstanding(self):
        """Capacity still held by this reservation."""
        return self.amount - self.confirmed - self.released

    def confirm(self, amount=None):
        """Mark held capacity as durably consumed."""
        return self._manager.confirm(self, amount)

    def release(self, amount=None):
        """Return held capacity that was not consumed."""
        return self._manager.release(self, amount)

    def settle(self, accepted=0, rejected=0):
        """Finalize the reservation given accepted/rejected object counts."""
        return self._manager.settle(self, accepted, rejected)

    def __repr__(self):
        return (
            "Reservation(id={!r}, scope={!r}, amount={}, confirmed={}, "
            "released={}, state={!r})"
        ).format(self.id, self.scope, self.amount, self.confirmed,
                 self.released, self.state)


class QuotaManager(object):
    """Thread-safe registry of sliding-window quotas and reservations.

    Args:
        default_limit (int): Capacity applied to collections without an
            explicit configuration.  Use ``None`` for unlimited capacity.
        default_window_seconds (float): Sliding window length used for
            collections without an explicit configuration.
        clock (callable): Zero-argument callable returning monotonic time;
            override it in tests to make window expiry deterministic.
    """

    def __init__(self, default_limit=None, default_window_seconds=3600,
                 clock=time.monotonic):
        self.default_limit = default_limit
        self.default_window_seconds = default_window_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._buckets = {}
        # scope -> ordered bucket names (collection bucket first)
        self._attachments = {}
        self._reservations = {}

    def configure_collection(self, scope, limit, window_seconds=None):
        """Define the quota for one collection scope."""
        if limit is not None and limit < 0:
            raise InvalidArgumentsError(
                "Quota limit must be non-negative or None (unlimited)")
        with self._lock:
            self._buckets[scope] = _WindowedBucket(
                scope, limit,
                self.default_window_seconds
                if window_seconds is None else window_seconds,
                self._clock)

    def create_shared_pool(self, pool_name, limit, window_seconds=None):
        """Create a capacity pool shared by several collections."""
        if limit is not None and limit < 0:
            raise InvalidArgumentsError(
                "Shared pool limit must be non-negative or None (unlimited)")
        with self._lock:
            self._buckets[pool_name] = _WindowedBucket(
                pool_name, limit,
                self.default_window_seconds
                if window_seconds is None else window_seconds,
                self._clock)

    def attach_to_shared_pool(self, scope, pool_name):
        """Make a collection draw from a shared pool in addition to its own
        quota.  May be called multiple times to attach several pools."""
        with self._lock:
            if pool_name not in self._buckets:
                raise InvalidArgumentsError(
                    "Unknown shared quota pool: {}".format(pool_name))
            names = self._attachments.setdefault(scope, [scope])
            if pool_name not in names:
                names.append(pool_name)

    def _ensure_bucket(self, scope):
        bucket = self._buckets.get(scope)
        if bucket is None:
            bucket = _WindowedBucket(
                scope, self.default_limit, self.default_window_seconds,
                self._clock)
            self._buckets[scope] = bucket
            self._attachments.setdefault(scope, [scope])
        return bucket

    def _bucket_names_for(self, scope):
        self._ensure_bucket(scope)
        return tuple(self._attachments.setdefault(scope, [scope]))

    def reserve(self, scope, amount):
        """Atomically reserve ``amount`` objects for a collection.

        Every bucket backing the scope (the collection's own quota plus any
        shared pools) must have enough headroom, otherwise no capacity is
        charged anywhere and :class:`QuotaExceededError` is raised.
        """
        if amount <= 0:
            raise InvalidArgumentsError(
                "Reserved amount must be a positive integer")

        with self._lock:
            now = self._clock()
            bucket_names = self._bucket_names_for(scope)
            buckets = [self._buckets[name] for name in bucket_names]

            # Check every bucket first; only charge once all of them fit, so
            # that a rejection never leaves a partial charge behind.
            for bucket in buckets:
                bucket._prune(now)
                if (bucket.limit is not None and
                        bucket.usage(now) + amount > bucket.limit):
                    raise QuotaExceededError(
                        "Cannot reserve {} object(s) for collection '{}': "
                        "bucket '{}' has {} of {} slots available in its "
                        "time window".format(
                            amount, scope, bucket.name,
                            bucket.available(now), bucket.limit))

            for bucket in buckets:
                bucket.try_charge(amount, now)

            reservation = Reservation(
                uuid.uuid4().hex, scope, bucket_names, amount, self)
            self._reservations[reservation.id] = reservation
            return reservation

    def _get_reservation(self, reservation):
        if isinstance(reservation, Reservation):
            reservation_id = reservation.id
        else:
            reservation_id = reservation
            reservation = self._reservations.get(reservation_id)
        if reservation is None or reservation_id not in self._reservations:
            raise InvalidArgumentsError(
                "Unknown reservation: {}".format(reservation_id))
        return reservation

    def release(self, reservation, amount=None):
        """Release held capacity (all of it by default)."""
        with self._lock:
            reservation = self._get_reservation(reservation)
            if amount is None:
                amount = reservation.outstanding
            if amount < 0 or amount > reservation.outstanding:
                raise InvalidArgumentsError(
                    "Cannot release {} of {} outstanding slot(s)".format(
                        amount, reservation.outstanding))
            if amount == 0:
                return reservation

            now = self._clock()
            for name in reservation.bucket_names:
                self._buckets[name].release(amount, now)
            reservation.released += amount
            if reservation.outstanding == 0:
                reservation.state = (
                    CONFIRMED if reservation.confirmed and
                    not reservation.released else
                    RELEASED if not reservation.confirmed else SETTLED)
            else:
                reservation.state = PARTIAL
            return reservation

    def confirm(self, reservation, amount=None):
        """Confirm that held capacity corresponds to accepted objects."""
        with self._lock:
            reservation = self._get_reservation(reservation)
            if amount is None:
                amount = reservation.outstanding
            if amount < 0 or amount > reservation.outstanding:
                raise InvalidArgumentsError(
                    "Cannot confirm {} of {} outstanding slot(s)".format(
                        amount, reservation.outstanding))
            if amount == 0:
                return reservation

            reservation.confirmed += amount
            if reservation.outstanding == 0:
                reservation.state = (
                    CONFIRMED if not reservation.released else SETTLED)
            else:
                reservation.state = PARTIAL
            return reservation

    def settle(self, reservation, accepted=0, rejected=0):
        """Confirm accepted objects and release rejected objects.

        The two counts must cover exactly the reservation's outstanding
        capacity; this makes partial successes explicit rather than silently
        leaking or over-releasing slots.
        """
        with self._lock:
            reservation = self._get_reservation(reservation)
            if accepted < 0 or rejected < 0:
                raise InvalidArgumentsError(
                    "Accepted and rejected counts must be non-negative")
            if accepted + rejected != reservation.outstanding:
                raise InvalidArgumentsError(
                    "accepted ({}) + rejected ({}) must equal the {} "
                    "outstanding slot(s) of reservation {}".format(
                        accepted, rejected, reservation.outstanding,
                        reservation.id))
            if accepted:
                self.confirm(reservation, accepted)
            if rejected:
                self.release(reservation, rejected)
            return reservation

    def usage(self, scope):
        """Current in-window charged capacity of one bucket/scope."""
        with self._lock:
            return self._ensure_bucket(scope).usage()

    def available(self, scope):
        """Current in-window remaining capacity of one bucket/scope."""
        with self._lock:
            return self._ensure_bucket(scope).available()

    def get_reservation(self, reservation_id):
        with self._lock:
            return self._reservations.get(reservation_id)
