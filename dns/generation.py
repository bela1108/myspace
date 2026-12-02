"""Caller-published cache generations for the DNS stub resolver.

This module implements a "zone generation" (epoch) layer on top of the
resolver answer cache.  A caller that knows the DNS namespace has
changed -- for example an enterprise network taking over a subzone, or
an old alias being withdrawn -- publishes a new generation, naming the
zones whose data changed.  The cache then invalidates only the
conclusions that depend on those zones; unrelated positive and negative
answers remain hittable.

Every cached answer is recorded with its kind (positive or negative),
the generation it was written in, and the set of names it depends on.
For a positive answer the dependencies are the qname, the canonical
name, and every link of the CNAME chain followed to reach it.  For a
negative answer the dependencies are the qname and the names of the
zones that vouched for it with SOA records.

Lookups that were in flight when a new generation was published must
not write their conclusions into the new generation.  Callers pin a
lookup to a generation by taking a token when the lookup starts and
presenting it when storing the answer; the resolver does this
automatically when its cache is a GenerationCache.  A stale write is
suppressed if any zone that changed since the token was taken overlaps
the answer's dependencies.

All generation transitions are ordered by a single logical clock, so
the boundary between generations can be proven exactly: an entry was
stored before the boundary if and only if its logical storage time is
less than the boundary time of the generation.
"""

import enum
import time

import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver

ZonesType = dns.name.Name | str


class GenerationClock:
    """A logical clock for ordering generation transitions.

    The clock is a simple counter; it never goes backwards and is not
    related to wall-clock time, so tests and proofs about generation
    boundaries are fully deterministic.
    """

    def __init__(self) -> None:
        self._now = 0

    @property
    def now(self) -> int:
        """The current logical time."""
        return self._now

    def tick(self) -> int:
        """Advance the clock and return the new logical time."""
        self._now += 1
        return self._now


class CacheGeneration:
    """A caller-published cache generation.

    The ``identifier`` attribute is the generation number; the initial
    generation is 0 and each publication increments it.

    The ``published_at`` attribute is the logical clock time at which
    the generation was published.

    The ``changed_zones`` attribute is the tuple of zone names whose
    data changed at the boundary between this generation and its
    predecessor.  It is empty for the initial generation.
    """

    def __init__(
        self,
        identifier: int,
        published_at: int,
        changed_zones: tuple[dns.name.Name, ...],
    ) -> None:
        self.identifier = identifier
        self.published_at = published_at
        self.changed_zones = changed_zones

    def __repr__(self) -> str:
        zones = ", ".join(z.to_text() for z in self.changed_zones)
        return (
            f"CacheGeneration({self.identifier}, published_at={self.published_at}, "
            f"changed_zones=({zones}))"
        )


class CacheToken:
    """A token pinning a lookup to the generation current when it started.

    The ``generation`` attribute is the identifier of the pinned
    generation, and ``taken_at`` is the logical clock time at which the
    token was taken.  A token whose ``taken_at`` is less than a
    generation's ``published_at`` provably predates that generation's
    boundary.
    """

    def __init__(self, generation: int, taken_at: int) -> None:
        self.generation = generation
        self.taken_at = taken_at

    def __repr__(self) -> str:
        return f"CacheToken({self.generation}, taken_at={self.taken_at})"


class CacheEntryKind(enum.Enum):
    """The kind of a cached conclusion."""

    POSITIVE = 0
    NEGATIVE = 1


class CacheEntry:
    """A cached answer and its generation metadata.

    The ``key`` attribute is the ``(name, rdtype, rdclass)`` cache key.

    The ``answer`` attribute is the cached ``dns.resolver.Answer``.

    The ``kind`` attribute is a ``CacheEntryKind``; answers with no
    RRset (NXDOMAIN and NODATA conclusions) are negative, all others
    are positive.

    The ``generation`` attribute is the identifier of the generation
    the entry was written in.

    The ``dependencies`` attribute is a frozenset of the names the
    conclusion depends on; see ``answer_dependencies()``.

    The ``stored_at`` attribute is the logical clock time at which the
    entry was stored.
    """

    def __init__(
        self,
        key: dns.resolver.CacheKey,
        answer: dns.resolver.Answer,
        kind: CacheEntryKind,
        generation: int,
        dependencies: frozenset[dns.name.Name],
        stored_at: int,
    ) -> None:
        self.key = key
        self.answer = answer
        self.kind = kind
        self.generation = generation
        self.dependencies = dependencies
        self.stored_at = stored_at

    def depends_on_any(self, zones: tuple[dns.name.Name, ...]) -> bool:
        """Does this entry depend on any of *zones*?

        A dependency is a name in the entry's dependency set that is
        equal to or a subdomain of one of the zones.
        """
        return any(
            dependency.is_subdomain(zone)
            for dependency in self.dependencies
            for zone in zones
        )

    def __repr__(self) -> str:
        name, rdtype, rdclass = self.key
        return (
            f"CacheEntry({name.to_text()} {dns.rdataclass.to_text(rdclass)} "
            f"{dns.rdatatype.to_text(rdtype)}, kind={self.kind.name}, "
            f"generation={self.generation}, stored_at={self.stored_at})"
        )


def answer_dependencies(answer: dns.resolver.Answer) -> frozenset[dns.name.Name]:
    """Compute the names a resolver answer depends on.

    A positive answer depends on its qname, its canonical name, and
    every CNAME chain link (both the owner and the target of each
    CNAME) followed to reach it.  A negative answer additionally
    depends on the owner names of any SOA records in the response's
    authority section, i.e. the zones that vouched for the negative
    conclusion.
    """

    dependencies = {answer.qname, answer.canonical_name}
    for cname in answer.chaining_result.cnames:
        dependencies.add(cname.name)
        for rdata in cname:
            dependencies.add(rdata.target)
    if answer.rrset is None:
        for rrset in answer.response.authority:
            if rrset.rdtype == dns.rdatatype.SOA:
                dependencies.add(rrset.name)
    return frozenset(dependencies)


def answer_kind(answer: dns.resolver.Answer) -> CacheEntryKind:
    """Classify a resolver answer as a positive or negative conclusion."""

    if answer.rrset is None:
        return CacheEntryKind.NEGATIVE
    return CacheEntryKind.POSITIVE


class InvalidationReport:
    """The result of publishing a new cache generation.

    The ``generation`` attribute is the newly published
    ``CacheGeneration``; its ``published_at`` time is the boundary
    between the old and new generations on the cache's logical clock.

    The ``evicted_positive`` and ``evicted_negative`` attributes list
    the positive and negative entries that were invalidated because
    they were written in an older generation and depend on one of the
    changed zones.

    The ``surviving`` attribute lists the entries that remain hittable
    in the new generation.
    """

    def __init__(
        self,
        generation: CacheGeneration,
        evicted_positive: list[CacheEntry],
        evicted_negative: list[CacheEntry],
        surviving: list[CacheEntry],
    ) -> None:
        self.generation = generation
        self.evicted_positive = evicted_positive
        self.evicted_negative = evicted_negative
        self.surviving = surviving

    @property
    def boundary(self) -> int:
        """The logical clock time of the generation boundary."""
        return self.generation.published_at

    @property
    def evicted(self) -> list[CacheEntry]:
        """All evicted entries, positive and negative."""
        return self.evicted_positive + self.evicted_negative

    def summary(self) -> str:
        """A human-readable report of the generation transition."""

        def lines(entries: list[CacheEntry]) -> list[str]:
            return [f"    {entry!r}" for entry in entries] or ["    (none)"]

        parts = [
            f"generation {self.generation.identifier} published at "
            f"logical time {self.boundary}",
            "  evicted positive answers:",
            *lines(self.evicted_positive),
            "  evicted negative answers:",
            *lines(self.evicted_negative),
            "  surviving entries:",
            *lines(self.surviving),
        ]
        return "\n".join(parts)


class GenerationCache(dns.resolver.CacheBase):
    """Thread-safe DNS answer cache with caller-published generations.

    The cache behaves like ``dns.resolver.Cache``, but every entry is
    recorded with the generation it was written in, its kind (positive
    or negative), and the names it depends on.  The caller publishes a
    new generation with ``publish()`` when zone data changes, and only
    entries depending on the changed zones are invalidated.

    Lookups in flight across a generation boundary should take a token
    with ``token()`` when they start and pass it to ``put()`` when they
    finish; writes whose conclusions depend on zones that changed since
    the token was taken are suppressed instead of being written into
    the new generation.  ``dns.resolver.Resolver`` does this
    automatically when its cache is a ``GenerationCache``.
    """

    def __init__(
        self, cleaning_interval: float = 300.0, clock: GenerationClock | None = None
    ) -> None:
        """Initialize the cache.

        :param cleaning_interval: Seconds between periodic cache cleanings.
        :type cleaning_interval: float
        :param clock: The logical clock to use; a new one is created if
            not specified.
        :type clock: dns.generation.GenerationClock or ``None``
        """

        super().__init__()
        self.data: dict[dns.resolver.CacheKey, CacheEntry] = {}
        self.cleaning_interval = cleaning_interval
        self.next_cleaning: float = time.time() + self.cleaning_interval
        self.clock = clock if clock is not None else GenerationClock()
        self.generations: list[CacheGeneration] = [
            CacheGeneration(0, self.clock.now, ())
        ]
        self.suppressed_writes: list[CacheEntry] = []

    @property
    def generation(self) -> CacheGeneration:
        """The current cache generation."""
        return self.generations[-1]

    def token(self) -> CacheToken:
        """Take a token pinning the caller to the current generation.

        The token should be presented to ``put()`` when a lookup that
        is starting now eventually completes.
        """
        with self.lock:
            return CacheToken(self.generation.identifier, self.clock.now)

    def _maybe_clean(self) -> None:
        """Clean the cache if it's time to do so."""

        now = time.time()
        if self.next_cleaning <= now:
            keys_to_delete = []
            for k, v in self.data.items():
                if v.answer.expiration <= now:
                    keys_to_delete.append(k)
            for k in keys_to_delete:
                del self.data[k]
            now = time.time()
            self.next_cleaning = now + self.cleaning_interval

    def _zones_changed_after(self, generation: int) -> tuple[dns.name.Name, ...]:
        """All zones that changed in generations after *generation*."""
        zones: list[dns.name.Name] = []
        for g in self.generations:
            if g.identifier > generation:
                zones.extend(g.changed_zones)
        return tuple(zones)

    def get(self, key: dns.resolver.CacheKey) -> dns.resolver.Answer | None:
        """Get the answer associated with *key*, or ``None`` if not cached.

        :param key: A (name, rdtype, rdclass) tuple identifying the query.
        :type key: tuple[:py:class:``dns.name.Name``, :py:class:``dns.rdatatype.RdataType``, :py:class:``dns.rdataclass.RdataClass``]
        :returns: The cached answer, or ``None`` if not found or expired.
        :rtype: :py:class:``dns.resolver.Answer`` or ``None``
        """

        with self.lock:
            self._maybe_clean()
            entry = self.data.get(key)
            if entry is None or entry.answer.expiration <= time.time():
                self.statistics.misses += 1
                return None
            self.statistics.hits += 1
            return entry.answer

    def get_entry(self, key: dns.resolver.CacheKey) -> CacheEntry | None:
        """Get the cache entry associated with *key*, or ``None``.

        Unlike ``get()``, this returns the full ``CacheEntry`` with its
        generation metadata, and does not check expiration or update
        statistics.

        :param key: A (name, rdtype, rdclass) tuple identifying the query.
        :returns: The cache entry, or ``None`` if not present.
        :rtype: :py:class:``dns.generation.CacheEntry`` or ``None``
        """

        with self.lock:
            self._maybe_clean()
            return self.data.get(key)

    def put(
        self,
        key: dns.resolver.CacheKey,
        value: dns.resolver.Answer,
        token: CacheToken | None = None,
    ) -> None:
        """Associate *key* with *value* in the cache.

        If *token* is not ``None``, the write is pinned to the
        generation the token was taken in.  If that generation is no
        longer current and the answer depends on a zone that changed
        since, the write is suppressed: the entry is appended to
        ``suppressed_writes`` and the cache is not modified.  This
        prevents lookups that were in flight across a generation
        boundary from writing stale conclusions into the new
        generation.

        :param key: A (name, rdtype, rdclass) tuple identifying the query.
        :param value: The answer to cache.
        :type value: :py:class:``dns.resolver.Answer``
        :param token: A token from ``token()``, or ``None`` to write
            into the current generation.
        :type token: :py:class:``dns.generation.CacheToken`` or ``None``
        """

        with self.lock:
            self._maybe_clean()
            generation = self.generation.identifier
            if token is not None:
                generation = token.generation
            entry = CacheEntry(
                key,
                value,
                answer_kind(value),
                generation,
                answer_dependencies(value),
                self.clock.tick(),
            )
            if generation != self.generation.identifier:
                changed = self._zones_changed_after(generation)
                if entry.depends_on_any(changed):
                    self.suppressed_writes.append(entry)
                    return
            self.data[key] = entry

    def publish(self, *changed_zones: ZonesType) -> InvalidationReport:
        """Publish a new generation, invalidating affected conclusions.

        A new generation is published at the current logical clock
        time, and every entry written in an older generation whose
        dependencies overlap *changed_zones* is evicted.  All other
        entries remain hittable.

        :param changed_zones: The zones whose data changed; each may
            be a ``dns.name.Name`` or a text name.
        :returns: A report of the evicted and surviving entries.
        :rtype: :py:class:``dns.generation.InvalidationReport``
        """

        zones = tuple(
            dns.name.from_text(zone) if isinstance(zone, str) else zone
            for zone in changed_zones
        )
        with self.lock:
            self._maybe_clean()
            boundary = self.clock.tick()
            generation = CacheGeneration(
                self.generation.identifier + 1, boundary, zones
            )
            self.generations.append(generation)
            evicted_positive: list[CacheEntry] = []
            evicted_negative: list[CacheEntry] = []
            surviving: list[CacheEntry] = []
            for key, entry in list(self.data.items()):
                if entry.generation < generation.identifier and entry.depends_on_any(
                    zones
                ):
                    del self.data[key]
                    if entry.kind is CacheEntryKind.NEGATIVE:
                        evicted_negative.append(entry)
                    else:
                        evicted_positive.append(entry)
                else:
                    surviving.append(entry)
            return InvalidationReport(
                generation, evicted_positive, evicted_negative, surviving
            )

    def flush(self, key: dns.resolver.CacheKey | None = None) -> None:
        """Flush the cache.

        Flushing does not change the current generation or its history.

        :param key: If not ``None``, flush only this entry; otherwise flush
            the entire cache.
        """

        with self.lock:
            if key is not None:
                if key in self.data:
                    del self.data[key]
            else:
                self.data = {}
                self.next_cleaning = time.time() + self.cleaning_interval
