# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Optional audit receipts for resolver cache reuse.

The standard dns.resolver.Answer return convention is unchanged. This module
provides an opt-in audit layer around a small, clock-injectable cache. Each
query can produce an AuditReceipt recording the cache TTL, the cached records
that were considered, and the conclusion of the query. Receipts can be
collected in a ReceiptJournal and rendered as a post-incident report that
distinguishes cache aging from an explicit upstream empty or NXDOMAIN
response.

The clock is a zero-argument callable returning seconds. The default is
time.time; tests and deterministic audits can pass ManualClock.
"""

from __future__ import annotations

import dataclasses
import enum
import threading
import time
from collections.abc import Callable
from typing import Any

import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
from dns.resolver import Answer, CacheBase, CacheKey

__all__ = [
    "AnswerKind",
    "AuditCache",
    "AuditReceipt",
    "AuditReport",
    "AuditedResolver",
    "CacheContent",
    "CacheLookup",
    "CacheState",
    "ManualClock",
    "QueryConclusion",
    "ReceiptJournal",
    "UpstreamReceipt",
    "classify_answer",
    "key_to_text",
    "record_texts",
]

Clock = Callable[[], float]


class CacheState(enum.Enum):
    """The state of a cache lookup."""

    FRESH = "fresh"
    EXPIRED = "expired"
    MISS = "miss"


class AnswerKind(enum.Enum):
    """The kind of content represented by an answer."""

    POSITIVE = "positive"
    EMPTY = "empty"
    NXDOMAIN = "nxdomain"
    UNKNOWN = "unknown"


class QueryConclusion(enum.Enum):
    """The audited conclusion for one query."""

    CACHE_HIT = "cache_hit"
    UPSTREAM_POSITIVE = "upstream_positive"
    UPSTREAM_EMPTY = "upstream_empty_no_records"
    UPSTREAM_NXDOMAIN = "upstream_nxdomain"
    UPSTREAM_FAILURE = "upstream_failure"
    STALE_CACHE_FALLBACK = "stale_cache_fallback"


def key_to_text(key: CacheKey) -> str:
    """Return a stable human-readable representation of a cache key."""

    qname, rdtype, rdclass = key
    return (
        f"{qname.to_text()} "
        f"{dns.rdataclass.to_text(rdclass)} "
        f"{dns.rdatatype.to_text(rdtype)}"
    )


def classify_answer(answer: Answer | None) -> AnswerKind:
    """Classify an answer as positive, empty, NXDOMAIN, or unknown."""

    if answer is None:
        return AnswerKind.UNKNOWN
    response = getattr(answer, "response", None)
    rrset = getattr(answer, "rrset", None)
    if response is not None:
        rcode = response.rcode()
        if rcode == dns.rcode.NXDOMAIN:
            return AnswerKind.NXDOMAIN
        if rrset is None or len(answer) == 0:
            return AnswerKind.EMPTY
        return AnswerKind.POSITIVE
    if rrset is not None and len(answer) > 0:
        return AnswerKind.POSITIVE
    return AnswerKind.UNKNOWN


def record_texts(answer: Answer | None) -> tuple[str, ...]:
    """Return presentation-form text for every record in an answer."""

    if answer is None:
        return ()
    rrset = getattr(answer, "rrset", None)
    if rrset is None:
        return ()
    try:
        return tuple(rdata.to_text() for rdata in rrset)
    except Exception:  # pragma: no cover - defensive for duck-typed answers
        return tuple(str(rdata) for rdata in rrset)


class ManualClock:
    """A deterministic clock for tests and replayable audits."""

    def __init__(self, now: float = 0.0) -> None:
        self.now = float(now)

    def __call__(self) -> float:
        return self.now

    def time(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        """Advance the clock by seconds and return the new time."""

        self.now += float(seconds)
        return self.now

    def sleep(self, seconds: float) -> None:
        """Advance the clock as a test double for time.sleep."""

        self.advance(seconds)


@dataclasses.dataclass(frozen=True)
class CacheContent:
    """A point-in-time snapshot of a cached answer and its validity window."""

    key: CacheKey
    kind: AnswerKind
    rcode: int | None
    ttl: int
    recorded_at: float
    observed_at: float
    expires_at: float
    age: float
    remaining_ttl: float
    expired: bool
    records: tuple[str, ...]
    answer: Answer = dataclasses.field(repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation without the live Answer."""

        return {
            "key": key_to_text(self.key),
            "kind": self.kind.value,
            "rcode": self.rcode,
            "ttl": self.ttl,
            "recorded_at": self.recorded_at,
            "observed_at": self.observed_at,
            "expires_at": self.expires_at,
            "age": self.age,
            "remaining_ttl": self.remaining_ttl,
            "expired": self.expired,
            "records": list(self.records),
        }

    def to_text_lines(self, label: str = "cache") -> tuple[str, ...]:
        """Return report lines describing this cache snapshot."""

        state = "expired" if self.expired else "fresh"
        remaining = f"{self.remaining_ttl:.3f}s remaining"
        lines = (
            f"  {label}: state={state} kind={self.kind.value} "
            f"ttl={self.ttl}s age={self.age:.3f}s "
            f"expires_at={self.expires_at:.3f} {remaining}",
        )
        if self.records:
            lines += (f"  {label} records: {', '.join(self.records)}",)
        else:
            lines += (f"  {label} records: <none>",)
        return lines


@dataclasses.dataclass(frozen=True)
class CacheLookup:
    """The result of a receipt-aware cache lookup."""

    key: CacheKey
    now: float
    state: CacheState
    content: CacheContent | None
    answer: Answer | None


@dataclasses.dataclass(frozen=True)
class UpstreamReceipt:
    """Metadata about the upstream attempt that produced a query conclusion."""

    kind: AnswerKind
    rcode: int | None
    records: tuple[str, ...]
    resolver: str | None = None
    error_type: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation."""

        return {
            "kind": self.kind.value,
            "rcode": self.rcode,
            "records": list(self.records),
            "resolver": self.resolver,
            "error_type": self.error_type,
            "error": self.error,
        }

    def to_text_lines(self) -> tuple[str, ...]:
        """Return report lines describing the upstream attempt."""

        resolver = self.resolver or "upstream"
        if self.error_type is not None:
            return (
                f"  upstream[{resolver}]: failure "
                f"{self.error_type}: {self.error or ''}",
            )
        rcode = dns.rcode.to_text(self.rcode) if self.rcode is not None else "?"
        if self.records:
            records = ", ".join(self.records)
            return (
                f"  upstream[{resolver}]: rcode={rcode} "
                f"kind={self.kind.value} records={records}",
            )
        return (
            f"  upstream[{resolver}]: rcode={rcode} "
            f"kind={self.kind.value} records=<none>",
        )


@dataclasses.dataclass(frozen=True)
class AuditReceipt:
    """An optional audit record for one cache-aware query."""

    sequence: int
    at: float
    key: CacheKey
    conclusion: QueryConclusion
    source: str
    summary: str
    cache: CacheContent | None = None
    previous_cache: CacheContent | None = None
    upstream: UpstreamReceipt | None = None
    answer: Answer | None = dataclasses.field(default=None, repr=False, compare=False)
    exception: BaseException | None = dataclasses.field(
        default=None, repr=False, compare=False
    )

    @property
    def cache_aging_observed(self) -> bool:
        """Whether an expired cache entry was part of this query."""

        current_expired = self.cache is not None and self.cache.expired
        previous_expired = (
            self.previous_cache is not None and self.previous_cache.expired
        )
        return current_expired or previous_expired

    @property
    def upstream_no_record(self) -> bool:
        """Whether the final conclusion is an explicit upstream no-record result."""

        return self.conclusion in (
            QueryConclusion.UPSTREAM_EMPTY,
            QueryConclusion.UPSTREAM_NXDOMAIN,
        )

    @property
    def diagnosis(self) -> str:
        """Return the stable post-incident diagnosis code."""

        if self.conclusion is QueryConclusion.STALE_CACHE_FALLBACK:
            return "cache_aging_after_upstream_failure"
        if self.conclusion is QueryConclusion.UPSTREAM_NXDOMAIN:
            return "upstream_explicit_nxdomain"
        if self.conclusion is QueryConclusion.UPSTREAM_EMPTY:
            return "upstream_explicit_empty_no_records"
        if self.conclusion is QueryConclusion.CACHE_HIT:
            if self.cache is not None and self.cache.kind is AnswerKind.NXDOMAIN:
                return "cached_nxdomain_reuse"
            if self.cache is not None and self.cache.kind is AnswerKind.EMPTY:
                return "cached_empty_answer_reuse"
            return "fresh_positive_cache_reuse"
        if self.conclusion is QueryConclusion.UPSTREAM_POSITIVE:
            return "upstream_positive_answer"
        return "upstream_failure"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly receipt representation."""

        return {
            "sequence": self.sequence,
            "at": self.at,
            "key": key_to_text(self.key),
            "conclusion": self.conclusion.value,
            "diagnosis": self.diagnosis,
            "source": self.source,
            "summary": self.summary,
            "cache": self.cache.to_dict() if self.cache is not None else None,
            "previous_cache": (
                self.previous_cache.to_dict()
                if self.previous_cache is not None
                else None
            ),
            "upstream": self.upstream.to_dict() if self.upstream is not None else None,
            "exception_type": type(self.exception).__name__ if self.exception else None,
            "exception": str(self.exception) if self.exception else None,
        }

    def to_text(self) -> str:
        """Return a human-readable receipt block."""

        lines = [
            f"#{self.sequence} t={self.at:.3f} {key_to_text(self.key)}",
            f"  conclusion={self.conclusion.value} "
            f"diagnosis={self.diagnosis} source={self.source}",
            f"  {self.summary}",
        ]
        if self.previous_cache is not None:
            lines.extend(self.previous_cache.to_text_lines("previous-cache"))
        if self.cache is not None:
            lines.extend(self.cache.to_text_lines("cache"))
        if self.upstream is not None:
            lines.extend(self.upstream.to_text_lines())
        if self.exception is not None:
            lines.append(
                f"  exception: {type(self.exception).__name__}: {self.exception}",
            )
        return "\n".join(lines)


@dataclasses.dataclass(frozen=True)
class AuditReport:
    """A collection of receipts with report-level classifications."""

    receipts: tuple[AuditReceipt, ...]

    def __len__(self) -> int:
        return len(self.receipts)

    def by_conclusion(self, conclusion: QueryConclusion) -> tuple[AuditReceipt, ...]:
        """Return receipts with conclusion."""

        return tuple(r for r in self.receipts if r.conclusion is conclusion)

    @property
    def cache_aging_events(self) -> tuple[AuditReceipt, ...]:
        """Return receipts that observed or reused an expired cache entry."""

        return tuple(r for r in self.receipts if r.cache_aging_observed)

    @property
    def upstream_no_record_events(self) -> tuple[AuditReceipt, ...]:
        """Return explicit upstream empty/NXDOMAIN conclusions."""

        return tuple(r for r in self.receipts if r.upstream_no_record)

    @property
    def stale_reuse_events(self) -> tuple[AuditReceipt, ...]:
        """Return receipts that reused stale cache after an upstream failure."""

        return self.by_conclusion(QueryConclusion.STALE_CACHE_FALLBACK)

    def counts(self) -> dict[str, int]:
        """Count receipts by stable diagnosis code."""

        counts: dict[str, int] = {}
        for receipt in self.receipts:
            counts[receipt.diagnosis] = counts.get(receipt.diagnosis, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly report representation."""

        return {
            "receipts": [receipt.to_dict() for receipt in self.receipts],
            "counts": self.counts(),
        }

    def to_text(self) -> str:
        """Render the post-incident audit report."""

        lines = ["DNS cache audit report", "=" * 24]
        if not self.receipts:
            lines.append("No audit receipts were recorded.")
        for receipt in self.receipts:
            lines.append(receipt.to_text())
        lines.append("-" * 24)
        counts = self.counts()
        if counts:
            summary = ", ".join(f"{name}={count}" for name, count in counts.items())
            lines.append(f"Summary: {summary}")
        aging = len(self.cache_aging_events)
        no_record = len(self.upstream_no_record_events)
        stale = len(self.stale_reuse_events)
        lines.append(
            f"Cache aging observations: {aging}; "
            f"upstream explicit no-record conclusions: {no_record}; "
            f"stale cache reuses after failure: {stale}"
        )
        return "\n".join(lines)


class ReceiptJournal:
    """Thread-safe append-only collection of audit receipts."""

    def __init__(self) -> None:
        self._receipts: list[AuditReceipt] = []
        self._lock = threading.RLock()

    def add(self, receipt: AuditReceipt) -> None:
        """Append receipt to the journal."""

        with self._lock:
            self._receipts.append(receipt)

    def receipts(self) -> tuple[AuditReceipt, ...]:
        """Return a consistent tuple of recorded receipts."""

        with self._lock:
            return tuple(self._receipts)

    def report(self) -> AuditReport:
        """Build an AuditReport from the journal."""

        return AuditReport(self.receipts())

    def clear(self) -> None:
        """Remove all recorded receipts."""

        with self._lock:
            self._receipts.clear()


@dataclasses.dataclass
class _CacheEntry:
    answer: Answer
    stored_at: float
    ttl: int
    expires_at: float


class AuditCache(CacheBase):
    """Thread-safe TTL cache that produces CacheContent snapshots.

    This cache implements the minimal get/put/flush protocol used by
    dns.resolver.Resolver, while lookup provides the receipt-aware API. The
    validity window is calculated with the injectable clock and the answer's
    effective DNS TTL.
    """

    def __init__(self, clock: Clock | None = None) -> None:
        super().__init__()
        self.clock: Clock = clock or time.time
        self._entries: dict[CacheKey, _CacheEntry] = {}

    def _effective_ttl(self, answer: Answer, now: float) -> int:
        chaining = getattr(answer, "chaining_result", None)
        ttl = getattr(chaining, "minimum_ttl", None)
        if ttl is None:
            expiration = getattr(answer, "expiration", None)
            if expiration is None:
                ttl = 0
            else:
                ttl = max(0, int(round(float(expiration) - now)))
        return max(0, int(ttl))

    def _content_locked(
        self, key: CacheKey, entry: _CacheEntry, now: float
    ) -> CacheContent:
        remaining = entry.expires_at - now
        response = getattr(entry.answer, "response", None)
        rcode = response.rcode() if response is not None else None
        return CacheContent(
            key=key,
            kind=classify_answer(entry.answer),
            rcode=rcode,
            ttl=entry.ttl,
            recorded_at=entry.stored_at,
            observed_at=now,
            expires_at=entry.expires_at,
            age=now - entry.stored_at,
            remaining_ttl=remaining,
            expired=remaining <= 0,
            records=record_texts(entry.answer),
            answer=entry.answer,
        )

    def put(self, key: CacheKey, answer: Answer) -> CacheContent:
        """Store answer under key and return its validity snapshot."""

        with self.lock:
            now = self.clock()
            ttl = self._effective_ttl(answer, now)
            entry = _CacheEntry(
                answer=answer,
                stored_at=now,
                ttl=ttl,
                expires_at=now + ttl,
            )
            self._entries[key] = entry
            return self._content_locked(key, entry, now)

    def lookup(self, key: CacheKey) -> CacheLookup:
        """Look up key, counting the result and returning audit metadata.

        Expired entries are removed and their final snapshot is returned in
        the CacheLookup so an audit policy can retain the old content for a
        stale-cache fallback receipt.
        """

        with self.lock:
            now = self.clock()
            entry = self._entries.get(key)
            if entry is None:
                self.statistics.misses += 1
                return CacheLookup(key, now, CacheState.MISS, None, None)
            content = self._content_locked(key, entry, now)
            if content.expired:
                del self._entries[key]
                self.statistics.misses += 1
                return CacheLookup(key, now, CacheState.EXPIRED, content, None)
            self.statistics.hits += 1
            return CacheLookup(key, now, CacheState.FRESH, content, entry.answer)

    def get(self, key: CacheKey) -> Answer | None:
        """Return the cached answer, or None for a miss or expiry."""

        return self.lookup(key).answer

    def snapshot(self, key: CacheKey) -> CacheContent | None:
        """Return a non-mutating snapshot of the entry at key."""

        with self.lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            return self._content_locked(key, entry, self.clock())

    def purge_expired(self) -> int:
        """Remove all expired entries and return the number removed."""

        with self.lock:
            now = self.clock()
            expired = [
                key for key, entry in self._entries.items() if entry.expires_at <= now
            ]
            for key in expired:
                del self._entries[key]
            return len(expired)

    def flush(self, key: CacheKey | None = None) -> None:
        """Flush one key, or the entire audit cache."""

        with self.lock:
            if key is None:
                self._entries.clear()
            else:
                self._entries.pop(key, None)

    def __contains__(self, key: object) -> bool:
        with self.lock:
            return key in self._entries

    def __bool__(self) -> bool:
        return True

    def __len__(self) -> int:
        with self.lock:
            return len(self._entries)


class AuditedResolver:
    """Optional cache-audit facade around a synchronous resolver.

    The wrapped resolver only needs a resolve(qname, rdtype, rdclass, ...)
    method. A real dns.resolver.Resolver with its own cache disabled can be
    wrapped, and test code can supply a fake resolver with scripted answers
    or exceptions.

    Call resolve for the normal Answer return convention. Call
    resolve_with_receipt to obtain the answer plus an AuditReceipt with TTL,
    cache content, and query conclusion.
    """

    def __init__(
        self,
        resolver: Any,
        *,
        cache: AuditCache | None = None,
        clock: Clock | None = None,
        journal: ReceiptJournal | None = None,
        allow_stale_on_failure: bool = False,
        name: str | None = None,
    ) -> None:
        self.resolver = resolver
        self.cache = cache if cache is not None else AuditCache(clock)
        self.clock = self.cache.clock
        self.journal = journal if journal is not None else ReceiptJournal()
        self.allow_stale_on_failure = allow_stale_on_failure
        self.name = name or getattr(resolver, "name", None) or type(resolver).__name__
        self._sequence = 0
        self._sequence_lock = threading.Lock()

    def _next_sequence(self) -> int:
        with self._sequence_lock:
            self._sequence += 1
            return self._sequence

    @staticmethod
    def _normalize_key(
        qname: dns.name.Name | str,
        rdtype: dns.rdatatype.RdataType | str | int,
        rdclass: dns.rdataclass.RdataClass | str | int,
    ) -> CacheKey:
        if isinstance(qname, str):
            qname = dns.name.from_text(qname)
        rdtype_value = dns.rdatatype.RdataType.make(rdtype)
        rdclass_value = dns.rdataclass.RdataClass.make(rdclass)
        return (qname, rdtype_value, rdclass_value)

    def _upstream_receipt(self, answer: Answer) -> UpstreamReceipt:
        return UpstreamReceipt(
            kind=classify_answer(answer),
            rcode=answer.response.rcode(),
            records=record_texts(answer),
            resolver=self.name,
        )

    def _add(self, receipt: AuditReceipt) -> AuditReceipt:
        self.journal.add(receipt)
        return receipt

    def _fresh_receipt(
        self,
        sequence: int,
        now: float,
        key: CacheKey,
        lookup: CacheLookup,
        raise_on_no_answer: bool,
    ) -> AuditReceipt:
        content = lookup.content
        answer = lookup.answer
        assert content is not None and answer is not None
        exception: BaseException | None = None
        if content.kind is AnswerKind.NXDOMAIN:
            exception = dns.resolver.NXDOMAIN(
                qnames=[key[0]], responses={key[0]: answer.response}
            )
            summary = (
                "Reused a cached NXDOMAIN response; this is a cached explicit "
                "name-existence conclusion."
            )
        elif content.kind is AnswerKind.EMPTY and raise_on_no_answer:
            exception = dns.resolver.NoAnswer(response=answer.response)
            summary = (
                "Reused a cached empty answer; raise_on_no_answer=True requests "
                "the standard NoAnswer exception."
            )
        elif content.kind is AnswerKind.EMPTY:
            summary = (
                f"Fresh cache hit for an empty answer; TTL={content.ttl}s and "
                f"{content.remaining_ttl:.3f}s remain."
            )
        else:
            summary = (
                f"Fresh cache hit for {content.kind.value} content with "
                f"{len(content.records)} record(s); TTL={content.ttl}s and "
                f"{content.remaining_ttl:.3f}s remain."
            )
        return self._add(
            AuditReceipt(
                sequence=sequence,
                at=now,
                key=key,
                conclusion=QueryConclusion.CACHE_HIT,
                source="cache",
                summary=summary,
                cache=content,
                answer=answer,
                exception=exception,
            )
        )

    def _nxdomain_receipt(
        self,
        sequence: int,
        now: float,
        key: CacheKey,
        exception: dns.resolver.NXDOMAIN,
        previous_cache: CacheContent | None,
    ) -> AuditReceipt:
        upstream = UpstreamReceipt(
            kind=AnswerKind.NXDOMAIN,
            rcode=dns.rcode.NXDOMAIN,
            records=(),
            resolver=self.name,
        )
        summary = (
            "Upstream explicitly returned NXDOMAIN. This is direct evidence that "
            "the name does not exist, rather than cache aging."
        )
        return self._add(
            AuditReceipt(
                sequence=sequence,
                at=now,
                key=key,
                conclusion=QueryConclusion.UPSTREAM_NXDOMAIN,
                source="upstream",
                summary=summary,
                previous_cache=previous_cache,
                upstream=upstream,
                exception=exception,
            )
        )

    def _no_answer_receipt(
        self,
        sequence: int,
        now: float,
        key: CacheKey,
        exception: dns.resolver.NoAnswer,
        previous_cache: CacheContent | None,
    ) -> AuditReceipt:
        response = exception.response()
        try:
            answer = Answer(key[0], key[1], key[2], response)
        except Exception:  # pragma: no cover - malformed upstream response
            answer = None
        content = self.cache.put(key, answer) if answer is not None else None
        upstream = UpstreamReceipt(
            kind=classify_answer(answer),
            rcode=response.rcode(),
            records=record_texts(answer),
            resolver=self.name,
        )
        summary = (
            "Upstream returned a response without the requested RRset. This is "
            "explicit NODATA/no-record evidence, not cache aging."
        )
        return self._add(
            AuditReceipt(
                sequence=sequence,
                at=now,
                key=key,
                conclusion=QueryConclusion.UPSTREAM_EMPTY,
                source="upstream",
                summary=summary,
                cache=content,
                previous_cache=previous_cache,
                upstream=upstream,
                exception=exception,
            )
        )

    def _failure_receipt(
        self,
        sequence: int,
        now: float,
        key: CacheKey,
        exception: Exception,
        previous_cache: CacheContent | None,
    ) -> AuditReceipt:
        upstream = UpstreamReceipt(
            kind=AnswerKind.UNKNOWN,
            rcode=None,
            records=(),
            resolver=self.name,
            error_type=type(exception).__name__,
            error=str(exception),
        )
        if (
            self.allow_stale_on_failure
            and previous_cache is not None
            and previous_cache.answer is not None
        ):
            summary = (
                f"Upstream failed with {type(exception).__name__}; audit policy "
                f"reused the expired {previous_cache.kind.value} cache entry "
                f"recorded at t={previous_cache.recorded_at:.3f}. The old "
                "answer is stale cache aging after a failure, not a fresh "
                "upstream answer."
            )
            return self._add(
                AuditReceipt(
                    sequence=sequence,
                    at=now,
                    key=key,
                    conclusion=QueryConclusion.STALE_CACHE_FALLBACK,
                    source="stale_cache",
                    summary=summary,
                    cache=previous_cache,
                    upstream=upstream,
                    answer=previous_cache.answer,
                )
            )
        suffix = (
            " An expired cache entry was observed, but stale reuse is disabled."
            if previous_cache is not None
            else ""
        )
        summary = f"Upstream resolution failed and no fresh answer was used.{suffix}"
        return self._add(
            AuditReceipt(
                sequence=sequence,
                at=now,
                key=key,
                conclusion=QueryConclusion.UPSTREAM_FAILURE,
                source="none",
                summary=summary,
                previous_cache=previous_cache,
                upstream=upstream,
                exception=exception,
            )
        )

    def _answer_receipt(
        self,
        sequence: int,
        now: float,
        key: CacheKey,
        answer: Answer,
        previous_cache: CacheContent | None,
        raise_on_no_answer: bool,
    ) -> AuditReceipt:
        content = self.cache.put(key, answer)
        kind = classify_answer(answer)
        upstream = self._upstream_receipt(answer)
        exception: BaseException | None = None
        if kind is AnswerKind.NXDOMAIN:
            conclusion = QueryConclusion.UPSTREAM_NXDOMAIN
            exception = dns.resolver.NXDOMAIN(
                qnames=[key[0]], responses={key[0]: answer.response}
            )
            summary = "Upstream returned an explicit NXDOMAIN answer."
        elif kind is AnswerKind.EMPTY:
            conclusion = QueryConclusion.UPSTREAM_EMPTY
            if raise_on_no_answer:
                exception = dns.resolver.NoAnswer(response=answer.response)
            summary = (
                f"Upstream returned an explicit empty answer; cached for "
                f"{content.ttl}s."
            )
        else:
            conclusion = QueryConclusion.UPSTREAM_POSITIVE
            summary = (
                f"Upstream returned {len(content.records)} record(s); cached "
                f"for {content.ttl}s."
            )
        return self._add(
            AuditReceipt(
                sequence=sequence,
                at=now,
                key=key,
                conclusion=conclusion,
                source="upstream",
                summary=summary,
                cache=content,
                previous_cache=previous_cache,
                upstream=upstream,
                answer=answer,
                exception=exception,
            )
        )

    def resolve_with_receipt(
        self,
        qname: dns.name.Name | str,
        rdtype: dns.rdatatype.RdataType | str | int = dns.rdatatype.A,
        rdclass: dns.rdataclass.RdataClass | str | int = dns.rdataclass.IN,
        *,
        raise_on_no_answer: bool = True,
        **query_kwargs: Any,
    ) -> AuditReceipt:
        """Resolve using the audit cache and return a receipt.

        This method never raises for upstream resolution failures; the failure
        is recorded on the receipt as exception. Use resolve for the
        conventional exception-raising behavior.
        """

        key = self._normalize_key(qname, rdtype, rdclass)
        sequence = self._next_sequence()
        now = self.clock()
        lookup = self.cache.lookup(key)
        if lookup.state is CacheState.FRESH:
            return self._fresh_receipt(sequence, now, key, lookup, raise_on_no_answer)
        previous_cache = lookup.content if lookup.state is CacheState.EXPIRED else None
        try:
            answer = self.resolver.resolve(
                key[0],
                key[1],
                key[2],
                raise_on_no_answer=raise_on_no_answer,
                **query_kwargs,
            )
        except dns.resolver.NXDOMAIN as exc:
            return self._nxdomain_receipt(sequence, now, key, exc, previous_cache)
        except dns.resolver.NoAnswer as exc:
            return self._no_answer_receipt(sequence, now, key, exc, previous_cache)
        except Exception as exc:
            return self._failure_receipt(sequence, now, key, exc, previous_cache)
        return self._answer_receipt(
            sequence,
            now,
            key,
            answer,
            previous_cache,
            raise_on_no_answer,
        )

    def resolve(
        self,
        qname: dns.name.Name | str,
        rdtype: dns.rdatatype.RdataType | str | int = dns.rdatatype.A,
        rdclass: dns.rdataclass.RdataClass | str | int = dns.rdataclass.IN,
        **query_kwargs: Any,
    ) -> Answer:
        """Resolve and return the public dns.resolver.Answer.

        The return convention is identical to dns.resolver.Resolver.resolve;
        audit metadata is available through resolve_with_receipt or journal.
        """

        receipt = self.resolve_with_receipt(qname, rdtype, rdclass, **query_kwargs)
        if receipt.exception is not None:
            raise receipt.exception
        assert receipt.answer is not None
        return receipt.answer

    def report(self) -> AuditReport:
        """Return the report for all receipts recorded by this resolver."""

        return self.journal.report()
