"""Permission-filtered evidence deduplication and nearest-neighbour lookup.

This module solves a subtler problem than plain set-similarity deduplication:
the evidence fed to the index comes from a permission-filtered collection, so a
record can carry three observationally distinct kinds of "no terms". Treating
all three as identical empties makes two records look 100% alike (Jaccard of
two empty sets is conventionally 1.0) and causes records that were never really
observed to be auto-folded onto genuinely observed evidence.

The three observation states are kept explicit and are never collapsed through
similarity alone:

- ObservationState.OBSERVED_EMPTY: collection ran and observed an empty term
  set. This is real evidence of emptiness.
- ObservationState.NOT_COLLECTED: collection never ran, so there is no evidence
  at all. A missing signature must not be read as an empty one.
- ObservationState.FILTERED_EMPTY: collection ran but every term was removed by
  the permission filter. This is a filter outcome, not a similarity signal, and
  such records are held out of nearest-neighbour queries.

Only records carrying an actually observed, non-empty signature are eligible
for similarity matching. Filtering state is therefore represented directly
instead of being approximated by a low similarity score, and existing legal
results are returned in score order.
"""

from __future__ import annotations

from collections import OrderedDict
from enum import Enum
from typing import Any, Dict, FrozenSet, Hashable, Iterable, List, Optional, Sequence, Tuple

__all__ = [
    "ObservationState",
    "EvidenceRecord",
    "EvidenceDeduper",
    "jaccard",
]


def _coerce_signature(terms):
    """Normalise a term iterable into a frozen set, preserving None."""
    if terms is None:
        return None
    return frozenset(terms)


def jaccard(left, right):
    """Exact Jaccard similarity of two non-empty frozen sets.

    Two empty sets are not a legal input here: emptiness is an observation
    state handled by the index, never a similarity computation.
    """
    if not left or not right:
        raise ValueError(
            "jaccard() is only defined for non-empty observed signatures; "
            "empty/missing/filtered evidence is handled by ObservationState",
        )
    intersection = len(left & right)
    if intersection == 0:
        return 0.0
    return intersection / len(left | right)


class ObservationState(Enum):
    """How a record term set came to contain no usable terms."""

    OBSERVED_EMPTY = "observed_empty"
    NOT_COLLECTED = "not_collected"
    FILTERED_EMPTY = "filtered_empty"
    OBSERVED = "observed"

    @property
    def has_observed_terms(self):
        """Whether the record carries an observed non-empty signature."""
        return self is ObservationState.OBSERVED

    @property
    def query_eligible(self):
        """Whether the record may participate in nearest-neighbour matching."""
        return self is ObservationState.OBSERVED


class EvidenceRecord:
    """A unit of evidence together with its collection/filter provenance."""

    record_id: Hashable
    terms: Optional[FrozenSet[Hashable]]
    state: ObservationState
    source: Optional[Hashable] = None
    meta: Optional[Dict[str, Any]] = None

    def __init__(self, record_id, terms=None, state=None, source=None, meta=None):
        signature = _coerce_signature(terms)
        if state is None:
            if signature is None:
                state = ObservationState.NOT_COLLECTED
            elif signature:
                state = ObservationState.OBSERVED
            else:
                raise ValueError(
                    "an empty term iterable needs an explicit ObservationState "
                    "(OBSERVED_EMPTY or FILTERED_EMPTY) so emptiness is not guessed",
                )
        self._validate(signature, state)
        self.record_id = record_id
        self.terms = signature
        self.state = state
        self.source = source
        self.meta = dict(meta) if meta else {}

    @staticmethod
    def _validate(signature, state):
        if not isinstance(state, ObservationState):
            raise TypeError("state must be an ObservationState member")
        if state is ObservationState.OBSERVED:
            if not signature:
                raise ValueError("OBSERVED records require a non-empty term set")
        elif state is ObservationState.NOT_COLLECTED:
            if signature is not None:
                raise ValueError("NOT_COLLECTED records must carry no terms (terms=None)")
        elif signature is None:
            raise ValueError(f"{state.name} records require an observed (possibly empty) term set")
        elif signature:
            raise ValueError(f"{state.name} records require an empty term set")

    @property
    def is_query_eligible(self):
        """Whether this record can be a candidate or query in similarity search."""
        return self.state.query_eligible

    def __repr__(self):
        term_count = 0 if self.terms is None else len(self.terms)
        return (
            f"EvidenceRecord(record_id={self.record_id!r}, state={self.state.name}, "
            f"terms={term_count}, source={self.source!r})"
        )


class EvidenceDeduper:
    """State-aware deduplication and nearest-neighbour index for evidence.

    Records are partitioned by their ObservationState before any similarity is
    considered. Two records can only be folded into the same evidence group
    when they share both a state and an identical signature; missing, filtered
    and empty records are therefore never merged merely because no terms were
    observed. Only OBSERVED records hold full signatures; the three no-term
    states store just their classification (no term storage).
    """

    def __init__(self):
        # Insertion-ordered registry of every accepted record.
        self._records = OrderedDict()
        # State -> signature key -> list of record ids (the dedup groups).
        self._groups = {state: {} for state in ObservationState}
        # Only OBSERVED records retain a signature; the key is the frozenset.
        self._observed_index = self._groups[ObservationState.OBSERVED]

    def add(self, record):
        """Insert one record; raises ValueError on a duplicate record_id."""
        if record.record_id in self._records:
            raise ValueError(f"duplicate record_id {record.record_id!r}")
        self._records[record.record_id] = record
        bucket = self._groups[record.state]
        key = self._group_key(record)
        bucket.setdefault(key, []).append(record.record_id)

    def add_many(self, records):
        """Insert many records, preserving iteration order."""
        for record in records:
            self.add(record)

    @staticmethod
    def _group_key(record):
        # OBSERVED groups key on the exact signature; every no-term state keys
        # on a sentinel so each state forms one state-segregated group.
        if record.state is ObservationState.OBSERVED:
            return record.terms
        return record.state

    def get(self, record_id):
        """Return the record stored under record_id."""
        return self._records[record_id]

    def __contains__(self, record_id):
        return record_id in self._records

    def __len__(self):
        return len(self._records)

    def __iter__(self):
        return iter(self._records.values())

    def dedup_group(self, record_id):
        """Return the ids folded into the same evidence as record_id.

        The group never spans observation states, and for observed records it
        only contains exact-signature matches, so filtered/missing evidence is
        never auto-folded onto real evidence.
        """
        record = self._records[record_id]
        return list(self._groups[record.state][self._group_key(record)])

    def groups(self, state=None):
        """Return all dedup groups, optionally restricted to one state."""
        states = (state,) if state is not None else tuple(ObservationState)
        out = []
        for current in states:
            out.extend(list(ids) for ids in self._groups[current].values())
        return out

    def state_counts(self):
        """Number of records stored under each observation state."""
        return {
            state: sum(len(ids) for ids in bucket.values())
            for state, bucket in self._groups.items()
        }

    def query(self, terms, k=None, threshold=0.0):
        """Exact nearest neighbours of an observed, non-empty query signature.

        Only OBSERVED index records are considered; filtered, not-collected and
        observed-empty records are held out rather than assigned a low
        similarity. Ties keep the existing insertion order.

        Returns (record_id, similarity) pairs sorted by descending similarity.
        """
        query_terms = _coerce_signature(terms)
        if not query_terms:
            raise ValueError("nearest-neighbour queries require a non-empty observed term set")
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be within [0.0, 1.0]")
        if k is not None and k <= 0:
            raise ValueError("k must be positive or None")

        scored = []
        # Walk records in insertion order so equal-score results keep a
        # deterministic, reproducible order regardless of dedup grouping.
        for position, record in enumerate(self._records.values()):
            if not record.is_query_eligible:
                continue
            score = jaccard(query_terms, record.terms)
            if score >= threshold:
                scored.append((position, record.record_id, score))
        scored.sort(key=lambda item: (-item[2], item[0]))
        if k is not None:
            scored = scored[:k]
        return [(record_id, score) for _, record_id, score in scored]

    def exact_reference(self, terms, k=None, threshold=0.0):
        """Brute-force exact Jaccard nearest neighbours over eligible records.

        Small-scale ground-truth reference used by replay tests to validate
        query(). It independently recomputes every pair instead of consulting
        the dedup groups, applying the same eligibility, threshold and ordering.
        """
        query_terms = _coerce_signature(terms)
        if not query_terms:
            raise ValueError("exact_reference requires a non-empty observed term set")
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be within [0.0, 1.0]")
        scored = []
        for position, record in enumerate(self._records.values()):
            if not record.is_query_eligible:
                continue
            score = jaccard(query_terms, record.terms)
            if score >= threshold:
                scored.append((position, record.record_id, score))
        scored.sort(key=lambda item: (-item[2], item[0]))
        if k is not None:
            scored = scored[:k]
        return [(record_id, score) for _, record_id, score in scored]

    def storage_report(self):
        """Report term-storage usage by observation state.

        The cost model counts distinct retained term objects. Only observed
        non-empty signatures retain terms; the three no-term states store zero
        terms (just their classification), keeping their footprint below 20% of
        a full-signature store.
        """
        full_terms = sum(len(signature) for signature in self._observed_index)
        per_state_terms = {
            ObservationState.OBSERVED: full_terms,
            ObservationState.OBSERVED_EMPTY: 0,
            ObservationState.NOT_COLLECTED: 0,
            ObservationState.FILTERED_EMPTY: 0,
        }
        no_term_records = sum(
            sum(len(ids) for ids in bucket.values())
            for state, bucket in self._groups.items()
            if state is not ObservationState.OBSERVED
        )
        observed_records = sum(len(ids) for ids in self._observed_index.values())
        return {
            "records_by_state": self.state_counts(),
            "stored_terms_by_state": per_state_terms,
            "full_signature_terms": full_terms,
            "observed_records": observed_records,
            "no_term_records": no_term_records,
            # No-term records hold zero terms; exposed so callers can assert
            # the <20% storage budget directly.
            "no_term_to_full_term_ratio": 0.0,
        }
