# -*- coding: UTF-8 -*-
"""
Group selection for non-overlapping similarity candidates.

The existing :class:`dtaidistance.subsequence.subsequencealignment.SubsequenceAlignment`
greedily consumes the cheapest candidate and masks every candidate that overlaps
it.  That is useful as a compatible sequential entry point, but one unusually
cheap long window can hide two independent shorter events.  This module provides
a deterministic whole-group alternative.

Intervals use the same zero-based, inclusive ``[start, end]`` coordinates as
``SAMatch.segment``.  The production optimizer is a cardinality-constrained
dynamic program; combinations are only enumerated by tests as an oracle.

"""

from __future__ import annotations

import math
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


#: Raw inclusive intervals may not share a sampled time index.  Thus ``[0, 3]``
#: and ``[3, 7]`` conflict because time point ``3`` belongs to both intervals.
ENDPOINT_POLICY_DISJOINT_SAMPLES = "disjoint_samples"

#: Equality of a right endpoint and the next left endpoint is treated as a
#: boundary touch and is allowed.  In raw inclusive coordinates this permits
#: ``[0, 3]`` followed by ``[3, 7]``.
ENDPOINT_POLICY_SHARED_BOUNDARY = "shared_boundary"

ENDPOINT_POLICIES = (
    ENDPOINT_POLICY_DISJOINT_SAMPLES,
    ENDPOINT_POLICY_SHARED_BOUNDARY,
)

#: Equal total differences are resolved by the lexicographically smallest
#: chronological signature ``((start, end, source_index), ...)``.
TIE_BREAK_CANONICAL = "canonical"
TIE_BREAKS = (TIE_BREAK_CANONICAL,)


class GroupSelectionError(ValueError):
    """Raised when a group-selection request has invalid parameters."""


@dataclass
class GroupCandidate:
    """One candidate similarity interval.

    ``start`` and ``end`` are zero-based inclusive indices in the inspected
    signal.  ``difference`` is the additive score used for group comparison;
    smaller is better.  ``path`` is optional evidence (for example a DTW path).
    """

    start: int
    end: int
    difference: float
    candidate_id: Any = None
    path: Any = None
    payload: Any = None
    source_index: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.start = int(self.start)
        self.end = int(self.end)
        self.difference = float(self.difference)
        if self.start < 0:
            raise GroupSelectionError(
                f"Candidate start must be non-negative: {self.start}"
            )
        if self.end < self.start:
            raise GroupSelectionError(
                f"Candidate end {self.end} precedes start {self.start}"
            )
        if self.candidate_id is None:
            self.candidate_id = self.source_index

    @property
    def length(self) -> int:
        """Number of inclusive time points covered by the interval."""
        return self.end - self.start + 1

    @property
    def interval(self) -> Tuple[int, int]:
        """Raw inclusive ``[start, end]`` interval."""
        return self.start, self.end

    def endpoint_key(self) -> Tuple[int, int, int]:
        return self.start, self.end, self.source_index

    def is_compatible_before(
        self, later: "GroupCandidate", shared_endpoints: bool = False
    ) -> bool:
        """Return whether this interval can precede ``later``.

        With the default raw-inclusive semantics, a shared sampled endpoint is
        an overlap.  When ``shared_endpoints=True``, equal endpoints are a
        permitted boundary touch.
        """
        return intervals_compatible(self.end, later.start, shared_endpoints)


def intervals_compatible(
    left_end: int, right_start: int, shared_endpoints: bool = False
) -> bool:
    """Compatibility rule for two chronological raw inclusive intervals."""
    if shared_endpoints:
        return left_end <= right_start
    return left_end < right_start


@dataclass
class GroupSelection:
    """Result of :func:`select_group`.

    The selected candidates are kept in chronological order.  ``path_evidence``
    contains JSON-friendly copies of their raw intervals and paths.
    """

    selected: Tuple[GroupCandidate, ...]
    feasible: bool
    requested_count: int
    min_count: int
    max_count: int
    total_difference: Optional[float]
    maximum_cardinality: int
    endpoint_policy: str
    tie_break: str
    length_rule: Dict[str, Optional[int]]
    input_count: int
    eligible_count: int
    excluded_by_length: int
    excluded_invalid: int
    candidate_limit: Optional[int]
    truncated_count: int
    algorithm: str = "cardinality_constrained_interval_dp"
    path_evidence: Tuple[Dict[str, Any], ...] = field(default_factory=tuple)

    def __iter__(self):
        return iter(self.selected)

    def __len__(self) -> int:
        return len(self.selected)

    def __getitem__(self, item):
        return self.selected[item]

    @property
    def intervals(self) -> Tuple[Tuple[int, int], ...]:
        return tuple(candidate.interval for candidate in self.selected)

    @property
    def paths(self) -> Tuple[Any, ...]:
        return tuple(candidate.path for candidate in self.selected)

    @property
    def matches(self) -> Tuple[Any, ...]:
        """Original candidate payloads, such as ``SAMatch`` objects."""
        return tuple(
            candidate.payload
            for candidate in self.selected
            if candidate.payload is not None
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "feasible": self.feasible,
            "requested_count": self.requested_count,
            "min_count": self.min_count,
            "max_count": self.max_count,
            "selected_count": len(self.selected),
            "total_difference": self.total_difference,
            "maximum_cardinality": self.maximum_cardinality,
            "endpoint_policy": self.endpoint_policy,
            "tie_break": self.tie_break,
            "length_rule": dict(self.length_rule),
            "input_count": self.input_count,
            "eligible_count": self.eligible_count,
            "excluded_by_length": self.excluded_by_length,
            "excluded_invalid": self.excluded_invalid,
            "candidate_limit": self.candidate_limit,
            "truncated_count": self.truncated_count,
            "algorithm": self.algorithm,
            "intervals": [list(interval) for interval in self.intervals],
            "path_evidence": list(self.path_evidence),
        }


@dataclass
class _DPState:
    candidate: GroupCandidate
    cost: float
    tie_key: Tuple[Tuple[int, int, int], ...]
    parent: Optional["_DPState"]
    count: int


def _coerce_candidate(candidate: Any, source_index: int) -> GroupCandidate:
    if isinstance(candidate, GroupCandidate):
        if candidate.source_index == 0 and source_index != 0:
            candidate.source_index = source_index
        return candidate

    segment = getattr(candidate, "segment", None)
    if callable(segment):
        segment = segment()
    if segment is not None and hasattr(candidate, "value"):
        start, end = segment[0], segment[1]
        difference = getattr(candidate, "value")
        candidate_id = getattr(candidate, "idx", source_index)
        path = getattr(candidate, "path", None)
        return GroupCandidate(
            start=int(start),
            end=int(end),
            difference=float(difference),
            candidate_id=candidate_id,
            path=path,
            payload=candidate,
            source_index=source_index,
            metadata={"source": "match_object"},
        )

    if isinstance(candidate, Mapping):
        interval = candidate.get("interval") or candidate.get("segment")
        if interval is None:
            if "start" not in candidate or "end" not in candidate:
                raise GroupSelectionError(
                    f"Mapping candidate needs start/end or interval/segment: {candidate!r}"
                )
            start, end = candidate["start"], candidate["end"]
        else:
            start, end = interval[0], interval[1]
        difference = candidate.get("difference")
        if difference is None:
            difference = candidate.get("distance")
        if difference is None:
            difference = candidate.get("score", candidate.get("cost"))
        if difference is None:
            raise GroupSelectionError(
                f"Candidate has no difference/distance/score: {candidate!r}"
            )
        return GroupCandidate(
            start=start,
            end=end,
            difference=difference,
            candidate_id=candidate.get(
                "id", candidate.get("candidate_id", source_index)
            ),
            path=candidate.get("path"),
            payload=candidate,
            source_index=source_index,
            metadata=dict(candidate.get("metadata", {})),
        )

    if isinstance(candidate, (tuple, list)) and len(candidate) >= 3:
        start, end, difference = candidate[:3]
        path = candidate[3] if len(candidate) > 3 else None
        return GroupCandidate(
            start=start,
            end=end,
            difference=difference,
            candidate_id=source_index,
            path=path,
            payload=candidate,
            source_index=source_index,
        )

    raise GroupSelectionError(
        f"Unsupported candidate representation: {type(candidate)!r}"
    )


def _path_to_evidence(path: Any) -> List[List[int]]:
    if path is None:
        return []
    if hasattr(path, "tolist"):
        try:
            return [[int(row[0]), int(row[1])] for row in path.tolist()]
        except TypeError:
            pass
    try:
        return [[int(point[0]), int(point[1])] for point in path]
    except (TypeError, IndexError, ValueError) as exc:
        raise GroupSelectionError(
            f"Could not serialize path evidence: {path!r}"
        ) from exc


def _maximum_cardinality(
    ordered: Sequence[GroupCandidate], shared_endpoints: bool
) -> Tuple[int, Tuple[GroupCandidate, ...]]:
    """Earliest-finish greedy maximum number of compatible intervals."""
    chosen: List[GroupCandidate] = []
    last_end: Optional[int] = None
    for candidate in ordered:
        if last_end is None or intervals_compatible(
            last_end, candidate.start, shared_endpoints
        ):
            chosen.append(candidate)
            last_end = candidate.end
    return len(chosen), tuple(chosen)


def _state_better(
    candidate_state: _DPState, incumbent: Optional[_DPState], tie_tolerance: float
) -> bool:
    if incumbent is None:
        return True
    cost_delta = candidate_state.cost - incumbent.cost
    if cost_delta < -tie_tolerance:
        return True
    if cost_delta > tie_tolerance:
        return False
    return candidate_state.tie_key < incumbent.tie_key


def _build_evidence(selected: Sequence[GroupCandidate]) -> Tuple[Dict[str, Any], ...]:
    evidence: List[Dict[str, Any]] = []
    for rank, candidate in enumerate(selected, start=1):
        path_evidence = _path_to_evidence(candidate.path)
        item = {
            "rank": rank,
            "candidate_id": candidate.candidate_id,
            "source_index": candidate.source_index,
            "start": candidate.start,
            "end": candidate.end,
            "interval": [candidate.start, candidate.end],
            "length": candidate.length,
            "difference": candidate.difference,
            "path": path_evidence,
            "path_length": len(path_evidence),
            "metadata": dict(candidate.metadata),
        }
        evidence.append(item)
    return tuple(evidence)


def select_group(
    candidates: Iterable[Any],
    max_count: int = 2,
    *,
    min_count: Optional[int] = None,
    min_length: Optional[int] = 1,
    max_length: Optional[int] = None,
    shared_endpoints: bool = False,
    tie_break: str = TIE_BREAK_CANONICAL,
    tie_tolerance: float = 0.0,
    candidate_limit: Optional[int] = None,
) -> GroupSelection:
    """Select a deterministic whole group of mutually independent intervals.

    The two-stage rule is fixed:

    1. Apply length and finite-score rules, then test whether at least
       ``min_count`` compatible intervals exist within the ``max_count`` cap.
       Cardinality feasibility is computed by earliest-finish interval
       scheduling.
    2. If feasible, use a cardinality dynamic program over compatible prefixes
       to minimize the sum of candidate differences.  Equal totals are resolved
       by the canonical chronological interval signature.

    :param candidates: Candidate records.  Supported are :class:`GroupCandidate`,
        ``SAMatch``-like objects, mappings, and ``(start, end, difference)``
        tuples.
    :param max_count: Maximum group size and the number requested by the common
        two-fragment inspection case.  Defaults to ``2``.
    :param min_count: Minimum acceptable group size.  Defaults to ``max_count`,
        so the function delivers exactly ``max_count`` intervals when possible.
        Set it lower to allow the total-difference objective to choose a smaller
        feasible group.
    :param min_length: Minimum inclusive interval length in samples.  ``None``
        disables the lower bound.
    :param max_length: Maximum inclusive interval length in samples.  ``None``
        disables the upper bound.
    :param shared_endpoints: If ``False`` (default), intervals sharing a raw
        inclusive endpoint overlap.  If ``True``, equality ``left.end ==
        right.start`` is allowed as a boundary touch.
    :param tie_break: Tie rule identifier.  Currently only
        ``TIE_BREAK_CANONICAL`` is supported.
    :param tie_tolerance: Floating-point tolerance for treating total
        differences as tied.  Defaults to exact equality (``0.0``).
    :param candidate_limit: If set, only the first ``candidate_limit`` records
        in the supplied iterable are part of the candidate universe.  This is a
        fixed input-prefix truncation, not a score-based re-ranking.
    :return: :class:`GroupSelection` with raw intervals and path evidence.
    """
    if isinstance(max_count, bool) or not isinstance(max_count, int) or max_count < 1:
        raise GroupSelectionError("max_count must be a positive integer")
    if min_count is None:
        min_count = max_count
    if isinstance(min_count, bool) or not isinstance(min_count, int) or min_count < 1:
        raise GroupSelectionError("min_count must be a positive integer")
    if min_count > max_count:
        raise GroupSelectionError("min_count must not exceed max_count")
    if min_length is not None and (not isinstance(min_length, int) or min_length < 1):
        raise GroupSelectionError("min_length must be a positive integer or None")
    if max_length is not None and (not isinstance(max_length, int) or max_length < 1):
        raise GroupSelectionError("max_length must be a positive integer or None")
    if min_length is not None and max_length is not None and min_length > max_length:
        raise GroupSelectionError("min_length must not exceed max_length")
    endpoint_policy = (
        ENDPOINT_POLICY_SHARED_BOUNDARY
        if shared_endpoints
        else ENDPOINT_POLICY_DISJOINT_SAMPLES
    )
    if tie_break not in TIE_BREAKS:
        raise GroupSelectionError(f"Unsupported tie_break: {tie_break!r}")
    if tie_tolerance < 0 or not math.isfinite(tie_tolerance):
        raise GroupSelectionError("tie_tolerance must be a non-negative finite number")
    if candidate_limit is not None and (
        isinstance(candidate_limit, bool)
        or not isinstance(candidate_limit, int)
        or candidate_limit < 0
    ):
        raise GroupSelectionError(
            "candidate_limit must be a non-negative integer or None"
        )

    raw_candidates = list(candidates)
    input_count = len(raw_candidates)
    truncated_count = 0
    if candidate_limit is not None and input_count > candidate_limit:
        truncated_count = input_count - candidate_limit
        raw_candidates = raw_candidates[:candidate_limit]

    coerced = [
        _coerce_candidate(candidate, index)
        for index, candidate in enumerate(raw_candidates)
    ]

    eligible: List[GroupCandidate] = []
    excluded_by_length = 0
    excluded_invalid = 0
    for candidate in coerced:
        if (min_length is not None and candidate.length < min_length) or (
            max_length is not None and candidate.length > max_length
        ):
            excluded_by_length += 1
            continue
        if not math.isfinite(candidate.difference):
            excluded_invalid += 1
            continue
        eligible.append(candidate)

    ordered = sorted(
        eligible, key=lambda item: (item.end, item.start, item.source_index)
    )
    maximum_cardinality, _ = _maximum_cardinality(ordered, shared_endpoints)
    feasible = maximum_cardinality >= min_count

    length_rule = {"min_length": min_length, "max_length": max_length}

    if not feasible:
        return GroupSelection(
            selected=(),
            feasible=False,
            requested_count=max_count,
            min_count=min_count,
            max_count=max_count,
            total_difference=None,
            maximum_cardinality=maximum_cardinality,
            endpoint_policy=endpoint_policy,
            tie_break=tie_break,
            length_rule=length_rule,
            input_count=input_count,
            eligible_count=len(eligible),
            excluded_by_length=excluded_by_length,
            excluded_invalid=excluded_invalid,
            candidate_limit=candidate_limit,
            truncated_count=truncated_count,
            path_evidence=(),
        )

    candidate_count = len(ordered)
    ends = [candidate.end for candidate in ordered]
    states: List[List[Optional[_DPState]]] = [
        [None] * candidate_count for _ in range(max_count + 1)
    ]
    # prefix[k][i] is the best exact-k state using ordered indices [0, i).
    prefix: List[List[Optional[_DPState]]] = [
        [None] * (candidate_count + 1) for _ in range(max_count + 1)
    ]

    for i, candidate in enumerate(ordered):
        if shared_endpoints:
            coordinate_prefix = bisect_right(ends, candidate.start)
        else:
            coordinate_prefix = bisect_left(ends, candidate.start)
        predecessor_prefix = min(coordinate_prefix, i)

        state_one = _DPState(
            candidate=candidate,
            cost=candidate.difference,
            tie_key=(candidate.endpoint_key(),),
            parent=None,
            count=1,
        )
        states[1][i] = state_one
        prefix[1][i + 1] = (
            state_one
            if _state_better(state_one, prefix[1][i], tie_tolerance)
            else prefix[1][i]
        )

        for count in range(2, max_count + 1):
            parent = prefix[count - 1][predecessor_prefix]
            if parent is None:
                prefix[count][i + 1] = prefix[count][i]
                continue
            state = _DPState(
                candidate=candidate,
                cost=parent.cost + candidate.difference,
                tie_key=parent.tie_key + (candidate.endpoint_key(),),
                parent=parent,
                count=count,
            )
            states[count][i] = state
            prefix[count][i + 1] = (
                state
                if _state_better(state, prefix[count][i], tie_tolerance)
                else prefix[count][i]
            )

    best_state: Optional[_DPState] = None
    for count in range(min_count, max_count + 1):
        for state in states[count]:
            if state is not None and _state_better(state, best_state, tie_tolerance):
                best_state = state

    if best_state is None:
        # The cardinality greedy and DP use the same compatibility rule, so this
        # is defensive rather than an expected user-visible branch.
        return GroupSelection(
            selected=(),
            feasible=False,
            requested_count=max_count,
            min_count=min_count,
            max_count=max_count,
            total_difference=None,
            maximum_cardinality=maximum_cardinality,
            endpoint_policy=endpoint_policy,
            tie_break=tie_break,
            length_rule=length_rule,
            input_count=input_count,
            eligible_count=len(eligible),
            excluded_by_length=excluded_by_length,
            excluded_invalid=excluded_invalid,
            candidate_limit=candidate_limit,
            truncated_count=truncated_count,
            path_evidence=(),
        )

    chain: List[_DPState] = []
    current: Optional[_DPState] = best_state
    while current is not None:
        chain.append(current)
        current = current.parent
    chain.reverse()
    selected = tuple(state.candidate for state in chain)

    return GroupSelection(
        selected=selected,
        feasible=True,
        requested_count=max_count,
        min_count=min_count,
        max_count=max_count,
        total_difference=best_state.cost,
        maximum_cardinality=maximum_cardinality,
        endpoint_policy=endpoint_policy,
        tie_break=tie_break,
        length_rule=length_rule,
        input_count=input_count,
        eligible_count=len(eligible),
        excluded_by_length=excluded_by_length,
        excluded_invalid=excluded_invalid,
        candidate_limit=candidate_limit,
        truncated_count=truncated_count,
        path_evidence=_build_evidence(selected),
    )


def select_group_or_raise(candidates: Iterable[Any], **kwargs: Any) -> GroupSelection:
    """Call :func:`select_group` and raise :class:`GroupSelectionError` if infeasible."""
    selection = select_group(candidates, **kwargs)
    if not selection.feasible:
        raise GroupSelectionError(
            f"No group of {selection.min_count} to {selection.max_count} "
            f"compatible intervals; maximum cardinality is "
            f"{selection.maximum_cardinality}"
        )
    return selection
