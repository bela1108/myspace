"""Quota-aware contraction planning for local contraction budgets.

The standard path optimizers primarily rank paths by estimated FLOPs.  A
FLOP-optimal path can still materialize one tensor whose byte size exceeds an
approved local work quota.  This module evaluates candidate plans against a
strict byte quota, keeps the memory/performance Pareto frontier, and returns
a deterministic compliant choice or an explicit pending_review decision.

The planner is backend-independent: it reasons about logical shapes and an
element size.  Runtime scripts should additionally measure the selected
backend's allocations and compare the result with an independent reference.
"""

from __future__ import annotations

import itertools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from opt_einsum.helpers import compute_size_by_dict, find_contraction, flop_count
from opt_einsum.parser import parse_einsum_input
from opt_einsum.paths import BranchBound, get_path_fn, ssa_to_linear

__all__ = [
    "DEFAULT_QUOTA_BYTES",
    "MiB",
    "ContractSpec",
    "WorkQuota",
    "ContractionFootprint",
    "QuotaPathCandidate",
    "QuotaDecision",
    "QuotaBatchItem",
    "QuotaPlanCache",
    "parse_contract_spec",
    "plan_contraction_spec",
    "plan_quota_contract",
    "plan_quota_batch",
    "pareto_frontier",
]

MiB = 1024 * 1024
DEFAULT_QUOTA_BYTES = 12 * MiB

QuotaStatus = Literal["selected", "pending_review"]


@dataclass(frozen=True)
class WorkQuota:
    """An approved allocation budget measured in bytes.

    Parameters
    ----------
    limit_bytes:
        Maximum size of one contraction result allocation in bytes.
    itemsize:
        Number of bytes per scalar element.  The offline validation uses
        float64 arrays and therefore itemsize=8.
    """

    limit_bytes: int = DEFAULT_QUOTA_BYTES
    itemsize: int = 8

    def __post_init__(self) -> None:
        if isinstance(self.limit_bytes, bool) or not isinstance(self.limit_bytes, int):
            raise TypeError("limit_bytes must be an integer number of bytes")
        if isinstance(self.itemsize, bool) or not isinstance(self.itemsize, int):
            raise TypeError("itemsize must be an integer number of bytes")
        if self.limit_bytes <= 0:
            raise ValueError("limit_bytes must be positive")
        if self.itemsize <= 0:
            raise ValueError("itemsize must be positive")

    @property
    def max_elements(self) -> int:
        """Largest whole number of elements that fits in the quota."""
        return self.limit_bytes // self.itemsize

    def bytes_for_elements(self, elements: int) -> int:
        return elements * self.itemsize

    def allows_elements(self, elements: int) -> bool:
        return self.bytes_for_elements(elements) <= self.limit_bytes


@dataclass(frozen=True)
class ContractSpec:
    """Parsed contraction expression and its fixed dimension sizes."""

    equation: str
    input_subscripts: tuple[str, ...]
    output_subscript: str
    shapes: tuple[tuple[int, ...], ...]
    input_sets: tuple[frozenset[str], ...]
    output_set: frozenset[str]
    size_dict: dict[str, int]


@dataclass(frozen=True)
class ContractionFootprint:
    """Logical cost and allocation size of one path step."""

    step: int
    result_indices: tuple[str, ...]
    removed_indices: tuple[str, ...]
    elements: int
    allocated_bytes: int
    flops: int
    num_terms: int


@dataclass(frozen=True)
class QuotaPathCandidate:
    """A fully evaluated contraction path."""

    path: tuple[tuple[int, ...], ...]
    source: str
    flops: int
    max_elements: int
    max_bytes: int
    peak_step: int
    footprints: tuple[ContractionFootprint, ...]
    compliant: bool


@dataclass(frozen=True)
class QuotaDecision:
    """Result of quota-aware planning for one expression."""

    status: QuotaStatus
    quota: WorkQuota
    selected: QuotaPathCandidate | None
    candidates: tuple[QuotaPathCandidate, ...]
    frontier: tuple[QuotaPathCandidate, ...]
    equation: str = ""
    input_subscripts: tuple[str, ...] = ()
    output_subscript: str = ""
    size_dict: Mapping[str, int] = field(default_factory=dict)
    cache_hit: bool = False
    reason: str | None = None


@dataclass(frozen=True)
class QuotaBatchItem:
    """One independently reviewed batch expression."""

    name: str
    equation: str
    shapes: tuple[tuple[int, ...], ...]
    quota: WorkQuota | None = None


def parse_contract_spec(equation: str, shapes: Sequence[tuple[int, ...]]) -> ContractSpec:
    """Parse an einsum equation supplied with logical shapes.

    The dimension dictionary uses the same broadcasting rule as
    the contract_path function in opt_einsum.contract.
    """
    normalized_shapes = tuple(tuple(int(dimension) for dimension in shape) for shape in shapes)
    input_text, output_subscript, _ = parse_einsum_input((equation, *normalized_shapes), shapes=True)
    input_subscripts = tuple(input_text.split(","))

    if len(input_subscripts) != len(normalized_shapes):
        raise ValueError(f"Equation has {len(input_subscripts)} input terms but {len(normalized_shapes)} shapes")

    size_dict: dict[str, int] = {}
    for term, shape in zip(input_subscripts, normalized_shapes):
        if len(term) != len(shape):
            raise ValueError(f"Subscript '{term}' has {len(term)} labels but shape {shape} has {len(shape)} axes")
        for symbol, dimension in zip(term, shape):
            previous = size_dict.get(symbol)
            if previous is None:
                size_dict[symbol] = dimension
            elif previous == 1:
                size_dict[symbol] = dimension
            elif dimension not in (1, previous):
                raise ValueError(f"Size of label '{symbol}' conflicts: {previous} and {dimension}")

    input_sets = tuple(frozenset(term) for term in input_subscripts)
    return ContractSpec(
        equation=equation,
        input_subscripts=input_subscripts,
        output_subscript=output_subscript,
        shapes=normalized_shapes,
        input_sets=input_sets,
        output_set=frozenset(output_subscript),
        size_dict=size_dict,
    )


def _evaluate_candidate(
    spec: ContractSpec,
    path: Sequence[Sequence[int]],
    quota: WorkQuota,
    source: str,
) -> QuotaPathCandidate:
    normalized_path = tuple(tuple(int(position) for position in contraction) for contraction in path)
    current_sets = list(spec.input_sets)
    footprints: list[ContractionFootprint] = []
    total_flops = 0
    max_elements = 0
    max_bytes = 0
    peak_step = -1

    for step, contraction in enumerate(normalized_path):
        positions = tuple(sorted(contraction, reverse=True))
        result_set, current_sets, removed, contracted = find_contraction(positions, current_sets, spec.output_set)
        elements = compute_size_by_dict(result_set, spec.size_dict)
        flops = flop_count(contracted, bool(removed), len(positions), spec.size_dict)
        allocated_bytes = quota.bytes_for_elements(elements)
        total_flops += flops

        if elements > max_elements:
            max_elements = elements
        if allocated_bytes > max_bytes:
            max_bytes = allocated_bytes
            peak_step = step

        footprints.append(
            ContractionFootprint(
                step=step,
                result_indices=tuple(sorted(result_set)),
                removed_indices=tuple(sorted(removed)),
                elements=elements,
                allocated_bytes=allocated_bytes,
                flops=flops,
                num_terms=len(positions),
            )
        )

    return QuotaPathCandidate(
        path=normalized_path,
        source=source,
        flops=total_flops,
        max_elements=max_elements,
        max_bytes=max_bytes,
        peak_step=peak_step,
        footprints=tuple(footprints),
        compliant=max_bytes <= quota.limit_bytes,
    )


def _enumerated_pair_paths(num_inputs: int) -> list[tuple[tuple[int, ...], ...]]:
    ssa_paths: list[tuple[tuple[int, ...], ...]] = []

    def visit(
        path: tuple[tuple[int, ...], ...],
        remaining: frozenset[int] | set[int],
        next_id: int,
    ) -> None:
        if len(remaining) == 1:
            ssa_paths.append(path)
            return
        for left, right in itertools.combinations(sorted(remaining), 2):
            visit(
                path + ((left, right),),
                (remaining - {left, right}) | {next_id},
                next_id + 1,
            )

    visit((), set(range(num_inputs)), num_inputs)
    return [tuple(tuple(step) for step in ssa_to_linear(list(ssa_path))) for ssa_path in ssa_paths]


def _heuristic_path_specs(spec: ContractSpec, quota: WorkQuota) -> list[tuple[str, tuple[tuple[int, ...], ...]]]:
    inputs = list(spec.input_sets)
    output = spec.output_set
    size_dict = dict(spec.size_dict)
    num_inputs = len(inputs)
    specs: list[tuple[str, tuple[tuple[int, ...], ...]]] = []

    def add(source: str, optimizer: object, memory_limit: int | None = None) -> None:
        path = optimizer(inputs, output, size_dict, memory_limit)  # type: ignore[operator]
        specs.append(
            (
                source,
                tuple(tuple(int(position) for position in contraction) for contraction in path),
            )
        )

    add("greedy", get_path_fn("greedy"))
    add("dp", get_path_fn("dp"))
    add("branch-1", get_path_fn("branch-1"))
    add("branch-2", get_path_fn("branch-2"))
    if num_inputs <= 8:
        add("branch-all", get_path_fn("branch-all"))
    if num_inputs <= 6:
        add("optimal", get_path_fn("optimal"))

    element_limit = quota.max_elements
    add("greedy-element-quota", get_path_fn("greedy"), element_limit)
    add("optimal-element-quota", get_path_fn("optimal"), element_limit)
    add("branch-size-element-quota", BranchBound(nbranch=None, minimize="size"), element_limit)
    specs.append(("direct-all-terms", (tuple(range(num_inputs)),)))
    return specs


def pareto_frontier(
    candidates: Sequence[QuotaPathCandidate],
) -> tuple[QuotaPathCandidate, ...]:
    """Return candidates not dominated in both FLOPs and peak bytes."""
    frontier: list[QuotaPathCandidate] = []
    for candidate in candidates:
        dominated = False
        for other in candidates:
            if other is candidate:
                continue
            if (
                other.flops <= candidate.flops
                and other.max_bytes <= candidate.max_bytes
                and (other.flops < candidate.flops or other.max_bytes < candidate.max_bytes)
            ):
                dominated = True
                break
        if not dominated:
            frontier.append(candidate)
    return tuple(sorted(frontier, key=lambda item: (item.flops, item.max_bytes, item.path)))


def plan_contraction_spec(
    spec: ContractSpec,
    quota: WorkQuota | None = None,
    *,
    exhaustive_max_inputs: int = 6,
    include_heuristics: bool = True,
) -> QuotaDecision:
    """Find the lowest-FLOP candidate that satisfies the byte quota.

    For expressions with at most exhaustive_max_inputs terms, every
    pairwise binary contraction order is enumerated.  Heuristic and
    memory-limited plans are also included for larger expressions and for
    multi-term fallback contractions.
    """
    active_quota = quota if quota is not None else WorkQuota()
    path_specs: list[tuple[str, tuple[tuple[int, ...], ...]]] = []

    if len(spec.input_sets) <= exhaustive_max_inputs:
        for path in _enumerated_pair_paths(len(spec.input_sets)):
            path_specs.append(("enumerated-pair", path))

    if include_heuristics:
        path_specs.extend(_heuristic_path_specs(spec, active_quota))

    unique_specs: dict[tuple[tuple[int, ...], ...], str] = {}
    for source, path in path_specs:
        if path not in unique_specs:
            unique_specs[path] = source

    candidates = tuple(
        sorted(
            (_evaluate_candidate(spec, path, active_quota, source) for path, source in unique_specs.items()),
            key=lambda candidate: (candidate.flops, candidate.max_bytes, candidate.path),
        )
    )
    compliant = tuple(candidate for candidate in candidates if candidate.compliant)

    common_fields: dict[str, Any] = {
        "quota": active_quota,
        "candidates": candidates,
        "equation": spec.equation,
        "input_subscripts": spec.input_subscripts,
        "output_subscript": spec.output_subscript,
        "size_dict": spec.size_dict,
    }

    if not compliant:
        return QuotaDecision(
            status="pending_review",
            selected=None,
            frontier=(),
            reason=(
                "No evaluated contraction plan keeps every result allocation at or below "
                f"{active_quota.limit_bytes} bytes "
                f"({active_quota.max_elements} {active_quota.itemsize}-byte elements)."
            ),
            **common_fields,
        )

    # Pairwise plans map directly to the normal two-operand BLAS/einsum
    # execution path and make each allocated intermediate explicit.  A
    # multi-term fallback remains available if no pairwise plan can fit.
    pairwise_compliant = tuple(
        candidate for candidate in compliant if all(len(contraction) == 2 for contraction in candidate.path)
    )
    selection_pool = pairwise_compliant or compliant
    selected = min(
        selection_pool,
        key=lambda candidate: (candidate.flops, candidate.max_bytes, candidate.path),
    )
    return QuotaDecision(
        status="selected",
        selected=selected,
        frontier=pareto_frontier(compliant),
        **common_fields,
    )


def plan_quota_contract(
    equation: str,
    shapes: Sequence[tuple[int, ...]],
    quota: WorkQuota | None = None,
    *,
    exhaustive_max_inputs: int = 6,
    include_heuristics: bool = True,
) -> QuotaDecision:
    """Parse equation with shapes and plan a quota-compliant path."""
    spec = parse_contract_spec(equation, shapes)
    return plan_contraction_spec(
        spec,
        quota,
        exhaustive_max_inputs=exhaustive_max_inputs,
        include_heuristics=include_heuristics,
    )


class QuotaPlanCache:
    """Cache shape-keyed planning decisions for repeated same-shape batches."""

    def __init__(self, max_entries: int = 128) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be positive")
        self.max_entries = max_entries
        self._entries: dict[tuple[object, ...], QuotaDecision] = {}

    def plan(
        self,
        equation: str,
        shapes: Sequence[tuple[int, ...]],
        quota: WorkQuota | None = None,
        *,
        exhaustive_max_inputs: int = 6,
        include_heuristics: bool = True,
    ) -> QuotaDecision:
        spec = parse_contract_spec(equation, shapes)
        active_quota = quota if quota is not None else WorkQuota()
        key = (
            spec.input_subscripts,
            spec.output_subscript,
            spec.shapes,
            tuple(sorted(spec.size_dict.items())),
            active_quota.limit_bytes,
            active_quota.itemsize,
            exhaustive_max_inputs,
            include_heuristics,
        )
        cached = self._entries.get(key)
        if cached is not None:
            return replace(cached, cache_hit=True)

        decision = plan_contraction_spec(
            spec,
            active_quota,
            exhaustive_max_inputs=exhaustive_max_inputs,
            include_heuristics=include_heuristics,
        )
        if len(self._entries) >= self.max_entries:
            self._entries.pop(next(iter(self._entries)))
        self._entries[key] = decision
        return replace(decision, cache_hit=False)

    def __len__(self) -> int:
        return len(self._entries)


def plan_quota_batch(
    items: Sequence[QuotaBatchItem],
    cache: QuotaPlanCache | None = None,
    *,
    exhaustive_max_inputs: int = 6,
    include_heuristics: bool = True,
) -> list[QuotaDecision]:
    """Plan a batch while sharing decisions for identical logical shapes."""
    active_cache = cache if cache is not None else QuotaPlanCache()
    return [
        active_cache.plan(
            item.equation,
            item.shapes,
            item.quota,
            exhaustive_max_inputs=exhaustive_max_inputs,
            include_heuristics=include_heuristics,
        )
        for item in items
    ]
