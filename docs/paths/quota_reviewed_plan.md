# Quota-Reviewed Plans

The standard path optimizers rank contraction orders mainly by estimated FLOPs.
That is usually the right throughput objective, but a FLOP-minimal path can
still materialize one tensor that is too large for an approved local work
quota. The quota planning layer in opt_einsum.quota adds a strict byte budget
and an explicit review state.

## Byte quotas

The built-in memory_limit argument to contract_path and contract counts
elements and remains backend- and dtype-independent. Use WorkQuota when the
release policy is expressed in bytes, for example a 12 MiB per-allocation
limit for float64 data:

~~~python
import numpy as np

from opt_einsum.quota import MiB, WorkQuota

quota = WorkQuota(limit_bytes=12 * MiB, itemsize=np.dtype(np.float64).itemsize)
~~~

WorkQuota.max_elements is the largest whole number of elements that fits.
The planner evaluates every contraction result in a candidate path, including
the final output, and requires each result's byte size to be at most
limit_bytes.

## Planning a batch

plan_quota_contract accepts an einsum equation and logical shapes, the same
shape description used by contract_path with shapes=True:

~~~python
import opt_einsum as oe
from opt_einsum.quota import plan_quota_contract

equation = "ab,bc,cd,de->ae"
shapes = ((12, 700), (700, 19), (19, 900), (900, 50))
decision = plan_quota_contract(equation, shapes, quota)

if decision.status == "pending_review":
    # Route this batch item to independent manual review. Do not execute a
    # path whose individual allocation exceeds the approved quota.
    raise RuntimeError(decision.reason)

result = oe.contract(equation, *arrays, optimize=decision.selected.path)
~~~

A successful QuotaDecision contains:

- selected: the lowest-FLOP compliant candidate. Pairwise binary plans are
  preferred when one fits because they map directly to the normal two-operand
  BLAS/einsum execution path. A multi-term fallback is used only when no
  pairwise plan satisfies the quota.
- candidates: every evaluated plan with its FLOPs, peak element count, peak
  byte count, per-step footprints, source, and compliance flag.
- frontier: the feasible memory/FLOP Pareto frontier.
- reason: the explanation when no candidate is compliant.

For expressions with at most six terms, every pairwise binary contraction
order is enumerated. Greedy, dynamic-programming, branch, size-minimizing,
memory-limited, and direct multi-term plans are also included so larger
expressions and fallback orders remain available.

QuotaPlanCache and plan_quota_batch keep identical logical shape signatures
from repeated search work. Layout stride changes do not change the logical
path key; the runtime validation below checks C, Fortran, and
transposed/strided materializations separately.

## Review semantics

Batch items are independent. A batch runner should preserve one result or
review record per input expression:

- selected: a quota-compliant path was found and the output should be checked
  against an independent reference before publication.
- pending_review: no evaluated path satisfies the quota. The item is marked
  for review without replacing it with a zero result or silently executing an
  over-quota contraction.

Numerical equivalence is path-independent, but layout and backend behavior
should still be checked. The repository replay compares each selected result
with NumPy's optimized einsum reference across three layouts.

## Reproducible 12-by-3 validation

scripts/quota_plan_validation.py defines 12 fixed shape groups and runs each
under C-order, Fortran-order, and transposed/strided layouts. It checks
correctness, logical and observed allocation limits, a negative no-quota
control, and median execution time against a separate quota-feasible reference
plan.

~~~bash
OPENBLAS_NUM_THREADS=1 PYTHONPATH=. \
    .venv/bin/python scripts/quota_plan_validation.py \
    --repeats 21 --warmup 5 \
    --output "$TMPDIR/opt_einsum_quota_validation.json"
~~~

On the offline Apple Silicon, Python 3.12, NumPy 2.5 environment used for this
change, the replay completed with all checks passing:

- 12 shape groups and 36 shape/layout observations;
- all numerical references matched with maximum absolute difference about
  1.2e-10 for the fixed random float64 inputs;
- maximum logical and operation-observed allocation was 12.000 MiB;
- overall median selected/reference time ratio was 0.994, with the worst
  layout ratio 1.118, below the required 1.4;
- the one-byte negative control was reported as pending_review.

Timing numbers are machine- and load-dependent; the script enforces the
threshold for the current run and writes the full per-case report as JSON.
tracemalloc peak can include simultaneous live arrays and tracing overhead,
so the per-allocation contract is asserted from path footprints and the
NumPy operation allocation recorder rather than treating the cumulative trace
peak as a single intermediate size.

## See also

- [Optimal path](optimal_path.md)
- [Custom path optimizers](custom_paths.md)
- [Reusing paths](../getting_started/reusing_paths.md)
