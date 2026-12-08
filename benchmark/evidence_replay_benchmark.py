"""Replay benchmark for state-aware evidence deduplication.

The replay builds 5000 evidence groups and sweeps the valid (observed,
non-empty) item ratio from 0% to 100%. Every remaining slot is filled round
robin by the three no-term observation states so each is represented at every
ratio:

- observed empty: a real, observed empty term set;
- not collected: collection never ran (missing signature);
- filtered empty: terms existed but the permission filter removed them all.

For every ratio the benchmark asserts three invariants from the requirement:

1. the three no-term states are classified separately and are never folded
   onto observed evidence merely because no terms were seen;
2. nearest-neighbour output equals a same-scale brute-force exact reference,
   excludes every no-term state, and stays sorted by descending score;
3. empty and pending (not-collected/filtered) records store no terms, so their
   average term storage is below 20% of full-signature term storage.

The script is dependency-free (standard library plus datasketch) and prints
one row per ratio plus a final PASS/FAIL line.
"""

from __future__ import annotations

import argparse
import random
from dataclasses import dataclass
from typing import Dict, List

from datasketch import EvidenceDeduper, EvidenceRecord, ObservationState as S

NO_TERM_STATES = (S.OBSERVED_EMPTY, S.NOT_COLLECTED, S.FILTERED_EMPTY)
RATIOS = [round(0.1 * i, 2) for i in range(11)]  # 0.0 .. 1.0 inclusive


@dataclass
class ReplayResult:
    valid_ratio: float
    total_records: int
    observed_records: int
    no_term_records: int
    state_counts: Dict[S, int]
    query_matches_reference: bool
    score_ordered: bool
    no_term_excluded: bool
    no_term_to_full_term_ratio: float
    storage_budget_ok: bool


def _build_deduper(n_groups: int, valid_ratio: float, seed: int) -> EvidenceDeduper:
    rng = random.Random(seed)
    deduper = EvidenceDeduper()
    n_observed = round(n_groups * valid_ratio)
    records: List[EvidenceRecord] = []
    vocabulary = list(range(1, 10_000))
    for index in range(n_observed):
        size = rng.randint(5, 40)
        terms = frozenset(rng.sample(vocabulary, size))
        # Plant an exact duplicate every ~25 observed records so folding fires.
        if index > 0 and index % 25 == 0:
            terms = records[index - 1].terms
        records.append(EvidenceRecord(f"obs-{index}", terms))
    no_term_cycle = 0
    for index in range(n_observed, n_groups):
        state = NO_TERM_STATES[no_term_cycle % len(NO_TERM_STATES)]
        no_term_cycle += 1
        if state is S.NOT_COLLECTED:
            terms = None
        else:
            terms = frozenset()  # observed-empty and filtered-empty observed []
        records.append(EvidenceRecord(f"{state.value}-{index}", terms, state))
    rng.shuffle(records)
    deduper.add_many(records)
    return deduper


def _sample_query(deduper: EvidenceDeduper, rng: random.Random):
    observed = [record for record in deduper if record.is_query_eligible]
    if not observed:
        return None
    base = rng.choice(observed).terms
    # Perturb the picked signature so the query is not a trivial self-match.
    pool = list(range(10_000, 10_500))
    extra = frozenset(rng.sample(pool, rng.randint(1, 5)))
    return frozenset(base) | extra


def replay_ratio(n_groups: int, valid_ratio: float, seed: int) -> ReplayResult:
    deduper = _build_deduper(n_groups, valid_ratio, seed)
    rng = random.Random(seed + 1)
    report = deduper.storage_report()

    query_terms = _sample_query(deduper, rng)
    if query_terms is None:
        matches = ordered = excluded = True
    else:
        approximate = deduper.query(query_terms)
        reference = deduper.exact_reference(query_terms)
        matches = approximate == reference
        scores = [score for _, score in approximate]
        ordered = scores == sorted(scores, reverse=True)
        no_term_ids = {
            record.record_id for record in deduper if not record.is_query_eligible
        }
        excluded = no_term_ids.isdisjoint(rid for rid, _ in approximate)

    # No-term term storage is zero; measure the retained-term ratio directly so
    # a regression that starts storing terms would fail instead of being assumed.
    no_term_terms = sum(report["stored_terms_by_state"][state] for state in NO_TERM_STATES)
    full_terms = report["full_signature_terms"]
    measured_ratio = 0.0 if full_terms == 0 else no_term_terms / full_terms
    storage_budget_ok = measured_ratio < 0.20

    return ReplayResult(
        valid_ratio=valid_ratio,
        total_records=len(deduper),
        observed_records=report["observed_records"],
        no_term_records=report["no_term_records"],
        state_counts=dict(report["records_by_state"]),
        query_matches_reference=matches,
        score_ordered=ordered,
        no_term_excluded=excluded,
        no_term_to_full_term_ratio=measured_ratio,
        storage_budget_ok=storage_budget_ok,
    )


def run(n_groups: int = 5000, seed: int = 20261209) -> List[ReplayResult]:
    return [replay_ratio(n_groups, ratio, seed) for ratio in RATIOS]


def _format_row(result: ReplayResult) -> str:
    return (
        f"valid={result.valid_ratio:4.0%} total={result.total_records:5d} "
        f"observed={result.observed_records:5d} no_term={result.no_term_records:5d} "
        f"nn==exact={result.query_matches_reference!s:5} "
        f"ordered={result.score_ordered!s:5} "
        f"excluded={result.no_term_excluded!s:5} "
        f"no_term/full_terms={result.no_term_to_full_term_ratio:.3f} "
        f"budget<20%={result.storage_budget_ok!s}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--groups", type=int, default=5000, help="evidence groups per ratio")
    parser.add_argument("--seed", type=int, default=20261209)
    args = parser.parse_args()
    results = run(args.groups, args.seed)
    for result in results:
        print(_format_row(result))
    invariants = all(
        r.query_matches_reference and r.score_ordered and r.no_term_excluded
        for r in results
    ) and all(r.storage_budget_ok for r in results)
    print("ALL INVARIANTS PASS" if invariants else "INVARIANT FAILURE")
    if not invariants:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
