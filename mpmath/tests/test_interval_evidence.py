import itertools
import math
import random
import tracemalloc

import pytest

from mpmath.interval_evidence import (
    MAX_VARIABLES_PER_RECORD,
    RiskRecord,
    Status,
    VerificationDecision,
    verify_risk_batch,
    verify_risk_blocks,
    verify_risk_interval,
)


def test_shared_source_cancels_but_independent_sources_do_not():
    ledger_sources = {"shared": (0.9, 1.1), "independent": (0.9, 1.1)}
    from mpmath.interval_evidence import CorrelationLedger

    ledger = CorrelationLedger(ledger_sources)
    shared = ledger.source_interval("shared")
    independent = ledger.source_interval("independent")

    cancelled = ledger.certify(shared - shared, 0.15, "shared-cancellation")
    assert cancelled.status is Status.SIGNED
    assert cancelled.lower == cancelled.upper == 0.0
    assert cancelled.source_ids == ()

    separate = ledger.certify(shared - independent, 0.15, "independent-difference")
    assert separate.status is Status.REVIEW
    assert separate.lower < -0.19
    assert separate.upper > 0.19
    assert separate.upper >= separate.proof_limit_lower

    nested = ledger.certify((shared + shared) - shared, 1.2, "nested-dependency")
    assert nested.status is Status.SIGNED
    assert nested.lower < 0.9
    assert nested.upper > 1.1
    assert nested.upper < nested.proof_limit_lower


def test_auto_sign_requires_strict_upper_proof():
    below = verify_risk_interval(
        RiskRecord("clear-below", 0.95, [("observation", 1.0)], {"observation": (0.1, 0.94)})
    )
    assert below.status is Status.SIGNED
    assert below.upper < below.proof_limit_lower < below.limit

    boundary = verify_risk_interval(
        RiskRecord("at-limit", "0.95", [("observation", 1.0)], {"observation": ("0.95", "0.95")})
    )
    assert boundary.status is Status.REVIEW
    assert "interval_does_not_prove_limit_side" in boundary.reasons

    above = verify_risk_interval(
        RiskRecord("clear-above", 0.5, [("observation", 1.0)], {"observation": (0.6, 0.8)})
    )
    assert above.status is Status.REJECTED
    assert above.lower > above.proof_limit_upper > above.limit


def test_unresolved_evidence_remains_pending():
    unknown = verify_risk_interval(
        RiskRecord("unknown", 1.0, [("missing-source", 1.0)], {})
    )
    assert unknown.status is Status.REVIEW
    assert unknown.reasons == ("unknown_source:missing-source",)

    too_many = RiskRecord(
        "too-many",
        1.0,
        [(f"variable-{index}", 1.0) for index in range(MAX_VARIABLES_PER_RECORD + 1)],
        {},
    )
    decision = verify_risk_interval(too_many)
    assert decision.status is Status.REVIEW
    assert decision.variable_count == MAX_VARIABLES_PER_RECORD + 1
    assert decision.reasons[0].startswith("invalid_evidence:too_many_variables:")

    at_limit = RiskRecord(
        "boundary-count",
        100.0,
        [(f"variable-{index}", 1.0) for index in range(MAX_VARIABLES_PER_RECORD)],
        {f"variable-{index}": (0.0, 0.01) for index in range(MAX_VARIABLES_PER_RECORD)},
    )
    assert verify_risk_interval(at_limit).status is Status.SIGNED


def test_block_packing_and_explicit_blocks_are_invariant():
    rng = random.Random(110)
    records = []
    for index in range(96):
        kind = index % 4
        if kind == 0:
            terms = [("shared", 1.0), ("shared", -1.0)]
            sources = {"shared": (rng.uniform(0.8, 1.2), rng.uniform(1.21, 1.5))}
            limit = 0.1
        elif kind == 1:
            terms = [(f"source-{j}", rng.choice((-1.0, 1.0))) for j in range(rng.randint(1, 8))]
            sources = {
                source_id: (rng.uniform(-0.2, 0.2), rng.uniform(0.21, 0.8))
                for source_id, _ in terms
            }
            limit = rng.uniform(0.2, 2.0)
        elif kind == 2:
            terms = [("x", 1.0), ("y", -1.0)]
            sources = {"x": (0.9, 1.1), "y": (0.9, 1.1)}
            limit = 0.15
        else:
            terms = [("risk", rng.uniform(0.5, 2.0))]
            sources = {"risk": (rng.uniform(0.1, 0.8), rng.uniform(0.81, 1.4))}
            limit = rng.uniform(1.0, 3.0)
        records.append(RiskRecord(f"record-{index:03d}", limit, terms, sources))

    fingerprints = {
        block_size: verify_risk_batch(records, block_size=block_size).fingerprint()
        for block_size in (1, 2, 3, 7, 64, 96, 128)
    }
    assert len(set(fingerprints.values())) == 1

    chunks = [records[0:3], records[3:13], records[13:70], records[70:]]
    explicit = verify_risk_blocks(chunks)
    assert explicit.fingerprint() == fingerprints[64]
    assert [decision.item_id for decision in explicit.decisions] == [
        record.item_id for record in records
    ]


@pytest.mark.parametrize("trial", range(30))
def test_certified_bounds_enclose_all_source_corners(trial):
    rng = random.Random(7000 + trial)
    source_ids = [f"source-{index}" for index in range(rng.randint(1, 5))]
    sources = {}
    coefficients = {}
    for source_id in source_ids:
        lower = rng.uniform(-2.0, 1.0)
        upper = lower + rng.uniform(1e-3, 2.0)
        sources[source_id] = (lower, upper)
        coefficients[source_id] = rng.choice((-1.0, 1.0, rng.uniform(-2.0, 2.0)))
    constant = rng.uniform(-1.0, 1.0)

    decision = verify_risk_interval(
        RiskRecord(
            f"corner-{trial}",
            10_000.0,
            list(coefficients.items()),
            sources,
            constant,
        )
    )

    endpoints = [sources[source_id] for source_id in source_ids]
    for corner in itertools.product(*endpoints):
        value = constant + math.fsum(
            coefficient * endpoint
            for coefficient, endpoint in zip(coefficients.values(), corner, strict=True)
        )
        assert decision.lower <= value <= decision.upper


def test_fixed_4096_records_with_48_variables_meet_resource_budget():
    rng = random.Random(20261209)
    records = []
    for record_index in range(4096):
        source_ids = [f"v{variable_index}" for variable_index in range(MAX_VARIABLES_PER_RECORD)]
        sources = {
            source_id: (
                0.1 + 0.001 * ((record_index + variable_index) % 5),
                0.2 + 0.001 * ((record_index + 2 * variable_index) % 7),
            )
            for variable_index, source_id in enumerate(source_ids)
        }
        terms = [
            (source_id, 1.0 if (record_index + variable_index) % 3 else -1.0)
            for variable_index, source_id in enumerate(source_ids)
        ]
        records.append(RiskRecord(f"interval-{record_index:04d}", 10.0, terms, sources))

    tracemalloc.start(25)
    report = verify_risk_batch(records, block_size=128)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert len(report.decisions) == 4096
    assert sum(report.counts.values()) == 4096
    assert peak_bytes < 6 * 1024 * 1024
    assert verify_risk_batch(records, block_size=1).fingerprint() == report.fingerprint()


def test_interval_context_exposes_correlation_api():
    from mpmath import iv

    ledger = iv.correlation_ledger({"observation": (0.9, 1.1)})
    assert isinstance(ledger, iv.CorrelationLedger)
    interval = ledger.source_interval("observation")
    decision = iv.verify_risk_interval(interval - interval, 0.15, "iv-bridge")
    assert decision.status is Status.SIGNED

    report = iv.verify_risk_batch(
        [RiskRecord("iv-record", 0.95, [("observation", 1.0)], {"observation": (0.1, 0.9)})],
        block_size=1,
    )
    assert report.by_id("iv-record").status is Status.SIGNED
    assert isinstance(iv.RiskRecord, type)
    assert iv.VerificationDecision is VerificationDecision
