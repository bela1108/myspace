from fractions import Fraction

from hypothesis import given, settings, strategies as st

from archive_audit import audit_material
from archive_audit.counts import count_verdict, normalize_material


def test_boundary_adjacent_verdicts_and_coverage():
    within = audit_material({"n": 10_000_000, "k": 100_000}, "1%")
    assert within.status == "pass"
    assert within.count_verdict == "within_proportion"
    assert within.reference_covered is True
    assert within.max_reference_rel_error < 1e-8

    over = audit_material({"n": 10_000_000, "k": 100_001}, "1%")
    assert over.status == "reject_over_limit"
    assert over.count_verdict == "over_proportion"
    assert over.reference_covered is True
def test_missing_counts_return_inconclusive_and_never_pass():
    cases = [
        ({"n": 100}, "1%"),
        ({"k": 3}, "1%"),
        ({"rate": "1.2%"}, "1%"),
        ({"batches": []}, "1%"),
        ({"n": 10, "k": 11}, "1%"),
        ({"n": -1, "k": 0}, "1%"),
    ]
    for material, limit in cases:
        verdict = audit_material(material, limit)
        assert verdict.status == "inconclusive"
        assert verdict.reference_covered is False
        assert verdict.reason_code
        assert verdict.explanations


def test_hypergeometric_requires_source_K_and_does_not_fabricate():
    verdict = audit_material(
        {"n": 1000, "k": 10}, "1%",
        population_total=10**12, model="hypergeometric",
    )
    assert verdict.status == "inconclusive"
    assert verdict.reason_code == "missing_population_counts"


def test_auto_model_with_N_but_no_K_falls_back_to_binomial_with_note():
    verdict = audit_material(
        {"n": 1000, "k": 10}, "1%", population_total=10**9
    )
    assert verdict.model == "binomial"
    assert verdict.status == "pass"
    assert verdict.reference_covered is True
    assert any("K" in explanation for explanation in verdict.explanations)


def test_hypergeometric_audit_covered_at_extreme_N():
    verdict = audit_material(
        {"n": 100_000, "k": 1001}, "1%",
        population_total=10**9, population_defects=10**7,
        model="hypergeometric",
    )
    assert verdict.status == "reject_over_limit"
    assert verdict.max_reference_rel_error < 1e-8
    assert verdict.terms_evaluated < 10_000


def test_degenerate_threshold_verdicts():
    assert audit_material({"n": 1000, "k": 0}, "0").status == "pass"
    assert audit_material({"n": 1000, "k": 1}, "0").status == "reject_over_limit"
    assert audit_material({"n": 1000, "k": 999}, "1").status == "pass"


@given(
    n=st.integers(min_value=100, max_value=5000),
    percent=st.integers(min_value=1, max_value=99),
    cut=st.integers(min_value=1, max_value=4999),
)
@settings(max_examples=60, deadline=None)
def test_regroup_and_percent_encoding_preserve_ruling(n, percent, cut):
    cut = min(cut, n - 1)
    limit = Fraction(percent, 100)
    k = (n * percent) // 100
    k = min(k, n)
    lower = max(0, k - (n - cut))
    upper = min(k, cut)
    k1 = lower + (int((cut * 7919 + n * 104729 + percent * 31) % (upper - lower + 1)))
    batches = [{"n": cut, "k": k1}, {"n": n - cut, "k": k - k1}]
    pooled_n, pooled_k = normalize_material({"batches": batches})
    assert (pooled_n, pooled_k) == (n, k)
    fraction_ruling = count_verdict(n, k, limit)
    percent_ruling = count_verdict(n, k, f"{percent}%")
    regroup_ruling = count_verdict(pooled_n, pooled_k, limit)
    assert fraction_ruling == percent_ruling == regroup_ruling


def test_batch_and_pooled_fast_tails_identical():
    material = {"batches": [{"n": 6000, "k": 600}, {"n": 4000, "k": 401}]}
    pooled = audit_material({"n": 10_000, "k": 1001}, "1%", run_reference=False)
    batched = audit_material(material, "1%", run_reference=False)
    assert batched.count_verdict == pooled.count_verdict
    assert batched.observed_tail == pooled.observed_tail
