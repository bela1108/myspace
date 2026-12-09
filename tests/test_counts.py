from fractions import Fraction

import pytest

from archive_audit.counts import (
    AuditDataError,
    as_count,
    boundary_counts,
    count_verdict,
    normalize_material,
    parse_limit,
    percent_text,
    pool_batches,
)


def test_parse_limit_all_notations_share_one_rational():
    assert parse_limit("1%") == Fraction(1, 100)
    assert parse_limit("0.01") == Fraction(1, 100)
    assert parse_limit("1/100") == Fraction(1, 100)
    assert parse_limit(0.01) == Fraction(1, 100)
    assert parse_limit(Fraction(1, 100)) == Fraction(1, 100)
    assert parse_limit("0.01%") == Fraction(1, 10_000)
    assert parse_limit("12.5%") == Fraction(1, 8)
    assert parse_limit("30%") == Fraction(3, 10)


@pytest.mark.parametrize("bad", ["150%", "-1%", "abc", "1/0", "", None])
def test_parse_limit_rejects_invalid(bad):
    with pytest.raises(AuditDataError):
        parse_limit(bad)


def test_percent_text_round_trips_decimal_ratios():
    for limit in [Fraction(1, 10_000), Fraction(1, 100), Fraction(1, 8),
                  Fraction(3, 10), Fraction(1, 2), Fraction(1, 200)]:
        text = percent_text(limit, digits=18)
        assert parse_limit(text) == limit


def test_boundary_counts_include_exact_equality_point():
    boundary = boundary_counts(10_000, Fraction(1, 10_000))
    assert (boundary.last_compliant, boundary.first_over) == (1, 2)

    equality = boundary_counts(100, Fraction(1, 100))
    assert (equality.last_compliant, equality.first_over) == (1, 2)

    large = boundary_counts(10_000_000, Fraction(1, 100))
    assert (large.last_compliant, large.first_over) == (100_000, 100_001)


def test_count_verdict_is_encoding_invariant():
    n, k = 10_000, 100
    encodings = [Fraction(1, 100), "1%", "0.01", "1/100", percent_text(Fraction(1, 100))]
    for limit in encodings:
        assert count_verdict(n, k, limit) == "within_proportion"
    assert count_verdict(10_000, 101, "1%") == "over_proportion"
    assert count_verdict(10_000, 100, "1%") == "within_proportion"


def test_pool_batches_is_exact_integer_regrouping():
    batches = [{"n": 6000, "k": 60}, {"n": 4000, "k": 41}]
    assert pool_batches(batches) == (10_000, 101)
    assert normalize_material({"batches": batches}) == (10_000, 101)
    assert normalize_material([(6000, 60), (4000, 41)]) == (10_000, 101)
    assert normalize_material({"n": 10_000, "k": 101}) == (10_000, 101)


@pytest.mark.parametrize("material", [
    {"n": 100},
    {"k": 3},
    {"rate": "1.2%"},
    [],
    {"batches": []},
])
def test_missing_required_counts_raise(material):
    with pytest.raises(AuditDataError):
        normalize_material(material)


@pytest.mark.parametrize("value,field", [
    (3.5, "k"), (True, "n"), (-2, "k"), ("abc", "n"),
])
def test_discrete_count_validation(value, field):
    with pytest.raises(AuditDataError):
        as_count(value, field)


def test_count_exceeds_sample_rejected():
    with pytest.raises(AuditDataError):
        normalize_material({"n": 10, "k": 11})
