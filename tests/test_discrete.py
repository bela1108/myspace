import math
from fractions import Fraction

import pytest

from archive_audit.discrete import (
    binomial_window,
    exact_binomial_tail_fraction,
    exact_hypergeometric_tail_fraction,
    hypergeometric_window,
    mpmath_beta_binom_tail,
    mpmath_binomial_window,
    mpmath_hypergeometric_window,
    naive_whole_segment_binomial,
    relative_error,
)


def test_binomial_window_matches_exact_integer_fraction():
    cases = [
        (200, Fraction(1, 100), [1, 2, 3]),
        (300, Fraction(1, 3), [99, 100, 101]),
        (120, Fraction(1, 4), [29, 30, 31]),
        (50, Fraction(1, 500), [0, 1]),
    ]
    for n, limit, probes in cases:
        window = binomial_window(n, limit, probes)
        assert not window.truncated
        for probe in probes:
            exact = exact_binomial_tail_fraction(
                n, limit.numerator, limit.denominator, probe
            )
            assert relative_error(window.tails[probe], float(exact)) < 1e-12


def test_hypergeometric_window_matches_exact_fraction():
    cases = [
        (2000, 20, 200, [1, 2, 3]),
        (500, 125, 100, [24, 25, 26]),
    ]
    for n_total, k_total, n_sample, probes in cases:
        window = hypergeometric_window(n_total, k_total, n_sample, probes)
        for probe in probes:
            exact = exact_hypergeometric_tail_fraction(
                n_total, k_total, n_sample, probe
            )
            assert relative_error(window.tails[probe], float(exact)) < 1e-12


@pytest.mark.parametrize("n,limit,probes", [
    (10_000_000, Fraction(1, 100), [99_999, 100_000, 100_001, 100_002]),
    (10_000_000, Fraction(1, 2), [4_999_999, 5_000_000, 5_000_001]),
    (10_000, Fraction(1, 10_000), [0, 1, 2, 3]),
    (1_000_000, Fraction(3, 10), [299_999, 300_000, 300_001]),
])
def test_float_window_agrees_with_mpmath_reference_far_inside_gate(n, limit, probes):
    fast = binomial_window(n, limit, probes)
    reference = mpmath_binomial_window(n, limit, probes, dps=60)
    assert not fast.truncated and not reference.truncated
    for probe in probes:
        error = relative_error(fast.tails[probe], reference.tails[probe])
        assert error < 1e-10, (n, limit, probe, error)


def test_hyper_window_agrees_with_mpmath_and_terms_independent_of_N():
    n_sample = 1_000_000
    probes = [10_000, 10_001]
    terms_seen = set()
    for population_total in [10**9, 10**12, 10**15, 10**18]:
        k_total = population_total // 100
        fast = hypergeometric_window(population_total, k_total, n_sample, probes)
        reference = mpmath_hypergeometric_window(
            population_total, k_total, n_sample, probes, dps=60
        )
        terms_seen.add(fast.terms)
        for probe in probes:
            assert relative_error(fast.tails[probe], reference.tails[probe]) < 1e-10
    assert terms_seen == {1710}


def test_beta_incomplete_beta_independent_formula():
    window = binomial_window(100_000, Fraction(1, 100), [1000])
    reference = mpmath_beta_binom_tail(100_000, 1000, Fraction(1, 100), dps=80)
    assert relative_error(window.tails[1000], reference) < 1e-10


def test_degenerate_probability_boundaries_are_exact():
    zero = binomial_window(100, Fraction(0, 1), [0, 1])
    assert zero.tails[0] == 1.0
    assert zero.tails[1] == 0.0

    one = binomial_window(100, Fraction(1, 1), [99, 100])
    assert one.tails[99] == 1.0
    assert one.tails[100] == 1.0

    census = hypergeometric_window(100, 100, 100, [100, 101])
    assert census.tails[100] == 1.0
    assert census.tails[101] == 0.0


def test_naive_whole_segment_collapses_to_endpoint():
    collapsed = naive_whole_segment_binomial(
        10_000_000, Fraction(1, 10_000), 1001
    )
    assert collapsed.underflowed is True
    assert collapsed.collapsed_endpoint is True
    assert collapsed.tail == 1.0

    healthy = naive_whole_segment_binomial(10_000, Fraction(1, 10_000), 2)
    assert healthy.collapsed_endpoint is False
    assert math.isclose(healthy.tail, 0.2642411173505185, rel_tol=1e-12)
