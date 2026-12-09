import math
import random
import tracemalloc

import pytest

from mpmath import (
    MAX_EVALUATION_LEVELS,
    RefinementDecision,
    certify_independent_difference,
    certify_paired_difference,
    certify_refinement_difference,
    student_t_critical,
)
from mpmath.calculus.refinement import certify_refinement_difference as module_certify


def test_student_t_critical_values_are_conservative():
    assert student_t_critical(0.95, 7) == pytest.approx(2.366, abs=1e-12)
    assert student_t_critical(0.95, 255) == pytest.approx(1.981, abs=1e-12)
    assert student_t_critical(0.90, 10) == pytest.approx(1.813, abs=1e-12)
    with pytest.raises(ValueError):
        student_t_critical(1.0, 10)
    assert math.isinf(student_t_critical(0.95, 0))


def test_paired_shared_observations_preserve_common_constraint():
    rng = random.Random(20261209)
    count = 2048
    common = [rng.gauss(0.0, 1.0) for _ in range(count)]
    left = [value + 0.02 + rng.gauss(0.0, 1e-5) for value in common]
    right = [value + rng.gauss(0.0, 1e-5) for value in common]

    report = certify_refinement_difference(left, right, paired=True)
    independent = certify_independent_difference(left, right)

    assert report.decision is RefinementDecision.CONFIRMED_ABOVE
    assert report.certified
    assert report.interval[0] > 0.0
    assert report.evaluation_levels == MAX_EVALUATION_LEVELS
    assert len(report.orders) == 2
    assert report.consistent
    assert {order.decision for order in report.orders} == {report.decision}
    assert report.interval[1] - report.interval[0] < independent.interval[1] - independent.interval[0]
    assert independent.decision is RefinementDecision.PENDING


def test_independent_mode_does_not_assume_pair_covariance():
    rng = random.Random(88)
    left = [rng.gauss(0.5, 0.10) for _ in range(1024)]
    right = [value + 0.004 + rng.gauss(0.0, 0.001) for value in left]

    paired = certify_refinement_difference(left, right, paired=True)
    independent = certify_independent_difference(left, right)

    assert paired.decision is RefinementDecision.CONFIRMED_BELOW
    assert paired.interval[1] < 0.0
    assert independent.decision is RefinementDecision.PENDING
    assert independent.interval[0] < 0.0 < independent.interval[1]


def test_threshold_and_near_boundary_remain_pending():
    clear_negative = [(-0.01 + 1e-7 * math.sin(index), 0.0) for index in range(512)]
    report = certify_paired_difference(clear_negative)
    assert report.decision is RefinementDecision.CONFIRMED_BELOW
    assert report.interval[1] < 0.0

    below_cutoff = certify_paired_difference([(0.01, 0.0) for _ in range(512)], threshold=0.02)
    assert below_cutoff.decision is RefinementDecision.CONFIRMED_BELOW
    assert below_cutoff.interval[1] < 0.02

    rng = random.Random(17)
    near_boundary = [(rng.gauss(0.0, 0.001), rng.gauss(0.0, 0.001)) for _ in range(256)]
    pending = certify_paired_difference(near_boundary)
    assert pending.decision is RefinementDecision.PENDING
    assert pending.interval[0] <= 0.0 <= pending.interval[1]
    assert "conservative_envelope_crosses_threshold" in pending.reasons


def test_grid_and_record_order_are_stable():
    rng = random.Random(4242)
    pairs = [(0.5 + 0.012 + rng.gauss(0.0, 0.0008), 0.5 + rng.gauss(0.0, 0.0008)) for _ in range(1000)]
    options = {"max_levels": 3, "grid_widths": (4, 2, 1), "check_orders": ("forward",)}
    forward = certify_paired_difference(pairs, **options)
    reversed_input = certify_paired_difference(list(reversed(pairs)), **options)
    both_orders = certify_paired_difference(pairs, **{key: value for key, value in options.items() if key != "check_orders"})

    assert forward.decision is RefinementDecision.CONFIRMED_ABOVE
    assert reversed_input.decision == forward.decision
    assert math.isclose(forward.canonical_difference, reversed_input.canonical_difference, rel_tol=1e-12, abs_tol=1e-12)
    assert math.isclose(forward.interval[0], reversed_input.interval[0], rel_tol=1e-10, abs_tol=1e-12)
    assert math.isclose(forward.interval[1], reversed_input.interval[1], rel_tol=1e-10, abs_tol=1e-12)
    assert both_orders.consistent
    assert {order.decision for order in both_orders.orders} == {forward.decision}
    assert [level.width for level in both_orders.levels] == [4, 2, 1]


def test_explicit_discretization_margin_withholds_certificate():
    pairs = [(0.001, 0.0) for _ in range(1024)]
    tight = certify_paired_difference(pairs, grid_widths=(1,), check_orders=("forward",))
    guarded = certify_paired_difference(
        pairs,
        grid_widths=(1,),
        check_orders=("forward",),
        grid_margins=0.01,
    )

    assert tight.decision is RefinementDecision.CONFIRMED_ABOVE
    assert guarded.decision is RefinementDecision.PENDING
    assert guarded.discretization_margin == 0.01
    assert guarded.interval[0] < 0.0 < guarded.interval[1]


def test_level_cap_and_input_validation():
    pairs = [(1.0, 0.0) for _ in range(10)]
    adapted = certify_paired_difference(pairs)
    assert 1 <= adapted.evaluation_levels <= MAX_EVALUATION_LEVELS

    with pytest.raises(ValueError, match="max_levels"):
        certify_paired_difference(pairs, max_levels=7)
    with pytest.raises(ValueError, match="at most"):
        certify_paired_difference(pairs, grid_widths=(1, 2, 3, 4, 5, 6, 7))
    with pytest.raises(ValueError, match="same length"):
        certify_refinement_difference([1.0, 2.0], [1.0])
    with pytest.raises(ValueError, match="empty"):
        certify_paired_difference([])
    with pytest.raises(ValueError, match="confidence"):
        certify_paired_difference(pairs, confidence=1.0)
    with pytest.raises(ValueError, match="finite"):
        certify_paired_difference([(math.inf, 0.0)])
    with pytest.raises(TypeError):
        module_certify("not-a-sequence")


def test_largest_observation_group_uses_under_four_mib_extra():
    rng = random.Random(32768)
    count = 32768
    left = [rng.uniform(-1.0, 1.0) for _ in range(count)]
    right = [value + 0.002 + rng.gauss(0.0, 1e-6) for value in left]

    tracemalloc.start(1)
    try:
        report = certify_refinement_difference(left, right, paired=True)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert report.evaluation_levels == MAX_EVALUATION_LEVELS
    assert report.decision is RefinementDecision.CONFIRMED_BELOW
    assert peak_bytes < 4 * 1024 * 1024
    assert report.to_json().count("confirmed_below") >= 1
