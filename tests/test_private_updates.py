import numpy as np
import pytest

from autograd.misc import private_gradient_update
from autograd.private_updates import ReleaseReport, clip_record_update


def test_opposing_gradients_are_checked_per_record():
    gradients = np.array([[10.0, 0.0], [-10.0, 0.0]])

    update, report = private_gradient_update(gradients, limit=1.0)

    np.testing.assert_allclose(update, [0.0, 0.0], atol=1e-15)
    assert report.violating_indices == (0, 1)
    assert report.excess == (9.0, 9.0)
    assert report.compliant is False
    assert report.can_release() is False
    assert report.total_excess == 18.0
    assert report.released_indices == ()


def test_weighted_records_are_clipped_before_aggregation():
    gradients = np.array([[3.0, 4.0], [1.0, 0.0]])
    weights = np.array([2.0, 1.0])

    update, report = private_gradient_update(gradients, limit=5.0, weights=weights)

    expected = clip_record_update(gradients[0], weights[0], 5.0)
    expected += clip_record_update(gradients[1], weights[1], 5.0)
    np.testing.assert_allclose(update, expected, atol=1e-15)
    assert report.violating_indices == (0,)
    assert report.contribution_norms == (10.0, 1.0)
    assert report.excess == (5.0, 0.0)
    assert report.released_indices == (1,)


def test_invalid_weights_remain_in_anomaly_ledger_and_do_not_update():
    gradients = np.ones((3, 2), dtype=np.float64)
    weights = np.array([1.0, 0.0, np.nan])

    update, report = private_gradient_update(gradients, limit=2.0, weights=weights)

    np.testing.assert_allclose(update, gradients[0], atol=1e-15)
    assert report.anomalous_indices == (1, 2)
    assert report.anomaly_ledger == (1, 2)
    assert report.compliant is False


def test_non_finite_records_remain_in_anomaly_ledger():
    gradients = np.array([[1.0, 1.0], [np.inf, 0.0], [0.0, np.nan]])

    update, report = private_gradient_update(gradients, limit=2.0)

    np.testing.assert_allclose(update, gradients[0], atol=1e-15)
    assert report.anomalous_indices == (1, 2)
    assert report.compliant is False


def test_batching_and_order_do_not_change_released_update():
    rng = np.random.default_rng(20261209)
    gradients = rng.normal(size=(4096, 64))
    weights = rng.lognormal(size=4096)
    limit = 2.5

    full_update, full_report = private_gradient_update(gradients, limit, weights)
    small_chunk_update, small_chunk_report = private_gradient_update(
        gradients, limit, weights, chunk_size=1
    )
    permutation = rng.permutation(4096)
    reordered_update, reordered_report = private_gradient_update(
        gradients[permutation], limit, weights[permutation], chunk_size=37
    )

    independent = np.zeros(64)
    for gradient, weight in zip(gradients, weights):
        independent += clip_record_update(gradient, weight, limit)

    assert np.max(np.abs(full_update - independent)) <= 1e-8
    np.testing.assert_array_equal(small_chunk_update, full_update)
    assert np.max(np.abs(reordered_update - independent)) <= 1e-8
    assert small_chunk_report.violating_indices == full_report.violating_indices
    inverse_permutation = np.argsort(permutation)
    assert set(reordered_report.violating_indices) == set(
        inverse_permutation[list(full_report.violating_indices)]
    )


def test_report_is_immutable():
    _, report = private_gradient_update(np.zeros((1, 2)), limit=1.0)

    assert isinstance(report, ReleaseReport)
    with pytest.raises(Exception):
        report.compliant = False


@pytest.mark.parametrize(
    ("gradients", "weights", "message"),
    [
        (np.zeros((1, 0)), None, "at least one dimension"),
        (np.zeros((2, 2)), np.ones(3), "one value"),
        (np.zeros((2, 1, 1)), None, "two-dimensional"),
    ],
)
def test_invalid_inputs(gradients, weights, message):
    with pytest.raises((ValueError, OverflowError), match=message):
        private_gradient_update(gradients, 1.0, weights)
