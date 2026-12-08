import time

import numpy as np
import pytest

from autograd import grad
from autograd.covariance import (
    INVALID,
    PENDING_REVIEW,
    VALID,
    review_covariance,
    review_covariances,
)
from autograd.numpy import linalg
from autograd.numpy import numpy_wrapper as anp


def psd(size, seed):
    generator = np.random.default_rng(seed)
    values = generator.normal(size=(size, size))
    return values @ values.T + np.eye(size)


def reference_score(covariance):
    eigenvalues = np.linalg.eigvalsh(covariance)
    return np.log(eigenvalues).sum() - np.log(np.diag(covariance)).sum()


def reference_gradient(covariance):
    inverse = np.linalg.inv(covariance)
    return inverse - np.diag(np.diag(inverse))


def test_each_block_uses_its_own_variance_evidence():
    good = psd(4, 1)
    degenerate = np.eye(4)
    degenerate[-1, -1] = np.finfo(float).tiny
    non_symmetric = np.eye(4) + 0.25 * np.diag(np.ones(3), 1)
    zero_variance = np.eye(4)
    zero_variance[0, 0] = 0.0

    batch = np.stack([good, degenerate, non_symmetric, zero_variance])
    result = review_covariances(batch)

    assert result.statuses.tolist() == [VALID, PENDING_REVIEW, INVALID, INVALID]
    assert result.trust_labels.tolist() == ["trusted", "pending_review", "invalid", "invalid"]
    assert np.isnan(result.scores[1:]).all()
    assert np.isnan(result.gradients[1:]).all()
    assert np.isnan(result.eigenvalues[1:]).all()
    np.testing.assert_allclose(result.eigenvalues[0], np.linalg.eigvalsh(good), rtol=0.0, atol=1e-12)


def test_bad_neighbor_does_not_change_valid_score_or_gradient():
    good = psd(4, 2)
    bad = np.eye(4) + 0.2 * np.diag(np.ones(3), 1)
    clean_result = review_covariances(good[None])
    mixed_result = review_covariances(np.stack([good, bad]))

    np.testing.assert_allclose(mixed_result.scores[0], clean_result.scores[0], rtol=0.0, atol=1e-12)
    np.testing.assert_allclose(mixed_result.gradients[0], clean_result.gradients[0], rtol=0.0, atol=1e-12)
    np.testing.assert_allclose(mixed_result.scores[0], reference_score(good), rtol=0.0, atol=1e-12)
    np.testing.assert_allclose(
        mixed_result.gradients[0], reference_gradient(good), rtol=0.0, atol=1e-12
    )


def test_holdout_and_low_trusted_score_have_distinct_labels():
    good = psd(4, 3)
    correlation = np.full((4, 4), 0.999999)
    np.fill_diagonal(correlation, 1.0)
    near_singular = correlation + np.eye(4) * 1e-9

    result = review_covariances(
        np.stack([good, near_singular]),
        holdout_mask=np.array([True, False]),
        score_threshold=0.0,
    )

    assert result.statuses[0] == PENDING_REVIEW
    assert result.trust_labels[0] == "pending_review"
    assert np.isnan(result.scores[0])
    assert result.statuses[1] == VALID
    assert result.trust_labels[1] == "low_score"
    assert np.isfinite(result.scores[1])
    assert result.scores[1] < 0.0


def test_fixed_512_batch_matches_single_block_reference():
    generator = np.random.default_rng(20261209)
    batch = np.stack([psd(16, generator.integers(1_000_000)) for _ in range(512)])
    holdout = np.zeros(512, dtype=bool)
    holdout[generator.choice(512, size=10, replace=False)] = True

    result = review_covariances(batch, holdout_mask=holdout)
    valid = result.valid_mask

    assert holdout.sum() == 10
    assert result.pending_mask.sum() == 10
    assert valid.sum() == 502
    assert result.invalid_mask.sum() == 0

    reference_scores = np.stack([reference_score(covariance) for covariance in batch[valid]])
    np.testing.assert_allclose(result.scores[valid], reference_scores, rtol=0.0, atol=1e-10)

    reference_gradients = np.stack([reference_gradient(covariance) for covariance in batch[valid]])
    np.testing.assert_allclose(result.gradients[valid], reference_gradients, rtol=0.0, atol=1e-10)


def test_batch_gradient_is_isolated_and_differentiable():
    good = psd(4, 4)
    bad = np.eye(4) + 0.2 * np.diag(np.ones(3), 1)
    batch = np.stack([good, bad])

    def first_score(values):
        return review_covariances(values).scores[0]

    gradient = grad(first_score)(anp.array(batch))
    np.testing.assert_allclose(gradient[0], reference_gradient(good), rtol=0.0, atol=1e-10)
    np.testing.assert_allclose(gradient[1], np.zeros((4, 4)), rtol=0.0, atol=1e-10)


def test_valid_batch_remains_vectorized():
    batch = np.stack([psd(16, seed) for seed in range(512)])
    baseline_times = []
    review_times = []

    def baseline():
        linalg.eigvalsh(batch)
        np.linalg.inv(batch)

    for _ in range(7):
        start = time.perf_counter()
        baseline()
        baseline_times.append(time.perf_counter() - start)

        start = time.perf_counter()
        review_covariances(batch)
        review_times.append(time.perf_counter() - start)

    assert np.median(review_times) <= 2.0 * np.median(baseline_times)


def test_single_block_and_input_validation():
    covariance = psd(3, 5)
    result = review_covariance(covariance)
    assert result.statuses == VALID
    np.testing.assert_allclose(result.scores, reference_score(covariance), rtol=0.0, atol=1e-12)

    with pytest.raises(ValueError, match="square matrices"):
        review_covariances(np.zeros((2, 3, 4)))

    invalid = covariance.copy()
    invalid[0, 0] = np.nan
    with pytest.raises(ValueError, match="finite values"):
        review_covariances(invalid[None])
