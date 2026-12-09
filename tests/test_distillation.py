import numpy as np
from scipy import optimize

from copt.loss import DistillationAccumulator
from copt.loss import DistillationLoss
from copt.loss import softmax_cross_entropy


def _reference(logits, targets, sample_weight=None):
    logits = np.asarray(logits, dtype=np.longdouble)
    targets = np.asarray(targets, dtype=np.longdouble)
    weights = (
        np.ones(logits.shape[0], dtype=np.longdouble)
        if sample_weight is None
        else np.asarray(sample_weight, dtype=np.longdouble)
    )
    valid = (
        np.isfinite(logits).all(axis=1)
        & np.isfinite(targets).all(axis=1)
        & np.isfinite(weights)
        & (targets.sum(axis=1) > 0)
    )
    logits = logits[valid]
    targets = targets[valid].copy()
    weights = weights[valid]
    targets /= targets.sum(axis=1, keepdims=True)
    shifted = logits - logits.max(axis=1, keepdims=True)
    log_probabilities = shifted - np.log(np.exp(shifted).sum(axis=1, keepdims=True))
    probabilities = np.exp(log_probabilities)
    loss = -np.sum(
        weights * np.sum(targets * log_probabilities, axis=1)
    ) / weights.sum()
    gradient = (
        np.asarray((probabilities - targets) * weights[:, np.newaxis]).sum(axis=0)
        / weights.sum()
    )
    return loss, gradient


def _relative_error(actual, expected):
    actual = np.asarray(actual, dtype=np.longdouble)
    expected = np.asarray(expected, dtype=np.longdouble)
    scale = np.maximum(np.abs(expected), 1e-12)
    return np.abs(actual - expected) / scale


def test_extreme_logits_match_high_precision_reference():
    rng = np.random.default_rng(7)
    n_samples, n_classes = 128, 8
    logits = rng.normal(size=(n_samples, n_classes))
    logits[::3, 0] = 700.0
    logits[::3, 1] = -700.0
    targets = rng.dirichlet(np.full(n_classes, 0.1), size=n_samples)
    targets[::2] = rng.dirichlet(np.full(n_classes, 5.0), size=targets[::2].shape[0])
    weights = np.geomspace(1e-300, 1.0, n_samples)

    loss, gradient = softmax_cross_entropy(
        logits, targets, weights, return_gradient=True
    )
    reference_loss, reference_gradient = _reference(logits, targets, weights)

    assert np.isfinite(loss)
    assert np.isfinite(gradient).all()
    assert _relative_error(loss, reference_loss) < 1e-9
    assert np.all(_relative_error(gradient, reference_gradient) < 1e-9)


def test_contradictory_soft_labels_and_tiny_weights_are_retained():
    logits = np.array([[20.0, -20.0], [-20.0, 20.0]])
    targets = np.array([[0.01, 0.99], [0.99, 0.01]])
    weights = np.array([0.7, 0.3])

    loss, gradient = softmax_cross_entropy(
        logits, targets, weights, return_gradient=True
    )
    uniform_loss, _ = softmax_cross_entropy(
        logits, np.full_like(targets, 0.5), return_gradient=True
    )

    assert np.isfinite(loss)
    assert loss > 0
    assert loss != uniform_loss
    assert np.isfinite(gradient).all()
    assert np.any(gradient != 0)

    tiny_weights = weights * 1e-300
    weighted_loss, weighted_gradient = softmax_cross_entropy(
        logits, targets, tiny_weights, return_gradient=True
    )
    assert weighted_loss == loss
    assert np.all(weighted_gradient == gradient)
    tiny_effective_logits = np.array([[20.0, -20.0]])
    tiny_effective_targets = np.array([[0.01, 0.99]])
    tiny_effective_weight = np.array([1e-100])
    _, tiny_effective_gradient = softmax_cross_entropy(
        tiny_effective_logits,
        tiny_effective_targets,
        tiny_effective_weight,
        return_gradient=True,
    )
    assert np.any(tiny_effective_gradient != 0)


def test_batches_use_the_same_effective_mass():
    rng = np.random.default_rng(11)
    n_classes = 5
    logits = rng.normal(size=(37, n_classes))
    logits[::4, 0] = 600.0
    targets = rng.dirichlet(np.full(n_classes, 0.2), size=37)
    weights = rng.lognormal(-12, 1.5, size=37)
    full_loss, full_gradient = softmax_cross_entropy(
        logits, targets, weights, return_gradient=True
    )

    accumulator = DistillationAccumulator(n_classes)
    for start in range(0, logits.shape[0], 7):
        stop = min(start + 7, logits.shape[0])
        accumulator.update(
            logits[start:stop], targets[start:stop], weights[start:stop]
        )
    batch_loss, batch_gradient = accumulator.aggregate()

    np.testing.assert_allclose(batch_loss, full_loss, rtol=1e-15, atol=0)
    np.testing.assert_allclose(
        batch_gradient, full_gradient, rtol=1e-15, atol=0
    )


def test_invalid_rows_are_excluded_without_dropping_extreme_valid_rows():
    logits = np.array(
        [[700.0, -700.0], [np.nan, 0.0], [np.inf, 0.0], [1.0, -1.0]]
    )
    targets = np.array([[0.4, 0.6], [0.5, 0.5], [0.5, 0.5], [0.2, 0.8]])
    weights = np.array([1.0, 1.0, 1.0, 0.0])
    valid_logits = logits[[0, 3]]
    valid_targets = targets[[0, 3]]
    valid_weights = weights[[0, 3]]

    loss, gradient = softmax_cross_entropy(
        logits, targets, weights, return_gradient=True
    )
    reference_loss, reference_gradient = _reference(
        valid_logits, valid_targets, valid_weights
    )

    assert np.isfinite(loss)
    np.testing.assert_allclose(loss, reference_loss, rtol=1e-12)
    np.testing.assert_allclose(gradient, reference_gradient, rtol=1e-12)


def test_unnormalized_targets_and_sum_reduction_use_weight_mass():
    logits = np.array([[1.0, -1.0], [0.5, 0.0]])
    targets = np.array([[2.0, 8.0], [3.0, 1.0]])
    weights = np.array([2.0, 4.0])

    loss, gradient = softmax_cross_entropy(
        logits, targets, weights, reduction="sum", return_gradient=True
    )
    normalized_targets = targets / targets.sum(axis=1, keepdims=True)
    mean_loss, mean_gradient = softmax_cross_entropy(
        logits, normalized_targets, weights, return_gradient=True
    )

    np.testing.assert_allclose(loss, mean_loss * weights.sum(), rtol=1e-12)
    np.testing.assert_allclose(gradient, mean_gradient * weights.sum(), rtol=1e-12)


def test_empty_effective_mass_returns_finite_zeros():
    logits = np.array([[np.nan, 0.0], [np.inf, -np.inf]])
    targets = np.array([[0.5, 0.5], [0.5, 0.5]])
    accumulator = DistillationAccumulator(2)
    accumulator.update(logits, targets)
    loss, gradient = accumulator.aggregate()

    assert loss == 0.0
    np.testing.assert_array_equal(gradient, np.zeros(2))


def test_distillation_loss_gradient_and_linear_mapping():
    rng = np.random.default_rng(23)
    n_samples, n_classes, n_features = 12, 3, 4
    A = rng.normal(size=(n_samples, n_classes, n_features))
    targets = rng.dirichlet(np.ones(n_classes), size=n_samples)
    loss = DistillationLoss(A, targets, alpha=0.1)
    x = rng.normal(size=n_features)

    error = optimize.check_grad(
        lambda value: loss.f_grad(value)[0],
        lambda value: loss.f_grad(value)[1],
        x,
    )

    assert error < 1e-6
