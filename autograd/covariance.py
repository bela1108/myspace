from dataclasses import dataclass

import numpy as _np

from autograd.extend import defvjp, notrace_primitive, primitive
from autograd.numpy import linalg
from autograd.numpy import numpy_wrapper as np
from autograd.tracer import getval, isbox

VALID = 0
PENDING_REVIEW = 1
INVALID = 2

STATUS_NAMES = {
    VALID: "valid",
    PENDING_REVIEW: "pending_review",
    INVALID: "invalid",
}


@dataclass(frozen=True)
class CovarianceReview:
    scores: _np.ndarray
    gradients: _np.ndarray
    statuses: _np.ndarray
    trust_labels: _np.ndarray
    eigenvalues: _np.ndarray

    @property
    def valid_mask(self):
        return self.statuses == VALID

    @property
    def pending_mask(self):
        return self.statuses == PENDING_REVIEW

    @property
    def invalid_mask(self):
        return self.statuses == INVALID


def review_covariances(covariances, *, holdout_mask=None, condition_threshold=1.0e10,
                       score_threshold=-2.0):
    """Review a batch of covariance blocks without letting bad blocks mix.

    Structural checks and variance evidence are evaluated independently for each
    block. Differentiable score calculations are performed once for the whole
    batch, while non-computable blocks are replaced by local identity placeholders.
    """
    raw = _np.asarray(getval(covariances), dtype=_np.float64)
    single_input = raw.ndim == 2
    batch = raw[None, ...] if single_input else raw

    if batch.ndim != 3 or batch.shape[-2] != batch.shape[-1]:
        raise ValueError("covariances must have shape (..., n, n) with square matrices")
    if not _np.isfinite(batch).all():
        raise ValueError("covariances must contain finite values")

    traced_batch = _as_covariance_batch(covariances)
    traced_batch = traced_batch[None, ...] if single_input else traced_batch

    batch_size, dimension, _ = batch.shape
    holdout = _zeros_mask(holdout_mask, batch_size)

    statuses = _np.full(batch_size, VALID, dtype=_np.int8)
    statuses[_structural_invalid(batch)] = INVALID

    diagonal = _np.diagonal(batch, axis1=-2, axis2=-1)
    positive_variance = _np.all(diagonal > 0.0, axis=-1)
    statuses[~positive_variance] = INVALID

    computable = statuses != INVALID
    safe_batch = traced_batch if computable.all() else _safe_covariances(traced_batch, computable)
    eigenvalues = _symmetric_eigvalsh(safe_batch)
    eigenvalues = _np.asarray(getval(eigenvalues), dtype=_np.float64)
    eigenvalue_values = eigenvalues
    condition_numbers = eigenvalue_values[:, -1] / _np.maximum(
        eigenvalue_values[:, 0], _np.finfo(_np.float64).tiny
    )

    near_degenerate = condition_numbers > condition_threshold
    statuses[near_degenerate] = PENDING_REVIEW
    statuses[holdout] = PENDING_REVIEW
    statuses[_structural_invalid(batch)] = INVALID

    valid = statuses == VALID
    valid_safe_batch = traced_batch if valid.all() else _safe_covariances(traced_batch, valid)
    if not valid.all():
        eigenvalues = _symmetric_eigvalsh(valid_safe_batch)
    finite_scores = _symmetric_logdet_ratio(valid_safe_batch, eigenvalues)
    scores = _select_valid(valid, finite_scores, _np.nan)

    gradient_values = _symmetric_logdet_ratio_gradient_value(_np.asarray(getval(valid_safe_batch)))
    gradients = np.asarray(gradient_values, dtype=_np.float64)
    gradients = np.where(valid[:, None, None], gradients, _np.full((dimension, dimension), _np.nan))

    trust_labels = np.where(
        valid,
        np.where(finite_scores >= score_threshold, "trusted", "low_score"),
        np.where(statuses == PENDING_REVIEW, "pending_review", "invalid"),
    )

    eigenvalues = np.where(valid[:, None], eigenvalues, _np.full(dimension, _np.nan))
    if single_input:
        result = CovarianceReview(
            scores=scores[0],
            gradients=gradients[0],
            statuses=statuses[0],
            trust_labels=trust_labels[0],
            eigenvalues=eigenvalues[0],
        )
    else:
        result = CovarianceReview(scores, gradients, statuses, trust_labels, eigenvalues)

    return result


def review_covariance(covariance, **kwargs):
    return review_covariances(covariance, **kwargs)


def covariance_scores(covariances, **kwargs):
    return review_covariances(covariances, **kwargs).scores


def _as_covariance_batch(covariances):
    traced = covariances if isbox(covariances) else np.asarray(covariances, dtype=_np.float64)
    if _np.array_equal(getval(traced), _np.swapaxes(getval(traced), -2, -1)):
        return traced
    return (traced + np.swapaxes(traced, -2, -1)) / 2.0


def _zeros_mask(mask, size):
    if mask is None:
        return _np.zeros(size, dtype=bool)
    result = _np.asarray(mask, dtype=bool)
    if result.shape != (size,):
        raise ValueError("holdout_mask must have one entry per covariance block")
    return result


def _structural_invalid(batch):
    symmetric = _np.all(
        _np.isclose(batch, _np.swapaxes(batch, -2, -1), rtol=1.0e-10, atol=1.0e-12), axis=(-2, -1)
    )
    return ~symmetric


def _safe_covariances(batch, usable):
    dimension = batch.shape[-1]
    identity = np.eye(dimension, dtype=batch.dtype)
    return np.where(usable[:, None, None], batch, identity)


@notrace_primitive
def _symmetric_eigvalsh(matrices):
    return _np.linalg.eigvalsh(matrices)


@primitive
def _symmetric_logdet_ratio(matrices, eigenvalues):
    diagonal = _np.diagonal(matrices, axis1=-2, axis2=-1)
    return _np.log(eigenvalues).sum(axis=-1) - _np.log(diagonal).sum(axis=-1)


@primitive
def _select_valid(valid, values, invalid_value):
    return _np.where(valid, values, invalid_value)


def _symmetric_logdet_ratio_gradient(matrices):
    inverse = linalg.inv(matrices)
    dimension = matrices.shape[-1]
    indices = np.arange(dimension)
    diagonal_inverse = inverse[:, indices, indices]
    return inverse - np.eye(dimension) * diagonal_inverse[:, None]


def _symmetric_logdet_ratio_gradient_value(matrices):
    inverse = _np.linalg.inv(matrices)
    dimension = matrices.shape[-1]
    diagonal_inverse = _np.diagonal(inverse, axis1=-2, axis2=-1)
    return inverse - _np.eye(dimension) * diagonal_inverse[:, None]


def _symmetric_logdet_ratio_vjp(ans, matrices, eigenvalues):
    def vjp(gradient):
        return _symmetric_logdet_ratio_gradient(matrices) * gradient[:, None, None]

    return vjp


def _select_valid_vjp(ans, valid, values, invalid_value):
    def vjp(gradient):
        return np.where(valid, gradient, 0.0)

    return vjp


defvjp(
    _symmetric_logdet_ratio,
    _symmetric_logdet_ratio_vjp,
    argnums=(0,),
)
defvjp(_select_valid, _select_valid_vjp, argnums=(1,))


review_covariance_batch = review_covariances
batch_review_covariances = review_covariances
