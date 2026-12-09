import numpy as np
from scipy import sparse, special
from scipy.sparse import linalg as splinalg
from sklearn.utils.extmath import safe_sparse_dot

from copt.utils import safe_sparse_add, njit, prange


class LogLoss:
    r"""Logistic loss function.

  The logistic loss function is defined as

  .. math::
      -\frac{1}{n}\sum_{i=1}^n b_i \log(\sigma(\bs{a}_i^T \bs{x}))
         + (1 - b_i) \log(1 - \sigma(\bs{a}_i^T \bs{x}))

  where :math:`\sigma` is the sigmoid function
  :math:`\sigma(t) = 1/(1 + e^{-t})`.

  The input vector b verifies :math:`0 \leq b_i \leq 1`. When it comes from
  class labels, it should have the values 0 or 1.

  References:
    http://fa.bianp.net/blog/2019/evaluate_logistic/
  """

    def __init__(self, A, b, alpha=0.0):
        if A is None:
            A = sparse.eye(b.size, b.size, format="csr")
        self.A = A
        if np.max(b) > 1 or np.min(b) < 0:
            raise ValueError("b can only contain values between 0 and 1 ")
        if not A.shape[0] == b.size:
            raise ValueError("Dimensions of A and b do not coincide")
        self.b = b
        self.alpha = alpha
        self.intercept = False

    def __call__(self, x):
        return self.f_grad(x, return_gradient=False)

    def _sigma(self, z, idx):
        z0 = np.zeros_like(z)
        tmp = np.exp(-z[idx])
        z0[idx] = 1 / (1 + tmp)
        tmp = np.exp(z[~idx])
        z0[~idx] = tmp / (1 + tmp)
        return z0

    def logsig(self, x):
        """Compute log(1 / (1 + exp(-t))) component-wise."""
        out = np.zeros_like(x)
        idx0 = x < -33
        out[idx0] = x[idx0]
        idx1 = (x >= -33) & (x < -18)
        out[idx1] = x[idx1] - np.exp(x[idx1])
        idx2 = (x >= -18) & (x < 37)
        out[idx2] = -np.log1p(np.exp(-x[idx2]))
        idx3 = x >= 37
        out[idx3] = -np.exp(-x[idx3])
        return out

    def expit_b(self, x, b):
        """Compute sigmoid(x) - b."""
        idx = x < 0
        out = np.zeros_like(x)
        exp_x = np.exp(x[idx])
        b_idx = b[idx]
        out[idx] = ((1 - b_idx) * exp_x - b_idx) / (1 + exp_x)
        exp_nx = np.exp(-x[~idx])
        b_nidx = b[~idx]
        out[~idx] = ((1 - b_nidx) - b_nidx * exp_nx) / (1 + exp_nx)
        return out

    def f_grad(self, x, return_gradient=True):
        if self.intercept:
            x_, c = x[:-1], x[-1]
        else:
            x_, c = x, 0.0
        z = safe_sparse_dot(self.A, x_, dense_output=True).ravel() + c
        loss = np.mean((1 - self.b) * z - self.logsig(z))
        penalty = safe_sparse_dot(x_.T, x_, dense_output=True).ravel()[0]
        loss += 0.5 * self.alpha * penalty

        if not return_gradient:
            return loss

        z0_b = self.expit_b(z, self.b)

        grad = safe_sparse_add(self.A.T.dot(z0_b) / self.A.shape[0], self.alpha * x_)
        grad = np.asarray(grad).ravel()
        grad_c = z0_b.mean()
        if self.intercept:
            return np.concatenate((grad, [grad_c]))

        return loss, grad

    def hessian_mv(self, x):
        """Return a callable that returns matrix-vector products with the Hessian."""

        n_samples, n_features = self.A.shape
        if self.intercept:
            x_, c = x[:-1], x[-1]
        else:
            x_, c = x, 0.0

        z = special.expit(safe_sparse_dot(self.A, x_, dense_output=True).ravel() + c)

        # The mat-vec product of the Hessian
        d = z * (1 - z)
        if sparse.issparse(self.A):
            dX = safe_sparse_dot(
                sparse.dia_matrix((d, 0), shape=(n_samples, n_samples)), self.A
            )
        else:
            # Precompute as much as possible
            dX = d[:, np.newaxis] * self.A

        if self.intercept:
            # Calculate the double derivative with respect to intercept
            # In the case of sparse matrices this returns a matrix object.
            dd_intercept = np.squeeze(np.array(dX.sum(axis=0)))

        def _Hs(s):
            ret = np.empty_like(s)
            ret[:n_features] = self.A.T.dot(dX.dot(s[:n_features]))
            ret[:n_features] += self.alpha * s[:n_features]

            # For the fit intercept case.
            if self.intercept:
                ret[:n_features] += s[-1] * dd_intercept
                ret[-1] = dd_intercept.dot(s[:n_features])
                ret[-1] += d.sum() * s[-1]
            return ret / n_samples

        return _Hs

    def hessian_trace(self, x):
        """Return a callable that returns matrix-vector products with the Hessian."""

        n_samples, n_features = self.A.shape
        if self.intercept:
            x_, c = x[:-1], x[-1]
        else:
            x_, c = x, 0.0

        z = special.expit(safe_sparse_dot(self.A, x_, dense_output=True).ravel() + c)

        # The mat-vec product of the Hessian
        d = z * (1 - z)
        if sparse.issparse(self.A):
            dX = safe_sparse_dot(
                sparse.dia_matrix((d, 0), shape=(n_samples, n_samples)), self.A
            )
        else:
            # Precompute as much as possible
            dX = d[:, np.newaxis] * self.A

        if self.intercept:
            # Calculate the double derivative with respect to intercept
            # In the case of sparse matrices this returns a matrix object.
            dd_intercept = np.squeeze(np.array(dX.sum(axis=0)))

        def _Hs(s):
            ret = np.empty_like(s)
            ret[:n_features] = self.A.T.dot(dX.dot(s[:n_features]))
            ret[:n_features] += self.alpha * s[:n_features]

            # For the fit intercept case.
            if self.intercept:
                ret[:n_features] += s[-1] * dd_intercept
                ret[-1] = dd_intercept.dot(s[:n_features])
                ret[-1] += d.sum() * s[-1]
            return ret / n_samples

        return _Hs

    @property
    def partial_deriv(self):
        """Note: this will ignore the regularization parameter alpha"""
        @njit(parallel=True)
        def log_deriv(p, y):
            # derivative of logistic loss
            # same as in lightning (with minus sign)
            out = np.zeros_like(p)
            for i in prange(p.size):
                if p[i] < 0:
                    exp_p = np.exp(p[i])
                    out[i] = ((1 - y[i]) * exp_p - y[i]) / (1 + exp_p)
                else:
                    exp_nx = np.exp(-p[i])
                    out[i] = ((1 - y[i]) - y[i] * exp_nx) / (1 + exp_nx)
            return out

        return log_deriv

    @property
    def lipschitz(self):
        s = splinalg.svds(self.A, k=1, return_singular_vectors=False)[0]
        return 0.25 * (s * s) / self.A.shape[0] + self.alpha

    @property
    def max_lipschitz(self):
        from sklearn.utils.extmath import row_norms

        max_squared_sum = row_norms(self.A, squared=True).max()

        return 0.25 * max_squared_sum + self.alpha


class SquareLoss:
    r"""Squared loss.

  The Squared loss is defined as

  .. math::
      \frac{1}{2n}\|A x - b\|^2 + \frac{1}{2} \alpha \|x\|^2

  where :math:`\|\cdot\|` is the euclidean norm.
  """

    def __init__(self, A, b, alpha=0):
        if A is None:
            A = sparse.eye(b.size, b.size, format="csr")
        self.b = b
        self.alpha = alpha
        self.A = A
        self.name = "square"

    def __call__(self, x):
        z = safe_sparse_dot(self.A, x, dense_output=True).ravel() - self.b
        pen = self.alpha * safe_sparse_dot(x.T, x, dense_output=True).ravel()[0]
        return 0.5 * (z * z).mean() + 0.5 * pen

    def f_grad(self, x, return_gradient=True):
        z = safe_sparse_dot(self.A, x, dense_output=True).ravel() - self.b
        pen = self.alpha * safe_sparse_dot(x.T, x, dense_output=True).ravel()[0]
        loss = 0.5 * (z * z).mean() + 0.5 * pen
        if not return_gradient:
            return loss
        grad = safe_sparse_add(self.A.T.dot(z) / self.A.shape[0], self.alpha * x.T)
        return loss, np.asarray(grad).ravel()

    @property
    def partial_deriv(self):
        @njit
        def square_deriv(p, y):
            return p - y
        return square_deriv

    @property
    def lipschitz(self):
        s = splinalg.svds(self.A, k=1, return_singular_vectors=False)[0]
        return (s * s) / self.A.shape[0] + self.alpha

    @property
    def max_lipschitz(self):
        from sklearn.utils.extmath import row_norms

        max_squared_sum = row_norms(self.A, squared=True).max()

        return max_squared_sum + self.alpha


def _as_2d_float64(values, name):
    array = np.asarray(values)
    if array.ndim != 2:
        raise ValueError("%s must be a 2-dimensional array" % name)
    if not np.issubdtype(array.dtype, np.floating) or array.dtype != np.float64:
        array = array.astype(np.float64)
    return array


def _prepare_distillation_inputs(logits, targets, sample_weight=None):
    logit_array = np.asarray(logits)
    if logit_array.ndim == 1:
        logit_array = logit_array[:, np.newaxis]
    if logit_array.ndim != 2:
        raise ValueError("logits must be a 1- or 2-dimensional array")
    if (
        not np.issubdtype(logit_array.dtype, np.floating)
        or logit_array.dtype != np.float64
    ):
        logit_array = logit_array.astype(np.float64)

    n_samples, n_classes = logit_array.shape
    target_array = np.asarray(targets)
    if target_array.ndim == 1:
        if target_array.shape[0] != n_samples:
            raise ValueError(
                "targets and logits must contain the same number of samples"
            )
        if np.issubdtype(target_array.dtype, np.integer):
            if np.any(target_array < 0) or np.any(target_array >= n_classes):
                raise ValueError("integer targets must be valid class indices")
            one_hot = np.zeros_like(logit_array)
            one_hot[np.arange(n_samples), target_array] = 1.0
            target_array = one_hot
        else:
            target_array = np.column_stack((1.0 - target_array, target_array))
    target_array = _as_2d_float64(target_array, "targets")
    if target_array.shape != logit_array.shape:
        raise ValueError("targets and logits must have the same shape")
    if np.any(target_array < 0):
        raise ValueError("targets cannot contain negative values")

    if sample_weight is None:
        weight_array = np.ones(n_samples, dtype=np.float64)
    else:
        weight_array = np.asarray(sample_weight, dtype=np.float64).ravel()
        if weight_array.shape != (n_samples,):
            raise ValueError("sample_weight must have one entry per sample")
        if np.any(weight_array < 0):
            raise ValueError("sample_weight cannot contain negative values")

    return logit_array, target_array, weight_array


def _softmax_cross_entropy_sums(logits, targets, sample_weight=None):
    logit_array, target_array, weight_array = _prepare_distillation_inputs(
        logits, targets, sample_weight
    )
    n_samples, n_classes = logit_array.shape
    if (
        np.isfinite(logit_array).all()
        and np.isfinite(target_array).all()
        and np.isfinite(weight_array).all()
        and np.all(weight_array > 0)
        and np.all(target_array > 0)
    ):
        target_mass = target_array.sum(axis=1, keepdims=True)
        normalized_targets = target_array / target_mass
        shifted = logit_array - logit_array.max(axis=1, keepdims=True)
        exp_shifted = np.exp(shifted)
        normalizer = exp_shifted.sum(axis=1, keepdims=True)
        log_probabilities = shifted - np.log(normalizer)
        probabilities = exp_shifted / normalizer
        row_loss = -np.sum(normalized_targets * log_probabilities, axis=1)
        residual = probabilities - normalized_targets
        mass = np.longdouble(weight_array).sum()
        weighted_residual = residual * weight_array[:, np.newaxis]
        loss_sum = np.longdouble(row_loss * weight_array).sum()
        gradient_sum = weighted_residual.sum(axis=0)
        return (
            loss_sum,
            gradient_sum,
            mass,
            np.ones(n_samples, dtype=bool),
            residual,
        )

    valid = (
        np.isfinite(logit_array).all(axis=1)
        & np.isfinite(target_array).all(axis=1)
        & np.isfinite(weight_array)
        & (target_array.sum(axis=1) > 0)
    )
    valid_logits = logit_array[valid]
    valid_targets = target_array[valid].copy()
    valid_weights = weight_array[valid]
    valid_targets /= valid_targets.sum(axis=1, keepdims=True)

    if valid_logits.shape[0] == 0:
        return (
            np.longdouble(0.0),
            np.zeros(n_classes, dtype=np.float64),
            np.longdouble(0.0),
            valid,
            np.zeros((n_samples, n_classes), dtype=np.float64),
        )

    shifted = valid_logits - valid_logits.max(axis=1, keepdims=True)
    log_normalizer = np.log(np.exp(shifted).sum(axis=1, keepdims=True))
    log_probabilities = shifted - log_normalizer
    probabilities = np.exp(log_probabilities)
    row_loss = -np.sum(valid_targets * log_probabilities, axis=1)
    residual = probabilities - valid_targets

    mass = np.longdouble(valid_weights).sum()
    loss_sum = np.longdouble(row_loss * valid_weights).sum()
    gradient_sum = (residual * valid_weights[:, np.newaxis]).sum(axis=0)
    sample_residual = np.zeros((n_samples, n_classes), dtype=np.float64)
    sample_residual[valid] = residual
    return loss_sum, gradient_sum, mass, valid, sample_residual


def softmax_cross_entropy(
    logits, targets, sample_weight=None, reduction="mean", return_gradient=False
):
    """Compute stable weighted soft-label softmax cross-entropy."""
    if reduction not in ("none", "sum", "mean"):
        raise ValueError("reduction must be 'none', 'sum' or 'mean'")
    logit_array, target_array, weight_array = _prepare_distillation_inputs(
        logits, targets, sample_weight
    )

    if reduction == "none":
        shifted = logit_array - logit_array.max(axis=1, keepdims=True)
        log_probabilities = shifted - np.log(
            np.exp(shifted).sum(axis=1, keepdims=True)
        )
        row_loss = -np.sum(target_array * log_probabilities, axis=1)
        if not return_gradient:
            return row_loss
        return row_loss, np.exp(log_probabilities) - target_array

    loss_sum, gradient_sum, mass, _, _ = _softmax_cross_entropy_sums(
        logit_array, target_array, weight_array
    )
    if reduction == "sum":
        loss = loss_sum
        gradient = gradient_sum
    elif mass == 0:
        loss = np.longdouble(0.0)
        gradient = np.zeros(gradient_sum.shape[0], dtype=np.float64)
    else:
        loss = loss_sum / mass
        gradient = gradient_sum / mass

    if not return_gradient:
        return loss
    return loss, gradient


class DistillationLoss:
    r"""Soft-label softmax cross-entropy with optional sample weights.

    ``A`` has shape ``(n_samples, n_classes, n_features)`` and maps a
    coefficient vector to one logit per sample and class. Rows of ``targets``
    are soft-label probability vectors and are normalized when their positive
    mass is not one.
    """

    def __init__(self, A, targets, sample_weight=None, alpha=0.0):
        target_array = _as_2d_float64(targets, "targets")
        n_samples, n_classes = target_array.shape
        placeholder_logits = np.zeros((n_samples, n_classes), dtype=np.float64)
        _, target_array, weight_array = _prepare_distillation_inputs(
            placeholder_logits, target_array, sample_weight
        )
        if A.ndim != 3 or A.shape[:2] != (n_samples, n_classes):
            raise ValueError("A and targets must contain the same number of samples")
        if alpha < 0:
            raise ValueError("alpha cannot be negative")
        self.A = A
        self.targets = target_array
        self.sample_weight = weight_array
        self.alpha = alpha
        self.n_classes = n_classes
        self.intercept = False

    def __call__(self, x):
        return self.f_grad(x, return_gradient=False)

    def f_grad(self, x, return_gradient=True):
        x = np.asarray(x, dtype=np.float64).ravel()
        n_samples, n_classes, n_features = self.A.shape
        if x.shape[0] != n_features:
            raise ValueError("x must have one entry per feature")
        logits = np.einsum("ncf,f->nc", self.A, x)
        (
            loss_sum,
            gradient_sum,
            mass,
            valid,
            sample_residual,
        ) = _softmax_cross_entropy_sums(
            logits, self.targets, self.sample_weight
        )
        penalty = x.dot(x)
        loss = np.float64(loss_sum / mass if mass > 0 else 0.0)
        loss += 0.5 * self.alpha * penalty

        if not return_gradient:
            return loss

        if mass == 0:
            sample_gradient = np.zeros((n_samples, n_classes), dtype=np.float64)
        else:
            sample_gradient = np.zeros((n_samples, n_classes), dtype=np.float64)
            sample_gradient[valid] = sample_residual[valid] * (
                self.sample_weight[valid, np.newaxis] / np.float64(mass)
            )
        grad = np.einsum("ncf,nc->f", self.A, sample_gradient)
        grad += self.alpha * x
        return loss, grad


class DistillationAccumulator:
    """Accumulate weighted distillation batches using total effective mass."""

    def __init__(self, n_classes):
        self.n_classes = n_classes
        self.loss_sum = np.longdouble(0.0)
        self.gradient_sum = np.zeros(n_classes, dtype=np.float64)
        self.mass = np.longdouble(0.0)

    def update(self, logits, targets, sample_weight=None):
        loss_sum, gradient_sum, mass, _, _ = _softmax_cross_entropy_sums(
            logits, targets, sample_weight
        )
        self.loss_sum += loss_sum
        self.gradient_sum += gradient_sum
        self.mass += mass
        return self

    def aggregate(self, return_gradient=True):
        if not return_gradient:
            if self.mass == 0:
                return np.float64(0.0)
            return np.float64(self.loss_sum / self.mass)
        if self.mass == 0:
            return np.float64(0.0), np.zeros(self.n_classes, dtype=np.float64)
        return (
            np.float64(self.loss_sum / self.mass),
            np.asarray(self.gradient_sum / self.mass, dtype=np.float64),
        )


class HuberLoss:
    """Huber loss"""

    def __init__(self, A, b, alpha=0, delta=1):
        self.delta = delta
        self.A = A
        self.b = b
        self.alpha = alpha
        self.name = "huber"

    def __call__(self, x):
        return self.f_grad(x, return_gradient=False)

    def f_grad(self, x, return_gradient=True):
        z = safe_sparse_dot(self.A, x, dense_output=True).ravel() - self.b
        idx = np.abs(z) < self.delta
        loss = 0.5 * np.sum(z[idx] * z[idx])
        loss += np.sum(self.delta * (np.abs(z[~idx]) - 0.5 * self.delta))
        loss = (
            loss / z.size
            + 0.5 * self.alpha * safe_sparse_dot(x.T, x, dense_output=True).ravel()[0]
        )
        if not return_gradient:
            return loss
        grad = self.A[idx].T.dot(z[idx]) / self.A.shape[0] + self.alpha * x.T
        grad = np.asarray(grad)
        grad += self.A[~idx].T.dot(self.delta * np.sign(z[~idx])) / self.A.shape[0]
        return loss, np.asarray(grad).ravel()

    @property
    def lipschitz(self):
        s = splinalg.svds(self.A, k=1, return_singular_vectors=False)[0]
        return (s * s) / self.A.shape[0] + self.alpha
