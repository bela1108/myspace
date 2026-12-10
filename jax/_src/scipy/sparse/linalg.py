# Copyright 2020 The JAX Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.


from dataclasses import dataclass, replace as replace_dataclass
from functools import partial, reduce
import operator
from typing import Any

from jax._src import api
from jax._src import dtypes
from jax._src import lax
from jax._src import numpy as jnp
from jax._src.lax import lax as lax_internal
from jax._src.numpy import einsum as jnp_einsum
from jax._src.numpy import ufuncs
from jax._src.scipy import linalg as jsp_linalg
from jax._src.tree_util import (
    Partial,
    register_dataclass,
    tree_leaves,
    tree_map,
    tree_reduce,
    tree_structure,
)
from jax._src.typing import Array, ArrayLike
from jax._src.util import safe_map as map
import numpy as np


_dot = partial(jnp.dot, precision=lax.Precision.HIGHEST)
_vdot = partial(jnp.vdot, precision=lax.Precision.HIGHEST)
_einsum = partial(jnp_einsum.einsum, precision=lax.Precision.HIGHEST)


# aliases for working with pytrees
def _vdot_real_part(x, y):
  """Vector dot-product guaranteed to have a real valued result despite
     possibly complex input. Thus neglects the real-imaginary cross-terms.
     The result is a real float.
  """
  # all our uses of vdot() in CG are for computing an operator of the form
  #  z^H M z
  #  where M is positive definite and Hermitian, so the result is
  # real valued:
  # https://en.wikipedia.org/wiki/Definiteness_of_a_matrix#Definitions_for_complex_matrices
  result = _vdot(x.real, y.real)
  if jnp.iscomplexobj(x) or jnp.iscomplexobj(y):
    result += _vdot(x.imag, y.imag)
  return result


def _vdot_real_tree(x, y):
  return sum(tree_leaves(tree_map(_vdot_real_part, x, y)))


def _vdot_tree(x, y) -> ArrayLike:
  return sum(tree_leaves(tree_map(partial(
    jnp.vdot, precision=lax.Precision.HIGHEST), x, y)))


def _norm(x):
  xs = tree_leaves(x)
  return jnp.sqrt(sum(map(_vdot_real_part, xs, xs)))


def _mul(scalar, tree):
  return tree_map(partial(operator.mul, scalar), tree)


_add = partial(tree_map, operator.add)
_sub = partial(tree_map, operator.sub)
_dot_tree = partial(tree_map, _dot)


@Partial
def _identity(x):
  return x


class GMRESStatus:
  """Stable status codes returned by stateful GMRES solves."""

  CONVERGED = 0
  BUDGET_EXHAUSTED = 1
  NUMERICAL_FAILURE = -1

  @classmethod
  def name(cls, status):
    status = int(status)
    if status == cls.CONVERGED:
      return 'converged'
    if status == cls.BUDGET_EXHAUSTED:
      return 'budget_exhausted'
    if status == cls.NUMERICAL_FAILURE:
      return 'numerical_failure'
    return f'unknown_{status}'


@partial(register_dataclass, data_fields=(
    'x', 'residual', 'preconditioned_residual',
    'unit_preconditioned_residual', 'residual_norm',
    'preconditioned_norm', 'restart_count', 'arnoldi_steps',
    'matvec_count', 'status', 'tolerance',
), meta_fields=())
@dataclass(frozen=True)
class GMRESState:
  """Verified, resumable GMRES progress for one linear system."""

  x: Any
  residual: Any
  preconditioned_residual: Any
  unit_preconditioned_residual: Any
  residual_norm: Array
  preconditioned_norm: Array
  restart_count: Array
  arnoldi_steps: Array
  matvec_count: Array
  status: Array
  tolerance: Array


@partial(register_dataclass, data_fields=('state',),
          meta_fields=('item_id',))
@dataclass(frozen=True)
class GMRESResult:
  """A GMRES solution together with its independently verified status."""

  state: GMRESState
  item_id: Any = None

  @property
  def x(self):
    return self.state.x

  @property
  def status(self):
    return self.state.status

  @property
  def info(self):
    return self.state.status

  @property
  def residual_norm(self):
    return self.state.residual_norm

  @property
  def restart_count(self):
    return self.state.restart_count

  @property
  def arnoldi_steps(self):
    return self.state.arnoldi_steps

  @property
  def matvec_count(self):
    return self.state.matvec_count

  def status_name(self):
    return GMRESStatus.name(self.state.status)


@dataclass(frozen=True)
class GMRESBatchResult:
  """Aligned GMRES results. IDs preserve caller-provided identities."""

  results: tuple[GMRESResult, ...]
  ids: tuple[Any, ...]

  def __iter__(self):
    return iter(self.results)

  def __len__(self):
    return len(self.results)

  def __getitem__(self, index):
    return self.results[index]

  def by_id(self, item_id):
    for result, candidate_id in zip(self.results, self.ids):
      if candidate_id == item_id:
        return result
    raise KeyError(item_id)

  def ordered(self, ids):
    return tuple(self.by_id(item_id) for item_id in ids)


def _normalize_matvec(f):
  """Normalize an argument for computing matrix-vector products."""
  if callable(f):
    return f
  elif isinstance(f, (np.ndarray, Array)):
    if f.ndim != 2 or f.shape[0] != f.shape[1]:
      raise ValueError(
          f'linear operator must be a square matrix, but has shape: {f.shape}')
    return partial(_dot, f)
  elif hasattr(f, '__matmul__'):
    if hasattr(f, 'shape') and len(f.shape) != 2 or f.shape[0] != f.shape[1]:
      raise ValueError(
          f'linear operator must be a square matrix, but has shape: {f.shape}')
    return partial(operator.matmul, f)
  else:
    raise TypeError(
        f'linear operator must be either a function or ndarray: {f}')


def _max_abs_exponent(tree):
  leaves = [x for x in tree_leaves(tree) if np.size(x) > 0]
  if not leaves:
    return np.int32(0)
  min_i32 = np.int32(np.iinfo(np.int32).min)
  exps = []
  finites = []
  for x in leaves:
    leaf_max = jnp.max(jnp.abs(x.real))
    if jnp.iscomplexobj(x):
      leaf_max = jnp.maximum(leaf_max, jnp.max(jnp.abs(x.imag)))
    m, e = ufuncs.frexp(leaf_max)
    finites.append(jnp.isfinite(m))
    exps.append(jnp.where(m > 0, e, min_i32))
  exp = reduce(jnp.maximum, exps)
  finite = reduce(jnp.logical_and, finites)
  return jnp.where(finite & (exp > min_i32), exp, np.int32(0))


def _ldexp_tree(tree, exp):
  def scale_leaf(x):
    dtype = dtypes.dtype(x)
    weak_type = dtypes.is_weakly_typed(x)
    if dtypes.issubdtype(dtype, np.complexfloating):
      out = lax.complex(ufuncs.ldexp(x.real, exp), ufuncs.ldexp(x.imag, exp))
    else:
      out = ufuncs.ldexp(x, exp)
    return lax_internal._convert_element_type(out, dtype, weak_type)

  return tree_map(scale_leaf, tree)


def _cg_solve(A, b, x0=None, *, maxiter, tol=1e-5, atol=0.0, M=_identity):
  # Rescale by a power of two so inner products do not underflow or overflow
  # for extreme right-hand side or initial-guess magnitudes (e.g. reverse-mode
  # cotangents), while keeping normal-range arithmetic bitwise identical.
  exp = _max_abs_exponent((b, x0))
  b = _ldexp_tree(b, -exp)
  x0 = _ldexp_tree(x0, -exp)

  # tolerance handling uses the "non-legacy" behavior of scipy.sparse.linalg.cg
  bs = _vdot_real_tree(b, b)
  if isinstance(atol, (int, float, np.floating, np.integer)):
    atol_m, atol_e = np.frexp(atol)
    atol = ufuncs.ldexp(atol_m, atol_e - exp)
  else:
    atol = ufuncs.ldexp(atol, -exp)
  atol = lax_internal._convert_element_type(atol, dtypes.dtype(bs))
  atol2 = jnp.maximum(jnp.square(tol) * bs, jnp.square(atol))

  # https://en.wikipedia.org/wiki/Conjugate_gradient_method#The_preconditioned_conjugate_gradient_method

  def cond_fun(value):
    _, r, gamma, _, k = value
    rs = gamma.real if M is _identity else _vdot_real_tree(r, r)
    return (rs > atol2) & (gamma.real > 0) & (k < maxiter)

  def body_fun(value):
    x, r, gamma, p, k = value
    Ap = A(p)
    pAp = lax_internal._convert_element_type(
        _vdot_real_tree(p, Ap), dtype, weak_type
    )
    alpha = jnp.where(pAp.real > 0, gamma / pAp, 0)
    x_ = _add(x, _mul(alpha, p))
    r_ = _sub(r, _mul(alpha, Ap))
    z_ = M(r_)
    gamma_ = lax_internal._convert_element_type(
        _vdot_real_tree(r_, z_), dtype, weak_type
    )
    gamma_ = jnp.where(pAp.real > 0, gamma_, 0)
    beta_ = gamma_ / gamma
    p_ = _add(z_, _mul(beta_, p))
    return x_, r_, gamma_, p_, k + 1

  r0 = _sub(b, A(x0))
  p0 = z0 = M(r0)
  dtype, weak_type = dtypes.lattice_result_type(*tree_leaves(p0))
  gamma0 = lax_internal._convert_element_type(
      _vdot_real_tree(r0, z0), dtype, weak_type
  )
  initial_value = (x0, r0, gamma0, p0, 0)

  x_final, *_ = lax.while_loop(cond_fun, body_fun, initial_value)

  return _ldexp_tree(x_final, exp)


# aliases for working with pytrees

def _bicgstab_solve(A, b, x0=None, *, maxiter, tol=1e-5, atol=0.0, M=_identity):

  # tolerance handling uses the "non-legacy" behavior of scipy.sparse.linalg.bicgstab
  bs = _vdot_real_tree(b, b)
  atol2 = jnp.maximum(jnp.square(tol) * bs, jnp.square(atol))

  # https://en.wikipedia.org/wiki/Biconjugate_gradient_stabilized_method#Preconditioned_BiCGSTAB

  def cond_fun(value):
    x, r, *_, k = value
    rs = _vdot_real_tree(r, r)
    # the last condition checks breakdown
    return (rs > atol2) & (k < maxiter) & (k >= 0)

  def body_fun(value):
    x, r, rhat, alpha, omega, rho, p, q, k = value
    rho_ = _vdot_tree(rhat, r)
    beta = rho_ / rho * alpha / omega
    p_ = _add(r, _mul(beta, _sub(p, _mul(omega, q))))
    phat = M(p_)
    q_ = A(phat)
    alpha_ = rho_ / _vdot_tree(rhat, q_)
    s = _sub(r, _mul(alpha_, q_))
    exit_early = _vdot_real_tree(s, s) < atol2
    shat = M(s)
    t = A(shat)
    omega_ = _vdot_tree(t, s) / _vdot_tree(t, t)  # make cases?
    x_ = tree_map(partial(jnp.where, exit_early),
                  _add(x, _mul(alpha_, phat)),
                  _add(x, _add(_mul(alpha_, phat), _mul(omega_, shat)))
                  )
    r_ = tree_map(partial(jnp.where, exit_early),
                  s, _sub(s, _mul(omega_, t)))
    k_ = jnp.where((omega_ == 0) | (alpha_ == 0), -11, k + 1)
    k_ = jnp.where((rho_ == 0), -10, k_)
    return x_, r_, rhat, alpha_, omega_, rho_, p_, q_, k_

  r0 = _sub(b, A(x0))
  rho0 = alpha0 = omega0 = lax_internal._convert_element_type(
      1, *dtypes.lattice_result_type(*tree_leaves(b)))
  initial_value = (x0, r0, r0, alpha0, omega0, rho0, r0, r0, 0)

  x_final, *_ = lax.while_loop(cond_fun, body_fun, initial_value)

  return x_final


def _shapes(pytree):
  return map(np.shape, tree_leaves(pytree))


def _isolve(_isolve_solve, A, b, x0=None, *, tol=1e-5, atol=0.0,
            maxiter=None, M=None, check_symmetric=False):
  if x0 is None:
    x0 = tree_map(jnp.zeros_like, b)

  b, x0 = api.device_put((b, x0))

  if maxiter is None:
    size = sum(bi.size for bi in tree_leaves(b))
    maxiter = 10 * size  # copied from scipy

  if M is None:
    M = _identity
  A = _normalize_matvec(A)
  M = _normalize_matvec(M)

  if tree_structure(x0) != tree_structure(b):
    raise ValueError(
        'x0 and b must have matching tree structure: '
        f'{tree_structure(x0)} vs {tree_structure(b)}')

  if _shapes(x0) != _shapes(b):
    raise ValueError(
        'arrays in x0 and b must have matching shapes: '
        f'{_shapes(x0)} vs {_shapes(b)}')

  isolve_solve = partial(
      _isolve_solve, x0=x0, tol=tol, atol=atol, maxiter=maxiter, M=M)
  transpose_solve = partial(
      _isolve_solve,
      x0=tree_map(jnp.zeros_like, x0),
      tol=tol,
      atol=atol,
      maxiter=maxiter,
      M=M,
  )

  # real-valued positive-definite linear operators are symmetric
  def real_valued(x):
    return not issubclass(x.dtype.type, np.complexfloating)
  symmetric = all(map(real_valued, tree_leaves(b))) \
    if check_symmetric else False
  x = lax.custom_linear_solve(
      A,
      b,
      solve=isolve_solve,
      transpose_solve=transpose_solve,
      symmetric=symmetric,
  )
  info = None
  return x, info


def cg(A, b, x0=None, *, tol=1e-5, atol=0.0, maxiter=None, M=None):
  """Use Conjugate Gradient iteration to solve ``Ax = b``.

  The numerics of JAX's ``cg`` should exact match SciPy's ``cg`` (up to
  numerical precision), but note that the interface is slightly different: you
  need to supply the linear operator ``A`` as a function instead of a sparse
  matrix or ``LinearOperator``.

  Derivatives of ``cg`` are implemented via implicit differentiation with
  another ``cg`` solve, rather than by differentiating *through* the solver.
  They will be accurate only if both solves converge.

  Parameters
  ----------
  A: ndarray, function, or matmul-compatible object
      2D array or function that calculates the linear map (matrix-vector
      product) ``Ax`` when called like ``A(x)`` or ``A @ x``. ``A`` must represent
      a hermitian, positive definite matrix, and must return array(s) with the
      same structure and shape as its argument.
  b : array or tree of arrays
      Right hand side of the linear system representing a single vector. Can be
      stored as an array or Python container of array(s) with any shape.

  Returns
  -------
  x : array or tree of arrays
      The converged solution. Has the same structure as ``b``.
  info : jax.Array
      Integer status code: 0 means converged, 1 means the iteration budget was
      exhausted, and -1 means a non-finite numerical result. The status is
      based on the original-equation residual norm norm(b - A x). Use
      gmres_state for the full result and resumable GMRESState.

  Other Parameters
  ----------------
  x0 : array or tree of arrays
      Starting guess for the solution. Must have the same structure as ``b``.
  tol, atol : float, optional
      Tolerances for convergence, ``norm(residual) <= max(tol*norm(b), atol)``.
      We do not implement SciPy's "legacy" behavior, so JAX's tolerance will
      differ from SciPy unless you explicitly pass ``atol`` to SciPy's ``cg``.
  maxiter : integer
      Maximum number of iterations.  Iteration will stop after maxiter
      steps even if the specified tolerance has not been achieved.
  M : ndarray, function, or matmul-compatible object
      Preconditioner for A.  The preconditioner should approximate the
      inverse of A.  Effective preconditioning dramatically improves the
      rate of convergence, which implies that fewer iterations are needed
      to reach a given error tolerance.

  See also
  --------
  scipy.sparse.linalg.cg
  jax.lax.custom_linear_solve
  """
  return _isolve(_cg_solve,
                 A=A, b=b, x0=x0, tol=tol, atol=atol,
                 maxiter=maxiter, M=M, check_symmetric=True)


def _safe_normalize(x, thresh=None):
  """
  Returns the L2-normalized vector (which can be a pytree) x, and optionally
  the computed norm. If the computed norm is less than the threshold `thresh`,
  which by default is the machine precision of x's dtype, it will be
  taken to be 0, and the normalized x to be the zero vector.
  """
  norm = _norm(x)
  dtype, weak_type = dtypes.lattice_result_type(*tree_leaves(x))
  if thresh is None:
    thresh = dtypes.finfo(norm.dtype).eps
  thresh = thresh.astype(dtype).real

  use_norm = norm > thresh

  norm_cast = lax_internal._convert_element_type(norm, dtype, weak_type)
  normalized_x = tree_map(lambda y: jnp.where(use_norm, y / norm_cast, 0.0), x)
  norm = jnp.where(use_norm, norm, 0.0)
  return normalized_x, norm


def _project_on_columns(A, v):
  """
  Returns A.T.conj() @ v.
  """
  v_proj = tree_map(
      lambda X, y: _einsum("...n,...->n", X.conj(), y), A, v,
  )
  return tree_reduce(operator.add, v_proj)


def _iterative_classical_gram_schmidt(Q, x, xnorm, max_iterations=2):
  """
  Orthogonalize x against the columns of Q. The process is repeated
  up to `max_iterations` times, or fewer if the condition
  ||r|| < (1/sqrt(2)) ||x|| is met earlier (see below for the meaning
  of r and x).

  Parameters
  ----------
  Q : array or tree of arrays
      A matrix of orthonormal columns.
  x : array or tree of arrays
      A vector. It will be replaced with a new vector q which is orthonormal
      to the columns of Q, such that x in span(col(Q), q).
  xnorm : float
      Norm of x.

  Returns
  -------
  q : array or tree of arrays
      A unit vector, orthonormal to each column of Q, such that
      x in span(col(Q), q).
  r : array
      Stores the overlaps of x with each vector in Q.
  """
  # "twice is enough"
  # http://slepc.upv.es/documentation/reports/str1.pdf

  # TODO(shoyer): consider switching to only one iteration, like SciPy?

  # This assumes that Q's leaves all have the same dimension in the last
  # axis.
  Q0 = tree_leaves(Q)[0]
  r = jnp.zeros(Q0.shape[-1], dtype=Q0.dtype)
  q = x
  xnorm_scaled = xnorm / jnp.sqrt(2.0)

  def body_function(carry):
    k, q, r, qnorm_scaled = carry
    h = _project_on_columns(Q, q)
    Qh = tree_map(lambda X: _dot(X, h), Q)
    q = _sub(q, Qh)
    r = _add(r, h)

    def qnorm_cond(carry):
      k, not_done, _, _ = carry
      return jnp.logical_and(not_done, k < (max_iterations - 1))

    def qnorm(carry):
      k, _, q, qnorm_scaled = carry
      _, qnorm = _safe_normalize(q)
      qnorm_scaled = qnorm / jnp.sqrt(2.0)
      return (k, False, q, qnorm_scaled)

    init = (k, True, q, qnorm_scaled)
    _, _, q, qnorm_scaled = lax.while_loop(qnorm_cond, qnorm, init)
    return (k + 1, q, r, qnorm_scaled)

  def cond_function(carry):
    k, _, r, qnorm_scaled = carry
    _, rnorm = _safe_normalize(r)
    return jnp.logical_and(k < (max_iterations - 1), rnorm < qnorm_scaled)

  k, q, r, qnorm_scaled = body_function((0, q, r, xnorm_scaled))
  k, q, r, _ = lax.while_loop(cond_function, body_function,
                              (k, q, r, qnorm_scaled))
  return q, r


def _kth_arnoldi_iteration(k, A, M, V, H):
  """
  Performs a single (the k'th) step of the Arnoldi process. Thus,
  adds a new orthonormalized Krylov vector A(M(V[:, k])) to V[:, k+1],
  and that vectors overlaps with the existing Krylov vectors to
  H[k, :]. The tolerance 'tol' sets the threshold at which an invariant
  subspace is declared to have been found, in which case in which case the new
  vector is taken to be the zero vector.
  """
  dtype, _ = dtypes.lattice_result_type(*tree_leaves(V))
  eps = dtypes.finfo(dtype).eps

  v = tree_map(lambda x: x[..., k], V)  # Gets V[:, k]
  v = M(A(v))
  _, v_norm_0 = _safe_normalize(v)
  v, h = _iterative_classical_gram_schmidt(V, v, v_norm_0, max_iterations=2)

  tol = eps * v_norm_0
  unit_v, v_norm_1 = _safe_normalize(v, thresh=tol)
  V = tree_map(lambda X, y: X.at[..., k + 1].set(y), V, unit_v)

  h = h.at[k + 1].set(v_norm_1.astype(dtype))
  H = H.at[k, :].set(h)
  breakdown = v_norm_1 == 0.
  return V, H, breakdown


def _rotate_vectors(H, i, cs, sn):
  x1 = H[i]
  y1 = H[i + 1]
  x2 = cs.conj() * x1 - sn.conj() * y1
  y2 = sn * x1 + cs * y1
  H = H.at[i].set(x2)
  H = H.at[i + 1].set(y2)
  return H


def _givens_rotation(a, b):
  b_zero = abs(b) == 0
  a_lt_b = abs(a) < abs(b)
  t = -jnp.where(a_lt_b, a, b) / jnp.where(a_lt_b, b, a)
  r = lax.rsqrt(1 + abs(t) ** 2).astype(t.dtype)
  cs = jnp.where(b_zero, 1, jnp.where(a_lt_b, r * t, r))
  sn = jnp.where(b_zero, 0, jnp.where(a_lt_b, r, r * t))
  return cs, sn


def _apply_givens_rotations(H_row, givens, k):
  """
  Applies the Givens rotations stored in the vectors cs and sn to the vector
  H_row. Then constructs and applies a new Givens rotation that eliminates
  H_row's k'th element.
  """
  # This call successively applies each of the
  # Givens rotations stored in givens[:, :k] to H_col.

  def apply_ith_rotation(i, H_row):
    return _rotate_vectors(H_row, i, *givens[i, :])
  R_row = lax.fori_loop(0, k, apply_ith_rotation, H_row)

  givens_factors = _givens_rotation(R_row[k], R_row[k + 1])
  givens = givens.at[k, :].set(givens_factors)
  R_row = _rotate_vectors(R_row, k, *givens_factors)
  return R_row, givens


def _gmres_incremental(A, b, x0, unit_residual, residual_norm, ptol, restart, M):
  """
  Implements a single restart of GMRES. The restart-dimensional Krylov subspace
  K(A, x0) = span(A(x0), A@x0, A@A@x0, ..., A^restart @ x0) is built, and the
  projection of the true solution into this subspace is returned.

  This implementation builds the QR factorization during the Arnoldi process.
  """
  # https://www-users.cs.umn.edu/~saad/Calais/PREC.pdf

  V = tree_map(
      lambda x: jnp.pad(x[..., None], ((0, 0),) * x.ndim + ((0, restart),)),
      unit_residual,
  )
  dtype = dtypes.result_type(*tree_leaves(b))
  # use eye() to avoid constructing a singular matrix in case of early
  # termination
  R = jnp.eye(restart, restart + 1, dtype=dtype)

  givens = jnp.zeros((restart, 2), dtype=dtype)
  beta_vec = jnp.zeros((restart + 1), dtype=dtype)
  beta_vec = beta_vec.at[0].set(residual_norm.astype(dtype))

  def loop_cond(carry):
    k, err, _, _, _, _ = carry
    return jnp.logical_and(k < restart, err > ptol)

  def arnoldi_qr_step(carry):
    k, _, V, R, beta_vec, givens = carry
    V, H, _ = _kth_arnoldi_iteration(k, A, M, V, R)
    R_row, givens = _apply_givens_rotations(H[k, :], givens, k)
    R = R.at[k, :].set(R_row)
    beta_vec = _rotate_vectors(beta_vec, k, *givens[k, :])
    err = abs(beta_vec[k + 1])
    return k + 1, err, V, R, beta_vec, givens

  carry = (0, residual_norm, V, R, beta_vec, givens)
  carry = lax.while_loop(loop_cond, arnoldi_qr_step, carry)
  k, residual_norm, V, R, beta_vec, _ = carry

  y = jsp_linalg.solve_triangular(R[:, :-1].T, beta_vec[:-1])
  dx = tree_map(lambda X: _dot(X[..., :-1], y), V)

  x = _add(x0, dx)
  r_original = _sub(b, A(x))
  preconditioned_residual = M(r_original)
  unit_residual, residual_norm = _safe_normalize(
      preconditioned_residual)
  # TODO(shoyer): "Inner loop tolerance control" on ptol, like SciPy
  return (x, unit_residual, residual_norm, r_original,
          preconditioned_residual, k)


def _lstsq(a, b):
  # faster than jsp_linalg.lstsq
  a2 = _dot(a.T.conj(), a)
  b2 = _dot(a.T.conj(), b)
  return jsp_linalg.solve(a2, b2, assume_a='pos')


def _gmres_batched(A, b, x0, unit_residual, residual_norm, ptol, restart, M):
  """
  Implements a single restart of GMRES. The ``restart``-dimensional Krylov
  subspace
  K(A, x0) = span(A(x0), A@x0, A@A@x0, ..., A^restart @ x0) is built, and the
  projection of the true solution into this subspace is returned.

  This implementation solves a dense linear problem instead of building
  a QR factorization during the Arnoldi process.
  """
  del ptol  # unused
  # https://www-users.cs.umn.edu/~saad/Calais/PREC.pdf
  V = tree_map(
      lambda x: jnp.pad(x[..., None], ((0, 0),) * x.ndim + ((0, restart),)),
      unit_residual,
  )
  dtype, weak_type = dtypes.lattice_result_type(*tree_leaves(b))
  H = lax_internal._convert_element_type(
      jnp.eye(restart, restart + 1, dtype=dtype), weak_type=weak_type)

  def loop_cond(carry):
    _, _, breakdown, k = carry
    return jnp.logical_and(k < restart, jnp.logical_not(breakdown))

  def arnoldi_process(carry):
    V, H, _, k = carry
    V, H, breakdown = _kth_arnoldi_iteration(k, A, M, V, H)
    return V, H, breakdown, k + 1

  carry = (V, H, False, 0)
  V, H, _, k = lax.while_loop(loop_cond, arnoldi_process, carry)

  beta_vec = jnp.zeros_like(H, shape=(restart + 1,)).at[0].set(residual_norm.astype(dtype))
  y = _lstsq(H.T, beta_vec)
  dx = tree_map(lambda X: _dot(X[..., :-1], y), V)

  x = _add(x0, dx)

  r_original = _sub(b, A(x))
  preconditioned_residual = M(r_original)
  unit_residual, residual_norm = _safe_normalize(
      preconditioned_residual)
  return (x, unit_residual, residual_norm, r_original,
          preconditioned_residual, k)


def _gmres_run_state(A, b, x0, *, tol, atol, restart, maxiter, M,
                    gmres_func, state=None):
  """Run GMRES restart cycles and return verified resumable state.

  The state stores the original-equation residual and the preconditioned
  Krylov carry. Resuming from it reuses the final A product from the prior
  segment instead of recomputing that product.
  """
  b_norm = _norm(b)
  tolerance_dtype = dtypes.dtype(b_norm)
  residual_tol = jnp.maximum(
      jnp.asarray(tol, dtype=tolerance_dtype) * b_norm,
      jnp.asarray(atol, dtype=tolerance_dtype))

  preconditioned_b_norm = _norm(M(b))
  tiny = dtypes.finfo(tolerance_dtype).tiny
  safe_b_norm = jnp.maximum(
      b_norm, jnp.asarray(tiny, dtype=tolerance_dtype))
  inner_tol = preconditioned_b_norm * jnp.minimum(
      1.0, residual_tol / safe_b_norm)

  def count_scalar(value):
    return jnp.asarray(value, dtype=np.int32)

  if state is None:
    r0 = _sub(b, A(x0))
    z0 = M(r0)
    unit_z0, z_norm0 = _safe_normalize(z0)
    initial_state = GMRESState(
        x=x0,
        residual=r0,
        preconditioned_residual=z0,
        unit_preconditioned_residual=unit_z0,
        residual_norm=_norm(r0),
        preconditioned_norm=z_norm0,
        restart_count=count_scalar(0),
        arnoldi_steps=count_scalar(0),
        matvec_count=count_scalar(1),
        status=count_scalar(GMRESStatus.BUDGET_EXHAUSTED),
        tolerance=residual_tol,
    )
  else:
    initial_state = replace_dataclass(state, tolerance=residual_tol)

  def cond_fun(current):
    converged = current.residual_norm <= current.tolerance
    finite = jnp.isfinite(current.residual_norm)
    has_budget = current.restart_count < maxiter
    return jnp.logical_and(
        jnp.logical_and(jnp.logical_not(converged), finite), has_budget)

  def body_fun(current):
    (x_new, unit_z_new, z_norm_new, r_new, z_new,
     arnoldi_steps) = gmres_func(
         A, b, current.x, current.unit_preconditioned_residual,
         current.preconditioned_norm, inner_tol, restart, M)
    return replace_dataclass(
        current,
        x=x_new,
        residual=r_new,
        preconditioned_residual=z_new,
        unit_preconditioned_residual=unit_z_new,
        residual_norm=_norm(r_new),
        preconditioned_norm=z_norm_new,
        restart_count=current.restart_count + count_scalar(1),
        arnoldi_steps=current.arnoldi_steps + arnoldi_steps,
        matvec_count=(
            current.matvec_count + arnoldi_steps + count_scalar(1)),
    )

  final_state = lax.while_loop(cond_fun, body_fun, initial_state)
  finite = jnp.isfinite(final_state.residual_norm)
  converged = final_state.residual_norm <= final_state.tolerance
  status = lax.select(
      finite,
      lax.select(
          converged,
          jnp.int32(GMRESStatus.CONVERGED),
          jnp.int32(GMRESStatus.BUDGET_EXHAUSTED)),
      jnp.int32(GMRESStatus.NUMERICAL_FAILURE),
  )
  return replace_dataclass(final_state, status=status)


def gmres(A, b, x0=None, *, tol=1e-5, atol=0.0, restart=20, maxiter=None,
          M=None, solve_method='batched', state=None,
          return_state=False):
  """
  GMRES solves the linear system A x = b for x, given A and b.

  A is specified as a function performing A(vi) -> vf = A @ vi, and in principle
  need not have any particular special properties, such as symmetry. However,
  convergence is often slow for nearly symmetric operators.

  Parameters
  ----------
  A: ndarray, function, or matmul-compatible object
      2D array or function that calculates the linear map (matrix-vector
      product) ``Ax`` when called like ``A(x)`` or ``A @ x``. ``A``
      must return array(s) with the same structure and shape as its argument.
  b : array or tree of arrays
      Right hand side of the linear system representing a single vector. Can be
      stored as an array or Python container of array(s) with any shape.

  Returns
  -------
  x : array or tree of arrays
      The converged solution. Has the same structure as ``b``.
  info : None
      Placeholder for convergence information. In the future, JAX will report
      the number of iterations when convergence is not achieved, like SciPy.

  Other Parameters
  ----------------
  x0 : array or tree of arrays, optional
      Starting guess for the solution. Must have the same structure as ``b``.
      If this is unspecified, zeroes are used.
  tol, atol : float, optional
      Tolerances for convergence, ``norm(residual) <= max(tol*norm(b), atol)``.
      We do not implement SciPy's "legacy" behavior, so JAX's tolerance will
      differ from SciPy unless you explicitly pass ``atol`` to SciPy's ``gmres``.
  restart : integer, optional
      Size of the Krylov subspace ("number of iterations") built between
      restarts. GMRES works by approximating the true solution x as its
      projection into a Krylov space of this dimension - this parameter
      therefore bounds the maximum accuracy achievable from any guess
      solution. Larger values increase both number of iterations and iteration
      cost, but may be necessary for convergence. The algorithm terminates
      early if convergence is achieved before the full subspace is built.
      Default is 20.
  maxiter : integer
      Maximum number of times to rebuild the size-``restart`` Krylov space
      starting from the solution found at the last iteration. If GMRES
      halts or is very slow, decreasing this parameter may help.
      Default is infinite.
  M : ndarray, function, or matmul-compatible object
      Preconditioner for A.  The preconditioner should approximate the
      inverse of A.  Effective preconditioning dramatically improves the
      rate of convergence, which implies that fewer iterations are needed
      to reach a given error tolerance.
  solve_method : 'incremental' or 'batched'
      The 'incremental' solve method builds a QR decomposition for the Krylov
      subspace incrementally during the GMRES process using Givens rotations.
      This improves numerical stability and gives a free estimate of the
      residual norm that allows for early termination within a single "restart".
      In contrast, the 'batched' solve method solves the least squares problem
      from scratch at the end of each GMRES iteration. It does not allow for
      early termination, but has much less overhead on GPUs.
  state : GMRESState, optional
      Verified state from a prior gmres_state call. When supplied, maxiter is
      the cumulative restart budget and the stored original residual is reused,
      avoiding the previous segment's final A product.
  return_state : bool, optional
      If true, return a GMRESResult instead of the legacy (x, info) tuple.

  See also
  --------
  scipy.sparse.linalg.gmres
  jax.lax.custom_linear_solve
  gmres_state
  continue_gmres
  batch_gmres
  """

  if x0 is None:
    x0 = state.x if state is not None else tree_map(jnp.zeros_like, b)
  if M is None:
    M = _identity
  A = _normalize_matvec(A)
  M = _normalize_matvec(M)

  b, x0 = api.device_put((b, x0))
  size = sum(bi.size for bi in tree_leaves(b))

  if maxiter is None:
    maxiter = 10 * size  # copied from scipy
  if not isinstance(restart, (int, np.integer)) or restart <= 0:
    raise ValueError('restart must be a positive integer')
  if not isinstance(maxiter, (int, np.integer)) or maxiter < 0:
    raise ValueError('maxiter must be a non-negative integer')
  restart = min(int(restart), size)
  maxiter = int(maxiter)

  if tree_structure(x0) != tree_structure(b):
    raise ValueError(
        'x0 and b must have matching tree structure: '
        f'{tree_structure(x0)} vs {tree_structure(b)}')

  if solve_method == 'incremental':
    gmres_func = _gmres_incremental
  elif solve_method == 'batched':
    gmres_func = _gmres_batched
  else:
    raise ValueError(f"invalid solve_method {solve_method}, must be either "
                     "'incremental' or 'batched'")

  state_out = _gmres_run_state(
      A, b, x0, tol=tol, atol=atol, restart=restart, maxiter=maxiter,
      M=M, gmres_func=gmres_func, state=state)
  if return_state:
    return GMRESResult(state_out)
  return state_out.x, state_out.status


def gmres_state(A, b, x0=None, *, state=None, item_id=None, tol=1e-5,
                atol=0.0, restart=20, maxiter=None, M=None,
                solve_method='batched'):
  """Run GMRES and return a verified GMRESResult."""
  result = gmres(
      A, b, x0, state=state, tol=tol, atol=atol, restart=restart,
      maxiter=maxiter, M=M, solve_method=solve_method, return_state=True)
  if item_id is not None:
    result = replace_dataclass(result, item_id=item_id)
  return result


def continue_gmres(state, A, b, *, maxiter=None, additional_restarts=None,
                  item_id=None, tol=1e-5, atol=0.0, restart=20, M=None,
                  solve_method='batched'):
  """Continue a verified GMRESState without recomputing its last A product."""
  if not isinstance(state, GMRESState):
    raise TypeError('state must be a GMRESState returned by gmres_state')
  if additional_restarts is not None:
    budget = int(state.restart_count) + int(additional_restarts)
  elif maxiter is not None:
    budget = int(maxiter)
  else:
    budget = int(state.restart_count) + 1
  return gmres_state(
      A, b, state=state, item_id=item_id, tol=tol, atol=atol,
      restart=restart, maxiter=budget, M=M, solve_method=solve_method)


def batch_gmres(A, b, x0=None, *, ids=None, tol=1e-5, atol=0.0,
                restart=20, maxiter=None, M=None,
                solve_method='batched'):
  """Solve stacked rows of shape (batch, size) with one shared operator."""
  b_batch = jnp.asarray(b)
  if b_batch.ndim != 2:
    raise ValueError('batch_gmres requires b with shape (batch, size)')
  batch_size, size = b_batch.shape
  if ids is None:
    ids = tuple(range(batch_size))
  else:
    ids = tuple(ids)
  if len(ids) != batch_size:
    raise ValueError('ids must have one identity for each batch row')
  if x0 is None:
    x0_batch = jnp.zeros_like(b_batch)
  else:
    x0_batch = jnp.asarray(x0)
  if M is None:
    M = _identity
  A = _normalize_matvec(A)
  M = _normalize_matvec(M)
  if maxiter is None:
    maxiter = 10 * size
  restart = min(int(restart), size)
  if solve_method == 'incremental':
    gmres_func = _gmres_incremental
  elif solve_method == 'batched':
    gmres_func = _gmres_batched
  else:
    raise ValueError(f"invalid solve_method {solve_method}, must be either "
                     "'incremental' or 'batched'")

  def solve_one(row_b, row_x0):
    return _gmres_run_state(
        A, row_b, row_x0, tol=tol, atol=atol, restart=restart,
        maxiter=int(maxiter), M=M, gmres_func=gmres_func)

  states = api.vmap(solve_one)(b_batch, x0_batch)
  api.block_until_ready(states)
  results = tuple(
      GMRESResult(tree_map(lambda leaf: leaf[i], states), item_id=ids[i])
      for i in range(batch_size))
  return GMRESBatchResult(results=results, ids=ids)


def bicgstab(A, b, x0=None, *, tol=1e-5, atol=0.0, maxiter=None, M=None):
  """Use Bi-Conjugate Gradient Stable iteration to solve ``Ax = b``.

  The numerics of JAX's ``bicgstab`` should exact match SciPy's
  ``bicgstab`` (up to numerical precision), but note that the interface
  is slightly different: you need to supply the linear operator ``A`` as
  a function instead of a sparse matrix or ``LinearOperator``.

  As with ``cg``, derivatives of ``bicgstab`` are implemented via implicit
  differentiation with another ``bicgstab`` solve, rather than by
  differentiating *through* the solver. They will be accurate only if
  both solves converge.

  Parameters
  ----------
  A: ndarray, function, or matmul-compatible object
      2D array or function that calculates the linear map (matrix-vector
      product) ``Ax`` when called like ``A(x)`` or ``A @ x``. ``A`` can represent
      any general (nonsymmetric) linear operator, and function must return array(s)
      with the same structure and shape as its argument.
  b : array or tree of arrays
      Right hand side of the linear system representing a single vector. Can be
      stored as an array or Python container of array(s) with any shape.

  Returns
  -------
  x : array or tree of arrays
      The converged solution. Has the same structure as ``b``.
  info : None
      Placeholder for convergence information. In the future, JAX will report
      the number of iterations when convergence is not achieved, like SciPy.

  Other Parameters
  ----------------
  x0 : array or tree of arrays
      Starting guess for the solution. Must have the same structure as ``b``.
  tol, atol : float, optional
      Tolerances for convergence, ``norm(residual) <= max(tol*norm(b), atol)``.
      We do not implement SciPy's "legacy" behavior, so JAX's tolerance will
      differ from SciPy unless you explicitly pass ``atol`` to SciPy's ``cg``.
  maxiter : integer
      Maximum number of iterations.  Iteration will stop after maxiter
      steps even if the specified tolerance has not been achieved.
  M : ndarray, function, or matmul-compatible object
      Preconditioner for A.  The preconditioner should approximate the
      inverse of A.  Effective preconditioning dramatically improves the
      rate of convergence, which implies that fewer iterations are needed
      to reach a given error tolerance.

  See also
  --------
  scipy.sparse.linalg.bicgstab
  jax.lax.custom_linear_solve
  """

  return _isolve(_bicgstab_solve,
                 A=A, b=b, x0=x0, tol=tol, atol=atol,
                 maxiter=maxiter, M=M)
