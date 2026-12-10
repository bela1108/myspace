# Copyright 2023 The JAX Authors.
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

import numpy as np

from jax._src import lax
from jax._src import numpy as jnp
from jax._src.lax.lax import _const as _lax_const
from jax._src.numpy.util import promote_args_inexact
from jax._src.typing import Array, ArrayLike


# 2*pi rounded to float64, and the remaining error: 2*pi - float64(2*pi).
_TWO_PI_ERROR = 2.4492935982947064e-16


def _wrapped_cauchy_denominator(x: Array, c: Array) -> Array:
  """Returns ``1 + c**2 - 2*c*cos(x)`` without catastrophic cancellation."""
  two = _lax_const(x, 2)
  two_pi = float(2 * np.pi)
  two_pi_hi_value = float(np.array(two_pi, dtype=x.dtype))
  two_pi_hi = _lax_const(x, two_pi_hi_value)
  two_pi_lo = _lax_const(x, two_pi - two_pi_hi_value + _TWO_PI_ERROR)
  # Select the nearest multiple of 2*pi.  Subtracting that multiple first
  # keeps the small displacement around a peak symmetric for x and -x.  The
  # two-part constant avoids losing a turn's worth of rounding error.
  turns = jnp.round(x / two_pi_hi)
  if x.dtype == np.float32 or x.dtype == np.float64:
    reduced = lax.fma(-turns, two_pi_hi, x) - turns * two_pi_lo
  else:
    # fma is not implemented for all narrow dtypes on all backends.
    reduced = x - turns * two_pi_hi - turns * two_pi_lo
  sin_half = jnp.sin(reduced / two)
  one_minus_c = _lax_const(c, 1) - c
  four_c = _lax_const(c, 4) * c
  # (1 - c)**2 + 2*c*(1 - cos(x)); 1 - cos(x) = 2*sin(x/2)**2.
  return one_minus_c * one_minus_c + four_c * sin_half * sin_half


def logpdf(x: ArrayLike, c: ArrayLike) -> Array:
  r"""Wrapped Cauchy log probability distribution function.

  JAX implementation of :obj:`scipy.stats.wrapcauchy` ``logpdf``.

  The wrapped Cauchy probability distribution function is given by

  .. math::

     f(x, c) = \frac{1-c^2}{2\pi(1+c^2-2c\cos x)}

  for :math:`0<c<1`.  The density is periodic with period :math:`2\pi`, so
  any finite real value of ``x`` is accepted and the normalization holds on
  any interval of length :math:`2\pi`.

  Args:
    x: arraylike, value at which to evaluate the PDF
    c: arraylike, distribution shape parameter

  Returns:
    array of logpdf values.

  See Also:
    :func:`jax.scipy.stats.wrapcauchy.pdf`
  """
  x, c = promote_args_inexact('wrapcauchy.logpdf', x, c)
  denominator = _wrapped_cauchy_denominator(x, c)
  one_minus_c = _lax_const(c, 1) - c
  numerator = one_minus_c * (_lax_const(c, 1) + c)
  value = jnp.log(numerator) - jnp.log(_lax_const(x, 2 * np.pi) * denominator)
  return jnp.where(
    lax.gt(c, _lax_const(c, 0)) & lax.lt(c, _lax_const(c, 1)),
    value,
    np.nan,
  )


def pdf(x: ArrayLike, c: ArrayLike) -> Array:
  r"""Wrapped Cauchy probability distribution function.

  JAX implementation of :obj:`scipy.stats.wrapcauchy` ``pdf``.

  The wrapped Cauchy probability distribution function is given by

  .. math::

     f(x, c) = \frac{1-c^2}{2\pi(1+c^2-2c\cos x)}

  for :math:`0<c<1`.  The density is periodic with period :math:`2\pi`, so
  any finite real value of ``x`` is accepted and the normalization holds on
  any interval of length :math:`2\pi`.

  Args:
    x: arraylike, value at which to evaluate the PDF
    c: arraylike, distribution shape parameter

  Returns:
    array of pdf values.

  See Also:
    :func:`jax.scipy.stats.wrapcauchy.logpdf`
  """
  x, c = promote_args_inexact('wrapcauchy.pdf', x, c)
  denominator = _wrapped_cauchy_denominator(x, c)
  one_minus_c = _lax_const(c, 1) - c
  numerator = one_minus_c * (_lax_const(c, 1) + c)
  value = numerator / (_lax_const(x, 2 * np.pi) * denominator)
  return jnp.where(
    lax.gt(c, _lax_const(c, 0)) & lax.lt(c, _lax_const(c, 1)),
    value,
    np.nan,
  )
