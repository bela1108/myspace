# -*- coding: utf-8 -*-
from functools import lru_cache

import numpy as np

from .red_blue import RedBlueMove

__all__ = ["DEMove"]


class DEMove(RedBlueMove):
    r"""A proposal using differential evolution.

    This `Differential evolution proposal
    <http://www.stat.columbia.edu/~gelman/stuff_for_blog/cajo.pdf>`_ is
    implemented following `Nelson et al. (2013)
    <https://doi.org/10.1088/0067-0049/210/1/11>`_.

    Args:
        sigma (float): The standard deviation of the Gaussian used to stretch
            the proposal vector.
        gamma0 (Optional[float]): The mean stretch factor for the proposal
            vector. By default, it is :math:`2.38 / \sqrt{2\,\mathrm{ndim}}`
            as recommended by the two references.

    """

    def __init__(self, sigma=1.0e-5, gamma0=None, **kwargs):
        self.sigma = sigma
        self.gamma0 = gamma0
        super().__init__(**kwargs)

    def setup(self, coords):
        self.g0 = self.gamma0
        if self.g0 is None:
            # Pure MAGIC:
            ndim = coords.shape[1]
            self.g0 = 2.38 / np.sqrt(2 * ndim)

    def get_proposal(self, s, c, random):
        c = np.concatenate(c, axis=0)
        ns, ndim = s.shape
        nc = c.shape[0]

        # Sample from the pairs. This uses the same random draw as the
        # historical implementation, but decodes the indices on the fly
        # instead of materializing an (nc * (nc - 1)) element pair table.
        indices = random.choice(nc * (nc - 1), size=ns, replace=True)
        diffs = _get_pair_diffs(c, indices)

        # Sample a gamma value for each walker following Nelson et al. (2013)
        gamma = self.g0 * (1 + self.sigma * random.randn(ns, 1))  # (ns, 1)

        # In this way, sigma is the standard deviation of the distribution of gamma,
        # instead of the standard deviation of the distribution of the proposal as proposed by Ter Braak (2006).
        # Otherwise, sigma should be tuned for each dimension, which confronts the idea of affine-invariance.

        q = s + gamma * diffs

        return q, np.zeros(ns, dtype=np.float64)


def _get_pair_diffs(coords: np.ndarray, indices: np.ndarray) -> np.ndarray:
    """Compute ``coords[j] - coords[i]`` for ordered pairs ``(i, j)``.

    The pair indices are laid out in the same order as the historical pair
    table: all lower-triangular pairs in row-major order, followed by the
    corresponding upper-triangular pairs. Decoding the indices directly
    keeps the memory usage linear in the number of proposals.
    """
    n = len(coords)
    n_lower = n * (n - 1) // 2

    indices = np.asarray(indices, dtype=np.int64)
    lower = indices < n_lower
    k = indices.copy()
    k[~lower] -= n_lower

    # Invert the row-major lower-triangular numbering:
    #     start(row) = row * (row - 1) // 2
    starts = _get_pair_starts(n)
    rows = np.searchsorted(starts, k, side="right") - 1
    cols = k - starts[rows]

    return (
        coords[np.where(lower, cols, rows)]
        - coords[np.where(lower, rows, cols)]
    )


@lru_cache(maxsize=8)
def _get_pair_starts(n: int) -> np.ndarray:
    """Return the first flat index for each row of a lower triangle."""
    rows = np.arange(n + 1, dtype=np.int64)
    return rows * (rows - 1) // 2
