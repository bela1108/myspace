# -*- coding: utf-8 -*-

import numpy as np

from .red_blue import RedBlueMove

__all__ = ["DESnookerMove"]

_TINY_NORM = np.sqrt(np.finfo(np.float32).tiny)


def _norm(x):
    """Euclidean norm that does not overflow or underflow for finite inputs."""
    norm = np.linalg.norm(x)
    if norm >= _TINY_NORM and np.isfinite(norm):
        # The common case is exactly the original implementation.  Only fall
        # back when squaring the components would lose useful precision.
        return norm

    scale = np.max(np.abs(x))
    if not np.isfinite(scale):
        return norm
    if scale == 0:
        return 0.0
    return scale * np.linalg.norm(x / scale)


class DESnookerMove(RedBlueMove):
    """A snooker proposal using differential evolution.

    Based on `Ter Braak & Vrugt (2008)
    <http://link.springer.com/article/10.1007/s11222-008-9104-9>`_.

    Credit goes to GitHub user `mdanthony17 <https://github.com/mdanthony17>`_
    for proposing this as an addition to the original emcee package.

    Args:
        gammas (Optional[float]): The mean stretch factor for the proposal
            vector. By default, it is :math:`1.7` as recommended by the
            reference.

    """

    def __init__(self, gammas=1.7, **kwargs):
        self.gammas = gammas
        kwargs["nsplits"] = 4
        super(DESnookerMove, self).__init__(**kwargs)

    def get_proposal(self, s, c, random):
        Ns = len(s)
        Nc = list(map(len, c))
        ndim = s.shape[1]
        q = np.empty_like(s)
        metropolis = np.empty(Ns, dtype=np.float64)
        for i in range(Ns):
            w = np.array([c[j][random.randint(Nc[j])] for j in range(3)])
            random.shuffle(w)
            z, z1, z2 = w
            delta = s[i] - z
            norm = _norm(delta)

            # A selected point can coincide with the current position.  The
            # snooker direction is then undefined, so keep the walker in place
            # while still consuming the same random draws for every walker.
            if norm == 0:
                q[i] = s[i]
                metropolis[i] = 0.0
                continue

            u = delta / norm
            q[i] = s[i] + u * self.gammas * (np.dot(u, z1) - np.dot(u, z2))
            metropolis[i] = np.log(_norm(q[i] - z)) - np.log(norm)
        return q, (ndim - 1.0) * metropolis
