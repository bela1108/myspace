# -*- coding: UTF-8 -*-
"""
dtaidistance.msm
~~~~~~~~~~~~~~~~

Move-Split-Merge (MSM)

:author: Wannes Meert
:copyright: Copyright 2022 KU Leuven, DTAI Research Group.
:license: Apache License, Version 2.0, see LICENSE for details.

"""


UNDEFINED = None


def _cost(value, left, right, sm_cost):
    """Cost of inserting one value between two neighbouring values."""
    if (left <= value <= right) or (left >= value >= right):
        return sm_cost
    return sm_cost + min(abs(value - left), abs(value - right))


def distance(x, y, sm_cost=0.1):
    """MSM distance

    A. Stefan, V. Athitsos, and G. Das.
    The move-split-merge metric for time series.
    IEEE transactions on Knowledge and Data Engineering,
    25(6):1425-1438, 2012.

    The sequences may have different lengths; neither sequence is padded,
    trimmed, or otherwise resampled. The dynamic-programming workspace is
    kept proportional to the shorter sequence.

    :param x: first time series
    :param y: second time series
    :param sm_cost: Split-Merge cost
    :return: MSM distance, or ``None`` when either sequence is empty
    """
    m = len(x)
    n = len(y)
    if m == 0 or n == 0:
        return UNDEFINED

    # Keep the shorter sequence on the columns so that the two rolling rows
    # use O(min(m, n)) memory. Swapping the sequences is allowed because MSM
    # is symmetric.
    if n > m:
        x, y = y, x
        m, n = n, m

    # For equal lengths, canonicalise the order as well. This makes the
    # floating-point operation order identical for distance(x, y) and
    # distance(y, x), so symmetry also holds exactly at the bit level.
    if m == n and tuple(x) > tuple(y):
        x, y = y, x

    cost_fn = _cost
    previous = [0.0] * n
    previous[0] = abs(x[0] - y[0])
    for j in range(1, n):
        previous[j] = previous[j - 1] + cost_fn(y[j], x[0], y[j - 1], sm_cost)

    for i in range(1, m):
        current = [0.0] * n
        xi = x[i]
        x_prev = x[i - 1]
        current[0] = previous[0] + cost_fn(xi, x_prev, y[0], sm_cost)
        for j in range(1, n):
            yj = y[j]
            current[j] = min(
                previous[j - 1] + abs(xi - yj),
                previous[j] + cost_fn(xi, x_prev, yj, sm_cost),
                current[j - 1] + cost_fn(yj, xi, y[j - 1], sm_cost),
            )
        previous = current

    return previous[n - 1]
