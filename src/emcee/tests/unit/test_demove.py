# -*- coding: utf-8 -*-

import numpy as np
import pytest

from emcee.moves.de import DEMove, _get_pair_diffs


def _get_reference_pairs(n):
    rows, cols = np.tril_indices(n, -1)
    return np.column_stack(
        [np.concatenate([rows, cols]), np.concatenate([cols, rows])]
    )


def _get_reference_proposal(move, s, c, random):
    c = np.concatenate(c, axis=0)
    ns, ndim = s.shape
    pairs = _get_reference_pairs(len(c))
    pairs = pairs[random.choice(pairs.shape[0], size=ns, replace=True)]
    diffs = np.diff(c[pairs], axis=1).squeeze(axis=1)
    gamma = move.g0 * (1 + move.sigma * random.randn(ns, 1))
    return s + gamma * diffs, np.zeros(ns, dtype=np.float64)


def _check_random_state(a, b):
    assert a[0] == b[0]
    assert np.array_equal(a[1], b[1])
    assert a[2:] == b[2:]


@pytest.mark.parametrize("n", [2, 3, 4, 5, 17, 67])
def test_pair_diffs_match_reference(n):
    coords = np.random.RandomState(n).randn(n, 4)
    indices = np.arange(n * (n - 1))
    pairs = _get_reference_pairs(n)
    expected = np.diff(coords[pairs], axis=1).squeeze(axis=1)
    assert np.array_equal(_get_pair_diffs(coords, indices), expected)


@pytest.mark.parametrize("nc", [2, 5, 67, 100])
@pytest.mark.parametrize("ns", [0, 1, 7, 67])
@pytest.mark.parametrize("seed", [0, 1234])
def test_proposal_matches_reference(nc, ns, seed):
    rng = np.random.RandomState(seed)
    s = rng.randn(ns, 4)
    c = [rng.randn(nc // 2, 4), rng.randn(nc - nc // 2, 4)]

    move = DEMove()
    move.setup(s)
    reference = DEMove()
    reference.setup(s)

    state = np.random.RandomState(seed + 1).get_state()
    random = np.random.RandomState()
    random.set_state(state)
    reference_random = np.random.RandomState()
    reference_random.set_state(state)
    expected_q, expected_factors = _get_reference_proposal(
        reference, s, c, reference_random
    )

    actual_q, actual_factors = move.get_proposal(s, c, random)

    assert np.array_equal(actual_q, expected_q)
    assert np.array_equal(actual_factors, expected_factors)
    _check_random_state(random.get_state(), reference_random.get_state())
