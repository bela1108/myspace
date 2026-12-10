# -*- coding: utf-8 -*-

import warnings

import numpy as np
import pytest

from emcee import moves
from emcee.model import Model
from emcee.state import State

__all__ = ["test_live_dangerously"]


def test_live_dangerously(nwalkers=32, nsteps=3000, seed=1234):
    warnings.filterwarnings("error")

    # Set up the random number generator.
    np.random.seed(seed)
    state = State(
        np.random.randn(nwalkers, 2 * nwalkers),
        log_prob=np.random.randn(nwalkers),
    )
    model = Model(None, lambda x: (np.zeros(len(x)), None), map, np.random)
    proposal = moves.StretchMove()

    # Test to make sure that the error is thrown if there aren't enough
    # walkers.
    with pytest.raises(RuntimeError):
        proposal.propose(model, state)

    # Living dangerously...
    proposal.live_dangerously = True
    proposal.propose(model, state)


def test_unit_stretch_factor_gives_exact_in_place_proposal():
    class FixedRandom(object):
        def rand(self, size):
            return np.full(size, 0.49987506246101887)

        def randint(self, high, size=None):
            return np.zeros(size, dtype=int)

    a = 1.001
    s = np.array([[1.0, 2.0, 3.0, 4.0]])
    c = [s + 1.0]

    q, factors = moves.StretchMove(a=a).get_proposal(
        s, c, FixedRandom()
    )

    assert np.array_equal(q, s)
    assert np.all(factors == 0.0)
