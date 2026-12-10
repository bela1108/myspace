import numpy as np
import pytest

from emcee.moves import DESnookerMove


def _make_ensemble(seed=1234):
    rng = np.random.RandomState(seed)
    s = rng.randn(100, 4)
    c = [rng.randn(60, 4) for _ in range(3)]
    return s, c


@pytest.mark.parametrize("scale", [1e160, 1e-175])
def test_scale_invariance(scale):
    s, c = _make_ensemble()
    move = DESnookerMove()

    q0, f0 = move.get_proposal(s, c, np.random.RandomState(42))
    q, f = move.get_proposal(
        s * scale,
        [cc * scale for cc in c],
        np.random.RandomState(42),
    )

    assert np.all(np.isfinite(q))
    assert np.all(np.isfinite(f))
    np.testing.assert_allclose(q / scale, q0, rtol=1e-10, atol=1e-12)
    np.testing.assert_allclose(f, f0, rtol=1e-10, atol=1e-10)


def test_coincident_selected_point_is_in_place():
    s = np.zeros((5, 4))
    c = [np.zeros((3, 4)) for _ in range(3)]

    q, f = DESnookerMove().get_proposal(
        s, c, np.random.RandomState(7)
    )

    assert np.array_equal(q, s)
    assert np.all(f == 0.0)


def test_degenerate_draw_keeps_random_state_replayable():
    s = np.zeros((5, 4))
    c = [np.zeros((3, 4)) for _ in range(3)]

    rng = np.random.RandomState(7)
    DESnookerMove().get_proposal(s, c, rng)

    reference = np.random.RandomState(7)
    for _ in range(len(s)):
        for _ in range(3):
            reference.randint(3)
        reference.shuffle(np.zeros(3))

    state = rng.get_state()
    expected = reference.get_state()
    assert np.array_equal(state[1], expected[1])
    assert state[2:] == expected[2:]
