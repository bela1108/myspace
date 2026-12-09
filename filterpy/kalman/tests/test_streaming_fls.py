# -*- coding: utf-8 -*-
"""Copyright 2015 Roger R Labbe Jr.

FilterPy library.
http://github.com/rlabbe/filterpy

Documentation at:
https://filterpy.readthedocs.org

Supporting book at:
https://github.com/rlabbe/Kalman-and-Bayesian-Filters-in-Python

This is licensed under an MIT license. See the readme.MD file
for more information.
"""

from __future__ import (absolute_import, division, print_function,
                        unicode_literals)

import pickle

import numpy as np
from numpy import random

from filterpy.kalman import FixedLagSmoother, StreamingFixedLagSmoother


N = 8  # size of the fixed lag
MEMORY_LIMIT = 512 * 1024  # 512 KiB


def make_streaming_smoother():
    fls = StreamingFixedLagSmoother(dim_x=2, dim_z=1, N=N)

    fls.x = np.array([[0.],
                      [.5]])

    fls.F = np.array([[1., 1.],
                      [0., 1.]])

    fls.H = np.array([[1., 0.]])

    fls.P *= 200
    fls.R *= 5.
    fls.Q *= 0.001
    return fls


def make_batch_smoother():
    fls = FixedLagSmoother(dim_x=2, dim_z=1)

    fls.x = np.array([[0.],
                      [.5]])

    fls.F = np.array([[1., 1.],
                      [0., 1.]])

    fls.H = np.array([[1., 0.]])

    fls.P *= 200
    fls.R *= 5.
    fls.Q *= 0.001
    return fls


def make_measurements(n=200):
    random.seed(7249)
    nom = np.array([t / 2. for t in range(0, n)])
    return np.array([t + random.randn() * 1.1 for t in nom])


def run_streaming(zs):
    """Feeds zs one at a time; returns the full emitted sequence."""
    fls = make_streaming_smoother()
    out = []
    for z in zs:
        result = fls.update(z)
        if result is not None:
            out.append(result)
    out.extend(fls.flush())
    return fls, out


def assert_matches_offline(zs, out):
    """Every emitted item must equal the offline smooth_batch result."""
    xs, _ = make_batch_smoother().smooth_batch(zs, N)

    assert len(out) == len(zs)
    assert [t for t, _ in out] == list(range(len(zs)))
    for (t, x_smooth) in out:
        assert np.array_equal(x_smooth, xs[t]), 'mismatch at t=%d' % t


def test_matches_offline_batch():
    """Streaming output must equal smooth_batch item for item, including
    the tail settled by flush()."""
    zs = make_measurements()
    _, out = run_streaming(zs)
    assert_matches_offline(zs, out)


def test_short_series_shorter_than_lag():
    """With fewer points than the lag, everything is settled by flush()."""
    zs = make_measurements(n=N - 3)
    fls = make_streaming_smoother()
    for z in zs:
        assert fls.update(z) is None
    out = fls.flush()
    assert_matches_offline(zs, out)


def test_batched_equals_single():
    """Feeding the same series in varying batch sizes must give exactly
    the same outputs as one-at-a-time updates."""
    zs = make_measurements()

    _, single = run_streaming(zs)

    fls = make_streaming_smoother()
    batched = []
    pos = 0
    for size in [1, 7, 3, 64, 2, 1000]:
        batched.extend(fls.update_many(zs[pos:pos + size]))
        pos += size
    batched.extend(fls.update_many(zs[pos:]))
    batched.extend(fls.flush())

    assert len(batched) == len(single)
    for (t1, x1), (t2, x2) in zip(single, batched):
        assert t1 == t2
        assert np.array_equal(x1, x2)


def test_checkpoint_resume():
    """Suspend via checkpoint, resume (through a pickle round trip), and
    the results must be identical to an uninterrupted run."""
    zs = make_measurements()
    split = 57

    _, reference = run_streaming(zs)

    fls = make_streaming_smoother()
    resumed = []
    for z in zs[:split]:
        result = fls.update(z)
        if result is not None:
            resumed.append(result)

    blob = pickle.dumps(fls.checkpoint())
    fls2 = StreamingFixedLagSmoother.restore(pickle.loads(blob))

    # the checkpoint must be a snapshot: mutating the original smoother
    # afterwards must not affect the restored one
    fls.update(zs[split])

    resumed.extend(fls2.update_many(zs[split:]))
    resumed.extend(fls2.flush())

    assert len(resumed) == len(reference)
    for (t1, x1), (t2, x2) in zip(reference, resumed):
        assert t1 == t2
        assert np.array_equal(x1, x2)


def test_checkpoint_before_first_emission():
    """Checkpointing during warmup (window not yet emitting) must also
    resume identically."""
    zs = make_measurements(n=40)

    fls = make_streaming_smoother()
    for z in zs[:3]:
        fls.update(z)
    fls2 = StreamingFixedLagSmoother.restore(fls.checkpoint())

    out = fls2.update_many(zs[3:])
    out.extend(fls2.flush())
    assert_matches_offline(zs, out)


def test_memory_bounded():
    """Retained state must stay bounded no matter how many points stream
    through: the 90,000-points scenario must not retain 90,000 states."""
    n = 90000
    random.seed(311)
    zs = random.randn(n)

    fls = make_streaming_smoother()
    emitted = 0
    max_len = 0
    max_bytes = 0
    for z in zs:
        if fls.update(z) is not None:
            emitted += 1
        max_len = max(max_len, len(fls))
        max_bytes = max(max_bytes, fls.buffered_bytes())

    tail = fls.flush()
    emitted += len(tail)

    assert emitted == n
    assert max_len <= N
    assert max_bytes <= N * 2 * 8  # N float64 state vectors of dim_x=2
    assert max_bytes < MEMORY_LIMIT
    assert len(fls) == 0
    assert fls.buffered_bytes() == 0


def test_flush_is_terminal_and_idempotent():
    """After the tail is settled, no further input is accepted and a
    repeated flush is a no-op."""
    zs = make_measurements(n=20)
    fls = make_streaming_smoother()
    fls.update_many(zs)

    first = fls.flush()
    assert len(first) == N - 1  # states still in the lag window
    assert fls.flush() == []

    try:
        fls.update(zs[0])
        assert False, 'update after flush must raise'
    except RuntimeError:
        pass


def test_emitted_values_are_not_retained():
    """Mutating an emitted array must not corrupt states still in the
    window, and emission order must be strictly by time index."""
    zs = make_measurements(n=30)
    fls = make_streaming_smoother()

    last_t = -1
    for z in zs:
        result = fls.update(z)
        if result is None:
            continue
        t, x_smooth = result
        assert t == last_t + 1
        last_t = t
        x_smooth[:] = -999.  # consumer scribbles on its copy

    _, out = run_streaming(zs)
    for (t, x_smooth) in fls.flush():
        assert np.array_equal(x_smooth, out[t][1])

