# -*- coding: utf-8 -*-

import sys

import numpy as np
import pytest

from emcee.autocorr import (
    function_1d,
    AutocorrError,
    AutocorrMonitor,
    diagnose_integrated_time,
    integrated_time,
)


def get_chain(seed=1234, ndim=3, N=100000):
    np.random.seed(seed)
    a = 0.9
    x = np.empty((N, ndim))
    x[0] = np.zeros(ndim)
    for i in range(1, N):
        x[i] = x[i - 1] * a + np.random.rand(ndim)
    return x


def test_1d(seed=1234, ndim=1, N=250000):
    x = get_chain(seed=seed, ndim=ndim, N=N)
    tau = integrated_time(x)
    assert np.all(np.abs(tau - 19.0) / 19.0 < 0.2)


def test_nd(seed=1234, ndim=3, N=150000):
    x = get_chain(seed=seed, ndim=ndim, N=N)
    tau = integrated_time(x)
    assert np.all(np.abs(tau - 19.0) / 19.0 < 0.2)


def test_nd_without_walkers(seed=1234, ndim=3, N=10000):
    x = get_chain(seed=seed, ndim=ndim, N=N)
    tau1 = integrated_time(x[:, np.newaxis])
    tau2 = integrated_time(x, has_walkers=False)
    assert np.allclose(tau1, tau2)


def test_too_short(seed=1234, ndim=3, N=100):
    x = get_chain(seed=seed, ndim=ndim, N=N)
    with pytest.raises(AutocorrError):
        integrated_time(x)
    tau = integrated_time(x, quiet=True)  # NOQA


def test_autocorr_multi_works():
    np.random.seed(42)
    xs = np.random.randn(16384, 2)

    acls_multi = integrated_time(xs[:, np.newaxis])
    acls_single = np.array(
        [integrated_time(xs[:, i]) for i in range(xs.shape[1])]
    ).squeeze()

    assert np.allclose(acls_multi, acls_single)


def test_constant_autocorrelation_function_is_non_finite_without_warning(
    recwarn,
):
    acf = function_1d(np.ones(16))

    assert np.all(np.isnan(acf))
    assert not recwarn.list


def make_mixing_chain(n_steps, n_walkers=3, rho=0.1, seed=42):
    rng = np.random.default_rng(seed)
    x = np.empty((n_steps, n_walkers, 1))
    x[0] = rng.normal(size=(n_walkers, 1))
    for step in range(1, n_steps):
        x[step] = rho * x[step - 1] + rng.normal(size=(n_walkers, 1))
    return x


def make_slow_chain(n_steps, seed=43):
    rng = np.random.default_rng(seed)
    x = np.empty((n_steps, 1, 1))
    x[0] = rng.normal()
    for step in range(1, n_steps):
        x[step] = 0.999 * x[step - 1] + rng.normal()
    return x


def test_stalled_walker_does_not_contaminate_healthy_walkers():
    n_steps = 1000
    healthy = make_mixing_chain(n_steps)
    x = np.concatenate([np.zeros((n_steps, 1, 1)), healthy], axis=1)

    diagnostics = diagnose_integrated_time(x)

    assert diagnostics.chain_status[0, 0] == "stalled"
    assert np.array_equal(
        diagnostics.stalled_chains[:, 0],
        [True, False, False, False],
    )
    assert np.all(diagnostics.healthy_chains[1:, 0])
    assert np.isfinite(diagnostics.tau[0])
    assert np.isfinite(diagnostics.effective_sample_size[0])
    assert np.allclose(
        diagnostics.tau,
        integrated_time(healthy[-300:], quiet=True),
    )
    assert np.allclose(
        diagnostics.effective_sample_size,
        300 * 3 / integrated_time(healthy[-300:], quiet=True),
    )
    assert diagnostics.low_confidence[0]


def test_unmixed_walker_is_reported_with_low_confidence():
    n_steps = 1000
    healthy = make_mixing_chain(n_steps)
    slow = make_slow_chain(n_steps)
    x = np.concatenate([slow, healthy], axis=1)

    diagnostics = diagnose_integrated_time(x)

    assert diagnostics.chain_status[0, 0] == "unmixed"
    assert diagnostics.chain_low_confidence[0, 0]
    assert diagnostics.low_confidence[0]
    assert np.isfinite(diagnostics.chain_tau[0, 0])
    assert diagnostics.healthy_walkers[0] == 3
    assert np.isfinite(diagnostics.tau[0])
    assert np.isfinite(diagnostics.effective_sample_size[0])


def test_all_stalled_chains_return_identifiable_low_confidence_state():
    diagnostics = diagnose_integrated_time(np.zeros((300, 4, 2)))

    assert np.all(diagnostics.chain_status == "stalled")
    assert np.all(diagnostics.stalled_chains)
    assert np.all(diagnostics.low_confidence)
    assert np.all(np.isnan(diagnostics.tau))
    assert np.all(diagnostics.effective_sample_size == 0.0)


def test_integrated_time_skips_stalled_walkers():
    n_steps = 1000
    healthy = make_mixing_chain(n_steps)
    x = np.concatenate([np.zeros((n_steps, 1, 1)), healthy], axis=1)

    assert np.allclose(
        integrated_time(x, quiet=True),
        integrated_time(healthy, quiet=True),
    )

    all_stalled = np.zeros((100, 2, 1))
    with pytest.raises(AutocorrError) as exc_info:
        integrated_time(all_stalled)
    assert np.all(np.isnan(exc_info.value.tau))
    assert np.all(np.isnan(integrated_time(all_stalled, quiet=True)))


def test_monitor_batches_continue_same_chain_without_restart():
    n_steps = 1000
    x = np.concatenate(
        [np.zeros((n_steps, 1, 1)), make_mixing_chain(n_steps)],
        axis=1,
    )

    monitor = AutocorrMonitor()
    for start in range(0, n_steps, 37):
        end = min(start + 37, n_steps)
        monitor.update(x[start:end])

    batched = monitor.diagnose()
    one_shot = diagnose_integrated_time(x)

    assert monitor.iteration == n_steps
    assert np.array_equal(
        batched.chain_status, one_shot.chain_status
    )
    assert np.allclose(batched.tau, one_shot.tau, equal_nan=True)
    assert np.allclose(
        batched.effective_sample_size,
        one_shot.effective_sample_size,
    )


def test_monitor_reset_starts_a_new_chain():
    x = make_mixing_chain(400)
    monitor = AutocorrMonitor()
    monitor.update(x[:250])
    monitor.reset()
    monitor.update(np.zeros((250, 3, 1)))

    diagnostics = monitor.diagnose()
    assert monitor.iteration == 250
    assert np.all(diagnostics.chain_status == "stalled")


def test_monitor_uses_bounded_diagnostic_window_and_memory():
    n_walkers = 4
    n_dim = 2
    monitor = AutocorrMonitor(window=300)
    samples = np.zeros(
        (86_000, n_walkers, n_dim), dtype=np.float32
    )
    monitor.update(samples)

    assert monitor.iteration == 86_000
    assert monitor._buffer.shape == (300, n_walkers, n_dim)
    assert monitor._buffer.dtype == np.float32
    assert monitor._buffer.nbytes < 3 * 1024 * 1024
    assert sys.getsizeof(monitor._buffer) < 3 * 1024 * 1024


def test_diagnose_integrated_time_consumes_only_recent_window():
    x = np.ones((1000, 2, 1))
    x[700:] = make_mixing_chain(300, n_walkers=2, rho=0.1)

    diagnostics = diagnose_integrated_time(x, tol=5)

    assert np.all(diagnostics.chain_status == "healthy")
    assert not np.any(diagnostics.low_confidence)
