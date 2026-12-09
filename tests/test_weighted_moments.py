import tracemalloc
import warnings

import numpy as np
import pytest

import dynesty.utils as dyutil

from utils import get_rstate


def _posterior_case(n, seed=2):
    rstate = get_rstate(seed)
    samples = np.stack(
        (rstate.normal(size=n), rstate.normal(size=n)), axis=1)
    weights = np.zeros(n)
    active = weights[::17]
    weights[::17] = np.linspace(0.3, 0.4, len(active))
    return samples, weights


def test_dyn_mean_contrast_is_invariant_to_weight_scale():
    samples, weights = _posterior_case(39)
    moments = dyutil.weighted_moments(samples, weights)

    assert moments.n_active == 3
    assert moments.ess == pytest.approx(2.95973154362416, rel=1e-12)
    assert moments.df == pytest.approx(moments.ess - 1.0)
    assert moments.status == "ok"
    np.testing.assert_allclose(
        moments.mean,
        [-0.06816214806338175, 0.853166182216541],
        rtol=0.0, atol=1e-15)
    np.testing.assert_allclose(
        np.diag(moments.cov),
        [0.2195164998249313, 1.9482528684333136],
        rtol=0.0, atol=1e-15)

    for scale in (1.0, 1e200, 1e-200):
        with warnings.catch_warnings():
            warnings.simplefilter("error", RuntimeWarning)
            mean, cov = dyutil.mean_and_cov(samples, weights * scale)

        assert np.all(np.isfinite(cov))
        np.testing.assert_allclose(mean, moments.mean,
                                   rtol=1e-12, atol=1e-14)
        np.testing.assert_allclose(cov, moments.cov,
                                   rtol=1e-12, atol=1e-14)
        ess_scale = dyutil.weighted_effective_sample_size(weights * scale)
        assert ess_scale == pytest.approx(moments.ess, rel=1e-12)


def test_chunk_order_zero_padding_and_streaming_are_equivalent():
    rstate = get_rstate(17)
    n_samples = 257
    samples = rstate.normal(size=(n_samples, 2))
    weights = rstate.exponential(size=n_samples) + 0.1
    weights[::11] = 0.0

    chunks = list(dyutil.iter_weighted_chunks(
        samples, weights, chunk_size=37))
    assert all(len(chunk_samples) <= 37
               for chunk_samples, _ in chunks)

    direct = dyutil.weighted_moments(samples, weights, chunk_size=37)
    ordered = dyutil.stream_weighted_moments(chunks)
    permutation = rstate.permutation(len(chunks))
    shuffled = dyutil.stream_weighted_moments(
        [chunks[index] for index in permutation])

    padded_samples = np.vstack(
        [samples, rstate.normal(size=(19, 2))])
    padded_weights = np.concatenate([weights, np.zeros(19)])
    padded_chunks = list(dyutil.iter_weighted_chunks(
        padded_samples, padded_weights, chunk_size=41))
    padded = dyutil.stream_weighted_moments(padded_chunks)

    zero_chunk = dyutil.stream_weighted_moments(
        chunks + [(np.zeros((7, 2)), np.zeros(7))])

    for result in (ordered, shuffled, padded, zero_chunk):
        np.testing.assert_allclose(result.mean, direct.mean,
                                   rtol=1e-12, atol=1e-14)
        np.testing.assert_allclose(result.cov, direct.cov,
                                   rtol=1e-12, atol=1e-14)
        assert result.ess == pytest.approx(direct.ess, rel=1e-12)

    assert ordered.n_samples == n_samples
    assert padded.n_samples == n_samples + 19
    assert padded.n_active == direct.n_active
    assert zero_chunk.n_samples == n_samples + 7
    assert zero_chunk.n_active == direct.n_active

    scaled = dyutil.stream_weighted_moments(
        [(chunk_samples, chunk_weights * 1e12)
         for chunk_samples, chunk_weights in chunks])
    np.testing.assert_allclose(scaled.cov, direct.cov,
                               rtol=1e-12, atol=1e-14)


def test_single_effective_sample_marks_insufficient_variance():
    rstate = get_rstate(5)
    samples = rstate.normal(size=(6, 2))
    weights = np.zeros(6)
    weights[3] = 4.0

    moments = dyutil.weighted_moments(samples, weights)
    assert moments.ess == 1.0
    assert moments.df == 0.0
    assert moments.variance_supported is False
    assert moments.status == "insufficient_effective_samples"
    np.testing.assert_array_equal(moments.mean, samples[3])
    assert np.all(np.isnan(moments.cov))

    with pytest.warns(RuntimeWarning, match="insufficient"):
        mean, cov = dyutil.mean_and_cov(samples, weights)
    np.testing.assert_array_equal(mean, samples[3])
    assert np.all(np.isnan(cov))

    extreme = dyutil.weighted_moments(samples, weights * 1e-300)
    assert extreme.ess == 1.0
    assert extreme.variance_supported is False
    assert extreme.status == "insufficient_effective_samples"

    accumulator = dyutil.WeightedCovarianceAccumulator()
    accumulator.add(samples, np.zeros(len(samples)))
    with pytest.raises(ValueError, match="positive weights"):
        accumulator.result()


def test_weighted_moments_validation():
    samples = np.ones((3, 2))
    with pytest.raises(ValueError, match="shape"):
        dyutil.mean_and_cov(samples, np.ones(4))
    with pytest.raises(ValueError, match="finite and non-negative"):
        dyutil.mean_and_cov(samples, np.array([1.0, -1.0, 1.0]))
    with pytest.raises(ValueError, match="finite and non-negative"):
        dyutil.mean_and_cov(samples, np.array([1.0, np.inf, 1.0]))
    with pytest.raises(ValueError, match="chunk_size"):
        dyutil.weighted_moments(samples, np.ones(3), chunk_size=0)
    with pytest.raises(ValueError, match="positive weights"):
        dyutil.weighted_moments(samples, np.zeros(3))


def test_230000_two_dimensional_chunks_match_high_precision_reference():
    samples, weights = _posterior_case(230_000)
    chunk_sizes = []

    def read_chunks():
        for chunk_samples, chunk_weights in dyutil.iter_weighted_chunks(
                samples, weights, chunk_size=1024):
            chunk_sizes.append(len(chunk_samples))
            yield chunk_samples, chunk_weights

    tracemalloc.start()
    try:
        moments = dyutil.stream_weighted_moments(read_chunks())
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert max(chunk_sizes) <= 1024
    assert len(chunk_sizes) == 225
    assert peak_bytes < 4 * 1024 * 1024
    assert np.all(np.isfinite(moments.cov))

    long_samples = samples.astype(np.longdouble)
    long_weights = weights.astype(np.longdouble)
    active = long_weights > 0
    long_samples = long_samples[active]
    long_weights = long_weights[active]
    weight_sum = long_weights.sum()
    weight_square_sum = (long_weights * long_weights).sum()
    reference_mean = (
        long_samples * long_weights[:, None]).sum(axis=0) / weight_sum
    residuals = long_samples - reference_mean
    reference_scatter = (
        residuals * long_weights[:, None]).T @ residuals
    reference_cov = reference_scatter / (
        weight_sum - weight_square_sum / weight_sum)
    absolute_error = np.max(
        np.abs(moments.cov - reference_cov.astype(np.float64)))
    assert absolute_error < 1e-9

    one_pass = dyutil.weighted_moments(
        samples, weights, chunk_size=None)
    np.testing.assert_allclose(
        moments.mean, one_pass.mean, rtol=1e-12, atol=1e-14)
    np.testing.assert_allclose(
        moments.cov, one_pass.cov, rtol=1e-12, atol=1e-12)
