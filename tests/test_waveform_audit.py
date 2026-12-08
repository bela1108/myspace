import numpy as np
import pytest

import autograd.numpy as anp
import autograd.numpy.spectral_audit as sa
from autograd import grad
from autograd.test_util import check_grads


def partition_bands(length):
    if length % 2 == 0:
        return [
            sa.BinBand("dc", 0, 0),
            sa.BinBand("positive_pairs", 1, length // 2 - 1),
            sa.BinBand("nyquist", length // 2, length // 2),
        ]
    return [
        sa.BinBand("dc", 0, 0),
        sa.BinBand("positive_pairs", 1, length // 2),
    ]


def equivalent_full_mask(length, bands):
    mask = np.zeros(length, dtype=np.float64)
    for band in bands:
        assert isinstance(band, sa.BinBand)
        last = band.first if band.last is None else band.last
        for bin_index in range(band.first, last + 1):
            mask[bin_index] = 1.0
            is_dc = bin_index == 0
            is_even_nyquist = length % 2 == 0 and bin_index == length // 2
            if not is_dc and not is_even_nyquist:
                mask[length - bin_index] = 1.0
    return mask


@pytest.mark.parametrize("length", [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 64, 65])
def test_weighted_half_spectrum_matches_full_parseval(length):
    rng = np.random.default_rng(20261209 + length)
    waveform = rng.normal(size=length)
    weights = sa.rfft_endpoint_weights(length)
    half_energy = np.sum(weights * np.abs(np.fft.rfft(waveform)) ** 2)
    full_energy = np.sum(np.abs(np.fft.fft(waveform)) ** 2)
    assert abs(half_energy - full_energy) <= 1e-10 * max(1.0, full_energy)


def test_design_probe_alternating_waveform_odd_and_even():
    for length in (8, 4095):
        waveform = np.resize(np.asarray([1.0, -1.0, 1.0, -1.0]), length) + 0.7
        weights = sa.rfft_endpoint_weights(length)
        half_energy = np.sum(weights * np.abs(np.fft.rfft(waveform)) ** 2)
        full_energy = np.sum(np.abs(np.fft.fft(waveform)) ** 2)
        assert np.isclose(half_energy / full_energy, 1.0, rtol=1e-12, atol=1e-8)


@pytest.mark.parametrize("length", [3, 5, 8, 9, 16, 17])
def test_band_energy_gradient_matches_full_reference(length):
    rng = np.random.default_rng(4100 + length)
    waveform = rng.normal(size=length)
    bands = partition_bands(length)
    auditor = sa.WaveformEnergyAuditor(bands)
    full_mask = equivalent_full_mask(length, bands)

    half_gradient = grad(lambda value: auditor.differentiable_energies(value).sum())(waveform)
    full_gradient = grad(lambda value: anp.sum(full_mask * anp.abs(anp.fft.fft(value)) ** 2))(waveform)

    relative_error = np.linalg.norm(half_gradient - full_gradient) / np.linalg.norm(full_gradient)
    assert relative_error < 1e-10


def test_band_energy_vjp_passes_random_gradient_check():
    waveform = np.random.default_rng(81).normal(size=9) / 10.0
    band = sa.BinBand("middle", 1, 3)
    check_grads(lambda value: sa.band_energy(value, band), modes=["rev"])(waveform)


def test_circular_shift_preserves_verdict_and_waveform_identity():
    length = 64
    base = np.random.default_rng(91).normal(size=length)
    shifts = (0, 1, 3, 7)
    waveforms = [np.roll(base, shift) for shift in shifts]
    ids = [f"waveform-{index:02d}" for index in range(len(shifts))]
    bands = partition_bands(length)

    report = sa.audit_waveforms(waveforms, bands, ids=ids)
    assert report.ids == tuple(ids)
    assert report.energies.shape == (len(ids), len(bands))
    for row in range(1, len(ids)):
        np.testing.assert_allclose(report.energies[row], report.energies[0], rtol=1e-12, atol=1e-8)
        np.testing.assert_allclose(report.total_energies[row], report.total_energies[0], rtol=1e-12)

    threshold = float(report.selected_energies[0]) * (1.0 + 1e-6)
    gated = sa.audit_waveforms(waveforms, bands, ids=ids, threshold=threshold, threshold_mode="upper_energy")
    assert [record.decision for record in gated.records] == ["pass"] * len(ids)
    assert gated.by_id("waveform-02").waveform_id == "waveform-02"


def test_padding_and_out_of_band_values_do_not_enter_evidence():
    valid = np.asarray([1.0, -1.0, 1.0, -1.0, 0.2, 0.3])
    padded = np.zeros((2, 16), dtype=np.float64)
    padded[0, : valid.size] = valid
    padded[1, : valid.size] = valid
    padded[1, valid.size :] = 1e12

    bands = [sa.BinBand("first_two_bins", 0, 1)]
    report = sa.audit_waveforms(padded, bands, ids=["valid-row", "padded-row"], valid_lengths=[6, 6])
    weights = sa.rfft_endpoint_weights(6)
    expected = np.sum(weights[:2] * np.abs(np.fft.rfft(valid)[:2]) ** 2)
    np.testing.assert_allclose(report.energies[:, 0], expected, rtol=1e-12)
    assert report.lengths == (6, 6)

    padded_gradient = grad(lambda value: sa.total_spectral_energy(value[:6]))(padded[0])
    assert np.all(padded_gradient[6:] == 0.0)
    assert np.all(np.isfinite(padded_gradient[:6]))

    alternating = np.resize(np.asarray([1.0, -1.0, 1.0, -1.0]), 8) + 0.7
    dc_report = sa.audit_waveforms(alternating, [sa.FrequencyBand("dc", 0.0, 0.0, high_inclusive=True)])
    nyquist_report = sa.audit_waveforms(
        alternating,
        [sa.FrequencyBand("nyquist", 0.5, 0.5, high_inclusive=True)],
        sample_rate=1.0,
    )
    assert dc_report.energies[0, 0] == pytest.approx((8.0 * 0.7) ** 2, rel=1e-12)
    assert nyquist_report.energies[0, 0] == pytest.approx(64.0, rel=1e-12)


def test_batch_64_length_4096_matches_full_reference_and_preserves_ids():
    batch_size = 64
    length = 4096
    rng = np.random.default_rng(20261209)
    waveforms = rng.normal(size=(batch_size, length))
    bands = [
        sa.BinBand("dc", 0, 0),
        sa.BinBand("low", 1, 256),
        sa.BinBand("mid", 257, 1024),
        sa.BinBand("high", 1025, 2047),
        sa.BinBand("nyquist", 2048, 2048),
    ]
    ids = [f"waveform-{index:03d}" for index in range(batch_size)]

    report = sa.audit_waveforms(waveforms, bands, ids=ids)
    assert report.ids == tuple(ids)
    assert report.energies.shape == (batch_size, len(bands))
    assert report.by_id("waveform-041").length == length
    assert report.records[0].selected_bin_ranges == {
        "dc": (0, 0),
        "low": (1, 256),
        "mid": (257, 1024),
        "high": (1025, 2047),
        "nyquist": (2048, 2048),
    }

    spectrum = np.fft.fft(waveforms, axis=1)
    for band, mask in zip(bands, (equivalent_full_mask(length, [band]) for band in bands)):
        reference = np.sum(mask[None, :] * np.abs(spectrum) ** 2, axis=1)
        actual = report.energies[:, bands.index(band)]
        relative_error = np.max(np.abs(actual - reference)) / np.max(np.abs(reference))
        assert relative_error < 1e-10

    auditor = sa.WaveformEnergyAuditor(bands)
    half_gradient = grad(lambda value: auditor.differentiable_energies(value).sum())(waveforms)
    full_mask = np.sum([equivalent_full_mask(length, [band]) for band in bands], axis=0)
    full_gradient = grad(lambda value: anp.sum(full_mask * anp.abs(anp.fft.fft(value)) ** 2))(waveforms)

    gradient_relative_error = np.linalg.norm(half_gradient - full_gradient) / np.linalg.norm(full_gradient)
    assert gradient_relative_error < 1e-7
    assert half_gradient.shape == waveforms.shape
    assert np.all(np.isfinite(half_gradient))

    full_bytes = np.fft.fft(waveforms).nbytes
    half_bytes = np.fft.rfft(waveforms).nbytes
    assert half_bytes < full_bytes
    assert half_bytes == batch_size * (length // 2 + 1) * np.dtype(np.complex128).itemsize
