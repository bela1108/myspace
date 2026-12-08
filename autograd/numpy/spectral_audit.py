"""Endpoint-correct band-energy audit for batches of real waveforms.

The half-spectrum path keeps the DC bin and, for even lengths, the Nyquist bin
at weight one. Every other retained RFFT bin represents a conjugate pair and
receives weight two. This makes the weighted half-spectrum energy equal to the
corresponding full-spectrum Parseval energy for both odd and even lengths.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

import numpy as np

from . import fft as autograd_fft
from . import numpy_wrapper as anp


@dataclass(frozen=True)
class FrequencyBand:
    """A frequency interval in hertz when used with ``sample_rate``."""

    name: str
    low: float
    high: float
    low_inclusive: bool = True
    high_inclusive: bool = False


@dataclass(frozen=True)
class BinBand:
    """An inclusive interval of RFFT bin indices."""

    name: str
    first: int
    last: int | None = None


BandSpec = FrequencyBand | BinBand | tuple[Any, ...]
GateFunction = Callable[["WaveformBandRecord"], Any]


def rfft_endpoint_weights(length: int) -> np.ndarray:
    """Return Parseval weights for the compressed real FFT bins."""
    if length < 1:
        raise ValueError("waveform length must be positive")
    bin_count = length // 2 + 1
    weights = np.full(bin_count, 2.0, dtype=np.float64)
    weights[0] = 1.0
    if length % 2 == 0:
        weights[-1] = 1.0
    return weights


def rfft_frequencies(length: int, sample_rate: float = 1.0) -> np.ndarray:
    """Return the frequency of every RFFT bin in hertz."""
    if sample_rate <= 0:
        raise ValueError("sample_rate must be positive")
    return np.fft.rfftfreq(length, d=1.0 / sample_rate)


def coerce_band(band: BandSpec, sample_rate: float = 1.0) -> FrequencyBand | BinBand:
    """Normalize a band specification or ``(name, low, high)`` tuple."""
    if isinstance(band, (FrequencyBand, BinBand)):
        return band
    if isinstance(band, tuple) and len(band) == 3:
        name, low, high = band
        if isinstance(low, int) and isinstance(high, int):
            return BinBand(str(name), low, high)
        return FrequencyBand(str(name), float(low), float(high))
    raise TypeError("band must be a FrequencyBand, BinBand, or (name, low, high) tuple")


def band_mask(
    length: int,
    band: FrequencyBand | BinBand,
    sample_rate: float = 1.0,
) -> np.ndarray:
    """Return a boolean mask selecting RFFT bins for one band."""
    bin_count = length // 2 + 1
    if isinstance(band, BinBand):
        last = band.first if band.last is None else band.last
        if band.first < 0 or last >= bin_count or band.first > last:
            raise ValueError(f"bin band {band.name!r} is outside RFFT bins for length {length}")
        mask = np.zeros(bin_count, dtype=bool)
        mask[band.first : last + 1] = True
        return mask

    frequencies = rfft_frequencies(length, sample_rate)
    if band.low > band.high:
        raise ValueError(f"frequency band {band.name!r} has low > high")
    low_match = frequencies >= band.low if band.low_inclusive else frequencies > band.low
    high_match = frequencies <= band.high if band.high_inclusive else frequencies < band.high
    return np.asarray(low_match & high_match, dtype=bool)


def _broadcast_mask(mask: np.ndarray, ndim: int, axis: int = -1) -> np.ndarray:
    shape = [1] * ndim
    shape[axis] = mask.shape[0]
    return mask.reshape(shape)


def weighted_rfft_power(
    waveform: Any,
    *,
    axis: int = -1,
    fft_length: int | None = None,
    norm: str | None = None,
) -> Any:
    """Compute endpoint-weighted ``|RFFT|**2`` with the RFFT axis last."""
    length = waveform.shape[axis] if fft_length is None else fft_length
    spectrum = autograd_fft.rfft(waveform, n=fft_length, axis=axis, norm=norm)
    weights = rfft_endpoint_weights(length)
    weight_shape = [1] * spectrum.ndim
    weight_shape[axis] = weights.size
    weights = np.asarray(weights).reshape(weight_shape)
    return weights * anp.abs(spectrum) ** 2


def band_energy(
    waveform: Any,
    band: BandSpec,
    *,
    sample_rate: float = 1.0,
    axis: int = -1,
    fft_length: int | None = None,
    norm: str | None = None,
) -> Any:
    """Compute one endpoint-correct band energy, differentiable with Autograd."""
    resolved = coerce_band(band, sample_rate)
    length = waveform.shape[axis] if fft_length is None else fft_length
    mask = band_mask(length, resolved, sample_rate)
    power = weighted_rfft_power(waveform, axis=axis, fft_length=fft_length, norm=norm)
    mask_value = _broadcast_mask(mask.astype(np.float64), power.ndim, axis)
    return anp.sum(power * mask_value, axis=axis)


def band_energies(
    waveform: Any,
    bands: Sequence[BandSpec],
    *,
    sample_rate: float = 1.0,
    axis: int = -1,
    fft_length: int | None = None,
    norm: str | None = None,
) -> Any:
    """Compute energies for all bands; scalar input yields ``(K,)`` and batch yields ``(B, K)``."""
    resolved_bands = [coerce_band(band, sample_rate) for band in bands]
    length = waveform.shape[axis] if fft_length is None else fft_length
    power = weighted_rfft_power(waveform, axis=axis, fft_length=fft_length, norm=norm)
    energies = []
    for band in resolved_bands:
        mask = band_mask(length, band, sample_rate)
        mask_value = _broadcast_mask(mask.astype(np.float64), power.ndim, axis)
        energies.append(anp.sum(power * mask_value, axis=axis))
    return anp.stack(energies, axis=-1)


def total_spectral_energy(
    waveform: Any,
    *,
    axis: int = -1,
    fft_length: int | None = None,
    norm: str | None = None,
) -> Any:
    """Compute the complete endpoint-correct half-spectrum energy."""
    power = weighted_rfft_power(waveform, axis=axis, fft_length=fft_length, norm=norm)
    return anp.sum(power, axis=axis)


@dataclass(frozen=True)
class WaveformBandRecord:
    """Audit result for one waveform and its stable source identifier."""

    waveform_id: Any
    length: int
    band_energies: dict[str, float]
    band_contributions: dict[str, float]
    total_energy: float
    selected_energy: float
    selected_bin_ranges: dict[str, tuple[int, int] | None]
    decision: Any = None


@dataclass(frozen=True)
class WaveformAuditReport:
    """Batch audit table with row order aligned to ``ids``."""

    band_names: tuple[str, ...]
    sample_rate: float
    ids: tuple[Any, ...]
    lengths: tuple[int, ...]
    energies: np.ndarray
    contributions: np.ndarray
    total_energies: np.ndarray
    selected_energies: np.ndarray
    records: tuple[WaveformBandRecord, ...]

    def by_id(self, waveform_id: Any) -> WaveformBandRecord:
        return self.records[self.ids.index(waveform_id)]

    def as_dict(self) -> dict[str, Any]:
        return {
            "band_names": list(self.band_names),
            "sample_rate": self.sample_rate,
            "ids": list(self.ids),
            "lengths": list(self.lengths),
            "energies": self.energies.tolist(),
            "contributions": self.contributions.tolist(),
            "total_energies": self.total_energies.tolist(),
            "selected_energies": self.selected_energies.tolist(),
            "records": [record.__dict__ for record in self.records],
        }


class WaveformEnergyAuditor:
    """Run a memory-bounded, per-waveform band-energy audit."""

    def __init__(
        self,
        bands: Sequence[BandSpec] | None = None,
        *,
        sample_rate: float = 1.0,
        threshold: float | None = None,
        gate: GateFunction | None = None,
        threshold_mode: str = "upper_energy",
    ) -> None:
        if sample_rate <= 0:
            raise ValueError("sample_rate must be positive")
        if threshold_mode not in {"upper_energy", "lower_energy"}:
            raise ValueError("threshold_mode must be 'upper_energy' or 'lower_energy'")
        self.sample_rate = float(sample_rate)
        default_band = FrequencyBand("all_frequency", 0.0, float("inf"), high_inclusive=True)
        self.bands = tuple(coerce_band(band, self.sample_rate) for band in (bands or [default_band]))
        self.threshold = threshold
        self.gate = gate
        self.threshold_mode = threshold_mode

    def differentiable_energies(self, waveforms: Any) -> Any:
        """Return differentiable ``(K,)`` or ``(B, K)`` band energies."""
        return band_energies(waveforms, self.bands, sample_rate=self.sample_rate)

    def audit(
        self,
        waveforms: Any,
        ids: Sequence[Any] | None = None,
        valid_lengths: Sequence[int] | None = None,
    ) -> WaveformAuditReport:
        items = _normalize_waveforms(waveforms, ids)
        if valid_lengths is not None and len(valid_lengths) != len(items):
            raise ValueError("valid_lengths must have one entry per waveform")

        masks_by_length: dict[int, tuple[np.ndarray, ...]] = {}
        records: list[WaveformBandRecord] = []
        energy_rows: list[np.ndarray] = []
        contribution_rows: list[np.ndarray] = []
        totals: list[float] = []
        selected: list[float] = []
        lengths: list[int] = []

        for row_index, (waveform_id, waveform) in enumerate(items):
            data = np.asarray(waveform, dtype=np.float64)
            if data.ndim != 1:
                raise ValueError(f"waveform {waveform_id!r} must be one-dimensional")
            if not np.all(np.isfinite(data)):
                raise ValueError(f"waveform {waveform_id!r} contains non-finite values")
            length = data.shape[0]
            if valid_lengths is not None:
                length = int(valid_lengths[row_index])
                if length < 1 or length > data.shape[0]:
                    raise ValueError(f"invalid valid length for waveform {waveform_id!r}")
            valid_data = data[:length]

            if length not in masks_by_length:
                masks_by_length[length] = tuple(
                    band_mask(length, band, self.sample_rate) for band in self.bands
                )
            masks = masks_by_length[length]
            power = rfft_endpoint_weights(length) * np.abs(np.fft.rfft(valid_data)) ** 2

            band_values = np.asarray([float(np.sum(mask * power)) for mask in masks])
            total_energy = float(power.sum())
            selected_energy = float(band_values.sum())
            if total_energy > 0.0:
                contributions = band_values / total_energy
            else:
                contributions = np.zeros_like(band_values)

            band_energy_map = {band.name: float(value) for band, value in zip(self.bands, band_values)}
            contribution_map = {band.name: float(value) for band, value in zip(self.bands, contributions)}
            bin_ranges_map = {}
            for band, mask in zip(self.bands, masks):
                selected_indices = np.flatnonzero(mask)
                if selected_indices.size == 0:
                    bin_ranges_map[band.name] = None
                else:
                    bin_ranges_map[band.name] = (
                        int(selected_indices[0]),
                        int(selected_indices[-1]),
                    )
            record = WaveformBandRecord(
                waveform_id=waveform_id,
                length=length,
                band_energies=band_energy_map,
                band_contributions=contribution_map,
                total_energy=total_energy,
                selected_energy=selected_energy,
                selected_bin_ranges=bin_ranges_map,
                decision=None,
            )
            record = replace(record, decision=self._decision(record))
            records.append(record)
            energy_rows.append(band_values)
            contribution_rows.append(contributions)
            totals.append(total_energy)
            selected.append(selected_energy)
            lengths.append(length)

        return WaveformAuditReport(
            band_names=tuple(band.name for band in self.bands),
            sample_rate=self.sample_rate,
            ids=tuple(waveform_id for waveform_id, _ in items),
            lengths=tuple(lengths),
            energies=np.asarray(energy_rows, dtype=np.float64),
            contributions=np.asarray(contribution_rows, dtype=np.float64),
            total_energies=np.asarray(totals, dtype=np.float64),
            selected_energies=np.asarray(selected, dtype=np.float64),
            records=tuple(records),
        )

    def _decision(self, record: WaveformBandRecord) -> Any:
        if self.gate is not None:
            return self.gate(record)
        if self.threshold is None:
            return None
        if self.threshold_mode == "upper_energy":
            return "pass" if record.selected_energy <= self.threshold else "review"
        return "pass" if record.selected_energy >= self.threshold else "review"


def audit_waveforms(
    waveforms: Any,
    bands: Sequence[BandSpec] | None = None,
    *,
    ids: Sequence[Any] | None = None,
    valid_lengths: Sequence[int] | None = None,
    sample_rate: float = 1.0,
    threshold: float | None = None,
    gate: GateFunction | None = None,
    threshold_mode: str = "upper_energy",
) -> WaveformAuditReport:
    """Convenience wrapper around :class:`WaveformEnergyAuditor`."""
    auditor = WaveformEnergyAuditor(
        bands,
        sample_rate=sample_rate,
        threshold=threshold,
        gate=gate,
        threshold_mode=threshold_mode,
    )
    return auditor.audit(waveforms, ids=ids, valid_lengths=valid_lengths)


def _normalize_waveforms(waveforms: Any, ids: Sequence[Any] | None) -> list[tuple[Any, Any]]:
    if isinstance(waveforms, Mapping):
        items = list(waveforms.items())
        if ids is not None:
            raise ValueError("ids cannot be supplied when waveforms is a mapping")
    elif isinstance(waveforms, np.ndarray) and waveforms.ndim == 2:
        arrays = [waveforms[index] for index in range(waveforms.shape[0])]
        default_ids: Sequence[Any] = list(range(waveforms.shape[0]))
        items = list(zip(ids if ids is not None else default_ids, arrays))
    elif isinstance(waveforms, np.ndarray) and waveforms.ndim == 1:
        arrays = [waveforms]
        default_ids = [0]
        items = list(zip(ids if ids is not None else default_ids, arrays))
    else:
        arrays = list(waveforms)
        default_ids = list(range(len(arrays)))
        items = list(zip(ids if ids is not None else default_ids, arrays))

    resolved_ids = [waveform_id for waveform_id, _ in items]
    if len(set(resolved_ids)) != len(resolved_ids):
        raise ValueError("waveform ids must be unique")
    if ids is not None and not isinstance(waveforms, Mapping) and len(ids) != len(arrays):
        raise ValueError("ids must have one entry per waveform")
    return items
