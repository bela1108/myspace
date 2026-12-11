"""Full-observation diagnostics for the Kneedle state machine.

The scanner in this module is intentionally index-based and linear in the
number of observations.  It records every extremum/state transition and
every trigger while leaving the original ``KneeLocator`` arrays untouched.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

import numpy as np


@dataclass(frozen=True)
class ExtremumStateEvent:
    """One maximum/minimum observation encountered by the detector."""

    index: int
    kind: str
    order: int
    difference: float
    threshold: Optional[float]
    active_after: bool
    overlap: bool
    traversed: bool


@dataclass(frozen=True)
class DetectionTrigger:
    """A threshold crossing which produces one candidate knee."""

    sequence: int
    anchor_index: int
    check_index: int
    crossing_index: int
    maximum_order: int
    threshold: float
    anchor_difference: float
    crossing_difference: float
    score: float
    threshold_margin: float


@dataclass(frozen=True)
class DetectionScan:
    """Linear scan result containing the complete state trajectory."""

    events: Tuple[ExtremumStateEvent, ...]
    triggers: Tuple[DetectionTrigger, ...]
    overlap_indices: Tuple[int, ...]
    first_maximum_index: Optional[int]


@dataclass(frozen=True)
class DiagnosticEvent:
    """A state event enriched with the original and normalized coordinates."""

    index: int
    kind: str
    order: int
    x: float
    normalized_x: float
    difference: float
    threshold: Optional[float]
    active_after: bool
    overlap: bool
    traversed: bool


@dataclass(frozen=True)
class CandidateTracePoint:
    """One candidate in the deterministic online candidate trajectory."""

    sequence: int
    anchor_index: int
    check_index: int
    crossing_index: int
    maximum_order: int
    knee_index: int
    knee: float
    normalized_knee: float
    knee_y: float
    normalized_knee_y: float
    threshold: float
    anchor_difference: float
    crossing_difference: float
    score: float
    threshold_margin: float
    mirrored_observation: bool


@dataclass(frozen=True)
class DiagnosticTrace:
    """Immutable, full-resolution diagnostic result for one curve."""

    n: int
    curve: str
    direction: str
    sensitivity: float
    online_mode: bool
    x: np.ndarray
    y: np.ndarray
    x_normalized: np.ndarray
    y_normalized: np.ndarray
    x_difference: np.ndarray
    y_difference: np.ndarray
    maxima_indices: np.ndarray
    minima_indices: np.ndarray
    overlap_indices: Tuple[int, ...]
    events: Tuple[DiagnosticEvent, ...]
    candidates: Tuple[CandidateTracePoint, ...]
    trigger_points: Tuple[CandidateTracePoint, ...]
    first_candidate: Optional[CandidateTracePoint]
    last_candidate: Optional[CandidateTracePoint]
    current_knee: Optional[float]
    current_norm_knee: Optional[float]
    offline_knee: Optional[float]
    offline_norm_knee: Optional[float]
    online_knee: Optional[float]
    online_norm_knee: Optional[float]

    @property
    def overlap_points(self) -> Tuple[int, ...]:
        """Indices present in both the maximum and minimum index arrays."""
        return self.overlap_indices

    @property
    def candidate_indices(self) -> np.ndarray:
        """Difference-curve anchor indices in online candidate order."""
        return np.asarray([point.anchor_index for point in self.candidates], dtype=int)

    @property
    def candidate_knees(self) -> np.ndarray:
        """Original-x candidate positions in online candidate order."""
        return np.asarray([point.knee for point in self.candidates], dtype=float)

    @property
    def candidate_norm_knees(self) -> np.ndarray:
        """Normalized-x candidate coordinates in online candidate order."""
        return np.asarray(
            [point.normalized_knee for point in self.candidates], dtype=float
        )

    @property
    def candidate_scores(self) -> np.ndarray:
        """Normalized difference drop from anchor maximum to crossing."""
        return np.asarray([point.score for point in self.candidates], dtype=float)

    @property
    def disabled_indices(self) -> Tuple[int, ...]:
        """Traversed minimum events which switched detection off."""
        return tuple(
            event.index
            for event in self.events
            if event.kind == "minimum" and event.traversed
        )

    @property
    def deactivation_indices(self) -> Tuple[int, ...]:
        """Alias for :attr:`disabled_indices`."""
        return self.disabled_indices

    @property
    def reactivated_indices(self) -> Tuple[int, ...]:
        """Traversed maximum events which switched detection on."""
        return tuple(
            event.index
            for event in self.events
            if event.kind == "maximum" and event.traversed
        )

    @property
    def candidate_trajectory(self) -> Tuple[CandidateTracePoint, ...]:
        """Alias for the ordered candidate tuple."""
        return self.candidates

    @property
    def trigger_trajectory(self) -> Tuple[CandidateTracePoint, ...]:
        """Every threshold crossing, including repeated confirmations."""
        return self.trigger_points

    @property
    def trigger_scores(self) -> np.ndarray:
        """Scores for every raw threshold crossing in scan order."""
        return np.asarray([point.score for point in self.trigger_points], dtype=float)

    def to_dict(self) -> dict:
        """Return a JSON-friendly-ish mapping containing the core trajectories."""
        return {
            "n": self.n,
            "curve": self.curve,
            "direction": self.direction,
            "S": self.sensitivity,
            "overlap_indices": list(self.overlap_indices),
            "disabled_indices": list(self.disabled_indices),
            "deactivation_indices": list(self.deactivation_indices),
            "reactivated_indices": list(self.reactivated_indices),
            "trigger_count": len(self.trigger_points),
            "first_trigger_sequences": [
                point.sequence for point in self.candidates
            ],
            "candidate_indices": self.candidate_indices.tolist(),
            "candidate_knees": self.candidate_knees.tolist(),
            "candidate_norm_knees": self.candidate_norm_knees.tolist(),
            "candidate_scores": self.candidate_scores.tolist(),
            "offline_knee": self.offline_knee,
            "offline_norm_knee": self.offline_norm_knee,
            "online_knee": self.online_knee,
            "online_norm_knee": self.online_norm_knee,
        }

    _KEY_ALIASES = {
        "overlap_points": "overlap_indices",
        "overlap_indices": "overlap_indices",
        "disabled_points": "disabled_indices",
        "deactivated_points": "deactivation_indices",
        "disabled_indices": "disabled_indices",
        "deactivation_indices": "deactivation_indices",
        "reactivated_points": "reactivated_indices",
        "reactivated_indices": "reactivated_indices",
        "candidates": "candidates",
        "candidate_trajectory": "candidates",
        "candidate_records": "candidates",
        "candidate_scores": "candidate_scores",
        "candidate_norm_coordinates": "candidate_norm_knees",
        "candidate_norm_knees": "candidate_norm_knees",
        "online_candidate_order": "candidate_knees",
    }

    def __getitem__(self, key: str):
        if key in self._KEY_ALIASES:
            return getattr(self, self._KEY_ALIASES[key])
        serialized = self.to_dict()
        if key in serialized:
            return serialized[key]
        return getattr(self, key)

    def get(self, key: str, default=None):
        """Mapping-style lookup with a default for unknown diagnostic keys."""
        try:
            return self[key]
        except (KeyError, AttributeError):
            return default


def scan_detection_state(
    y_difference: np.ndarray,
    maxima_indices: np.ndarray,
    minima_indices: np.ndarray,
    thresholds: np.ndarray,
    stop_at_first: bool = False,
) -> DetectionScan:
    """Run the original Kneedle active/inactive state machine in linear time.

    The control flow and ordering match ``KneeLocator.find_knee``: maxima
    update the threshold and re-enable detection, minima reset the threshold
    and disable detection, and a crossing is evaluated at the current index
    against the next difference value.
    """
    difference = np.asarray(y_difference, dtype=float)
    maxima = np.asarray(maxima_indices, dtype=int)
    minima = np.asarray(minima_indices, dtype=int)
    threshold_values = np.asarray(thresholds, dtype=float)
    n = difference.size

    if maxima.size == 0:
        return DetectionScan((), (), (), None)

    maximum_mask = np.zeros(n, dtype=bool)
    minimum_mask = np.zeros(n, dtype=bool)
    maximum_mask[maxima] = True
    minimum_mask[minima] = True

    maximum_order = {int(index): order for order, index in enumerate(maxima)}
    minimum_order = {int(index): order for order, index in enumerate(minima)}
    overlap_indices = tuple(
        int(index) for index in np.intersect1d(maxima, minima)
    )
    overlap_set = set(overlap_indices)

    first_maximum = int(maxima[0])
    events = []
    triggers = []

    detection_active = True
    threshold = None
    anchor_index = None
    anchor_order = None
    sequence = 0

    for index in range(n):
        at_maximum = bool(maximum_mask[index])
        at_minimum = bool(minimum_mask[index])
        traversed = first_maximum <= index < n - 1

        if not traversed:
            if at_maximum:
                events.append(
                    ExtremumStateEvent(
                        index=index,
                        kind="maximum",
                        order=maximum_order[index],
                        difference=float(difference[index]),
                        threshold=float(threshold) if threshold is not None else None,
                        active_after=detection_active,
                        overlap=index in overlap_set,
                        traversed=False,
                    )
                )
            if at_minimum:
                events.append(
                    ExtremumStateEvent(
                        index=index,
                        kind="minimum",
                        order=minimum_order[index],
                        difference=float(difference[index]),
                        threshold=float(threshold) if threshold is not None else None,
                        active_after=detection_active,
                        overlap=index in overlap_set,
                        traversed=False,
                    )
                )
            continue

        if at_maximum:
            maximum_order_value = maximum_order[index]
            threshold = float(threshold_values[maximum_order_value])
            anchor_index = index
            anchor_order = maximum_order_value
            detection_active = True
            events.append(
                ExtremumStateEvent(
                    index=index,
                    kind="maximum",
                    order=maximum_order_value,
                    difference=float(difference[index]),
                    threshold=threshold,
                    active_after=True,
                    overlap=index in overlap_set,
                    traversed=True,
                )
            )

        if at_minimum:
            minimum_order_value = minimum_order[index]
            threshold = 0.0
            detection_active = False
            events.append(
                ExtremumStateEvent(
                    index=index,
                    kind="minimum",
                    order=minimum_order_value,
                    difference=float(difference[index]),
                    threshold=0.0,
                    active_after=False,
                    overlap=index in overlap_set,
                    traversed=True,
                )
            )

        if (
            detection_active
            and threshold is not None
            and difference[index + 1] < threshold
        ):
            sequence += 1
            crossing_index = index + 1
            anchor_difference = float(difference[anchor_index])
            crossing_difference = float(difference[crossing_index])
            threshold_margin = float(threshold - crossing_difference)
            triggers.append(
                DetectionTrigger(
                    sequence=sequence,
                    anchor_index=anchor_index,
                    check_index=index,
                    crossing_index=crossing_index,
                    maximum_order=int(anchor_order),
                    threshold=threshold,
                    anchor_difference=anchor_difference,
                    crossing_difference=crossing_difference,
                    score=anchor_difference - crossing_difference,
                    threshold_margin=threshold_margin,
                )
            )
            if stop_at_first:
                return DetectionScan(
                    tuple(events),
                    tuple(triggers),
                    overlap_indices,
                    first_maximum,
                )

    return DetectionScan(
        tuple(events),
        tuple(triggers),
        overlap_indices,
        first_maximum,
    )
