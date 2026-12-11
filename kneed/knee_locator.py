import numpy as np
from scipy.signal import argrelextrema
from typing import Tuple, Optional, Iterable

from .diagnostics import (
    CandidateTracePoint,
    DiagnosticEvent,
    DiagnosticTrace,
    scan_detection_state,
)

VALID_CURVE = ["convex", "concave"]
VALID_DIRECTION = ["increasing", "decreasing"]

try:
    import matplotlib.pyplot as plt
except ImportError:
    _has_matplotlib = False
    _matplotlib_not_found_err = ModuleNotFoundError(
        "This function needs Matplotlib to be executed. Please run command `pip install kneed[plot]` "
    )
else:
    _has_matplotlib = True


class KneeLocator(object):
    """Once instantiated, this class attempts to find the point of maximum
    curvature on a line. The knee is accessible via the ``.knee`` attribute.

    Parameters
    ----------
    x : array-like
        x values, must be the same length as y.
    y : array-like
        y values, must be the same length as x.
    S : float, default 1.0
        Sensitivity. The number of minimum data points below the local
        distance maximum before calling a knee. The original paper suggests
        a default of 1.0.
    curve : str, default "concave"
        If ``"concave"``, the algorithm will detect knees. If ``"convex"``,
        it will detect elbows.
    direction : str, default "increasing"
        One of ``{"increasing", "decreasing"}``.
    interp_method : str, default "interp1d"
        One of ``{"interp1d", "polynomial"}``. ``"interp1d"`` uses ``y`` as
        given; ``"polynomial"`` smooths ``y`` with a polynomial fit.
    online : bool, default False
        If True, kneed will correct old knee points as it traverses the
        curve. If False, it returns the first knee found.
    polynomial_degree : int, default 7
        The degree of the fitting polynomial. Only used when
        ``interp_method="polynomial"``. Passed to ``numpy.polyfit`` as
        the ``deg`` parameter.

    Attributes
    ----------
    x : numpy.ndarray
        x values.
    y : numpy.ndarray
        y values.
    S : float
        Sensitivity, original paper suggests default of 1.0.
    curve : str
        If ``"concave"``, the algorithm detects knees. If ``"convex"``,
        it detects elbows.
    direction : str
        One of ``{"increasing", "decreasing"}``.
    interp_method : str
        One of ``{"interp1d", "polynomial"}``.
    online : bool
        If True, corrects old knee points. If False, returns first knee.
    polynomial_degree : int
        The degree of the fitting polynomial.
    N : int
        The number of ``x`` values in the input data.
    Ds_y : numpy.ndarray
        The y values from the fitted spline.
    x_normalized : numpy.ndarray
        The normalized x values.
    y_normalized : numpy.ndarray
        The normalized y values.
    x_difference : numpy.ndarray
        The x values of the difference curve.
    y_difference : numpy.ndarray
        The y values of the difference curve.
    maxima_indices : numpy.ndarray
        The indices of each of the maxima on the difference curve.
    x_difference_maxima : numpy.ndarray
        The x values from the difference curve where the local maxima
        are located.
    y_difference_maxima : numpy.ndarray
        The y values from the difference curve where the local maxima
        are located.
    minima_indices : numpy.ndarray
        The indices of each of the minima on the difference curve.
    x_difference_minima : numpy.ndarray
        The x values from the difference curve where the local minima
        are located.
    y_difference_minima : numpy.ndarray
        The y values from the difference curve where the local minima
        are located.
    Tmx : numpy.ndarray
        The threshold values on the difference curve for determining the
        knee point.
    knee : float or None
        The x value of the knee point. None if no knee/elbow was detected.
    knee_y : float or None
        The y value of the knee point. None if no knee/elbow was detected.
    norm_knee : float or None
        The normalized x value of the knee point.
    norm_knee_y : float or None
        The normalized y value of the knee point.
    all_knees : list
        All the x values of the identified knee points, in the order they were found.
    all_norm_knees : list
        All the normalized x values of the identified knee points.
    all_knees_y : list
        All the y values of the identified knee points.
    all_norm_knees_y : list
        All the normalized y values of the identified knee points.
    overlap_indices : numpy.ndarray
        Indices present in both the difference-curve maximum and minimum arrays.
    diagnostic_trace : kneed.diagnostics.DiagnosticTrace
        Full-resolution event and candidate trajectory for the complete curve.
    diagnostic_report : kneed.diagnostics.DiagnosticTrace
        Alias for ``diagnostic_trace``.
    diagnostic_history : list
        Distinct diagnostic reports retained for this locator. Repeated
        ``diagnose()`` calls reuse the cached report and do not append again.
    elbow : float or None
        Alias for ``knee``.
    elbow_y : float or None
        Alias for ``knee_y``.
    norm_elbow : float or None
        Alias for ``norm_knee``.
    norm_elbow_y : float or None
        Alias for ``norm_knee_y``.
    all_elbows : set
        Alias for ``all_knees``.
    all_elbows_y : list
        Alias for ``all_knees_y``.
    all_norm_elbows : set
        Alias for ``all_norm_knees``.
    all_norm_elbows_y : list
        Alias for ``all_norm_knees_y``.
    """

    def __init__(
        self,
        x: Iterable[float],
        y: Iterable[float],
        S: float = 1.0,
        curve: str = "concave",
        direction: str = "increasing",
        interp_method: str = "interp1d",
        online: bool = False,
        polynomial_degree: int = 7,
    ):
        # Step 0: Raw Input
        self.x = np.array(x)
        self.y = np.array(y)
        if len(self.x) != len(self.y):
            raise ValueError("x and y must be the same length.")
        self.curve = curve
        self.direction = direction
        self.N = len(self.x)
        self.S = S
        self.all_knees = []
        self.all_norm_knees = []
        self.all_knees_y = []
        self.all_norm_knees_y = []
        self.online = online
        self.polynomial_degree = polynomial_degree

        # Full-resolution diagnostic state.  The report is built once and
        # returned by repeated ``diagnose()`` calls without appending history.
        self._known_knees = set()
        self._diagnostic_trace: Optional[DiagnosticTrace] = None
        self.diagnostic_trace: Optional[DiagnosticTrace] = None
        self.diagnostic_report: Optional[DiagnosticTrace] = None
        self.diagnostic_history = []

        # I'm implementing Look Before You Leap (LBYL) validation for direction
        # and curve arguments. This is not preferred in Python. The motivation
        # is that the logic inside the conditional once y_difference[j] is less
        # than threshold in find_knee() could have been evaluated improperly if
        # they weren't one of convex, concave, increasing, or decreasing,
        # respectively.
        valid_curve = self.curve in VALID_CURVE
        valid_direction = self.direction in VALID_DIRECTION
        if not all((valid_curve, valid_direction)):
            raise ValueError(
                "Please check that the curve and direction arguments are valid."
            )

        # Step 1: smooth the data. "interp1d" means no smoothing: a linear
        # interpolant evaluated at its own x values returns y unchanged.
        if interp_method == "interp1d":
            self.Ds_y = self.y.astype(float)
        elif interp_method == "polynomial":
            p = np.poly1d(np.polyfit(x, y, self.polynomial_degree))
            self.Ds_y = p(x)
        else:
            raise ValueError(
                "{} is an invalid interp_method parameter, use either 'interp1d' or 'polynomial'".format(
                    interp_method
                )
            )

        # Step 2: normalize values
        self.x_normalized = self.__normalize(self.x)
        self.y_normalized = self.__normalize(self.Ds_y)

        # Step 3: Calculate the Difference curve
        self.y_normalized = self.transform_y(
            self.y_normalized, self.direction, self.curve
        )
        # flipping y by index only mirrors the curve on evenly spaced x;
        # mirror x by value too (paper: x -> x_max - x), keeping ascending order
        if (self.direction, self.curve) in (("decreasing", "concave"), ("increasing", "convex")):
            self.x_normalized = np.flip(1 - self.x_normalized)
        # normalized difference curve
        self.y_difference = self.y_normalized - self.x_normalized
        self.x_difference = self.x_normalized.copy()

        # Step 4: Identify local maxima/minima
        # local maxima
        self.maxima_indices = argrelextrema(self.y_difference, np.greater_equal)[0]
        self.x_difference_maxima = self.x_difference[self.maxima_indices]
        self.y_difference_maxima = self.y_difference[self.maxima_indices]

        # local minima
        self.minima_indices = argrelextrema(self.y_difference, np.less_equal)[0]
        self.x_difference_minima = self.x_difference[self.minima_indices]
        self.y_difference_minima = self.y_difference[self.minima_indices]

        # Equal-comparator extrema can occupy the same observation on plateaus
        # and clipped boundaries.  Keep the intersection as a reviewable index.
        self.overlap_indices = np.intersect1d(
            self.maxima_indices, self.minima_indices
        )

        # O(1) first-observation lookups replace repeated full-array equality
        # scans while preserving the old ``array[array == value][0]`` semantics.
        self._x_first_index = {}
        for index, value in enumerate(self.x):
            if value not in self._x_first_index:
                self._x_first_index[value] = index

        self._x_normalized_first_index = {}
        for index, value in enumerate(self.x_normalized):
            if value not in self._x_normalized_first_index:
                self._x_normalized_first_index[value] = index

        self._mirrored_original_coordinates = (
            self.direction, self.curve
        ) in (("decreasing", "concave"), ("increasing", "convex"))

        # Step 5: Calculate thresholds
        self.Tmx = self.y_difference_maxima - (
            self.S * np.abs(np.diff(self.x_normalized).mean())
        )

        # Step 6: find knee
        self.knee, self.norm_knee = self.find_knee()

        # Step 7: If we have a knee, extract data about it
        self.knee_y = self.norm_knee_y = None
        if self.knee is not None:
            self.knee_y = self.y[self.x == self.knee][0]
            self.norm_knee_y = self.y_normalized[self.x_normalized == self.norm_knee][0]

        # Build the complete diagnostic trajectory after the legacy detection
        # path has populated the public knee lists.
        self.diagnose()

    @staticmethod
    def __normalize(a: Iterable[float]) -> Iterable[float]:
        """Normalize an array to [0, 1].

        Parameters
        ----------
        a : array-like
            The array to normalize.

        Returns
        -------
        numpy.ndarray
            The normalized array.
        """
        a = np.asarray(a, dtype=float)
        return (a - min(a)) / (max(a) - min(a))

    @staticmethod
    def transform_y(y: Iterable[float], direction: str, curve: str) -> float:
        """Transform y to concave, increasing based on given direction and curve.

        Parameters
        ----------
        y : array-like
            The y values to transform.
        direction : str
            One of ``{"increasing", "decreasing"}``.
        curve : str
            One of ``{"concave", "convex"}``.

        Returns
        -------
        numpy.ndarray
            The transformed y values.
        """
        # convert elbows to knees
        if direction == "decreasing":
            if curve == "concave":
                y = np.flip(y)
            elif curve == "convex":
                y = y.max() - y
        elif direction == "increasing" and curve == "convex":
            y = np.flip(y.max() - y)

        return y

    def find_knee(
        self,
    ):
        """Identify the knee value and set the instance attributes.

        This method is called automatically when ``KneeLocator`` is
        instantiated.

        Returns
        -------
        tuple
            ``(knee, norm_knee)`` where each is a float or None.
        """
        _scan, candidates = self._scan_detection_candidates(
            stop_at_first=not self.online
        )
        if not candidates:
            # No local maximum/trigger produced a knee.  The difference curve
            # may be unsuitable or the curve/direction arguments may be wrong.
            return None, None

        selected = candidates[0] if not self.online else candidates[-1]
        for candidate in candidates:
            if candidate.knee not in self._known_knees:
                self._known_knees.add(candidate.knee)
                self.all_knees.append(candidate.knee)
                self.all_norm_knees.append(candidate.normalized_knee)
                self.all_knees_y.append(candidate.knee_y)
                self.all_norm_knees_y.append(candidate.normalized_knee_y)

        return selected.knee, selected.normalized_knee

    def _map_knee_coordinates(self, anchor_index: int):
        """Map a difference-curve anchor to legacy original/normalized coordinates."""
        if self.curve == "convex":
            if self.direction == "decreasing":
                knee = self.x[anchor_index]
                norm_knee = self.x_normalized[anchor_index]
                original_index = anchor_index
                mirrored = False
            else:
                knee = self.x[-(anchor_index + 1)]
                norm_knee = self.x_normalized[anchor_index]
                original_index = self.N - 1 - anchor_index
                mirrored = True
        elif self.curve == "concave":
            if self.direction == "decreasing":
                knee = self.x[-(anchor_index + 1)]
                norm_knee = self.x_normalized[anchor_index]
                original_index = self.N - 1 - anchor_index
                mirrored = True
            else:
                knee = self.x[anchor_index]
                norm_knee = self.x_normalized[anchor_index]
                original_index = anchor_index
                mirrored = False
        else:  # pragma: no cover - validated in ``__init__``
            raise ValueError("Please check that the curve and direction arguments are valid.")

        return knee, norm_knee, original_index, mirrored

    def _scan_detection_candidates(
        self, stop_at_first: bool = False
    ) -> Tuple[object, Tuple[CandidateTracePoint, ...]]:
        """Run the linear state scan and enrich triggers with observations."""
        scan = scan_detection_state(
            self.y_difference,
            self.maxima_indices,
            self.minima_indices,
            self.Tmx,
            stop_at_first=stop_at_first,
        )

        candidates = []
        for trigger in scan.triggers:
            knee, norm_knee, mapped_index, mirrored = self._map_knee_coordinates(
                trigger.anchor_index
            )
            knee_index = self._x_first_index.get(knee, mapped_index)
            normalized_knee_index = self._x_normalized_first_index.get(
                norm_knee, trigger.anchor_index
            )

            candidates.append(
                CandidateTracePoint(
                    sequence=trigger.sequence,
                    anchor_index=trigger.anchor_index,
                    check_index=trigger.check_index,
                    crossing_index=trigger.crossing_index,
                    maximum_order=trigger.maximum_order,
                    knee_index=int(knee_index),
                    knee=knee,
                    normalized_knee=norm_knee,
                    knee_y=float(self.y[knee_index]),
                    normalized_knee_y=float(
                        self.y_normalized[normalized_knee_index]
                    ),
                    threshold=trigger.threshold,
                    anchor_difference=trigger.anchor_difference,
                    crossing_difference=trigger.crossing_difference,
                    score=trigger.score,
                    threshold_margin=trigger.threshold_margin,
                    mirrored_observation=mirrored,
                )
            )

        return scan, tuple(candidates)

    def build_diagnostic_trace(self) -> DiagnosticTrace:
        """Build the complete full-resolution diagnostic trajectory."""
        scan, candidates = self._scan_detection_candidates(stop_at_first=False)
        events = tuple(
            DiagnosticEvent(
                index=event.index,
                kind=event.kind,
                order=event.order,
                x=float(self.x[event.index]),
                normalized_x=float(self.x_normalized[event.index]),
                difference=event.difference,
                threshold=event.threshold,
                active_after=event.active_after,
                overlap=event.overlap,
                traversed=event.traversed,
            )
            for event in scan.events
        )

        # The legacy public history deduplicates candidate positions by knee
        # value.  The first trigger for a new position is the retained record;
        # later repeated crossings of the same active anchor remain available
        # as ``trigger_points`` for review.
        unique_candidates = []
        seen_knees = set()
        for candidate in candidates:
            if candidate.knee not in seen_knees:
                seen_knees.add(candidate.knee)
                unique_candidates.append(candidate)

        first_trigger = candidates[0] if candidates else None
        last_trigger = candidates[-1] if candidates else None
        first_candidate = unique_candidates[0] if unique_candidates else None
        last_candidate = unique_candidates[-1] if unique_candidates else None

        return DiagnosticTrace(
            n=self.N,
            curve=self.curve,
            direction=self.direction,
            sensitivity=float(self.S),
            online_mode=bool(self.online),
            x=self.x,
            y=self.y,
            x_normalized=self.x_normalized,
            y_normalized=self.y_normalized,
            x_difference=self.x_difference,
            y_difference=self.y_difference,
            maxima_indices=self.maxima_indices,
            minima_indices=self.minima_indices,
            overlap_indices=scan.overlap_indices,
            events=events,
            candidates=tuple(unique_candidates),
            trigger_points=candidates,
            first_candidate=first_candidate,
            last_candidate=last_candidate,
            current_knee=self.knee,
            current_norm_knee=self.norm_knee,
            offline_knee=first_trigger.knee if first_trigger else None,
            offline_norm_knee=(
                first_trigger.normalized_knee if first_trigger else None
            ),
            online_knee=last_trigger.knee if last_trigger else None,
            online_norm_knee=(
                last_trigger.normalized_knee if last_trigger else None
            ),
        )

    def diagnose(self) -> DiagnosticTrace:
        """Return the cached diagnostic trace for this unchanged curve.

        Repeated calls return the same immutable report and never append another
        copy to ``diagnostic_history``.
        """
        if self._diagnostic_trace is None:
            trace = self.build_diagnostic_trace()
            self._diagnostic_trace = trace
            self.diagnostic_trace = trace
            self.diagnostic_report = trace
            if not self.diagnostic_history:
                self.diagnostic_history.append(trace)
        return self._diagnostic_trace

    @property
    def diagnostic_candidates(self) -> Tuple[CandidateTracePoint, ...]:
        """Ordered candidate records from the complete diagnostic scan."""
        return self.diagnose().candidates

    @property
    def candidate_records(self) -> Tuple[CandidateTracePoint, ...]:
        """Alias for :attr:`diagnostic_candidates`."""
        return self.diagnostic_candidates

    @property
    def candidate_scores(self) -> np.ndarray:
        """Candidate scores in online candidate order."""
        return self.diagnose().candidate_scores

    @property
    def overlap_points(self) -> Tuple[int, ...]:
        """Indices that are both maxima and minima in the difference curve."""
        return tuple(int(index) for index in self.overlap_indices)

    @property
    def disabled_detection_indices(self) -> Tuple[int, ...]:
        """Indices where the state machine switched detection off."""
        return self.diagnose().disabled_indices

    @property
    def deactivation_indices(self) -> Tuple[int, ...]:
        """Alias for :attr:`disabled_detection_indices`."""
        return self.disabled_detection_indices

    @property
    def reactivated_indices(self) -> Tuple[int, ...]:
        """Indices where the state machine switched detection on."""
        return self.diagnose().reactivated_indices

    @property
    def diagnostics(self) -> DiagnosticTrace:
        """Alias for the cached :meth:`diagnose` report."""
        return self.diagnose()

    @property
    def diagnostic(self) -> DiagnosticTrace:
        """Alias for the cached :meth:`diagnose` report."""
        return self.diagnose()

    @property
    def trace(self) -> DiagnosticTrace:
        """Alias for the cached diagnostic trace."""
        return self.diagnose()

    @property
    def disabled_points(self) -> Tuple[int, ...]:
        """Alias for :attr:`disabled_detection_indices`."""
        return self.disabled_detection_indices

    @property
    def re_enabled_indices(self) -> Tuple[int, ...]:
        """Alias for :attr:`reactivated_indices`."""
        return self.reactivated_indices

    @property
    def reenabled_indices(self) -> Tuple[int, ...]:
        """Alias for :attr:`reactivated_indices`."""
        return self.reactivated_indices

    @property
    def candidate_trajectory(self) -> Tuple[CandidateTracePoint, ...]:
        """Ordered deduplicated candidate records."""
        return self.diagnose().candidates

    @property
    def candidate_norm_coordinates(self) -> np.ndarray:
        """Normalized coordinates aligned with :attr:`candidate_scores`."""
        return self.diagnose().candidate_norm_knees

    def plot_knee_normalized(
        self,
        figsize: Optional[Tuple[int, int]] = None,
        title: str = "Normalized Knee Point",
        xlabel: Optional[str] = None,
        ylabel: Optional[str] = None,
    ):
        """Plot the normalized curve, the difference curve, and the knee.

        Parameters
        ----------
        figsize : tuple of int, optional
            The figure size of the plot, e.g. ``(12, 8)``.
        title : str, default "Normalized Knee Point"
            Title of the visualization.
        xlabel : str, optional
            X-axis label.
        ylabel : str, optional
            Y-axis label.
        """
        if not _has_matplotlib:
            raise _matplotlib_not_found_err

        if figsize is None:
            figsize = (6, 6)

        plt.figure(figsize=figsize)
        plt.title(title)
        if xlabel:
            plt.xlabel(xlabel)
        if ylabel:
            plt.ylabel(ylabel)
        plt.plot(self.x_normalized, self.y_normalized, "b", label="normalized curve")
        plt.plot(self.x_difference, self.y_difference, "r", label="difference curve")
        plt.xticks(
            np.arange(self.x_normalized.min(), self.x_normalized.max() + 0.1, 0.1)
        )
        plt.yticks(
            np.arange(self.y_difference.min(), self.y_normalized.max() + 0.1, 0.1)
        )

        plt.vlines(
            self.norm_knee,
            plt.ylim()[0],
            plt.ylim()[1],
            linestyles="--",
            label="knee/elbow",
        )
        plt.legend(loc="best")

    def plot_knee(
        self,
        figsize: Optional[Tuple[int, int]] = None,
        title: str = "Knee Point",
        xlabel: Optional[str] = None,
        ylabel: Optional[str] = None,
    ):
        """Plot the curve and the knee, if it exists.

        Parameters
        ----------
        figsize : tuple of int, optional
            The figure size of the plot, e.g. ``(12, 8)``.
        title : str, default "Knee Point"
            Title of the visualization.
        xlabel : str, optional
            X-axis label.
        ylabel : str, optional
            Y-axis label.
        """
        if not _has_matplotlib:
            raise _matplotlib_not_found_err

        if figsize is None:
            figsize = (6, 6)

        plt.figure(figsize=figsize)
        plt.title(title)
        if xlabel:
            plt.xlabel(xlabel)
        if ylabel:
            plt.ylabel(ylabel)
        plt.plot(self.x, self.y, "b", label="data")
        plt.vlines(
            self.knee, plt.ylim()[0], plt.ylim()[1], linestyles="--", label="knee/elbow"
        )
        plt.legend(loc="best")

    # Niceties for users working with elbows rather than knees
    @property
    def elbow(self):
        return self.knee

    @property
    def norm_elbow(self):
        return self.norm_knee

    @property
    def elbow_y(self):
        return self.knee_y

    @property
    def norm_elbow_y(self):
        return self.norm_knee_y

    @property
    def all_elbows(self):
        return self.all_knees

    @property
    def all_norm_elbows(self):
        return self.all_norm_knees

    @property
    def all_elbows_y(self):
        return self.all_knees_y

    @property
    def all_norm_elbows_y(self):
        return self.all_norm_knees_y


def diagnose_curve(
    x: Iterable[float],
    y: Iterable[float],
    S: float = 1.0,
    curve: str = "concave",
    direction: str = "increasing",
    interp_method: str = "interp1d",
    polynomial_degree: int = 7,
) -> DiagnosticTrace:
    """Run full-resolution online diagnostics and return the trace report.

    Unlike constructing an offline ``KneeLocator``, this helper always scans
    the complete curve.  The returned report contains both the first offline
    position and the ordered online candidate trajectory.
    """
    locator = KneeLocator(
        x,
        y,
        S=S,
        curve=curve,
        direction=direction,
        interp_method=interp_method,
        online=True,
        polynomial_degree=polynomial_degree,
    )
    return locator.diagnose()


diagnose_knee = diagnose_curve
