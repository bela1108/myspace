# STUMPY
# Copyright 2019 TD Ameritrade. Released under the terms of the 3-Clause BSD license.
# STUMPY is a trademark of TD Ameritrade IP Company, Inc. All rights reserved.

import pickle

import numpy as np

from . import config, core, sdp
from .stump import stump


class ActiveWindowStumpi:
    """
    Compute an incremental matrix profile restricted to an active point window.

    Unlike :class:`stumpy.stumpi` with ``egress=True``, this optional streaming
    mode removes every neighbor whose logical subsequence identity has left the
    active window and recomputes the affected row. The resulting top-k distances,
    stable tie identifiers, and exclusion zone are therefore identical to a
    row-wise full calculation on the current window.

    Parameters
    ----------
    T : numpy.ndarray
        Initial time series. When ``active_window`` is an integer and ``T`` is
        longer, only its most recent ``active_window`` points are retained. When
        ``T`` is shorter, the window grows until it reaches ``active_window``.

    m : int
        Subsequence window size.

    active_window : int, bool, or None, default None
        Number of time-series points in the bounded active window. ``True`` or
        ``None`` uses ``len(T)``. The benchmark contract uses ``active_window=920``
        with an initial array of length 920.

    egress : bool, default True
        Accepted for compatibility with :class:`stumpy.stumpi`. Active windows
        always egress the oldest point once their capacity is full.

    k : int, default 1
        Number of top-k neighbors retained for each subsequence.

    mp : numpy.ndarray, default None
        Optional initial matrix profile in the standard ``(len(T) - m + 1,
        2 * k + 2)`` layout. Indices are interpreted as local to ``T``.

    exclusion_zone : int, default None
        Exclusion-zone radius. When ``None``, uses
        ``int(np.ceil(m / config.STUMPY_EXCL_ZONE_DENOM))``.

    T_subseq_isconstant_func : function, default None
        Callable used to identify constant subsequences, with the same contract
        as in :class:`stumpy.stumpi`.

    active_window_size : int, default None
        Alias for ``active_window``.

    window_size : int, default None
        Another alias for ``active_window``.

    normalize : bool, default True
        Only the z-normalized STUMPY path is currently provided by this class.

    p : float, default 2.0
        Accepted for interface compatibility; z-normalized Euclidean distance is
        always used.

    logical_indices : bool, default False
        When ``False``, ``I_`` and ``left_I_`` use positions in the current
        active window and can be compared directly with ``stumpy.stump(T_, m)``.
        When ``True``, they use continuous logical subsequence IDs across all
        streamed points. The complementary coordinate system is always available
        through ``local_I_``/``logical_I_`` and ``local_left_I_``/
        ``logical_left_I_``.

    Attributes
    ----------
    P_ : numpy.ndarray
        Current top-k matrix profile.

    I_ : numpy.ndarray
        Current top-k indices in the coordinate system selected by
        ``logical_indices``.

    left_P_ : numpy.ndarray
        Current top-1 left matrix profile values.

    left_I_ : numpy.ndarray
        Current top-1 left indices in the selected coordinate system.

    T_ : numpy.ndarray
        Current cleaned active time-series window.

    offset_ : int
        Logical point/subsequence coordinate of ``T_[0]``.

    steps_ : int
        Number of single points consumed by ``update`` calls.

    Methods
    -------
    update(t)
        Consume one point or an array-like batch of points.

    save_state(path)
        Pickle the complete resumable state to ``path``.

    load_state(path)
        Load a state saved by :meth:`save_state`.
    """

    def __init__(
        self,
        T,
        m,
        active_window=None,
        egress=True,
        k=1,
        mp=None,
        exclusion_zone=None,
        T_subseq_isconstant_func=None,
        active_window_size=None,
        window_size=None,
        normalize=True,
        p=2.0,
        logical_indices=False,
    ):
        """
        Initialize an active-window incremental matrix profile.

        Parameters
        ----------
        T : numpy.ndarray
            Initial time series.
        m : int
            Subsequence window size.
        active_window : int, bool, or None
            Number of points in the bounded active window.
        egress : bool
            Compatibility flag; active windows always slide when full.
        k : int
            Number of top neighbors to retain.
        mp : numpy.ndarray or None
            Optional initial matrix profile in standard STUMPY layout.
        exclusion_zone : int or None
            Exclusion-zone radius; defaults to ``ceil(m / 4)``.
        T_subseq_isconstant_func : function or None
            Callable used to identify constant subsequences.
        active_window_size : int or None
            Alias for ``active_window``.
        window_size : int or None
            Another alias for ``active_window``.
        normalize : bool
            Must be ``True`` for the z-normalized path.
        p : float
            Must be ``2.0`` for z-normalized Euclidean distance.
        logical_indices : bool
            Whether ``I_`` uses logical IDs rather than local window IDs.

        Returns
        -------
        None
        """
        if not normalize:
            msg = "ActiveWindowStumpi currently supports normalize=True only"
            raise ValueError(msg)
        if p != 2.0:
            msg = "ActiveWindowStumpi uses z-normalized Euclidean distance (p=2)"
            raise ValueError(msg)
        if int(k) < 1:
            msg = "`k` must be a positive integer"
            raise ValueError(msg)

        self._m = int(m)
        self._k = int(k)
        self._logical_indices = bool(logical_indices)
        self._egress = bool(egress)

        T_initial = core._preprocess(T)
        core.check_window_size(self._m, max_size=T_initial.shape[0])
        n_initial = T_initial.shape[0]

        window = active_window
        if window is None:
            window = active_window_size
        if window is None:
            window = window_size
        if window is None or window is True or window is False:
            window = n_initial
        self._window = int(window)
        if self._window < self._m:
            msg = "`active_window` must be at least `m`"
            raise ValueError(msg)

        self._offset = 0
        if n_initial > self._window:
            self._offset = n_initial - self._window
            T_window = T_initial[-self._window :].copy()
        else:
            T_window = T_initial

        self._n = T_window.shape[0]
        self._L = self._n - self._m + 1
        self._excl_zone = (
            int(np.ceil(self._m / config.STUMPY_EXCL_ZONE_DENOM))
            if exclusion_zone is None
            else int(exclusion_zone)
        )
        if self._excl_zone < 0:
            msg = "`exclusion_zone` must be non-negative"
            raise ValueError(msg)

        if T_subseq_isconstant_func is None:
            T_subseq_isconstant_func = core._rolling_isconstant
        if not callable(T_subseq_isconstant_func):
            msg = (
                "`T_subseq_isconstant_func` was expected to be callable but "
                + f"{type(T_subseq_isconstant_func)} was found."
            )
            raise ValueError(msg)
        self._T_subseq_isconstant_func = T_subseq_isconstant_func

        initial_isconstant = core.process_isconstant(
            T_window, self._m, self._T_subseq_isconstant_func
        )

        if mp is None:
            mp = stump(
                T_window,
                self._m,
                k=self._k,
                T_A_subseq_isconstant=initial_isconstant,
            )
        else:
            mp = np.asarray(mp).copy()

        expected_shape = (self._L, 2 * self._k + 2)
        if mp.shape != expected_shape:
            msg = (
                f"The shape of `mp` must match {expected_shape} but found "
                + f"{mp.shape} instead."
            )
            raise ValueError(msg)

        self._P = mp[:, : self._k].astype(np.float64, copy=True)
        local_I = mp[:, self._k : 2 * self._k].astype(np.int64, copy=True)
        self._I_logical = self._to_logical_ids(local_I, self._offset)

        local_left_I = mp[:, 2 * self._k].astype(np.int64, copy=True)
        self._left_I_logical = self._to_logical_ids(local_left_I, self._offset)
        self._left_P = np.full(self._L, np.inf, dtype=np.float64)

        self._T_isfinite = np.isfinite(T_window)
        preprocessed = core.preprocess(
            T_window,
            self._m,
            T_subseq_isconstant=initial_isconstant,
        )
        self._T = preprocessed[0]
        self._M_T = preprocessed[1]
        self._Σ_T = preprocessed[2]
        self._T_subseq_isconstant = preprocessed[3]
        self._subseq_isfinite = np.all(
            core.rolling_window(self._T_isfinite, self._m), axis=1
        )

        mask = self._left_I_logical == self._I_logical[:, 0]
        self._left_P[mask] = self._P[mask, 0]
        left_rows = np.flatnonzero((self._left_I_logical >= 0) & (~mask))
        for row in left_rows:
            neighbor_local = int(self._left_I_logical[row] - self._offset)
            qt = np.dot(
                self._T[row : row + self._m],
                self._T[neighbor_local : neighbor_local + self._m],
            )
            distance_squared = core._calculate_squared_distance(
                self._m,
                qt,
                self._M_T[row],
                self._Σ_T[row],
                self._M_T[neighbor_local],
                self._Σ_T[neighbor_local],
                bool(self._T_subseq_isconstant[row]),
                bool(self._T_subseq_isconstant[neighbor_local]),
            )
            self._left_P[row] = np.sqrt(distance_squared)

        default_exclusion_zone = int(np.ceil(self._m / config.STUMPY_EXCL_ZONE_DENOM))
        if exclusion_zone is not None and self._excl_zone != default_exclusion_zone:
            for row in range(self._L):
                self._recompute_row(row)

        self._steps = 0
        self._repair_count = 0

    @staticmethod
    def _to_logical_ids(local_ids, offset):
        """
        Convert current-window IDs to continuous logical IDs.

        Parameters
        ----------
        local_ids : numpy.ndarray
            Indices relative to the current active window.
        offset : int
            Logical coordinate of local index zero.

        Returns
        -------
        logical_ids : numpy.ndarray
            Logical indices; ``-1`` missing markers are preserved.
        """
        logical_ids = local_ids.astype(np.int64, copy=True)
        valid = logical_ids >= 0
        logical_ids[valid] += int(offset)
        return logical_ids

    @staticmethod
    def _to_local_ids(logical_ids, offset):
        """
        Convert continuous logical IDs to current-window IDs.

        Parameters
        ----------
        logical_ids : numpy.ndarray
            Logical subsequence identifiers.
        offset : int
            Logical coordinate of local index zero.

        Returns
        -------
        local_ids : numpy.ndarray
            Indices relative to the current active window.
        """
        local_ids = logical_ids.astype(np.int64, copy=True)
        valid = local_ids >= 0
        local_ids[valid] -= int(offset)
        return local_ids

    def _last_window_stats(self):
        """
        Compute mean, standard deviation, and constancy of the newest window.

        Parameters
        ----------
        None

        Returns
        -------
        mean : float
            Rolling mean of the last subsequence.
        std : float
            Rolling standard deviation of the last subsequence.
        isconstant : bool
            Whether the last subsequence is constant.
        """
        if not np.all(self._T_isfinite[-self._m :]):
            return np.inf, np.nan, False

        window = self._T[-self._m :]
        if self._T_subseq_isconstant_func is core._rolling_isconstant:
            isconstant = bool(core._rolling_isconstant(window, self._m)[0])
        else:
            isconstant = bool(
                core.process_isconstant(
                    window, self._m, self._T_subseq_isconstant_func
                )[0]
            )
        mean, std = core.compute_mean_std(window, self._m)
        return float(mean[0]), float(std[0]), bool(isconstant)

    def _refresh_subseq_isfinite(self):
        """
        Recompute the finite-support mask for all current subsequences.

        Parameters
        ----------
        None

        Returns
        -------
        None
        """
        self._subseq_isfinite = np.all(
            core.rolling_window(self._T_isfinite, self._m), axis=1
        )

    def _grow_one(self, value, is_finite):
        """
        Append one point while the active window is still growing.

        Parameters
        ----------
        value : float
            Cleaned numeric point to append.
        is_finite : bool
            Whether the incoming point is finite.

        Returns
        -------
        None
        """
        self._T = np.append(self._T, value)
        self._T_isfinite = np.append(self._T_isfinite, is_finite)

        mean, std, isconstant = self._last_window_stats()
        self._M_T = np.append(self._M_T, mean)
        self._Σ_T = np.append(self._Σ_T, std)
        self._T_subseq_isconstant = np.append(self._T_subseq_isconstant, isconstant)

        self._P = np.append(
            self._P, np.full((1, self._k), np.inf, dtype=np.float64), axis=0
        )
        self._I_logical = np.append(
            self._I_logical, np.full((1, self._k), -1, dtype=np.int64), axis=0
        )
        self._left_P = np.append(self._left_P, np.inf)
        self._left_I_logical = np.append(self._left_I_logical, -1)

        self._n = self._T.shape[0]
        self._L = self._n - self._m + 1
        self._refresh_subseq_isfinite()

    def _slide_one(self, value, is_finite):
        """
        Slide the fixed-capacity active window by one point.

        Parameters
        ----------
        value : float
            Cleaned numeric point appended at the right edge.
        is_finite : bool
            Whether the incoming point is finite.

        Returns
        -------
        None
        """
        self._T[:-1] = self._T[1:]
        self._T[-1] = value
        self._T_isfinite[:-1] = self._T_isfinite[1:]
        self._T_isfinite[-1] = is_finite

        self._P[:-1] = self._P[1:]
        self._I_logical[:-1] = self._I_logical[1:]
        self._left_P[:-1] = self._left_P[1:]
        self._left_I_logical[:-1] = self._left_I_logical[1:]

        self._M_T[:-1] = self._M_T[1:]
        self._Σ_T[:-1] = self._Σ_T[1:]
        self._T_subseq_isconstant[:-1] = self._T_subseq_isconstant[1:]

        self._offset += 1

        self._P[-1] = np.inf
        self._I_logical[-1] = -1
        self._left_P[-1] = np.inf
        self._left_I_logical[-1] = -1

        mean, std, isconstant = self._last_window_stats()
        self._M_T[-1] = mean
        self._Σ_T[-1] = std
        self._T_subseq_isconstant[-1] = isconstant

        self._refresh_subseq_isfinite()

    def _distance_profile(self, row):
        """
        Compute one exact distance profile against the current window.

        Parameters
        ----------
        row : int
            Local query-subsequence index.

        Returns
        -------
        distance : numpy.ndarray
            Distance profile of length ``L``; invalid candidates are infinite.
        """
        if not bool(self._subseq_isfinite[row]):
            return np.full(self._L, np.inf, dtype=np.float64)

        query = self._T[row : row + self._m]
        qt = sdp._njit_sliding_dot_product(query, self._T)
        distance = core.calculate_distance_profile(
            self._m,
            qt,
            self._M_T[row],
            self._Σ_T[row],
            self._M_T,
            self._Σ_T,
            bool(self._T_subseq_isconstant[row]),
            self._T_subseq_isconstant,
        )
        distance[~self._subseq_isfinite] = np.inf
        distance[~np.isfinite(distance)] = np.inf
        return distance

    @staticmethod
    def _select_topk(distance, k, offset):
        """
        Select stable top-k distances and logical identifiers.

        Parameters
        ----------
        distance : numpy.ndarray
            One distance profile after exclusion-zone masking.
        k : int
            Number of neighbors to retain.
        offset : int
            Logical coordinate of local index zero.

        Returns
        -------
        profile : numpy.ndarray
            Sorted top-k distances.
        indices : numpy.ndarray
            Corresponding logical identifiers.
        """
        if k == 1:
            profile = np.full(1, np.inf, dtype=np.float64)
            indices = np.full(1, -1, dtype=np.int64)
            best = int(np.argmin(distance))
            best_distance = float(distance[best])
            if np.isfinite(best_distance):
                profile[0] = best_distance
                indices[0] = offset + best
            return profile, indices

        order = np.argsort(distance, kind="mergesort")[:k]
        profile = distance[order].astype(np.float64, copy=True)
        indices = np.full(k, -1, dtype=np.int64)
        finite = np.isfinite(profile)
        indices[finite] = offset + order[finite].astype(np.int64)
        profile[~finite] = np.inf
        return profile, indices

    def _recompute_row(self, row):
        """
        Replace one row's top-k and left-neighbor state by full recomputation.

        Parameters
        ----------
        row : int
            Local row to repair.

        Returns
        -------
        None
        """
        distance = self._distance_profile(row)
        core._apply_exclusion_zone(distance, row, self._excl_zone, np.inf)

        profile, indices = self._select_topk(distance, self._k, self._offset)
        self._P[row] = profile
        self._I_logical[row] = indices

        if row == 0 or not np.any(np.isfinite(distance[:row])):
            self._left_P[row] = np.inf
            self._left_I_logical[row] = -1
            return

        left_local = int(np.argmin(distance[:row]))
        self._left_P[row] = distance[left_local]
        self._left_I_logical[row] = self._offset + left_local

    def _repair_active_set(self):
        """
        Recompute every row containing an identifier outside the active set.

        Parameters
        ----------
        None

        Returns
        -------
        None
        """
        minimum_id = self._offset
        maximum_id = self._offset + self._L - 1

        top_expired = np.any(
            (self._I_logical < minimum_id) | (self._I_logical > maximum_id),
            axis=1,
        )
        left_expired = (self._left_I_logical >= 0) & (
            (self._left_I_logical < minimum_id) | (self._left_I_logical > maximum_id)
        )
        rows = np.flatnonzero(top_expired | left_expired)
        for row in rows:
            self._recompute_row(int(row))
            self._repair_count += 1

    def _update_point(self, value):
        """
        Apply one ordered point and repair the resulting active profile.

        Parameters
        ----------
        value : float
            New stream point.

        Returns
        -------
        None
        """
        try:
            is_finite = bool(np.isfinite(value))
        except (TypeError, ValueError):
            is_finite = False
        clean_value = float(value) if is_finite else 0.0

        if self._n < self._window:
            self._grow_one(clean_value, is_finite)
        else:
            self._slide_one(clean_value, is_finite)

        new_row = self._L - 1
        distance = self._distance_profile(new_row)
        core._update_incremental_PI(
            distance,
            self._P,
            self._I_logical,
            self._excl_zone,
            n_appended=self._offset,
        )
        self._left_P[new_row] = self._P[new_row, 0]
        self._left_I_logical[new_row] = self._I_logical[new_row, 0]

        self._repair_active_set()
        self._steps += 1

    def update(self, t):
        """
        Consume one new point or an array-like batch of new points.

        A batch is processed point-by-point in logical order. The final state is
        therefore identical to calling ``update`` once per point with the same
        values.

        Parameters
        ----------
        t : float or array-like
            New point or ordered sequence of new points.

        Returns
        -------
        None
        """
        values = np.asarray(t)
        if values.ndim == 0:
            self._update_point(float(values))
            return

        for value in values.ravel():
            self._update_point(float(value))

    def update_many(self, T):
        """
        Consume an ordered array-like batch of points.

        Parameters
        ----------
        T : array-like
            Ordered sequence of new time-series points.

        Returns
        -------
        None
        """
        self.update(T)

    def feed(self, T):
        """
        Alias for :meth:`update` accepting a batch of points.

        Parameters
        ----------
        T : array-like
            Ordered sequence of new time-series points.

        Returns
        -------
        None
        """
        self.update(T)

    def save_state(self, path):
        """
        Serialize the complete object state with pickle.

        Parameters
        ----------
        path : str or pathlib.Path
            Destination file path.

        Returns
        -------
        None
        """
        with open(path, "wb") as handle:
            pickle.dump(self, handle, protocol=pickle.HIGHEST_PROTOCOL)

    @classmethod
    def load_state(cls, path):
        """
        Load an object previously written by :meth:`save_state`.

        Parameters
        ----------
        cls : type
            Active-window class.
        path : str or pathlib.Path
            Source file path.

        Returns
        -------
        stream : ActiveWindowStumpi
            Restored streaming object.
        """
        with open(path, "rb") as handle:
            return pickle.load(handle)

    def save(self, path):
        """
        Alias for :meth:`save_state`.

        Parameters
        ----------
        path : str or pathlib.Path
            Destination file path.

        Returns
        -------
        None
        """
        self.save_state(path)

    @classmethod
    def load(cls, path):
        """
        Alias for :meth:`load_state`.

        Parameters
        ----------
        cls : type
            Active-window class.
        path : str or pathlib.Path
            Source file path.

        Returns
        -------
        stream : ActiveWindowStumpi
            Restored streaming object.
        """
        return cls.load_state(path)

    def __getstate__(self):
        """
        Prepare picklable state and normalize the default constant function.

        Parameters
        ----------
        None

        Returns
        -------
        state : dict
            Serializable instance state.
        """
        state = self.__dict__.copy()
        constant_func = state.pop("_T_subseq_isconstant_func", None)
        if constant_func is core._rolling_isconstant:
            state["_constant_func_default"] = True
        else:
            state["_T_subseq_isconstant_func"] = constant_func
        return state

    def __setstate__(self, state):
        """
        Restore instance state and the default constant function.

        Parameters
        ----------
        state : dict
            State returned by the ``__getstate__`` method.

        Returns
        -------
        None
        """
        if state.pop("_constant_func_default", False):
            state["_T_subseq_isconstant_func"] = core._rolling_isconstant
        self.__dict__.update(state)

    @property
    def P_(self):
        """
        Get the current top-k matrix profile values.

        Parameters
        ----------
        None

        Returns
        -------
        out : numpy.ndarray
            One-dimensional profile for ``k=1`` or a ``(L, k)`` array.
        """
        if self._k == 1:
            return self._P[:, 0].astype(np.float64, copy=True)
        return self._P.astype(np.float64, copy=True)

    @property
    def I_(self):
        """
        Get top-k indices in the selected coordinate system.

        Parameters
        ----------
        None

        Returns
        -------
        out : numpy.ndarray
            Logical or local indices according to ``logical_indices``.
        """
        if self._logical_indices:
            indices = self._I_logical
        else:
            indices = self._to_local_ids(self._I_logical, self._offset)
        if self._k == 1:
            return indices[:, 0].astype(np.int64, copy=True)
        return indices.astype(np.int64, copy=True)

    @property
    def logical_I_(self):
        """
        Get top-k indices using continuous logical IDs.

        Parameters
        ----------
        None

        Returns
        -------
        out : numpy.ndarray
            Logical top-k identifiers.
        """
        if self._k == 1:
            return self._I_logical[:, 0].astype(np.int64, copy=True)
        return self._I_logical.astype(np.int64, copy=True)

    @property
    def local_I_(self):
        """
        Get top-k indices relative to the current ``T_`` window.

        Parameters
        ----------
        None

        Returns
        -------
        out : numpy.ndarray
            Current-window local top-k indices.
        """
        indices = self._to_local_ids(self._I_logical, self._offset)
        if self._k == 1:
            return indices[:, 0].astype(np.int64, copy=True)
        return indices.astype(np.int64, copy=True)

    @property
    def left_P_(self):
        """
        Get the current top-1 left matrix profile values.

        Parameters
        ----------
        None

        Returns
        -------
        out : numpy.ndarray
            Left-neighbor distances.
        """
        return self._left_P.astype(np.float64, copy=True)

    @property
    def left_I_(self):
        """
        Get left indices in the selected coordinate system.

        Parameters
        ----------
        None

        Returns
        -------
        out : numpy.ndarray
            Logical or local left-neighbor indices.
        """
        if self._logical_indices:
            return self._left_I_logical.astype(np.int64, copy=True)
        return self._to_local_ids(self._left_I_logical, self._offset)

    @property
    def logical_left_I_(self):
        """
        Get left indices using continuous logical IDs.

        Parameters
        ----------
        None

        Returns
        -------
        out : numpy.ndarray
            Logical left-neighbor identifiers.
        """
        return self._left_I_logical.astype(np.int64, copy=True)

    @property
    def local_left_I_(self):
        """
        Get left indices relative to the current ``T_`` window.

        Parameters
        ----------
        None

        Returns
        -------
        out : numpy.ndarray
            Current-window local left-neighbor indices.
        """
        return self._to_local_ids(self._left_I_logical, self._offset)

    @property
    def T_(self):
        """
        Get the current cleaned active time-series window.

        Parameters
        ----------
        None

        Returns
        -------
        out : numpy.ndarray
            Active window of length ``window_``.
        """
        return self._T

    @property
    def offset_(self):
        """
        Get the logical coordinate of the first point in ``T_``.

        Parameters
        ----------
        None

        Returns
        -------
        out : int
            Logical offset.
        """
        return self._offset

    @property
    def window_(self):
        """
        Get the configured active point-window capacity.

        Parameters
        ----------
        None

        Returns
        -------
        out : int
            Active-window capacity in points.
        """
        return self._window

    @property
    def steps_(self):
        """
        Get the number of consumed single points.

        Parameters
        ----------
        None

        Returns
        -------
        out : int
            Number of point updates processed.
        """
        return self._steps


active_stumpi = ActiveWindowStumpi
