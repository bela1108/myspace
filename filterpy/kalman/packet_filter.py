# -*- coding: utf-8 -*-
"""Out-of-order packet aggregation for linear Kalman filters."""

from __future__ import absolute_import, division

from bisect import insort
from collections import OrderedDict, deque, namedtuple

import numpy as np
from numpy import eye, isscalar

from .kalman_filter import KalmanFilter
from filterpy.stats import logpdf
from filterpy.common import reshape_z


StageEstimate = namedtuple('StageEstimate', ['x', 'P', 'valid_from', 'valid_to'])

__all__ = ['PacketKalmanFilter', 'OutOfOrderKalmanFilter',
           'StreamingKalmanFilter', 'DelayedPacketKalmanFilter',
           'PacketFilter', 'StageEstimate', 'Diagnostic']


class Diagnostic(object):
    def __init__(self, time, y, S):
        self.time = time
        self.y = y
        self.S = S
        self._log_likelihood = None

    @property
    def log_likelihood(self):
        if self._log_likelihood is None:
            self._log_likelihood = logpdf(x=self.y, cov=self.S)
        return self._log_likelihood


class _Epoch(object):
    def __init__(self, time):
        self.time = time
        self.measurements = {}
        self.z = None
        self.measurement_matrices = {}
        self.noise_covariances = {}
        self.keys = set()
        self.packet_indices = {}
        self.missing_keys = set()


class PacketKalmanFilter(object):
    """Aggregate partial measurements by time and apply one joint update.

    Each packet describes one or more rows of the filter's measurement
    vector. Packets for the same time are buffered until that time is
    finalized, then combined into a single ``KalmanFilter.update`` call.
    That makes the result independent of packet arrival order and identical
    to conditioning on all observations that actually arrived.
    """

    def __init__(self, kf, max_pending=16, predict_on_finalize=True):
        if not isinstance(kf, KalmanFilter):
            raise TypeError('kf must be a KalmanFilter')
        if max_pending < 1:
            raise ValueError('max_pending must be at least 1')

        self.kf = kf
        self.max_pending = max_pending
        self.predict_on_finalize = predict_on_finalize
        self._pending = OrderedDict()
        self._finalized_time = None
        self._finalized_times = []
        self._finalized_time_set = set()
        self._stage_estimates = OrderedDict()
        self._stage_order = deque()
        self._diagnostics = []

    @property
    def pending_times(self):
        """Times which can still receive packets."""
        return tuple(self._pending.keys())

    @property
    def finalized_time(self):
        """Newest time whose estimate can no longer be changed."""
        return self._finalized_time

    @property
    def diagnostics(self):
        """One joint diagnostic per finalized time containing observations."""
        return tuple(self._diagnostics)

    def process_packet(self, time, index, z, packet_id=None, R=None, H=None):
        """Buffer one partial measurement packet for ``time``.

        Returns False when a packet arrives after its time is finalized or
        the same packet is sent again. Raises for a reused packet ID with a
        different measurement index.
        """
        if self._finalized_time is not None and time <= self._finalized_time:
            return False

        if (packet_id is None and R is None and H is None and
                type(index) is int and 0 <= index < self.kf.dim_z):
            if time not in self._pending:
                while len(self._pending) >= self.max_pending:
                    self.finalize(next(iter(self._pending)))
                self._pending[time] = _Epoch(time)
            epoch = self._pending[time]
            default_key = ('packet', (time, (index,)))
            if default_key in epoch.keys:
                return False
            if index in epoch.measurements:
                raise ValueError('duplicate measurement index for time')
            value = float(np.asarray(z).reshape(()))
            epoch.measurements[index] = value
            if epoch.z is None:
                epoch.z = [None] * self.kf.dim_z
            epoch.z[index] = value
            epoch.keys.add(default_key)
            return True

        indices = self._normalize_indices(index)
        key = ('packet', packet_id if packet_id is not None
               else (time, tuple(indices)))

        if time not in self._pending:
            while len(self._pending) >= self.max_pending:
                oldest_time = next(iter(self._pending))
                self.finalize(oldest_time)
            self._pending[time] = _Epoch(time)

        epoch = self._pending[time]
        if packet_id is not None and packet_id in epoch.packet_indices:
            if epoch.packet_indices[packet_id] != tuple(indices):
                raise ValueError('packet_id is already used by another index')
            return False
        if key in epoch.keys:
            return False

        if R is None and H is None and len(indices) == 1:
            measurement_index = indices[0]
            if measurement_index in epoch.measurements:
                raise ValueError('duplicate measurement index for time')
            value = np.asarray(z, dtype=float).reshape(1)
            epoch.measurements[measurement_index] = value[0]
            if epoch.z is None:
                epoch.z = [None] * self.kf.dim_z
            epoch.z[measurement_index] = value[0]
            epoch.keys.add(key)
            if packet_id is not None:
                epoch.packet_indices[packet_id] = tuple(indices)
            return True

        shape = (len(indices),) if self.kf.x.ndim == 1 else (len(indices), 1)
        value = reshape_z(z, len(indices), self.kf.x.ndim)
        if value.shape != shape:
            raise ValueError('z has the wrong shape for index')

        if R is not None:
            noise = np.asarray(R, dtype=float)
            if isscalar(R):
                noise = eye(len(indices)) * R
            if noise.shape != (len(indices), len(indices)):
                raise ValueError('R has the wrong shape for index')
        else:
            noise = None

        if H is not None:
            measurement_matrix = np.atleast_2d(np.asarray(H, dtype=float))
            expected_shape = (len(indices), self.kf.dim_x)
            if measurement_matrix.shape != expected_shape:
                raise ValueError('H has the wrong shape for index')
        else:
            measurement_matrix = None

        for position, measurement_index in enumerate(indices):
            if measurement_index in epoch.measurements:
                raise ValueError('duplicate measurement index for time')
            epoch.measurements[measurement_index] = value[position]
            if noise is not None:
                epoch.noise_covariances[measurement_index] = (position, noise)
            if measurement_matrix is not None:
                epoch.measurement_matrices[measurement_index] = (
                    position, measurement_matrix)

        epoch.keys.add(key)
        if packet_id is not None:
            epoch.packet_indices[packet_id] = tuple(indices)
        return True

    add_packet = process_packet
    update_packet = process_packet
    submit_packet = process_packet

    def mark_missing(self, time, index, packet_id=None):
        """Declare that a packet for measurement row ``index`` is absent.

        A real packet for the same index still replaces the declaration if
        it arrives before the time is finalized.
        """
        if self._finalized_time is not None and time <= self._finalized_time:
            return False

        indices = self._normalize_indices(index)
        key = ('missing', packet_id if packet_id is not None
               else (time, tuple(indices)))
        if time not in self._pending:
            while len(self._pending) >= self.max_pending:
                oldest_time = next(iter(self._pending))
                self.finalize(oldest_time)
            self._pending[time] = _Epoch(time)

        epoch = self._pending[time]
        if key in epoch.missing_keys:
            return False
        epoch.missing_keys.add(key)
        return True

    declare_missing = mark_missing

    def finalize(self, time, predict=None):
        """Close one time and apply the joint update for actual packets.

        After finalization, packets for this time are rejected. Setting
        ``predict`` overrides ``predict_on_finalize`` for this call only.
        """
        if time not in self._pending:
            if self._finalized_time is not None and time <= self._finalized_time:
                return False
            raise KeyError(time)

        do_predict = self.predict_on_finalize if predict is None else predict
        if do_predict:
            self._predict_to(time)

        epoch = self._pending[time]
        if epoch.measurements:
            indices = sorted(epoch.measurements)
            if (epoch.z is not None and len(indices) == self.kf.dim_z and
                    not epoch.measurement_matrices and
                    not epoch.noise_covariances):
                z = np.array(epoch.z, dtype=float)
                if self.kf.x.ndim != 1:
                    z = z.reshape(-1, 1)
                H = self.kf.H
                R = self.kf.R
            else:
                z = np.array([epoch.measurements[i] for i in indices],
                             dtype=float)
                if self.kf.x.ndim == 1:
                    z = z.reshape(-1)
                else:
                    z = z.reshape(-1, 1)
                H = self._build_H(epoch, indices)
                R = self._build_R(epoch, indices)
            self.kf.update(z, R=R, H=H)
            self._diagnostics.append(
                Diagnostic(time, self.kf.y.copy(), self.kf.S.copy()))
        else:
            self.kf.x_post = self.kf.x.copy()
            self.kf.P_post = self.kf.P.copy()

        del self._pending[time]
        if self._finalized_time is None or time > self._finalized_time:
            self._finalized_time = time
        self._insert_finalized_time(time)
        self._stage_estimates[time] = (self.kf.x.copy(), self.kf.P.copy())
        insort(self._stage_order, time)
        while len(self._stage_estimates) > self.max_pending:
            oldest_time = self._stage_order.popleft()
            del self._stage_estimates[oldest_time]
        return True

    close_time = finalize

    def close_until(self, time, predict=None):
        """Finalize all buffered times not newer than ``time``."""
        closed = []
        for buffered_time in list(self._pending.keys()):
            if buffered_time <= time:
                self.finalize(buffered_time, predict=predict)
                closed.append(buffered_time)
        return tuple(closed)

    finalize_until = close_until

    def flush(self, predict=None):
        """Finalize every buffered time, in time order."""
        closed = []
        for time in list(self._pending.keys()):
            self.finalize(time, predict=predict)
            closed.append(time)
        return tuple(closed)

    def stage_estimate(self, time):
        """Return a readable estimate copy and its explicit valid range."""
        if time in self._stage_estimates:
            x, P = self._stage_estimates[time]
            return StageEstimate(x.copy(), P.copy(), time,
                                 self._next_finalized_time(time))

        if time in self._pending:
            return StageEstimate(self.kf.x.copy(), self.kf.P.copy(),
                                 time, time)

        if self._finalized_time == time:
            return StageEstimate(self.kf.x.copy(), self.kf.P.copy(),
                                 time, None)

        raise KeyError(time)

    get_stage_estimate = stage_estimate

    def _predict_to(self, time):
        if self._finalized_time is None:
            self._predict_once()
            return

        if isinstance(time, (int, np.integer)) and isinstance(
                self._finalized_time, (int, np.integer)):
            steps = int(time - self._finalized_time)
            if steps <= 0:
                return
            for _ in range(steps):
                self.kf.predict()
        else:
            self._predict_once()

    def _predict_once(self):
        if self.predict_on_finalize:
            self.kf.predict()

    def _insert_finalized_time(self, time):
        if time not in self._finalized_time_set:
            insort(self._finalized_times, time)
            self._finalized_time_set.add(time)

    def _next_finalized_time(self, time):
        if time == self._finalized_time:
            return None
        later = [candidate for candidate in self._finalized_times
                 if candidate > time]
        return min(later) if later else None

    def _normalize_indices(self, index):
        if isinstance(index, slice):
            indices = list(range(*index.indices(self.kf.dim_z)))
        else:
            try:
                indices = [int(index)]
            except (TypeError, ValueError):
                indices = [int(candidate) for candidate in index]

        if not indices:
            raise ValueError('index must select at least one measurement')
        if any(i < 0 or i >= self.kf.dim_z for i in indices):
            raise IndexError('measurement index is out of range')
        if len(set(indices)) != len(indices):
            raise ValueError('index contains duplicate measurements')
        return indices

    def _build_H(self, epoch, indices):
        rows = []
        for i in indices:
            if i in epoch.measurement_matrices:
                rows.append(epoch.measurement_matrices[i][1])
            else:
                rows.append(self.kf.H[i:i + 1])
        return np.vstack(rows)

    def _build_R(self, epoch, indices):
        R = np.array(self.kf.R[np.ix_(indices, indices)], dtype=float, copy=True)
        for measurement_index, (local_index, covariance) in (
                epoch.noise_covariances.items()):
            row = indices.index(measurement_index)
            for column_index in indices:
                if column_index in epoch.noise_covariances:
                    other_local, other_covariance = (
                        epoch.noise_covariances[column_index])
                    if other_covariance is covariance:
                        column = indices.index(column_index)
                        R[row, column] = covariance[local_index, other_local]
        return R


OutOfOrderKalmanFilter = PacketKalmanFilter
StreamingKalmanFilter = PacketKalmanFilter
DelayedPacketKalmanFilter = PacketKalmanFilter
PacketFilter = PacketKalmanFilter
