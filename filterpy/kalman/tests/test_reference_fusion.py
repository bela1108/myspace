# -*- coding: utf-8 -*-
"""Tests for duplicate-aware reference-source fusion."""

from __future__ import absolute_import, division

import os
import time
from statistics import median

import numpy as np
from numpy.testing import assert_allclose
import pytest

from filterpy.kalman import KalmanFilter
from filterpy.kalman.reference_fusion import (
    FusionObservation,
    ReferenceFusionFilter,
    fuse_reference_sequence,
)


H_SHARED = np.array([1.0, 0.25])
M_SHARED = np.array([0.03, -0.02])
R_SHARED = 0.4
X0 = np.array([[0.1], [-0.2]])
P0 = np.array([[1.2, 0.1], [0.1, 0.8]])


def _single_reference(z=0.73):
    reference = KalmanFilter(dim_x=2, dim_z=1)
    reference.x = X0.copy()
    reference.P = P0.copy()
    reference.H = H_SHARED[None, :]
    reference.R = np.array([[R_SHARED]])
    reference.M = M_SHARED[:, None]
    reference.update_correlated(np.array([[z]]))
    return reference


def _fusion_engine():
    kf = KalmanFilter(dim_x=2, dim_z=1)
    kf.x = X0.copy()
    kf.P = P0.copy()
    return ReferenceFusionFilter(kf=kf)


@pytest.mark.parametrize("scale", [1.0, 1e-8, 1e8, -1e-8])
@pytest.mark.parametrize("swap_order", [False, True])
def test_duplicate_unit_and_order_match_single_reference(scale, swap_order):
    z = 0.73
    reference = _single_reference(z)
    engine = _fusion_engine()

    first = FusionObservation(
        z=z, H=H_SHARED[None, :], R=np.array([[R_SHARED]]),
        M=M_SHARED[:, None], unit_scale=1.0,
        observation_id="probe-a", reference_id="reference-1")
    second = FusionObservation(
        z=z * scale, H=(H_SHARED * scale)[None, :],
        R=np.array([[R_SHARED * scale * scale]]),
        M=(M_SHARED * scale)[:, None], unit_scale=scale,
        observation_id="probe-b", reference_id="reference-1")
    observations = [second, first] if swap_order else [first, second]

    result = engine.update(observations)

    assert result.status == "updated"
    assert result.effective_dimension == 1
    assert result.rank == 1
    assert [item["observation_id"] for item in result.duplicate_ids] == [
        "probe-a" if swap_order else "probe-b"]
    assert result.conflict_ids == []
    assert_allclose(engine.x, reference.x, atol=1e-9, rtol=0.0)
    assert_allclose(engine.P, reference.P, atol=1e-9, rtol=0.0)
    assert result.mahalanobis == pytest.approx(reference.mahalanobis, abs=1e-9)


@pytest.mark.parametrize("scale", [1.0, 1e-8])
def test_rank_deficient_scaled_packet_uses_effective_dimension_one(scale):
    z = 0.73
    reference = _single_reference(z)
    kf = KalmanFilter(dim_x=2, dim_z=2)
    kf.x = X0.copy()
    kf.P = P0.copy()
    engine = ReferenceFusionFilter(kf=kf)

    raw_z = np.array([z, z * scale])
    raw_H = np.vstack([H_SHARED, H_SHARED * scale])
    raw_M = np.column_stack([M_SHARED, M_SHARED * scale])
    raw_R = np.array([[R_SHARED, R_SHARED * scale],
                      [R_SHARED * scale, R_SHARED * scale * scale]])
    observation = FusionObservation(
        z=raw_z, H=raw_H, R=raw_R, M=raw_M, unit_scale=[1.0, scale],
        observation_id="stacked-probes", reference_id="reference-1")

    result = engine.update([observation])

    assert result.status == "updated"
    assert result.effective_dimension == 1
    assert result.rank == 1
    assert_allclose(engine.x, reference.x, atol=1e-9, rtol=0.0)
    assert_allclose(engine.P, reference.P, atol=1e-9, rtol=0.0)
    assert result.mahalanobis == pytest.approx(reference.mahalanobis, abs=1e-9)

    if scale == 1.0:
        old_filter = KalmanFilter(dim_x=2, dim_z=2)
        old_filter.x = X0.copy()
        old_filter.P = P0.copy()
        old_filter.M = raw_M
        with pytest.raises(np.linalg.LinAlgError):
            old_filter.update_correlated(
                raw_z[:, None], R=raw_R, H=raw_H)


def test_contradiction_isolated_and_next_diagnostic_replays_in_order():
    position_H = np.array([[1.0, 0.0]])
    zero_M = np.zeros((2, 1))

    def record(identifier, value):
        return FusionObservation(
            z=value, H=position_H, R=np.array([[0.1]]), M=zero_M,
            observation_id=identifier)

    valid_records = [record("v0", 0.1), record("v1", 0.2),
                     record("v2", 0.15), record("v3", 0.25)]
    bad_record = record("bad-reference", 20.0)
    live_records = [valid_records[0], valid_records[1], bad_record,
                    valid_records[2], valid_records[3]]

    live_kf = KalmanFilter(dim_x=2, dim_z=1)
    live_kf.x = np.zeros((2, 1))
    live_kf.P = np.eye(2)
    live = ReferenceFusionFilter(kf=live_kf)
    reports = [live.update(item) for item in live_records]

    before_bad_state = live.journal[-1].x_after.copy()
    before_bad_covariance = live.journal[-1].P_after.copy()
    bad_report = reports[2]

    assert bad_report.status == "conflict"
    assert [item["observation_id"] for item in bad_report.conflict_ids] == [
        "bad-reference"]
    assert_allclose(live.x, before_bad_state)
    assert_allclose(live.P, before_bad_covariance)
    assert reports[3].status == "updated"

    reference_engine, reference_reports = fuse_reference_sequence(
        valid_records, x0=np.zeros((2, 1)), P0=np.eye(2))

    assert reports[3].mahalanobis == pytest.approx(
        reference_reports[2].mahalanobis, abs=1e-12)
    assert_allclose(reports[3].innovation, reference_reports[2].innovation)
    assert reports[4].mahalanobis == pytest.approx(
        reference_reports[3].mahalanobis, abs=1e-12)
    assert_allclose(live.x, reference_engine.x, atol=1e-12)
    assert_allclose(live.P, reference_engine.P, atol=1e-12)

    replayed = live.replay()
    assert [report.status for report in replayed.events] == [
        "updated", "updated", "conflict", "updated", "updated"]
    assert_allclose(replayed.x, live.x, atol=1e-12)
    assert_allclose(replayed.P, live.P, atol=1e-12)


def test_independent_two_dimension_measurement_remains_full_rank():
    kf = KalmanFilter(dim_x=2, dim_z=2)
    kf.x = np.zeros((2, 1))
    kf.P = np.eye(2)
    engine = ReferenceFusionFilter(kf=kf)
    observation = FusionObservation(
        z=np.array([0.3, -0.2]), H=np.eye(2), R=0.1 * np.eye(2),
        M=np.zeros((2, 2)), observation_id="independent")

    result = engine.update(observation)

    reference = KalmanFilter(dim_x=2, dim_z=2)
    reference.x = np.zeros((2, 1))
    reference.P = np.eye(2)
    reference.H = np.eye(2)
    reference.R = 0.1 * np.eye(2)
    reference.M = np.zeros((2, 2))
    reference.update(np.array([[0.3], [-0.2]]))

    assert result.effective_dimension == 2
    assert result.rank == 2
    assert_allclose(engine.x, reference.x, atol=1e-12)
    assert_allclose(engine.P, reference.P, atol=1e-12)


@pytest.mark.skipif(
    os.environ.get("FILTERPY_RUN_REFERENCE_PERF") != "1",
    reason="set FILTERPY_RUN_REFERENCE_PERF=1 to run the 2500-update budget")
def test_mixed_2500_median_time_is_at_most_twice_full_rank_path():
    rng = np.random.default_rng(20)
    values = rng.standard_normal((2500, 2))
    h = np.array([[1.0, 0.25], [1.0, 0.25]])
    m = np.array([[0.03, 0.03], [-0.02, -0.02]])
    full_R = np.array([[0.4, 0.1], [0.1, 0.5]])
    scales = np.array([1.0, 1e-8])
    scaled_h = h * scales[:, None]
    scaled_m = m * scales[None, :]
    scaled_R = full_R * np.outer(scales, scales)
    duplicate_values = values.copy()
    duplicate_values[1::3, 1] = duplicate_values[1::3, 0]
    scaled_values = duplicate_values * scales

    def mixed_once():
        kf = KalmanFilter(dim_x=2, dim_z=1)
        kf.x = np.zeros((2, 1))
        kf.P = np.eye(2)
        engine = ReferenceFusionFilter(kf=kf)
        for index in range(2500):
            if index % 3 == 1:
                z = scaled_values[index]
                engine.update([
                    FusionObservation(
                        z=z[0], H=scaled_h[0, None, :],
                        R=np.array([[scaled_R[0, 0]]]),
                        M=scaled_m[:, 0, None], unit_scale=scales[0],
                        observation_id="dup-a-{}".format(index)),
                    FusionObservation(
                        z=z[1], H=scaled_h[1, None, :],
                        R=np.array([[scaled_R[1, 1]]]),
                        M=scaled_m[:, 1, None], unit_scale=scales[1],
                        observation_id="dup-b-{}".format(index)),
                ])
            elif index % 3 == 2:
                engine.update(FusionObservation(
                    z=20.0 + values[index, 0], H=np.array([[1.0, 0.25]]),
                    R=np.array([[0.4]]), M=np.array([[0.03], [-0.02]]),
                    observation_id="conflict-{}".format(index)))
            else:
                engine.update(FusionObservation(
                    z=scaled_values[index], H=scaled_h, R=scaled_R,
                    M=scaled_m, unit_scale=scales,
                    observation_id="independent-{}".format(index)))

    def old_full_rank_once():
        kf = KalmanFilter(dim_x=2, dim_z=2)
        kf.H = scaled_h
        kf.M = scaled_m
        kf.R = scaled_R
        for index in range(2500):
            kf.x[:] = 0.0
            kf.P[:] = np.eye(2)
            kf.update_correlated(scaled_values[index][:, None])

    mixed_once()
    old_full_rank_once()
    mixed_times = []
    old_times = []
    for _ in range(5):
        start = time.perf_counter()
        mixed_once()
        mixed_times.append(time.perf_counter() - start)
        start = time.perf_counter()
        old_full_rank_once()
        old_times.append(time.perf_counter() - start)

    mixed_median = median(mixed_times)
    old_median = median(old_times)
    assert mixed_median <= 2.0 * old_median, (
        mixed_median, old_median, mixed_times, old_times)
