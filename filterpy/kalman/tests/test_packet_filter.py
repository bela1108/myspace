import numpy as np
from numpy.testing import assert_allclose

from filterpy.kalman import KalmanFilter, PacketKalmanFilter


def make_filter():
    kf = KalmanFilter(dim_x=2, dim_z=2)
    kf.x = np.array([[0.1], [-0.2]])
    kf.P = np.array([[2.0, 0.3], [0.3, 1.2]])
    kf.F = np.array([[1.0, 0.4], [0.0, 1.0]])
    kf.Q = np.array([[0.08, 0.02], [0.02, 0.05]])
    kf.H = np.array([[1.0, 0.0], [0.0, 1.0]])
    kf.R = np.array([[0.5, 0.12], [0.12, 0.4]])
    return kf


def joint_reference(measurements, missing=()):
    kf = make_filter()
    for time, z in measurements:
        kf.predict()
        if time not in missing:
            kf.update(z)
    return kf


def test_packet_order_and_duplicates_match_joint_update():
    rng = np.random.default_rng(7)
    measurements = [
        (time, rng.normal(size=(2, 1)) + np.array([[time], [0.2 * time]]))
        for time in range(6)
    ]
    reference = joint_reference(measurements)

    stream = PacketKalmanFilter(make_filter(), max_pending=32)
    for time, z in measurements:
        packets = [(time, 0, z[0], (time, 0)),
                   (time, 1, z[1], (time, 1))]
        rng.shuffle(packets)
        for index_time, index, value, packet_id in packets:
            assert stream.process_packet(index_time, index, value,
                                         packet_id=packet_id) is True
            assert stream.process_packet(index_time, index, value + 10.0,
                                         packet_id=packet_id) is False
        stream.finalize(time)

    assert_allclose(stream.kf.x, reference.x, atol=1e-12)
    assert_allclose(stream.kf.P, reference.P, atol=1e-12)
    assert len(stream.diagnostics) == len(measurements)


def test_missing_packet_only_uses_actual_observations():
    measurements = [
        (0, np.array([[1.1], [2.2]])),
        (1, np.array([[3.1], [4.2]])),
        (2, np.array([[5.1], [6.2]])),
    ]
    reference = make_filter()
    reference.R = np.diag(np.diag(reference.R))
    for time, z in measurements:
        reference.predict()
        if time == 1:
            reference.update(z[0], R=reference.R[0:1, 0:1],
                             H=reference.H[0:1])
        else:
            reference.update(z)
    stream = PacketKalmanFilter(make_filter())
    stream.kf.R = np.diag(np.diag(stream.kf.R))

    for time, z in measurements:
        stream.process_packet(time, 0, z[0])
        if time != 1:
            stream.process_packet(time, 1, z[1])
        else:
            stream.mark_missing(time, 1)
        stream.finalize(time)

    assert_allclose(stream.kf.x, reference.x, atol=1e-12)
    assert_allclose(stream.kf.P, reference.P, atol=1e-12)


def test_actual_packet_replaces_missing_before_finalize():
    z = np.array([[1.1], [2.2]])
    reference = make_filter()
    reference.predict()
    reference.update(z)

    stream = PacketKalmanFilter(make_filter())
    stream.mark_missing(0, 1)
    assert stream.process_packet(0, 1, z[1]) is True
    stream.process_packet(0, 0, z[0])
    stream.finalize(0)

    assert_allclose(stream.kf.x, reference.x, atol=1e-12)
    assert_allclose(stream.kf.P, reference.P, atol=1e-12)


def test_late_packet_cannot_change_finalized_time():
    stream = PacketKalmanFilter(make_filter())
    z = np.array([[1.4], [-0.7]])
    stream.process_packet(0, 0, z[0])
    stream.process_packet(0, 1, z[1])
    stream.finalize(0)
    finalized_x = stream.kf.x.copy()
    finalized_P = stream.kf.P.copy()

    assert stream.process_packet(0, 1, z[1] + 5.0) is False
    assert stream.mark_missing(0, 1) is False
    assert_allclose(stream.kf.x, finalized_x)
    assert_allclose(stream.kf.P, finalized_P)


def test_packet_id_cannot_be_reused_for_another_index():
    stream = PacketKalmanFilter(make_filter())
    assert stream.process_packet(0, 0, 1.0, packet_id='a') is True
    with np.testing.assert_raises(ValueError):
        stream.process_packet(0, 1, 2.0, packet_id='a')


def test_constructor_validates_arguments():
    with np.testing.assert_raises(ValueError):
        PacketKalmanFilter(make_filter(), max_pending=0)
    with np.testing.assert_raises(TypeError):
        PacketKalmanFilter(object())


def test_cross_time_out_of_order_finalizes_by_watermark():
    stream = PacketKalmanFilter(make_filter(), max_pending=2)
    z0 = np.array([[1.0], [2.0]])
    z1 = np.array([[3.0], [4.0]])

    stream.process_packet(0, 0, z0[0])
    stream.process_packet(1, 0, z1[0])
    stream.process_packet(1, 1, z1[1])
    stream.process_packet(2, 0, 0.5)

    assert stream.finalized_time == 0
    assert stream.process_packet(0, 1, z0[1]) is False
    assert 0 not in stream.pending_times
    assert 1 in stream.pending_times


def test_close_until_matches_explicit_finalize_order():
    measurements = [
        (0, np.array([[1.0], [2.0]])),
        (1, np.array([[3.0], [4.0]])),
    ]
    reference = joint_reference(measurements)
    stream = PacketKalmanFilter(make_filter())
    for time, z in measurements:
        stream.process_packet(time, 0, z[0])
        stream.process_packet(time, 1, z[1])

    assert stream.close_until(1) == (0, 1)
    assert stream.finalized_time == 1
    assert_allclose(stream.kf.x, reference.x, atol=1e-12)
    assert_allclose(stream.kf.P, reference.P, atol=1e-12)


def test_out_of_order_finalize_does_not_repredict_older_time():
    measurements = [
        (0, np.array([[1.0], [2.0]])),
        (1, np.array([[3.0], [4.0]])),
    ]
    reference = joint_reference(measurements)
    stream = PacketKalmanFilter(make_filter())

    stream.process_packet(1, 0, measurements[1][1][0])
    stream.process_packet(1, 1, measurements[1][1][1])
    stream.process_packet(0, 0, measurements[0][1][0])
    stream.process_packet(0, 1, measurements[0][1][1])
    stream.finalize(0)
    stream.finalize(1)

    assert_allclose(stream.kf.x, reference.x, atol=1e-12)
    assert_allclose(stream.kf.P, reference.P, atol=1e-12)


def test_correlated_packet_noise_uses_one_joint_diagnostic():
    reference = make_filter()
    reference.predict()
    z = np.array([[1.3], [-0.4]])
    reference.update(z)

    stream = PacketKalmanFilter(make_filter())
    stream.process_packet(0, 1, z[1])
    stream.process_packet(0, 0, z[0])
    stream.finalize(0)

    assert_allclose(stream.kf.x, reference.x, atol=1e-12)
    assert_allclose(stream.kf.P, reference.P, atol=1e-12)
    assert len(stream.diagnostics) == 1
    assert stream.diagnostics[0].log_likelihood == reference.log_likelihood


def test_finalized_time_without_observation_has_no_diagnostic():
    stream = PacketKalmanFilter(make_filter())
    stream.mark_missing(0, 0)
    stream.mark_missing(0, 1)
    stream.finalize(0)

    assert stream.finalized_time == 0
    assert stream.diagnostics == ()
    assert_allclose(stream.kf.x, stream.kf.x_post)
    assert_allclose(stream.kf.P, stream.kf.P_post)


def test_multicomponent_packet_preserves_private_noise_covariance():
    kf = make_filter()
    z = np.array([[1.3], [-0.4]])
    packet_R = np.array([[0.6, 0.18], [0.18, 0.5]])

    reference = make_filter()
    reference.predict()
    reference.update(z, R=packet_R, H=reference.H)

    stream = PacketKalmanFilter(kf)
    stream.process_packet(0, slice(0, 2), z, R=packet_R)
    stream.finalize(0)

    assert_allclose(stream.kf.x, reference.x, atol=1e-12)
    assert_allclose(stream.kf.P, reference.P, atol=1e-12)


def test_separate_packet_noise_keeps_global_cross_covariance():
    z = np.array([[1.3], [-0.4]])
    reference = make_filter()
    expected_R = reference.R.copy()
    expected_R[0, 0] = 0.6
    expected_R[1, 1] = 0.5
    reference.predict()
    reference.update(z, R=expected_R, H=reference.H)

    stream = PacketKalmanFilter(make_filter())
    stream.process_packet(0, 0, z[0], R=np.array([[0.6]]))
    stream.process_packet(0, 1, z[1], R=np.array([[0.5]]))
    stream.finalize(0)

    assert_allclose(stream.kf.x, reference.x, atol=1e-12)
    assert_allclose(stream.kf.P, reference.P, atol=1e-12)


def test_stage_estimate_has_explicit_valid_range():
    stream = PacketKalmanFilter(make_filter())
    stream.process_packet(0, 0, 1.0)
    stream.process_packet(0, 1, 2.0)
    stream.finalize(0)
    stream.process_packet(1, 0, 3.0)
    stream.process_packet(1, 1, 4.0)
    stream.finalize(1)

    stage = stream.stage_estimate(0)
    assert stage.valid_from == 0
    assert stage.valid_to == 1
    stage.x[0] += 100.0
    assert stream.stage_estimate(0).x[0] != stage.x[0]


def test_stage_history_uses_pending_window():
    max_pending = 2
    stream = PacketKalmanFilter(make_filter(), max_pending=max_pending)
    for time in range(max_pending + 2):
        stream.process_packet(time, 0, float(time))
        stream.process_packet(time, 1, float(time + 1))
        stream.finalize(time)

    with np.testing.assert_raises(KeyError):
        stream.stage_estimate(0)
    current = stream.stage_estimate(stream.finalized_time)
    assert current.valid_from == stream.finalized_time
    assert current.valid_to is None
    assert len(stream._stage_estimates) == max_pending


def test_replay_keeps_only_configured_unfinished_times():
    count = 1800
    measurements = [
        (time, np.array([[np.sin(time)], [np.cos(time)]]))
        for time in range(count)
    ]
    reference = joint_reference(measurements)
    stream = PacketKalmanFilter(make_filter(), max_pending=16)

    for time, z in measurements:
        stream.process_packet(time, 0, z[0])
        assert len(stream.pending_times) <= 16
        stream.process_packet(time, 1, z[1])
        assert len(stream.pending_times) <= 16

    stream.flush()
    assert stream.pending_times == ()
    assert_allclose(stream.kf.x, reference.x, atol=1e-9)
    assert_allclose(stream.kf.P, reference.P, atol=1e-9)
