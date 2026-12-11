import numpy as np

from pydmd import DMDc, DMDcStream, align_control_inputs


def make_system(n=48):
    rng = np.random.default_rng(7)
    u = rng.uniform(-0.2, 0.5, size=n - 1)
    snapshots = np.zeros((2, n))
    A = np.array([[0.9, 0.13], [0.2, 0.65]])
    B = np.array([0.3, 2.3])
    for index in range(n - 1):
        snapshots[:, index + 1] = (
            A.dot(snapshots[:, index]) + B * u[index]
        )
    return snapshots, u


def test_out_of_order_duplicate_and_pause_match_aligned_fit():
    snapshots, controls = make_system()
    reference = DMDc(svd_rank=-1).fit(snapshots, controls[None, :])

    stream = DMDcStream(svd_rank=-1)
    order = np.random.default_rng(2).permutation(snapshots.shape[1])
    for time in order:
        stream.add_state(time, snapshots[:, time])
        if time % 7 == 0:
            stream.add_state(time, snapshots[:, time])
    stream.pause()
    for time in order:
        if time == snapshots.shape[1] - 1:
            continue
        stream.add_control(time, controls[time])
        if time % 9 == 0:
            stream.add_control(time, controls[time])
    stream.resume()
    stream.fit()

    np.testing.assert_allclose(stream.B, reference.B, atol=1e-12)
    np.testing.assert_allclose(
        stream.reconstructed_data(), snapshots, atol=1e-8
    )


def test_missing_and_explicit_zero_are_distinct():
    snapshots, controls = make_system(12)
    stream = DMDcStream(svd_rank=-1)
    for time in range(snapshots.shape[1]):
        stream.add_state(time, snapshots[:, time])
    for time in range(snapshots.shape[1] - 1):
        if time == 3:
            continue
        stream.add_control(time, 0.0 if time == 5 else controls[time])
    stream.fit()

    missing = stream.missing_control_mask
    valid = stream.control_mask
    assert missing[3] and not missing[5]
    assert np.isnan(stream.control_input[0, 3])
    assert stream.control_input[0, 5] == 0.0
    assert np.all(valid[:3])
    assert not valid[3]
    assert valid[4] and valid[5]
    assert np.all(valid[6:])


def test_checkpoint_resume_and_time_arrays():
    snapshots, controls = make_system(36)
    reference = DMDc(svd_rank=-1).fit(snapshots, controls[None, :])

    first = DMDcStream(svd_rank=-1)
    for time in range(18):
        first.add_state(time, snapshots[:, time])
    checkpoint = first.checkpoint()
    resumed = DMDcStream(svd_rank=-1).restore(checkpoint)
    for time in range(18, snapshots.shape[1]):
        resumed.add_state(time, snapshots[:, time])
    for time in range(snapshots.shape[1] - 1):
        resumed.add_control(time, controls[time])
    resumed.fit()

    np.testing.assert_allclose(resumed.B, reference.B, atol=1e-12)

    shifted = np.roll(np.arange(snapshots.shape[1] - 1), 1)
    fitted = DMDc(svd_rank=-1).fit(
        snapshots,
        controls[shifted][None, :],
        state_times=np.arange(snapshots.shape[1]),
        control_times=shifted,
    )
    np.testing.assert_allclose(fitted.B, reference.B, atol=1e-12)


def test_alignment_helper_reports_mask():
    aligned = align_control_inputs(
        np.arange(4),
        np.array([2, 0]),
        np.array([[20.0, 10.0]]),
    )
    values, mask = aligned
    np.testing.assert_array_equal(values, [[10.0, np.nan, 20.0]])
    np.testing.assert_array_equal(mask, [True, False, True])
