import gc
import tracemalloc

import numpy as np
import pytest

from pymanopt.tools.covariance_monitor import (
    CovarianceRankDeficientError,
    compare_covariance_batches,
    compare_covariance_pairs,
    covariance_distance,
    evaluate_covariance_pair,
)


def _spd_matrix(eigenvalues, seed):
    rng = np.random.default_rng(seed)
    orthogonal, _ = np.linalg.qr(
        rng.normal(size=(len(eigenvalues), len(eigenvalues)))
    )
    eigenvalues = np.asarray(eigenvalues, dtype=np.float64)
    return (orthogonal * eigenvalues) @ orthogonal.T


def _mpmath_airm_distance(matrix_a, matrix_b):
    mp = pytest.importorskip("mpmath")
    mp.mp.dps = 80

    def inverse_square_root(matrix):
        eigenvalues, vectors = mp.eigsy(mp.matrix(matrix.tolist()))
        values = [eigenvalues[index, 0] for index in range(matrix.shape[0])]
        roots = mp.diag([mp.mpf(1) / mp.sqrt(value) for value in values])
        return vectors * roots * vectors.T

    whitened_a = inverse_square_root(matrix_a)
    whitened_b = whitened_a * mp.matrix(matrix_b.tolist()) * whitened_a
    eigenvalues, _ = mp.eigsy(whitened_b)
    logs = [
        mp.log(eigenvalues[index, 0]) for index in range(matrix_a.shape[0])
    ]
    return float(mp.sqrt(sum(value * value for value in logs)))


def test_three_dimensional_distance_matches_high_precision():
    cases = [
        (
            np.diag([0.35, 2.1, 7.8]),
            np.diag([0.8, 3.3, 12.5]),
        ),
        (
            _spd_matrix([1.0e-6, 1.0, 1.0e6], 11),
            _spd_matrix([2.0e-6, 2.0, 2.0e6], 12),
        ),
        (
            _spd_matrix([0.1, 1.0, 10.0], 13),
            _spd_matrix([0.2, 1.5, 8.0], 14),
        ),
    ]

    for matrix_a, matrix_b in cases:
        actual = covariance_distance(matrix_a, matrix_b)
        expected = _mpmath_airm_distance(matrix_a, matrix_b)
        assert actual == pytest.approx(expected, abs=1.0e-6, rel=1.0e-12)


def test_swap_orthogonal_reorder_and_common_transform_invariance():
    rng = np.random.default_rng(20261210)
    matrix_a = _spd_matrix([0.4, 2.2, 8.1], 21)
    matrix_b = _spd_matrix([0.9, 3.4, 13.2], 22)
    expected = covariance_distance(matrix_a, matrix_b)

    swapped = covariance_distance(matrix_b, matrix_a)
    assert swapped == pytest.approx(expected, abs=1.0e-12, rel=1.0e-12)

    orthogonal, _ = np.linalg.qr(rng.normal(size=(3, 3)))
    permutation = np.eye(3)[rng.permutation(3)]
    for transform in (orthogonal, permutation):
        reordered = covariance_distance(
            transform @ matrix_a @ transform.T,
            transform @ matrix_b @ transform.T,
        )
        assert reordered == pytest.approx(expected, abs=1.0e-12, rel=1.0e-12)

    unit_scales = np.diag([1.0e3, 1.0e-3, 7.0])
    changed_units = covariance_distance(
        unit_scales @ matrix_a @ unit_scales.T,
        unit_scales @ matrix_b @ unit_scales.T,
    )
    assert changed_units == pytest.approx(
        expected,
        abs=1.0e-12,
        rel=1.0e-12,
    )

    coordinate_transform = rng.normal(size=(3, 3)) + 2.0 * np.eye(3)
    transformed = covariance_distance(
        coordinate_transform @ matrix_a @ coordinate_transform.T,
        coordinate_transform @ matrix_b @ coordinate_transform.T,
    )
    assert transformed == pytest.approx(
        expected,
        abs=1.0e-10,
        rel=1.0e-10,
    )


@pytest.mark.parametrize("dimension", [4, 12])
def test_condition_number_up_to_1e8_remains_stable(dimension):
    matrix_a = _spd_matrix(
        np.geomspace(1.0, 1.0e8, dimension),
        30 + dimension,
    )
    matrix_b = _spd_matrix(
        np.geomspace(1.0, 1.0e8, dimension),
        40 + dimension,
    )
    report = evaluate_covariance_pair(matrix_a, matrix_b)
    assert report.status == "ok"
    assert np.isfinite(report.distance)
    assert report.condition_a == pytest.approx(1.0e8, rel=1.0e-6)

    rng = np.random.default_rng(50 + dimension)
    transform, _ = np.linalg.qr(rng.normal(size=(dimension, dimension)))
    transformed = covariance_distance(
        transform @ matrix_a @ transform.T,
        transform @ matrix_b @ transform.T,
    )
    assert transformed == pytest.approx(
        report.distance, rel=1.0e-6, abs=1.0e-6
    )

    unit_factors = np.exp(rng.normal(scale=0.5, size=dimension))
    scales = np.diag(unit_factors)
    rescaled = covariance_distance(
        scales @ matrix_a @ scales.T,
        scales @ matrix_b @ scales.T,
    )
    assert rescaled == pytest.approx(report.distance, rel=1.0e-6, abs=1.0e-6)


def test_condition_exactly_at_limit_is_full_rank():
    matrix_a = np.diag([1.0, 1.0, 1.0e-8])
    matrix_b = np.eye(3)
    report = evaluate_covariance_pair(matrix_a, matrix_b)
    assert report.status == "ok"
    assert report.rank_a == 3
    assert report.condition_a == pytest.approx(1.0e8)
    assert np.isfinite(report.distance)


def test_100_dimension_condition_bound_stays_stable():
    dimension = 100
    matrix_a = _spd_matrix(
        np.geomspace(1.0, 1.0e8, dimension),
        130,
    )
    matrix_b = _spd_matrix(
        np.geomspace(1.0, 1.0e8, dimension),
        140,
    )
    report = evaluate_covariance_pair(
        matrix_a,
        matrix_b,
        precision="float64",
    )
    assert report.status == "ok"
    assert np.isfinite(report.distance)
    assert report.condition_a == pytest.approx(1.0e8, rel=1.0e-6)

    swapped = covariance_distance(matrix_b, matrix_a, precision="float64")
    assert swapped == pytest.approx(
        report.distance,
        rel=1.0e-12,
        abs=1.0e-12,
    )


def test_true_rank_deficiency_is_reported_separately():
    valid_a = _spd_matrix([1.0, 2.0, 3.0], 61)
    valid_b = _spd_matrix([0.5, 1.5, 4.0], 62)
    singular_a = np.diag([1.0, 2.0, 0.0])
    singular_b = np.diag([1.0, 3.0, 0.0])

    with pytest.raises(CovarianceRankDeficientError, match="rank 2/3"):
        covariance_distance(singular_a, singular_b)

    report = evaluate_covariance_pair(singular_a, valid_b, index=3)
    assert report.status == "rank_deficient"
    assert report.distance is None
    assert report.rank_a == 2
    assert report.index == 3

    batch = compare_covariance_batches(
        np.stack([valid_a, singular_a]),
        np.stack([valid_b, valid_b]),
    )
    assert len(batch) == 2
    assert batch[0] == pytest.approx(covariance_distance(valid_a, valid_b))
    assert np.isnan(batch[1])
    assert batch.failures[0].status == "rank_deficient"
    assert batch.rank_deficient_pairs[0].rank_a == 2


def test_single_bad_pair_does_not_block_other_pairs():
    good_a = _spd_matrix([1.0, 2.0, 3.0], 71)
    good_b = _spd_matrix([1.0, 2.0, 4.0], 72)
    bad_shape_a = np.ones((2, 2))
    bad_shape_b = np.ones((3, 3))
    nonfinite_b = np.full((3, 3), np.nan)

    report = compare_covariance_pairs(
        [
            (good_a, good_b),
            (bad_shape_a, bad_shape_b),
            (good_a, nonfinite_b),
        ]
    )

    assert [pair.status for pair in report.pairs] == [
        "ok",
        "invalid",
        "invalid",
    ]
    assert report.statuses == ["ok", "invalid", "invalid"]
    assert np.isfinite(report.distances[0])
    assert np.isnan(report.distances[1])
    assert np.isnan(report.distances[2])
    assert len(report.successful) == 1
    assert len(report.failures) == 2


def test_batch_accepts_stacked_pair_array_and_returns_order():
    rng = np.random.default_rng(81)
    matrices_a = rng.normal(size=(4, 3, 3))
    matrices_a = np.matmul(matrices_a, matrices_a.swapaxes(1, 2))
    matrices_b = rng.normal(size=(4, 3, 3))
    matrices_b = np.matmul(matrices_b, matrices_b.swapaxes(1, 2))
    stacked = np.stack([matrices_a, matrices_b], axis=1)

    stacked_report = compare_covariance_batches(stacked)
    aligned_report = compare_covariance_batches(matrices_a, matrices_b)

    assert stacked_report.distances == pytest.approx(aligned_report.distances)
    assert list(stacked_report.distances) == list(aligned_report.distances)


def test_64_pairs_of_100_matrices_stay_within_input_batch_memory():
    rng = np.random.default_rng(91)
    pair_count = 64
    dimension = 100

    raw_a = rng.normal(size=(pair_count, dimension, dimension))
    batch_a = np.matmul(raw_a, raw_a.swapaxes(1, 2)) / dimension
    batch_a += np.eye(dimension) * 0.25
    raw_b = rng.normal(size=(pair_count, dimension, dimension))
    batch_b = np.matmul(raw_b, raw_b.swapaxes(1, 2)) / dimension
    batch_b += np.eye(dimension) * 0.25
    del raw_a, raw_b
    gc.collect()

    deficient_vector = rng.normal(size=dimension)
    batch_a[7] = np.outer(deficient_vector, deficient_vector)
    batch_b[20, 0, 0] = np.nan

    input_batch_bytes = batch_a.nbytes + batch_b.nbytes
    tracemalloc.start(25)
    try:
        report = compare_covariance_batches(batch_a, batch_b)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert len(report) == pair_count
    assert peak_bytes <= input_batch_bytes
    assert sum(pair.status == "ok" for pair in report.pairs) == 62
    assert report.pairs[7].status == "rank_deficient"
    assert report.pairs[20].status == "invalid"
    valid_distances = report.distances[np.isfinite(report.distances)]
    assert valid_distances.shape == (62,)
    assert np.all(np.isfinite(valid_distances))


def test_self_check_cli(capsys):
    from pymanopt.tools.covariance_monitor import main

    assert main(["--self-check"]) == 0
    output = capsys.readouterr().out
    assert "base=" in output
    assert "swap=" in output
    assert "units=" in output
    assert "rank_status=rank_deficient" in output
