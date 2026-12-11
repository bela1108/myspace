import numpy as np
import pytest
from numba import njit

import copt


def _problem(seed=7):
    rng = np.random.default_rng(seed)
    image = np.zeros((252, 252))
    image[72:180, 72:180] = 1.0
    image[:, 126] += 0.25
    image[126, :] -= 0.125
    return image + rng.normal(scale=0.12, size=image.shape)


@njit
def _global_reference(image, regularization, max_sweeps=10000, tol=1e-8):
    output = image.copy()
    n_rows, n_cols = image.shape
    neighbors = np.empty(4, dtype=np.float64)

    for _ in range(max_sweeps):
        max_delta = 0.0
        for row in range(n_rows):
            for col in range(n_cols):
                count = 0
                if row:
                    neighbors[count] = output[row - 1, col]
                    count += 1
                if row + 1 < n_rows:
                    neighbors[count] = output[row + 1, col]
                    count += 1
                if col:
                    neighbors[count] = output[row, col - 1]
                    count += 1
                if col + 1 < n_cols:
                    neighbors[count] = output[row, col + 1]
                    count += 1

                updated = copt.tiled_tv._tv_pixel_update(
                    image[row, col], neighbors, count, regularization
                )
                max_delta = max(max_delta, abs(updated - output[row, col]))
                output[row, col] = updated
        if max_delta <= tol:
            return output
    raise RuntimeError("reference did not converge")


def test_tiled_output_matches_global_reference_and_seams():
    image = _problem()
    reference = _global_reference(image, 0.2)
    result = copt.tiled_denoise_tv2d(image, regularization=0.2)

    assert np.max(np.abs(result - reference)) < 1e-6
    np.testing.assert_allclose(result[125, :], reference[125, :], atol=1e-6)
    np.testing.assert_allclose(result[126, :], reference[126, :], atol=1e-6)
    np.testing.assert_allclose(result[:, 125], reference[:, 125], atol=1e-6)
    np.testing.assert_allclose(result[:, 126], reference[:, 126], atol=1e-6)

    vertical_gradient = np.diff(result, axis=1)
    horizontal_gradient = np.diff(result, axis=0)
    np.testing.assert_allclose(
        vertical_gradient[:, 125], np.diff(reference, axis=1)[:, 125], atol=1e-6
    )
    np.testing.assert_allclose(
        horizontal_gradient[125, :], np.diff(reference, axis=0)[125, :], atol=1e-6
    )


@pytest.mark.parametrize("active_tiles", [1, 2, 3, 4])
def test_resume_and_active_tile_count_are_deterministic(active_tiles):
    image = _problem()
    complete = copt.tiled_denoise_tv2d(
        image, regularization=0.2, max_active_tiles=active_tiles
    )

    runner = copt.TiledTV2D(image, regularization=0.2, max_active_tiles=active_tiles)
    assert runner.active_tiles == active_tiles
    while not runner.converged:
        runner.run(max_tiles=1)
        state = runner.state_dict()
        restored = copt.TiledTV2D.from_state(state)
        assert restored.active_tiles == runner.active_tiles
        np.testing.assert_allclose(
            restored.output, runner.output, rtol=0.0, atol=0.0
        )
        runner = restored

    np.testing.assert_allclose(runner.output, complete, rtol=0.0, atol=0.0)


def test_tiled_runner_extra_memory_budget():
    image = _problem()
    runner = copt.TiledTV2D(image, regularization=0.2)
    tile_bytes = len(runner.tiles) * (2 * np.dtype(np.intp).itemsize)
    scalar_bytes = 8 * 8
    neighbor_bytes = 4 * runner.output.dtype.itemsize
    extra_bytes = tile_bytes + scalar_bytes + neighbor_bytes
    assert extra_bytes <= 6 * 1024 * 1024


def test_invalid_image_shape():
    with pytest.raises(ValueError, match="252 by 252"):
        copt.tiled_denoise_tv2d(np.zeros((126, 126)))


def test_tv_prox_compatibility_entry():
    image = _problem()
    result = copt.tiled_denoise_tv2d(image, regularization=0.2)
    prox_result = copt.prox_tv2d_tiled(image.ravel(), 0.2, 252, 252)
    np.testing.assert_allclose(prox_result, result.ravel(), rtol=0.0, atol=0.0)
