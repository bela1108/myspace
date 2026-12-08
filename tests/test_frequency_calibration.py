import tracemalloc

import numpy as onp
import pytest

import autograd.numpy as np
from autograd.extend import defvjp, primitive
from autograd.frequency_calibration import (
    AT_RISK,
    PASSED,
    PENDING_REVIEW,
    calibrate_frequency_batch,
    component_gradients,
)


@primitive
def flip_imaginary_gradient(matrix):
    return onp.asarray(matrix)


defvjp(
    flip_imaginary_gradient,
    lambda ans, matrix: lambda grad: onp.real(grad) - 1j * onp.imag(grad),
)


def spectral_loss(matrix):
    spectrum = np.fft.fft2(matrix)
    return np.sum(np.real(spectrum) ** 2 + np.imag(spectrum) ** 2)


def replay_loss(matrix):
    spectrum = np.fft.fft2(matrix)
    weights = np.arange(spectrum.size, dtype=np.float64).reshape(spectrum.shape) + 1.0
    return np.sum(weights * np.real(spectrum)) + np.sum((weights + 0.5) * np.imag(spectrum))


def make_matrices(count, size=12, seed=7):
    rng = onp.random.default_rng(seed)
    return (rng.normal(size=(count, size, size)) + 1j * rng.normal(size=(count, size, size))).astype(
        onp.complex128
    )


def test_component_gradients_match_real_axis_finite_differences():
    matrix = make_matrices(1, size=5)[0]
    result = component_gradients(spectral_loss, matrix)

    assert onp.max(onp.abs(result.real - result.reference_real)) < 1e-7
    assert onp.max(onp.abs(result.imag - result.reference_imag)) < 1e-7


def test_fixed_2048_matrix_replay_keeps_independent_components():
    matrices = make_matrices(2048)
    result = calibrate_frequency_batch(matrices, replay_loss, epsilon=2e-4, tolerance=1e-7)

    assert result.real_gradients.shape == matrices.shape
    assert result.imag_gradients.shape == matrices.shape
    assert onp.all(result.statuses == PASSED)
    assert onp.all(result.real_statuses == PASSED)
    assert onp.all(result.imag_statuses == PASSED)
    assert onp.all(result.max_abs_gradient_diff < 1e-7)
    assert not onp.allclose(result.real_gradients, result.imag_gradients)


def test_conjugate_records_have_expected_component_relations():
    matrix = make_matrices(1, size=6)[0]
    direct = calibrate_frequency_batch(matrix[None], spectral_loss)
    conjugated = calibrate_frequency_batch(onp.conj(matrix)[None], spectral_loss)

    assert onp.allclose(direct.outputs, conjugated.outputs)
    assert onp.allclose(conjugated.real_gradients[0], direct.real_gradients[0], atol=1e-10)
    assert onp.allclose(conjugated.imag_gradients[0], -direct.imag_gradients[0], atol=1e-10)
    assert onp.allclose(
        conjugated.reference_imag_gradients[0], -direct.reference_imag_gradients[0], atol=1e-10
    )


def test_non_contiguous_and_swapped_layouts_preserve_attribution():
    matrices = make_matrices(8, size=7)
    layouts = (
        onp.ascontiguousarray(matrices),
        onp.asfortranarray(matrices),
        matrices[:, :, ::-1],
        matrices[::-1],
    )
    reference = calibrate_frequency_batch(matrices, spectral_loss)

    for layout in layouts:
        result = calibrate_frequency_batch(layout, spectral_loss)
        layout_reference = calibrate_frequency_batch(onp.array(layout, copy=True), spectral_loss)
        assert onp.allclose(result.real_gradients, layout_reference.real_gradients, atol=1e-10)
        assert onp.allclose(result.imag_gradients, layout_reference.imag_gradients, atol=1e-10)
        assert onp.array_equal(result.statuses, reference.statuses)


def test_single_matrix_view_preserves_memory_order_independence():
    matrices = make_matrices(2, size=8)
    view = matrices[0, ::-1]
    copied = onp.array(view, copy=True)

    view_result = calibrate_frequency_batch(view, spectral_loss)
    copied_result = calibrate_frequency_batch(copied, spectral_loss)

    assert not view.flags["C_CONTIGUOUS"]
    assert copied.flags["C_CONTIGUOUS"]
    assert onp.allclose(view_result.real_gradients, copied_result.real_gradients)
    assert onp.allclose(view_result.imag_gradients, copied_result.imag_gradients)
    assert onp.array_equal(view_result.statuses, copied_result.statuses)


def test_complex64_material_uses_double_precision_real_axis_reference():
    matrix = make_matrices(1, size=12).astype(onp.complex64)
    result = calibrate_frequency_batch(matrix, replay_loss)

    assert result.real_gradients.dtype == onp.float64
    assert result.imag_gradients.dtype == onp.float64
    assert onp.all(result.statuses == PASSED)


def test_unchecked_component_is_isolated_and_pending():
    matrices = make_matrices(4, size=4)
    result = calibrate_frequency_batch(
        matrices,
        replay_loss,
        checked_components=(True, onp.array([True, True, True, False])),
    )

    assert onp.all(result.statuses[:3] == PASSED)
    assert result.statuses[3] == PENDING_REVIEW
    assert result.real_statuses[3] == PASSED
    assert result.imag_statuses[3] == PENDING_REVIEW
    assert onp.isnan(result.max_abs_gradient_diff[3])
    assert result.real_checked[3] is onp.True_
    assert result.imag_checked[3] is onp.False_


def test_risk_designates_the_mismatched_component_without_neighbors():
    matrices = make_matrices(3, size=3)

    def flips_imaginary_axis(matrix):
        return replay_loss(flip_imaginary_gradient(matrix))

    result = calibrate_frequency_batch(matrices, flips_imaginary_axis, tolerance=1e-7)

    assert onp.all(result.statuses == AT_RISK)
    assert onp.all(result.real_statuses == PASSED)
    assert onp.all(result.imag_statuses == AT_RISK)
    assert onp.all(result.max_real_abs_gradient_diff <= 1e-7)
    assert onp.all(result.max_imag_abs_gradient_diff > 1e-7)
    assert onp.all(onp.isnan(result.max_real_abs_gradient_diff) == False)


def test_pending_record_does_not_change_neighboring_judgments():
    matrices = make_matrices(4, size=4)
    complete = calibrate_frequency_batch(matrices, replay_loss)
    isolated = calibrate_frequency_batch(
        matrices,
        replay_loss,
        checked_components=(True, onp.array([True, False, True, True])),
    )

    assert isolated.statuses[1] == PENDING_REVIEW
    assert isolated.imag_statuses[1] == PENDING_REVIEW
    assert onp.all(isolated.statuses[[0, 2, 3]] == complete.statuses[[0, 2, 3]])
    assert onp.allclose(isolated.real_gradients[[0, 2, 3]], complete.real_gradients[[0, 2, 3]])
    assert onp.allclose(isolated.imag_gradients[[0, 2, 3]], complete.imag_gradients[[0, 2, 3]])
    assert onp.isnan(isolated.max_imag_abs_gradient_diff[1])


@pytest.mark.parametrize("bad_epsilon", (0.0, -1e-5, onp.nan, onp.inf))
def test_invalid_epsilon_is_rejected(bad_epsilon):
    with pytest.raises(ValueError):
        calibrate_frequency_batch(make_matrices(1, size=2), replay_loss, epsilon=bad_epsilon)


def test_non_scalar_loss_is_rejected():
    with pytest.raises(TypeError):
        component_gradients(lambda matrix: np.fft.fft2(matrix), make_matrices(1, size=2)[0])


def test_batch_allocation_remains_bounded():
    matrices = make_matrices(64, size=12)
    tracemalloc.start()
    _, baseline = tracemalloc.get_traced_memory()
    calibrate_frequency_batch(matrices, spectral_loss)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert peak - baseline < 16 * 1024 * 1024


@pytest.mark.parametrize("bad_shape", [(), (3,), (13, 3), (2, 13, 3)])
def test_invalid_matrix_shapes_are_rejected(bad_shape):
    matrix = onp.zeros(bad_shape, dtype=onp.complex128)
    with pytest.raises(ValueError):
        calibrate_frequency_batch(matrix, spectral_loss)


def test_non_complex_materials_are_rejected():
    with pytest.raises(TypeError):
        calibrate_frequency_batch(onp.zeros((2, 3, 3)), spectral_loss)
