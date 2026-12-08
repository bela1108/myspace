from collections.abc import Iterable
from dataclasses import dataclass

import numpy as onp

from .differential_operators import make_vjp
from .numpy import numpy_wrapper as np


PASSED = "passed"
AT_RISK = "at_risk"
PENDING_REVIEW = "pending_review"


def _default_loss(output):
    return np.sum(np.abs(np.fft.fft(output)) ** 2)


def _as_complex_batch(materials):
    batch = onp.asarray(materials)
    if batch.ndim < 2:
        raise ValueError("materials must contain at least one matrix")
    if not onp.issubdtype(batch.dtype, onp.complexfloating):
        raise TypeError("each matrix must have a complex dtype")
    if batch.ndim == 2:
        batch = batch[onp.newaxis, ...]
    if batch.ndim > 3:
        raise ValueError("each material must be a matrix")
    if batch.shape[-1] > 12 or batch.shape[-2] > 12:
        raise ValueError("each matrix must be no larger than 12 by 12")
    return batch


def _component_masks(checked_components, record_count):
    if isinstance(checked_components, str) or not isinstance(checked_components, Iterable):
        checked_components = (checked_components, checked_components)
    else:
        checked_components = tuple(checked_components)
    if len(checked_components) != 2:
        raise ValueError("checked_components must contain real and imaginary selections")

    masks = []
    for component, value in zip(("real", "imag"), checked_components):
        if isinstance(value, bool):
            mask = onp.full(record_count, value, dtype=bool)
        else:
            mask = onp.asarray(value, dtype=bool)
            if mask.shape != (record_count,):
                raise ValueError(f"{component} selection must have shape ({record_count},)")
        masks.append(mask)
    return tuple(masks)


def _split_complex(material):
    real_part = onp.real(material).astype(onp.float64, copy=False)
    imaginary_part = onp.imag(material).astype(onp.float64, copy=False)
    return real_part, imaginary_part


def _analytic_components(fun, real_part, imaginary_part):
    def split_fun(real_arg, imaginary_arg):
        return fun(real_arg + 1j * imaginary_arg)

    output = split_fun(real_part, imaginary_part)
    if onp.ndim(output) != 0 or onp.iscomplexobj(output):
        raise TypeError("loss must return a real scalar")
    real_vjp, output = make_vjp(split_fun, 0)(real_part, imaginary_part)
    real_gradient = real_vjp(onp.asarray(1.0, dtype=real_part.dtype))
    imaginary_vjp, _ = make_vjp(split_fun, 1)(real_part, imaginary_part)
    imaginary_gradient = imaginary_vjp(onp.asarray(1.0, dtype=imaginary_part.dtype))
    return onp.asarray(output), onp.asarray(real_gradient), onp.asarray(imaginary_gradient)


def _finite_difference_components(fun, real_part, imaginary_part, epsilon):
    gradients = []
    for component, axis_part in enumerate((real_part, imaginary_part)):
        gradient = onp.empty_like(real_part, dtype=onp.float64)
        perturbed_real = real_part.copy()
        perturbed_imag = imaginary_part.copy()
        perturbed_material = perturbed_real + 1j * perturbed_imag
        for index in onp.ndindex(*axis_part.shape):
            if component == 0:
                perturbed_real[index] = real_part[index] + epsilon
            else:
                perturbed_imag[index] = imaginary_part[index] + epsilon
            perturbed_material[index] = perturbed_real[index] + 1j * perturbed_imag[index]
            positive_value = fun(perturbed_material)

            if component == 0:
                perturbed_real[index] = real_part[index] - epsilon
            else:
                perturbed_imag[index] = imaginary_part[index] - epsilon
            perturbed_material[index] = perturbed_real[index] + 1j * perturbed_imag[index]
            negative_value = fun(perturbed_material)

            perturbed_real[index] = real_part[index]
            perturbed_imag[index] = imaginary_part[index]
            perturbed_material[index] = real_part[index] + 1j * imaginary_part[index]
            if onp.ndim(positive_value) != 0 or onp.iscomplexobj(positive_value):
                raise TypeError("loss must return a real scalar")
            gradient[index] = (positive_value - negative_value) / (2.0 * epsilon)
        gradients.append(gradient)
    return tuple(gradients)


def component_gradients(fun, material, epsilon=2e-4):
    """Return VJP and real-axis finite-difference gradients for one matrix."""
    material = onp.asarray(material)
    if material.ndim != 2 or not onp.issubdtype(material.dtype, onp.complexfloating):
        raise TypeError("material must be a two-dimensional complex array")
    real_part, imaginary_part = _split_complex(material)
    output, real_grad, imaginary_grad = _analytic_components(fun, real_part, imaginary_part)
    reference_real, reference_imag = _finite_difference_components(fun, real_part, imaginary_part, epsilon)
    return ComponentGradients(
        output=onp.asarray(output),
        real=real_grad,
        imag=imaginary_grad,
        reference_real=reference_real,
        reference_imag=reference_imag,
    )


@dataclass(frozen=True)
class ComponentGradients:
    """Analytic and real-axis reference gradients for one complex matrix."""

    output: onp.ndarray
    real: onp.ndarray
    imag: onp.ndarray
    reference_real: onp.ndarray
    reference_imag: onp.ndarray


@dataclass(frozen=True)
class FrequencyCalibrationResult:
    """Per-record component gradients, differences, and review statuses."""

    outputs: onp.ndarray
    real_gradients: onp.ndarray
    imag_gradients: onp.ndarray
    reference_real_gradients: onp.ndarray
    reference_imag_gradients: onp.ndarray
    real_statuses: onp.ndarray
    imag_statuses: onp.ndarray
    max_real_abs_gradient_diff: onp.ndarray
    max_imag_abs_gradient_diff: onp.ndarray
    max_abs_gradient_diff: onp.ndarray
    statuses: onp.ndarray
    real_checked: onp.ndarray
    imag_checked: onp.ndarray


def calibrate_frequency_batch(
    materials,
    loss=_default_loss,
    *,
    epsilon=2e-4,
    tolerance=1e-7,
    checked_components=(True, True),
):
    """Audit real and imaginary VJPs record-by-record without a full Jacobian."""
    if not onp.isfinite(epsilon) or epsilon <= 0:
        raise ValueError("epsilon must be a positive finite number")
    if not onp.isfinite(tolerance) or tolerance < 0:
        raise ValueError("tolerance must be a non-negative finite number")
    batch = _as_complex_batch(materials)
    record_count = batch.shape[0]
    real_checked, imag_checked = _component_masks(checked_components, record_count)

    matrix_shape = batch.shape[1:]
    outputs = onp.empty((record_count,), dtype=onp.float64)
    gradient_shape = (record_count, *matrix_shape)
    real_gradients = onp.empty(gradient_shape, dtype=onp.float64)
    imag_gradients = onp.empty_like(real_gradients)
    reference_real_gradients = onp.empty_like(real_gradients)
    reference_imag_gradients = onp.empty_like(real_gradients)
    max_real_abs_gradient_diff = onp.full(record_count, onp.nan, dtype=onp.float64)
    max_imag_abs_gradient_diff = onp.full(record_count, onp.nan, dtype=onp.float64)
    max_abs_gradient_diff = onp.full(record_count, onp.nan, dtype=onp.float64)
    statuses = onp.full(record_count, PENDING_REVIEW, dtype=object)
    real_statuses = onp.full(record_count, PENDING_REVIEW, dtype=object)
    imag_statuses = onp.full(record_count, PENDING_REVIEW, dtype=object)

    for record_index, material in enumerate(batch):
        gradients = component_gradients(loss, material, epsilon=epsilon)
        outputs[record_index] = gradients.output
        real_gradients[record_index] = gradients.real
        imag_gradients[record_index] = gradients.imag
        reference_real_gradients[record_index] = gradients.reference_real
        reference_imag_gradients[record_index] = gradients.reference_imag

        checked_differences = []
        if real_checked[record_index]:
            real_difference = onp.abs(gradients.real - gradients.reference_real)
            max_real_abs_gradient_diff[record_index] = onp.max(real_difference)
            checked_differences.append(real_difference)
            real_statuses[record_index] = (
                PASSED if max_real_abs_gradient_diff[record_index] <= tolerance else AT_RISK
            )
        if imag_checked[record_index]:
            imag_difference = onp.abs(gradients.imag - gradients.reference_imag)
            max_imag_abs_gradient_diff[record_index] = onp.max(imag_difference)
            checked_differences.append(imag_difference)
            imag_statuses[record_index] = (
                PASSED if max_imag_abs_gradient_diff[record_index] <= tolerance else AT_RISK
            )

        if not checked_differences:
            statuses[record_index] = PENDING_REVIEW
        else:
            max_abs_gradient_diff[record_index] = onp.max(onp.stack(checked_differences))
            if not real_checked[record_index] or not imag_checked[record_index]:
                statuses[record_index] = PENDING_REVIEW
                max_abs_gradient_diff[record_index] = onp.nan
            elif max_abs_gradient_diff[record_index] <= tolerance:
                statuses[record_index] = PASSED
            else:
                statuses[record_index] = AT_RISK

    return FrequencyCalibrationResult(
        outputs=outputs,
        real_gradients=real_gradients,
        imag_gradients=imag_gradients,
        reference_real_gradients=reference_real_gradients,
        reference_imag_gradients=reference_imag_gradients,
        real_statuses=real_statuses,
        imag_statuses=imag_statuses,
        max_real_abs_gradient_diff=max_real_abs_gradient_diff,
        max_imag_abs_gradient_diff=max_imag_abs_gradient_diff,
        max_abs_gradient_diff=max_abs_gradient_diff,
        statuses=statuses,
        real_checked=real_checked,
        imag_checked=imag_checked,
    )
