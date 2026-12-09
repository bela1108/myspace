import math
import unittest

import numpy as np

from tinygrad import Tensor


def ref_prefix(a: np.ndarray) -> np.ndarray:
  a = np.asarray(a, dtype=np.float64)
  if a.ndim == 0:
    return a.copy()
  out = np.full(a.shape, -np.inf, dtype=np.float64)
  indices = [()] if a.ndim == 1 else np.ndindex(a.shape[:-1])
  for index in indices:
    row = a[index]
    result = out[index]
    maximum = -np.inf
    total = 0.0
    started = False
    for i, value in enumerate(row):
      if np.isneginf(value):
        result[i] = maximum + math.log(total) if started else -np.inf
        continue
      if not started:
        maximum = float(value)
        total = 1.0
        started = True
      elif value > maximum:
        total = total * math.exp(maximum - float(value)) + 1.0
        maximum = float(value)
      else:
        total += math.exp(float(value) - maximum)
      result[i] = maximum + math.log(total)
  return out.astype(np.float32)


def ref_gradient(x: np.ndarray, upstream: np.ndarray) -> np.ndarray:
  x = np.asarray(x, dtype=np.float64)
  upstream = np.asarray(upstream, dtype=np.float64)
  prefix = ref_prefix(x).astype(np.float64)
  grad = np.zeros_like(x)
  indices = [()] if x.ndim == 1 else np.ndindex(x.shape[:-1])
  for index in indices:
    row_x, row_u, row_y, row_g = x[index], upstream[index], prefix[index], grad[index]
    for i in range(x.shape[-1]):
      if np.isfinite(row_y[i]):
        row_g[: i + 1] += row_u[i] * np.exp(row_x[: i + 1] - row_y[i])
  return grad.astype(np.float32)


def moved_reference(a: np.ndarray, axis: int) -> np.ndarray:
  moved = np.moveaxis(a, axis, -1) if axis != -1 else a
  return np.moveaxis(ref_prefix(moved), -1, axis) if axis != -1 else ref_prefix(moved)


def moved_gradient(a: np.ndarray, upstream: np.ndarray, axis: int) -> np.ndarray:
  moved_x = np.moveaxis(a, axis, -1) if axis != -1 else a
  moved_u = np.moveaxis(upstream, axis, -1) if axis != -1 else upstream
  moved_g = ref_gradient(moved_x, moved_u)
  return np.moveaxis(moved_g, -1, axis) if axis != -1 else moved_g


class TestLogCumsumexpPrefix(unittest.TestCase):
  def assert_prefix_matches(self, a: np.ndarray, axis: int = -1, gradient: bool = False) -> None:
    x_forward = Tensor(a, device="CPU")
    y_forward = x_forward.logcumsumexp(axis)
    got = y_forward.numpy()
    expected = moved_reference(a, axis)
    valid = np.isfinite(expected) & np.isfinite(got)
    max_error = float(np.max(np.abs(got[valid].astype(np.float64) - expected[valid].astype(np.float64)))) if valid.any() else 0.0
    self.assertEqual(got.shape, a.shape)
    self.assertEqual(got.dtype, np.float32)
    self.assertLess(max_error, 8e-5)
    np.testing.assert_array_equal(np.isneginf(got), np.isneginf(expected))

    if gradient:
      rng = np.random.default_rng(20261210)
      upstream = rng.normal(size=a.shape).astype(np.float32)
      x_backward = Tensor(a, device="CPU")
      y_backward = x_backward.logcumsumexp(axis)
      (y_backward * Tensor(upstream, device="CPU")).sum().backward()
      self.assertIsNotNone(x_backward.grad)
      got_grad = x_backward.grad.numpy()
      expected_grad = moved_gradient(a, upstream, axis)
      self.assertEqual(got_grad.shape, a.shape)
      self.assertFalse(np.isnan(got_grad).any())
      np.testing.assert_allclose(got_grad, expected_grad, atol=2e-4, rtol=0)

  def test_scalar_and_empty(self) -> None:
    self.assertEqual(Tensor(np.array(1.25, dtype=np.float32), device="CPU").logcumsumexp().item(), 1.25)
    empty = Tensor(np.empty(0, dtype=np.float32), device="CPU").logcumsumexp(-1)
    self.assertEqual(empty.shape, (0,))
    self.assertEqual(empty.numpy().size, 0)

  def test_tiny_and_batch(self) -> None:
    rng = np.random.default_rng(1)
    self.assert_prefix_matches(np.array([1.25], dtype=np.float32), gradient=True)
    self.assert_prefix_matches(rng.normal(size=100).astype(np.float32) * 2, gradient=True)
    self.assert_prefix_matches(rng.normal(size=(3, 40)).astype(np.float32), gradient=True)

  def test_all_axes(self) -> None:
    rng = np.random.default_rng(2)
    a = rng.normal(size=(2, 3, 4)).astype(np.float32)
    for axis in (0, 1, 2, -1, -2, -3):
      with self.subTest(axis=axis):
        self.assert_prefix_matches(a, axis, gradient=True)

  def test_leading_and_internal_nulls(self) -> None:
    leading = np.array([[-np.inf, -np.inf, 0.2, 1.1, -np.inf, 2.0]], dtype=np.float32)
    self.assert_prefix_matches(leading, -1, gradient=True)
    all_null = np.full((3, 5), -np.inf, dtype=np.float32)
    self.assert_prefix_matches(all_null, -1, gradient=True)
    mixed = np.array(
      [
        [-np.inf, -np.inf, 1.0, 2.0],
        [0.5, -np.inf, 0.2, 3.0],
        [-np.inf, -np.inf, -np.inf, -np.inf],
      ],
      dtype=np.float32,
    )
    self.assert_prefix_matches(mixed, -1, gradient=True)

  def test_non_contiguous_views(self) -> None:
    rng = np.random.default_rng(3)
    base = Tensor(rng.normal(size=(8, 64)).astype(np.float32), device="CPU").realize()

    transposed_np = base.T.numpy()
    self.assert_prefix_matches(transposed_np, axis=0, gradient=False)
    transposed = base.T
    upstream = rng.normal(size=transposed.shape).astype(np.float32)
    (transposed.logcumsumexp(0) * Tensor(upstream, device="CPU")).sum().backward()
    self.assertIsNotNone(transposed.grad)
    np.testing.assert_allclose(transposed.grad.numpy(), moved_gradient(transposed_np, upstream, 0), atol=2e-4, rtol=0)

    strided_np = base[:, ::3].numpy()
    self.assert_prefix_matches(strided_np, axis=1, gradient=False)
    strided = base[:, ::3]
    upstream = rng.normal(size=strided.shape).astype(np.float32)
    (strided.logcumsumexp(1) * Tensor(upstream, device="CPU")).sum().backward()
    self.assertIsNotNone(strided.grad)
    np.testing.assert_allclose(strided.grad.numpy(), moved_gradient(strided_np, upstream, 1), atol=2e-4, rtol=0)

  def test_4600_float32_accuracy(self) -> None:
    rng = np.random.default_rng(4)
    for data in (rng.normal(0, 1, 4600), rng.normal(0, 10, 4600), rng.uniform(-20, 20, 4600)):
      self.assert_prefix_matches(data.astype(np.float32), -1, gradient=False)


if __name__ == "__main__":
  unittest.main()
