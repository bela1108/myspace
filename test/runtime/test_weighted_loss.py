import unittest
import numpy as np

from tinygrad import Context, Tensor, TinyJit
from tinygrad.nn import GradientAccumulator, optim


class TestWeightedLoss(unittest.TestCase):
  def setUp(self):
    rng = np.random.default_rng(0)
    self.n, self.classes, self.dim = 41, 5, 7
    self.x = rng.standard_normal((self.n, self.dim)).astype(np.float32)
    self.y = rng.integers(0, self.classes, (self.n,), dtype=np.int32)
    self.y[:5], self.y[5:9] = 0, 4
    self.class_weight = np.array([0.0, 0.7, 1.3, 2.1, 0.0], dtype=np.float32)
    self.w = rng.standard_normal((self.classes, self.dim)).astype(np.float32)
    self.b = rng.standard_normal((self.classes,)).astype(np.float32)

  def _full(self):
    w, b = Tensor(self.w.copy()), Tensor(self.b.copy())
    loss = Tensor(self.x).linear(w.T, b).sparse_categorical_crossentropy(Tensor(self.y), weight=Tensor(self.class_weight))
    loss.backward()
    return float(loss.item()), w.grad.numpy(), b.grad.numpy()

  def _sharded(self, cuts, accumulator=None):
    w, b = Tensor(self.w.copy()), Tensor(self.b.copy())
    acc = accumulator or GradientAccumulator([w, b])
    start = 0
    for end in cuts:
      if end > start:
        acc.add(Tensor(self.x[start:end]).linear(w.T, b), Tensor(self.y[start:end]), weight=Tensor(self.class_weight))
      start = end
    result = acc.commit()
    return result, w.grad.numpy(), b.grad.numpy(), acc

  def test_zero_weight_shard_is_finite(self):
    logits = Tensor(np.random.default_rng(1).standard_normal((3, 5)).astype(np.float32))
    labels = Tensor(np.zeros((3,), dtype=np.int32))
    weight = Tensor(np.array([0.0, 1.0, 1.0, 1.0, 1.0], dtype=np.float32))
    loss = logits.sparse_categorical_crossentropy(labels, weight=weight)
    self.assertEqual(float(loss.item()), 0.0)
    loss.backward()
    self.assertTrue(np.isfinite(logits.grad.numpy()).all())
    self.assertEqual(float(np.abs(logits.grad.numpy()).max()), 0.0)

  def test_all_ignored_is_finite(self):
    logits = Tensor(np.random.default_rng(2).standard_normal((3, 5)).astype(np.float32))
    labels = Tensor(np.zeros((3,), dtype=np.int32))
    loss = logits.sparse_categorical_crossentropy(labels, ignore_index=0)
    self.assertEqual(float(loss.item()), 0.0)
    loss.backward()
    self.assertTrue(np.isfinite(logits.grad.numpy()).all())

  def test_sharded_matches_full_batch(self):
    full_loss, full_dw, full_db = self._full()
    for cuts in ([7, 9, 20, 41], [1, 5, 9, 10, 11, 41], [41]):
      result, dw, db, acc = self._sharded(cuts)
      self.assertAlmostEqual(float(result.loss.item()), full_loss, places=6)
      np.testing.assert_allclose(dw, full_dw, atol=1e-7, rtol=1e-5)
      np.testing.assert_allclose(db, full_db, atol=1e-7, rtol=1e-5)
      self.assertEqual(acc.steps, 1)

  def test_float64_sharded_matches_full_batch_within_1e_8(self):
    rng = np.random.default_rng(3)
    x, y = rng.standard_normal((self.n, self.dim)), rng.integers(0, self.classes, (self.n,))
    weight = Tensor(self.class_weight.astype(np.float64))
    w0, b0 = rng.standard_normal((self.classes, self.dim)), rng.standard_normal((self.classes,))
    w, b = Tensor(w0.copy()), Tensor(b0.copy())
    full = Tensor(x).linear(w.T, b).sparse_categorical_crossentropy(Tensor(y.astype(np.int32)), weight=weight)
    full.backward()
    full_loss, full_dw, full_db = float(full.item()), w.grad.numpy(), b.grad.numpy()
    w2, b2 = Tensor(w0.copy()), Tensor(b0.copy())
    acc = GradientAccumulator([w2, b2])
    starts, ends = [0, 7, 15, 30], [7, 15, 30, self.n]
    for start, end in zip(starts, ends):
      acc.add(Tensor(x[start:end]).linear(w2.T, b2), Tensor(y[start:end].astype(np.int32)), weight=weight)
    result = acc.commit()
    self.assertLessEqual(abs(float(result.loss.item()) - full_loss), 1e-8)
    np.testing.assert_allclose(w2.grad.numpy(), full_dw, atol=1e-8, rtol=0)
    np.testing.assert_allclose(b2.grad.numpy(), full_db, atol=1e-8, rtol=0)

  def test_float64_parameter_update_matches_full_batch(self):
    rng = np.random.default_rng(4)
    x, y = rng.standard_normal((self.n, self.dim)), rng.integers(0, self.classes, (self.n,)).astype(np.int32)
    weight = Tensor(self.class_weight.astype(np.float64))
    w0, b0 = rng.standard_normal((self.classes, self.dim)), rng.standard_normal((self.classes,))
    with Context(TRAINING=1):
      w, b = Tensor(w0.copy()).is_param_(), Tensor(b0.copy()).is_param_()
      opt = optim.SGD([w, b], lr=0.1)
      loss = Tensor(x).linear(w.T, b).sparse_categorical_crossentropy(Tensor(y), weight=weight)
      opt.zero_grad()
      loss.backward()
      opt.step()
      full_w, full_b = w.numpy().copy(), b.numpy().copy()

      w2, b2 = Tensor(w0.copy()).is_param_(), Tensor(b0.copy()).is_param_()
      opt2 = optim.SGD([w2, b2], lr=0.1)
      acc = GradientAccumulator([w2, b2])
      for start, end in zip([0, 7, 15, 30], [7, 15, 30, self.n]):
        acc.add(Tensor(x[start:end]).linear(w2.T, b2), Tensor(y[start:end]), weight=weight)
      acc.commit(opt2)
    np.testing.assert_allclose(w2.numpy(), full_w, atol=1e-8, rtol=0)
    np.testing.assert_allclose(b2.numpy(), full_b, atol=1e-8, rtol=0)
    self.assertEqual((acc.steps, acc.empty_steps), (1, 0))

  def test_empty_shard_does_not_clear_update(self):
    w, b = Tensor(self.w.copy()), Tensor(self.b.copy())
    acc = GradientAccumulator([w, b])
    acc.add(Tensor(self.x).linear(w.T, b), Tensor(self.y), weight=Tensor(self.class_weight))
    first = acc.commit()
    saved = w.grad.numpy().copy()
    empty = acc.add(Tensor(np.zeros((0, self.dim), dtype=np.float32)).linear(w.T, b), Tensor(np.zeros((0,), dtype=np.int32)),
                    weight=Tensor(self.class_weight))
    second = acc.commit()
    self.assertFalse(empty.updated)
    self.assertFalse(second.updated)
    self.assertEqual(acc.steps, 1)
    self.assertEqual(acc.empty_steps, 1)
    self.assertIs(acc.last_update, first)
    np.testing.assert_allclose(w.grad.numpy(), saved, atol=0.0)

  def test_replay_duplicate_and_cancel(self):
    full_loss, full_dw, full_db = self._full()
    w, b = Tensor(self.w.copy()), Tensor(self.b.copy())
    acc = GradientAccumulator([w, b])
    acc.add(Tensor(self.x[:20]).linear(w.T, b), Tensor(self.y[:20]), weight=Tensor(self.class_weight), group_id="a")
    acc.add(Tensor(self.x[20:]).linear(w.T, b), Tensor(self.y[20:]), weight=Tensor(self.class_weight), group_id="b")
    dup = acc.add(Tensor(self.x[:20]).linear(w.T, b), Tensor(self.y[:20]), weight=Tensor(self.class_weight), group_id="a")
    self.assertTrue(dup.duplicate)
    result = acc.commit()
    self.assertAlmostEqual(float(result.loss.item()), full_loss, places=6)
    np.testing.assert_allclose(w.grad.numpy(), full_dw, atol=1e-7, rtol=1e-5)
    np.testing.assert_allclose(b.grad.numpy(), full_db, atol=1e-7, rtol=1e-5)

    w, b = Tensor(self.w.copy()), Tensor(self.b.copy())
    acc = GradientAccumulator([w, b])
    acc.add(Tensor(self.x[:20]).linear(w.T, b), Tensor(self.y[:20]), weight=Tensor(self.class_weight), group_id="a")
    self.assertTrue(acc.cancel("a"))
    self.assertFalse(acc.cancel("a"))
    acc.add(Tensor(self.x).linear(w.T, b), Tensor(self.y), weight=Tensor(self.class_weight), group_id="all")
    result = acc.commit()
    self.assertAlmostEqual(float(result.loss.item()), full_loss, places=6)

  def test_resume_preserves_pending_terms(self):
    full_loss, full_dw, full_db = self._full()
    w, b = Tensor(self.w.copy()), Tensor(self.b.copy())
    acc = GradientAccumulator([w, b], track_groups=True)
    acc.add(Tensor(self.x[:20]).linear(w.T, b), Tensor(self.y[:20]), weight=Tensor(self.class_weight), group_id="a")
    state = acc.state_dict()
    w2, b2 = Tensor(self.w.copy()), Tensor(self.b.copy())
    resumed = GradientAccumulator([w2, b2], track_groups=True)
    resumed.load_state_dict(state)
    resumed.add(Tensor(self.x[20:]).linear(w2.T, b2), Tensor(self.y[20:]), weight=Tensor(self.class_weight), group_id="b")
    result = resumed.commit()
    self.assertAlmostEqual(float(result.loss.item()), full_loss, places=6)
    np.testing.assert_allclose(w2.grad.numpy(), full_dw, atol=1e-7, rtol=1e-5)
    np.testing.assert_allclose(b2.grad.numpy(), full_db, atol=1e-7, rtol=1e-5)

  def test_fully_masked_shard_does_not_recapture_jit(self):
    w, b = Tensor(self.w.copy()), Tensor(self.b.copy())
    x, y = Tensor(self.x), Tensor(self.y)
    normal = Tensor(self.class_weight)
    masked = Tensor(np.zeros_like(self.class_weight))

    @TinyJit
    def step(weight:Tensor) -> Tensor:
      return x.linear(w.T, b).sparse_categorical_crossentropy(y, weight=weight).realize()

    for i in range(6): step(masked if i % 2 else normal)
    captured = step.captured
    for i in range(20): step(masked if i % 2 else normal)
    self.assertIs(step.captured, captured)
    self.assertEqual(step.cnt, 26)


if __name__ == '__main__':
  unittest.main()
