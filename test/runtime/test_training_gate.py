import gc
import unittest

import numpy as np

from tinygrad import Tensor
from tinygrad.device import Buffer
from tinygrad.helpers import Context, GlobalCounters
from tinygrad.nn.optim import SGD
from tinygrad.nn.training_gate import GatedOptimizer


class PeakMemory:
  def __enter__(self):
    self.peak = GlobalCounters.mem_used
    self.original_allocate = Buffer.allocate
    def allocate(buffer, *args, **kwargs):
      result = self.original_allocate(buffer, *args, **kwargs)
      self.peak = max(self.peak, GlobalCounters.mem_used)
      return result
    Buffer.allocate = allocate
    return self

  def __exit__(self, *args): Buffer.allocate = self.original_allocate


def make_runner(num_tensors=32, tensor_size=16, momentum=0.9):
  initial = [np.random.default_rng(seed).normal(size=(tensor_size,)).astype(np.float32) for seed in range(num_tensors)]
  params = [Tensor(values.copy()) for values in initial]
  reference_params = [Tensor(values.copy()) for values in initial]
  optimizer = SGD(params, lr=0.01, momentum=momentum)
  reference_optimizer = SGD(reference_params, lr=0.01, momentum=momentum)
  gate = GatedOptimizer(optimizer, num_shards=4)
  return gate, params, reference_params, reference_optimizer


class TestTrainingGate(unittest.TestCase):
  def setUp(self):
    np.random.seed(1337)
    Tensor.manual_seed(1337)
    self.enterContext(Context(TRAINING=1))

  def test_normal_late_void_and_duplicate_shards(self):
    gate, params, reference_params, reference_optimizer = make_runner(tensor_size=2)
    valid_shards = [[Tensor.randn(param.shape, dtype=param.dtype) for param in params] for _ in range(gate.num_shards)]
    for shard_id, gradients in enumerate(valid_shards): self.assertTrue(gate.submit_shard(0, shard_id, gradients))
    self.assertTrue(gate.commit_batch(0))
    mean_gradients = [sum(gradients[param_id] for gradients in valid_shards) / gate.num_shards
                      for param_id in range(len(params))]
    for param, gradient in zip(reference_params, mean_gradients): param.grad = gradient
    reference_optimizer.step()
    reference_optimizer.zero_grad()
    initial_params = [param.numpy().copy() for param in params]
    initial_momentum = [momentum.numpy().copy() for momentum in gate.optimizer.b]

    late_shards = [[Tensor.randn(param.shape, dtype=param.dtype) for _ in params] for _ in range(gate.num_shards)]
    for shard_id, gradients in enumerate(late_shards):
      with self.assertRaisesRegex(ValueError, "not pending"): gate.submit_shard(0, shard_id, gradients)
    with self.assertRaisesRegex(ValueError, "not pending"): gate.commit_batch(0)

    nonfinite = [Tensor.randn(param.shape, dtype=param.dtype) for param in params]
    nonfinite[0][0] = float("nan")
    infinite = [Tensor.randn(param.shape, dtype=param.dtype) for param in params]
    infinite[0][1] = float("inf")
    for shard_id in range(gate.num_shards - 1):
      self.assertTrue(gate.submit_shard(1, shard_id, [Tensor.randn(param.shape, dtype=param.dtype) for param in params]))
    self.assertEqual(gate.pending_shard_ids, (0, 1, 2))
    with self.assertRaisesRegex(ValueError, "non-finite"): gate.submit_shard(1, 3, nonfinite)
    with self.assertRaisesRegex(ValueError, "non-finite"): gate.submit_shard(1, 3, infinite)
    self.assertTrue(gate.abort_batch(1))
    self.assertFalse(gate.abort_batch(1))
    for param, momentum, initial_value, initial_momentum_value in zip(params, gate.optimizer.b, initial_params, initial_momentum):
      np.testing.assert_array_equal(param.numpy(), initial_value)
      np.testing.assert_array_equal(momentum.numpy(), initial_momentum_value)

    missing = [Tensor.randn(param.shape, dtype=param.dtype) for _ in params]
    self.assertTrue(gate.submit_shard(2, 0, missing))
    with self.assertRaisesRegex(RuntimeError, "has 1 of 4 shards"): gate.commit_batch(2)
    self.assertTrue(gate.abort_batch(2))

    for batch_id in range(3, 128):
      shards = [[Tensor.randn(param.shape, dtype=param.dtype) for param in params] for _ in range(gate.num_shards)]
      for shard_id, gradients in enumerate(shards): self.assertTrue(gate.submit_shard(batch_id, shard_id, gradients))
      self.assertFalse(gate.submit_shard(batch_id, 0, shards[0]))
      self.assertTrue(gate.commit_batch(batch_id))

      mean_gradients = [sum(gradients[param_id] for gradients in shards) / gate.num_shards
                        for param_id in range(len(params))]
      for param, gradient in zip(reference_params, mean_gradients): param.grad = gradient
      reference_optimizer.step()
      reference_optimizer.zero_grad()

    max_error = max(np.max(np.abs(param.numpy() - reference.numpy())) for param, reference in zip(params, reference_params))
    self.assertLess(max_error, 1e-7)
    self.assertEqual(gate.batch_id, 128)

  def test_normal_path_peak_overhead(self):
    _, _, baseline_params, baseline_optimizer = make_runner(tensor_size=4096)
    gate, gated_params, _, _ = make_runner(tensor_size=4096)
    baseline_shards = [[Tensor.randn(param.shape, dtype=param.dtype) for param in baseline_params]
                       for _ in range(gate.num_shards)]
    gated_shards = [[Tensor.randn(param.shape, dtype=param.dtype) for param in gated_params]
                    for _ in range(gate.num_shards)]
    for param in baseline_params + gated_params: param.numpy()
    gc.collect()

    baseline_before = GlobalCounters.mem_used
    with PeakMemory() as baseline_peak:
      for param_id, param in enumerate(baseline_params):
        param.grad = sum(gradients[param_id] for gradients in baseline_shards) / gate.num_shards
      baseline_optimizer.step()
      baseline_optimizer.zero_grad()

    gated_before = GlobalCounters.mem_used
    with PeakMemory() as gated_peak:
      for shard_id, gradients in enumerate(gated_shards): gate.submit_shard(gate.batch_id, shard_id, gradients)
      gate.commit_batch(gate.batch_id)

    baseline_extra = baseline_peak.peak - baseline_before
    gated_extra = gated_peak.peak - gated_before
    self.assertLessEqual(gated_extra, baseline_extra * 1.25)

  def test_rejects_mismatched_shape_and_device_before_pending(self):
    gate, params, _, _ = make_runner(tensor_size=2)
    gradients = [Tensor.randn(param.shape, dtype=param.dtype) for param in params]
    gradients[0] = gradients[0].reshape(1, 2)
    with self.assertRaisesRegex(ValueError, "gradient shape"): gate.submit_shard(gate.batch_id, 0, gradients)
    self.assertEqual(gate.pending_shard_ids, ())

    gradients[0] = Tensor.randn(params[0].shape, dtype=params[0].dtype, device="CPU:1")
    with self.assertRaisesRegex(ValueError, "gradient device"): gate.submit_shard(gate.batch_id, 0, gradients)
    self.assertEqual(gate.pending_shard_ids, ())


if __name__ == "__main__":
  unittest.main()
