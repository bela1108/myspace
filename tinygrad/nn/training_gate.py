from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from tinygrad.helpers import Context
from tinygrad.nn.optim import Optimizer
from tinygrad.tensor import Tensor


@dataclass(frozen=True)
class _Shard:
  gradients: tuple[Tensor, ...]


class GatedOptimizer:
  def __init__(self, optimizer: Optimizer, num_shards: int,
               aggregate: Callable[[Sequence[Tensor]], Tensor] | None = None):
    if num_shards <= 0: raise ValueError(f"num_shards must be positive, got {num_shards}")
    self.optimizer = optimizer
    self.num_shards = num_shards
    self.aggregate = aggregate or (lambda shards: sum(shards) / len(shards))
    self.batch_id = 0
    self._pending: dict[int, _Shard] = {}

  def _require_batch(self, batch_id: int) -> None:
    if batch_id != self.batch_id: raise ValueError(f"batch {batch_id} is not pending; current batch is {self.batch_id}")

  def _validate_gradients(self, gradients: Sequence[Tensor]) -> None:
    if len(gradients) != len(self.optimizer.params):
      raise ValueError(f"expected {len(self.optimizer.params)} gradients, got {len(gradients)}")
    for param, gradient in zip(self.optimizer.params, gradients):
      if gradient.shape != param.shape:
        raise ValueError(f"gradient shape {gradient.shape} does not match parameter shape {param.shape}")
      if gradient.device != param.device:
        raise ValueError(f"gradient device {gradient.device} does not match parameter device {param.device}")
    if not bool(Tensor.cat(*[gradient.isfinite().reshape(-1) for gradient in gradients]).all().numpy()):
      raise ValueError("shard contains a non-finite gradient")

  def submit_shard(self, batch_id: int, shard_id: int, gradients: Sequence[Tensor]) -> bool:
    self._require_batch(batch_id)
    if not 0 <= shard_id < self.num_shards: raise ValueError(f"shard_id must be in [0, {self.num_shards}), got {shard_id}")
    if shard_id in self._pending: return False
    gradients = tuple(gradients)
    self._validate_gradients(gradients)
    self._pending[shard_id] = _Shard(gradients)
    return True

  def zero_grad(self): self.optimizer.zero_grad()

  def abort_batch(self, batch_id: int) -> bool:
    if batch_id != self.batch_id: return False
    self._pending.clear()
    self.batch_id += 1
    return True

  def is_batch_ready(self, batch_id: int) -> bool:
    return batch_id == self.batch_id and len(self._pending) == self.num_shards

  @property
  def pending_shard_ids(self) -> tuple[int, ...]: return tuple(sorted(self._pending))

  def commit_batch(self, batch_id: int) -> bool:
    self._require_batch(batch_id)
    if len(self._pending) != self.num_shards:
      raise RuntimeError(f"batch {batch_id} has {len(self._pending)} of {self.num_shards} shards")
    shards = [self._pending[shard_id] for shard_id in range(self.num_shards)]
    aggregated = [self.aggregate([shard.gradients[param_id] for shard in shards])
                  for param_id in range(len(self.optimizer.params))]
    for param, gradient in zip(self.optimizer.params, aggregated): param.grad = gradient
    with Context(TRAINING=1): self.optimizer.step()
    self.optimizer.zero_grad()
    self._pending.clear()
    self.batch_id += 1
    return True
