from __future__ import annotations
from dataclasses import dataclass
from typing import Iterable

from tinygrad.tensor import Tensor
from tinygrad.dtype import dtypes


def effective_weight(labels:Tensor, weight:Tensor|None=None, ignore_index:int=-1, dtype=None) -> Tensor:
  """Per-sample weight used by the mean reduction of the sparse cross entropy loss."""
  keep = labels.ne(ignore_index)
  out_dtype = dtypes.float32 if dtype is None else dtype
  if weight is None: return keep.cast(out_dtype)
  return keep.where(weight.gather(0, keep.where(labels, 0).flatten()).reshape(labels.shape).cast(out_dtype), 0)


def weighted_loss_terms(logits:Tensor, labels:Tensor, weight:Tensor|None=None, ignore_index:int=-1,
                        label_smoothing:float=0.0) -> tuple[Tensor, Tensor]:
  """Returns ``(sum_i w_i*l_i, sum_i w_i)`` for one micro-batch.

  The numerator is intentionally not divided by the micro-batch denominator.  Accumulating these two terms and
  dividing once at the end is what makes a sharded update match a full-batch weighted mean exactly.
  """
  loss = logits.sparse_categorical_crossentropy(labels, ignore_index=ignore_index, label_smoothing=label_smoothing,
                                                reduction="none", weight=weight)
  return loss.sum(), effective_weight(labels, weight, ignore_index, loss.dtype).sum()


@dataclass
class AccumulationResult:
  """Result of committing one effective (micro-batch summed) update."""
  loss: Tensor
  denominator: Tensor
  samples: int
  updated: bool
  step: int
  duplicate: bool = False

  @property
  def no_update(self) -> bool: return not self.updated
  @property
  def empty(self) -> bool: return not self.updated


@dataclass
class _Group:
  loss: Tensor
  denominator: Tensor
  grads: list[Tensor|None]
  samples: int


class GradientAccumulator:
  """Weighted, resumable gradient accumulation over micro-batches/shards.

  Losses are accumulated as a numerator and an effective denominator.  ``commit()`` divides once, so the final
  loss and gradients agree with computing the weighted mean on the complete batch instead of averaging shard means.

  * An all-masked/all-zero-weight shard adds no denominator and is reported as ``updated=False``; it never advances
    ``steps`` and does not replace the last real update.
  * Passing ``group_id`` makes the commit replay-safe.  Re-adding a group is a duplicate no-op, and ``cancel`` removes
    a pending group.  ``cancel``/duplicate events are tracked separately from real updates.
  * ``state_dict``/``load_state_dict`` preserve pending numerators, denominators, gradients and replay IDs.

  For ordinary hot-path training, call ``add`` without ``group_id``: gradients are accumulated in-place by
  ``Tensor.backward`` and no per-shard gradient copies are retained.
  """
  def __init__(self, params:Iterable[Tensor]|None=None, track_groups:bool=False):
    self.params = [] if params is None else list(params)
    self.track_groups = track_groups
    self._loss_sum = Tensor(0.0)
    self._denominator = Tensor(0.0)
    self._samples = 0
    self._groups:dict[str, _Group] = {}
    self._anonymous_groups = 0
    self._seen_groups:set[str] = set()
    self._pending_grads:list[Tensor|None] = [None] * len(self.params)
    self._grads_ready = False
    self.steps = 0
    self.empty_steps = 0
    self.canceled_groups = 0
    self.duplicate_groups = 0
    self.last_update:AccumulationResult|None = None

  def _empty_result(self, duplicate:bool=False) -> AccumulationResult:
    return AccumulationResult(Tensor(0.0), Tensor(0.0), 0, False, self.steps, duplicate)

  def _capture_grads(self, loss:Tensor) -> list[Tensor|None]:
    if not self.params: return []
    for p in self.params: p.grad = None
    loss.backward()
    grads:list[Tensor|None] = []
    for p in self.params:
      grads.append(None if p.grad is None else p.grad.detach().contiguous().realize())
      p.grad = None
    return grads

  def add_loss(self, loss_sum:Tensor, denominator:Tensor, *, grads:Iterable[Tensor|None]|None=None,
               group_id:str|None=None, samples:int=0) -> AccumulationResult:
    """Add precomputed ``(weighted loss sum, effective denominator)`` terms.

    If ``grads`` is omitted and params were supplied, the gradient of ``loss_sum`` is accumulated.  ``samples`` is
    just metadata for logs; ``denominator`` is the value that controls mean reduction.
    """
    if group_id is not None and group_id in self._seen_groups:
      self.duplicate_groups += 1
      return self._empty_result(duplicate=True)
    use_groups = self.track_groups or group_id is not None
    if use_groups:
      if group_id is not None: self._seen_groups.add(group_id)
      if self._grads_ready and denominator.item() != 0: self.zero_grad()
      group_grads = self._capture_grads(loss_sum) if grads is None else list(grads)
      if group_id is not None:
        self._groups[group_id] = _Group(loss_sum.detach().contiguous().realize(),
                                        denominator.detach().contiguous().realize(),
                                        [None if g is None else g.detach().contiguous().realize() for g in group_grads], samples)
      else:
        key = f"__{self._anonymous_groups}__"
        self._anonymous_groups += 1
        self._groups[key] = _Group(loss_sum.detach().contiguous().realize(), denominator.detach().contiguous().realize(),
                                   [None if g is None else g.detach().contiguous().realize() for g in group_grads], samples)
    else:
      if self._grads_ready and denominator.item() != 0: self.zero_grad()
      if grads is not None:
        new_grads = list(grads)
        if self.params:
          for p, g in zip(self.params, new_grads):
            if g is not None: p.grad = g if p.grad is None else p.grad + g
        else:
          self._pending_grads = [g if old is None else (g if g is None else old+g) for old, g in zip(self._pending_grads, new_grads)]
      elif self.params: loss_sum.backward()
      loss_sum, denominator = loss_sum.detach(), denominator.detach()
      self._loss_sum = self._loss_sum + loss_sum
      self._denominator = self._denominator + denominator
      self._samples += samples
    return AccumulationResult(loss_sum, denominator, samples, False, self.steps)

  def add(self, logits:Tensor, labels:Tensor, weight:Tensor|None=None, ignore_index:int=-1, label_smoothing:float=0.0,
          *, group_id:str|None=None, samples:int|None=None) -> AccumulationResult:
    """Add one micro-batch and accumulate its unfinalized gradient contribution."""
    if labels.numel() == 0: return self._empty_result()
    loss_sum, denominator = weighted_loss_terms(logits, labels, weight, ignore_index, label_smoothing)
    return self.add_loss(loss_sum, denominator, group_id=group_id,
                         samples=int(labels.shape[0]) if samples is None else samples)

  add_microbatch = add

  @property
  def step_count(self) -> int: return self.steps
  @property
  def num_updates(self) -> int: return self.steps
  @property
  def empty_batches(self) -> int: return self.empty_steps
  @property
  def last_commit(self) -> AccumulationResult|None: return self.last_update
  @property
  def denominator(self) -> Tensor: return self._resolve()[1]
  @property
  def loss(self) -> Tensor:
    loss_sum, denominator, _, _, _ = self._resolve()
    return loss_sum / denominator.ne(0).where(denominator, 1)

  def zero_grad(self) -> None:
    for p in self.params: p.grad = None
    self._pending_grads = [None] * len(self.params)
    self._grads_ready = False

  def cancel(self, group_id:str) -> bool:
    """Remove a not-yet-committed group.  Repeated cancellation is an explicit no-op."""
    group = self._groups.pop(group_id, None)
    if group is None:
      self.duplicate_groups += 1
      return False
    self._seen_groups.discard(group_id)
    self.canceled_groups += 1
    return True

  def _resolve(self) -> tuple[Tensor, Tensor, list[Tensor|None]|None, int, int]:
    if self.track_groups or self._groups:
      loss_sum, denominator, samples = Tensor(0.0), Tensor(0.0), 0
      grads:list[Tensor|None] = [None] * len(self.params)
      for group in self._groups.values():
        loss_sum = loss_sum + group.loss
        denominator = denominator + group.denominator
        samples += group.samples
        for i, g in enumerate(group.grads):
          if g is not None: grads[i] = g if grads[i] is None else grads[i] + g
      return loss_sum, denominator, grads, samples, len(self._groups)
    return self._loss_sum, self._denominator, ([p.grad for p in self.params] if self.params else None), self._samples, 0

  def _reset_pending(self, clear_grads:bool=True) -> None:
    if clear_grads:
      for p in self.params: p.grad = None
    self._loss_sum, self._denominator, self._samples = Tensor(0.0), Tensor(0.0), 0
    self._groups.clear()
    self._pending_grads = [None] * len(self.params)

  def commit(self, optimizer=None) -> AccumulationResult:
    """Finalize the pending micro-batches, scale gradients by the effective denominator, and optionally step."""
    loss_sum, denominator, grads, samples, n_groups = self._resolve()
    denom_value = float(denominator.item())
    if denom_value == 0.0:
      self._reset_pending(clear_grads=not self._grads_ready)
      self.empty_steps += 1
      return self._empty_result()
    loss = loss_sum / denominator
    if grads is not None:
      for i, p in enumerate(self.params): p.grad = None if grads[i] is None else (grads[i] / denominator).detach()
    result = AccumulationResult(loss, denominator, samples, True, self.steps + 1)
    self.steps += 1
    self.last_update = result
    self._grads_ready = True
    self._reset_pending(clear_grads=False)
    if optimizer is not None:
      optimizer.step()
      self.zero_grad()
    return result

  finalize = commit

  def state_dict(self) -> dict:
    loss_sum, denominator, grads, samples, _ = self._resolve()
    return {
      "loss_sum": loss_sum.detach().clone().realize(), "denominator": denominator.detach().clone().realize(),
      "grads": [None if g is None else g.detach().clone().realize() for g in (grads or [])], "samples": samples,
      "groups": {k:{"loss":v.loss.detach().clone().realize(), "denominator":v.denominator.detach().clone().realize(),
                    "grads":[None if g is None else g.detach().clone().realize() for g in v.grads], "samples":v.samples}
                 for k,v in self._groups.items()},
      "seen_groups": sorted(self._seen_groups), "steps": self.steps, "empty_steps": self.empty_steps,
      "canceled_groups": self.canceled_groups, "duplicate_groups": self.duplicate_groups,
      "grads_ready": self._grads_ready, "anonymous_groups": self._anonymous_groups,
    }

  def load_state_dict(self, state:dict) -> None:
    self._loss_sum = state["loss_sum"].detach().clone()
    self._denominator = state["denominator"].detach().clone()
    self._pending_grads = list(state["grads"])
    self._samples = int(state["samples"])
    self._groups = {k:_Group(v["loss"].detach().clone(), v["denominator"].detach().clone(),
                             list(v["grads"]), int(v["samples"])) for k,v in state["groups"].items()}
    self._seen_groups = set(state["seen_groups"])
    self.steps, self.empty_steps = int(state["steps"]), int(state["empty_steps"])
    self.canceled_groups, self.duplicate_groups = int(state["canceled_groups"]), int(state["duplicate_groups"])
    self._grads_ready = bool(state.get("grads_ready", False))
    self._anonymous_groups = int(state.get("anonymous_groups", 0))
    for i, p in enumerate(self.params): p.grad = self._pending_grads[i]


LossAccumulator = GradientAccumulator
MicrobatchAccumulator = GradientAccumulator
WeightedLossAccumulator = GradientAccumulator
ShardAccumulator = GradientAccumulator
GradAccumulator = GradientAccumulator
Accumulator = GradientAccumulator
