"""Weighted loss and sharded gradient-accumulation helpers."""
from tinygrad.nn.grad_accum import (AccumulationResult, Accumulator, GradAccumulator, GradientAccumulator, LossAccumulator,
                                    MicrobatchAccumulator, ShardAccumulator, WeightedLossAccumulator, effective_weight,
                                    weighted_loss_terms)
from tinygrad.tensor import Tensor

def sparse_categorical_crossentropy(logits:Tensor, labels:Tensor, weight:Tensor|None=None, ignore_index:int=-1,
                                    label_smoothing:float=0.0, reduction:str="mean") -> Tensor:
  return logits.sparse_categorical_crossentropy(labels, ignore_index=ignore_index, label_smoothing=label_smoothing,
                                                reduction=reduction, weight=weight)

def cross_entropy(logits:Tensor, labels:Tensor, weight:Tensor|None=None, reduction:str="mean",
                  label_smoothing:float=0.0) -> Tensor:
  return logits.cross_entropy(labels, reduction=reduction, label_smoothing=label_smoothing, weight=weight)

def nll_loss(log_probs:Tensor, labels:Tensor, weight:Tensor|None=None, ignore_index:int|None=None,
             reduction:str="mean") -> Tensor:
  return log_probs.nll_loss(labels, weight=weight, ignore_index=ignore_index, reduction=reduction)

__all__ = ["AccumulationResult", "Accumulator", "GradAccumulator", "GradientAccumulator", "LossAccumulator",
           "MicrobatchAccumulator", "ShardAccumulator", "WeightedLossAccumulator", "cross_entropy", "effective_weight",
           "nll_loss", "sparse_categorical_crossentropy", "weighted_loss_terms"]
