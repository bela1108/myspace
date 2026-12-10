"""Compatibility import for weighted loss helpers."""
from tinygrad.nn.loss import (AccumulationResult, Accumulator, GradAccumulator, GradientAccumulator, LossAccumulator,
                              MicrobatchAccumulator, ShardAccumulator, WeightedLossAccumulator, cross_entropy,
                              effective_weight, nll_loss, sparse_categorical_crossentropy, weighted_loss_terms)

__all__ = ["AccumulationResult", "Accumulator", "GradAccumulator", "GradientAccumulator", "LossAccumulator",
           "MicrobatchAccumulator", "ShardAccumulator", "WeightedLossAccumulator", "cross_entropy", "effective_weight",
           "nll_loss", "sparse_categorical_crossentropy", "weighted_loss_terms"]
