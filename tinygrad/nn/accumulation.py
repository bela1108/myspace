"""Compatibility import for gradient-accumulation helpers."""
from tinygrad.nn.grad_accum import (AccumulationResult, Accumulator, GradAccumulator, GradientAccumulator, LossAccumulator,
                                    MicrobatchAccumulator, ShardAccumulator, WeightedLossAccumulator, effective_weight,
                                    weighted_loss_terms)

__all__ = ["AccumulationResult", "Accumulator", "GradAccumulator", "GradientAccumulator", "LossAccumulator",
           "MicrobatchAccumulator", "ShardAccumulator", "WeightedLossAccumulator", "effective_weight", "weighted_loss_terms"]
