"""Deterministic sharded under-sampling.

This submodule provides a sharded under-sampler whose final selection is
bit-for-bit identical to the offline global reference regardless of the
number of shards, the order in which shards are merged, row permutations or
distance ties.
"""

from imblearn.under_sampling._sharded._sharded_under_sampler import (
    ShardedUnderSampler,
    ShardManifest,
    global_reference_selection,
)

__all__ = [
    "ShardedUnderSampler",
    "ShardManifest",
    "global_reference_selection",
]
