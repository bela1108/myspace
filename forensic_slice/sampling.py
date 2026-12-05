"""Deterministic sampling that never rewrites original record locations."""

from __future__ import annotations

import math
import random
from typing import Sequence

from forensic_slice.model import SampleSpec


def select_sample_indices(
    total: int, spec: SampleSpec, slice_seed_key: str = ""
) -> list[int]:
    """Return ordered indices into an ordered candidate list.

    Indices refer to the candidate ordering of a slice; callers keep the
    original RecordLocation on every selected record, so sampling is traceable
    back to the source capture.  Selection is deterministic for a given spec
    and slice key (the key seeds random mode per slice).
    """
    if total == 0 or spec.mode == "all":
        return list(range(total))

    if spec.mode == "head":
        count = min(spec.n or total, total)
        return list(range(count))

    if spec.mode == "systematic":
        count = min(spec.n or total, total)
        if count >= total:
            return list(range(total))
        indices = [
            min(total - 1, int(math.floor((index + 0.5) * total / count)))
            for index in range(count)
        ]
        return sorted(set(indices))

    if spec.mode == "random":
        count = min(spec.n or total, total)
        if count >= total:
            return list(range(total))
        rng = random.Random(f"{spec.seed}|{slice_seed_key}")
        return sorted(rng.sample(range(total), count))

    if spec.mode == "fraction":
        fraction = spec.fraction if spec.fraction is not None else 1.0
        count = max(1, min(total, math.ceil(total * fraction)))
        rng = random.Random(f"{spec.seed}|{slice_seed_key}")
        return sorted(rng.sample(range(total), count))

    raise ValueError(f"unsupported sampling mode: {spec.mode}")


def apply_sample(records: Sequence, spec: SampleSpec, slice_seed_key: str = "") -> list:
    indices = select_sample_indices(len(records), spec, slice_seed_key)
    selected = [records[index] for index in indices]
    for rank, record in enumerate(selected, start=1):
        record.selection_rank = rank
    return selected
