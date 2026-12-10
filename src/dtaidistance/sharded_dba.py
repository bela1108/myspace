# -*- coding: UTF-8 -*-
"""Deterministic, memory-bounded sharded DTW barycenter training.

The aggregation state is one sum vector and one weight vector per center
position.  Warping paths are consumed one sequence at a time; no table of
all sequence/time-point pairs is retained.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import numpy as np

from . import dtw, dtw_ndim


logger = logging.getLogger("be.kuleuven.dtai.distance")

try:
    from . import dtw_cc
except ImportError:  # pragma: no cover - the Python fallback remains usable
    dtw_cc = None


ArrayLike = Union[np.ndarray, Sequence[float], Sequence[Sequence[float]]]
ShardLike = Union["TrajectoryShard", "TrajectoryRecord", np.ndarray, Sequence[Any]]

CHECKPOINT_FORMAT = "dtaidistance.sharded_dba.checkpoint/1"


@dataclass
class TrajectoryRecord:
    """One identified device time series and its training weight."""

    id: str
    values: np.ndarray
    weight: float = 1.0

    def __post_init__(self) -> None:
        values = np.asarray(self.values, dtype=np.float64)
        if values.ndim not in (1, 2):
            raise ValueError("Trajectory values must be one- or two-dimensional")
        if values.size == 0:
            raise ValueError("Trajectory values must not be empty")
        weight = float(self.weight)
        if not np.isfinite(weight) or weight < 0.0:
            raise ValueError("Trajectory weights must be finite and non-negative")
        object.__setattr__(self, "values", values)
        object.__setattr__(self, "weight", weight)


@dataclass
class TrajectoryShard:
    """A named, independently enumerable group of trajectory records."""

    id: str
    records: List[TrajectoryRecord]

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("A shard requires an id")
        self.records = list(self.records)
        if not self.records:
            raise ValueError("A shard must contain at least one record")


@dataclass
class ShardedDBAResult:
    center: np.ndarray
    history: List[np.ndarray]
    stages: int
    target_value: float
    trainer: "ShardedDBATrainer"


def _weights_array(weights: Optional[ArrayLike], count: int) -> np.ndarray:
    if weights is None:
        return np.ones(count, dtype=np.float64)
    result = np.asarray(weights, dtype=np.float64)
    if result.shape != (count,):
        raise ValueError(f"Expected {count} weights, got shape {result.shape}")
    if not np.all(np.isfinite(result)) or np.any(result < 0.0):
        raise ValueError("Weights must be finite and non-negative")
    return result


def coerce_records(
    data: ArrayLike,
    weights: Optional[ArrayLike] = None,
    ids: Optional[Sequence[str]] = None,
    prefix: str = "record",
) -> List[TrajectoryRecord]:
    """Normalize arrays or record objects into canonical identified records."""

    if isinstance(data, TrajectoryRecord):
        data = [data]
    if isinstance(data, TrajectoryShard):
        return list(data.records)

    if isinstance(data, np.ndarray):
        array = np.asarray(data, dtype=np.float64)
        if array.ndim == 1:
            rows = [array]
        elif array.ndim == 2:
            rows = [array[i] for i in range(array.shape[0])]
        elif array.ndim == 3:
            rows = [array[i] for i in range(array.shape[0])]
        else:
            raise ValueError("Trajectory arrays must have at most three dimensions")
    elif isinstance(data, (list, tuple)):
        if all(isinstance(item, TrajectoryRecord) for item in data):
            records = list(data)
            if weights is not None or ids is not None:
                raise ValueError(
                    "Weights and ids are carried by TrajectoryRecord objects"
                )
            return records
        rows = [np.asarray(item, dtype=np.float64) for item in data]
    else:
        raise TypeError(f"Unsupported trajectory data type: {type(data).__name__}")

    count = len(rows)
    weight_values = _weights_array(weights, count)
    if ids is None:
        record_ids = [f"{prefix}-{index:06d}" for index in range(count)]
    else:
        record_ids = [str(record_id) for record_id in ids]
        if len(record_ids) != count:
            raise ValueError(f"Expected {count} ids, got {len(record_ids)}")

    return [
        TrajectoryRecord(record_id, row, float(weight_values[index]))
        for index, (record_id, row) in enumerate(zip(record_ids, rows))
    ]


def coerce_shards(shards: ShardLike) -> List[TrajectoryShard]:
    """Normalize the supported shard representations."""

    if isinstance(shards, TrajectoryShard):
        return [shards]
    if isinstance(shards, TrajectoryRecord):
        return [TrajectoryShard("shard-000000", [shards])]
    if isinstance(shards, np.ndarray):
        records = coerce_records(shards, prefix="device")
        return [TrajectoryShard("shard-000000", records)]
    if isinstance(shards, (list, tuple)):
        result: List[TrajectoryShard] = []
        for index, item in enumerate(shards):
            shard_id = f"shard-{index:06d}"
            if isinstance(item, TrajectoryShard):
                result.append(item)
            elif isinstance(item, TrajectoryRecord):
                result.append(TrajectoryShard(shard_id, [item]))
            else:
                records = coerce_records(item, prefix=shard_id)
                result.append(TrajectoryShard(shard_id, records))
        return result
    raise TypeError(f"Unsupported shard collection type: {type(shards).__name__}")


def canonical_shards(
    shards: ShardLike,
    canonical_order: bool = True,
) -> List[TrajectoryShard]:
    """Return shards in a stable identity order independent of enumeration order."""

    normalized = coerce_shards(shards)
    if canonical_order:
        normalized.sort(key=lambda shard: shard.id)
        for shard in normalized:
            shard.records.sort(key=lambda record: record.id)
    return normalized


class WeightedAlignmentAccumulator:
    """Pooled sum(weight * value) and sum(weight) at each center position."""

    def __init__(self, length: int, ndim: int = 1) -> None:
        self.length = int(length)
        self.ndim = int(ndim)
        if self.ndim == 1:
            self.sums = np.zeros(self.length, dtype=np.float64)
        elif self.ndim == 2:
            self.sums = np.zeros((self.length, self.ndim), dtype=np.float64)
        else:
            raise ValueError("Only one- and two-dimensional centers are supported")
        self.denominator = np.zeros(self.length, dtype=np.float64)
        self.alignment_count = 0
        self.record_count = 0

    def add_path(
        self,
        record: TrajectoryRecord,
        path: Sequence[Tuple[int, int]],
        weight: Optional[float] = None,
    ) -> None:
        sample_weight = record.weight if weight is None else float(weight)
        if sample_weight == 0.0:
            return
        values = record.values
        if values.ndim != self.ndim:
            raise ValueError("Record dimensionality does not match the center")
        if self.ndim == 1:
            for center_index, sequence_index in path:
                self.sums[center_index] += sample_weight * float(values[sequence_index])
                self.denominator[center_index] += sample_weight
        else:
            for center_index, sequence_index in path:
                self.sums[center_index, :] += sample_weight * values[sequence_index, :]
                self.denominator[center_index] += sample_weight
        self.alignment_count += len(path)
        self.record_count += 1

    def merge(self, other: "WeightedAlignmentAccumulator") -> None:
        if self.length != other.length or self.ndim != other.ndim:
            raise ValueError("Cannot merge accumulators with different shapes")
        self.sums += other.sums
        self.denominator += other.denominator
        self.alignment_count += other.alignment_count
        self.record_count += other.record_count

    def center(
        self,
        previous: Optional[np.ndarray] = None,
        empty_policy: str = "zero",
    ) -> np.ndarray:
        active = self.denominator > 0.0
        center = np.empty_like(self.sums)
        if self.ndim == 1:
            center[active] = self.sums[active] / self.denominator[active]
            inactive = ~active
            if np.any(inactive):
                if empty_policy == "keep" and previous is not None:
                    center[inactive] = np.asarray(previous, dtype=np.float64)[inactive]
                elif empty_policy == "zero":
                    center[inactive] = 0.0
                else:
                    raise ValueError(f"Unknown empty_policy: {empty_policy}")
        else:
            center[active] = self.sums[active] / self.denominator[active, None]
            inactive = ~active
            if np.any(inactive):
                if empty_policy == "keep" and previous is not None:
                    center[inactive] = np.asarray(previous, dtype=np.float64)[inactive]
                elif empty_policy == "zero":
                    center[inactive] = 0.0
                else:
                    raise ValueError(f"Unknown empty_policy: {empty_policy}")
        return center


def alignment_path(
    center: np.ndarray,
    record: TrajectoryRecord,
    use_c: bool = True,
    **settings: Any,
) -> Sequence[Tuple[int, int]]:
    center_array = np.ascontiguousarray(center, dtype=np.float64)
    values = np.ascontiguousarray(record.values, dtype=np.float64)
    if use_c and dtw_cc is not None:
        if values.ndim == 1:
            return dtw_cc.warping_path(center_array, values, **settings)
        return dtw_cc.warping_path_ndim(
            center_array, values, ndim=values.shape[1], **settings
        )
    if values.ndim == 1:
        return dtw.warping_path(center_array, values, **settings)
    return dtw_ndim.warping_path(center_array, values, **settings)


def accumulate_shard(
    accumulator: WeightedAlignmentAccumulator,
    shard: TrajectoryShard,
    center: np.ndarray,
    use_c: bool = True,
    **settings: Any,
) -> None:
    """Consume one shard and add its pooled contributions to the accumulator."""

    fast_accumulate = getattr(dtw_cc, "dba_accumulate", None) if use_c else None
    if fast_accumulate is not None and accumulator.ndim == 1:
        same_length = all(
            record.values.ndim == 1
            and record.values.shape[0] == shard.records[0].values.shape[0]
            for record in shard.records
        )
        if same_length:
            data = np.ascontiguousarray(
                np.stack([record.values for record in shard.records]),
                dtype=np.float64,
            )
            weights = np.ascontiguousarray(
                [record.weight for record in shard.records], dtype=np.float64
            )
            path_count = fast_accumulate(
                data,
                np.ascontiguousarray(center, dtype=np.float64),
                accumulator.sums,
                accumulator.denominator,
                weights,
                **settings,
            )
            accumulator.alignment_count += int(path_count)
            accumulator.record_count += len(shard.records)
            return

    for record in shard.records:
        if record.weight == 0.0:
            continue
        path = alignment_path(center, record, use_c=use_c, **settings)
        accumulator.add_path(record, path)


class ShardedDBATrainer:
    """Stateful trainer with explicit stage boundaries."""

    def __init__(
        self,
        initial_center: ArrayLike,
        *,
        use_c: bool = True,
        canonical_order: bool = True,
        empty_policy: str = "zero",
        **settings: Any,
    ) -> None:
        center = np.array(initial_center, dtype=np.float64, copy=True)
        if center.ndim not in (1, 2):
            raise ValueError("The center must be one- or two-dimensional")
        if not np.all(np.isfinite(center)):
            raise ValueError("The initial center must be finite")
        if empty_policy not in ("zero", "keep"):
            raise ValueError("empty_policy must be 'zero' or 'keep'")
        self.center = center
        self.length = int(center.shape[0])
        self.ndim = int(center.ndim)
        self.settings = dict(settings)
        self.use_c = bool(use_c and dtw_cc is not None)
        self.canonical_order = bool(canonical_order)
        self.empty_policy = empty_policy
        self.stage = 0
        self.history: List[np.ndarray] = []
        self.manifest: List[Dict[str, Any]] = []
        self._accumulator: Optional[WeightedAlignmentAccumulator] = None

    def begin_stage(self) -> None:
        if self._accumulator is not None:
            raise RuntimeError("The current stage has not been finished")
        self._accumulator = WeightedAlignmentAccumulator(self.length, self.ndim)

    def add_shard(self, shard: ShardLike) -> None:
        if self._accumulator is None:
            self.begin_stage()
        normalized = coerce_shards(shard)
        if len(normalized) != 1:
            raise ValueError("add_shard expects one shard")
        current_shard = normalized[0]
        if self.canonical_order:
            current_shard.records.sort(key=lambda record: record.id)
        accumulate_shard(
            self._accumulator,
            current_shard,
            self.center,
            use_c=self.use_c,
            **self.settings,
        )
        for record in current_shard.records:
            self.manifest.append({"id": record.id, "weight": record.weight})

    def finish_stage(self) -> np.ndarray:
        if self._accumulator is None:
            raise RuntimeError("No stage is active")
        self.center = self._accumulator.center(self.center, self.empty_policy)
        self.stage += 1
        self.history.append(self.center.copy())
        self._accumulator = None
        return self.center

    def run(self, shards: ShardLike, stages: int = 1) -> np.ndarray:
        ordered_shards = canonical_shards(shards, self.canonical_order)
        for _ in range(int(stages)):
            self.begin_stage()
            for shard in ordered_shards:
                self.add_shard(shard)
            self.finish_stage()
        return self.center

    def checkpoint_state(self) -> Dict[str, Any]:
        return {
            "format": CHECKPOINT_FORMAT,
            "stage": self.stage,
            "center": self.center.copy(),
            "history": [center.copy() for center in self.history],
            "config": {
                "use_c": self.use_c,
                "canonical_order": self.canonical_order,
                "empty_policy": self.empty_policy,
                "settings": self.settings,
            },
            "manifest": list(self.manifest),
        }


def save_checkpoint(path: Union[str, Path], trainer: ShardedDBATrainer) -> Path:
    """Save a stage-boundary checkpoint as a portable NPZ file."""

    state = trainer.checkpoint_state()
    target = Path(path)
    metadata = {
        key: value for key, value in state.items() if key not in ("center", "history")
    }
    history = np.asarray(state["history"], dtype=np.float64)
    np.savez_compressed(
        target,
        center=state["center"],
        history=history,
        metadata=np.asarray(json.dumps(metadata, ensure_ascii=False)),
    )
    return target


def load_checkpoint(path: Union[str, Path]) -> ShardedDBATrainer:
    """Restore a trainer and completed-stage count from a saved checkpoint."""

    with np.load(path, allow_pickle=False) as archive:
        metadata = json.loads(str(archive["metadata"]))
        center = archive["center"]
        history = (
            [row.copy() for row in archive["history"]]
            if archive["history"].size
            else []
        )
    config = metadata["config"]
    trainer = ShardedDBATrainer(
        center,
        use_c=config["use_c"],
        canonical_order=config["canonical_order"],
        empty_policy=config["empty_policy"],
        **config["settings"],
    )
    trainer.stage = int(metadata["stage"])
    trainer.history = history
    trainer.manifest = list(metadata.get("manifest", []))
    return trainer


def weighted_mean_dtw_distance(
    center: np.ndarray,
    shards: ShardLike,
    use_c: bool = True,
    **settings: Any,
) -> float:
    """Return the weight-normalized mean DTW distance of all records."""

    total_weight = 0.0
    total_distance = 0.0
    for shard in canonical_shards(shards, canonical_order=False):
        for record in shard.records:
            if record.weight == 0.0:
                continue
            if record.values.ndim == 1:
                if use_c and dtw_cc is not None:
                    distance_value = dtw.distance_fast(
                        center, record.values, use_pruning=False, **settings
                    )
                else:
                    distance_value = dtw.distance(
                        center, record.values, use_c=use_c, **settings
                    )
            else:
                distance_value = dtw.distance(
                    center, record.values, use_ndim=True, use_c=use_c, **settings
                )
            total_distance += record.weight * float(distance_value)
            total_weight += record.weight
    if total_weight == 0.0:
        return 0.0
    return total_distance / total_weight


def train_sharded_dba(
    shards: ShardLike,
    initial_center: ArrayLike,
    *,
    stages: int = 3,
    trainer: Optional[ShardedDBATrainer] = None,
    checkpoint_path: Optional[Union[str, Path]] = None,
    use_c: bool = True,
    canonical_order: bool = True,
    **settings: Any,
) -> ShardedDBAResult:
    """Run deterministic sharded DBA and return center and target value.

    Shards and records are sorted by stable identifiers before accumulation
    when canonical_order is true. Every stage pools weighted alignment sums
    across all shards instead of averaging independently updated centers.
    """

    active_trainer = trainer or ShardedDBATrainer(
        initial_center,
        use_c=use_c,
        canonical_order=canonical_order,
        **settings,
    )
    ordered_shards = canonical_shards(shards, active_trainer.canonical_order)
    for _ in range(int(stages)):
        active_trainer.begin_stage()
        for shard in ordered_shards:
            active_trainer.add_shard(shard)
        active_trainer.finish_stage()
        if checkpoint_path is not None:
            save_checkpoint(checkpoint_path, active_trainer)

    target_value = weighted_mean_dtw_distance(
        active_trainer.center,
        ordered_shards,
        use_c=active_trainer.use_c,
        **active_trainer.settings,
    )
    return ShardedDBAResult(
        center=active_trainer.center.copy(),
        history=[center.copy() for center in active_trainer.history],
        stages=active_trainer.stage,
        target_value=target_value,
        trainer=active_trainer,
    )


def train_device_trajectories(
    sequences: ArrayLike,
    initial_center: Optional[ArrayLike] = None,
    *,
    stages: int = 3,
    shard_size: int = 120,
    weights: Optional[ArrayLike] = None,
    ids: Optional[Sequence[str]] = None,
    use_c: bool = True,
    canonical_order: bool = True,
    checkpoint_path: Optional[Union[str, Path]] = None,
    **settings: Any,
) -> ShardedDBAResult:
    """Train on an in-memory N by T device trajectory matrix.

    shard_size controls logical batch boundaries. The mathematical update is
    the pooled full-batch weighted DBA update for every stage.
    """

    records = coerce_records(sequences, weights=weights, ids=ids, prefix="device")
    if initial_center is None:
        initial_center = records[0].values.copy()
    if shard_size is None or int(shard_size) <= 0:
        shards = [TrajectoryShard("device-shard-000000", records)]
    else:
        size = int(shard_size)
        shards = [
            TrajectoryShard(
                f"device-shard-{index // size:06d}",
                records[index : index + size],
            )
            for index in range(0, len(records), size)
        ]
    return train_sharded_dba(
        shards,
        initial_center,
        stages=stages,
        checkpoint_path=checkpoint_path,
        use_c=use_c,
        canonical_order=canonical_order,
        **settings,
    )


def _read_trajectory_file(path: Path) -> np.ndarray:
    suffix = path.suffix.lower()
    if suffix == ".npy":
        return np.load(path, allow_pickle=False)
    if suffix == ".npz":
        with np.load(path, allow_pickle=False) as archive:
            return np.asarray(archive[archive.files[0]], dtype=np.float64)
    if suffix == ".json":
        return np.asarray(
            json.loads(path.read_text(encoding="utf-8")), dtype=np.float64
        )
    delimiter = "," if suffix == ".csv" else "\t" if suffix == ".tsv" else None
    return np.loadtxt(path, delimiter=delimiter, dtype=np.float64)


def load_trajectory_shards(
    source: Union[str, Path],
    *,
    suffixes: Sequence[str] = (".npy", ".npz", ".txt", ".csv", ".tsv", ".json"),
    recursive: bool = False,
) -> List[TrajectoryShard]:
    """Load trajectory files from a file, directory, or glob pattern.

    Directory entries are sorted by file name, so operating-system directory
    enumeration order cannot affect training identity order.
    """

    source_path = Path(source)
    allowed = {suffix.lower() for suffix in suffixes}
    if source_path.is_file():
        files = [source_path]
    elif source_path.is_dir():
        candidates = source_path.rglob("*") if recursive else source_path.iterdir()
        files = [
            path
            for path in candidates
            if path.is_file() and path.suffix.lower() in allowed
        ]
        files.sort(key=lambda path: path.name)
    else:
        files = sorted(Path().glob(str(source)), key=lambda path: path.name)
    if not files:
        raise FileNotFoundError(f"No trajectory files found for {source}")

    shards: List[TrajectoryShard] = []
    for path in files:
        data = _read_trajectory_file(path)
        if isinstance(data, np.ndarray) and data.ndim == 1:
            records = [TrajectoryRecord(path.stem, data)]
        else:
            records = coerce_records(data, prefix=path.stem)
        shards.append(TrajectoryShard(path.stem, records))
    return shards
