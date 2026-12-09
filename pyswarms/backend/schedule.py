# -*- coding: utf-8 -*-

"""Resumable, interleaved parameter-trial schedules.

A schedule is addressed by its absolute trial coordinate and persisted with
committed records, so restarting never turns a historical coordinate into a
new local interval.
"""

from __future__ import annotations

import json
import math
import os
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Mapping,
    Optional,
    Tuple,
    Union,
)

import numpy as np

from .handlers import OptionsHandler


SCHEMA_VERSION = 1
DEFAULT_HISTORY_REPLAY_LIMIT = 32

_STRATEGY_ALIASES = {
    "linear": "lin_variation",
    "fixed": "constant",
    "constant": "constant",
}


class ScheduleError(RuntimeError):
    """Base class for resumable schedule errors."""


class CheckpointError(ScheduleError):
    """Raised when a checkpoint does not match its confirmed plan."""


def _jsonable(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, np.ndarray):
        return value.tolist()
    if hasattr(value, "item") and callable(value.item):
        try:
            return _jsonable(value.item())
        except (ValueError, AttributeError, TypeError):
            pass
    return value


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@lru_cache(maxsize=None)
def _options_handler(parameter: str, strategy: str) -> OptionsHandler:
    return OptionsHandler({parameter: strategy})


@dataclass(frozen=True)
class CurveSpec:
    """One deterministic parameter-update curve."""

    parameter: str
    strategy: str
    start: float
    end: Optional[float] = None
    horizon: Optional[int] = None
    kwargs: Mapping[str, float] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "parameter": self.parameter,
            "strategy": self.strategy,
            "start": self.start,
            "end": self.end,
            "horizon": self.horizon,
            "kwargs": dict(self.kwargs),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CurveSpec":
        return cls(
            parameter=str(data["parameter"]),
            strategy=str(data["strategy"]),
            start=float(data["start"]),
            end=None if data.get("end") is None else float(data["end"]),
            horizon=None if data.get("horizon") is None else int(data["horizon"]),
            kwargs=dict(data.get("kwargs") or {}),
        )

    def resolved_strategy(self) -> str:
        return _STRATEGY_ALIASES.get(self.strategy, self.strategy)

    def evaluate(self, index: int, horizon: Optional[int] = None) -> float:
        strategy = self.resolved_strategy()
        if strategy == "constant":
            return float(self.start)

        handler = _options_handler(self.parameter, strategy)
        if strategy not in handler.strategies:
            raise ValueError("Unrecognized curve strategy: {}".format(self.strategy))

        effective_horizon = int(self.horizon if horizon is None else horizon)
        if effective_horizon <= 0:
            raise ValueError("Curve horizon must be positive")

        options_kwargs = dict(self.kwargs)
        options_kwargs.update(
            iternow=float(index), itermax=float(effective_horizon)
        )
        if self.end is not None:
            options_kwargs["end_opts"] = {self.parameter: float(self.end)}

        options = handler({self.parameter: float(self.start)}, **options_kwargs)
        return float(options[self.parameter])


@dataclass(frozen=True)
class CurveSegment:
    """A contiguous absolute-index phase of one curve."""

    segment_id: str
    offset: int
    length: int
    curve: CurveSpec

    def to_dict(self) -> Dict[str, Any]:
        return {
            "segment_id": self.segment_id,
            "offset": self.offset,
            "length": self.length,
            "curve": self.curve.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CurveSegment":
        return cls(
            segment_id=str(data["segment_id"]),
            offset=int(data["offset"]),
            length=int(data["length"]),
            curve=CurveSpec.from_dict(data["curve"]),
        )

    @property
    def end_index(self) -> int:
        return self.offset + self.length

    def contains(self, index: int) -> bool:
        return self.offset <= index < self.end_index

    def evaluate(self, absolute_index: int) -> float:
        if not self.contains(absolute_index):
            raise IndexError(
                "Index {} is outside segment [{}, {})".format(
                    absolute_index, self.offset, self.end_index
                )
            )
        local_index = absolute_index - self.offset
        return self.curve.evaluate(local_index, horizon=self.length)


@dataclass
class CurveTrack:
    """An independently updatable curve and its extension phases."""

    track_id: str
    segments: List[CurveSegment] = field(default_factory=list)

    def add_segment(
        self,
        length: int,
        curve: CurveSpec,
        segment_id: Optional[str] = None,
    ) -> CurveSegment:
        length = int(length)
        if length <= 0:
            raise ValueError("Extension length must be positive")
        offset = sum(segment.length for segment in self.segments)
        if segment_id is None:
            segment_id = "{}-segment-{}".format(
                self.track_id, len(self.segments) + 1
            )
        segment = CurveSegment(segment_id, offset, length, curve)
        self.segments.append(segment)
        return segment

    @property
    def total(self) -> int:
        return sum(segment.length for segment in self.segments)

    def segment_for(self, index: int) -> CurveSegment:
        for segment in self.segments:
            if segment.contains(index):
                return segment
        raise IndexError("Track {} has no position {}".format(self.track_id, index))

    def value_at(self, index: int) -> float:
        return self.segment_for(int(index)).evaluate(int(index))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "track_id": self.track_id,
            "segments": [segment.to_dict() for segment in self.segments],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CurveTrack":
        return cls(
            track_id=str(data["track_id"]),
            segments=[CurveSegment.from_dict(item) for item in data.get("segments", [])],
        )


@dataclass(frozen=True)
class ScheduledTrial:
    """One scheduled trial position."""

    sequence: int
    index: int
    track_id: Optional[str]
    values: Dict[str, float]


@dataclass
class ResumablePlan:
    """A confirmed collection of independent curve tracks."""

    plan_id: str
    policy: str = "round_robin"
    order: List[str] = field(default_factory=list)
    tracks: Dict[str, CurveTrack] = field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION

    def add_track(self, track: CurveTrack) -> CurveTrack:
        if track.track_id in self.tracks:
            raise ValueError("Duplicate track: {}".format(track.track_id))
        self.tracks[track.track_id] = track
        if track.track_id not in self.order:
            self.order.append(track.track_id)
        return track

    def add_curve(
        self,
        track_id: str,
        parameter: str,
        strategy: str,
        start: float,
        points: int,
        end: Optional[float] = None,
        horizon: Optional[int] = None,
        kwargs: Optional[Mapping[str, float]] = None,
    ) -> CurveTrack:
        curve = CurveSpec(
            parameter=parameter,
            strategy=strategy,
            start=start,
            end=end,
            horizon=horizon,
            kwargs=dict(kwargs or {}),
        )
        segment = CurveSegment("{}-segment-1".format(track_id), 0, int(points), curve)
        return self.add_track(CurveTrack(track_id, [segment]))

    def validate(self) -> "ResumablePlan":
        if self.policy not in ("joined", "round_robin"):
            raise ScheduleError("Unknown schedule policy: {}".format(self.policy))
        if not self.order:
            raise ScheduleError("Plan {} has no tracks".format(self.plan_id))
        if set(self.order) != set(self.tracks):
            raise ScheduleError("Plan order and tracks do not match")

        for track_id in self.order:
            track = self.tracks[track_id]
            expected_offset = 0
            for segment in track.segments:
                if segment.offset != expected_offset:
                    raise ScheduleError(
                        "Track {} segments are not contiguous".format(track_id)
                    )
                if segment.length <= 0:
                    raise ScheduleError(
                        "Track {} has an empty segment".format(track_id)
                    )
                expected_offset = segment.end_index

        if self.policy == "joined":
            totals = {track.track_id: track.total for track in self.tracks.values()}
            if len(set(totals.values())) != 1:
                raise ScheduleError("Joined tracks must have the same total length")
        return self

    @property
    def total_sequences(self) -> int:
        if self.policy == "joined":
            return self.tracks[self.order[0]].total
        return sum(track.total for track in self.tracks.values())

    def schedule_index(self) -> List[Tuple[int, Optional[str], int]]:
        self.validate()
        schedule: List[Tuple[int, Optional[str], int]] = []

        if self.policy == "joined":
            total = self.tracks[self.order[0]].total
            for index in range(total):
                schedule.append((index, None, index))
            return schedule

        max_length = max(track.total for track in self.tracks.values())
        sequence = 0
        for cycle in range(max_length):
            for track_id in self.order:
                track = self.tracks[track_id]
                if cycle < track.total:
                    schedule.append((sequence, track_id, cycle))
                    sequence += 1
        return schedule

    def values_for_record(self, record: Mapping[str, Any]) -> Dict[str, float]:
        index = int(record["index"])
        if self.policy == "joined":
            return {
                track_id: self.tracks[track_id].value_at(index)
                for track_id in self.order
            }
        track_id = str(record["track_id"])
        return {track_id: self.tracks[track_id].value_at(index)}

    def extend_track(
        self,
        track_id: str,
        additional_points: int,
        curve: CurveSpec,
        segment_id: Optional[str] = None,
    ) -> CurveSegment:
        return self.tracks[track_id].add_segment(
            additional_points, curve, segment_id=segment_id
        )

    def extend_joined(
        self,
        additional_points: int,
        curves: Mapping[str, CurveSpec],
    ) -> None:
        if self.policy != "joined":
            raise ScheduleError("extend_joined requires a joined plan")
        for track_id in self.order:
            if track_id not in curves:
                raise KeyError("Missing continuation curve for {}".format(track_id))
            self.tracks[track_id].add_segment(
                additional_points,
                curves[track_id],
                segment_id="{}-extension-{}".format(
                    track_id, len(self.tracks[track_id].segments) + 1
                ),
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "plan_id": self.plan_id,
            "policy": self.policy,
            "order": list(self.order),
            "tracks": {
                track_id: track.to_dict()
                for track_id, track in self.tracks.items()
            },
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ResumablePlan":
        return cls(
            plan_id=str(data["plan_id"]),
            policy=str(data.get("policy", "round_robin")),
            order=list(data.get("order", [])),
            tracks={
                track_id: CurveTrack.from_dict(track_data)
                for track_id, track_data in data.get("tracks", {}).items()
            },
            schema_version=int(data.get("schema_version", SCHEMA_VERSION)),
        )


class CheckpointStore:
    """Atomic JSON state plus an append-only delivered-record log."""

    def __init__(self, directory: Union[Path, str]):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.state_path = self.directory / "plan-state.json"
        self.records_path = self.directory / "delivered.jsonl"
        self._records_handle = self.records_path.open("a", encoding="utf-8")

    def close(self) -> None:
        handle = getattr(self, "_records_handle", None)
        if handle is not None and not handle.closed:
            handle.close()

    def state_exists(self) -> bool:
        return self.state_path.exists()

    def load_state(self) -> Optional[Dict[str, Any]]:
        if not self.state_path.exists():
            return None
        with self.state_path.open("r", encoding="utf-8") as handle:
            return json.load(handle)

    def save_state(self, state: Mapping[str, Any]) -> None:
        self._atomic_json(self.state_path, dict(state))

    def append_record(self, record: Mapping[str, Any]) -> None:
        line = json.dumps(
            _jsonable(record), ensure_ascii=False, separators=(",", ":")
        )
        self._records_handle.write(line + "\n")
        self._records_handle.flush()

    def iter_records(self) -> Iterator[Dict[str, Any]]:
        if not self.records_path.exists():
            return
        with self.records_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    yield json.loads(line)

    def read_records(self) -> List[Dict[str, Any]]:
        return list(self.iter_records())

    def recent_records(self, limit: int) -> List[Dict[str, Any]]:
        if limit <= 0:
            return []
        recent = deque(maxlen=int(limit))
        for record in self.iter_records():
            recent.append(record)
        return list(recent)

    def get_record(self, sequence: int) -> Optional[Dict[str, Any]]:
        for record in self.iter_records():
            if int(record["sequence"]) == int(sequence):
                return record
        return None

    def query(
        self,
        track_id: Optional[str] = None,
        index: Optional[int] = None,
        sequence_range: Optional[Tuple[int, int]] = None,
    ) -> List[Dict[str, Any]]:
        results = []
        for record in self.iter_records():
            if track_id is not None and record.get("track_id") != track_id:
                continue
            if index is not None and int(record["index"]) != int(index):
                continue
            sequence = int(record["sequence"])
            if sequence_range is not None:
                lower, upper = sequence_range
                if not (int(lower) <= sequence < int(upper)):
                    continue
            results.append(record)
        return results

    @staticmethod
    def _atomic_json(path: Path, payload: Mapping[str, Any]) -> None:
        fd, temporary_name = tempfile.mkstemp(
            prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
        )
        temporary_path = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_path, path)
        except BaseException:
            temporary_path.unlink(missing_ok=True)
            raise


@dataclass
class RunReport:
    """Summary of one runner phase."""

    plan_id: str
    resumed: bool
    start_sequence: int
    processed: int = 0
    skipped_committed: int = 0
    records_written: int = 0
    next_sequence: int = 0
    total_sequences: int = 0
    completed: bool = False
    recomputed_history_positions: int = 0
    verified_history_positions: int = 0
    elapsed_seconds: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.__dict__)


class ResumableRunner:
    """Execute a plan incrementally and recover from persisted checkpoints."""

    def __init__(
        self,
        store: CheckpointStore,
        *,
        replay_limit: int = DEFAULT_HISTORY_REPLAY_LIMIT,
        curve_evaluator: Optional[Callable[[CurveTrack, int], float]] = None,
    ):
        self.store = store
        self.replay_limit = int(replay_limit)
        self.curve_evaluator = curve_evaluator

    def run(
        self,
        plan: Optional[ResumablePlan] = None,
        worker: Optional[Callable[[ScheduledTrial], Any]] = None,
        *,
        max_trials: Optional[int] = None,
        stop_after: Optional[Callable[[int, Mapping[str, Any]], bool]] = None,
        verify_replay: Optional[int] = None,
        checkpoint_every: int = 32,
    ) -> RunReport:
        started = time.perf_counter()
        state = self.store.load_state()

        if state is None:
            if plan is None:
                raise ValueError("A plan is required for the first run")
            plan.validate()
            state = self._initial_state(plan)
            self.store.save_state(state)
            resumed = False
            replay_count = 0
        else:
            checkpoint_plan = ResumablePlan.from_dict(state["plan"])
            if plan is not None and plan.to_dict() != checkpoint_plan.to_dict():
                raise CheckpointError("Provided plan does not match the checkpoint plan")
            plan = checkpoint_plan
            plan.validate()
            resumed = True
            limit = self.replay_limit if verify_replay is None else int(verify_replay)
            replay_count = self._verify_recent_history(plan, limit)

        schedule = plan.schedule_index()
        total = len(schedule)
        state["total_sequences"] = total
        committed = {
            int(record["sequence"]): record for record in self.store.iter_records()
        }
        next_sequence = int(state.get("next_sequence", 0))
        processed = 0
        skipped = 0
        written = 0

        try:
            for sequence in range(next_sequence, total):
                if max_trials is not None and processed >= int(max_trials):
                    break
                if stop_after is not None and bool(stop_after(sequence, state)):
                    break

                schedule_entry = schedule[sequence]
                if sequence in committed:
                    state["next_sequence"] = sequence + 1
                    skipped += 1
                    continue

                trial = self._build_trial(plan, schedule_entry)
                result = worker(trial) if worker is not None else None
                record = self._make_record(plan, trial, result)
                self.store.append_record(record)
                committed[sequence] = record

                state["next_sequence"] = sequence + 1
                self._update_progress(state, trial)
                processed += 1
                written += 1

                if checkpoint_every and processed % int(checkpoint_every) == 0:
                    self._save_state(state, "running")

            completed = int(state["next_sequence"]) >= total
            self._save_state(state, "completed" if completed else "running")
        except BaseException:
            self._save_state(state, "interrupted")
            raise

        return RunReport(
            plan_id=plan.plan_id,
            resumed=resumed,
            start_sequence=next_sequence,
            processed=processed,
            skipped_committed=skipped,
            records_written=written,
            next_sequence=int(state["next_sequence"]),
            total_sequences=total,
            completed=completed,
            recomputed_history_positions=replay_count,
            verified_history_positions=replay_count,
            elapsed_seconds=time.perf_counter() - started,
        )

    def _initial_state(self, plan: ResumablePlan) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "plan_id": plan.plan_id,
            "plan": plan.to_dict(),
            "policy": plan.policy,
            "next_sequence": 0,
            "total_sequences": plan.total_sequences,
            "status": "running",
            "track_progress": {
                track_id: {"committed": 0, "last_index": None}
                for track_id in plan.order
            },
            "created_at": _utc_now(),
            "updated_at": _utc_now(),
        }

    def _save_state(self, state: Dict[str, Any], status: str) -> None:
        state["status"] = status
        state["updated_at"] = _utc_now()
        self.store.save_state(state)

    def _evaluate_curve(self, track: CurveTrack, index: int) -> float:
        if self.curve_evaluator is not None:
            return float(self.curve_evaluator(track, index))
        return track.value_at(index)

    def _build_trial(
        self,
        plan: ResumablePlan,
        schedule_entry: Tuple[int, Optional[str], int],
    ) -> ScheduledTrial:
        sequence, track_id, index = schedule_entry
        if plan.policy == "joined":
            values = {
                current_id: self._evaluate_curve(plan.tracks[current_id], index)
                for current_id in plan.order
            }
            return ScheduledTrial(sequence, index, None, values)

        if track_id is None:
            raise CheckpointError("Round-robin schedule entry lacks track id")
        value = self._evaluate_curve(plan.tracks[track_id], index)
        return ScheduledTrial(sequence, index, track_id, {track_id: value})

    def _make_record(
        self,
        plan: ResumablePlan,
        trial: ScheduledTrial,
        result: Any,
    ) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "record_id": "{}-{:08d}".format(plan.plan_id, trial.sequence),
            "plan_id": plan.plan_id,
            "sequence": trial.sequence,
            "policy": plan.policy,
            "track_id": trial.track_id,
            "index": trial.index,
            "values": dict(trial.values),
            "result": _jsonable(result),
            "committed_at": _utc_now(),
        }

    @staticmethod
    def _update_progress(state: Dict[str, Any], trial: ScheduledTrial) -> None:
        progress = state.setdefault("track_progress", {})
        if trial.track_id is not None:
            entry = progress.setdefault(
                trial.track_id, {"committed": 0, "last_index": None}
            )
            entry["committed"] = max(
                int(entry.get("committed", 0)), trial.index + 1
            )
            entry["last_index"] = trial.index
            return

        for track_id in trial.values:
            entry = progress.setdefault(
                track_id, {"committed": 0, "last_index": None}
            )
            entry["committed"] = trial.index + 1
            entry["last_index"] = trial.index

    def _verify_recent_history(
        self, plan: ResumablePlan, limit: int
    ) -> int:
        if limit <= 0:
            return 0
        records = self.store.recent_records(limit)
        schedule = plan.schedule_index()
        for record in records:
            sequence = int(record["sequence"])
            if sequence >= len(schedule):
                raise CheckpointError(
                    "Record sequence {} is outside the confirmed schedule".format(
                        sequence
                    )
                )
            expected = plan.values_for_record(record)
            stored = record.get("values", {})
            if set(expected) != set(stored):
                raise CheckpointError(
                    "Checkpoint {} has mismatched curve identities".format(sequence)
                )
            for track_id, expected_value in expected.items():
                stored_value = float(stored[track_id])
                if not math.isclose(
                    stored_value, expected_value, rel_tol=1e-12, abs_tol=1e-12
                ):
                    raise CheckpointError(
                        "Checkpoint {} track {} does not continue its curve".format(
                            sequence, track_id
                        )
                    )
        return len(records)


def build_option_trajectory_plan(
    total_points: int = 15000,
    plan_id: str = "pyswarms-option-trajectory",
) -> ResumablePlan:
    """Build the confirmed w/c1/c2 trajectory used by the tuning probe."""
    plan = ResumablePlan(plan_id=plan_id, policy="joined")
    plan.add_curve("w", "w", "exp_decay", 0.8, total_points)
    plan.add_curve("c1", "c1", "lin_variation", 1.3, total_points)
    plan.add_curve(
        "c2", "c2", "nonlin_mod", 0.8, total_points, kwargs={"n": 1.2}
    )
    return plan.validate()


__all__ = [
    "SCHEMA_VERSION",
    "DEFAULT_HISTORY_REPLAY_LIMIT",
    "ScheduleError",
    "CheckpointError",
    "CurveSpec",
    "CurveSegment",
    "CurveTrack",
    "ScheduledTrial",
    "ResumablePlan",
    "CheckpointStore",
    "RunReport",
    "ResumableRunner",
    "build_option_trajectory_plan",
]
