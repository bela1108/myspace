#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Acceptance audit for resumable multi-curve parameter schedules.

The script runs two independent scenarios:

1. The pyswarms w/c1/c2 trajectory with 15,000 absolute trial points, an
   interruption at the midpoint, a temporary 3,000-point budget extension,
   and several process-like reloads.
2. Three distinct curves interleaved into 15,000 scheduled positions with
   two recoveries.

Every persisted value is compared with an independently evaluated reference.
Recovery replays at most the last 32 committed positions for checkpoint
verification.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pyswarms.backend.handlers import OptionsHandler
from pyswarms.backend.schedule import (
    CheckpointStore,
    CurveSpec,
    ResumablePlan,
    ResumableRunner,
    build_option_trajectory_plan,
)


CURVE_KEYS = ("w", "c1", "c2")
INITIAL_OPTIONS = {"w": 0.8, "c1": 1.3, "c2": 0.8}
STRATEGIES = {"w": "exp_decay", "c1": "lin_variation", "c2": "nonlin_mod"}


def reference_option_trajectory(total: int) -> np.ndarray:
    handler = OptionsHandler(STRATEGIES)
    return np.array(
        [
            list(
                handler(
                    dict(INITIAL_OPTIONS),
                    iternow=float(index),
                    itermax=float(total),
                ).values()
            )
            for index in range(total)
        ],
        dtype=np.float64,
    )


def record_matrix(records: List[dict], keys: Tuple[str, ...]) -> np.ndarray:
    return np.array(
        [[record["values"][key] for key in keys] for record in records],
        dtype=np.float64,
    )


def verify_exact_trajectory(workdir: Path) -> Dict[str, object]:
    total = 15000
    cut = total // 2
    extension_length = 3000
    checkpoint_dir = workdir / "exact-option-trajectory"
    store = CheckpointStore(checkpoint_dir)
    plan = build_option_trajectory_plan(total, plan_id="acceptance-exact-options")

    started = time.perf_counter()
    first = ResumableRunner(store, replay_limit=32).run(
        plan, max_trials=cut, checkpoint_every=64
    )
    if first.processed != cut or first.completed:
        raise AssertionError("initial phase did not stop at the confirmed cut")

    state = store.load_state()
    extended_plan = ResumablePlan.from_dict(state["plan"])
    reference_mid = reference_option_trajectory(total)[cut]
    continuation_ends = {"w": 0.20, "c1": 1.00, "c2": 0.80}
    continuation_curves = {
        key: CurveSpec(
            key,
            "lin_variation",
            float(reference_mid[index]),
            end=continuation_ends[key],
        )
        for index, key in enumerate(CURVE_KEYS)
    }
    extended_plan.extend_joined(extension_length, continuation_curves)
    state["plan"] = extended_plan.to_dict()
    state["total_sequences"] = extended_plan.total_sequences
    store.save_state(state)

    resume_tail = ResumableRunner(store, replay_limit=32).run(
        max_trials=1000, checkpoint_every=64
    )
    if resume_tail.next_sequence != cut + 1000:
        raise AssertionError("partial resume cursor is incorrect")

    resume_rest = ResumableRunner(store, replay_limit=32).run(
        checkpoint_every=64
    )
    if not resume_rest.completed or resume_rest.next_sequence != total + extension_length:
        raise AssertionError("extended plan did not complete")

    reopen = ResumableRunner(store, replay_limit=32).run()
    if not reopen.completed or reopen.processed != 0:
        raise AssertionError("completed checkpoint should reopen without work")

    records = store.read_records()
    if len(records) != total + extension_length:
        raise AssertionError("delivered record count is incorrect")

    got_original = record_matrix(records[:total], CURVE_KEYS)
    reference_original = reference_option_trajectory(total)
    original_error = float(np.max(np.abs(got_original - reference_original)))
    if original_error > 0.0:
        raise AssertionError("original trajectory differs from independent reference")

    extension_expected = np.array(
        [
            [
                continuation_curves[key].evaluate(local_index, horizon=extension_length)
                for key in CURVE_KEYS
            ]
            for local_index in range(extension_length)
        ],
        dtype=np.float64,
    )
    got_extension = record_matrix(records[total:], CURVE_KEYS)
    extension_error = float(np.max(np.abs(got_extension - extension_expected)))
    if extension_error > 1e-12:
        raise AssertionError("extension trajectory differs from reference")

    buggy_mid = OptionsHandler({"w": "exp_decay"})(
        {"w": 0.8}, iternow=0.0, itermax=float(cut)
    )["w"]
    recovered_w_mid = float(got_original[cut, 0])
    if not math_isclose(recovered_w_mid, 0.24976977380033644, 1e-12):
        raise AssertionError("recovered midpoint does not match confirmed trajectory")
    if not math_isclose(float(buggy_mid), 0.5436563656918091, 1e-12):
        raise AssertionError("independent buggy recovery number changed")
    if abs(recovered_w_mid - float(buggy_mid)) <= 0.29:
        raise AssertionError("recovery still follows the reset local interval")

    old_record = store.get_record(sequence=10)
    if old_record is None or old_record["values"]["w"] != records[10]["values"]["w"]:
        raise AssertionError("delivered historical position is not queryable")

    replay_counts = [
        resume_tail.recomputed_history_positions,
        resume_rest.recomputed_history_positions,
        reopen.recomputed_history_positions,
    ]
    if max(replay_counts) > 32:
        raise AssertionError("recovery recomputed more than 32 history positions")

    return {
        "trial_points": total,
        "curve_count": len(CURVE_KEYS),
        "interruption_at": cut,
        "extension_points": extension_length,
        "delivered_records": len(records),
        "max_original_abs_error": original_error,
        "max_extension_abs_error": extension_error,
        "recovered_mid": dict(zip(CURVE_KEYS, got_original[cut].tolist())),
        "buggy_reset_mid_w": float(buggy_mid),
        "recomputed_history_by_recovery": replay_counts,
        "max_recomputed_history": max(replay_counts),
        "elapsed_seconds": time.perf_counter() - started,
        "checkpoint_dir": str(checkpoint_dir),
    }


def math_isclose(left: float, right: float, tolerance: float) -> bool:
    return abs(left - right) <= tolerance


def verify_interleaved_curves(workdir: Path) -> Dict[str, object]:
    points_per_curve = 5000
    curves = [
        CurveSpec("linear", "lin_variation", 0.90, end=0.40),
        CurveSpec("nonlinear", "nonlin_mod", 1.30, end=1.04, kwargs={"n": 1.2}),
        CurveSpec("exponential", "exp_decay", 0.80),
    ]
    plan = ResumablePlan(
        "three-interleaved-curves", policy="round_robin"
    )
    for curve in curves:
        plan.add_curve(
            curve.parameter,
            curve.parameter,
            curve.strategy,
            curve.start,
            points_per_curve,
            end=curve.end,
            kwargs=dict(curve.kwargs),
        )

    schedule = plan.schedule_index()
    if len(schedule) != 15000:
        raise AssertionError("interleaved schedule must contain 15,000 trials")
    if schedule[:3] != [
        (0, "linear", 0),
        (1, "nonlinear", 0),
        (2, "exponential", 0),
    ]:
        raise AssertionError("interleaving order is not stable")

    checkpoint_dir = workdir / "three-interleaved-curves"
    store = CheckpointStore(checkpoint_dir)
    started = time.perf_counter()

    first = ResumableRunner(store, replay_limit=32).run(
        plan, max_trials=4096, checkpoint_every=128
    )
    second = ResumableRunner(store, replay_limit=32).run(
        max_trials=3333, checkpoint_every=128
    )
    third = ResumableRunner(store, replay_limit=32).run(checkpoint_every=128)

    if not (first.processed == 4096 and second.processed == 3333 and third.completed):
        raise AssertionError("interleaved recovery phase counts are incorrect")

    records = store.read_records()
    if len(records) != 15000:
        raise AssertionError("interleaved record count is incorrect")
    if [record["sequence"] for record in records] != list(range(15000)):
        raise AssertionError("interleaved sequence identities are not contiguous")

    max_error = 0.0
    per_curve_counts: Dict[str, int] = {}
    for curve in curves:
        curve_records = [
            record for record in records if record["track_id"] == curve.parameter
        ]
        per_curve_counts[curve.parameter] = len(curve_records)
        if len(curve_records) != points_per_curve:
            raise AssertionError("curve {} lost positions".format(curve.parameter))
        values = {
            record["index"]: record["values"][curve.parameter]
            for record in curve_records
        }
        for index in range(points_per_curve):
            expected = curve.evaluate(index, horizon=points_per_curve)
            max_error = max(max_error, abs(values[index] - expected))
            if not math_isclose(values[index], expected, 1e-12):
                raise AssertionError(
                    "curve {} index {} mismatch".format(curve.parameter, index)
                )

    replay_counts = [
        second.recomputed_history_positions,
        third.recomputed_history_positions,
    ]
    if max(replay_counts) > 32:
        raise AssertionError("interleaved recovery recomputed too many positions")

    return {
        "total_trial_points": 15000,
        "curve_count": len(curves),
        "points_per_curve": points_per_curve,
        "phase_processed": [first.processed, second.processed, third.processed],
        "records_per_curve": per_curve_counts,
        "max_item_abs_error": max_error,
        "recomputed_history_by_recovery": replay_counts,
        "max_recomputed_history": max(replay_counts),
        "elapsed_seconds": time.perf_counter() - started,
        "checkpoint_dir": str(checkpoint_dir),
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify resumable recovery against independent references."
    )
    parser.add_argument(
        "--workdir",
        default=None,
        help="Directory for checkpoints and report; a temporary directory is used by default.",
    )
    args = parser.parse_args(argv)

    workdir = (
        Path(args.workdir)
        if args.workdir
        else Path(tempfile.mkdtemp(prefix="pyswarms-resume-acceptance-"))
    )
    workdir.mkdir(parents=True, exist_ok=True)

    report = {
        "ok": True,
        "workdir": str(workdir),
        "constraints": {
            "exact_trial_points": 15000,
            "interleaved_trial_points": 15000,
            "max_recomputed_history_per_recovery": 32,
        },
        "scenarios": {
            "exact_option_trajectory": verify_exact_trajectory(workdir),
            "three_interleaved_curves": verify_interleaved_curves(workdir),
        },
    }

    report_path = workdir / "verification-report.json"
    report_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print("REPORT_PATH={}".format(report_path), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
