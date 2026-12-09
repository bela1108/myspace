# -*- coding: utf-8 -*-

import json
import math

import numpy as np
import pytest

from pyswarms.backend.handlers import OptionsHandler
from pyswarms.backend.schedule import (
    CheckpointStore,
    CheckpointError,
    CurveSpec,
    ResumablePlan,
    ResumableRunner,
    build_option_trajectory_plan,
)


def _reference_option_trajectory(total):
    handler = OptionsHandler(
        {"w": "exp_decay", "c1": "lin_variation", "c2": "nonlin_mod"}
    )
    start = {"w": 0.8, "c1": 1.3, "c2": 0.8}
    return np.array(
        [
            list(handler(start, iternow=float(index), itermax=total).values())
            for index in range(total)
        ],
        dtype=float,
    )


def test_option_trajectory_15000_recovers_absolute_coordinates(tmp_path):
    total = 15000
    cut = total // 2
    store = CheckpointStore(tmp_path / "option-checkpoint")
    plan = build_option_trajectory_plan(total)

    first = ResumableRunner(store).run(
        plan, max_trials=cut, checkpoint_every=256
    )
    assert first.processed == cut
    assert not first.completed
    assert store.state_exists()

    resumed = ResumableRunner(store).run(checkpoint_every=256)
    assert resumed.completed
    assert resumed.resumed
    assert resumed.next_sequence == total
    assert resumed.recomputed_history_positions == 32

    records = store.read_records()
    assert len(records) == total
    got = np.array(
        [
            [record["values"]["w"], record["values"]["c1"], record["values"]["c2"]]
            for record in records
        ],
        dtype=float,
    )
    reference = _reference_option_trajectory(total)
    np.testing.assert_allclose(got, reference, rtol=0.0, atol=0.0)

    assert got[cut, 0] == pytest.approx(0.24976977380033644, abs=1e-12)
    buggy_mid = OptionsHandler({"w": "exp_decay"})(
        {"w": 0.8}, iternow=0.0, itermax=float(cut)
    )["w"]
    assert buggy_mid == pytest.approx(0.5436563656918091, abs=1e-12)
    assert abs(got[cut, 0] - buggy_mid) > 0.29

    stored_mid = store.get_record(cut)
    assert stored_mid["values"]["w"] == got[cut, 0]
    assert [record["sequence"] for record in records] == list(range(total))


def test_three_curves_interleaved_across_multiple_recoveries(tmp_path):
    points_per_curve = 5000
    curves = [
        CurveSpec("linear", "lin_variation", 0.90, end=0.40),
        CurveSpec("nonlinear", "nonlin_mod", 1.30, end=1.04, kwargs={"n": 1.2}),
        CurveSpec("exponential", "exp_decay", 0.80),
    ]
    plan = ResumablePlan("three-interleaved-curves", policy="round_robin")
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
    assert schedule[:3] == [
        (0, "linear", 0),
        (1, "nonlinear", 0),
        (2, "exponential", 0),
    ]
    assert len(schedule) == 3 * points_per_curve

    store = CheckpointStore(tmp_path / "interleaved-checkpoint")
    first = ResumableRunner(store).run(plan, max_trials=4096, checkpoint_every=128)
    assert first.processed == 4096

    second = ResumableRunner(store).run(max_trials=3333, checkpoint_every=128)
    assert second.resumed
    assert second.processed == 3333
    assert second.recomputed_history_positions <= 32

    third = ResumableRunner(store).run(checkpoint_every=128)
    assert third.completed
    assert third.recomputed_history_positions <= 32

    records = store.read_records()
    assert len(records) == 15000
    assert [record["sequence"] for record in records] == list(range(15000))

    for curve in curves:
        track_records = [
            record for record in records if record["track_id"] == curve.parameter
        ]
        assert len(track_records) == points_per_curve
        values = {record["index"]: record["values"][curve.parameter]
                  for record in track_records}
        expected = [curve.evaluate(index, horizon=points_per_curve)
                    for index in range(points_per_curve)]
        for index, expected_value in enumerate(expected):
            assert math.isclose(
                values[index], expected_value, rel_tol=1e-12, abs_tol=1e-12
            )

    assert len(store.query(track_id="linear")) == points_per_curve
    assert len(store.query(track_id="nonlinear")) == points_per_curve
    assert len(store.query(track_id="exponential")) == points_per_curve


def test_budget_extension_preserves_history_and_saves_remaining_plan(tmp_path):
    total = 64
    cut = 32
    plan = ResumablePlan("extended-option-plan", policy="joined")
    plan.add_curve("w", "w", "lin_variation", 0.8, total, end=0.4)

    store = CheckpointStore(tmp_path / "extension-checkpoint")
    first = ResumableRunner(store).run(plan, max_trials=cut)
    assert first.next_sequence == cut

    state = store.load_state()
    resumed_plan = ResumablePlan.from_dict(state["plan"])
    continuation = CurveSpec("w", "lin_variation", 0.30, end=0.20)
    resumed_plan.extend_joined(16, {"w": continuation})
    state["plan"] = resumed_plan.to_dict()
    state["total_sequences"] = resumed_plan.total_sequences
    store.save_state(state)

    remaining_after_extension = store.load_state()["plan"][
        "tracks"
    ]["w"]["segments"][1]
    assert remaining_after_extension["length"] == 16

    second = ResumableRunner(store).run(max_trials=10)
    assert second.next_sequence == cut + 10

    third = ResumableRunner(store).run()
    assert third.completed
    assert third.next_sequence == 80

    records = store.read_records()
    values = [record["values"]["w"] for record in records]
    original = CurveSpec("w", "lin_variation", 0.8, end=0.4)
    expected_original = [
        original.evaluate(index, horizon=total) for index in range(total)
    ]
    expected_extension = [
        continuation.evaluate(index, horizon=16) for index in range(16)
    ]
    np.testing.assert_allclose(values[:total], expected_original, rtol=1e-12)
    np.testing.assert_allclose(values[total:], expected_extension, rtol=1e-12)

    assert store.get_record(sequence=10)["values"]["w"] == values[10]
    assert len(store.query(sequence_range=(0, total))) == total
    assert len(store.query(sequence_range=(total, 80))) == 16


def test_resume_rejects_tampered_curve_checkpoint(tmp_path):
    plan = build_option_trajectory_plan(16)
    store = CheckpointStore(tmp_path / "tampered")
    ResumableRunner(store).run(plan, max_trials=8)

    records_path = store.records_path
    lines = records_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[-1])
    record["values"]["w"] = 999.0
    lines[-1] = json.dumps(record)
    records_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(Exception):
        ResumableRunner(store).run()


def test_resume_rejects_a_different_confirmed_plan(tmp_path):
    plan = build_option_trajectory_plan(8, plan_id="same-plan")
    store = CheckpointStore(tmp_path / "plan-mismatch")
    ResumableRunner(store).run(plan, max_trials=4)

    other_plan = build_option_trajectory_plan(16, plan_id="different-plan")
    with pytest.raises(CheckpointError):
        ResumableRunner(store).run(other_plan)
