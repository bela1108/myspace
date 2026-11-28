"""Tests for the offline event-sourced review merge."""

import copy
import json

import pytest

from vt import review_merge


@pytest.fixture(name="four_event_log")
def fixture_four_event_log():
  return [
      {
          "type": "source_observation",
          "event_id": "source-batch-1",
          "sequence": 1,
          "occurred_at": "2026-11-29T08:00:00Z",
          "observations": [
              {
                  "sample_id": "sample-a",
                  "observation_id": "a-obs-1",
                  "risk": "malicious",
                  "source": "vendor-x",
                  "evidence": {"report": "vendor-x-1", "score": 92},
              },
              {
                  "sample_id": "sample-b",
                  "observation_id": "b-obs-1",
                  "risk": "suspicious",
                  "source": "vendor-y",
                  "evidence": {"report": "vendor-y-1", "score": 61},
              },
          ],
      },
      {
          "type": "manual_review",
          "event_id": "review-a-1",
          "sequence": 2,
          "occurred_at": "2026-11-29T08:10:00Z",
          "sample_id": "sample-a",
          "review_id": "a-review-1",
          "decision": "approved",
          "reviewer": "alice",
          "evidence": {
              "case_file": "IR-42",
              "analyst_note": "matched known loader behavior",
          },
      },
      {
          "type": "source_correction",
          "event_id": "correction-a-1",
          "sequence": 3,
          "occurred_at": "2026-11-29T08:20:00Z",
          "sample_id": "sample-a",
          "correction_id": "a-corr-1",
          "withdraws": ["a-obs-1"],
          "reason": "vendor reassessed the file family",
          "replacement": {
              "observation_id": "a-obs-2",
              "risk": "malicious",
              "source": "vendor-x",
              "evidence": {"report": "vendor-x-2", "score": 84},
          },
      },
      {
          "type": "manual_review",
          "event_id": "review-b-1",
          "sequence": 4,
          "occurred_at": "2026-11-29T08:30:00Z",
          "sample_id": "sample-b",
          "review_id": "b-review-1",
          "decision": "rejected",
          "reviewer": "bob",
          "evidence": {
              "case_file": "IR-43",
              "analyst_note": "source score did not reproduce",
          },
      },
  ]


def _pending_entry(snapshot, sample_id):
  for entry in snapshot["pending"]:
    if entry["sample_id"] == sample_id:
      return entry
  return None


def test_current_queue_keeps_stale_review_evidence(four_event_log):
  snapshot = review_merge.merge_events(four_event_log)

  assert snapshot["event_count"] == 4
  assert [entry["sample_id"] for entry in snapshot["pending"]] == ["sample-a"]
  pending = _pending_entry(snapshot, "sample-a")
  assert pending["reasons"] == [
      "source_correction_invalidated_review",
      "unreviewed_source_observation",
  ]
  assert pending["active_observation_ids"] == ["a-obs-2"]
  assert pending["unreviewed_observation_ids"] == ["a-obs-2"]
  assert pending["stale_review_ids"] == ["a-review-1"]

  stale = pending["stale_reviews"][0]
  assert stale["review_id"] == "a-review-1"
  assert stale["decision"] == "approved"
  assert stale["evidence"] == {
      "case_file": "IR-42",
      "analyst_note": "matched known loader behavior",
  }
  assert stale["status"] == "needs_re_review"
  assert stale["re_review_required"] is True
  assert stale["invalidated_by_corrections"] == ["a-corr-1"]

  sample = next(
      item for item in snapshot["samples"] if item["sample_id"] == "sample-a"
  )
  observations = {
      item["observation_id"]: item for item in sample["observations"]
  }
  assert observations["a-obs-1"]["status"] == "withdrawn"
  assert observations["a-obs-1"]["withdrawn_by"] == "a-corr-1"
  assert observations["a-obs-2"]["status"] == "active"
  assert observations["a-obs-2"]["replaces"] == ["a-obs-1"]

  reviews = {item["review_id"]: item for item in snapshot["reviews"]}
  assert reviews["b-review-1"]["status"] == "current"
  assert reviews["b-review-1"]["evidence"]["case_file"] == "IR-43"
  corrections = {
      item["correction_id"]: item for item in snapshot["corrections"]
  }
  assert corrections["a-corr-1"]["withdraws"] == ["a-obs-1"]
  assert corrections["a-corr-1"]["reason"] == (
      "vendor reassessed the file family"
  )


def test_correction_withdraws_old_observation(four_event_log):
  corrected = review_merge.state_at(four_event_log, 3)
  sample = next(
      item for item in corrected["samples"] if item["sample_id"] == "sample-a"
  )
  observations = {
      item["observation_id"]: item for item in sample["observations"]
  }
  assert observations["a-obs-1"]["status"] == "withdrawn"
  assert observations["a-obs-1"]["withdrawal_reason"] == (
      "vendor reassessed the file family"
  )
  assert observations["a-obs-2"]["status"] == "active"

  review = next(
      item for item in corrected["reviews"] if item["review_id"] == "a-review-1"
  )
  assert review["status"] == "needs_re_review"
  assert review["invalidated_observation_ids"] == ["a-obs-1"]
  assert review["evidence"]["case_file"] == "IR-42"


def test_partial_manual_review_leaves_other_observation_pending():
  events = [
      {
          "type": "source_observation",
          "sequence": 1,
          "sample_id": "sample-c",
          "observations": [
              {"observation_id": "c-obs-1", "risk": "high"},
              {"observation_id": "c-obs-2", "risk": "medium"},
          ],
      },
      {
          "type": "manual_review",
          "sequence": 2,
          "sample_id": "sample-c",
          "review_id": "c-review-1",
          "decision": "approved",
          "evidence": {"case_file": "IR-44"},
          "observation_ids": ["c-obs-1"],
      },
  ]

  snapshot = review_merge.merge_events(events)
  pending = _pending_entry(snapshot, "sample-c")
  assert pending["reasons"] == ["unreviewed_source_observation"]
  assert pending["active_observation_ids"] == ["c-obs-1", "c-obs-2"]
  assert pending["unreviewed_observation_ids"] == ["c-obs-2"]
  assert snapshot["reviews"][0]["covered_observation_ids"] == ["c-obs-1"]


def test_replay_reconstructs_every_approval_boundary(four_event_log):
  replay = review_merge.replay_events(four_event_log)

  assert replay["frame_count"] == 4
  assert replay["final"] == review_merge.merge_events(four_event_log)

  frame_two = replay["frames"][1]
  assert [entry["sample_id"] for entry in frame_two["pending"]] == ["sample-b"]
  review_a = next(
      item for item in frame_two["reviews"] if item["review_id"] == "a-review-1"
  )
  assert review_a["status"] == "current"
  assert review_a["evidence"]["case_file"] == "IR-42"

  frame_three = replay["frames"][2]
  review_a = next(
      item
      for item in frame_three["reviews"]
      if item["review_id"] == "a-review-1"
  )
  assert review_a["status"] == "needs_re_review"
  assert _pending_entry(frame_three, "sample-a")["reasons"] == [
      "source_correction_invalidated_review",
      "unreviewed_source_observation",
  ]

  frame_four = replay["frames"][3]
  assert [item["review_id"] for item in frame_four["reviews"]] == [
      "a-review-1",
      "b-review-1",
  ]
  review_b = next(
      item
      for item in frame_four["reviews"]
      if item["review_id"] == "b-review-1"
  )
  assert review_b["decision"] == "rejected"
  assert review_b["evidence"]["case_file"] == "IR-43"
  stale = _pending_entry(frame_four, "sample-a")["stale_reviews"][0]
  assert stale["evidence"] == {
      "case_file": "IR-42",
      "analyst_note": "matched known loader behavior",
  }


def test_cli_exports_current_queue_and_replay(tmp_path, four_event_log):
  event_path = tmp_path / "events.json"
  pending_path = tmp_path / "pending.json"
  replay_path = tmp_path / "replay.json"
  event_path.write_text(json.dumps(four_event_log), encoding="utf-8")

  assert review_merge.main([
      str(event_path),
      "--pending-out",
      str(pending_path),
      "--replay-out",
      str(replay_path),
  ]) == 0

  pending = json.loads(pending_path.read_text(encoding="utf-8"))
  replay = json.loads(replay_path.read_text(encoding="utf-8"))
  assert pending == review_merge.merge_events(four_event_log)
  assert replay == review_merge.replay_events(four_event_log)


def test_re_review_can_supersede_invalidated_decision(four_event_log):
  events = copy.deepcopy(four_event_log)
  events.append({
      "type": "manual_review",
      "event_id": "review-a-2",
      "sequence": 5,
      "sample_id": "sample-a",
      "review_id": "a-review-2",
      "supersedes_review_id": "a-review-1",
      "decision": "approved",
      "reviewer": "carol",
      "evidence": {
          "case_file": "IR-42",
          "analyst_note": "rechecked against the corrected source report",
      },
  })

  snapshot = review_merge.merge_events(events)
  assert snapshot["pending"] == []
  reviews = {item["review_id"]: item for item in snapshot["reviews"]}
  assert reviews["a-review-1"]["status"] == "superseded"
  assert reviews["a-review-1"]["superseded_by"] == "a-review-2"
  assert reviews["a-review-1"]["evidence"]["case_file"] == "IR-42"
  assert reviews["a-review-2"]["status"] == "current"
  assert reviews["a-review-2"]["supersedes"] == ["a-review-1"]
