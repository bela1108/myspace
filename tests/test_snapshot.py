# Copyright 2024 The vt-py authors. All Rights Reserved.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for the offline snapshot history."""

import datetime
import io
import json

import pytest

from vt import Object
from vt import Snapshot
from vt import SnapshotHistory


FILE_ID = "a" * 64
T0 = 1_700_000_000
T1 = T0 + 3_600
T2 = T1 + 3_600


def file_object(last_analysis_results, times_submitted=1):
  return Object.from_dict({
      "type": "file",
      "id": FILE_ID,
      "attributes": {
          "meaningful_name": "invoice.exe",
          "times_submitted": times_submitted,
          "last_submission_date": T0,
          "last_analysis_date": T0,
          "last_analysis_results": last_analysis_results,
          "popular_threat_classification": {
              "suggested_threat_label": "trojan.banker",
          },
      },
  })


def verdict(obj, engine="LateEngine"):
  """Minimal case-file conclusion replayed from the visible state."""
  result = obj.get("last_analysis_results", {}).get(engine)
  return None if result is None else result.get("category")


def test_initial_snapshot_is_required_and_keeps_object_reference():
  obj = file_object({})
  history = SnapshotHistory()

  snapshot = history.record(obj, recorded_at=T0)

  assert snapshot.kind == SnapshotHistory.INITIAL
  assert snapshot.object is obj
  assert history[0].object is obj
  assert len(history) == 1

  with pytest.raises(ValueError, match="first snapshot must be"):
    SnapshotHistory().record(obj, recorded_at=T0, kind="resubmitted")


def test_late_engine_analysis_is_classified_as_supplemented():
  initial = file_object({"EarlyEngine": {"category": "undetected"}})
  supplemented = file_object({
      "EarlyEngine": {"category": "undetected"},
      "LateEngine": {"category": "malicious"},
  })

  history = SnapshotHistory()
  history.record(initial, recorded_at=T0)
  second = history.record(supplemented, recorded_at=T1)

  assert second.kind == SnapshotHistory.SUPPLEMENTED
  assert SnapshotHistory.classify(initial, supplemented) == (
      SnapshotHistory.SUPPLEMENTED)
  assert [snapshot.kind for snapshot in history] == [
      SnapshotHistory.INITIAL, SnapshotHistory.SUPPLEMENTED]


def test_new_submission_is_classified_as_resubmitted():
  initial = file_object(
      {"EarlyEngine": {"category": "undetected"}}, times_submitted=1)
  resubmitted = file_object(
      {"EarlyEngine": {"category": "malicious"}}, times_submitted=2)
  resubmitted.last_submission_date = T2

  history = SnapshotHistory()
  history.record(initial, recorded_at=T0)
  second = history.record(resubmitted, recorded_at=T2)

  assert second.kind == SnapshotHistory.RESUBMITTED
  assert SnapshotHistory.classify(initial, resubmitted) == (
      SnapshotHistory.RESUBMITTED)


def test_explicit_kind_is_respected_and_other_values_rejected():
  obj = file_object({})
  history = SnapshotHistory()
  history.record(obj, recorded_at=T0)

  snapshot = history.record(file_object({}), recorded_at=T1,
                            kind=SnapshotHistory.RESUBMITTED)
  assert snapshot.kind == SnapshotHistory.RESUBMITTED

  with pytest.raises(ValueError, match="update snapshot kind"):
    history.record(file_object({}), recorded_at=T2, kind="initial")


def test_state_at_replays_only_what_was_visible_then():
  initial = file_object({"EarlyEngine": {"category": "undetected"}})
  supplemented = file_object({
      "EarlyEngine": {"category": "undetected"},
      "LateEngine": {"category": "malicious"},
  })

  history = SnapshotHistory()
  history.record(initial, recorded_at=T0)
  history.record(supplemented, recorded_at=T2)

  # A reviewer looking at the file before the late engine arrived cannot see
  # its conclusion yet, even though the live object contains it now.
  old_state = history.state_at(T1)
  assert verdict(old_state) is None
  assert old_state.get("meaningful_name") == "invoice.exe"

  new_state = history.state_at(T2)
  assert verdict(new_state) == "malicious"

  with pytest.raises(KeyError, match="no snapshot exists"):
    history.state_at(T0 - 1)


def test_replay_compares_two_simulated_objects_from_original_date():
  first = file_object({"EarlyEngine": {"category": "undetected"}})
  second = file_object({
      "EarlyEngine": {"category": "malicious"},
      "LateEngine": {"category": "malicious"},
  })

  history = SnapshotHistory()
  history.record(first, recorded_at=T0)
  history.record(second, recorded_at=T1)

  replayed_first = history.replay(0)
  replayed_second = history.replay(1)

  # Replayed objects are fresh deserializations, not the live references.
  assert replayed_first is not first
  assert replayed_second is not second
  assert verdict(replayed_first) is None
  assert verdict(replayed_second) == "malicious"

  diff = history.compare(0, 1)
  assert diff["changed"]["last_analysis_results"] == {
      "before": {"EarlyEngine": {"category": "undetected"}},
      "after": {
          "EarlyEngine": {"category": "malicious"},
          "LateEngine": {"category": "malicious"},
      },
  }


def test_live_mutations_do_not_change_captured_snapshots():
  obj = file_object({"EarlyEngine": {"category": "undetected"}})
  history = SnapshotHistory()
  history.record(obj, recorded_at=T0)

  obj.last_analysis_results["LateEngine"] = {"category": "malicious"}

  replayed = history.replay()
  assert "LateEngine" not in replayed.get("last_analysis_results")
  assert history.snapshots[0].object is obj


def test_replay_does_not_pollute_frozen_snapshot_data():
  history = SnapshotHistory()
  history.record(
      file_object({"EarlyEngine": {"category": "undetected"}}),
      recorded_at=T0)

  # Replaying goes through Object.from_dict, whose WhistleBlowerDict wrapping
  # must not mutate the frozen snapshot, otherwise the history could no longer
  # be serialized to JSON.
  replayed = history.state_at(T0)
  assert replayed.last_analysis_date is not None

  buffer = io.StringIO()
  history.save(buffer)
  buffer.seek(0)
  restored = SnapshotHistory.load(buffer)
  assert restored.replay().get("last_analysis_results") == {
      "EarlyEngine": {"category": "undetected"}}


def test_snapshot_replay_preserves_date_attributes():
  obj = file_object({})
  history = SnapshotHistory()
  history.record(obj, recorded_at=T0)

  replayed = history.replay()
  assert replayed.last_analysis_date == datetime.datetime.fromtimestamp(
      T0, datetime.timezone.utc)
  assert history.snapshots[0].recorded_datetime == (
      datetime.datetime.fromtimestamp(T0, datetime.timezone.utc))


def test_chronological_order_is_enforced():
  history = SnapshotHistory()
  history.record(file_object({}), recorded_at=T1)

  with pytest.raises(ValueError, match="chronological order"):
    history.record(file_object({}), recorded_at=T0)


def test_record_rejects_non_object():
  with pytest.raises(ValueError, match="expecting vt.Object"):
    SnapshotHistory().record({"type": "file", "id": FILE_ID})


def test_snapshot_from_dict_validates_fields():
  with pytest.raises(ValueError, match="snapshot field not found"):
    Snapshot.from_dict({"recorded_at": T0, "kind": "initial"})


def test_history_round_trips_through_local_json(tmp_path):
  initial = file_object({"EarlyEngine": {"category": "undetected"}})
  supplemented = file_object({
      "EarlyEngine": {"category": "undetected"},
      "LateEngine": {"category": "malicious"},
  })

  history = SnapshotHistory()
  history.record(initial, recorded_at=T0)
  history.record(supplemented, recorded_at=T1)

  path = tmp_path / "history.json"
  history.save(str(path))

  # The persisted file is plain JSON and never needs network access.
  payload = json.loads(path.read_text(encoding="utf-8"))
  assert [item["kind"] for item in payload] == [
      "initial", "supplemented"]

  loaded = SnapshotHistory.load(str(path))
  assert len(loaded) == 2
  assert loaded[1].kind == SnapshotHistory.SUPPLEMENTED
  assert verdict(loaded.state_at(T0)) is None
  assert verdict(loaded.state_at(T1)) == "malicious"

  # File-like objects are supported as well.
  buffer = io.StringIO()
  history.save(buffer)
  buffer.seek(0)
  assert len(SnapshotHistory.load(buffer)) == 2
