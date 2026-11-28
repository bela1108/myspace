# Copyright © 2024 The vt-py authors. All Rights Reserved.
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

"""Local, offline snapshot history for VirusTotal objects.

This module records the successive states of a single ``vt.Object`` without
performing any network request. Every snapshot keeps a reference to the object
observed at recording time together with the dictionary produced by
:meth:`vt.Object.to_dict`, so the exact state that was visible at that moment
can be replayed later through :meth:`vt.Object.from_dict`.

Two kinds of updates are distinguished:

* :data:`SnapshotHistory.SUPPLEMENTED`: an engine delivered its analysis after
  the initial snapshot was recorded. The file itself was not submitted again.
* :data:`SnapshotHistory.RESUBMITTED`: the file was submitted again, detected
  through a new last submission date or an increased submission count.
"""

import copy
import datetime
import json
import typing

from .object import Object


def _to_timestamp(value: typing.Any) -> int:
  """Normalizes a datetime or timestamp to an integer UNIX timestamp."""
  if isinstance(value, datetime.datetime):
    if value.tzinfo is None:
      raise ValueError("naive datetimes are not supported, use a tz-aware one")
    return int(value.timestamp())
  if isinstance(value, bool) or not isinstance(value, (int, float)):
    raise ValueError(
        f"expecting timestamp or datetime, got: {type(value).__name__}")
  return int(value)


def _attributes(obj: Object) -> typing.Dict:
  return obj.to_dict().get("attributes", {}) or {}


class Snapshot:
  """An immutable point-in-time view of a :class:`vt.Object`.

  The original object passed to the history is kept alive through
  :attr:`object`, while :meth:`to_dict` returns the serialized state that can
  be replayed offline with :meth:`replay`.
  """

  def __init__(
      self,
      recorded_at: typing.Union[int, float, datetime.datetime],
      kind: str,
      obj: Object,
  ):
    self._recorded_at = _to_timestamp(recorded_at)
    self._kind = kind
    self._object = obj
    # Freeze the visible state at recording time. Object.to_dict() returns
    # plain dicts; the deep copy also isolates the frozen state from the
    # in-place wrapping performed by Object when the snapshot is replayed.
    self._data = copy.deepcopy(obj.to_dict())

  @property
  def recorded_at(self) -> int:
    return self._recorded_at

  @property
  def recorded_datetime(self) -> datetime.datetime:
    return datetime.datetime.fromtimestamp(
        self._recorded_at, datetime.timezone.utc)

  @property
  def kind(self) -> str:
    return self._kind

  @property
  def object(self) -> Object:
    """Returns the original object reference given when recording."""
    return self._object

  def to_dict(self) -> typing.Dict:
    return {
        "recorded_at": self._recorded_at,
        "kind": self._kind,
        "data": self._data,
    }

  @classmethod
  def from_dict(cls, snapshot_dict: typing.Dict) -> "Snapshot":
    try:
      obj = Object.from_dict(snapshot_dict["data"])
      return cls(snapshot_dict["recorded_at"], snapshot_dict["kind"], obj)
    except KeyError as err:
      raise ValueError(f"snapshot field not found: {err.args[0]}") from err

  def replay(self) -> Object:
    """Deserializes again the state captured by this snapshot."""
    return Object.from_dict(copy.deepcopy(self._data))

  def __repr__(self) -> str:
    return (
        f"<vt.snapshot.Snapshot {self._kind} "
        f"{self._data.get('type')} {self._data.get('id')} "
        f"at {self._recorded_at}>"
    )


class SnapshotHistory:
  """Append-only, offline history of the snapshots taken for one object."""

  INITIAL = "initial"
  SUPPLEMENTED = "supplemented"
  RESUBMITTED = "resubmitted"

  _UPDATE_KINDS = (SUPPLEMENTED, RESUBMITTED)

  def __init__(self):
    self._snapshots = []

  @property
  def snapshots(self) -> typing.List[Snapshot]:
    return list(self._snapshots)

  def __len__(self) -> int:
    return len(self._snapshots)

  def __iter__(self):
    return iter(self._snapshots)

  def __getitem__(self, index: int) -> Snapshot:
    return self._snapshots[index]

  def record(
      self,
      obj: Object,
      recorded_at: typing.Optional[
          typing.Union[int, float, datetime.datetime]] = None,
      kind: typing.Optional[str] = None,
  ) -> Snapshot:
    """Records the current state of ``obj``.

    The first record is always an :data:`INITIAL` snapshot. Later records are
    classified with :meth:`classify` unless an explicit ``kind`` of
    :data:`SUPPLEMENTED` or :data:`RESUBMITTED` is given.
    """
    if not isinstance(obj, Object):
      raise ValueError(
          f"expecting vt.Object, got: {type(obj).__name__}")

    timestamp = _to_timestamp(
        datetime.datetime.now(datetime.timezone.utc)
        if recorded_at is None
        else recorded_at)

    if not self._snapshots:
      if kind is not None and kind != self.INITIAL:
        raise ValueError(
            f"the first snapshot must be {self.INITIAL!r}, got {kind!r}")
      kind = self.INITIAL
    else:
      if timestamp < self._snapshots[-1].recorded_at:
        raise ValueError("snapshots must be recorded in chronological order")
      if kind is None:
        kind = self.classify(self._snapshots[-1].object, obj)
      elif kind not in self._UPDATE_KINDS:
        raise ValueError(
            "update snapshot kind must be "
            f"{self.SUPPLEMENTED!r} or {self.RESUBMITTED!r}")

    snapshot = Snapshot(timestamp, kind, obj)
    self._snapshots.append(snapshot)
    return snapshot

  @classmethod
  def classify(cls, previous: Object, current: Object) -> str:
    """Distinguishes a re-submission from a supplemented analysis.

    A new ``last_submission_date`` or a larger ``times_submitted`` value means
    the file was submitted again. Any other change, such as an additional
    engine verdict arriving later, is a supplemented analysis.
    """
    previous_attrs = _attributes(previous)
    current_attrs = _attributes(current)

    previous_submitted = previous_attrs.get("times_submitted")
    current_submitted = current_attrs.get("times_submitted")
    if (
        current_submitted is not None
        and current_submitted != previous_submitted
    ):
      return cls.RESUBMITTED

    previous_last = previous_attrs.get("last_submission_date")
    current_last = current_attrs.get("last_submission_date")
    if current_last is not None and current_last != previous_last:
      return cls.RESUBMITTED

    return cls.SUPPLEMENTED

  def state_at(
      self, point_in_time: typing.Union[int, float, datetime.datetime]
  ) -> Object:
    """Replays the newest snapshot not newer than ``point_in_time``."""
    timestamp = _to_timestamp(point_in_time)
    visible = None
    for snapshot in self._snapshots:
      if snapshot.recorded_at <= timestamp:
        visible = snapshot
      else:
        break
    if visible is None:
      raise KeyError("no snapshot exists at the requested point in time")
    return visible.replay()

  def replay(self, index: int = -1) -> Object:
    """Replays the snapshot at ``index`` (the latest one by default)."""
    return self._snapshots[index].replay()

  def compare(self, earlier: int, later: int) -> typing.Dict[str, dict]:
    """Compares two replayed snapshots by their top-level attributes."""
    earlier_attrs = _attributes(self._snapshots[earlier].replay())
    later_attrs = _attributes(self._snapshots[later].replay())
    return self.diff(earlier_attrs, later_attrs)

  @staticmethod
  def diff(
      previous: typing.Dict, current: typing.Dict
  ) -> typing.Dict[str, dict]:
    """Returns added, removed and changed top-level dictionary keys."""
    previous_keys = set(previous)
    current_keys = set(current)
    changed = {
        key: {"before": previous[key], "after": current[key]}
        for key in previous_keys & current_keys
        if previous[key] != current[key]
    }
    return {
        "added": {key: current[key] for key in current_keys - previous_keys},
        "removed": {
            key: previous[key] for key in previous_keys - current_keys},
        "changed": changed,
    }

  def to_list(self) -> typing.List[typing.Dict]:
    return [snapshot.to_dict() for snapshot in self._snapshots]

  @classmethod
  def from_list(cls, snapshots: typing.List[typing.Dict]) -> "SnapshotHistory":
    history = cls()
    for snapshot_dict in snapshots:
      snapshot = Snapshot.from_dict(snapshot_dict)
      history.record(
          snapshot.replay(),
          recorded_at=snapshot.recorded_at,
          kind=snapshot.kind,
      )
    return history

  def save(self, path: typing.Union[str, typing.IO]) -> None:
    """Writes the history to a local JSON file without network access."""
    payload = json.dumps(self.to_list(), indent=2, sort_keys=True)
    if hasattr(path, "write"):
      path.write(payload)
    else:
      with open(path, "w", encoding="utf-8") as file_obj:
        file_obj.write(payload)

  @classmethod
  def load(cls, path: typing.Union[str, typing.IO]) -> "SnapshotHistory":
    """Loads a history previously written with :meth:`save`."""
    if hasattr(path, "read"):
      snapshots = json.loads(path.read())
    else:
      with open(path, "r", encoding="utf-8") as file_obj:
        snapshots = json.load(file_obj)
    return cls.from_list(snapshots)
