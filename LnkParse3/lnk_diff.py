from dataclasses import dataclass
from datetime import datetime
from itertools import pairwise

from LnkParse3.lnk_file import LnkFile


@dataclass(frozen=True)
class LnkSnapshot:
    """Read-only LNK evidence snapshot and its collection metadata."""

    snapshot_id: object
    data: bytes
    source_time: datetime
    observed_range: tuple[datetime, datetime]


def diff_snapshots(snapshots):
    """Compare LNK string fields without modifying the supplied snapshots."""

    ordered_snapshots = _validated_snapshots(snapshots)
    field_names = ("description", "working_directory")
    states = [(_parse_snapshot(snapshot), snapshot) for snapshot in ordered_snapshots]
    changes = []

    for (previous_values, previous_snapshot), (current_values, current_snapshot) in pairwise(
        states
    ):
        for field_name in field_names:
            previous_value = previous_values[field_name]
            current_value = current_values[field_name]
            if previous_value == current_value:
                continue

            changes.append(
                {
                    "field": field_name,
                    "change_type": "string_change",
                    "previous_value": previous_value,
                    "current_value": current_value,
                    "previous_snapshot_id": previous_snapshot.snapshot_id,
                    "current_snapshot_id": current_snapshot.snapshot_id,
                    "source_times": {
                        "previous": previous_snapshot.source_time,
                        "current": current_snapshot.source_time,
                    },
                    "observed_ranges": {
                        "previous": previous_snapshot.observed_range,
                        "current": current_snapshot.observed_range,
                    },
                    "time_range": _change_range(previous_snapshot, current_snapshot),
                }
            )

    for index, change in enumerate(changes):
        change["order_determinable"] = not any(
            _ranges_overlap(change["time_range"], other["time_range"])
            for other_index, other in enumerate(changes)
            if other_index != index and other["field"] != change["field"]
        )

    return {
        "snapshot_ids": [snapshot.snapshot_id for snapshot in ordered_snapshots],
        "changes": changes,
        "order_determinable": all(change["order_determinable"] for change in changes),
    }


def _validated_snapshots(snapshots):
    if len(snapshots) < 2:
        raise ValueError("At least two snapshots are required")

    snapshot_ids = set()
    for snapshot in snapshots:
        if not isinstance(snapshot, LnkSnapshot):
            raise TypeError("Each snapshot must be an LnkSnapshot instance")
        if snapshot.snapshot_id in snapshot_ids:
            raise ValueError("Snapshot IDs must be unique")
        snapshot_ids.add(snapshot.snapshot_id)
        _validate_datetime("source_time", snapshot.source_time)
        if not isinstance(snapshot.observed_range, tuple) or len(snapshot.observed_range) != 2:
            raise TypeError("observed_range must be a two-item datetime tuple")
        _validate_datetime("observed_range start", snapshot.observed_range[0])
        _validate_datetime("observed_range end", snapshot.observed_range[1])
        if snapshot.observed_range[0] > snapshot.observed_range[1]:
            raise ValueError("observed_range start must not be later than its end")

    ordered_snapshots = sorted(snapshots, key=lambda snapshot: snapshot.source_time)
    previous_snapshot = None
    for snapshot in ordered_snapshots:
        if previous_snapshot and snapshot.source_time == previous_snapshot.source_time:
            raise ValueError("Snapshot source times must be unique")
        previous_snapshot = snapshot
    return ordered_snapshots


def _validate_datetime(name, value):
    if not isinstance(value, datetime):
        raise TypeError(f"{name} must be a datetime instance")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must include a timezone")


def _parse_snapshot(snapshot):
    lnk = LnkFile(indata=snapshot.data)
    data = lnk.get_json().get("data", {})
    return {
        "description": data.get("description"),
        "working_directory": data.get("working_directory"),
    }


def _change_range(previous_snapshot, current_snapshot):
    """Return the narrowest safe change window supported by adjacent records."""

    start = previous_snapshot.source_time
    end = current_snapshot.source_time
    if previous_snapshot.observed_range[1] <= current_snapshot.observed_range[0]:
        start = previous_snapshot.observed_range[1]
        end = current_snapshot.observed_range[0]
    return start, end


def _ranges_overlap(left, right):
    return left[0] <= right[1] and right[0] <= left[1]
