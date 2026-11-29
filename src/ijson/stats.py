"""
Privacy-preserving statistics for completed parse events.
"""


class EventStats:
    """
    Count objects from ijson parse events when their matching end_map event
    is received. Association keys are retained only for in-memory duplicate
    detection and are never included in the generated report.
    """

    def __init__(
        self,
        prefix,
        purpose_field,
        key_field=None,
        minimum_group_size=1,
        redacted_group="redacted",
    ):
        if minimum_group_size < 1:
            raise ValueError("minimum_group_size must be positive")
        self.prefix = prefix
        self.purpose_field = purpose_field
        self.key_field = key_field
        self.minimum_group_size = minimum_group_size
        self.redacted_group = redacted_group
        self.reset()

    def reset(self):
        self.completed_objects = 0
        self.duplicate_objects = 0
        self._unique_members = 0
        self._groups = {}
        self._active_object = None

    def send(self, event):
        self.event(*event)

    def event(self, path, event_name, value=None):
        if self._active_object is None:
            if path == self.prefix and event_name == "start_map":
                self._active_object = {
                    "depth": 1,
                    "purpose": None,
                    "purpose_seen": False,
                    "key": None,
                    "key_seen": False,
                    "pending_field": None,
                }
            return

        active_object = self._active_object
        if event_name in ("start_map", "start_array"):
            active_object["depth"] += 1
            return
        if event_name in ("end_map", "end_array"):
            active_object["depth"] -= 1
            if active_object["depth"] or event_name != "end_map":
                return
            self._record_completed_object(active_object)
            self._active_object = None
            return

        if active_object["depth"] != 1:
            return
        if event_name == "map_key":
            active_object["pending_field"] = value
            if value == self.purpose_field:
                active_object["purpose_seen"] = True
            elif self.key_field is not None and value == self.key_field:
                active_object["key_seen"] = True
            return

        pending_field = active_object["pending_field"]
        if pending_field == self.purpose_field:
            active_object["purpose"] = value
        elif self.key_field is not None and pending_field == self.key_field:
            active_object["key"] = value
        active_object["pending_field"] = None

    def _record_completed_object(self, active_object):
        if not active_object["purpose_seen"]:
            raise ValueError("completed object is missing purpose field")
        purpose = active_object["purpose"]
        if not isinstance(purpose, str):
            raise ValueError("purpose field must contain a string")
        if self.key_field is not None and not active_object["key_seen"]:
            raise ValueError("completed object is missing association key")

        group = self._groups.setdefault(
            purpose,
            {
                "completed_objects": 0,
                "duplicate_objects": 0,
                "unique_members": 0,
                "association_keys": set() if self.key_field is not None else None,
            },
        )
        group["completed_objects"] += 1
        self.completed_objects += 1
        if self.key_field is None:
            group["unique_members"] += 1
            self._unique_members += 1
            return

        association_key = active_object["key"]
        if association_key is None:
            raise ValueError("association key must not be null")
        if association_key in group["association_keys"]:
            group["duplicate_objects"] += 1
            self.duplicate_objects += 1
        else:
            group["association_keys"].add(association_key)
            self._unique_members += 1

    @property
    def internal_groups(self):
        return {
            purpose: {
                "completed_objects": group["completed_objects"],
                "unique_members": self._group_unique_members(group),
                "duplicate_objects": group["duplicate_objects"],
            }
            for purpose, group in self._groups.items()
        }

    def report(self):
        groups = []
        redacted = {
            "purpose": self.redacted_group,
            "completed_objects": 0,
            "unique_members": 0,
            "duplicate_objects": 0,
        }

        for purpose in sorted(self._groups):
            group = self._groups[purpose]
            entry = {
                "purpose": purpose,
                "completed_objects": group["completed_objects"],
                "unique_members": self._group_unique_members(group),
                "duplicate_objects": group["duplicate_objects"],
            }
            if group["completed_objects"] >= self.minimum_group_size:
                groups.append(entry)
            else:
                for field in (
                    "completed_objects",
                    "unique_members",
                    "duplicate_objects",
                ):
                    redacted[field] += entry[field]

        return {
            "total_completed_objects": self.completed_objects,
            "total_unique_members": self._unique_members,
            "total_duplicate_objects": self.duplicate_objects,
            "minimum_group_size": self.minimum_group_size,
            "groups": groups,
            "redacted": redacted,
        }

    @staticmethod
    def _group_unique_members(group):
        if group["association_keys"] is None:
            return group["unique_members"]
        return len(group["association_keys"])


def count_completed_objects(
    events,
    prefix,
    purpose_field,
    key_field=None,
    minimum_group_size=1,
    redacted_group="redacted",
):
    stats = EventStats(
        prefix,
        purpose_field,
        key_field=key_field,
        minimum_group_size=minimum_group_size,
        redacted_group=redacted_group,
    )
    for event in events:
        stats.send(event)
    return stats
