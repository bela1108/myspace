from __future__ import annotations

from enum import Enum
from typing import Any


class ValueOrigin(str, Enum):
    """Where a parsed event value came from."""

    TEMPLATE = "template"
    EVENT_FIELD = "event_field"
    EXPORTER = "exporter"

    @property
    def label(self) -> str:
        """Human readable label for reports."""
        return {
            ValueOrigin.TEMPLATE: "template-generated",
            ValueOrigin.EVENT_FIELD: "event-field",
            ValueOrigin.EXPORTER: "exporter-declared",
        }[self]


class KeyValueCollection(dict):
    """A dictionary subclass that handles setting duplicate keys by appending an index number to the duplicate key.

    Example:
        >>>  d = KeyValueCollection()
        >>>  d["foo"] = "bar"
        >>>  d["foo"] = "baz"  # Duplicate key
        >>>  d
        {'foo': 'bar', 'foo_1': 'baz'}
    """

    def __init__(self):
        super().__init__()
        self.idx = {}
        self.origin: ValueOrigin | str | None = None
        self.origins: dict[str, ValueOrigin | str] = {}
        self.metadata: dict[str, Any] = {}

    def __setitem__(self, key: str, value: Any) -> None:
        if key in self.idx:
            self.idx[key] += 1
            key = f"{key}_{self.idx[key]}"
        else:
            self.idx[key] = 0

        dict.__setitem__(self, key, value)

    def _actual_key(self, key: str) -> str:
        """Return the key that ``key`` was stored under, including duplicate suffixes."""
        index = self.idx.get(key, 0)
        return key if index == 0 else f"{key}_{index}"

    def add(self, key: str, value: Any, origin: ValueOrigin | str | None = None) -> str:
        """Set a value and remember which source produced it."""
        self[key] = value
        actual_key = self._actual_key(key)
        if origin is not None:
            self.origins[actual_key] = origin
        return actual_key

    def set_origin(self, key: str, origin: ValueOrigin | str) -> None:
        """Record the origin for an already stored key."""
        self.origins[key] = origin
