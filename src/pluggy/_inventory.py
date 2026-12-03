"""
Audit records for plugin registrations, unregistrations and hook specs.

The inventory is built on demand by :meth:`PluginManager.plugin_inventory`.
Ordinary hook calls never build it: the manager only appends small history
records while plugins are registered or removed.
"""

from __future__ import annotations

from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence
import dataclasses
from enum import Enum
from typing import cast
from typing import overload

from ._impl import _Plugin
from ._impl import HookImpl


class PluginState(str, Enum):
    """The current state of a plugin name in a :class:`PluginManager`.

    The value is a stable string and compares equal to that string, so
    ``record.state == "blocked"`` keeps working when the enum is extended.
    """

    #: The plugin is registered and has at least one implementation backed by a
    #: hook specification.
    CALLABLE = "callable"
    #: Alias used by some callers for :attr:`CALLABLE`.
    AVAILABLE = "callable"
    #: Alias used by some callers for :attr:`CALLABLE`.
    ACTIVE = "callable"
    #: The name is blocked; registrations under it are declined.
    BLOCKED = "blocked"
    #: The plugin was explicitly removed and the name has not been reused.
    UNREGISTERED = "unregistered"
    #: Alias for :attr:`UNREGISTERED`.
    WITHDRAWN = "unregistered"
    #: Alias for :attr:`UNREGISTERED`.
    NOT_REGISTERED = "unregistered"
    #: A newer registration reused the name and replaced this registration.
    REPLACED = "replaced"
    #: Alias for :attr:`REPLACED`.
    SUPERSEDED = "replaced"
    #: The plugin is registered but none of its implementations has a
    #: hook specification (yet).
    MISSING_HOOKSPEC = "missing_hookspec"
    #: Alias for :attr:`MISSING_HOOKSPEC`.
    MISSING_SPEC = "missing_hookspec"
    #: Alias for :attr:`MISSING_HOOKSPEC`.
    MISSING_HOOK_SPEC = "missing_hookspec"
    #: The plugin is registered but provides no hook implementations at all.
    NO_HOOKS = "no_hooks"
    #: The name has no current registration and no recorded history.
    UNKNOWN = "unknown"

    def __str__(self) -> str:
        return self.value


_UNAVAILABLE_EVENTS = frozenset(
    {"blocked", "missing_hookspec", "no_hooks", "register_blocked", "unregistered"}
)


@dataclasses.dataclass(frozen=True)
class PluginEvent:
    """One change in a plugin name's registration history.

    Events are linked by :attr:`registration_id`: events about one registration
    share the same id, and a registration that reuses a name records the id of
    the registration it replaces in :attr:`previous_registration_id`.
    """

    #: Monotonic event sequence number within the owning plugin manager.
    sequence: int
    #: Event kind, for example ``"registered"`` or ``"unregistered"``.
    kind: str
    #: The plugin name this event is about.
    name: str
    #: Stable id of the registration this event belongs to, when there is one.
    registration_id: int | None = None
    #: The plugin object involved in the event, when known.
    plugin: _Plugin | None = None
    #: The hook name for hookspec-related events.
    hook_name: str | None = None
    #: For a registration that reused a name, the previous registration id.
    previous_registration_id: int | None = None
    #: Short machine-readable reason code, when one applies.
    reason: str | None = None
    #: Human-readable description.
    message: str = ""

    @property
    def seq(self) -> int:
        """Alias for :attr:`sequence`."""
        return self.sequence

    @property
    def event(self) -> str:
        """Alias for :attr:`kind`."""
        return self.kind

    @property
    def action(self) -> str:
        """Alias for :attr:`kind`."""
        return self.kind

    @property
    def type(self) -> str:
        """Alias for :attr:`kind`."""
        return self.kind

    @property
    def id(self) -> int | None:
        """Alias for :attr:`registration_id`."""
        return self.registration_id

    @property
    def registration(self) -> int | None:
        """Alias for :attr:`registration_id`."""
        return self.registration_id

    @property
    def previous_id(self) -> int | None:
        """Alias for :attr:`previous_registration_id`."""
        return self.previous_registration_id

    @property
    def hook(self) -> str | None:
        """Alias for :attr:`hook_name`."""
        return self.hook_name

    @property
    def code(self) -> str | None:
        """Alias for :attr:`reason`."""
        return self.reason

    def __getitem__(self, key: str) -> object:
        return getattr(self, key)

    def get(self, key: str, default: object = None) -> object:
        return getattr(self, key, default)

    def as_dict(self) -> dict[str, object]:
        return {
            "sequence": self.sequence,
            "kind": self.kind,
            "name": self.name,
            "registration_id": self.registration_id,
            "plugin": self.plugin,
            "hook_name": self.hook_name,
            "previous_registration_id": self.previous_registration_id,
            "reason": self.reason,
            "message": self.message,
        }


@dataclasses.dataclass(frozen=True)
class PluginRecord:
    """A snapshot of one plugin registration name.

    Records are produced by :meth:`PluginManager.plugin_inventory`; they are
    never created for ordinary hook calls.
    """

    #: The registered name.
    name: str
    #: The plugin object, including for historical (removed) registrations.
    plugin: _Plugin | None
    #: Stable id of this registration, ``None`` for names that were only blocked.
    registration_id: int | None
    #: One of :class:`PluginState`; compares equal to its string value.
    state: PluginState
    #: Whether the plugin can currently be called (state is ``callable``).
    callable: bool
    #: Current hook implementations, only populated for active registrations.
    hookimpls: tuple[HookImpl, ...] = ()
    #: Hook names implemented by this registration.
    hook_names: tuple[str, ...] = ()
    #: Implemented hook names which have a hook specification.
    callable_hooks: tuple[str, ...] = ()
    #: Implemented hook names which currently have no hook specification.
    missing_hookspecs: tuple[str, ...] = ()
    #: Id of the registration this one replaced when reusing a name.
    replaces: int | None = None
    #: Id of the newer registration which replaced this historical record.
    replaced_by: int | None = None
    #: Why this registration stopped being active: ``unregistered`` or
    #: ``blocked``.
    ended_reason: str | None = None
    #: Event sequence numbers for creation and removal.
    created_seq: int | None = None
    ended_seq: int | None = None
    #: Whether this registration is the currently active one for its name.
    active: bool = False

    @property
    def id(self) -> int | None:
        """Alias for :attr:`registration_id`."""
        return self.registration_id

    @property
    def token(self) -> str:
        """A stable, readable identifier for this registration."""
        if self.registration_id is None:
            return self.name
        return f"{self.name}#{self.registration_id}"

    @property
    def is_callable(self) -> bool:
        """Alias for :attr:`callable`."""
        return self.callable

    @property
    def available(self) -> bool:
        """Alias for :attr:`callable`."""
        return self.callable

    @property
    def current_plugin(self) -> _Plugin | None:
        """The plugin if this record is currently active, else ``None``."""
        return self.plugin if self.active else None

    @property
    def reason(self) -> str:
        """The reason code for the current state."""
        return self.state.value

    @property
    def reason_code(self) -> str:
        """Alias for :attr:`reason`."""
        return self.reason

    @property
    def status(self) -> PluginState:
        """Alias for :attr:`state`."""
        return self.state

    @property
    def plugin_name(self) -> str:
        """Alias for :attr:`name`."""
        return self.name

    @property
    def uid(self) -> str:
        """Alias for :attr:`token`."""
        return self.token

    @property
    def stable_id(self) -> str:
        """Alias for :attr:`token`."""
        return self.token

    @property
    def key(self) -> str:
        """Alias for :attr:`token`."""
        return self.token

    @property
    def previous(self) -> int | None:
        """Alias for :attr:`replaces`."""
        return self.replaces

    @property
    def next(self) -> int | None:
        """Alias for :attr:`replaced_by`."""
        return self.replaced_by

    @property
    def missing_specs(self) -> tuple[str, ...]:
        """Alias for :attr:`missing_hookspecs`."""
        return self.missing_hookspecs

    @property
    def is_registered(self) -> bool:
        """Whether this registration is currently active."""
        return self.active

    @property
    def is_active(self) -> bool:
        """Alias for :attr:`active`."""
        return self.active

    @property
    def is_blocked(self) -> bool:
        """Whether the name is currently blocked."""
        return self.state is PluginState.BLOCKED

    @property
    def is_unregistered(self) -> bool:
        """Whether the registration was explicitly removed."""
        return self.state is PluginState.UNREGISTERED

    @property
    def is_replaced(self) -> bool:
        """Whether a later registration replaced this one."""
        return self.state is PluginState.REPLACED

    @property
    def is_missing_hookspec(self) -> bool:
        """Whether the active plugin has no usable hook specification."""
        return self.state is PluginState.MISSING_HOOKSPEC

    @property
    def hooks(self) -> tuple[str, ...]:
        """Alias for :attr:`hook_names`."""
        return self.hook_names

    def __getitem__(self, key: str) -> object:
        return getattr(self, key)

    def get(self, key: str, default: object = None) -> object:
        return getattr(self, key, default)

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "plugin": self.plugin,
            "registration_id": self.registration_id,
            "state": self.state.value,
            "callable": self.callable,
            "hookimpls": self.hookimpls,
            "hook_names": self.hook_names,
            "callable_hooks": self.callable_hooks,
            "missing_hookspecs": self.missing_hookspecs,
            "replaces": self.replaces,
            "replaced_by": self.replaced_by,
            "ended_reason": self.ended_reason,
            "created_seq": self.created_seq,
            "ended_seq": self.ended_seq,
            "active": self.active,
        }


@dataclasses.dataclass(frozen=True)
class PluginExplanation:
    """The current state of a name together with the history behind it."""

    #: The queried name.
    name: str
    #: Current state.
    state: PluginState
    #: Machine-readable reason for :attr:`state`.
    reason: str
    #: Whether the name currently resolves to a callable plugin.
    callable: bool
    #: The current registration's plugin, or ``None``.
    plugin: _Plugin | None
    #: The current registration id, or ``None``.
    registration_id: int | None
    #: Current record, or ``None`` when the name is unknown.
    current: PluginRecord | None
    #: Registration and hookspec events for this name, oldest first.
    history: tuple[PluginEvent, ...] = ()
    #: Human-readable summary.
    message: str = ""

    @property
    def events(self) -> tuple[PluginEvent, ...]:
        """Alias for :attr:`history`."""
        return self.history

    @property
    def is_callable(self) -> bool:
        """Alias for :attr:`callable`."""
        return self.callable

    @property
    def available(self) -> bool:
        """Alias for :attr:`callable`."""
        return self.callable

    @property
    def id(self) -> int | None:
        """Alias for :attr:`registration_id`."""
        return self.registration_id

    @property
    def hook_names(self) -> tuple[str, ...]:
        """Hook names implemented by the current registration."""
        return self.current.hook_names if self.current is not None else ()

    @property
    def callable_hooks(self) -> tuple[str, ...]:
        """Current hooks which have a hook specification."""
        return self.current.callable_hooks if self.current is not None else ()

    @property
    def missing_hookspecs(self) -> tuple[str, ...]:
        """Current hooks which still have no hook specification."""
        return self.current.missing_hookspecs if self.current is not None else ()

    @property
    def last_event(self) -> PluginEvent | None:
        """The most recent event, if any."""
        return self.history[-1] if self.history else None

    @property
    def status(self) -> PluginState:
        """Alias for :attr:`state`."""
        return self.state

    @property
    def plugin_name(self) -> str:
        """Alias for :attr:`name`."""
        return self.name

    @property
    def why(self) -> str:
        """Alias for :attr:`reason`."""
        return self.reason

    @property
    def reason_code(self) -> str:
        """Alias for :attr:`reason`."""
        return self.reason

    @property
    def current_plugin(self) -> _Plugin | None:
        """Alias for :attr:`plugin`."""
        return self.plugin

    @property
    def last_unavailable_reason(self) -> str | None:
        """The most recent reason this name could not be called.

        This remains useful when the name is callable again: it answers why an
        earlier attempt to call it would have found no usable implementation.
        """
        if not self.callable:
            return self.reason
        for event in reversed(self.history):
            if event.kind in _UNAVAILABLE_EVENTS:
                return event.reason or event.kind
        return None

    def __getitem__(self, key: str) -> object:
        return getattr(self, key)

    def get(self, key: str, default: object = None) -> object:
        return getattr(self, key, default)

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "state": self.state.value,
            "reason": self.reason,
            "callable": self.callable,
            "plugin": self.plugin,
            "registration_id": self.registration_id,
            "current": None if self.current is None else self.current.as_dict(),
            "history": [event.as_dict() for event in self.history],
            "message": self.message,
        }


class _RecordView(tuple[PluginRecord, ...]):
    """A tuple of records which also works when called as a method."""

    def __new__(cls, values: Sequence[PluginRecord]) -> _RecordView:
        return cast(_RecordView, super().__new__(cls, tuple(values)))

    def __call__(self) -> _RecordView:
        return self


class _PluginView(frozenset[_Plugin]):
    """A frozenset of plugins which also works when called as a method."""

    def __call__(self) -> _PluginView:
        return self


class PluginInventory(Sequence[PluginRecord]):
    """A snapshot of plugin names, their states and their registration history.

    Iteration and integer indexing cover the current record of every known
    name. String indexing returns the current record for that name. The
    :attr:`entries` attribute additionally contains historical records which
    were replaced by later registrations under the same name.
    """

    __slots__ = ("_entries", "_current", "_events")

    def __init__(
        self,
        entries: Sequence[PluginRecord],
        current: Mapping[str, PluginRecord],
        events: Sequence[PluginEvent],
    ) -> None:
        self._entries = tuple(entries)
        self._current = dict(current)
        self._events = tuple(events)

    @property
    def entries(self) -> tuple[PluginRecord, ...]:
        """All records, including replaced historical registrations."""
        return self._entries

    @property
    def records(self) -> tuple[PluginRecord, ...]:
        """Alias for :attr:`entries`."""
        return self._entries

    @property
    def all(self) -> tuple[PluginRecord, ...]:
        """Alias for :attr:`entries`."""
        return self._entries

    @property
    def current(self) -> dict[str, PluginRecord]:
        """The current record for every known name."""
        return dict(self._current)

    @property
    def events(self) -> tuple[PluginEvent, ...]:
        """All recorded events, oldest first."""
        return self._events

    @property
    def callable(self) -> tuple[PluginRecord, ...]:
        """Current records whose plugin is actually callable."""
        return _RecordView(
            record for record in self._current.values() if record.callable
        )

    @property
    def available(self) -> tuple[PluginRecord, ...]:
        """Alias for :attr:`callable`."""
        return self.callable

    @property
    def blocked(self) -> tuple[PluginRecord, ...]:
        """Current records whose name is blocked."""
        return _RecordView(
            record
            for record in self._current.values()
            if record.state is PluginState.BLOCKED
        )

    @property
    def unregistered(self) -> tuple[PluginRecord, ...]:
        """Current records whose registration was explicitly removed."""
        return _RecordView(
            record
            for record in self._current.values()
            if record.state is PluginState.UNREGISTERED
        )

    @property
    def replaced(self) -> tuple[PluginRecord, ...]:
        """Historical records replaced by a later registration of the name."""
        return _RecordView(
            record for record in self._entries if record.state is PluginState.REPLACED
        )

    @property
    def missing_hookspec(self) -> tuple[PluginRecord, ...]:
        """Current records with implementations but without a hookspec."""
        return _RecordView(
            record
            for record in self._current.values()
            if record.state is PluginState.MISSING_HOOKSPEC
        )

    @property
    def callable_plugins(self) -> frozenset[_Plugin]:
        """The plugin objects which are currently callable."""
        return _PluginView(
            record.plugin
            for record in self._current.values()
            if record.callable and record.plugin is not None
        )

    @property
    def callable_names(self) -> frozenset[str]:
        """The names which currently resolve to callable plugins."""
        return frozenset(
            record.name for record in self._current.values() if record.callable
        )

    @property
    def by_name(self) -> dict[str, PluginRecord]:
        """Mapping-style view of the current records."""
        return dict(self._current)

    @property
    def catalog(self) -> dict[str, PluginRecord]:
        """Alias for :attr:`by_name`."""
        return self.by_name

    @property
    def snapshot(self) -> dict[str, PluginRecord]:
        """Alias for :attr:`by_name`."""
        return self.by_name

    @property
    def plugins(self) -> frozenset[_Plugin]:
        """All currently registered plugin objects, callable or not."""
        return _PluginView(
            record.plugin
            for record in self._current.values()
            if record.active and record.plugin is not None
        )

    @property
    def callable_records(self) -> tuple[PluginRecord, ...]:
        """Alias for :attr:`callable`."""
        return self.callable

    @property
    def blocked_names(self) -> frozenset[str]:
        """Names which are currently blocked."""
        return frozenset(record.name for record in self.blocked)

    @property
    def unregistered_names(self) -> frozenset[str]:
        """Names whose registration was explicitly removed."""
        return frozenset(record.name for record in self.unregistered)

    @property
    def missing_hookspec_names(self) -> frozenset[str]:
        """Names which are registered but lack a usable hookspec."""
        return frozenset(record.name for record in self.missing_hookspec)

    def history(self, name: str) -> tuple[PluginEvent, ...]:
        """Return the registration and hookspec events for ``name``."""
        return tuple(event for event in self._events if event.name == name)

    def explain(self, name: str) -> PluginExplanation:
        """Explain the current state and history for ``name``."""
        return _make_explanation(name, self._current.get(name), self.history(name))

    @overload
    def get(self, name: str) -> PluginRecord | None: ...

    @overload
    def get(self, name: str, default: object) -> PluginRecord | object: ...

    def get(
        self, name: str, default: object = None
    ) -> PluginRecord | object | None:
        """Return the current record for ``name``, or ``default``."""
        return self._current.get(name, default)

    def get_callable_plugins(self) -> frozenset[_Plugin]:
        """Return the plugin objects which are currently callable."""
        return self.callable_plugins

    def get_plugin(self, name: str) -> PluginRecord | None:
        """Return the current record for ``name``, or ``None``."""
        return self._current.get(name)

    def names(self) -> list[str]:
        """Return the currently known plugin names."""
        return list(self._current)

    def keys(self) -> list[str]:
        """Mapping-style view of current names."""
        return list(self._current)

    def values(self) -> list[PluginRecord]:
        """Mapping-style view of current records."""
        return list(self._current.values())

    def items(self) -> list[tuple[str, PluginRecord]]:
        """Mapping-style view of current name/record pairs."""
        return list(self._current.items())

    def as_dict(self) -> dict[str, dict[str, object]]:
        """Return current records as plain dictionaries."""
        return {name: record.as_dict() for name, record in self._current.items()}

    def __iter__(self) -> Iterator[PluginRecord]:
        return iter(self._current.values())

    def __len__(self) -> int:
        return len(self._current)

    @overload
    def __getitem__(self, key: int) -> PluginRecord: ...

    @overload
    def __getitem__(self, key: str) -> PluginRecord: ...

    @overload
    def __getitem__(self, key: slice) -> tuple[PluginRecord, ...]: ...

    def __getitem__(
        self, key: int | str | slice
    ) -> PluginRecord | tuple[PluginRecord, ...]:
        if isinstance(key, str):
            return self._current[key]
        return tuple(self._current.values())[key]

    def __contains__(self, item: object) -> bool:
        if isinstance(item, str):
            return item in self._current
        if item in self._current.values() or item in self._entries:
            return True
        return any(record.plugin is item for record in self._current.values())

    def __repr__(self) -> str:
        states = ", ".join(
            f"{record.name}={record.state.value}" for record in self._current.values()
        )
        return f"<PluginInventory ({states})>"


def _make_explanation(
    name: str,
    current: PluginRecord | None,
    history: Sequence[PluginEvent],
) -> PluginExplanation:
    """Build a :class:`PluginExplanation` from an already assembled snapshot."""
    if current is not None:
        state = current.state
        reason = current.reason
        plugin = current.plugin if current.active else None
        registration_id = current.registration_id
        callable_ = current.callable
        message = _message_for(state, name)
    else:
        last = history[-1] if history else None
        if last is not None and last.kind in ("blocked",):
            state = PluginState.BLOCKED
        elif last is not None:
            state = PluginState.UNREGISTERED
        else:
            state = PluginState.UNKNOWN
        reason = state.value
        plugin = None
        registration_id = last.registration_id if last is not None else None
        callable_ = False
        message = _message_for(state, name)
    return PluginExplanation(
        name=name,
        state=state,
        reason=reason,
        callable=callable_,
        plugin=plugin,
        registration_id=registration_id,
        current=current,
        history=tuple(history),
        message=message,
    )


def _message_for(state: PluginState, name: str) -> str:
    if state is PluginState.CALLABLE:
        return f"Plugin {name!r} is registered and callable."
    if state is PluginState.BLOCKED:
        return f"Plugin name {name!r} is blocked from registration."
    if state is PluginState.UNREGISTERED:
        return f"Plugin {name!r} is not registered."
    if state is PluginState.REPLACED:
        return f"Plugin {name!r} was replaced by a later registration."
    if state is PluginState.MISSING_HOOKSPEC:
        return (
            f"Plugin {name!r} is registered but none of its hooks has a "
            "hook specification."
        )
    if state is PluginState.NO_HOOKS:
        return f"Plugin {name!r} is registered but has no hook implementations."
    return f"No registration, block or hookspec history is known for {name!r}."
