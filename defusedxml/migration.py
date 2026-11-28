# defusedxml
#
# Copyright (c) 2013-2020 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Read-only comparison helpers for a tree-to-events parser migration.

The legacy ``ElementTree.parse`` entry stays authoritative while a caller is
being migrated to ``ElementTree.iterparse``.  :func:`compare` parses one
in-memory snapshot of the document through both entries and returns the
observations side by side.  It never selects the event entry for the caller;
``ComparisonResult.selected`` is always ``"legacy"``.

Both entries receive the same :class:`ProtectionPolicy`.  The policy source is
reported next to each observation so a reviewer can see which policy produced
the normal output and the validation events.
"""

from __future__ import print_function, absolute_import

import argparse
import io
import json
import os
import sys

from . import ElementTree as _defused_etree
from .common import DefusedXmlException

_START = "start"
_END = "end"
_DEFAULT_EVENTS = (_START, _END)


class ProtectionPolicy(object):
    """Protection policy shared by the legacy and event entries.

    ``source`` is deliberately opaque.  A caller can use a module name, a
    review id, or any other stable label; the comparison only records it.

    ``deny`` is an optional test hook.  It is called as ``deny(event, tag)``
    for every ``start``/``end`` event observed by either entry.  Raise an
    exception from the hook to simulate a protection rejection without
    crafting a malicious document.
    """

    __slots__ = ("forbid_dtd", "forbid_entities", "forbid_external", "source", "_deny")

    def __init__(
        self,
        forbid_dtd=False,
        forbid_entities=True,
        forbid_external=True,
        source="caller",
        deny=None,
    ):
        self.forbid_dtd = bool(forbid_dtd)
        self.forbid_entities = bool(forbid_entities)
        self.forbid_external = bool(forbid_external)
        self.source = source
        self._deny = deny

    def check(self, event, tag=None):
        if self._deny is not None:
            result = self._deny(event, tag)
            if isinstance(result, BaseException):
                raise result
            if result is False:
                raise DefusedXmlException(
                    "protection policy rejected event {!r} for {!r}".format(event, tag)
                )

    @property
    def parser_kwargs(self):
        return {
            "forbid_dtd": self.forbid_dtd,
            "forbid_entities": self.forbid_entities,
            "forbid_external": self.forbid_external,
        }

    def __repr__(self):
        return (
            "ProtectionPolicy(forbid_dtd={!r}, forbid_entities={!r}, "
            "forbid_external={!r}, source={!r})"
        ).format(
            self.forbid_dtd,
            self.forbid_entities,
            self.forbid_external,
            self.source,
        )


class _RecordingTreeBuilder(_defused_etree._TreeBuilder):
    """Tree builder that records events and runs the shared policy checks."""

    def __init__(self, events, policy):
        super().__init__()
        self.events = events
        self.policy = policy

    def start(self, tag, attrs):
        self.events.append((_START, tag))
        self.policy.check(_START, tag)
        return super().start(tag, attrs)

    def end(self, tag):
        self.events.append((_END, tag))
        self.policy.check(_END, tag)
        return super().end(tag)


class EntryObservation(object):
    """Normal output and validation events from one parser entry."""

    __slots__ = ("entry", "policy_source", "output", "events", "error", "result")

    def __init__(self, entry, policy_source, output=None, events=(), error=None, result=None):
        self.entry = entry
        self.policy_source = policy_source
        self.output = output
        self.events = tuple(events)
        self.error = error
        self.result = result

    @property
    def ok(self):
        return self.error is None

    @property
    def error_type(self):
        return None if self.error is None else type(self.error).__name__

    @property
    def error_message(self):
        return None if self.error is None else str(self.error)

    @property
    def error_repr(self):
        return None if self.error is None else repr(self.error)

    def as_dict(self):
        return {
            "entry": self.entry,
            "policy_source": self.policy_source,
            "output": _decode_output(self.output),
            "events": [list(event) for event in self.events],
            "error_type": self.error_type,
            "error_message": self.error_message,
            "error_repr": self.error_repr,
        }

    def __repr__(self):
        return "EntryObservation(entry={!r}, policy_source={!r}, ok={!r}, events={!r})".format(
            self.entry, self.policy_source, self.ok, self.events
        )


class ComparisonResult(object):
    """Side-by-side result of the legacy tree and event parser entries."""

    __slots__ = ("legacy", "event", "selected", "events_requested")

    def __init__(self, legacy, event, selected="legacy", events_requested=_DEFAULT_EVENTS):
        self.legacy = legacy
        self.event = event
        self.selected = selected
        self.events_requested = tuple(events_requested)

    @property
    def policy_source(self):
        if self.legacy.policy_source == self.event.policy_source:
            return self.legacy.policy_source
        return {"legacy": self.legacy.policy_source, "event": self.event.policy_source}

    @property
    def output(self):
        """The normal output a caller should keep using: the legacy output."""
        return self.legacy.output

    @property
    def events(self):
        """The event-entry validation events, for review only."""
        return self.event.events

    @property
    def tree(self):
        return self.legacy.result

    @property
    def output_matches(self):
        return self.legacy.ok and self.event.ok and self.legacy.output == self.event.output

    @property
    def events_match(self):
        return self.legacy.events == self.event.events

    @property
    def rejection_matches(self):
        if self.legacy.ok or self.event.ok:
            return False
        return self.legacy.error_type == self.event.error_type and (
            self.legacy.error_message == self.event.error_message
        )

    @property
    def equivalent(self):
        """True when both success output/events or both rejection diagnostics agree."""
        if self.legacy.ok and self.event.ok:
            return self.output_matches and self.events_match
        return self.rejection_matches

    @property
    def comparable(self):
        """True when the before/after success paths can be compared directly."""
        return self.legacy.ok and self.event.ok

    @property
    def rejected(self):
        return not self.legacy.ok and not self.event.ok

    @property
    def ok(self):
        return self.equivalent

    def as_dict(self):
        return {
            "selected": self.selected,
            "policy_source": self.policy_source,
            "comparable": self.comparable,
            "equivalent": self.equivalent,
            "output_matches": self.output_matches,
            "events_match": self.events_match,
            "rejection_matches": self.rejection_matches,
            "events_requested": list(self.events_requested),
            "legacy": self.legacy.as_dict(),
            "event": self.event.as_dict(),
        }

    def to_json(self, **kwargs):
        return json.dumps(self.as_dict(), **kwargs)

    def __repr__(self):
        return "ComparisonResult(selected={!r}, equivalent={!r}, policy_source={!r})".format(
            self.selected, self.equivalent, self.policy_source
        )


def _decode_output(output):
    if output is None:
        return None
    if isinstance(output, bytes):
        return output.decode("utf-8", "replace")
    return output


def _read_source(source):
    """Return one immutable byte snapshot without mutating a caller stream."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        return bytes(source)

    if isinstance(source, os.PathLike):
        with open(source, "rb") as stream:
            return stream.read()

    if isinstance(source, str):
        # Accept literal XML text as a convenience.  A string without a leading
        # '<' is treated like the stdlib entry points: as a file name.
        if source.lstrip().startswith("<"):
            return source.encode("utf-8")
        with open(source, "rb") as stream:
            return stream.read()

    read = getattr(source, "read", None)
    if read is None:
        raise TypeError("source must be XML bytes, a file name, or a binary stream")

    position = None
    tell = getattr(source, "tell", None)
    seek = getattr(source, "seek", None)
    if tell is not None and seek is not None:
        try:
            position = tell()
        except (OSError, IOError):
            position = None

    data = read()
    if position is not None:
        try:
            seek(position)
        except (OSError, IOError):
            pass
    if isinstance(data, str):
        data = data.encode("utf-8")
    return bytes(data)


def _coerce_policy(policy, forbid_dtd, forbid_entities, forbid_external, policy_source):
    if policy is None:
        explicit = any(
            value is not None for value in (forbid_dtd, forbid_entities, forbid_external)
        )
        source = (
            policy_source if policy_source is not None else ("caller" if explicit else "default")
        )
        return ProtectionPolicy(
            forbid_dtd=False if forbid_dtd is None else forbid_dtd,
            forbid_entities=True if forbid_entities is None else forbid_entities,
            forbid_external=True if forbid_external is None else forbid_external,
            source=source,
        )

    if isinstance(policy, ProtectionPolicy):
        if policy_source is not None and policy.source != policy_source:
            return ProtectionPolicy(
                forbid_dtd=policy.forbid_dtd,
                forbid_entities=policy.forbid_entities,
                forbid_external=policy.forbid_external,
                source=policy_source,
                deny=policy._deny,
            )
        return policy

    if isinstance(policy, dict):
        policy = dict(policy)
        if policy_source is not None:
            policy["source"] = policy_source
        return ProtectionPolicy(**policy)

    if callable(policy):
        return ProtectionPolicy(
            source=policy_source if policy_source is not None else "caller", deny=policy
        )

    if hasattr(policy, "check") and hasattr(policy, "parser_kwargs"):
        return policy

    raise TypeError("policy must be a ProtectionPolicy, mapping, callable, or policy object")


def _make_parser(policy, events):
    builder = _RecordingTreeBuilder(events, policy)
    parser = _defused_etree.DefusedXMLParser(target=builder, **policy.parser_kwargs)
    return parser, builder


def _filter_events(events, requested):
    if requested is None:
        return tuple(events)
    requested = tuple(requested)
    return tuple(event for event in events if event[0] in requested)


def _observe_legacy(data, policy, requested_events):
    raw_events = []
    try:
        parser, _ = _make_parser(policy, raw_events)
        tree = _defused_etree.parse(io.BytesIO(data), parser=parser)
        output = _defused_etree.tostring(tree.getroot())
        return EntryObservation(
            "legacy",
            policy.source,
            output=output,
            events=_filter_events(raw_events, requested_events),
            result=tree,
        )
    except Exception as exc:
        return EntryObservation(
            "legacy",
            policy.source,
            events=_filter_events(raw_events, requested_events),
            error=exc,
        )


def _observe_event(data, policy, requested_events):
    raw_events = []
    try:
        parser, _ = _make_parser(policy, raw_events)
        root = None
        stack = []
        iterator = _defused_etree.iterparse(
            io.BytesIO(data), events=(_START, _END), parser=parser
        )
        for event, elem in iterator:
            if event == _START:
                stack.append(elem)
            elif event == _END:
                if stack:
                    stack.pop()
                if not stack:
                    root = elem
        if root is None:
            raise ValueError("event parse produced no document root")
        output = _defused_etree.tostring(root)
        return EntryObservation(
            "event",
            policy.source,
            output=output,
            events=_filter_events(raw_events, requested_events),
            result=root,
        )
    except Exception as exc:
        return EntryObservation(
            "event",
            policy.source,
            events=_filter_events(raw_events, requested_events),
            error=exc,
        )


def compare(
    source,
    events=_DEFAULT_EVENTS,
    policy=None,
    forbid_dtd=None,
    forbid_entities=None,
    forbid_external=None,
    policy_source=None,
):
    """Compare the legacy tree entry with the event entry on one snapshot.

    The comparison is read-only: it does not modify the caller's stream (for
    seekable streams its position is restored) and it never returns the event
    result as the authoritative output.  ``ComparisonResult.output`` and
    ``ComparisonResult.tree`` always come from the legacy entry.
    """
    data = _read_source(source)
    requested = _DEFAULT_EVENTS if events is None else tuple(events)
    resolved_policy = _coerce_policy(
        policy, forbid_dtd, forbid_entities, forbid_external, policy_source
    )
    legacy = _observe_legacy(data, resolved_policy, requested)
    event = _observe_event(data, resolved_policy, requested)
    return ComparisonResult(legacy, event, selected="legacy", events_requested=requested)


def compare_string(text, **kwargs):
    """Convenience wrapper for literal XML text."""
    if not isinstance(text, (bytes, bytearray, memoryview)):
        text = str(text).encode("utf-8")
    return compare(text, **kwargs)


def compare_file(path, **kwargs):
    """Convenience wrapper for a file name or path-like object."""
    return compare(path, **kwargs)


def _format_text(result):
    lines = [
        "selected: {}".format(result.selected),
        "policy source: {}".format(result.policy_source),
        "equivalent: {}".format(result.equivalent),
        "legacy: ok={} output={!r} events={!r}".format(
            result.legacy.ok, _decode_output(result.legacy.output), result.legacy.events
        ),
        "event:  ok={} output={!r} events={!r}".format(
            result.event.ok, _decode_output(result.event.output), result.event.events
        ),
    ]
    if result.legacy.error is not None:
        lines.append("legacy error: {!r}".format(result.legacy.error))
    if result.event.error is not None:
        lines.append("event error: {!r}".format(result.event.error))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Compare the legacy tree and event XML parser entries read-only."
    )
    parser.add_argument("source", help="XML file name, or '-' to read stdin")
    parser.add_argument(
        "--events",
        default=",".join(_DEFAULT_EVENTS),
        help="comma-separated events to record (default: start,end)",
    )
    parser.add_argument("--policy-source", default=None, help="label recorded with both entries")
    parser.add_argument("--forbid-dtd", action="store_true", default=None)
    parser.add_argument(
        "--allow-entities", dest="forbid_entities", action="store_false", default=None
    )
    parser.add_argument(
        "--allow-external", dest="forbid_external", action="store_false", default=None
    )
    parser.add_argument("--json", action="store_true", help="emit a JSON report")
    args = parser.parse_args(argv)

    source = sys.stdin.buffer if args.source == "-" else args.source
    events = tuple(event.strip() for event in args.events.split(",") if event.strip())
    result = compare(
        source,
        events=events,
        forbid_dtd=args.forbid_dtd,
        forbid_entities=args.forbid_entities,
        forbid_external=args.forbid_external,
        policy_source=args.policy_source,
    )
    if args.json:
        print(result.to_json(sort_keys=True, indent=2))
    else:
        print(_format_text(result))
    if result.equivalent and result.comparable:
        return 0
    if result.equivalent:
        # Both entries agree on a rejection, but this is not a success path.
        return 2
    return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())


__all__ = [
    "ComparisonResult",
    "EntryObservation",
    "ProtectionPolicy",
    "compare",
    "compare_file",
    "compare_string",
]
