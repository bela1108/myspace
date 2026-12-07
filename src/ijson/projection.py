"""
Controlled projection of parsing events.

A normal ijson.parse (and, by extension, ijson.items) stream emits each event
as soon as it is found. When a classification/control label appears *after*
the body of a record, emitting field by field leaks the record content before
the label is even seen.

The projection gate holds back the events of every record until that record
reaches its closing boundary. Only then is a user supplied policy asked for a
verdict, and the buffered events are either released verbatim (keeping their
original prefix source location) or discarded. The outermost document
container is not itself a record and is streamed straight through so the
document structure stays intact and so interrupting a read never leaves even
structural events stuck in a buffer. When the parser is asked for multiple
top-level values (multiple_values=True) there is no shared envelope, so each
of those top-level values is treated as a gated record instead.

A value whose boundary is never reached -- because the stream is truncated or
reading is interrupted -- stays buffered and is simply dropped: there is no
implicit "public" result for records whose classification could not be read.
"""
from ijson import utils


class ProjectionError(Exception):
    """Base class for errors raised while applying a controlled projection."""


class ProjectionBufferLimit(ProjectionError):
    """
    Raised when an unclassified value accumulates more events than the
    projection's max_buffer_events limit before reaching a boundary at which
    a verdict can be taken.
    """

    def __init__(self, limit, prefix):
        self.limit = limit
        self.prefix = prefix
        super(ProjectionBufferLimit, self).__init__(
            "Projection buffer limit of %d event(s) exceeded while holding "
            "the unclassified value at prefix %r" % (limit, prefix)
        )


class ControlledProjection:
    """
    Policy deciding which JSON values are published.

    Subclass it and implement classify(). Every time a gated JSON value (an
    object, an array or a top-level scalar) reaches its closing boundary the
    method is called with the value's prefix (its location in the document
    tree) and the sequence of buffered (prefix, event, value) events that
    make it up. It must return a verdict:

    * a truthy value publishes the buffered events unchanged;
    * any falsey value (including None) withholds them.

    A verdict can also be provided before the boundary through
    verdict_for_key(), which lets a classification label that appears
    mid-object decide the fate of the whole record. classify() is only used as
    a fallback for values for which no explicit verdict was given.

    The public attribute is the truthy verdict used by verdict_for_key(), and
    max_buffer_events bounds the number of events held for a single value so
    that an unclassified, never-closing value cannot grow without limit. Set
    it to None to disable the cap.
    """

    public = True
    max_buffer_events = 10000

    def verdict_for_key(self, prefix, key, value):
        """
        Called for every object member (a map_key followed by its value).
        Override to map a classification label to a verdict for the enclosing
        object. The default implementation gives no verdict.
        """
        return None

    def classify(self, prefix, events):
        """
        Called at the closing boundary of a value for which no explicit
        verdict was given. Override in subclasses; the default withholds the
        value rather than assuming it is public.
        """
        return False


def _as_controller(projection):
    if isinstance(projection, ControlledProjection):
        return projection
    if callable(projection):
        return _CallableProjection(projection)
    raise TypeError(
        "projection must be a ControlledProjection instance or a callable, "
        "got %r" % type(projection)
    )


class _CallableProjection(ControlledProjection):
    """Adapts a plain classify(prefix, events) -> verdict callable."""

    def __init__(self, classify):
        self._classify = classify

    def classify(self, prefix, events):
        return self._classify(prefix, events)


@utils.coroutine
def projection_basecoro(target, projection):
    """
    A coroutine sitting after parse_basecoro that gates its
    (prefix, event, value) events according to projection.

    Each opened container is pushed as a stack entry. The very first root
    container is marked as the document envelope and is forwarded immediately;
    every other container (nested records, or each top-level value in
    multiple-values mode) buffers its whole body until it closes, at which
    point the policy decides to release the buffered events (with original
    prefixes) or drop them. Released events of a nested value join the
    enclosing record's buffer; dropped events disappear. A member verdict
    propagates to every enclosing record lacking one of its own. A top-level
    scalar has no boundary to wait for, so it is submitted to the policy
    immediately rather than leaked by default.
    """
    controller = _as_controller(projection)
    limit = controller.max_buffer_events

    # Each entry is [events, verdict, prefix, is_envelope] for an open
    # container. An envelope streams straight through; a record buffers.
    stack = []
    pending_key = None
    top_level_seen = False

    def forward(event_tuple):
        """Send an event to the target, or into the nearest buffered record."""
        for entry in reversed(stack):
            if not entry[3]:
                if limit is not None and len(entry[0]) >= limit:
                    raise ProjectionBufferLimit(limit, entry[2])
                entry[0].append(event_tuple)
                return
        target.send(event_tuple)

    while True:
        prefix, event, value = (yield)

        if event in ("start_map", "start_array"):
            is_envelope = not top_level_seen
            top_level_seen = True
            entry = [[], None, prefix, is_envelope]
            stack.append(entry)
            if is_envelope:
                target.send((prefix, event, value))
            else:
                entry[0].append((prefix, event, value))
            continue

        if event in ("end_map", "end_array"):
            entry = stack.pop()
            events, verdict, record_prefix, is_envelope = entry
            if is_envelope:
                target.send((prefix, event, value))
                continue
            events.append((prefix, event, value))
            if verdict is None:
                verdict = controller.classify(record_prefix, events)
            if not verdict:
                # Withheld content vanishes; the enclosing record (if any)
                # never learns about the dropped value.
                pending_key = None
                continue
            for buffered in events:
                forward(buffered)
            continue

        if event == "map_key":
            pending_key = value
            forward((prefix, event, value))
            continue

        # A scalar value. A member label found in a nested object governs the
        # whole record that contains it, so propagate an explicit verdict to
        # every enclosing record that does not have one of its own yet.
        if pending_key is not None:
            verdict = controller.verdict_for_key(prefix, pending_key, value)
            if verdict is not None:
                for entry in reversed(stack):
                    if entry[3]:
                        break
                    if entry[1] is None:
                        entry[1] = verdict
                    else:
                        break
        pending_key = None

        # A scalar inside an open container is forwarded (buffered or sent).
        if stack:
            forward((prefix, event, value))
        else:
            # A top-level scalar has no container boundary to wait for; ask
            # for a verdict immediately rather than leaking it by default.
            top_level_seen = True
            verdict = controller.classify(prefix, [(prefix, event, value)])
            if verdict:
                target.send((prefix, event, value))
