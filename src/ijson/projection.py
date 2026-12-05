# -*- coding: utf-8 -*-
'''
Field-level projection driven by security labels.

This module implements an optional projection stage that can be attached to
the coroutine interfaces (``items_coro``/``kvitems_coro``) and the iterator
interfaces (``items``/``kvitems``) of any backend built on the common
pipelines (including the pure python backend). The projection filters the
fields of JSON objects based on per-object authorization metadata (a
*security label*) before they reach the consumer.

Model
=====

Each JSON object may carry a *label field* (``label_key``) whose scalar value
classifies the object. Fields whose key is *restricted* are only released
downstream once the classification of the object they belong to is known to
permit them; all other (*public*) fields are forwarded immediately as they
are parsed. Label fields themselves are consumed by the projection and are
never forwarded downstream.

Staging boundary
================

Object fields may appear in any order, so a restricted field can be seen
before the label of its object. Such fields (including whole nested
containers) are staged in a per-object buffer. The buffer is bounded by the
restricted content of the objects on the current path whose classification
is still pending, and it is closed as soon as the classification *closes*:

* when the label field of the object is seen, or
* when the object ends without a label (``default_public`` decides).

When the classification closes as permitted, staged events are replayed
downstream in their original order; when it closes as denied, the staged
events are discarded. Denied restricted fields that arrive after the
classification is known are dropped on the fly, without any staging.

Nested permissions
==================

Labels apply at any depth: every object gets its own classification
lifecycle, and the label of an object governs only its own restricted
fields. A restricted field of a denied object is dropped together with
everything it contains, including any nested labels. Public fields of a
denied object are unaffected, and objects nested inside them carry their
own labels.

Public progress
===============

An optional ``progress`` sink (see ``ProjectionProgress``) is notified once
per scalar field actually released downstream. Staged or dropped restricted
content is never counted, so the public progress never reveals how many
restricted fields were seen, and at any moment it is consistent with the
public fields produced so far (and, at the end, with the final public
fields).

Cleanup on abnormal termination
===============================

The projection stage is a plain pass-through coroutine, so consumer
backpressure is preserved. If parsing fails (for instance because the input
is truncated) or the consumer closes the pipeline early, all staged
buffers are discarded immediately: restricted objects are never partially
produced, and their staged content is never included in error details
raised by this stage.
'''
from ijson import utils

# Classification states of a map context
_PENDING = 0
_PERMIT = 1
_DENY = 2

# Routing decisions for the value of the current key
_FORWARD = 0
_STAGE = 1
_SWALLOW = 2
_LABEL = 3

_ARRAY = object()  # sentinel stack entry for array contexts


class ProjectionProgress:
    '''
    Default public-progress sink. ``fields`` counts the scalar fields
    released downstream so far; it never accounts for restricted content
    that was staged or dropped.
    '''
    def __init__(self):
        self.fields = 0

    def advance(self, key):
        self.fields += 1


class Projection:
    '''
    Projection specification usable as the optional ``projection`` argument
    of ``items``/``kvitems`` and their coroutine/async counterparts.

    Parameters:

    - ``label_key``: name of the object field carrying the security label.
      Matched at any object depth. Label fields are consumed by the
      projection and never forwarded downstream; a non-scalar label value
      is ignored.
    - ``restricted_keys``: a container of key names to be gated by the
      label, or a callable receiving a key and returning a boolean.
    - ``public_labels``: collection of label values permitting the release
      of restricted fields. Any other label value denies them.
    - ``default_public``: classification applied to objects that close
      without a label. Defaults to ``False`` (deny).
    - ``progress``: optional public-progress sink. Anything with an
      ``advance(key)`` method (see ``ProjectionProgress``) or a plain
      callable receiving the key works. It is notified only about fields
      actually released downstream.

    A ``Projection`` instance carries no parsing state of its own and can
    be shared between runs, except for the ``progress`` sink which
    accumulates counts; create a fresh sink per run if needed.
    '''
    def __init__(self, label_key, restricted_keys,
                 public_labels=frozenset(('public',)),
                 default_public=False, progress=None):
        if not isinstance(label_key, str):
            raise TypeError('label_key must be a string')
        self.label_key = label_key
        self.restricted_keys = restricted_keys
        self.public_labels = public_labels
        self.default_public = bool(default_public)
        self.progress = progress

    def is_restricted(self, key):
        restricted = self.restricted_keys
        if callable(restricted):
            return bool(restricted(key))
        return key in restricted


class _MapContext:
    __slots__ = (
        'classification', 'staged', 'staging_depth', 'swallow_depth',
        'routing', 'key',
    )

    def __init__(self):
        self.classification = _PENDING
        self.staged = []       # events of restricted fields seen while pending
        self.staging_depth = 0 # open containers of the restricted field being staged
        self.swallow_depth = 0 # open containers of the denied field being dropped
        self.routing = _FORWARD
        self.key = None


class _ProjectionMachine:
    '''
    State machine applying a projection to a stream of ``(prefix, event,
    value)`` tuples, forwarding the projected stream to ``target``.
    '''
    def __init__(self, target, projection):
        self.target = target
        self.projection = projection
        self.stack = []
        progress = projection.progress
        self._advance = getattr(progress, 'advance', None) or progress

    def reset(self):
        '''Drops all staged content; used when the stream ends abnormally.'''
        for context in self.stack:
            if context is not _ARRAY:
                del context.staged[:]
        del self.stack[:]

    def _emit(self, prefix, event, value):
        self.target.send((prefix, event, value))

    def _resolve(self, context, permit):
        '''Closes the classification of `context`, flushing or discarding
        its staged events. Only called when no restricted container of the
        context is open, so staged events always form complete fields.'''
        context.classification = _PERMIT if permit else _DENY
        staged = context.staged
        context.staged = []
        try:
            if permit:
                # Replaying through the machine gives nested objects their
                # own classification lifecycle.
                for prefix, event, value in staged:
                    self.process(prefix, event, value)
        finally:
            del staged[:]

    def _route(self, context, key):
        projection = self.projection
        if key == projection.label_key:
            # Only the first label classifies the object; later duplicates
            # are consumed silently.
            return _LABEL if context.classification is _PENDING else _SWALLOW
        if projection.is_restricted(key):
            if context.classification is _PERMIT:
                return _FORWARD
            if context.classification is _DENY:
                return _SWALLOW
            return _STAGE
        return _FORWARD

    def process(self, prefix, event, value):
        stack = self.stack
        top = stack[-1] if stack else None
        if top is not None and top is not _ARRAY:
            if top.swallow_depth:
                if event in ('start_map', 'start_array'):
                    top.swallow_depth += 1
                elif event in ('end_map', 'end_array'):
                    top.swallow_depth -= 1
                return
            if top.staging_depth:
                top.staged.append((prefix, event, value))
                if event in ('start_map', 'start_array'):
                    top.staging_depth += 1
                elif event in ('end_map', 'end_array'):
                    top.staging_depth -= 1
                return
        if event == 'map_key':
            top.key = value
            routing = self._route(top, value)
            top.routing = routing
            if routing is _FORWARD:
                self._emit(prefix, event, value)
            elif routing is _STAGE:
                top.staged.append((prefix, event, value))
            return
        if event in ('start_map', 'start_array'):
            if top is not None and top is not _ARRAY:
                routing = top.routing
                if routing is _STAGE:
                    top.staged.append((prefix, event, value))
                    top.staging_depth = 1
                    return
                if routing is _SWALLOW or routing is _LABEL:
                    top.swallow_depth = 1
                    return
            self._emit(prefix, event, value)
            stack.append(_MapContext() if event == 'start_map' else _ARRAY)
            return
        if event in ('end_map', 'end_array'):
            if event == 'end_map':
                context = stack[-1]
                if context.classification is _PENDING:
                    self._resolve(context, self.projection.default_public)
            stack.pop()
            self._emit(prefix, event, value)
            return
        # Scalar events
        if top is not None and top is not _ARRAY:
            routing = top.routing
            if routing is _LABEL:
                self._resolve(top, value in self.projection.public_labels)
                return
            if routing is _STAGE:
                top.staged.append((prefix, event, value))
                return
            if routing is _SWALLOW:
                return
            key = top.key
        else:
            key = None
        self._emit(prefix, event, value)
        if self._advance is not None:
            self._advance(key)


@utils.coroutine
def projection_basecoro(target, projection):
    '''
    A coroutine filtering ``(prefix, event, value)`` tuples through
    `projection` (a ``Projection`` instance) before dispatching them to
    `target`. Inserted into the coroutine pipelines when the optional
    ``projection`` argument is given to ``items``/``kvitems`` and their
    coroutine/async counterparts.

    Whatever way the coroutine terminates (exhausted source, parsing error
    or an early ``close()`` from the consumer), all staged restricted
    content is discarded before the coroutine exits.
    '''
    machine = _ProjectionMachine(target, projection)
    try:
        while True:
            prefix, event, value = (yield)
            machine.process(prefix, event, value)
    finally:
        machine.reset()
