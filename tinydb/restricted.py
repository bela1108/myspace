"""
Restricted, audited entry point for plugin-provided Python predicates.

A plugin predicate is an arbitrary Python callable that receives a document.
The hosting console may only approve read access to a small set of fields,
while still needing an audit trail of every field the predicate touches.

restricted_query evaluates such a predicate against recursive copies of the
stored documents:

* Every nested field or list-item read is recorded as a structured
  AccessEvent carrying the full path (for example profile.city or
  tags[0]) and the document id.
* Paths outside the approved field set are blocked with
  RestrictedAccessError and recorded as denied events.  Because Python
  short-circuits and/or expressions, the ordered read log makes skipped
  branches explicit: only the fields actually evaluated appear.
* Reads performed before a predicate raises are retained, and an error
  event captures the exception type and message.
* The predicate receives RestrictedDocument / RestrictedList containers that
  are independent copies of the stored data.  Ordinary mutation syntax
  (doc['x'] = ..., del doc['x'], doc['items'].append(...)) only mutates
  those copies and can never reach the storage file.

The existing tinydb.queries.Query API and tinydb.table.Table.search are not
modified; this module is an additive entry point.

Example::

    log = AccessLog()
    result = restricted_query(
        table,
        lambda doc: doc['profile']['level'] >= 3,
        allowed_fields=['profile.level'],
        access_log=log,
    )
    result.doc_ids   # documents whose predicate returned True
    log.paths()      # ['profile', 'profile.level']

This is a data-access guard and audit boundary for field reads and document
mutation.  Arbitrary plugin code still runs as normal Python; it is not an
OS-level sandbox against deliberate introspection escapes.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Optional, Union

__all__ = (
    'AccessEvent',
    'AccessLog',
    'DocumentEvaluation',
    'RestrictedAccessError',
    'RestrictedDocument',
    'RestrictedList',
    'RestrictedQuery',
    'RestrictedQueryResult',
    'restricted_query',
    'restricted_search',
)

#: A single path component: a mapping key (str) or a list index (int).
PathPart = Union[str, int]

#: A field path given either as a dotted string (profile.city, tags[0])
#: or as an explicit sequence of path parts.
FieldPath = Union[str, Sequence[PathPart]]

ErrorPolicy = Literal['record', 'raise']


def normalize_path(path: FieldPath) -> tuple[PathPart, ...]:
    """Normalize a field path to a tuple of str keys and int indices."""
    if isinstance(path, str):
        tokens: list[PathPart] = []
        text = path
        index = 0
        while index < len(text):
            char = text[index]
            if char == '.':
                index += 1
                continue
            if char == '[':
                end = text.find(']', index + 1)
                if end == -1:
                    tokens.append(text[index + 1:])
                    break
                tokens.append(int(text[index + 1:end]))
                index = end + 1
                continue
            end = index
            while end < len(text) and text[end] not in '.[':
                end += 1
            tokens.append(text[index:end])
            index = end
        return tuple(tokens)
    return tuple(path)


def format_path(path: Sequence[PathPart]) -> str:
    """Render a path as profile.city or tags[0]."""
    rendered = ''
    for part in path:
        if isinstance(part, int) and not isinstance(part, bool):
            rendered += f'[{part}]'
        elif not rendered:
            rendered = str(part)
        else:
            rendered += f'.{part}'
    return rendered or '<root>'


class FieldAllowlist:
    """The set of field paths a predicate is approved to read.

    Matching is path-chain based.  An approved path authorizes the path
    itself and every path below it (approving tags grants tags[0] and
    tags[0].name), as well as the navigation prefixes needed to reach an
    approved leaf (approving profile.city grants the intermediate read of
    profile).  A path on an unrelated branch (for example secret when only
    profile.city is approved) is denied.

    None means audit-only mode with every read allowed; an empty iterable
    approves nothing.
    """

    def __init__(self, allowed: Optional[Iterable[FieldPath]]) -> None:
        if allowed is None:
            self.paths: Optional[tuple[tuple[PathPart, ...], ...]] = None
        else:
            self.paths = tuple(normalize_path(path) for path in allowed)

    def allows(self, path: Sequence[PathPart]) -> bool:
        if self.paths is None:
            return True
        target = tuple(path)
        for approved in self.paths:
            if not approved:
                # An empty path approves the whole document.
                return True
            if target[:len(approved)] == approved:
                # The accessed path equals the approved path or lies below it.
                return True
            if approved[:len(target)] == target:
                # The accessed path is a navigation prefix of an approved
                # leaf, e.g. profile for profile.city.
                return True
        return False


class RestrictedAccessError(PermissionError):
    """Raised when a predicate reads a field that is not approved."""

    def __init__(self, path: Sequence[PathPart], message: Optional[str] = None):
        self.path: tuple[PathPart, ...] = tuple(path)
        self.path_text = format_path(self.path)
        if message is None:
            message = f'access to field {self.path_text!r} is not approved'
        super().__init__(message)


@dataclass(frozen=True)
class AccessEvent:
    """One recorded access attempt during a restricted evaluation.

    kind is one of read (a field/item was read successfully), denied (a
    read of a non-approved path was blocked), missing (an approved path
    did not exist), mutation (the predicate wrote/deleted on the isolated
    copy), or error (the predicate raised; the last path is carried).
    """

    seq: int
    doc_id: Optional[int]
    kind: str
    path: tuple[PathPart, ...]
    path_text: str
    key: Optional[PathPart] = None
    allowed: bool = True
    message: Optional[str] = None
    error_type: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this event."""
        return {
            'seq': self.seq,
            'doc_id': self.doc_id,
            'kind': self.kind,
            'path': list(self.path),
            'path_text': self.path_text,
            'key': self.key,
            'allowed': self.allowed,
            'message': self.message,
            'error_type': self.error_type,
        }

    def __getitem__(self, key: str) -> Any:
        # Allow mapping-style access such as event['path_text'].
        return getattr(self, key)


class AccessLog:
    """Ordered audit trail shared by all documents of one restricted query."""

    def __init__(self) -> None:
        self._events: list[AccessEvent] = []
        self._seq = 0

    def record(
        self,
        *,
        doc_id: Optional[int],
        kind: str,
        path: Sequence[PathPart],
        key: Optional[PathPart] = None,
        allowed: bool = True,
        message: Optional[str] = None,
        error_type: Optional[str] = None,
    ) -> AccessEvent:
        path_tuple = tuple(path)
        event = AccessEvent(
            seq=self._seq,
            doc_id=doc_id,
            kind=kind,
            path=path_tuple,
            path_text=format_path(path_tuple),
            key=key,
            allowed=allowed,
            message=message,
            error_type=error_type,
        )
        self._seq += 1
        self._events.append(event)
        return event

    @property
    def events(self) -> tuple[AccessEvent, ...]:
        """All events in recording order."""
        return tuple(self._events)

    @property
    def entries(self) -> list[AccessEvent]:
        """A fresh list of all events in recording order."""
        return list(self._events)

    def paths(
        self,
        doc_id: Optional[int] = None,
        kinds: Union[str, Sequence[str]] = ('read',),
    ) -> list[str]:
        """Return rendered paths of matching events, in order.

        By default only successful read events are included, so the result
        is the sequence of fields actually evaluated; short-circuited
        branches never appear.
        """
        if isinstance(kinds, str):
            wanted = (kinds,)
        else:
            wanted = tuple(kinds)
        return [
            event.path_text
            for event in self._events
            if event.kind in wanted
            and (doc_id is None or event.doc_id == doc_id)
        ]

    def records(self, doc_id: Optional[int] = None) -> list[dict[str, Any]]:
        """Return JSON-serializable event dictionaries, optionally per doc."""
        return [
            event.as_dict()
            for event in self._events
            if doc_id is None or event.doc_id == doc_id
        ]

    def __len__(self) -> int:
        return len(self._events)

    def __getitem__(self, index: Union[int, slice]) -> Any:
        return self._events[index]

    def __iter__(self) -> Iterator[AccessEvent]:
        return iter(self._events)

    def __contains__(self, item: object) -> bool:
        return item in self._events

    def __eq__(self, other: object) -> bool:
        if isinstance(other, AccessLog):
            return self._events == other._events
        if isinstance(other, Sequence) and not isinstance(other, (str, bytes)):
            # Convenience comparison against the ordered read-path strings.
            return self.paths() == list(other)
        return NotImplemented

    def __repr__(self) -> str:
        return f'<AccessLog {len(self._events)} events>'


@dataclass
class _Context:
    """Per-document evaluation context shared by the guarded containers."""

    log: AccessLog
    allowlist: FieldAllowlist
    doc_id: Optional[int]

    def authorize(self, path: Sequence[PathPart], key: Optional[PathPart]) -> None:
        if not self.allowlist.allows(path):
            self.log.record(
                doc_id=self.doc_id,
                kind='denied',
                path=path,
                key=key,
                allowed=False,
                message=f'field {format_path(path)} is not in the allowed fields',
            )
            raise RestrictedAccessError(path)


def _wrap_value(
    value: Any, context: _Context, path: tuple[PathPart, ...]
) -> Any:
    """Recursively wrap mapping/list containers in guarded copies."""
    if isinstance(value, RestrictedDocument):
        return value
    if isinstance(value, Mapping):
        return RestrictedDocument(value, context, path)
    if isinstance(value, list):
        return RestrictedList(value, context, path)
    return value


class RestrictedDocument(dict):
    """The mapping handed to a restricted predicate.

    It is a real dict subclass (so equality with ordinary document dicts and
    normal mapping syntax keep working), but reads are authorized against
    the allowlist and logged.  Nested containers are independent guarded
    copies, so writes through this object never touch stored data.
    """

    def __init__(
        self,
        data: Mapping[Any, Any],
        context: _Context,
        path: tuple[PathPart, ...] = (),
    ) -> None:
        super().__init__()
        self._context = context
        self._path: tuple[PathPart, ...] = tuple(path)
        for key, value in data.items():
            dict.__setitem__(
                self,
                key,
                _wrap_value(value, context, self._path + (key,)),
            )

    # -- reads --------------------------------------------------------------

    def _path_for(self, key: PathPart) -> tuple[PathPart, ...]:
        return self._path + (key,)

    def __getitem__(self, key: str) -> Any:
        path = self._path_for(key)
        self._context.authorize(path, key)
        try:
            value = dict.__getitem__(self, key)
        except KeyError:
            self._context.log.record(
                doc_id=self._context.doc_id,
                kind='missing',
                path=path,
                key=key,
                message=f'field {format_path(path)} does not exist',
            )
            raise
        self._context.log.record(
            doc_id=self._context.doc_id, kind='read', path=path, key=key
        )
        return value

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, str):
            return dict.__contains__(self, key)
        path = self._path_for(key)
        self._context.authorize(path, key)
        self._context.log.record(
            doc_id=self._context.doc_id,
            kind='read',
            path=path,
            key=key,
            message='contains',
        )
        return dict.__contains__(self, key)

    def _visible_keys(self) -> list[Any]:
        return [
            key
            for key in dict.keys(self)
            if self._context.allowlist.allows(self._path + (key,))
        ]

    def keys(self):
        self._context.log.record(
            doc_id=self._context.doc_id,
            kind='read',
            path=self._path,
            message='keys()',
        )
        filtered = {
            key: dict.__getitem__(self, key) for key in self._visible_keys()
        }
        return filtered.keys()

    def values(self):
        return [self[key] for key in self._visible_keys()]

    def items(self):
        return [(key, self[key]) for key in self._visible_keys()]

    def __iter__(self) -> Iterator[Any]:
        self._context.log.record(
            doc_id=self._context.doc_id,
            kind='read',
            path=self._path,
            message='iter()',
        )
        return iter(self._visible_keys())

    def __len__(self) -> int:
        return len(self._visible_keys())

    # -- mutations (applied to the isolated copy only) ---------------------

    def _record_mutation(self, key: PathPart, message: str) -> None:
        self._context.log.record(
            doc_id=self._context.doc_id,
            kind='mutation',
            path=self._path_for(key),
            key=key,
            message=message,
        )

    def __setitem__(self, key: str, value: Any) -> None:
        self._record_mutation(key, 'setitem')
        dict.__setitem__(
            self,
            key,
            _wrap_value(value, self._context, self._path_for(key)),
        )

    def __delitem__(self, key: str) -> None:
        self._record_mutation(key, 'delitem')
        dict.__delitem__(self, key)

    def update(self, other: Any = (), **kwargs: Any) -> None:
        for key, value in dict(other, **kwargs).items():
            self[key] = value

    def setdefault(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            self[key] = default
            return default

    def pop(self, key: str, *default: Any) -> Any:
        self._record_mutation(key, 'pop')
        return dict.pop(self, key, *default)

    def popitem(self) -> tuple[Any, Any]:
        key, value = dict.popitem(self)
        self._record_mutation(key, 'popitem')
        return key, value

    def clear(self) -> None:
        self._context.log.record(
            doc_id=self._context.doc_id,
            kind='mutation',
            path=self._path,
            message='clear()',
        )
        dict.clear(self)


class RestrictedList(list):
    """The list view handed to a restricted predicate.

    Index reads are logged with path[index] and list mutations only affect
    the isolated copy.
    """

    def __init__(
        self,
        data: Iterable[Any],
        context: _Context,
        path: tuple[PathPart, ...] = (),
    ) -> None:
        super().__init__()
        self._context = context
        self._path: tuple[PathPart, ...] = tuple(path)
        for index, value in enumerate(data):
            list.append(
                self, _wrap_value(value, context, self._path + (index,))
            )

    def __getitem__(self, index: Union[int, slice]) -> Any:
        if isinstance(index, slice):
            self._context.log.record(
                doc_id=self._context.doc_id,
                kind='read',
                path=self._path,
                message='slice',
            )
            return list.__getitem__(self, index)

        path = self._path + (index,)
        self._context.authorize(path, index)
        try:
            value = list.__getitem__(self, index)
        except IndexError:
            self._context.log.record(
                doc_id=self._context.doc_id,
                kind='missing',
                path=path,
                key=index,
                message=f'list index {index} out of range',
            )
            raise
        self._context.log.record(
            doc_id=self._context.doc_id, kind='read', path=path, key=index
        )
        return value

    def _record_mutation(
        self, message: str, key: Optional[PathPart] = None
    ) -> None:
        self._context.log.record(
            doc_id=self._context.doc_id,
            kind='mutation',
            path=self._path,
            key=key,
            message=message,
        )

    def __setitem__(self, index: Union[int, slice], value: Any) -> None:
        self._record_mutation(
            'setitem', index if isinstance(index, int) else None
        )
        list.__setitem__(self, index, value)

    def __delitem__(self, index: Union[int, slice]) -> None:
        self._record_mutation(
            'delitem', index if isinstance(index, int) else None
        )
        list.__delitem__(self, index)

    def append(self, value: Any) -> None:
        self._record_mutation('append')
        new_index = len(self)
        list.append(
            self,
            _wrap_value(
                value, self._context, self._path + (new_index,)
            ),
        )

    def extend(self, values: Iterable[Any]) -> None:
        self._record_mutation('extend')
        start = len(self)
        wrapped = [
            _wrap_value(
                value, self._context, self._path + (start + offset,)
            )
            for offset, value in enumerate(values)
        ]
        list.extend(self, wrapped)

    def insert(self, index: int, value: Any) -> None:
        self._record_mutation('insert', index)
        list.insert(
            self,
            index,
            _wrap_value(value, self._context, self._path + (index,)),
        )

    def remove(self, value: Any) -> None:
        self._record_mutation('remove')
        list.remove(self, value)

    def pop(self, index: int = -1) -> Any:
        self._record_mutation('pop', index)
        return list.pop(self, index)

    def clear(self) -> None:
        self._record_mutation('clear')
        list.clear(self)

    def sort(self, *args: Any, **kwargs: Any) -> None:
        self._record_mutation('sort')
        list.sort(self, *args, **kwargs)

    def reverse(self) -> None:
        self._record_mutation('reverse')
        list.reverse(self)


@dataclass
class DocumentEvaluation:
    """Audit and outcome for one document."""

    doc_id: int
    matched: Optional[bool]
    read_paths: tuple[str, ...]
    mutation_paths: tuple[str, ...]
    event_count: int
    error_type: Optional[str] = None
    error_message: Optional[str] = None


@dataclass
class RestrictedQueryResult(list):
    """Result of restricted_query.

    The result itself is a list of the matching Document objects (so it can
    be indexed, iterated and compared with an ordinary search result list),
    while matches/doc_ids/evaluations/access_log expose the parallel audit
    data.
    """

    matches: list[Any]
    doc_ids: list[int]
    evaluations: list[DocumentEvaluation]
    access_log: AccessLog

    def __post_init__(self) -> None:
        list.__init__(self, self.matches)

    @property
    def documents(self) -> list[Any]:
        """Alias for matches."""
        return self.matches

    @property
    def log(self) -> AccessLog:
        """Alias for access_log."""
        return self.access_log

    @property
    def errors(self) -> list[DocumentEvaluation]:
        """Evaluations whose predicate raised (record mode only)."""
        return [
            evaluation
            for evaluation in self.evaluations
            if evaluation.error_type is not None
        ]


def _normalize_arguments(
    predicate: Any, allowed_fields: Any
) -> tuple[Callable[..., Any], Optional[Iterable[FieldPath]]]:
    # Tolerate restricted_query(table, allowed_fields, predicate) and the
    # swapped positional form on Table.search_restricted.
    if not callable(predicate) and callable(allowed_fields):
        return allowed_fields, predicate
    return predicate, allowed_fields


def restricted_query(
    table: Any,
    predicate: Callable[[Mapping[str, Any]], Any],
    allowed_fields: Optional[Iterable[FieldPath]] = None,
    *,
    on_error: ErrorPolicy = 'record',
    access_log: Optional[AccessLog] = None,
    audit_log: Optional[AccessLog] = None,
) -> RestrictedQueryResult:
    """Evaluate predicate against every document of table under a field
    allowlist, recording all accesses.

    table is a Table-like object using _read_table and document_class.
    predicate is a plugin-provided Python callable receiving a guarded,
    audited copy of each document; its truthy return selects the document.
    allowed_fields are approved field paths (dotted strings or path tuples);
    None enables audit-only mode with no read blocking.
    on_error is 'record' (default: capture exceptions as error events and
    treat the document as non-matching) or 'raise' (re-raise the first
    exception after the access trail is recorded).
    access_log is an optional existing AccessLog to append to.
    """
    predicate, allowed_fields = _normalize_arguments(predicate, allowed_fields)
    if not callable(predicate):
        raise TypeError('restricted_query requires a callable predicate')
    if on_error not in ('record', 'raise'):
        raise ValueError("on_error must be 'record' or 'raise', got %r" % on_error)

    log = access_log if access_log is not None else (
        audit_log if audit_log is not None else AccessLog()
    )
    allowlist = FieldAllowlist(allowed_fields)

    matches: list[Any] = []
    doc_ids: list[int] = []
    evaluations: list[DocumentEvaluation] = []

    raw_table = table._read_table()
    document_class = getattr(table, 'document_class', dict)
    document_id_class = getattr(table, 'document_id_class', int)

    for raw_id, raw_doc in raw_table.items():
        doc_id = document_id_class(raw_id)
        context = _Context(log=log, allowlist=allowlist, doc_id=doc_id)
        events_before = len(log)

        guarded_document = RestrictedDocument(raw_doc, context)

        matched: Optional[bool] = None
        error_type: Optional[str] = None
        error_message: Optional[str] = None
        try:
            matched = bool(predicate(guarded_document))
        except Exception as exc:  # audit every predicate failure
            error_type = type(exc).__name__
            error_message = str(exc)
            prior_events = log.events[events_before:]
            last_path = prior_events[-1].path if prior_events else ()
            log.record(
                doc_id=doc_id,
                kind='error',
                path=last_path,
                message=error_message,
                error_type=error_type,
            )
            if on_error == 'raise':
                raise

        doc_events = log.events[events_before:]
        read_paths = tuple(
            event.path_text for event in doc_events if event.kind == 'read'
        )
        mutation_paths = tuple(
            event.path_text for event in doc_events if event.kind == 'mutation'
        )
        evaluations.append(DocumentEvaluation(
            doc_id=doc_id,
            matched=matched,
            read_paths=read_paths,
            mutation_paths=mutation_paths,
            event_count=len(doc_events),
            error_type=error_type,
            error_message=error_message,
        ))

        if matched is True:
            doc_ids.append(doc_id)
            matches.append(document_class(raw_doc, doc_id))

    return RestrictedQueryResult(
        matches=matches,
        doc_ids=doc_ids,
        evaluations=evaluations,
        access_log=log,
    )


#: Descriptive alias for restricted_query.
restricted_search = restricted_query


class RestrictedQuery:
    """Reusable restricted query bundling a predicate with its field grant.

    Example::

        db = TinyDB(storage=MemoryStorage)
        db.insert({'name': 'a', 'profile': {'level': 1}})
        restricted = RestrictedQuery(
            lambda doc: doc['profile']['level'] > 0,
            allowed_fields=['profile.level'],
        )
        restricted.search(db.table('_default')).doc_ids  # [1]
    """

    def __init__(
        self,
        predicate: Callable[[Mapping[str, Any]], Any],
        allowed_fields: Optional[Iterable[FieldPath]] = None,
        *,
        on_error: ErrorPolicy = 'record',
    ) -> None:
        self.predicate = predicate
        self.allowed_fields = allowed_fields
        self.on_error = on_error

    def search(
        self,
        table: Any,
        *,
        access_log: Optional[AccessLog] = None,
        audit_log: Optional[AccessLog] = None,
    ) -> RestrictedQueryResult:
        """Evaluate this restricted query against table."""
        return restricted_query(
            table,
            self.predicate,
            self.allowed_fields,
            on_error=self.on_error,
            access_log=access_log,
            audit_log=audit_log,
        )

    def __call__(
        self,
        table: Any,
        *,
        access_log: Optional[AccessLog] = None,
    ) -> RestrictedQueryResult:
        return self.search(table, access_log=access_log)
