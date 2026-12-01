"""Reusable safe-parse handoff receipts for the DOM and event entries.

The archive platform ingests XML through two defused entry points:

* the DOM entry (:mod:`defusedxml.minidom` and
  :mod:`defusedxml.expatbuilder`), which returns an
  :class:`xml.dom.minidom.Document`;
* the event entry (:mod:`defusedxml.sax` and
  :mod:`defusedxml.expatreader`), which drives SAX content events.

Both entries install the same safety switches (``forbid_dtd``,
``forbid_entities`` and ``forbid_external``).  This module adds an additive
handoff layer on top of them.  A :class:`ParseHandoff` binds one reusable
"completed safe parse" conclusion to:

* a :class:`SourceSummary` -- the SHA-256 digest and byte size of the exact
  source that was parsed;
* a :class:`HandoffStatus` -- whether the whole event stream was consumed
  (``complete``) or the stream was interrupted (``preview``);
* a :class:`SafetyPolicy` -- the effective safety switches that were
  installed while parsing.

A handoff produced from a truncated or otherwise interrupted stream keeps its
partial DOM document or event excerpt readable for preview (the first nodes
still expose their data), but it can never pass the formal merge gate:
:meth:`ParseHandoff.require_complete` and :meth:`HandoffLedger.merge` raise
:class:`HandoffRejected`.

The legacy DOM return semantics of :func:`defusedxml.minidom.parse` and
:func:`defusedxml.minidom.parseString` are intentionally preserved;
this module only reuses the same defused builder and SAX driver.
"""

from __future__ import absolute_import, print_function

import hashlib
import os
from dataclasses import dataclass
from enum import Enum
from io import BytesIO

from pyexpat import ExpatError
from xml.sax import InputSource
from xml.sax import SAXParseException
from xml.sax.handler import ContentHandler

from .common import DefusedXmlException
from .expatbuilder import DefusedExpatBuilderNS
from .expatreader import create_parser as create_defused_parser

ENTRY_DOM = "dom"
ENTRY_EVENTS = "events"
ENTRIES = (ENTRY_DOM, ENTRY_EVENTS)

DEFAULT_PREVIEW_LIMIT = 32


class HandoffStatus(str, Enum):
    """Completion state of the parsed event stream."""

    COMPLETE = "complete"
    PREVIEW = "preview"

    @property
    def is_complete(self):
        return self is HandoffStatus.COMPLETE


class HandoffRejected(DefusedXmlException):
    """Raised when a handoff is refused by the formal merge gate.

    The rejected :class:`ParseHandoff` is attached as ``handoff`` so callers
    can still render its preview payload (for example the partial DOM of a
    truncated sample) while the formal ingestion path stays closed.
    """

    def __init__(self, reason, handoff=None):
        super(HandoffRejected, self).__init__(reason)
        self.reason = reason
        self.handoff = handoff

    def __str__(self):
        return self.reason


@dataclass(frozen=True)
class SourceSummary:
    """Stable fingerprint of the exact parsed source bytes."""

    digest: str
    size: int
    algorithm: str = "sha256"

    @classmethod
    def of_bytes(cls, raw):
        raw = bytes(raw)
        return cls(digest=hashlib.sha256(raw).hexdigest(), size=len(raw))

    def fingerprint(self):
        return "{0}:{1}:{2}".format(self.algorithm, self.size, self.digest)

    def to_dict(self):
        return {
            "algorithm": self.algorithm,
            "digest": self.digest,
            "size": self.size,
        }


@dataclass(frozen=True)
class SafetyPolicy:
    """The effective defusing policy bound to a handoff.

    The defaults match the DOM entry (``defusedxml.minidom``): DTD
    declarations are not blanket-forbidden, while entity declarations and
    external references are forbidden.
    """

    forbid_dtd: bool = False
    forbid_entities: bool = True
    forbid_external: bool = True

    @classmethod
    def from_mapping(cls, policy):
        if isinstance(policy, SafetyPolicy):
            return policy
        return cls(
            forbid_dtd=bool(policy.get("forbid_dtd", False)),
            forbid_entities=bool(policy.get("forbid_entities", True)),
            forbid_external=bool(policy.get("forbid_external", True)),
        )

    def fingerprint(self):
        return "dtd={0}|entities={1}|external={2}".format(
            int(self.forbid_dtd),
            int(self.forbid_entities),
            int(self.forbid_external),
        )

    def as_kwargs(self):
        return {
            "forbid_dtd": self.forbid_dtd,
            "forbid_entities": self.forbid_entities,
            "forbid_external": self.forbid_external,
        }

    def to_dict(self):
        return self.as_kwargs()


@dataclass(frozen=True)
class EventObservation:
    """A retained preview record from the event (SAX) entry."""

    name: str
    attributes: tuple = ()
    text: str = ""


@dataclass
class MergeRecord:
    """Audit entry for a formal merge / conclusion reuse."""

    action: str
    key: tuple
    conclusion: "ParseHandoff"
    reused: bool = False


class _HandoffEventRecorder(ContentHandler):
    """Content handler that tracks stream completion and keeps a preview."""

    def __init__(self, preview_limit=DEFAULT_PREVIEW_LIMIT):
        super(_HandoffEventRecorder, self).__init__()
        self.preview_limit = preview_limit
        self.element_count = 0
        self.start_document_seen = False
        self.end_document_seen = False
        self._stack = []
        self._preview_nodes = []

    def startDocument(self):
        self.start_document_seen = True

    def endDocument(self):
        self.end_document_seen = True

    def startElement(self, name, attrs):
        self.element_count += 1
        node = {
            "name": name,
            "attributes": tuple(
                (attr_name, attrs.getValue(attr_name)) for attr_name in attrs.getNames()
            ),
            "text": [],
        }
        self._stack.append(node)
        if len(self._preview_nodes) < self.preview_limit:
            self._preview_nodes.append(node)

    def characters(self, content):
        if self._stack:
            self._stack[-1]["text"].append(content)

    def endElement(self, name):
        if self._stack:
            self._stack.pop()

    def snapshot(self):
        return tuple(
            EventObservation(
                name=node["name"],
                attributes=node["attributes"],
                text="".join(node["text"]),
            )
            for node in self._preview_nodes
        )


@dataclass
class ParseHandoff:
    """A bound safe-parse conclusion handed between the entries and merge.

    ``document`` is the live DOM document for the DOM entry (it may be a
    partial tree when ``status`` is ``preview``).  ``preview_events`` holds
    the retained first event observations for the event entry.
    """

    source: SourceSummary
    policy: SafetyPolicy
    status: HandoffStatus
    entry: str = ENTRY_DOM
    document: object = None
    preview_events: tuple = ()
    element_count: int = 0
    error: str = None
    preview_limit: int = DEFAULT_PREVIEW_LIMIT

    @property
    def complete(self):
        return self.status.is_complete

    @property
    def preview_only(self):
        return self.status is HandoffStatus.PREVIEW

    @property
    def conclusion_key(self):
        return (self.source.fingerprint(), self.policy.fingerprint())

    def require_complete(self):
        """Return self for a complete handoff; reject preview handoffs."""
        if not self.complete:
            raise HandoffRejected(
                "source {0} did not traverse the complete event stream "
                "(status=preview, parse_error={1!r}); a preview-only "
                "handoff cannot be merged formally".format(self.source.fingerprint(), self.error),
                handoff=self,
            )
        return self

    def preview_elements(self, tag_name=None, limit=None):
        """Return readable preview nodes in document order.

        DOM handoffs return live :class:`xml.dom.minidom.Element` nodes from
        the (possibly partial) document.  Event handoffs return
        :class:`EventObservation` records.
        """
        if self.document is not None:
            nodes = self.document.getElementsByTagName(tag_name if tag_name is not None else "*")
            nodes = list(nodes)
        else:
            nodes = [
                event
                for event in self.preview_events
                if tag_name is None or event.name == tag_name
            ]
        if limit is not None:
            nodes = nodes[:limit]
        return nodes

    def preview_summary(self):
        """Return a JSON-serializable description of the preview payload."""
        if self.document is not None:
            nodes = [
                {
                    "name": element.tagName,
                    "attributes": dom_attributes(element),
                    "text": dom_element_text(element),
                }
                for element in self.preview_elements()
            ]
        else:
            nodes = [
                {
                    "name": event.name,
                    "attributes": dict(event.attributes),
                    "text": event.text,
                }
                for event in self.preview_events
            ]
        return {
            "entry": self.entry,
            "status": self.status.value,
            "complete": self.complete,
            "source": self.source.to_dict(),
            "policy": self.policy.to_dict(),
            "error": self.error,
            "element_count": self.element_count,
            "nodes": nodes,
        }


# Domain-facing alias for the bound handoff result.
HandoffResult = ParseHandoff


def dom_element_text(element):
    """Concatenate the direct text-node data of a DOM element."""
    return "".join(node.data for node in element.childNodes if node.nodeType == node.TEXT_NODE)


def dom_attributes(element):
    """Return a plain ``{name: value}`` mapping of DOM attributes."""
    attributes = element.attributes
    if attributes is None:
        return {}
    return {
        attributes.item(index).name: attributes.item(index).value
        for index in range(attributes.length)
    }


def _prepare_content(source):
    """Normalize inline content to ``(digest_bytes, parser_input)``.

    ``str`` content is fed to expat as Unicode (matching
    ``parseString`` semantics) while the source summary hashes its UTF-8
    encoding.  File-like objects are read fully; binary content is hashed
    and parsed byte-for-byte.
    """
    if isinstance(source, str):
        return source.encode("utf-8"), source
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
        return raw, raw
    read = getattr(source, "read", None)
    if callable(read):
        content = read()
        if isinstance(content, str):
            raw = content.encode("utf-8")
            return raw, content
        raw = bytes(content)
        return raw, raw
    raise TypeError(
        "source must be str, bytes, or a readable file object, got {0!r}".format(type(source))
    )


def _read_binary_file(file):
    if isinstance(file, (str, os.PathLike)):
        with open(os.fspath(file), "rb") as handle:
            return handle.read()
    content = file.read()
    if isinstance(content, str):
        return content.encode("utf-8")
    return bytes(content)


def _format_parse_error(exc):
    return str(exc)


def _count_dom_elements(document):
    return len(document.getElementsByTagName("*"))


def _build_dom_handoff(raw, parser_input, policy, preview_limit):
    source = SourceSummary.of_bytes(raw)
    builder = DefusedExpatBuilderNS(**policy.as_kwargs())
    parser = builder.getParser()
    try:
        parser.Parse(parser_input, True)
    except ExpatError as exc:
        return ParseHandoff(
            source=source,
            policy=policy,
            status=HandoffStatus.PREVIEW,
            entry=ENTRY_DOM,
            document=builder.document,
            element_count=_count_dom_elements(builder.document),
            error=_format_parse_error(exc),
            preview_limit=preview_limit,
        )
    return ParseHandoff(
        source=source,
        policy=policy,
        status=HandoffStatus.COMPLETE,
        entry=ENTRY_DOM,
        document=builder.document,
        element_count=_count_dom_elements(builder.document),
        preview_limit=preview_limit,
    )


def _build_event_handoff(raw, policy, preview_limit):
    source = SourceSummary.of_bytes(raw)
    recorder = _HandoffEventRecorder(preview_limit=preview_limit)
    parser = create_defused_parser(**policy.as_kwargs())
    parser.setContentHandler(recorder)
    input_source = InputSource()
    input_source.setByteStream(BytesIO(raw))
    error = None
    try:
        parser.parse(input_source)
    except (SAXParseException, ExpatError) as exc:
        error = _format_parse_error(exc)
    complete = error is None and recorder.end_document_seen
    return ParseHandoff(
        source=source,
        policy=policy,
        status=HandoffStatus.COMPLETE if complete else HandoffStatus.PREVIEW,
        entry=ENTRY_EVENTS,
        preview_events=recorder.snapshot(),
        element_count=recorder.element_count,
        error=error,
        preview_limit=preview_limit,
    )


def parse_handoff(
    source,
    *,
    entry=ENTRY_DOM,
    forbid_dtd=False,
    forbid_entities=True,
    forbid_external=True,
    preview_limit=DEFAULT_PREVIEW_LIMIT,
):
    """Parse inline XML content into a bound :class:`ParseHandoff`.

    ``source`` is XML content as ``str``/``bytes`` or a readable file object.
    Use :func:`parse_handoff_file` for file names and paths.  Safety
    violations (DTD/entity/external-reference refusals) propagate the same
    :class:`DefusedXmlException` subclasses as the underlying entries;
    truncated streams are returned as ``preview`` handoffs instead of being
    raised, so the partial result stays inspectable.
    """
    raw, parser_input = _prepare_content(source)
    policy = SafetyPolicy(
        forbid_dtd=forbid_dtd,
        forbid_entities=forbid_entities,
        forbid_external=forbid_external,
    )
    if entry == ENTRY_DOM:
        return _build_dom_handoff(raw, parser_input, policy, preview_limit)
    if entry == ENTRY_EVENTS:
        return _build_event_handoff(raw, policy, preview_limit)
    raise ValueError("unknown entry {0!r}; expected one of {1}".format(entry, ENTRIES))


def parse_handoff_file(
    file,
    *,
    entry=ENTRY_DOM,
    forbid_dtd=False,
    forbid_entities=True,
    forbid_external=True,
    preview_limit=DEFAULT_PREVIEW_LIMIT,
):
    """Parse a file name, path-like object, or binary file object.

    This mirrors the ``parse``/``parseFile`` side of the DOM entry where a
    ``str`` argument is a file name.
    """
    raw = _read_binary_file(file)
    policy = SafetyPolicy(
        forbid_dtd=forbid_dtd,
        forbid_entities=forbid_entities,
        forbid_external=forbid_external,
    )
    if entry == ENTRY_DOM:
        return _build_dom_handoff(raw, raw, policy, preview_limit)
    if entry == ENTRY_EVENTS:
        return _build_event_handoff(raw, policy, preview_limit)
    raise ValueError("unknown entry {0!r}; expected one of {1}".format(entry, ENTRIES))


def merge_handoff(handoff):
    """Formal merge gate for a single handoff.

    Returns the handoff when its event stream completed; raises
    :class:`HandoffRejected` for preview-only results.
    """
    return handoff.require_complete()


class HandoffLedger:
    """Registry and formal merge ledger for reusable safe-parse conclusions.

    Completed handoffs are keyed by ``(source summary fingerprint,
    effective policy fingerprint)``.  The same source parsed through the
    DOM or event entry under the same policy reuses one conclusion.  Preview
    handoffs are rejected by :meth:`merge` and never enter the registry.
    """

    def __init__(self):
        self._conclusions = {}
        self.records = []

    def __len__(self):
        return len(self._conclusions)

    def conclusion_for(self, source, policy):
        """Return the canonical completed conclusion for source and policy."""
        if isinstance(source, SourceSummary):
            source_key = source.fingerprint()
        elif isinstance(source, (bytes, bytearray)):
            source_key = SourceSummary.of_bytes(source).fingerprint()
        else:
            raise TypeError(
                "source must be a SourceSummary or bytes, got {0!r}".format(type(source))
            )
        effective_policy = SafetyPolicy.from_mapping(policy)
        key = (source_key, effective_policy.fingerprint())
        return self._conclusions.get(key)

    def admit(self, handoff, expected_policy=None):
        """Validate and register/reuse a handoff; return its MergeRecord."""
        handoff.require_complete()
        if expected_policy is not None:
            required = SafetyPolicy.from_mapping(expected_policy)
            if required.fingerprint() != handoff.policy.fingerprint():
                raise HandoffRejected(
                    "handoff policy {0!r} does not match required policy "
                    "{1!r}".format(handoff.policy.fingerprint(), required.fingerprint()),
                    handoff=handoff,
                )
        key = handoff.conclusion_key
        existing = self._conclusions.get(key)
        if existing is None:
            self._conclusions[key] = handoff
            record = MergeRecord(action="registered", key=key, conclusion=handoff, reused=False)
        else:
            record = MergeRecord(action="reused", key=key, conclusion=existing, reused=True)
        self.records.append(record)
        return record

    def merge(self, handoff, expected_policy=None):
        """Formal merge: admit the handoff and return the canonical conclusion."""
        return self.admit(handoff, expected_policy=expected_policy).conclusion


def admit_source(
    ledger,
    source,
    *,
    entry=ENTRY_DOM,
    forbid_dtd=False,
    forbid_entities=True,
    forbid_external=True,
    preview_limit=DEFAULT_PREVIEW_LIMIT,
    expected_policy=None,
):
    """Parse a source and run the formal merge in one platform workflow.

    Complete parses are registered in (or reused from) ``ledger``.  An
    interrupted stream yields a preview handoff from :func:`parse_handoff`;
    the merge raises :class:`HandoffRejected` whose ``handoff`` attribute
    still exposes the partial preview.
    """
    handoff = parse_handoff(
        source,
        entry=entry,
        forbid_dtd=forbid_dtd,
        forbid_entities=forbid_entities,
        forbid_external=forbid_external,
        preview_limit=preview_limit,
    )
    return ledger.merge(handoff, expected_policy=expected_policy)


__all__ = [
    "ENTRY_DOM",
    "ENTRY_EVENTS",
    "ENTRIES",
    "DEFAULT_PREVIEW_LIMIT",
    "HandoffStatus",
    "HandoffRejected",
    "SourceSummary",
    "SafetyPolicy",
    "EventObservation",
    "MergeRecord",
    "ParseHandoff",
    "HandoffResult",
    "dom_element_text",
    "dom_attributes",
    "parse_handoff",
    "parse_handoff_file",
    "merge_handoff",
    "HandoffLedger",
    "admit_source",
]
