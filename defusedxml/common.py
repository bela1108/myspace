# defusedxml
#
# Copyright (c) 2013-2020 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Common constants, exceptions and helper functions
"""
import sys
import xml.parsers.expat
from typing import NamedTuple, Optional
from xml.etree.ElementTree import ParseError as _ElementTreeParseError
from xml.parsers.expat import ExpatError as _ExpatError
from xml.sax import SAXParseException as _SAXParseException

PY3 = True

# Fail early when pyexpat is not installed correctly
if not hasattr(xml.parsers.expat, "ParserCreate"):
    raise ImportError("pyexpat")  # pragma: no cover


class DefusedXmlException(ValueError):
    """Base exception"""

    def __repr__(self):
        return str(self)


class DTDForbidden(DefusedXmlException):
    """Document type definition is forbidden"""

    def __init__(self, name, sysid, pubid):
        super().__init__()
        self.name = name
        self.sysid = sysid
        self.pubid = pubid

    def __str__(self):
        tpl = "DTDForbidden(name='{}', system_id={!r}, public_id={!r})"
        return tpl.format(self.name, self.sysid, self.pubid)


class EntitiesForbidden(DefusedXmlException):
    """Entity definition is forbidden"""

    def __init__(self, name, value, base, sysid, pubid, notation_name):
        super().__init__()
        self.name = name
        self.value = value
        self.base = base
        self.sysid = sysid
        self.pubid = pubid
        self.notation_name = notation_name

    def __str__(self):
        tpl = "EntitiesForbidden(name='{}', system_id={!r}, public_id={!r})"
        return tpl.format(self.name, self.sysid, self.pubid)


class ExternalReferenceForbidden(DefusedXmlException):
    """Resolving an external reference is forbidden"""

    def __init__(self, context, base, sysid, pubid):
        super().__init__()
        self.context = context
        self.base = base
        self.sysid = sysid
        self.pubid = pubid

    def __str__(self):
        tpl = "ExternalReferenceForbidden(system_id='{}', public_id={})"
        return tpl.format(self.sysid, self.pubid)


class NotSupportedError(DefusedXmlException):
    """The operation is not supported"""


class Decision:
    """Outcome categories recorded in :class:DecisionEvent records."""

    COMPLETED = "completed"
    RULE_TRIGGERED = "rule_triggered"
    HANDLER_STOPPED = "handler_stopped"
    INPUT_INCOMPLETE = "input_incomplete"
    PARSE_ERROR = "parse_error"


class DecisionEvent(NamedTuple):
    """Content-free record of a single parse decision.

    Events deliberately carry no source document content and no
    restricted field values (such as entity replacement text), so they
    are safe to stream into compliance logs.  The error field is only
    the exception class name, never the rendered exception message.
    """

    backend: str
    decision: str
    rule: Optional[str] = None
    error: Optional[str] = None


_RULE_BY_EXCEPTION = (
    (DTDForbidden, "dtd"),
    (EntitiesForbidden, "entities"),
    (ExternalReferenceForbidden, "external"),
)

_PARSE_ERROR_TYPES = (_ExpatError, _ElementTreeParseError, _SAXParseException)

# expat messages that indicate the input ended before the document was
# complete, as opposed to a well-formedness error in complete input.
_INCOMPLETE_MARKERS = (
    "no element found",
    "unclosed token",
    "partial character",
    "unclosed cdata section",
)


def _classify_exception(exc):
    for exc_type, rule in _RULE_BY_EXCEPTION:
        if isinstance(exc, exc_type):
            return Decision.RULE_TRIGGERED, rule
    if isinstance(exc, DefusedXmlException):
        return Decision.RULE_TRIGGERED, None
    if isinstance(exc, _PARSE_ERROR_TYPES):
        message = str(exc).lower()
        for marker in _INCOMPLETE_MARKERS:
            if marker in message:
                return Decision.INPUT_INCOMPLETE, None
        return Decision.PARSE_ERROR, None
    return Decision.HANDLER_STOPPED, None


def _event_for_exception(backend, exc):
    decision, rule = _classify_exception(exc)
    return DecisionEvent(backend, decision, rule, type(exc).__name__)


def _emit_decision(sink, event):
    append = getattr(sink, "append", None)
    if append is not None:
        append(event)
    else:
        sink(event)


def record_decisions(backend, sink, func):
    """Run func() and emit a DecisionEvent for the outcome.

    When sink is None the function is called directly and no events
    are produced.  Otherwise exactly one event is sent to the sink (a
    list-like object with append or a callable).  The original
    exception, if any, is re-raised unchanged so existing try/except
    logic and exception chaining keep working.
    """
    if sink is None:
        return func()
    try:
        result = func()
    except Exception as exc:
        _emit_decision(sink, _event_for_exception(backend, exc))
        raise
    _emit_decision(sink, DecisionEvent(backend, Decision.COMPLETED))
    return result


def guard_event_stream(backend, sink, iterator):
    """Wrap a streaming parse iterator with decision event emission."""
    if sink is None:
        return iterator

    def _guarded():
        try:
            for item in iterator:
                yield item
        except Exception as exc:
            _emit_decision(sink, _event_for_exception(backend, exc))
            raise
        _emit_decision(sink, DecisionEvent(backend, Decision.COMPLETED))

    return _guarded()


def _apply_defusing(defused_mod):
    assert defused_mod is sys.modules[defused_mod.__name__]
    stdlib_name = defused_mod.__origin__
    __import__(stdlib_name, {}, {}, ["*"])
    stdlib_mod = sys.modules[stdlib_name]
    stdlib_names = set(dir(stdlib_mod))
    for name, obj in vars(defused_mod).items():
        if name.startswith("_") or name not in stdlib_names:
            continue
        setattr(stdlib_mod, name, obj)
    return stdlib_mod
