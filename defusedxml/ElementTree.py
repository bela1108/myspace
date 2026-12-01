# defusedxml
#
# Copyright (c) 2013-2020 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Defused xml.etree.ElementTree facade
"""
from __future__ import print_function, absolute_import

import sys
import warnings
import os
from xml.etree.ElementTree import ParseError
from xml.etree.ElementTree import TreeBuilder as _TreeBuilder
from xml.etree.ElementTree import ElementTree as _ElementTree
from xml.etree.ElementTree import parse as _parse
from xml.etree.ElementTree import tostring

import importlib


from .common import (
    Budget,
    BudgetCancelled,
    BudgetExceeded,
    CancellationError,
    Cancelled,
    DTDForbidden,
    EntitiesForbidden,
    ExternalReferenceForbidden,
    ParseBudget,
    ParseBudgetExceeded,
    ParseCancelled,
    ParseCancelledError,
    ParseQuota,
    ParseQuotaExceeded,
    Quota,
    QuotaCancelled,
    QuotaExceeded,
    QuotaExceededError,
    SharedBudget,
    SharedParseQuota,
    SharedQuota,
    SharedQuotaCancelled,
    SharedQuotaExceeded,
    SubBudget,
    SubQuota,
    _cancel_token_is_set,
    _resolve_budget,
)

__origin__ = "xml.etree.ElementTree"


def _get_py3_cls():
    """Python 3.3 hides the pure Python code but defusedxml requires it.

    The code is based on test.support.import_fresh_module().
    """
    pymodname = "xml.etree.ElementTree"
    cmodname = "_elementtree"

    pymod = sys.modules.pop(pymodname, None)
    cmod = sys.modules.pop(cmodname, None)

    sys.modules[cmodname] = None
    try:
        pure_pymod = importlib.import_module(pymodname)
    finally:
        # restore module
        sys.modules[pymodname] = pymod
        if cmod is not None:
            sys.modules[cmodname] = cmod
        else:
            sys.modules.pop(cmodname, None)
        # restore attribute on original package
        etree_pkg = sys.modules["xml.etree"]
        if pymod is not None:
            etree_pkg.ElementTree = pymod
        elif hasattr(etree_pkg, "ElementTree"):
            del etree_pkg.ElementTree

    _XMLParser = pure_pymod.XMLParser
    _iterparse = pure_pymod.iterparse
    # patch pure module to use ParseError from C extension
    pure_pymod.ParseError = ParseError

    return _XMLParser, _iterparse


_XMLParser, _iterparse = _get_py3_cls()

_sentinel = object()


class DefusedXMLParser(_XMLParser):
    def __init__(
        self,
        html=_sentinel,
        target=None,
        encoding=None,
        forbid_dtd=False,
        forbid_entities=True,
        forbid_external=True,
        quota=None,
        budget=None,
        sub_budget=None,
        cancel_token=None,
        cancellation_token=None,
        cancel_event=None,
        shared_quota=None,
    ):
        super().__init__(target=target, encoding=encoding)
        if html is not _sentinel:
            # the 'html' argument has been deprecated and ignored in all
            # supported versions of Python. Python 3.8 finally removed it.
            if html:
                raise TypeError("'html=True' is no longer supported.")
            else:
                warnings.warn(
                    "'html' keyword argument is no longer supported. Pass "
                    "in arguments as keyword arguments.",
                    category=DeprecationWarning,
                )

        self.forbid_dtd = forbid_dtd
        self.forbid_entities = forbid_entities
        self.forbid_external = forbid_external
        self._configure_limits(
            quota=quota,
            budget=budget,
            sub_budget=sub_budget,
            cancel_token=cancel_token,
            cancellation_token=cancellation_token,
            cancel_event=cancel_event,
            shared_quota=shared_quota,
        )
        parser = self.parser
        if self.forbid_dtd:
            parser.StartDoctypeDeclHandler = self.defused_start_doctype_decl
        if self.forbid_entities:
            parser.EntityDeclHandler = self.defused_entity_decl
            parser.UnparsedEntityDeclHandler = self.defused_unparsed_entity_decl
        if self.forbid_external:
            parser.ExternalEntityRefHandler = self.defused_external_entity_ref_handler

    def _configure_limits(
        self,
        quota=None,
        budget=None,
        sub_budget=None,
        cancel_token=None,
        cancellation_token=None,
        cancel_event=None,
        shared_quota=None,
    ):
        if shared_quota is not None:
            if quota is not None:
                raise TypeError("pass either quota or shared_quota, not both")
            quota = shared_quota
        if cancellation_token is not None:
            if cancel_token is not None:
                raise TypeError("pass either cancel_token or cancellation_token, not both")
            cancel_token = cancellation_token
        if cancel_event is not None:
            if cancel_token is not None:
                raise TypeError("pass either cancel_token or cancel_event, not both")
            cancel_token = cancel_event
        spec = sub_budget if sub_budget is not None else budget
        if quota is not None or spec is not None:
            self._budget = _resolve_budget(quota, spec)
        else:
            self._budget = getattr(self, "_budget", None)
        self._cancel_token = cancel_token
        self._limited = self._budget is not None or cancel_token is not None

    def _check_limits(self):
        budget = getattr(self, "_budget", None)
        token = getattr(self, "_cancel_token", None)
        if budget is not None:
            budget.check_cancelled(token)
        elif _cancel_token_is_set(token):
            raise ParseCancelled(reason=getattr(token, "reason", None))

    def feed(self, data):
        budget = getattr(self, "_budget", None)
        if budget is not None or getattr(self, "_cancel_token", None) is not None:
            self._check_limits()
            if budget is not None:
                budget.consume(len(data))
        super().feed(data)

    def close(self):
        if getattr(self, "_limited", False):
            self._check_limits()
        return super().close()

    def defused_start_doctype_decl(self, name, sysid, pubid, has_internal_subset):
        raise DTDForbidden(name, sysid, pubid)

    def defused_entity_decl(
        self, name, is_parameter_entity, value, base, sysid, pubid, notation_name
    ):
        raise EntitiesForbidden(name, value, base, sysid, pubid, notation_name)

    def defused_unparsed_entity_decl(self, name, base, sysid, pubid, notation_name):
        # expat 1.2
        raise EntitiesForbidden(name, None, base, sysid, pubid, notation_name)  # pragma: no cover

    def defused_external_entity_ref_handler(self, context, base, sysid, pubid):
        raise ExternalReferenceForbidden(context, base, sysid, pubid)


# aliases
# XMLParse is a typo, keep it for backwards compatibility
XMLTreeBuilder = XMLParse = XMLParser = DefusedXMLParser


def _feed_text(parser, text, chunk_size=4096):
    if not getattr(parser, "_limited", False):
        parser.feed(text)
        return
    if isinstance(text, (bytes, str)):
        for offset in range(0, len(text), chunk_size):
            parser.feed(text[offset : offset + chunk_size])
    else:
        parser.feed(text)


def parse(
    source,
    parser=None,
    forbid_dtd=False,
    forbid_entities=True,
    forbid_external=True,
    quota=None,
    budget=None,
    sub_budget=None,
    cancel_token=None,
    cancellation_token=None,
    cancel_event=None,
    shared_quota=None,
):
    if parser is None:
        parser = DefusedXMLParser(
            target=_TreeBuilder(),
            forbid_dtd=forbid_dtd,
            forbid_entities=forbid_entities,
            forbid_external=forbid_external,
            quota=quota,
            budget=budget,
            sub_budget=sub_budget,
            cancel_token=cancel_token,
            cancellation_token=cancellation_token,
            cancel_event=cancel_event,
            shared_quota=shared_quota,
        )
    elif (
        quota is not None
        or budget is not None
        or sub_budget is not None
        or cancel_token is not None
        or cancellation_token is not None
        or cancel_event is not None
    ):
        parser._configure_limits(
            quota=quota,
            budget=budget,
            sub_budget=sub_budget,
            cancel_token=cancel_token,
            cancellation_token=cancellation_token,
            cancel_event=cancel_event,
            shared_quota=shared_quota,
        )
    if getattr(parser, "_limited", False):
        close_source = isinstance(source, (str, bytes, os.PathLike))
        stream = open(source, "rb") if close_source else source
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                parser.feed(chunk)
        finally:
            if close_source:
                stream.close()
        return _ElementTree(parser.close())
    return _parse(source, parser)


def iterparse(
    source,
    events=None,
    parser=None,
    forbid_dtd=False,
    forbid_entities=True,
    forbid_external=True,
    quota=None,
    budget=None,
    sub_budget=None,
    cancel_token=None,
    cancellation_token=None,
    cancel_event=None,
    shared_quota=None,
):
    if parser is None:
        parser = DefusedXMLParser(
            target=_TreeBuilder(),
            forbid_dtd=forbid_dtd,
            forbid_entities=forbid_entities,
            forbid_external=forbid_external,
            quota=quota,
            budget=budget,
            sub_budget=sub_budget,
            cancel_token=cancel_token,
            cancellation_token=cancellation_token,
            cancel_event=cancel_event,
            shared_quota=shared_quota,
        )
    elif (
        quota is not None
        or budget is not None
        or sub_budget is not None
        or cancel_token is not None
        or cancellation_token is not None
        or cancel_event is not None
    ):
        parser._configure_limits(
            quota=quota,
            budget=budget,
            sub_budget=sub_budget,
            cancel_token=cancel_token,
            cancellation_token=cancellation_token,
            cancel_event=cancel_event,
            shared_quota=shared_quota,
        )
    return _iterparse(source, events, parser)


def fromstring(
    text,
    forbid_dtd=False,
    forbid_entities=True,
    forbid_external=True,
    quota=None,
    budget=None,
    sub_budget=None,
    cancel_token=None,
    cancellation_token=None,
    cancel_event=None,
    shared_quota=None,
):
    parser = DefusedXMLParser(
        target=_TreeBuilder(),
        forbid_dtd=forbid_dtd,
        forbid_entities=forbid_entities,
        forbid_external=forbid_external,
        quota=quota,
        budget=budget,
        sub_budget=sub_budget,
        cancel_token=cancel_token,
        cancellation_token=cancellation_token,
        cancel_event=cancel_event,
        shared_quota=shared_quota,
    )
    _feed_text(parser, text)
    return parser.close()


XML = fromstring


def fromstringlist(
    sequence,
    forbid_dtd=False,
    forbid_entities=True,
    forbid_external=True,
    quota=None,
    budget=None,
    sub_budget=None,
    cancel_token=None,
    cancellation_token=None,
    cancel_event=None,
    shared_quota=None,
):
    parser = DefusedXMLParser(
        target=_TreeBuilder(),
        forbid_dtd=forbid_dtd,
        forbid_entities=forbid_entities,
        forbid_external=forbid_external,
        quota=quota,
        budget=budget,
        sub_budget=sub_budget,
        cancel_token=cancel_token,
        cancellation_token=cancellation_token,
        cancel_event=cancel_event,
        shared_quota=shared_quota,
    )
    for text in sequence:
        _feed_text(parser, text)
    return parser.close()


__all__ = [
    "ParseError",
    "Budget",
    "BudgetCancelled",
    "BudgetExceeded",
    "CancellationError",
    "Cancelled",
    "ParseBudget",
    "ParseBudgetExceeded",
    "ParseCancelled",
    "ParseCancelledError",
    "ParseQuota",
    "ParseQuotaExceeded",
    "Quota",
    "QuotaCancelled",
    "QuotaExceeded",
    "QuotaExceededError",
    "SharedBudget",
    "SharedParseQuota",
    "SharedQuota",
    "SharedQuotaCancelled",
    "SharedQuotaExceeded",
    "SubBudget",
    "SubQuota",
    "XML",
    "XMLParse",
    "XMLParser",
    "XMLTreeBuilder",
    "fromstring",
    "fromstringlist",
    "iterparse",
    "parse",
    "tostring",
]
