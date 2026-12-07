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
from xml.etree.ElementTree import ParseError
from xml.etree.ElementTree import TreeBuilder as _TreeBuilder
from xml.etree.ElementTree import parse as _parse
from xml.etree.ElementTree import tostring

import importlib


from .common import DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden
from .policy import (
    UNSET as _POLICY_UNSET,
    MaterialPolicy,
    Policy,
    ParsePolicy,
    MaterialCategory,
    MaterialMetadata,
    PolicyContext,
    MaterialPolicyContext,
    policy_context,
    material_policy,
    material_policy_context,
    material_context,
    policy_scope,
    material_scope,
    bind_policy,
    bind_material_policy,
    current_policy,
    get_current_policy,
    active_policy,
    coerce_policy,
    resolve_policy,
    register_policy,
    register_material_policy,
    policy_for,
    policy_for_category,
    STRICT_POLICY,
    STRICT,
    COMPAT_POLICY,
    COMPAT,
    LEGACY_TEMPLATE_POLICY,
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
        forbid_dtd=_POLICY_UNSET,
        forbid_entities=_POLICY_UNSET,
        forbid_external=_POLICY_UNSET,
        policy=None,
        material_category=None,
        category=None,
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

        bound_policy = coerce_policy(
            policy,
            category=material_category if material_category is not None else category,
        )
        if bound_policy is None:
            # No explicit policy argument: inherit the active material policy
            # context (which is also what makes iterparse use the same policy).
            bound_policy = current_policy()
        self.policy = bound_policy

        if bound_policy is not None:
            self.forbid_dtd = (
                bound_policy.forbid_dtd
                if forbid_dtd is _POLICY_UNSET
                else forbid_dtd
            )
            self.forbid_entities = (
                bound_policy.forbid_entities
                if forbid_entities is _POLICY_UNSET
                else forbid_entities
            )
            self.forbid_external = (
                bound_policy.forbid_external
                if forbid_external is _POLICY_UNSET
                else forbid_external
            )
        else:
            # No policy context: keep the historical strict defaults.
            self.forbid_dtd = False if forbid_dtd is _POLICY_UNSET else forbid_dtd
            self.forbid_entities = (
                True if forbid_entities is _POLICY_UNSET else forbid_entities
            )
            self.forbid_external = (
                True if forbid_external is _POLICY_UNSET else forbid_external
            )
        parser = self.parser
        if self.forbid_dtd:
            parser.StartDoctypeDeclHandler = self.defused_start_doctype_decl
        if self.forbid_entities:
            parser.EntityDeclHandler = self.defused_entity_decl
            parser.UnparsedEntityDeclHandler = self.defused_unparsed_entity_decl
        if self.forbid_external:
            parser.ExternalEntityRefHandler = self.defused_external_entity_ref_handler

    def defused_start_doctype_decl(self, name, sysid, pubid, has_internal_subset):
        raise DTDForbidden(name, sysid, pubid, policy=self.policy)

    def defused_entity_decl(
        self, name, is_parameter_entity, value, base, sysid, pubid, notation_name
    ):
        raise EntitiesForbidden(
            name, value, base, sysid, pubid, notation_name, policy=self.policy
        )

    def defused_unparsed_entity_decl(self, name, base, sysid, pubid, notation_name):
        # expat 1.2
        raise EntitiesForbidden(
            name, None, base, sysid, pubid, notation_name, policy=self.policy
        )  # pragma: no cover

    def defused_external_entity_ref_handler(self, context, base, sysid, pubid):
        raise ExternalReferenceForbidden(context, base, sysid, pubid, policy=self.policy)


# aliases
# XMLParse is a typo, keep it for backwards compatibility
XMLTreeBuilder = XMLParse = XMLParser = DefusedXMLParser


def parse(
    source,
    parser=None,
    forbid_dtd=_POLICY_UNSET,
    forbid_entities=_POLICY_UNSET,
    forbid_external=_POLICY_UNSET,
    policy=None,
    material_category=None,
    category=None,
):
    if parser is None:
        parser = DefusedXMLParser(
            target=_TreeBuilder(),
            forbid_dtd=forbid_dtd,
            forbid_entities=forbid_entities,
            forbid_external=forbid_external,
            policy=policy,
            material_category=material_category,
            category=category,
        )
    return _parse(source, parser)


def iterparse(
    source,
    events=None,
    parser=None,
    forbid_dtd=_POLICY_UNSET,
    forbid_entities=_POLICY_UNSET,
    forbid_external=_POLICY_UNSET,
    policy=None,
    material_category=None,
    category=None,
):
    if parser is None:
        parser = DefusedXMLParser(
            target=_TreeBuilder(),
            forbid_dtd=forbid_dtd,
            forbid_entities=forbid_entities,
            forbid_external=forbid_external,
            policy=policy,
            material_category=material_category,
            category=category,
        )
    return _iterparse(source, events, parser)


def fromstring(
    text,
    forbid_dtd=_POLICY_UNSET,
    forbid_entities=_POLICY_UNSET,
    forbid_external=_POLICY_UNSET,
    policy=None,
    material_category=None,
    category=None,
):
    parser = DefusedXMLParser(
        target=_TreeBuilder(),
        forbid_dtd=forbid_dtd,
        forbid_entities=forbid_entities,
        forbid_external=forbid_external,
        policy=policy,
        material_category=material_category,
        category=category,
    )
    parser.feed(text)
    return parser.close()


XML = fromstring


def fromstringlist(
    sequence,
    forbid_dtd=_POLICY_UNSET,
    forbid_entities=_POLICY_UNSET,
    forbid_external=_POLICY_UNSET,
    policy=None,
    material_category=None,
    category=None,
):
    parser = DefusedXMLParser(
        target=_TreeBuilder(),
        forbid_dtd=forbid_dtd,
        forbid_entities=forbid_entities,
        forbid_external=forbid_external,
        policy=policy,
        material_category=material_category,
        category=category,
    )
    for text in sequence:
        parser.feed(text)
    return parser.close()


__all__ = [
    "ParseError",
    "XML",
    "XMLParse",
    "XMLParser",
    "XMLTreeBuilder",
    "fromstring",
    "fromstringlist",
    "iterparse",
    "parse",
    "tostring",
    "MaterialPolicy",
    "Policy",
    "ParsePolicy",
    "MaterialCategory",
    "MaterialMetadata",
    "PolicyContext",
    "MaterialPolicyContext",
    "policy_context",
    "material_policy",
    "material_policy_context",
    "material_context",
    "policy_scope",
    "material_scope",
    "bind_policy",
    "bind_material_policy",
    "current_policy",
    "get_current_policy",
    "active_policy",
    "coerce_policy",
    "resolve_policy",
    "register_policy",
    "register_material_policy",
    "policy_for",
    "policy_for_category",
    "STRICT_POLICY",
    "STRICT",
    "COMPAT_POLICY",
    "COMPAT",
    "LEGACY_TEMPLATE_POLICY",
]
