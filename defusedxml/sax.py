# defusedxml
#
# Copyright (c) 2013 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Defused xml.sax
"""
from __future__ import print_function, absolute_import

from xml.sax import InputSource as _InputSource
from xml.sax import ErrorHandler as _ErrorHandler

from . import expatreader
from .policy import UNSET as _POLICY_UNSET
from .policy import (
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

__origin__ = "xml.sax"


def parse(
    source,
    handler,
    errorHandler=_ErrorHandler(),
    forbid_dtd=_POLICY_UNSET,
    forbid_entities=_POLICY_UNSET,
    forbid_external=_POLICY_UNSET,
    policy=None,
    material_category=None,
    category=None,
):
    parser = make_parser(
        forbid_dtd=forbid_dtd,
        forbid_entities=forbid_entities,
        forbid_external=forbid_external,
        policy=policy,
        material_category=material_category,
        category=category,
    )
    parser.setContentHandler(handler)
    parser.setErrorHandler(errorHandler)
    parser.parse(source)


def parseString(
    string,
    handler,
    errorHandler=_ErrorHandler(),
    forbid_dtd=_POLICY_UNSET,
    forbid_entities=_POLICY_UNSET,
    forbid_external=_POLICY_UNSET,
    policy=None,
    material_category=None,
    category=None,
):
    from io import BytesIO

    if errorHandler is None:
        errorHandler = _ErrorHandler()
    parser = make_parser(
        forbid_dtd=forbid_dtd,
        forbid_entities=forbid_entities,
        forbid_external=forbid_external,
        policy=policy,
        material_category=material_category,
        category=category,
    )
    parser.setContentHandler(handler)
    parser.setErrorHandler(errorHandler)

    inpsrc = _InputSource()
    inpsrc.setByteStream(BytesIO(string))
    parser.parse(inpsrc)


def make_parser(parser_list=[], **kwargs):
    return expatreader.create_parser(**kwargs)
