# defusedxml
#
# Copyright (c) 2013 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Defuse XML bomb denial of service vulnerabilities
"""
from __future__ import print_function, absolute_import

import warnings

from .common import (
    DefusedXmlException,
    DTDForbidden,
    EntitiesForbidden,
    ExternalReferenceForbidden,
    NotSupportedError,
    _apply_defusing,
)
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
    DEFAULT_POLICY,
    STRICT_POLICY,
    STRICT,
    STRICT_ALL_POLICY,
    STRICT_ALL,
    COMPAT_POLICY,
    COMPATIBILITY_POLICY,
    LEGACY_TEMPLATE_POLICY,
    TEMPLATE_COMPAT_POLICY,
    COMPAT,
    COMPATIBILITY,
)


def defuse_stdlib():
    """Monkey patch and defuse all stdlib packages

    :warning: The monkey patch is an EXPERIMENTAL feature.
    """
    defused = {}

    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=DeprecationWarning, module="defusedxml")
        from . import cElementTree
    from . import ElementTree
    from . import minidom
    from . import pulldom
    from . import sax
    from . import expatbuilder
    from . import expatreader
    from . import xmlrpc

    xmlrpc.monkey_patch()
    defused[xmlrpc] = None

    defused_mods = [
        cElementTree,
        ElementTree,
        minidom,
        pulldom,
        sax,
        expatbuilder,
        expatreader,
    ]

    for defused_mod in defused_mods:
        stdlib_mod = _apply_defusing(defused_mod)
        defused[defused_mod] = stdlib_mod

    return defused


__version__ = "0.8.0rc2"

__all__ = [
    "DefusedXmlException",
    "DTDForbidden",
    "EntitiesForbidden",
    "ExternalReferenceForbidden",
    "NotSupportedError",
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
    "DEFAULT_POLICY",
    "STRICT_POLICY",
    "STRICT",
    "STRICT_ALL_POLICY",
    "STRICT_ALL",
    "COMPAT_POLICY",
    "COMPATIBILITY_POLICY",
    "LEGACY_TEMPLATE_POLICY",
    "TEMPLATE_COMPAT_POLICY",
    "COMPAT",
    "COMPATIBILITY",
]
