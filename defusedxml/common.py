# defusedxml
#
# Copyright (c) 2013-2020 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Common constants, exceptions and helper functions
"""
import sys
import xml.parsers.expat

PY3 = True

# Fail early when pyexpat is not installed correctly
if not hasattr(xml.parsers.expat, "ParserCreate"):
    raise ImportError("pyexpat")  # pragma: no cover


class DefusedXmlException(ValueError):
    """Base exception"""

    def __init__(self, *args, policy=None, category=None, **kwargs):
        super().__init__(*args, **kwargs)
        # The parser that raises the error attaches the applicable material
        # policy so the rejection reason can locate the active policy and
        # material category.  Without a bound context the historical message
        # format is preserved exactly.
        if policy is not None and not isinstance(policy, str):
            self.policy = policy
            self.policy_name = getattr(policy, "name", None)
            if category is None:
                category = getattr(policy, "material_category", None)
        else:
            self.policy = policy
            self.policy_name = policy if isinstance(policy, str) else None
        self.material_category = category
        self.category = category

    def _policy_suffix(self):
        parts = []
        if self.policy_name:
            parts.append("policy={!r}".format(self.policy_name))
        if self.material_category:
            parts.append("material_category={!r}".format(self.material_category))
        if not parts:
            return ""
        return " [{}]".format(", ".join(parts))

    def __repr__(self):
        return str(self)


class DTDForbidden(DefusedXmlException):
    """Document type definition is forbidden"""

    def __init__(self, name, sysid, pubid, policy=None, category=None):
        super().__init__(policy=policy, category=category)
        self.name = name
        self.sysid = sysid
        self.pubid = pubid

    def __str__(self):
        tpl = "DTDForbidden(name='{}', system_id={!r}, public_id={!r})"
        return tpl.format(self.name, self.sysid, self.pubid) + self._policy_suffix()


class EntitiesForbidden(DefusedXmlException):
    """Entity definition is forbidden"""

    def __init__(
        self,
        name,
        value,
        base,
        sysid,
        pubid,
        notation_name,
        policy=None,
        category=None,
    ):
        super().__init__(policy=policy, category=category)
        self.name = name
        self.value = value
        self.base = base
        self.sysid = sysid
        self.pubid = pubid
        self.notation_name = notation_name

    def __str__(self):
        tpl = "EntitiesForbidden(name='{}', system_id={!r}, public_id={!r})"
        return tpl.format(self.name, self.sysid, self.pubid) + self._policy_suffix()


class ExternalReferenceForbidden(DefusedXmlException):
    """Resolving an external reference is forbidden"""

    def __init__(self, context, base, sysid, pubid, policy=None, category=None):
        super().__init__(policy=policy, category=category)
        self.context = context
        self.base = base
        self.sysid = sysid
        self.pubid = pubid

    def __str__(self):
        tpl = "ExternalReferenceForbidden(system_id='{}', public_id={})"
        return tpl.format(self.sysid, self.pubid) + self._policy_suffix()


class NotSupportedError(DefusedXmlException):
    """The operation is not supported"""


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


# Material-category policy context, re-exported here so callers can import
# the policy API from the common module alongside the exception types.
from .policy import (  # noqa: E402
    COMPAT_POLICY,
    STRICT_POLICY,
    MaterialCategory,
    MaterialPolicy,
    PolicyContext,
    current_policy,
    material_policy,
    policy_context,
)
