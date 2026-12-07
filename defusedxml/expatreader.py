# defusedxml
#
# Copyright (c) 2013 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Defused xml.sax.expatreader
"""
from __future__ import print_function, absolute_import

from xml.sax.expatreader import ExpatParser as _ExpatParser

from .common import DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden
from .policy import UNSET as _POLICY_UNSET, coerce_policy, current_policy

__origin__ = "xml.sax.expatreader"


class DefusedExpatParser(_ExpatParser):
    """Defused SAX driver for the pyexpat C module."""

    def __init__(
        self,
        namespaceHandling=0,
        bufsize=2**16 - 20,
        forbid_dtd=_POLICY_UNSET,
        forbid_entities=_POLICY_UNSET,
        forbid_external=_POLICY_UNSET,
        policy=None,
        material_category=None,
        category=None,
    ):
        super().__init__(namespaceHandling, bufsize)
        bound_policy = coerce_policy(
            policy,
            category=material_category if material_category is not None else category,
        )
        if bound_policy is None:
            # Inherit the active material policy context.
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
        raise ExternalReferenceForbidden(
            context, base, sysid, pubid, policy=self.policy
        )

    def reset(self):
        super().reset()
        parser = self._parser
        if self.forbid_dtd:
            parser.StartDoctypeDeclHandler = self.defused_start_doctype_decl
        if self.forbid_entities:
            parser.EntityDeclHandler = self.defused_entity_decl
            parser.UnparsedEntityDeclHandler = self.defused_unparsed_entity_decl
        if self.forbid_external:
            parser.ExternalEntityRefHandler = self.defused_external_entity_ref_handler


def create_parser(*args, **kwargs):
    return DefusedExpatParser(*args, **kwargs)
