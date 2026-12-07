# defusedxml
#
# Copyright (c) 2013-2026 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Alias module for the material-category policy context.

The canonical implementation lives in defusedxml.policy; this module is
provided as a stable import path for callers that refer to the feature as
a parsing context.
"""
from .policy import *  # noqa: F401,F403
from .policy import (  # noqa: F401
    COMPAT_POLICY,
    STRICT_POLICY,
    MaterialCategory,
    MaterialPolicy,
    MaterialMetadata,
    PolicyContext,
    current_policy,
    material_policy,
    policy_context,
    resolve_policy,
)

__origin__ = "defusedxml.policy"
