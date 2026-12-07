# defusedxml
#
# Copyright (c) 2013-2026 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Alias module for material-category parser policies.

The canonical implementation lives in defusedxml.policy; this module is
provided as a stable import path for callers that refer to the policy
profiles as a collection of policies.
"""
from .policy import *  # noqa: F401,F403
from .policy import (  # noqa: F401
    COMPAT_POLICY,
    STRICT_POLICY,
    MaterialCategory,
    MaterialPolicy,
    PolicyContext,
    policy_context,
)

__origin__ = "defusedxml.policy"
