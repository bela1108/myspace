# -*- coding: utf-8 -*-

"""Compatibility alias for the signedjson.public_view module.

The canonical implementation lives in signedjson.public_view; this module
re-exports its full public API for callers that prefer the publicview name.
"""

from signedjson.public_view import *  # noqa: F401,F403
from signedjson.public_view import (  # noqa: F401
    PublicViewReport,
    PurposeList,
    build_public_view,
    check_public_view,
    create_public_view,
    purpose_list,
    verify_public_view,
)

__all__ = [
    "PublicViewReport",
    "PurposeList",
    "build_public_view",
    "check_public_view",
    "create_public_view",
    "purpose_list",
    "verify_public_view",
]
