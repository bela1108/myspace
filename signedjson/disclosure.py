# -*- coding: utf-8 -*-

"""Disclosure / purpose-list API under the disclosure module name.

The canonical implementation lives in signedjson.public_view.
"""

from signedjson.public_view import *  # noqa: F401,F403
from signedjson.public_view import (  # noqa: F401
    FieldRule as DisclosureRule,
    PurposeList as DisclosurePolicy,
    PublicViewReport as DisclosureReport,
    build_public_view as build_disclosure_view,
    create_public_view as create_disclosure_view,
    purpose_list as disclosure_purpose_list,
    verify_public_view as verify_disclosure_view,
)

__all__ = [
    "DisclosureRule",
    "DisclosurePolicy",
    "DisclosureReport",
    "build_disclosure_view",
    "create_disclosure_view",
    "disclosure_purpose_list",
    "verify_disclosure_view",
]
