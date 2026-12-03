# -*- coding: utf-8 -*-

"""Redaction / public-view API under the redaction module name.

The canonical implementation lives in signedjson.public_view.  This module
re-exports the full API and adds the redaction-oriented helpers
redact_json and redact_signed_object.
"""

from typing import Any, Mapping, Tuple, Union

from signedjson.public_view import (
    PurposeList,
    apply_purpose,
    source_protected_object,
)
from signedjson.public_view import *  # noqa: F401,F403

JsonDict = dict


def redact_json(
    payload: JsonDict, purpose: Union[PurposeList, Mapping[str, Any]]
) -> Tuple[JsonDict, list]:
    """Project a JSON payload through a purpose list.

    Returns the pair (redacted_projection, dispositions).  This is the raw
    redaction step; the result is not a signed object.  Wrap it with
    create_public_view to obtain a verifiable public view.
    """
    return apply_purpose(payload, purpose)


def redact_signed_object(
    source: JsonDict, purpose: Union[PurposeList, Mapping[str, Any]]
) -> Tuple[JsonDict, list]:
    """Redact the protected payload of an existing signedjson object.

    The returned projection deliberately contains summary markers and no
    signature envelope; it must never be presented as the original signed
    object.  Use build_public_view / create_public_view for the marked,
    re-signed public view.
    """
    return apply_purpose(source_protected_object(source), purpose)


__all__ = ["redact_json", "redact_signed_object"]
