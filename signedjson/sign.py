# -*- coding: utf-8 -*-

# Copyright 2014 OpenMarket Ltd
# Copyright 2020 The Matrix.org Foundation C.I.C
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.


import copy
import logging
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple, Union

from canonicaljson import encode_canonical_json
from unpaddedbase64 import decode_base64, encode_base64

from signedjson.key import SUPPORTED_ALGORITHMS
from signedjson.types import SigningKey, VerifyKey

logger = logging.getLogger(__name__)

JsonDict = Dict[str, Any]


def sign_json(json_object, signature_name, signing_key):
    # type: (JsonDict, str, SigningKey) -> JsonDict
    """Sign the JSON object. Stores the signature in json_object["signatures"].

    Args:
        json_object (dict): The JSON object to sign.
        signature_name (str): The name of the signing entity.
        signing_key (syutil.crypto.SigningKey): The key to sign the JSON with.

    Returns:
        The modified, signed JSON object."""

    signatures = json_object.pop("signatures", {})
    unsigned = json_object.pop("unsigned", None)

    message_bytes = encode_canonical_json(json_object)
    signed = signing_key.sign(message_bytes)
    signature_base64 = encode_base64(signed.signature)

    key_id = "%s:%s" % (signing_key.alg, signing_key.version)
    signatures.setdefault(signature_name, {})[key_id] = signature_base64

    # logger.debug("SIGNING: %s %s %s", signature_name, key_id, message_bytes)

    json_object["signatures"] = signatures
    if unsigned is not None:
        json_object["unsigned"] = unsigned

    return json_object


def signature_ids(
    json_object, signature_name, supported_algorithms=SUPPORTED_ALGORITHMS
):
    # type: (JsonDict, str, Iterable[str]) -> List[str]
    """Does the JSON object have a signature for the given name?
    Args:
        json_object (dict): The JSON object to check.
        signature_name (str): The name of the signing entity to check for
        supported_algorithms (list of str): List of supported signature
            algorithms
    Returns:
        list of key identifier strings.
    """
    key_ids = json_object.get("signatures", {}).get(signature_name, {}).keys()
    return list(
        key_id for key_id in key_ids if key_id.split(":")[0] in supported_algorithms
    )


class SignatureVerifyException(Exception):
    """A signature could not be verified"""

    pass


def _normalise_path(path):
    # type: (Union[str, int, Sequence[Union[str, int]]]) -> Tuple[Union[str, int], ...]
    """Convert a field path into a tuple of keys/indexes."""
    if isinstance(path, (str, int)):
        return (path,)
    return tuple(path)


def _normalise_blacklist(blacklist):
    # type: (Any) -> List[Tuple[Union[str, int], ...]]
    """Normalise the accepted blacklist forms into a list of field paths.

    A string or a tuple is treated as a single path. A list, set or mapping
    is treated as a collection of paths. Use a list containing a tuple for
    nested paths, for example ``[("documents", 0, "handler")]``.
    """
    if blacklist is None:
        return []
    if isinstance(blacklist, Mapping):
        return [_normalise_path(path) for path in blacklist.keys()]
    if isinstance(blacklist, (str, int, tuple)):
        return [_normalise_path(blacklist)]
    return [_normalise_path(path) for path in blacklist]


def _remove_path(json_object, path):
    # type: (Any, Tuple[Union[str, int], ...]) -> None
    """Remove a path from a JSON value, if it exists."""
    if not path:
        return

    parent = json_object
    for part in path[:-1]:
        if isinstance(parent, dict):
            if part not in parent:
                return
            parent = parent[part]
        elif isinstance(parent, list):
            if not isinstance(part, int) or part < 0 or part >= len(parent):
                return
            parent = parent[part]
        else:
            return

    last = path[-1]
    if isinstance(parent, dict):
        parent.pop(last, None)
    elif isinstance(parent, list) and isinstance(last, int):
        if 0 <= last < len(parent):
            del parent[last]


def _signed_payload_copy(json_object, blacklist=None):
    # type: (JsonDict, Any) -> JsonDict
    """Return the part of a signed object covered by its signature.

    The original object is never modified. The blacklist is applied to this
    review copy before the protected payload is extracted.
    """
    payload = copy.deepcopy(json_object)
    payload.pop("signatures", None)
    payload.pop("unsigned", None)

    for path in _normalise_blacklist(blacklist):
        _remove_path(payload, path)

    return payload


def _iter_json_paths(value, prefix=()):
    # type: (Any, Tuple[Union[str, int], ...]) -> Iterable[Tuple[Tuple[Union[str, int], ...], Any]]
    """Yield ``(path, value)`` pairs for every leaf in a JSON value."""
    if isinstance(value, dict):
        if not value:
            if prefix:
                yield prefix, value
            return
        for key, item in value.items():
            for pair in _iter_json_paths(item, prefix + (key,)):
                yield pair
    elif isinstance(value, list):
        if not value:
            if prefix:
                yield prefix, value
            return
        for index, item in enumerate(value):
            for pair in _iter_json_paths(item, prefix + (index,)):
                yield pair
    else:
        yield prefix, value


def get_signed_json_scope(json_object, blacklist=None):
    # type: (JsonDict, Any) -> Dict[Tuple[Union[str, int], ...], Any]
    """Return the fields actually covered by the signature.

    The returned mapping is keyed by JSON paths (tuples of keys/indexes).
    ``signatures`` and ``unsigned`` are excluded, as are blacklisted paths.
    The input object is not modified.
    """
    payload = _signed_payload_copy(json_object, blacklist)
    return {path: value for path, value in _iter_json_paths(payload)}


def verify_signed_json(json_object, signature_name, verify_key, blacklist=None):
    # type: (JsonDict, str, VerifyKey, Any) -> None
    """Check a signature on a signed JSON object.

    Args:
        json_object: The signed JSON object to check.
        signature_name: The name of the signature to check.
        verify_key: The key to verify the signature.
        blacklist: Optional field paths to remove from the review copy before
            verification. The original object is left untouched.

    Raises:
        SignatureVerifyException: If the signature isn't valid
    """

    try:
        signatures = json_object["signatures"]
    except KeyError:
        raise SignatureVerifyException("No signatures on this object")

    key_id = "%s:%s" % (verify_key.alg, verify_key.version)

    try:
        signature_b64 = signatures[signature_name][key_id]
    except KeyError:
        raise SignatureVerifyException(
            "Missing signature for %s, %s" % (signature_name, key_id)
        )

    try:
        signature = decode_base64(signature_b64)
    except Exception:
        raise SignatureVerifyException(
            "Invalid signature base64 for %s, %s" % (signature_name, key_id)
        )

    message = encode_canonical_json(_signed_payload_copy(json_object, blacklist))

    # logger.debug("VERIFY: %s %s %s", signature_name, key_id, message)

    try:
        verify_key.verify(message, signature)
    except Exception as e:
        raise SignatureVerifyException(
            "Unable to verify signature for %s: %s %s"
            % (
                signature_name,
                type(e),
                e,
            )
        )
