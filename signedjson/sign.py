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
import hashlib
import logging
from collections.abc import Mapping as MappingABC
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from canonicaljson import encode_canonical_json
from unpaddedbase64 import decode_base64, encode_base64

from signedjson.key import SUPPORTED_ALGORITHMS
from signedjson.types import SigningKey, VerifyKey

logger = logging.getLogger(__name__)

JsonDict = Dict[str, Any]

# Optional keyword names which ask verify_signed_json for a VerifiedJson object.
_RETURN_VERIFIED_OPTIONS = (
    "return_verified",
    "return_verified_json",
    "return_verified_material",
    "return_material",
    "as_verified",
    "verified",
    "verified_json",
    "with_verified",
    "materialize",
    "optional",
)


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


def verify_signed_json(json_object, signature_name, verify_key, *args, **options):
    # type: (JsonDict, str, VerifyKey, Any, Any) -> Optional[VerifiedJson]
    """Check a signature on a signed JSON object.

    Args:
        json_object: The signed JSON object to check.
        signature_name: The name of the signature to check.
        verify_key: The key to verify the signature.
        options: Optional flags which select the verified-material interface.
            Passing any of return_verified, return_verified_json,
            return_verified_material, return_material, as_verified, verified,
            verified_json, with_verified, materialize or optional makes this
            function return a VerifiedJson. Otherwise it returns None, as
            before.

    Returns:
        None, or a VerifiedJson object when the verified-material interface is
        selected.

    Raises:
        SignatureVerifyException: If the signature isn't valid
        TypeError: If an unknown option is supplied
    """

    return_verified = False
    if args:
        if len(args) != 1 or not isinstance(args[0], bool):
            raise TypeError(
                "verify_signed_json accepts at most one optional boolean argument"
            )
        return_verified = args[0]
    for option in _RETURN_VERIFIED_OPTIONS:
        if options.pop(option, False):
            return_verified = True
    if options:
        raise TypeError(
            "Unknown options for verify_signed_json: %s" % ", ".join(sorted(options))
        )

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

    json_object_copy = dict(json_object)
    del json_object_copy["signatures"]
    json_object_copy.pop("unsigned", None)

    message = encode_canonical_json(json_object_copy)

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

    if return_verified:
        return VerifiedJson(
            payload=json_object_copy,
            unsigned=json_object.get("unsigned"),
            message=message,
            signatures=signatures,
            verified={signature_name: {key_id: signature_b64}},
            verify_keys={signature_name: {key_id: verify_key}},
        )

    return None


class VerifiedView(dict):
    """An independent, mutable view of a VerifiedJson.

    The view starts as a copy of the approved payload (plus unsigned data).
    Additions made to the view belong to that view only and never change the
    cached VerifiedJson.

    A view can also be called with annotations, which makes it convenient to
    use either as a dictionary or as a function:

        view = verified.view
        view["display_name"] = "..."

        annotated = verified.view(annotations={"display_name": "..."})
    """

    def __call__(self, annotations=None, top_level=False, **extra_annotations):
        # type: (Optional[Mapping], bool, Any) -> VerifiedView
        data = copy.deepcopy(dict(self))
        values = {}
        if annotations is not None:
            values.update(dict(annotations))
        if extra_annotations:
            values.update(extra_annotations)
        values = copy.deepcopy(values)
        if top_level:
            data.update(values)
        else:
            unsigned = data.setdefault("unsigned", {})
            unsigned.update(values)
        return VerifiedView(data)


class VerifiedJson(object):
    """Immutable approved material from a successfully verified signed JSON.

    A VerifiedJson deliberately separates three things which are easy to mix
    up when a plain dictionary is cached:

    * the verification input: the canonical bytes which were signed plus a
      private copy of the payload;
    * annotatable data: the original unsigned data and independent views which
      callers may decorate with display fields;
    * the cache identity: a stable, hashable tuple of content digest and the
      verified signature names/key ids.

    All dictionary properties return deep copies. Mutating a returned value
    therefore cannot change this object or the content seen by another
    consumer.
    """

    __slots__ = (
        "_payload",
        "_unsigned",
        "_has_unsigned",
        "_message",
        "_signatures",
        "_verified",
        "_verify_keys",
    )

    def __init__(self, payload, unsigned, message, signatures, verified, verify_keys):
        # type: (JsonDict, Optional[JsonDict], bytes, JsonDict, JsonDict, JsonDict) -> None
        self._payload = copy.deepcopy(payload)
        self._unsigned = copy.deepcopy(unsigned or {})
        self._has_unsigned = unsigned is not None
        self._message = bytes(message)
        self._signatures = copy.deepcopy(signatures)
        self._verified = {
            signature_name: dict(key_ids)
            for signature_name, key_ids in verified.items()
        }
        self._verify_keys = {
            signature_name: dict(key_ids)
            for signature_name, key_ids in verify_keys.items()
        }

    def _clone(self, verified=None, verify_keys=None):
        # type: (Optional[JsonDict], Optional[JsonDict]) -> VerifiedJson
        result = object.__new__(VerifiedJson)
        result._payload = copy.deepcopy(self._payload)
        result._unsigned = copy.deepcopy(self._unsigned)
        result._has_unsigned = self._has_unsigned
        result._message = self._message
        result._signatures = copy.deepcopy(self._signatures)
        source_verified = self._verified if verified is None else verified
        source_keys = self._verify_keys if verify_keys is None else verify_keys
        result._verified = {
            signature_name: dict(key_ids)
            for signature_name, key_ids in source_verified.items()
        }
        result._verify_keys = {
            signature_name: dict(key_ids)
            for signature_name, key_ids in source_keys.items()
        }
        return result

    @property
    def payload(self):
        # type: () -> JsonDict
        """A safe copy of the payload which the signature covered."""
        return copy.deepcopy(self._payload)

    @property
    def json(self):
        # type: () -> JsonDict
        """Alias for payload."""
        return self.payload

    @property
    def content(self):
        # type: () -> JsonDict
        """Alias for payload."""
        return self.payload

    @property
    def approved_json(self):
        # type: () -> JsonDict
        """Alias for payload."""
        return self.payload

    @property
    def verified_json(self):
        # type: () -> JsonDict
        """Alias for payload."""
        return self.payload

    @property
    def signing_input(self):
        # type: () -> JsonDict
        """Alias for payload."""
        return self.payload

    @property
    def data(self):
        # type: () -> VerifiedView
        """A fresh independent view of the approved content."""
        return self.view

    @property
    def key(self):
        # type: () -> Tuple[Any, ...]
        """Alias for the cache identity."""
        return self.identity

    def __getitem__(self, key):
        # type: (str) -> Any
        return copy.deepcopy(self._payload[key])

    def __contains__(self, key):
        # type: (object) -> bool
        return key in self._payload

    def __iter__(self):
        # type: () -> Iterable[str]
        return iter(self._payload)

    def __len__(self):
        # type: () -> int
        return len(self._payload)

    def get(self, key, default=None):
        # type: (str, Any) -> Any
        if key not in self._payload:
            return default
        return self[key]

    def keys(self):
        # type: () -> Iterable[str]
        return self._payload.keys()

    def values(self):
        # type: () -> List[Any]
        return [copy.deepcopy(value) for value in self._payload.values()]

    def items(self):
        # type: () -> List[Tuple[str, Any]]
        return [(key, copy.deepcopy(value)) for key, value in self._payload.items()]

    @property
    def unsigned(self):
        # type: () -> JsonDict
        """A safe copy of the unsigned data supplied at verification time."""
        return copy.deepcopy(self._unsigned)

    @property
    def annotations(self):
        # type: () -> JsonDict
        """Alias for a copy of the original unsigned data."""
        return self.unsigned

    @property
    def annotatable_data(self):
        # type: () -> JsonDict
        """Alias for a copy of the original unsigned data."""
        return self.unsigned

    @property
    def message_bytes(self):
        # type: () -> bytes
        """The exact canonical bytes which were verified."""
        return self._message

    @property
    def canonical_json(self):
        # type: () -> bytes
        """Alias for message_bytes."""
        return self._message

    @property
    def verify_input(self):
        # type: () -> bytes
        """Alias for message_bytes."""
        return self._message

    @property
    def signatures(self):
        # type: () -> JsonDict
        """A copy of the signatures which have been verified on this object."""
        return copy.deepcopy(self._verified)

    @property
    def verified_signatures(self):
        # type: () -> JsonDict
        """Alias for signatures."""
        return self.signatures

    @property
    def all_signatures(self):
        # type: () -> JsonDict
        """A copy of every signature from the verified source object."""
        return copy.deepcopy(self._signatures)

    @property
    def source_signatures(self):
        # type: () -> JsonDict
        """Alias for all_signatures."""
        return self.all_signatures

    @property
    def signers(self):
        # type: () -> Dict[str, Tuple[str, ...]]
        """Verified signature names and the key ids accepted for each."""
        return {
            signature_name: tuple(sorted(key_ids))
            for signature_name, key_ids in self._verified.items()
        }

    @property
    def signature_names(self):
        # type: () -> Tuple[str, ...]
        """Verified signature names, in a stable order."""
        return tuple(sorted(self._verified))

    @property
    def signer_ids(self):
        # type: () -> Tuple[Tuple[str, str], ...]
        """Stable (signature name, key id) pairs for the verified signers."""
        return tuple(
            (signature_name, key_id)
            for signature_name in sorted(self._verified)
            for key_id in sorted(self._verified[signature_name])
        )

    @property
    def signature_identity(self):
        # type: () -> Tuple[Tuple[str, str], ...]
        """Alias for signer_ids."""
        return self.signer_ids

    @property
    def digest(self):
        # type: () -> str
        """SHA-256 digest of the exact verified canonical bytes."""
        return hashlib.sha256(self._message).hexdigest()

    @property
    def content_digest(self):
        # type: () -> str
        """Digest prefixed with the algorithm name."""
        return "sha256:" + self.digest

    @property
    def identity(self):
        # type: () -> Tuple[Any, ...]
        """Stable cache identity: content digest plus verified signer ids."""
        return (self.digest, self.signer_ids)

    @property
    def cache_identity(self):
        # type: () -> Tuple[Any, ...]
        """Alias for identity."""
        return self.identity

    @property
    def cache_key(self):
        # type: () -> Tuple[Any, ...]
        """Alias for identity."""
        return self.identity

    def __hash__(self):
        # type: () -> int
        return hash(self.identity)

    def __eq__(self, other):
        # type: (object) -> bool
        if not isinstance(other, VerifiedJson):
            return NotImplemented
        return self.identity == other.identity

    def __repr__(self):
        # type: () -> str
        return "VerifiedJson(digest=%r, signers=%r)" % (
            self.digest,
            self.signer_ids,
        )

    @property
    def view(self):
        # type: () -> VerifiedView
        """Return a fresh mutable view of the approved content.

        The view is an ordinary dict (a VerifiedView subclass), so it can be
        modified freely. Because every access creates a new copy, one caller
        cannot disturb another caller's approved content.
        """
        data = self.payload
        if self._has_unsigned or self._unsigned:
            data["unsigned"] = self.unsigned
        return VerifiedView(data)

    def annotate(self, annotations=None, top_level=False, **extra_annotations):
        # type: (Optional[Mapping], bool, Any) -> VerifiedView
        """Return an annotated copy of the view.

        By default annotations are placed under unsigned; pass top_level=True
        to add them directly to the returned dictionary.
        """
        return self.view(annotations, top_level=top_level, **extra_annotations)

    def with_annotations(self, annotations=None, **extra_annotations):
        # type: (Optional[Mapping], Any) -> VerifiedView
        """Alias for annotate."""
        return self.annotate(annotations, **extra_annotations)

    def as_dict(self, annotations=None, top_level=False, **extra_annotations):
        # type: (Optional[Mapping], bool, Any) -> VerifiedView
        """Alias for annotate."""
        return self.annotate(annotations, top_level=top_level, **extra_annotations)

    def to_dict(self, annotations=None, top_level=False, **extra_annotations):
        # type: (Optional[Mapping], bool, Any) -> VerifiedView
        """Alias for annotate."""
        return self.annotate(annotations, top_level=top_level, **extra_annotations)

    def verify_signer(self, signature_name, verify_key):
        # type: (str, VerifyKey) -> VerifiedJson
        """Verify an additional signer and return a new VerifiedJson.

        The original object and any cached readers are left untouched.
        """
        key_id = "%s:%s" % (verify_key.alg, verify_key.version)
        try:
            signature_b64 = self._signatures[signature_name][key_id]
        except KeyError:
            raise SignatureVerifyException(
                "Missing signature for %s, %s" % (signature_name, key_id)
            )

        _verify_signature(
            self._message,
            signature_b64,
            verify_key,
            signature_name,
            key_id,
        )

        verified = {name: dict(key_ids) for name, key_ids in self._verified.items()}
        verified.setdefault(signature_name, {})[key_id] = signature_b64
        verify_keys = {
            name: dict(key_ids) for name, key_ids in self._verify_keys.items()
        }
        verify_keys.setdefault(signature_name, {})[key_id] = verify_key
        return self._clone(verified=verified, verify_keys=verify_keys)

    def verify_signers(self, signers):
        # type: (Union[Mapping, Iterable[Tuple[str, VerifyKey]]) -> VerifiedJson
        """Verify several additional signers and return a new VerifiedJson."""
        result = self
        for signature_name, verify_key in _iter_signers(signers):
            result = result.verify_signer(signature_name, verify_key)
        return result

    def verify_many(self, signers):
        # type: (Union[Mapping, Iterable[Tuple[str, VerifyKey]]) -> VerifiedJson
        """Alias for verify_signers."""
        return self.verify_signers(signers)

    @classmethod
    def from_signed_json(cls, json_object, signers, verify_key=None):
        """Verify one signer or a collection of signers and return material."""
        if verify_key is not None:
            return verify_signed_json(
                json_object,
                signers,
                verify_key,
                return_verified=True,
            )
        return verify_signed_json_many(json_object, signers)

    @classmethod
    def from_json(cls, json_object, signers, verify_key=None):
        """Alias for from_signed_json."""
        return cls.from_signed_json(json_object, signers, verify_key)

    @classmethod
    def verify(cls, json_object, signers, verify_key=None):
        """Alias for from_signed_json."""
        return cls.from_signed_json(json_object, signers, verify_key)

    @classmethod
    def verify_multiple(cls, json_object, signers):
        """Verify several signers and return material."""
        return verify_signed_json_many(json_object, signers)

    def reverify(self, verify_keys=None):
        # type: (Optional[JsonDict]) -> VerifiedJson
        """Verify every accepted signature again and return fresh material.

        The canonical verification input is kept internally, so modifying the
        original signed dictionary after this object was created cannot change
        what is re-verified. Keys may be supplied to avoid storing them in a
        cached value.
        """
        new_keys = {}
        for signature_name in sorted(self._verified):
            new_keys[signature_name] = {}
            for key_id in sorted(self._verified[signature_name]):
                key = self._resolve_verify_key(signature_name, key_id, verify_keys)
                if key is None:
                    raise SignatureVerifyException(
                        "No verify key for %s, %s" % (signature_name, key_id)
                    )
                _verify_signature(
                    self._message,
                    self._verified[signature_name][key_id],
                    key,
                    signature_name,
                    key_id,
                )
                new_keys[signature_name][key_id] = key
        return self._clone(verified=self._verified, verify_keys=new_keys)

    def is_valid(self, verify_keys=None):
        # type: (Optional[JsonDict]) -> bool
        """Return True if all accepted signatures still verify."""
        try:
            self.reverify(verify_keys)
        except (SignatureVerifyException, ValueError):
            return False
        return True

    def assert_valid(self, verify_keys=None):
        # type: (Optional[JsonDict]) -> None
        """Raise SignatureVerifyException unless all signatures verify."""
        self.reverify(verify_keys)

    def _resolve_verify_key(self, signature_name, key_id, verify_keys):
        # type: (str, str, Optional[JsonDict]) -> Optional[VerifyKey]
        if verify_keys is not None:
            if isinstance(verify_keys, MappingABC):
                value = verify_keys.get((signature_name, key_id))
                if value is not None:
                    return value
                value = verify_keys.get(signature_name)
                if isinstance(value, MappingABC):
                    value = value.get(key_id)
                if value is not None:
                    return value
            else:
                for name, key in _iter_signers(verify_keys):
                    key_id_for_key = "%s:%s" % (key.alg, key.version)
                    if name == signature_name and key_id_for_key == key_id:
                        return key

        return self._verify_keys.get(signature_name, {}).get(key_id)


VerifiedMaterial = VerifiedJson
VerifiedSignedJson = VerifiedJson
VerifiedJsonObject = VerifiedJson
VerifiedJSON = VerifiedJson
VerificationMaterial = VerifiedJson
VerifiedResult = VerifiedJson
VerifiedJsonResult = VerifiedJson


def _iter_signers(signers):
    # type: (Union[Mapping, Iterable[Tuple[str, VerifyKey]]) -> List[Tuple[str, VerifyKey]]
    if isinstance(signers, MappingABC):
        return list(signers.items())
    return list(signers)


def _verify_signature(message, signature_b64, verify_key, signature_name, key_id):
    # type: (bytes, str, VerifyKey, str, str) -> None
    try:
        signature = decode_base64(signature_b64)
    except Exception:
        raise SignatureVerifyException(
            "Invalid signature base64 for %s, %s" % (signature_name, key_id)
        )

    try:
        verify_key.verify(message, signature)
    except Exception as e:
        raise SignatureVerifyException(
            "Unable to verify signature for %s: %s %s" % (signature_name, type(e), e)
        )


def verify_signed_json_many(json_object, signers):
    # type: (JsonDict, Union[Mapping, Iterable[Tuple[str, VerifyKey]]) -> VerifiedJson
    """Verify several signers on one object and return verified material.

    Args:
        json_object: The signed JSON object.
        signers: A mapping of signature name to verify key, or an iterable of
            (signature name, verify key) pairs.

    Returns:
        A VerifiedJson containing every verified signer.

    Raises:
        SignatureVerifyException: If any supplied signature is invalid.
        ValueError: If no signers are supplied.
    """
    items = _iter_signers(signers)
    if not items:
        raise ValueError("At least one signer is required")
    signature_name, verify_key = items[0]
    result = verify_signed_json(
        json_object,
        signature_name,
        verify_key,
        return_verified=True,
    )
    return result.verify_signers(items[1:])


def verify_signed_json_verified(json_object, signature_name, verify_key):
    # type: (JsonDict, str, VerifyKey) -> VerifiedJson
    """Verify one signer and return verified material."""
    return verify_signed_json(
        json_object,
        signature_name,
        verify_key,
        return_verified=True,
    )


def verify_signed_json_material(json_object, signature_name, verify_key):
    # type: (JsonDict, str, VerifyKey) -> VerifiedJson
    """Alias for verify_signed_json_verified."""
    return verify_signed_json_verified(json_object, signature_name, verify_key)


def verify_signed_json_with_material(json_object, signature_name, verify_key):
    # type: (JsonDict, str, VerifyKey) -> VerifiedJson
    """Alias for verify_signed_json_verified."""
    return verify_signed_json_verified(json_object, signature_name, verify_key)


def verify_signed_json_object(json_object, signature_name, verify_key):
    # type: (JsonDict, str, VerifyKey) -> VerifiedJson
    """Alias for verify_signed_json_verified."""
    return verify_signed_json_verified(json_object, signature_name, verify_key)


def verify_signed_json_multiple(json_object, signers):
    # type: (JsonDict, Union[Mapping, Iterable[Tuple[str, VerifyKey]]) -> VerifiedJson
    """Alias for verify_signed_json_many."""
    return verify_signed_json_many(json_object, signers)


def verify_signed_json_all(json_object, signers):
    # type: (JsonDict, Union[Mapping, Iterable[Tuple[str, VerifyKey]]) -> VerifiedJson
    """Alias for verify_signed_json_many."""
    return verify_signed_json_many(json_object, signers)


def verify_json(json_object, signature_name, verify_key):
    # type: (JsonDict, str, VerifyKey) -> VerifiedJson
    """Verify one signer and return verified material."""
    return verify_signed_json_verified(json_object, signature_name, verify_key)
