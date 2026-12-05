# -*- coding: utf-8 -*-

# Copyright 2026 The Matrix.org Foundation C.I.C.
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

"""Immutable signing policy versions.

A :class:`SigningPolicy` is a named, versioned list of signers that are
eligible to sign a particular document class.  Policies are value objects:
the same logical policy always serialises to the same canonical JSON
representation, and that representation is hashed to produce a verifiable
fingerprint.  Tickets bind the fingerprint (not a mutable reference) so that
later publications of a new policy version cannot rewrite history.
"""

import hashlib
from typing import Any, Dict, Iterable, List, Optional, Tuple

from canonicaljson import encode_canonical_json

POLICY_VERSION_1 = "policy-1"

# Fingerprint prefixes make the hash self-describing on the wire.
_FINGERPRINT_PREFIX = "sha256:"


class SigningPolicyError(ValueError):
    """Raised when a policy cannot be constructed or verified."""


def _fingerprint(representation: bytes) -> str:
    digest = hashlib.sha256(representation).hexdigest()
    return _FINGERPRINT_PREFIX + digest


def policy_fingerprint(version: str, signers: Iterable[str]) -> str:
    """Compute the fingerprint for a policy without constructing one.

    Args:
        version: The policy version identifier.
        signers: The signer names in their policy-defined order.  Duplicates
            are rejected by :class:`SigningPolicy`.

    Returns:
        The ``sha256:`` prefixed fingerprint of the canonical representation.
    """
    signer_list = list(signers)
    return _fingerprint(
        SigningPolicy.build_representation(version, signer_list)
    )


class SigningPolicy(object):
    """An immutable, versioned list of eligible signers.

    Attributes:
        version: Unique identifier of this policy version, e.g.
            ``"policy-1"``.
        signers: Ordered, de-duplicated tuple of eligible signer names.
        fingerprint: Hash of the canonical representation, bound onto every
            ticket reviewed under this policy.
        representation: The canonical JSON bytes that were hashed.
    """

    def __init__(self, version, signers, fingerprint=None):
        # type: (str, Iterable[str], Optional[str]) -> None
        signer_list = list(signers)
        self._validate(version, signer_list)

        representation = self.build_representation(version, signer_list)
        expected_fingerprint = _fingerprint(representation)
        if fingerprint is not None and fingerprint != expected_fingerprint:
            raise SigningPolicyError(
                "Policy fingerprint %r does not match canonical "
                "representation %r" % (fingerprint, expected_fingerprint)
            )

        self.version = version
        self.signers = tuple(signer_list)  # type: Tuple[str, ...]
        self.representation = representation  # type: bytes
        self.fingerprint = expected_fingerprint  # type: str

    @staticmethod
    def _validate(version, signers):
        # type: (str, List[str]) -> None
        if not isinstance(version, str) or not version:
            raise SigningPolicyError("Policy version must be a non-empty string")
        if not signers:
            raise SigningPolicyError(
                "Policy %r must name at least one signer" % version
            )
        for signer in signers:
            if not isinstance(signer, str) or not signer:
                raise SigningPolicyError(
                    "Policy %r contains an invalid signer %r" % (version, signer)
                )
        if len(set(signers)) != len(signers):
            raise SigningPolicyError(
                "Policy %r contains duplicate signers: %r" % (version, signers)
            )

    @staticmethod
    def build_representation(version, signers):
        # type: (str, List[str]) -> bytes
        """Return the canonical JSON representation of a policy."""
        payload = {
            "format": POLICY_VERSION_1,
            "version": version,
            "signers": list(signers),
        }  # type: Dict[str, Any]
        return encode_canonical_json(payload)

    def eligible_signers(self):
        # type: () -> Tuple[str, ...]
        """Return the signers eligible at the moment the policy was published."""
        return self.signers

    def to_dict(self):
        # type: () -> Dict[str, Any]
        """Serialise the policy to a plain JSON-compatible dictionary."""
        return {
            "format": POLICY_VERSION_1,
            "version": self.version,
            "signers": list(self.signers),
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, payload):
        # type: (Dict[str, Any]) -> SigningPolicy
        """Rebuild a policy from :meth:`to_dict` output and verify its hash."""
        try:
            version = payload["version"]
            signers = payload["signers"]
            fingerprint = payload["fingerprint"]
            payload_format = payload.get("format", POLICY_VERSION_1)
        except (KeyError, TypeError) as error:
            raise SigningPolicyError(
                "Malformed policy record: %s" % (error,)
            )
        if payload_format != POLICY_VERSION_1:
            raise SigningPolicyError(
                "Unsupported policy format %r" % (payload_format,)
            )
        if not isinstance(signers, list):
            raise SigningPolicyError("Policy 'signers' must be a list")
        return cls(version, signers, fingerprint=fingerprint)

    def __eq__(self, other):
        # type: (object) -> bool
        if not isinstance(other, SigningPolicy):
            return NotImplemented
        return self.fingerprint == other.fingerprint

    def __hash__(self):
        # type: () -> int
        return hash(self.fingerprint)

    def __repr__(self):
        # type: () -> str
        return "SigningPolicy(version=%r, signers=%r)" % (
            self.version,
            list(self.signers),
        )
