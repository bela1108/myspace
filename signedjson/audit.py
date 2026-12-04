# -*- coding: utf-8 -*-

# Copyright 2026 The Matrix.org Foundation C.I.C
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

"""Time-aware batch verification of signed JSON objects.

This module provides a consistent verification entry point,
:func:`verify_json_at`, which evaluates every signature on a JSON object
against a controlled key archive as of a given observation time. Keys are
selected by explicit policy rules (key source and signature purpose), and
each signature is classified as accepted or rejected with a machine
readable reason, so that a reviewer can reproduce why a particular set of
signatures was accepted on a particular day.

The single-signature API :func:`signedjson.sign.verify_signed_json` remains
usable directly; it is reused here for the digest check.
"""

import enum
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple

from signedjson.sign import SignatureVerifyException, verify_signed_json
from signedjson.types import VerifyKey

JsonDict = Dict[str, Any]


class RejectionReason(enum.Enum):
    """Why a signature was not accepted."""

    #: No record in the key archive matches the signing identity.
    UNKNOWN_IDENTITY = "unknown_identity"

    #: A record exists, but configuration or policy rules disable it:
    #: the record is disabled, its source or purpose is not allowed by
    #: the policy, the key id is explicitly disabled, or the key is not
    #: valid at the observation time.
    DISABLED_BY_CONFIG = "disabled_by_config"

    #: The key is usable, but the signature does not match the content.
    DIGEST_MISMATCH = "digest_mismatch"


class KeyRecord:
    """One key in the controlled archive.

    Args:
        identity: The signing entity (the ``signature_name``).
        key_id: The key identifier, e.g. ``"ed25519:1"``.
        verify_key: The public key used to check the digest.
        source: Where the key came from (e.g. ``"local"``, ``"archive"``,
            ``"fetched"``). Policies filter on this.
        purpose: What the key may sign (e.g. ``"event"``, ``"identity"``).
            Policies filter on this.
        enabled: Whether configuration currently enables this record.
        valid_from: First observation time (ms epoch) at which the key is
            valid, or None for unbounded.
        valid_until: Observation time (ms epoch) at which the key stops
            being valid (exclusive), or None for unbounded.
    """

    def __init__(
        self,
        identity,  # type: str
        key_id,  # type: str
        verify_key,  # type: VerifyKey
        source,  # type: str
        purpose,  # type: str
        enabled=True,  # type: bool
        valid_from=None,  # type: Optional[int]
        valid_until=None,  # type: Optional[int]
    ):
        # type: (...) -> None
        self.identity = identity
        self.key_id = key_id
        self.verify_key = verify_key
        self.source = source
        self.purpose = purpose
        self.enabled = enabled
        self.valid_from = valid_from
        self.valid_until = valid_until

    def is_valid_at(self, observed_at):
        # type: (int) -> bool
        """Is this key valid at the given observation time (ms epoch)?"""
        if self.valid_from is not None and observed_at < self.valid_from:
            return False
        if self.valid_until is not None and observed_at >= self.valid_until:
            return False
        return True


class KeyArchive:
    """An immutable, controlled archive of key records."""

    def __init__(self, records):
        # type: (Iterable[KeyRecord]) -> None
        self._records = {}  # type: Dict[Tuple[str, str], KeyRecord]
        for record in records:
            self._records[(record.identity, record.key_id)] = record

    def lookup(self, identity, key_id):
        # type: (str, str) -> Optional[KeyRecord]
        """Find the record for an identity and key id, if any."""
        return self._records.get((identity, key_id))


class VerificationPolicy:
    """Explicit rules selecting which archived keys may confirm signatures.

    Args:
        allowed_sources: Key sources to accept, or None to accept all.
        allowed_purposes: Signature purposes to accept, or None to accept
            all.
        disabled_key_ids: Key ids explicitly disabled by configuration.
    """

    def __init__(
        self,
        allowed_sources=None,  # type: Optional[Iterable[str]]
        allowed_purposes=None,  # type: Optional[Iterable[str]]
        disabled_key_ids=(),  # type: Iterable[str]
    ):
        # type: (...) -> None
        self.allowed_sources = (
            None if allowed_sources is None else frozenset(allowed_sources)
        )  # type: Optional[FrozenSet[str]]
        self.allowed_purposes = (
            None if allowed_purposes is None else frozenset(allowed_purposes)
        )  # type: Optional[FrozenSet[str]]
        self.disabled_key_ids = frozenset(disabled_key_ids)

    def permits(self, record, observed_at):
        # type: (KeyRecord, int) -> bool
        """Does this policy permit the record at the observation time?"""
        if not record.enabled:
            return False
        if record.key_id in self.disabled_key_ids:
            return False
        if self.allowed_sources is not None:
            if record.source not in self.allowed_sources:
                return False
        if self.allowed_purposes is not None:
            if record.purpose not in self.allowed_purposes:
                return False
        return record.is_valid_at(observed_at)


class SignatureVerdict:
    """The outcome of checking one signature on the object."""

    def __init__(self, identity, key_id, accepted, reason=None):
        # type: (str, str, bool, Optional[RejectionReason]) -> None
        if accepted and reason is not None:
            raise ValueError("accepted signatures have no rejection reason")
        if not accepted and reason is None:
            raise ValueError("rejected signatures need a rejection reason")
        self.identity = identity
        self.key_id = key_id
        self.accepted = accepted
        self.reason = reason

    def __repr__(self):
        # type: () -> str
        return "SignatureVerdict(%r, %r, accepted=%r, reason=%r)" % (
            self.identity,
            self.key_id,
            self.accepted,
            self.reason,
        )


class VerificationReport:
    """Deterministic result of verifying an object at an observation time.

    Verdicts are sorted by (identity, key_id) so that reports computed from
    the same inputs are always identical and can be diffed to explain how a
    policy revision changed the confirmed list.
    """

    def __init__(self, observed_at, verdicts):
        # type: (int, Iterable[SignatureVerdict]) -> None
        self.observed_at = observed_at
        self.verdicts = sorted(
            verdicts, key=lambda v: (v.identity, v.key_id)
        )  # type: List[SignatureVerdict]

    def confirmed_names(self):
        # type: () -> List[str]
        """Identities with at least one accepted signature, sorted."""
        return sorted({v.identity for v in self.verdicts if v.accepted})

    def rejections(self):
        # type: () -> List[SignatureVerdict]
        """All rejected verdicts, in deterministic order."""
        return [v for v in self.verdicts if not v.accepted]

    def explain_changes(self, other):
        # type: ("VerificationReport") -> List[str]
        """Explain, per signature, what changed relative to another report.

        Returns one human-readable line per signature whose outcome differs
        between this report and ``other``, sorted by (identity, key_id), so
        the explanation itself is recomputable.
        """
        mine = {(v.identity, v.key_id): v for v in self.verdicts}
        theirs = {(v.identity, v.key_id): v for v in other.verdicts}
        changes = []
        for key in sorted(set(mine) | set(theirs)):
            before = mine.get(key)
            after = theirs.get(key)
            if before is None:
                changes.append(
                    "%s %s: appeared (%s)" % (key[0], key[1], _describe(after))
                )
            elif after is None:
                changes.append(
                    "%s %s: disappeared (was %s)" % (key[0], key[1], _describe(before))
                )
            elif (before.accepted, before.reason) != (after.accepted, after.reason):
                changes.append(
                    "%s %s: %s -> %s"
                    % (key[0], key[1], _describe(before), _describe(after))
                )
        return changes


def _describe(verdict):
    # type: (Optional[SignatureVerdict]) -> str
    if verdict is None:
        return "absent"
    if verdict.accepted:
        return "accepted"
    assert verdict.reason is not None
    return "rejected(%s)" % (verdict.reason.value,)


def verify_json_at(json_object, archive, policy, observed_at):
    # type: (JsonDict, KeyArchive, VerificationPolicy, int) -> VerificationReport
    """Verify every signature on a JSON object as of an observation time.

    Each signature is checked against the key archive under the policy:

    1. If no archive record matches the signing identity and key id, the
       signature is rejected with ``UNKNOWN_IDENTITY``.
    2. If the record exists but the policy does not permit it at
       ``observed_at``, the signature is rejected with
       ``DISABLED_BY_CONFIG``.
    3. Otherwise the digest is checked with
       :func:`signedjson.sign.verify_signed_json`; a failure is rejected
       with ``DIGEST_MISMATCH``.

    Args:
        json_object: The signed JSON object to check.
        archive: The controlled key archive.
        policy: The verification policy selecting usable keys.
        observed_at: Observation time, in milliseconds since the epoch.

    Returns:
        A VerificationReport classifying every signature.
    """
    verdicts = []
    signatures = json_object.get("signatures", {})
    for identity, signed_by_key in signatures.items():
        if not isinstance(signed_by_key, dict):
            continue
        for key_id in signed_by_key:
            verdicts.append(
                _check_signature(
                    json_object, archive, policy, observed_at, identity, key_id
                )
            )
    return VerificationReport(observed_at, verdicts)


def _check_signature(json_object, archive, policy, observed_at, identity, key_id):
    # type: (JsonDict, KeyArchive, VerificationPolicy, int, str, str) -> SignatureVerdict
    record = archive.lookup(identity, key_id)
    if record is None:
        return SignatureVerdict(
            identity, key_id, accepted=False, reason=RejectionReason.UNKNOWN_IDENTITY
        )
    if not policy.permits(record, observed_at):
        return SignatureVerdict(
            identity,
            key_id,
            accepted=False,
            reason=RejectionReason.DISABLED_BY_CONFIG,
        )
    try:
        verify_signed_json(json_object, identity, record.verify_key)
    except SignatureVerifyException:
        return SignatureVerdict(
            identity, key_id, accepted=False, reason=RejectionReason.DIGEST_MISMATCH
        )
    return SignatureVerdict(identity, key_id, accepted=True)
