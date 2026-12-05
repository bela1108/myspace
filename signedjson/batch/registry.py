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

"""Policy registry with effective-dated publication and immediate revocations.

Two independent timelines are maintained:

* ``policies`` maps a policy version to its immutable :class:`SigningPolicy`.
  Publishing a new version never mutates an old one; tickets keep the version
  they were reviewed against, and new batches simply pick up the latest
  version.  Hence ordinary signer-list edits only affect the *next* batch.
* ``revocations`` records signers whose eligibility has been withdrawn.
  Revocations are checked at confirmation time against every bound snapshot,
  so they take effect *immediately*, including for already reviewed tickets.
"""

from typing import Any, Dict, Optional, Tuple

from signedjson.batch.policy import SigningPolicy, SigningPolicyError


class RevocationRecord(object):
    """An auditable record that a signer's eligibility was withdrawn.

    Attributes:
        signer: The signer whose eligibility was revoked.
        reason: Human-readable justification for the revocation.
        revoked_at: Monotonic sequence number ordering the revocation.
    """

    def __init__(self, signer, reason, revoked_at):
        # type: (str, str, int) -> None
        self.signer = signer
        self.reason = reason
        self.revoked_at = revoked_at

    def to_dict(self):
        # type: () -> Dict[str, Any]
        return {
            "signer": self.signer,
            "reason": self.reason,
            "revoked_at": self.revoked_at,
        }

    @classmethod
    def from_dict(cls, payload):
        # type: (Dict[str, Any]) -> RevocationRecord
        try:
            return cls(
                signer=payload["signer"],
                reason=payload["reason"],
                revoked_at=payload["revoked_at"],
            )
        except (KeyError, TypeError) as error:
            raise SigningPolicyError(
                "Malformed revocation record: %s" % (error,)
            )

    def __eq__(self, other):
        # type: (object) -> bool
        if not isinstance(other, RevocationRecord):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    def __repr__(self):
        # type: () -> str
        return (
            "RevocationRecord(signer=%r, reason=%r, revoked_at=%d)"
            % (self.signer, self.reason, self.revoked_at)
        )


class PolicyRegistry(object):
    """Holds published policy versions and immediate signer revocations."""

    def __init__(self):
        # type: () -> None
        self._policies = {}  # type: Dict[str, SigningPolicy]
        self._latest_version = None  # type: Optional[str]
        self._revocations = {}  # type: Dict[str, RevocationRecord]
        self._next_revocation_seq = 1

    def publish(self, policy):
        # type: (SigningPolicy) -> SigningPolicy
        """Publish a policy version.

        Publishing does not touch tickets already bound to an older version:
        their bound fingerprint remains valid.  Subsequent batches use the
        newly published version via :meth:`latest_policy`.

        Raises:
            SigningPolicyError: If the version was already published with a
                different definition, or if every signer in the new policy is
                currently revoked.
        """
        existing = self._policies.get(policy.version)
        if existing is not None and existing != policy:
            raise SigningPolicyError(
                "Policy version %r is already published with fingerprint %s"
                % (policy.version, existing.fingerprint)
            )
        effective = self.effective_signers(policy)
        if not effective:
            raise SigningPolicyError(
                "Cannot publish policy %r: all signers are revoked"
                % policy.version
            )
        self._policies[policy.version] = policy
        self._latest_version = policy.version
        return policy

    def get_policy(self, version):
        # type: (str) -> SigningPolicy
        try:
            return self._policies[version]
        except KeyError:
            raise SigningPolicyError("Unknown policy version %r" % version)

    def latest_policy(self):
        # type: () -> SigningPolicy
        if self._latest_version is None:
            raise SigningPolicyError("No signing policy has been published")
        return self._policies[self._latest_version]

    def resolve(self, version, fingerprint):
        # type: (str, str) -> SigningPolicy
        """Resolve a ticket-bound policy and verify its fingerprint.

        The fingerprint check guarantees that the policy stored under a
        version still matches the representation that was reviewed.
        """
        policy = self.get_policy(version)
        if policy.fingerprint != fingerprint:
            raise SigningPolicyError(
                "Bound policy fingerprint %r does not resolve to published "
                "policy %r (%s)"
                % (fingerprint, version, policy.fingerprint)
            )
        return policy

    def revoke_signer(self, signer, reason):
        # type: (str, str) -> RevocationRecord
        """Immediately withdraw a signer's eligibility.

        Revocation overrides every published policy snapshot, including
        snapshots already bound to reviewed tickets.  Re-revoking a signer is
        idempotent and returns the existing record.
        """
        if not isinstance(signer, str) or not signer:
            raise SigningPolicyError("Revoked signer must be a non-empty string")
        existing = self._revocations.get(signer)
        if existing is not None:
            return existing
        record = RevocationRecord(
            signer=signer,
            reason=reason,
            revoked_at=self._next_revocation_seq,
        )
        self._next_revocation_seq += 1
        self._revocations[signer] = record
        return record

    def is_revoked(self, signer):
        # type: (str) -> bool
        return signer in self._revocations

    def revocation(self, signer):
        # type: (str) -> Optional[RevocationRecord]
        return self._revocations.get(signer)

    def revoked_signers_in(self, policy):
        # type: (SigningPolicy) -> Tuple[RevocationRecord, ...]
        """Return revocation records for signers named by a policy snapshot."""
        records = [
            self._revocations[signer]
            for signer in policy.signers
            if signer in self._revocations
        ]
        return tuple(records)

    def effective_signers(self, policy):
        # type: (SigningPolicy) -> Tuple[str, ...]
        """Return a snapshot's signers after applying immediate revocations."""
        return tuple(
            signer for signer in policy.signers if signer not in self._revocations
        )

    def revocation_history(self):
        # type: () -> Tuple[RevocationRecord, ...]
        return tuple(
            sorted(self._revocations.values(), key=lambda record: record.revoked_at)
        )

    def to_dict(self):
        # type: () -> Dict[str, Any]
        return {
            "policies": [
                policy.to_dict() for policy in self._policies.values()
            ],
            "latest_version": self._latest_version,
            "revocations": [
                record.to_dict() for record in self.revocation_history()
            ],
            "next_revocation_seq": self._next_revocation_seq,
        }

    @classmethod
    def from_dict(cls, payload):
        # type: (Dict[str, Any]) -> PolicyRegistry
        registry = cls()
        try:
            policy_payloads = payload["policies"]
            revocations = payload["revocations"]
        except (KeyError, TypeError) as error:
            raise SigningPolicyError(
                "Malformed registry record: %s" % (error,)
            )
        if not isinstance(policy_payloads, list) or not isinstance(revocations, list):
            raise SigningPolicyError("Malformed registry record: bad list fields")

        restored_policies = [
            SigningPolicy.from_dict(item) for item in policy_payloads
        ]
        latest_version = payload.get("latest_version")
        # Restore in a stable order; publication order beyond the latest
        # pointer is not semantically relevant because versions are immutable.
        for policy in sorted(restored_policies, key=lambda item: item.version):
            registry._policies[policy.version] = policy
        if latest_version is not None:
            if latest_version not in registry._policies:
                raise SigningPolicyError(
                    "latest_version %r is not among published policies"
                    % latest_version
                )
            registry._latest_version = latest_version

        for item in revocations:
            record = RevocationRecord.from_dict(item)
            registry._revocations[record.signer] = record
            registry._next_revocation_seq = max(
                registry._next_revocation_seq, record.revoked_at + 1
            )
        return registry
