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

"""Bounded dependency checks on top of signature verification.

An audit endpoint receives many signed JSON objects ("testimonies"). A
second-level approval must only rely on the first-layer testimonies that
were explicitly collected at the time the approval snapshot was taken.

This module archives each received testimony with three independent
attributes -- body identity (a digest of the signed content), signer
permission (a snapshot of what the signer was authorised for at receipt
time) and the receipt timestamp -- and then evaluates an explicit,
bounded set of dependency requirements against that archive.

Testimonies that arrive after the snapshot, or in parallel but outside
the declared requirement set, are never retroactively recognised, even
when their signatures verify.
"""

import hashlib
from typing import Any, Dict, List, Optional, Tuple

from canonicaljson import encode_canonical_json

from signedjson.sign import SignatureVerifyException, verify_signed_json
from signedjson.types import VerifyKey

JsonDict = Dict[str, Any]


def body_digest(json_object):
    # type: (JsonDict) -> str
    """Compute the identity of the signed body of a JSON object.

    The digest covers exactly the content that the signatures protect:
    everything except the "signatures" and "unsigned" keys.

    Args:
        json_object (dict): The (possibly signed) JSON object.

    Returns:
        str: hex sha256 digest of the canonical signed body.
    """
    body = dict(json_object)
    body.pop("signatures", None)
    body.pop("unsigned", None)
    return hashlib.sha256(encode_canonical_json(body)).hexdigest()


class SignerRegistry(object):
    """Known verify keys and time-bounded permission grants per signer.

    Permissions are modelled as named grants with validity windows so
    that the archive can snapshot what a signer was authorised for at
    the moment a testimony was received.
    """

    def __init__(self):
        self._keys = {}  # type: Dict[str, Dict[str, VerifyKey]]
        # signer -> list of (permission, not_before, not_after)
        self._grants = {}  # type: Dict[str, List[Tuple[str, int, Optional[int]]]]

    def add_key(self, signer, verify_key):
        # type: (str, VerifyKey) -> None
        """Register a verify key for a signer."""
        key_id = "%s:%s" % (verify_key.alg, verify_key.version)
        self._keys.setdefault(signer, {})[key_id] = verify_key

    def grant_permission(self, signer, permission, not_before=0, not_after=None):
        # type: (str, str, int, Optional[int]) -> None
        """Grant a named permission to a signer for a time window.

        Args:
            signer: The signing entity.
            permission: The permission being granted.
            not_before: First timestamp (inclusive) at which the grant holds.
            not_after: Last timestamp (inclusive) at which the grant holds,
                or None for no expiry.
        """
        self._grants.setdefault(signer, []).append(
            (permission, not_before, not_after)
        )

    def get_key(self, signer, key_id):
        # type: (str, str) -> Optional[VerifyKey]
        """Look up a verify key, returning None if unknown."""
        return self._keys.get(signer, {}).get(key_id)

    def permissions_at(self, signer, timestamp):
        # type: (str, int) -> Tuple[str, ...]
        """The permissions a signer holds at a given point in time."""
        held = []
        for permission, not_before, not_after in self._grants.get(signer, []):
            if not_before <= timestamp and (
                not_after is None or timestamp <= not_after
            ):
                held.append(permission)
        return tuple(sorted(held))


class ArchiveEntry(object):
    """One received testimony, archived with its three independent
    attributes: body identity, signer permission snapshot and receipt
    timestamp, plus the outcome of signature verification.
    """

    def __init__(
        self,
        digest,  # type: str
        signer,  # type: str
        key_id,  # type: str
        signature_valid,  # type: bool
        permissions,  # type: Tuple[str, ...]
        received_at,  # type: int
    ):
        self.body_digest = digest
        self.signer = signer
        self.key_id = key_id
        self.signature_valid = signature_valid
        self.permissions = permissions
        self.received_at = received_at

    def as_dict(self):
        # type: () -> JsonDict
        return {
            "body_digest": self.body_digest,
            "signer": self.signer,
            "key_id": self.key_id,
            "signature_valid": self.signature_valid,
            "permissions": list(self.permissions),
            "received_at": self.received_at,
        }


class TestimonyArchive(object):
    """Receives signed JSON testimonies and archives them.

    Receiving never raises for a bad signature: the verification outcome
    is archived alongside the entry so that an audit can later explain
    exactly why an entry does or does not count.
    """

    def __init__(self, registry):
        # type: (SignerRegistry) -> None
        self._registry = registry
        self._entries = []  # type: List[ArchiveEntry]

    def receive(self, json_object, signer, received_at):
        # type: (JsonDict, str, int) -> ArchiveEntry
        """Archive a signed JSON testimony received at a given time.

        The body identity, the signer's permission snapshot and the
        receipt timestamp are archived as independent attributes.

        Args:
            json_object: The signed JSON object.
            signer: The signing entity whose signature is expected.
            received_at: The receipt timestamp.

        Returns:
            The archived entry.
        """
        digest = body_digest(json_object)
        key_ids = list(
            json_object.get("signatures", {}).get(signer, {}).keys()
        )
        key_id = key_ids[0] if key_ids else ""

        signature_valid = False
        verify_key = self._registry.get_key(signer, key_id)
        if verify_key is not None:
            try:
                verify_signed_json(json_object, signer, verify_key)
                signature_valid = True
            except SignatureVerifyException:
                signature_valid = False

        entry = ArchiveEntry(
            digest=digest,
            signer=signer,
            key_id=key_id,
            signature_valid=signature_valid,
            permissions=self._registry.permissions_at(signer, received_at),
            received_at=received_at,
        )
        self._entries.append(entry)
        return entry

    def entries(self):
        # type: () -> List[ArchiveEntry]
        """All archived entries, in receipt order."""
        return list(self._entries)


class Requirement(object):
    """One explicit dependency of a second-level approval: a testimony
    with a given body identity, from a given signer, holding a given
    permission at receipt time.
    """

    def __init__(self, digest, signer, permission):
        # type: (str, str, str) -> None
        self.body_digest = digest
        self.signer = signer
        self.permission = permission

    def as_dict(self):
        # type: () -> JsonDict
        return {
            "body_digest": self.body_digest,
            "signer": self.signer,
            "permission": self.permission,
        }


class RequirementReport(object):
    """Audit explanation for a single requirement."""

    def __init__(self, requirement):
        # type: (Requirement) -> None
        self.requirement = requirement
        self.satisfied = False
        # One dict per archive entry matching body+signer, each with the
        # per-attribute checks that decide whether it counts.
        self.candidates = []  # type: List[JsonDict]

    def as_dict(self):
        # type: () -> JsonDict
        return {
            "requirement": self.requirement.as_dict(),
            "satisfied": self.satisfied,
            "candidates": list(self.candidates),
        }


class ApprovalDecision(object):
    """The outcome of evaluating a bounded requirement set at a snapshot
    time, with a per-requirement audit trail.
    """

    def __init__(self, snapshot_at):
        # type: (int) -> None
        self.snapshot_at = snapshot_at
        self.reports = []  # type: List[RequirementReport]
        # Archived testimonies that no requirement refers to: parallel
        # submissions that are not automatically recognised.
        self.unrecognised = []  # type: List[JsonDict]

    @property
    def approved(self):
        # type: () -> bool
        """True only if every requirement is satisfied at the snapshot."""
        return bool(self.reports) and all(r.satisfied for r in self.reports)

    def signature_valid_but_not_approved(self):
        # type: () -> List[JsonDict]
        """Candidate entries whose signature verifies yet which do not
        count towards business approval (late, or missing permission).
        """
        rejected = []
        for report in self.reports:
            for candidate in report.candidates:
                if candidate["signature_valid"] and not candidate["counted"]:
                    rejected.append(candidate)
        return rejected

    def explain(self):
        # type: () -> JsonDict
        """A structured audit explanation of the decision."""
        return {
            "snapshot_at": self.snapshot_at,
            "approved": self.approved,
            "requirements": [r.as_dict() for r in self.reports],
            "unrecognised": list(self.unrecognised),
            "signature_valid_but_not_approved": (
                self.signature_valid_but_not_approved()
            ),
        }


def evaluate_approval(archive, requirements, snapshot_at):
    # type: (TestimonyArchive, List[Requirement], int) -> ApprovalDecision
    """Evaluate a bounded set of requirements against the archive.

    A requirement is satisfied only by an archived entry that:

    * matches the required body identity and signer,
    * has a valid signature,
    * held the required permission at receipt time, and
    * was received at or before the snapshot time.

    Entries received after the snapshot, and entries no requirement
    refers to, are never recognised.

    Args:
        archive: The testimony archive to evaluate against.
        requirements: The explicit, bounded dependency set.
        snapshot_at: The approval snapshot timestamp.

    Returns:
        The decision, including the audit explanation.
    """
    decision = ApprovalDecision(snapshot_at)
    matched_entry_ids = set()

    for requirement in requirements:
        report = RequirementReport(requirement)
        for entry in archive.entries():
            if (
                entry.body_digest != requirement.body_digest
                or entry.signer != requirement.signer
            ):
                continue
            matched_entry_ids.add(id(entry))

            in_snapshot = entry.received_at <= snapshot_at
            permission_ok = requirement.permission in entry.permissions
            counted = entry.signature_valid and permission_ok and in_snapshot
            report.candidates.append(
                {
                    "entry": entry.as_dict(),
                    "signature_valid": entry.signature_valid,
                    "permission_ok": permission_ok,
                    "in_snapshot": in_snapshot,
                    "counted": counted,
                }
            )
            if counted:
                report.satisfied = True
        decision.reports.append(report)

    for entry in archive.entries():
        if id(entry) not in matched_entry_ids:
            decision.unrecognised.append(entry.as_dict())

    return decision
