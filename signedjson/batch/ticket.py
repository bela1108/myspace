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

"""Pre-review tickets bound to a policy snapshot and a document representation.

Each ticket records exactly what a human reviewer saw:

* the canonical JSON bytes of the document (its *original representation*);
* a hash of those bytes, re-checked at confirmation time so a document that
  drifted after review cannot be published under the old approval;
* the version and fingerprint of the :class:`SigningPolicy` in force at
  review time; and
* an append-only list of :class:`RejectionReason` entries.

Rejection reasons are never deleted: re-running a batch after a failure
appends new evidence while keeping every prior reason auditable.
"""

import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional, Sequence

from canonicaljson import encode_canonical_json

from signedjson.batch.policy import SigningPolicy, SigningPolicyError

# Ticket lifecycle states.
PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"
REVOKED = "revoked"
PUBLISHED = "published"

TERMINAL_STATES = frozenset((REJECTED, REVOKED, PUBLISHED))

# Stable reason codes.  They are part of the persisted record, so they use
# string constants rather than enum ordering.
REASON_POLICY_REJECTED = "policy_rejected"
REASON_SIGNER_REVOKED = "signer_revoked"
REASON_DOCUMENT_MUTATED = "document_mutated"
REASON_BATCH_FAILED = "batch_failed"
REASON_MIGRATION = "migration"

_REPRESENTATION_PREFIX = "sha256:"


class ReviewTicketError(ValueError):
    """Raised when a ticket transition or serialisation is invalid."""


def canonical_representation(document):
    # type: (Dict[str, Any]) -> bytes
    """Return the canonical JSON representation reviewed for a document."""
    if not isinstance(document, dict):
        raise ReviewTicketError("Reviewed document must be a JSON object")
    return encode_canonical_json(document)


def representation_hash(representation):
    # type: (bytes) -> str
    """Hash a canonical representation into a self-describing digest."""
    return _REPRESENTATION_PREFIX + hashlib.sha256(representation).hexdigest()


class RejectionReason(object):
    """One immutable rejection entry on a ticket's audit trail.

    Attributes:
        code: Stable machine-readable reason code.
        detail: Human-readable explanation captured at rejection time.
        batch_id: The nightly batch that observed the rejection, or ``None``
            for rejections produced outside a batch run (e.g. migration).
        sequence: Monotonic, 1-based position on the ticket's trail.
    """

    def __init__(self, code, detail, batch_id=None, sequence=0):
        # type: (str, str, Optional[str], int) -> None
        self.code = code
        self.detail = detail
        self.batch_id = batch_id
        self.sequence = sequence

    def to_dict(self):
        # type: () -> Dict[str, Any]
        return {
            "code": self.code,
            "detail": self.detail,
            "batch_id": self.batch_id,
            "sequence": self.sequence,
        }

    @classmethod
    def from_dict(cls, payload):
        # type: (Dict[str, Any]) -> RejectionReason
        try:
            return cls(
                code=payload["code"],
                detail=payload["detail"],
                batch_id=payload.get("batch_id"),
                sequence=payload["sequence"],
            )
        except (KeyError, TypeError) as error:
            raise ReviewTicketError(
                "Malformed rejection reason: %s" % (error,)
            )

    def __eq__(self, other):
        # type: (object) -> bool
        if not isinstance(other, RejectionReason):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    def __repr__(self):
        # type: () -> str
        return (
            "RejectionReason(code=%r, detail=%r, batch_id=%r, sequence=%d)"
            % (self.code, self.detail, self.batch_id, self.sequence)
        )


class ReviewTicket(object):
    """A pre-review ticket with immutable review-time bindings.

    Args:
        ticket_id: Stable identifier of the document/ticket.
        document: The document exactly as reviewed.  Its canonical JSON bytes
            and hash are captured immediately and never updated.
        policy: The policy snapshot in force at review time.
        sensitive: Whether the document requires an unrevoked signer to be
            publishable.  Sensitive documents cannot be published once any of
            their bound signers lose eligibility; non-sensitive documents may
            still be confirmed from a fresh snapshot when nothing else
            changed.
    """

    def __init__(self, ticket_id, document, policy, sensitive=False):
        # type: (str, Dict[str, Any], SigningPolicy, bool) -> None
        if not isinstance(ticket_id, str) or not ticket_id:
            raise ReviewTicketError("Ticket id must be a non-empty string")
        representation = canonical_representation(document)

        self.ticket_id = ticket_id
        self.original_representation = representation  # type: bytes
        self.representation_digest = representation_hash(representation)
        self.policy_version = policy.version  # type: str
        self.policy_fingerprint = policy.fingerprint  # type: str
        self.sensitive = bool(sensitive)
        self.status = PENDING  # type: str
        self.published_document = None  # type: Optional[Dict[str, Any]]
        self._rejections = []  # type: List[RejectionReason]

    @property
    def rejections(self):
        # type: () -> Sequence[RejectionReason]
        """Return the full, append-only rejection trail."""
        return tuple(self._rejections)

    def rejection_codes(self):
        # type: () -> List[str]
        return [reason.code for reason in self._rejections]

    def append_rejection(self, code, detail, batch_id=None):
        # type: (str, str, Optional[str]) -> RejectionReason
        """Append a rejection reason without discarding earlier reasons."""
        reason = RejectionReason(
            code=code,
            detail=detail,
            batch_id=batch_id,
            sequence=len(self._rejections) + 1,
        )
        self._rejections.append(reason)
        return reason

    def mark_reviewed(self, approved):
        # type: (bool) -> str
        """Record the human pre-review decision."""
        if self.status != PENDING:
            raise ReviewTicketError(
                "Ticket %r cannot be reviewed from state %r"
                % (self.ticket_id, self.status)
            )
        self.status = APPROVED if approved else REJECTED
        return self.status

    def mark_revoked(self, detail, batch_id=None):
        # type: (str, Optional[str]) -> None
        """Record an immediate eligibility withdrawal and block publication."""
        if self.is_terminal():
            raise ReviewTicketError(
                "Ticket %r cannot be revoked from state %r"
                % (self.ticket_id, self.status)
            )
        self.append_rejection(REASON_SIGNER_REVOKED, detail, batch_id=batch_id)
        self.status = REVOKED

    def mark_published(self, signed_document):
        # type: (Dict[str, Any]) -> None
        if self.is_terminal():
            raise ReviewTicketError(
                "Ticket %r cannot be published from state %r"
                % (self.ticket_id, self.status)
            )
        self.published_document = signed_document
        self.status = PUBLISHED

    def matches_representation(self, document):
        # type: (Dict[str, Any]) -> bool
        """Check whether a document still matches the reviewed representation."""
        try:
            representation = canonical_representation(document)
        except ReviewTicketError:
            return False
        return representation_hash(representation) == self.representation_digest

    def is_terminal(self):
        # type: () -> bool
        return self.status in TERMINAL_STATES

    def to_dict(self):
        # type: () -> Dict[str, Any]
        payload = {
            "ticket_id": self.ticket_id,
            "status": self.status,
            "sensitive": self.sensitive,
            "original_representation": self.original_representation.decode(
                "utf-8"
            ),
            "representation_digest": self.representation_digest,
            "policy_version": self.policy_version,
            "policy_fingerprint": self.policy_fingerprint,
            "rejections": [reason.to_dict() for reason in self._rejections],
        }
        if self.published_document is not None:
            payload["published_document"] = self.published_document
        return payload

    @classmethod
    def from_dict(cls, payload, policy):
        # type: (Dict[str, Any], SigningPolicy) -> ReviewTicket
        """Rebuild a ticket and re-verify every review-time binding."""
        try:
            ticket_id = payload["ticket_id"]
            representation_text = payload["original_representation"]
            digest = payload["representation_digest"]
            policy_version = payload["policy_version"]
            policy_fingerprint = payload["policy_fingerprint"]
        except (KeyError, TypeError) as error:
            raise ReviewTicketError("Malformed ticket record: %s" % (error,))

        if policy.version != policy_version:
            raise ReviewTicketError(
                "Ticket %r bound to policy %r but %r was supplied"
                % (ticket_id, policy_version, policy.version)
            )
        if policy.fingerprint != policy_fingerprint:
            raise ReviewTicketError(
                "Ticket %r policy fingerprint no longer matches policy %r"
                % (ticket_id, policy_version)
            )

        representation = representation_text.encode("utf-8")
        if representation_hash(representation) != digest:
            raise ReviewTicketError(
                "Ticket %r original representation fails its digest check"
                % ticket_id
            )
        if not isinstance(payload.get("rejections", []), list):
            raise ReviewTicketError(
                "Ticket %r rejection trail must be a list" % ticket_id
            )

        document = json.loads(representation_text)
        ticket = cls(
            ticket_id=ticket_id,
            document=document,
            policy=policy,
            sensitive=bool(payload.get("sensitive", False)),
        )
        if payload["status"] not in (
            PENDING,
            APPROVED,
            REJECTED,
            REVOKED,
            PUBLISHED,
        ):
            raise ReviewTicketError(
                "Ticket %r has unknown status %r"
                % (ticket_id, payload["status"])
            )
        ticket.status = payload["status"]
        ticket._rejections = [
            RejectionReason.from_dict(item) for item in payload["rejections"]
        ]
        ticket.published_document = payload.get("published_document")
        return ticket


def verify_review_bindings(ticket, document, registry):
    # type: (ReviewTicket, Dict[str, Any], object) -> List[str]
    """Re-check the bindings captured when a ticket was reviewed.

    Returns the list of human-readable problems found.  An empty list means
    the document still matches its original representation and the bound
    policy snapshot still resolves to its reviewed fingerprint.
    """
    problems = []  # type: List[str]
    if not ticket.matches_representation(document):
        problems.append(
            "Document for ticket %r no longer matches its reviewed "
            "representation %s" % (ticket.ticket_id, ticket.representation_digest)
        )
    try:
        registry.resolve(ticket.policy_version, ticket.policy_fingerprint)
    except SigningPolicyError as error:
        problems.append(str(error))
    return problems


def iter_open_tickets(tickets):
    # type: (Iterable[ReviewTicket]) -> Iterable[ReviewTicket]
    """Yield tickets that have not reached a terminal state."""
    for ticket in tickets:
        if not ticket.is_terminal():
            yield ticket
