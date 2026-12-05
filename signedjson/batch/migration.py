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

"""Deterministic migration of legacy pre-review records into tickets.

Legacy systems often stored only a document, a signer list and a free-text
decision.  Migration reconstructs the review-time bindings (policy
fingerprint and representation digest) and stamps every migrated ticket with
an audit entry.  The conversion is a pure function of its inputs: feeding the
same legacy rows and the same policy registry yields identical output, which
makes both migration and batch failures reproducible.
"""

from typing import Any, Iterable, List, Mapping, Optional, Sequence

from signedjson.batch.policy import SigningPolicy, SigningPolicyError
from signedjson.batch.registry import PolicyRegistry
from signedjson.batch.ticket import (
    APPROVED,
    PENDING,
    REASON_MIGRATION,
    REJECTED,
    ReviewTicket,
    ReviewTicketError,
)

LEGACY_SCHEMA_VERSION = 0
SCHEMA_VERSION = 1


class MigrationError(ValueError):
    """Raised when a legacy record cannot be migrated."""


def _require(payload, key, ticket_id):
    # type: (Mapping[str, Any], str, str) -> Any
    try:
        return payload[key]
    except (KeyError, TypeError):
        raise MigrationError(
            "Legacy record %r missing required field %r" % (ticket_id, key)
        )


def _resolve_migration_policy(registry, policy_version, ticket_id, signers):
    # type: (PolicyRegistry, str, str, Sequence[str]) -> SigningPolicy
    if policy_version is None:
        # Rows without an explicit version are reconstructed from their
        # stored signer list, then published so the fingerprint is stable.
        reconstructed = SigningPolicy(
            version="legacy-%s" % ticket_id, signers=signers
        )
        try:
            registry.publish(reconstructed)
        except SigningPolicyError:
            reconstructed = registry.get_policy(reconstructed.version)
        return reconstructed

    policy = registry.get_policy(policy_version)
    if list(policy.signers) != list(signers):
        raise MigrationError(
            "Legacy record %r signers %r do not match policy %r %r"
            % (ticket_id, list(signers), policy_version, list(policy.signers))
        )
    return policy


def migrate_legacy_records(legacy_records, registry, policy_version=None):
    # type: (Iterable[Mapping[str, Any]], PolicyRegistry, Optional[str])
    #      -> List[ReviewTicket]
    """Convert legacy rows into bound :class:`ReviewTicket` instances.

    Each legacy row must contain ``ticket_id``, ``document`` (the reviewed
    JSON object), ``signers`` (the signer list at review time) and
    ``decision`` of ``approved``, ``rejected`` or ``pending``.

    A policy is resolved (or reconstructed when no version is given) and its
    fingerprint is bound onto the ticket, so later policy publications cannot
    alter the reviewed snapshot.

    Returns the migrated tickets in the same order as the input rows.
    """
    migrated = []  # type: List[ReviewTicket]
    for row in legacy_records:
        ticket_id = _require(row, "ticket_id", "<unknown>")
        document = _require(row, "document", ticket_id)
        signers = _require(row, "signers", ticket_id)
        decision = _require(row, "decision", ticket_id)
        if not isinstance(signers, list) or not signers:
            raise MigrationError(
                "Legacy record %r needs a non-empty 'signers' list" % ticket_id
            )
        if decision not in (APPROVED, REJECTED, PENDING):
            raise MigrationError(
                "Legacy record %r has unknown decision %r"
                % (ticket_id, decision)
            )

        row_policy_version = row.get("policy_version", policy_version)
        policy = _resolve_migration_policy(
            registry, row_policy_version, ticket_id, signers
        )

        sensitive = bool(row.get("sensitive", False))
        try:
            ticket = ReviewTicket(
                ticket_id=ticket_id,
                document=document,
                policy=policy,
                sensitive=sensitive,
            )
        except ReviewTicketError as error:
            raise MigrationError(str(error))

        if decision in (APPROVED, REJECTED):
            ticket.mark_reviewed(approved=decision == APPROVED)
        detail = (
            "Migrated from legacy schema %d to %d using policy %s (%s)"
            % (
                LEGACY_SCHEMA_VERSION,
                SCHEMA_VERSION,
                policy.version,
                policy.fingerprint,
            )
        )
        ticket.append_rejection(REASON_MIGRATION, detail)
        migrated.append(ticket)
    return migrated
