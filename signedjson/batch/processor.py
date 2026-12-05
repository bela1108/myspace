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

"""Nightly batch processing of reviewed tickets.

A batch is deterministic and restartable:

* terminal tickets (rejected, revoked or published) are skipped;
* every ticket is re-validated against its bound policy fingerprint and its
  original representation before signing;
* immediate revocations override bound snapshots, blocking sensitive
  documents even though their review already passed; and
* every failure appends a :class:`RejectionReason` rather than overwriting
  earlier evidence, so a re-run reproduces the same outcomes while keeping
  the full history of why earlier runs failed.
"""

from typing import Any, Callable, Dict, List, Optional, Sequence

from signedjson.batch.policy import SigningPolicy
from signedjson.batch.registry import PolicyRegistry
from signedjson.batch.signing import DocumentSigner
from signedjson.batch.ticket import (
    REASON_BATCH_FAILED,
    REASON_DOCUMENT_MUTATED,
    REJECTED,
    ReviewTicket,
    iter_open_tickets,
    verify_review_bindings,
)

class BatchProcessingError(RuntimeError):
    """Raised when a batch cannot be run at all (rather than rejecting items)."""


class BatchResult(object):
    """Outcome of one nightly batch run.

    Attributes:
        batch_id: Stable identifier of the batch run.
        published: Ticket ids that were signed and published.
        rejected: Ticket ids that were rejected during this run.
        skipped: Terminal ticket ids that were not reconsidered.
        failures: Ticket ids whose signer raised an error; they remain open
            and carry an appended ``batch_failed`` reason for re-runs.
    """

    def __init__(self, batch_id):
        # type: (str) -> None
        self.batch_id = batch_id
        self.published = []  # type: List[str]
        self.rejected = []  # type: List[str]
        self.skipped = []  # type: List[str]
        self.failures = []  # type: List[str]

    @property
    def succeeded(self):
        # type: () -> bool
        return not self.failures

    def to_dict(self):
        # type: () -> Dict[str, Any]
        return {
            "batch_id": self.batch_id,
            "published": list(self.published),
            "rejected": list(self.rejected),
            "skipped": list(self.skipped),
            "failures": list(self.failures),
        }

    def __eq__(self, other):
        # type: (object) -> bool
        if not isinstance(other, BatchResult):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    def __repr__(self):
        # type: () -> str
        return "BatchResult(%r)" % (self.to_dict(),)


class TicketStore(object):
    """In-memory ticket store with an optional JSON persistence hook.

    Persistence is deliberately delegated to :meth:`save` so tests and real
    deployments can plug in a file, database or transactional writer without
    coupling the processor to storage details.
    """

    def __init__(self, tickets=None, save=None):
        # type: (Optional[Sequence[ReviewTicket]], Optional[Callable[[], None]]) -> None
        self._tickets = {}  # type: Dict[str, ReviewTicket]
        self._save = save
        for ticket in tickets or ():
            self.add(ticket)

    def add(self, ticket):
        # type: (ReviewTicket) -> None
        if ticket.ticket_id in self._tickets:
            raise BatchProcessingError(
                "Duplicate ticket id %r" % ticket.ticket_id
            )
        self._tickets[ticket.ticket_id] = ticket

    def get(self, ticket_id):
        # type: (str) -> ReviewTicket
        try:
            return self._tickets[ticket_id]
        except KeyError:
            raise BatchProcessingError("Unknown ticket id %r" % ticket_id)

    def all(self):
        # type: () -> List[ReviewTicket]
        return list(self._tickets.values())

    def save(self):
        # type: () -> None
        if self._save is not None:
            self._save()


class NightlyBatchProcessor(object):
    """Runs one nightly batch over a :class:`TicketStore`."""

    def __init__(self, registry, signer, store=None):
        # type: (PolicyRegistry, DocumentSigner, Optional[TicketStore]) -> None
        self.registry = registry
        self.signer = signer
        self.store = store if store is not None else TicketStore()

    def run_batch(self, batch_id, current_documents):
        # type: (str, Dict[str, Dict[str, Any]]) -> BatchResult
        """Process every open ticket for one nightly run.

        Args:
            batch_id: Identifier recorded on rejection entries produced by
                this run; reusing it makes reruns auditable.
            current_documents: Mapping of ticket id to the document currently
                offered for publication.  Missing ids are treated as batch
                failures rather than silently dropping the ticket.

        Returns:
            A :class:`BatchResult` describing every ticket outcome.
        """
        result = BatchResult(batch_id)
        for ticket in self.store.all():
            if ticket.is_terminal():
                result.skipped.append(ticket.ticket_id)
                continue
            self._process_ticket(ticket, current_documents, result)
        self.store.save()
        return result

    def _process_ticket(self, ticket, current_documents, result):
        # type: (ReviewTicket, Dict[str, Dict[str, Any]], BatchResult) -> None
        ticket_id = ticket.ticket_id
        current_document = current_documents.get(ticket_id)
        if current_document is None:
            self._record_failure(
                ticket,
                result,
                "No current document was supplied for ticket %r" % ticket_id,
            )
            return

        binding_problems = verify_review_bindings(
            ticket, current_document, self.registry
        )
        if binding_problems:
            # A mutated document is a permanent rejection until re-reviewed;
            # a missing/altered policy is likewise not retriable in this batch.
            ticket.append_rejection(
                REASON_DOCUMENT_MUTATED,
                "; ".join(binding_problems),
                batch_id=result.batch_id,
            )
            ticket.status = REJECTED
            result.rejected.append(ticket_id)
            return

        policy = self.registry.resolve(
            ticket.policy_version, ticket.policy_fingerprint
        )
        effective_signers = self.registry.effective_signers(policy)
        revoked = self.registry.revoked_signers_in(policy)
        if revoked:
            detail = self._revocation_detail(revoked)
            if ticket.sensitive:
                # Immediate withdrawal: an already reviewed sensitive
                # document must never be published under the old approval.
                ticket.mark_revoked(detail, batch_id=result.batch_id)
                result.rejected.append(ticket_id)
                return
            if not effective_signers:
                ticket.mark_revoked(detail, batch_id=result.batch_id)
                result.rejected.append(ticket_id)
                return

        try:
            signed_document = self.signer.sign_document(
                ticket=ticket,
                document=current_document,
                policy=policy,
                effective_signers=effective_signers,
                batch_id=result.batch_id,
            )
        except Exception as error:  # noqa: BLE001 - evidence must be retained
            self._record_failure(ticket, result, str(error) or type(error).__name__)
            return

        ticket.mark_published(signed_document)
        result.published.append(ticket_id)

    def _record_failure(self, ticket, result, detail):
        # type: (ReviewTicket, BatchResult, str) -> None
        ticket.append_rejection(
            REASON_BATCH_FAILED,
            detail,
            batch_id=result.batch_id,
        )
        result.failures.append(ticket.ticket_id)

    @staticmethod
    def _revocation_detail(revoked):
        # type: (Sequence[Any]) -> str
        parts = [
            "signer %r revoked (seq %d): %s"
            % (record.signer, record.revoked_at, record.reason)
            for record in revoked
        ]
        return "; ".join(parts)

    def confirm_with_latest_snapshot(self, ticket, current_document):
        # type: (ReviewTicket, Dict[str, Any]) -> Dict[str, Any]
        """Confirm an unchanged, non-sensitive ticket under the latest policy.

        This covers documents whose approval did not change: ordinary policy
        publications only affect future batches, but a document that still
        matches its original representation may be confirmed using a fresh
        snapshot.  Sensitive documents and documents with revoked signers are
        refused.
        """
        if ticket.sensitive:
            raise BatchProcessingError(
                "Sensitive ticket %r cannot be confirmed from a fresh "
                "snapshot after eligibility changes" % ticket.ticket_id
            )
        binding_problems = verify_review_bindings(
            ticket, current_document, self.registry
        )
        if binding_problems:
            raise BatchProcessingError("; ".join(binding_problems))
        latest = self.registry.latest_policy()  # type: SigningPolicy
        effective_signers = self.registry.effective_signers(latest)
        if not effective_signers:
            raise BatchProcessingError(
                "Cannot confirm ticket %r: no effective signer remains in "
                "policy %r" % (ticket.ticket_id, latest.version)
            )
        signed_document = self.signer.sign_document(
            ticket=ticket,
            document=current_document,
            policy=latest,
            effective_signers=effective_signers,
            batch_id=None,
        )
        ticket.mark_published(signed_document)
        self.store.save()
        return signed_document

    def open_tickets(self):
        # type: () -> List[ReviewTicket]
        return list(iter_open_tickets(self.store.all()))
