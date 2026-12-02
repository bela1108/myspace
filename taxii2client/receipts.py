"""Source-scoped receipt projection for TAXII 2 collection operations.

A shared TAXII collection can receive batches from several contributors.
TAXII status resources describe one asynchronous add operation, but they do
not provide the local business identity of the contributor that owns each
explicit batch.  This module keeps that ownership binding outside the TAXII
payload and produces one detached receipt per source batch.

The receipt counts are always recomputed from the objects explicitly
registered for a source.  TAXII aggregate counts are retained only as
reconciliation evidence and are never copied into a supplier receipt.  Status
entries whose object identity cannot be matched to the explicit batch are
routed to a manual review queue instead of being attributed to a supplier.
"""

from __future__ import unicode_literals

import copy
import json
import os
import re
import tempfile
import uuid
from collections import OrderedDict, defaultdict
from collections.abc import Mapping
from datetime import datetime, timezone

from .exceptions import InvalidArgumentsError, ValidationError


ACCEPTED = "accepted"
FAILED = "failed"
PENDING = "pending"
MANUAL_REVIEW = "manual_review"

STATUS_PENDING = "pending"
STATUS_COMPLETE = "complete"

REASON_ACCEPTED = "accepted"
REASON_PENDING = "awaiting_taxii_status"
REASON_UNKNOWN_SOURCE = "unknown_source"
REASON_STATUS_GAP = "status_item_not_reported"
REASON_COUNT_MISMATCH = "aggregate_count_mismatch"
REASON_INVALID_OBJECT = "invalid_object"
REASON_DUPLICATE_OBJECT = "duplicate_object"
REASON_UNSUPPORTED_MEDIA_TYPE = "unsupported_media_type"
REASON_CONTENT_TOO_LARGE = "content_too_large"
REASON_ACCESS_DENIED = "access_denied"
REASON_COLLECTION_NOT_FOUND = "collection_not_found"
REASON_COLLECTION_UNAVAILABLE = "collection_unavailable"
REASON_DELIVERY_UNCONFIRMED = "delivery_unconfirmed"
REASON_PROCESSING_FAILED = "processing_failed"
REASON_UNBOUND_STATUS = "unbound_status"


def utc_timestamp():
    """Return a UTC ISO-8601 timestamp with microsecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def safe_filename(value):
    """Convert a source or batch identifier into a safe file name component."""
    text = str(value if value is not None else "unknown")
    text = re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("._")
    return text[:120] or "unknown"


def write_json_atomic(path, payload):
    """Write JSON to ``path`` via a temporary file and atomic replacement."""
    target = os.path.abspath(str(path))
    directory = os.path.dirname(target)
    os.makedirs(directory, exist_ok=True)
    descriptor, temporary_path = tempfile.mkstemp(
        prefix=".taxii-receipt-", suffix=".tmp", dir=directory
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temporary_path, target)
    except Exception:
        try:
            os.unlink(temporary_path)
        except OSError:
            pass
        raise
    return target


class PublicReason(object):
    """A stable, supplier-safe reason code and non-sensitive message."""

    __slots__ = ("code", "message")

    def __init__(self, code, message):
        self.code = code
        self.message = message

    def to_dict(self):
        return OrderedDict([("code", self.code), ("message", self.message)])

    def __repr__(self):
        return "PublicReason(code={!r}, message={!r})".format(
            self.code, self.message
        )


class ReasonPolicy(object):
    """Classify TAXII and transport errors into publicly releasable reasons.

    Raw server messages may contain internal paths, credentials, or other
    source identifiers.  By default they are used only for classification and
    are never copied into a supplier receipt.  Callers may supply explicit
    public messages or resolver callables for their own reason vocabulary.
    """

    DEFAULT_PUBLIC_MESSAGES = OrderedDict([
        (REASON_ACCEPTED, "Object was accepted by the TAXII collection."),
        (REASON_PENDING, "Object is waiting for the TAXII status result."),
        (MANUAL_REVIEW, "Object requires manual source verification."),
        (REASON_UNKNOWN_SOURCE,
         "Status identity does not match an explicit source batch; "
         "the object was routed to manual review."),
        (REASON_STATUS_GAP,
         "A terminal TAXII status did not report this explicitly delivered "
         "object; reconciliation is required."),
        (REASON_COUNT_MISMATCH,
         "The TAXII aggregate count differs from the explicit batch count; "
         "receipt counts were recomputed from the batch."),
        (REASON_INVALID_OBJECT,
         "The object failed validation or could not be processed as valid "
         "STIX/TAXII content."),
        (REASON_DUPLICATE_OBJECT,
         "The object duplicates an object already known to the collection."),
        (REASON_UNSUPPORTED_MEDIA_TYPE,
         "The collection does not support the submitted media type."),
        (REASON_CONTENT_TOO_LARGE,
         "The submitted batch exceeds the collection content limit."),
        (REASON_ACCESS_DENIED,
         "The collection rejected the submission because the caller is not "
         "authorized to write to it."),
        (REASON_COLLECTION_NOT_FOUND,
         "The configured TAXII collection endpoint was not found."),
        (REASON_COLLECTION_UNAVAILABLE,
         "The TAXII collection did not return a confirmed processing result."),
        (REASON_DELIVERY_UNCONFIRMED,
         "Delivery was not confirmed by a TAXII status resource and requires "
         "manual reconciliation."),
        (REASON_PROCESSING_FAILED,
         "The collection could not process the object; see the batch and "
         "reason code for tracking."),
        (REASON_UNBOUND_STATUS,
         "The status update has no explicit source batch binding and was "
         "not applied to any receipt."),
    ])

    DEFAULT_PATTERNS = (
        (re.compile(
            r"duplicate|already\s+exists|already\s+present|unique\s+constraint",
            re.IGNORECASE),
         REASON_DUPLICATE_OBJECT),
        (re.compile(
            r"unauthorized|forbidden|access\s+denied|permission\s+denied",
            re.IGNORECASE),
         REASON_ACCESS_DENIED),
        (re.compile(
            r"media\s+type|content-?type|unsupported\s+(?:media|content)",
            re.IGNORECASE),
         REASON_UNSUPPORTED_MEDIA_TYPE),
        (re.compile(
            r"too\s+large|max[_s-]?content|payload\s+size|content\s+length\s+limit",
            re.IGNORECASE),
         REASON_CONTENT_TOO_LARGE),
        (re.compile(
            r"invalid|malformed|schema|validation|validate|pars(?:e|ing|er)",
            re.IGNORECASE),
         REASON_INVALID_OBJECT),
        (re.compile(
            r"unable\s+to\s+process|processing\s+failed|internal\s+server|"
            r"server\s+error|exception|failure",
            re.IGNORECASE),
         REASON_PROCESSING_FAILED),
    )

    def __init__(self, public_messages=None, resolvers=None):
        self.public_messages = OrderedDict(self.DEFAULT_PUBLIC_MESSAGES)
        if public_messages:
            self.public_messages.update(public_messages)
        self.resolvers = list(resolvers or [])

    def classify_message(self, message):
        """Return a stable reason code for a raw TAXII error message."""
        if not message:
            return REASON_PROCESSING_FAILED
        text = str(message)
        for pattern, code in self.DEFAULT_PATTERNS:
            if pattern.search(text):
                return code
        return REASON_PROCESSING_FAILED

    def _coerce_resolver_result(self, result, fallback_code):
        if result is None:
            return None
        if isinstance(result, PublicReason):
            return result
        if isinstance(result, Mapping):
            code = result.get("code", fallback_code)
            message = result.get("message") or self.public_messages.get(
                code, self.public_messages[REASON_PROCESSING_FAILED]
            )
            return PublicReason(code, message)
        if isinstance(result, tuple) and len(result) >= 2:
            return PublicReason(result[0], result[1])
        return PublicReason(fallback_code, self.public_messages[fallback_code])

    def reason_for_code(self, code):
        """Return the configured public reason for a stable code."""
        public_code = code if code in self.public_messages else REASON_PROCESSING_FAILED
        return PublicReason(public_code, self.public_messages[public_code])

    def reason_for_state(self, state):
        mapping = {
            ACCEPTED: REASON_ACCEPTED,
            PENDING: REASON_PENDING,
            MANUAL_REVIEW: MANUAL_REVIEW,
            FAILED: REASON_PROCESSING_FAILED,
        }
        return self.reason_for_code(mapping.get(state, REASON_PROCESSING_FAILED))

    def reason_for_failure(self, message=None, code=None):
        """Classify a status failure entry without exposing raw text."""
        for resolver in self.resolvers:
            result = resolver(code, message)
            reason = self._coerce_resolver_result(
                result, code or self.classify_message(message)
            )
            if reason is not None:
                return reason

        candidate = code if code in self.public_messages else None
        if candidate is None:
            candidate = self.classify_message(message)
        return self.reason_for_code(candidate)

    def classify_submission_error(self, exc):
        """Classify an exception from ``Collection.add_objects``.

        Returns a ``(item_state, PublicReason)`` tuple.  A response with an
        explicit HTTP error is treated as failed; a connection/timeout or a
        server error without a TAXII status is unconfirmed and enters review.
        """
        response = getattr(exc, "response", None)
        status_code = getattr(response, "status_code", None)
        body = None
        if response is not None:
            try:
                body = response.json()
            except Exception:
                body = getattr(response, "text", None)
        message = self._extract_error_message(body, exc)

        if status_code is None:
            return MANUAL_REVIEW, self.reason_for_failure(
                message=message, code=REASON_DELIVERY_UNCONFIRMED
            )

        if status_code in (401, 403):
            code = REASON_ACCESS_DENIED
            state = FAILED
        elif status_code == 404:
            code = REASON_COLLECTION_NOT_FOUND
            state = FAILED
        elif status_code == 409:
            code = REASON_DUPLICATE_OBJECT
            state = FAILED
        elif status_code == 413:
            code = REASON_CONTENT_TOO_LARGE
            state = FAILED
        elif status_code == 415:
            code = REASON_UNSUPPORTED_MEDIA_TYPE
            state = FAILED
        elif status_code in (400, 422):
            code = REASON_INVALID_OBJECT
            state = FAILED
        elif 500 <= int(status_code) < 600:
            code = REASON_COLLECTION_UNAVAILABLE
            state = MANUAL_REVIEW
        else:
            code = self.classify_message(message)
            state = FAILED
        return state, self.reason_for_failure(message=message, code=code)

    @staticmethod
    def _extract_error_message(body, exc):
        if isinstance(body, Mapping):
            for key in ("message", "description", "title", "error"):
                value = body.get(key)
                if isinstance(value, str) and value.strip():
                    return value
            error = body.get("error")
            if isinstance(error, Mapping):
                for key in ("message", "description", "title"):
                    value = error.get(key)
                    if isinstance(value, str) and value.strip():
                        return value
        return str(exc)


class DeliveryRecord(object):
    """One object occurrence in an explicitly source-bound batch."""

    def __init__(self, index, object_id, object_value):
        self.index = index
        self.object_id = object_id
        self.object = object_value
        self.state = PENDING
        self.reason_code = REASON_PENDING
        self.public_message = None
        self.status_id = None
        self.server_version = None
        self.updated_at = None

    def apply(self, state, reason, status_id, updated_at, server_version=None):
        self.state = state
        self.reason_code = reason.code
        self.public_message = reason.message
        self.status_id = status_id
        self.updated_at = updated_at
        if server_version is not None:
            self.server_version = server_version


class ReceiptItem(object):
    """The public projection of one explicitly delivered object."""

    def __init__(self, delivery):
        self.sequence = delivery.index + 1
        self.object_id = delivery.object_id
        self.outcome = delivery.state
        self.reason_code = delivery.reason_code
        self.reason = delivery.public_message
        self.taxii_status_id = delivery.status_id

    def to_dict(self):
        return OrderedDict([
            ("sequence", self.sequence),
            ("object_id", self.object_id),
            ("outcome", self.outcome),
            ("reason_code", self.reason_code),
            ("reason", self.reason),
            ("taxii_status_id", self.taxii_status_id),
        ])


class SourceReceipt(object):
    """A detached, source-scoped receipt for one explicit batch."""

    def __init__(self, batch, created_at):
        self.receipt_id = "receipt-" + batch.batch_id
        self.source_id = batch.source_id
        self.batch_id = batch.batch_id
        self.created_at = batch.created_at
        self.updated_at = created_at
        self.taxii_status_id = None
        self.status = STATUS_PENDING
        self.final = False
        self.counts = self.empty_counts()
        self.items = []
        self.server_counts = None
        self.reconciliation_issues = []

    @staticmethod
    def empty_counts():
        return OrderedDict([
            ("delivered", 0),
            (ACCEPTED, 0),
            (FAILED, 0),
            (PENDING, 0),
            (MANUAL_REVIEW, 0),
        ])

    def rebuild(self, batch, updated_at, server_counts=None, issues=None):
        self.updated_at = updated_at
        self.items = [ReceiptItem(delivery) for delivery in batch.deliveries]
        counts = self.empty_counts()
        counts["delivered"] = len(batch.deliveries)
        for delivery in batch.deliveries:
            counts[delivery.state] += 1
        self.counts = counts
        self.server_counts = dict(server_counts) if server_counts else None
        self.reconciliation_issues = [dict(issue) for issue in (issues or [])]

        if counts[PENDING]:
            self.status = STATUS_PENDING
            self.final = False
        elif counts[MANUAL_REVIEW]:
            self.status = MANUAL_REVIEW
            self.final = True
        else:
            self.status = STATUS_COMPLETE
            self.final = True

    def to_dict(self):
        document = OrderedDict([
            ("receipt_id", self.receipt_id),
            ("source_id", self.source_id),
            ("batch_id", self.batch_id),
            ("taxii_status_id", self.taxii_status_id),
            ("status", self.status),
            ("final", self.final),
            ("created_at", self.created_at),
            ("updated_at", self.updated_at),
            ("counts", self.counts),
            ("items", [item.to_dict() for item in self.items]),
        ])
        if self.reconciliation_issues:
            document["reconciliation"] = list(self.reconciliation_issues)
        return document

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent) + "\n"

    def write(self, path):
        return write_json_atomic(path, self.to_dict())


class ManualReviewItem(object):
    """An object that cannot be attributed to an explicit source."""

    def __init__(self, review_id, object_id, status_id, reason_code,
                 observed_at, observed_outcome=None, context_batch_id=None,
                 raw_entry=None):
        self.review_id = review_id
        self.object_id = object_id
        self.status_id = status_id
        self.reason_code = reason_code
        self.observed_at = observed_at
        self.observed_outcome = observed_outcome
        self.context_batch_id = context_batch_id
        self.source_id = None
        self.status = "open"
        self.resolved_at = None
        self.raw_entry = copy.deepcopy(raw_entry)

    def resolve(self, source_id, resolved_at):
        if not isinstance(source_id, str) or not source_id.strip():
            raise InvalidArgumentsError(
                "Manual review resolution requires an explicit source_id."
            )
        self.source_id = source_id.strip()
        self.status = "resolved"
        self.resolved_at = resolved_at

    def to_dict(self, include_evidence=True):
        document = OrderedDict([
            ("review_id", self.review_id),
            ("object_id", self.object_id),
            ("status_id", self.status_id),
            ("reason_code", self.reason_code),
            ("observed_outcome", self.observed_outcome),
            ("observed_at", self.observed_at),
            ("context_batch_id", self.context_batch_id),
            ("source_id", self.source_id),
            ("status", self.status),
            ("resolved_at", self.resolved_at),
        ])
        if include_evidence:
            document["raw_entry"] = self.raw_entry
        return document


class ManualReviewQueue(object):
    """Deduplicated operator queue for unidentified status identities."""

    def __init__(self):
        self.items = []
        self._keys = set()

    def record(self, object_id, status_id, observed_at, outcome=None,
               reason_code=REASON_UNKNOWN_SOURCE, context_batch_id=None,
               raw_entry=None):
        key = (status_id, str(object_id), outcome or reason_code)
        if key in self._keys:
            for item in self.items:
                if (item.status_id, str(item.object_id),
                        item.observed_outcome or item.reason_code) == key:
                    return item
        item = ManualReviewItem(
            "review-" + uuid.uuid4().hex,
            object_id,
            status_id,
            reason_code,
            observed_at,
            observed_outcome=outcome,
            context_batch_id=context_batch_id,
            raw_entry=raw_entry,
        )
        self.items.append(item)
        self._keys.add(key)
        return item

    def resolve(self, review_id, source_id):
        for item in self.items:
            if item.review_id == review_id:
                item.resolve(source_id, utc_timestamp())
                return item
        raise InvalidArgumentsError("Unknown manual review item '{}'".format(review_id))

    def to_dict(self, include_evidence=True):
        return OrderedDict([
            ("items", [item.to_dict(include_evidence=include_evidence)
                       for item in self.items]),
        ])

    def write(self, path, include_evidence=True):
        return write_json_atomic(path, self.to_dict(include_evidence=include_evidence))


class SourceBatch(object):
    """An explicit delivery owned by one known contributor source.

    The source is supplied by the caller's trusted intake boundary.  It is
    never inferred from STIX ``created_by_ref``, TAXII status counts, or
    server error text.
    """

    def __init__(self, source_id, envelope=None, objects=None, batch_id=None,
                 created_at=None, metadata=None):
        if not isinstance(source_id, str) or not source_id.strip():
            raise InvalidArgumentsError("A non-empty explicit source_id is required.")
        self.source_id = source_id.strip()
        self.batch_id = str(batch_id) if batch_id else "batch-" + uuid.uuid4().hex
        self.created_at = created_at or utc_timestamp()
        self.metadata = dict(metadata or {})
        self.envelope = self._build_envelope(envelope, objects)
        self.deliveries = []
        self._object_index = defaultdict(list)

        for index, object_value in enumerate(self.envelope.get("objects", [])):
            object_id = self._object_id(object_value, index)
            delivery = DeliveryRecord(index, object_id, object_value)
            self.deliveries.append(delivery)
            self._object_index[object_id].append(delivery)

        if not self.deliveries:
            raise InvalidArgumentsError("A source batch must contain at least one object.")

    @staticmethod
    def _build_envelope(envelope, objects):
        if envelope is None:
            if objects is None:
                raise InvalidArgumentsError(
                    "SourceBatch requires an envelope or an objects list."
                )
            envelope_value = {"objects": list(objects)}
        elif isinstance(envelope, Mapping):
            envelope_value = dict(envelope)
            if objects is not None:
                envelope_value["objects"] = list(objects)
        elif isinstance(envelope, (str, bytes)):
            try:
                text = envelope.decode("utf-8") if isinstance(envelope, bytes) else envelope
                parsed = json.loads(text)
            except (ValueError, UnicodeDecodeError) as exc:
                raise InvalidArgumentsError("Source envelope is not valid JSON: {}".format(exc))
            if not isinstance(parsed, Mapping):
                raise InvalidArgumentsError("Source envelope must be a JSON object.")
            envelope_value = dict(parsed)
            if objects is not None:
                envelope_value["objects"] = list(objects)
        else:
            raise TypeError("Unsupported source envelope type '{}'".format(
                type(envelope).__name__))

        if not isinstance(envelope_value.get("objects"), list):
            raise InvalidArgumentsError("TAXII envelope must contain an 'objects' list.")
        return copy.deepcopy(envelope_value)

    @staticmethod
    def _object_id(object_value, index):
        if isinstance(object_value, Mapping):
            object_id = object_value.get("id")
            if object_id is not None and str(object_id).strip():
                return str(object_id)
        if isinstance(object_value, str):
            stripped = object_value.strip()
            if stripped.startswith("{"):
                try:
                    parsed = json.loads(stripped)
                except ValueError:
                    parsed = None
                if isinstance(parsed, Mapping) and parsed.get("id"):
                    return str(parsed["id"])
            if stripped:
                return stripped
        raise InvalidArgumentsError(
            "Object at index {} has no explicit STIX/object id.".format(index)
        )


class ReceiptCoordinator(object):
    """Reconcile TAXII collection statuses into source-scoped receipts.

    Usage with the existing TAXII client::

        coordinator = ReceiptCoordinator()
        receipt = coordinator.submit(collection, "supplier-a", envelope)
        coordinator.refresh_batch(receipt.batch_id)
        coordinator.write_receipts("receipts/")

    Status updates are applied only when their TAXII status id is bound to
    an explicitly registered source batch.  Unknown statuses and unmatched
    object identities never mutate an existing supplier receipt.
    """

    STATUS_FIELDS = (
        "id", "status", "total_count", "success_count", "failure_count",
        "pending_count", "request_timestamp", "successes", "failures",
        "pendings",
    )

    def __init__(self, reason_policy=None, clock=None):
        self.reason_policy = reason_policy or ReasonPolicy()
        self._clock = clock or utc_timestamp
        self.batches = OrderedDict()
        self.receipts = OrderedDict()
        self.status_bindings = {}
        self.status_handles = {}
        self.manual_reviews = ManualReviewQueue()
        self.unbound_status_updates = []
        self.reconciliation_issues = []

    def now(self):
        return self._clock()

    def register_batch(self, batch):
        if not isinstance(batch, SourceBatch):
            raise TypeError("register_batch expects a SourceBatch instance.")
        if batch.batch_id in self.batches:
            raise InvalidArgumentsError(
                "Batch id '{}' is already registered.".format(batch.batch_id)
            )
        self.batches[batch.batch_id] = batch
        receipt = SourceReceipt(batch, self.now())
        pending_reason = self.reason_policy.reason_for_state(PENDING)
        for delivery in batch.deliveries:
            delivery.apply(PENDING, pending_reason, None, self.now())
        receipt.rebuild(batch, self.now())
        self.receipts[batch.batch_id] = receipt
        return receipt

    def _get_batch(self, batch_id):
        try:
            return self.batches[batch_id]
        except KeyError:
            raise InvalidArgumentsError(
                "Unknown explicit source batch '{}'".format(batch_id)
            )

    def bind_status(self, batch_id, status_id):
        self._get_batch(batch_id)
        owner = self.status_bindings.get(status_id)
        if owner is not None and owner != batch_id:
            raise InvalidArgumentsError(
                "TAXII status '{}' is already bound to batch '{}'; it cannot "
                "be rebound to '{}'.".format(status_id, owner, batch_id)
            )
        self.status_bindings[status_id] = batch_id
        self.receipts[batch_id].taxii_status_id = status_id

    def submit(self, collection, source_id, envelope=None, objects=None,
               batch_id=None, wait_for_completion=False, **add_kwargs):
        """Submit an explicit source batch through a TAXII Collection."""
        batch = SourceBatch(
            source_id,
            envelope=envelope,
            objects=objects,
            batch_id=batch_id,
        )
        self.register_batch(batch)
        try:
            status = collection.add_objects(
                batch.envelope,
                wait_for_completion=wait_for_completion,
                **add_kwargs
            )
        except Exception as exc:
            self._record_submission_error(batch, exc)
            raise

        self.status_handles[batch.batch_id] = status
        status_id = self.status_identifier(status)
        self.bind_status(batch.batch_id, status_id)
        self.apply_status(status, batch_id=batch.batch_id)
        return self.receipts[batch.batch_id]

    def _record_submission_error(self, batch, exc):
        state, reason = self.reason_policy.classify_submission_error(exc)
        updated_at = self.now()
        for delivery in batch.deliveries:
            delivery.apply(state, reason, None, updated_at)
        receipt = self.receipts[batch.batch_id]
        issue = PublicReason(reason.code, reason.message).to_dict()
        receipt.rebuild(batch, updated_at, issues=[issue])
        self.reconciliation_issues.append(OrderedDict([
            ("at", updated_at),
            ("batch_id", batch.batch_id),
            ("source_id", batch.source_id),
            ("code", reason.code),
        ]))
        return receipt

    def refresh_batch(self, batch_id):
        """Refresh the stored TAXII Status handle for a registered batch."""
        status = self.status_handles.get(batch_id)
        if status is None:
            raise InvalidArgumentsError(
                "No live TAXII status handle is stored for batch '{}'."
                .format(batch_id)
            )
        return self.refresh_status(status)

    def refresh_status(self, status):
        """Call ``Status.refresh()`` when available and apply the update."""
        refresh = getattr(status, "refresh", None)
        if callable(refresh):
            refresh()
        return self.apply_status(status)

    def apply_status(self, status, batch_id=None):
        """Reconcile a TAXII Status resource into its bound source receipt.

        Returns the updated ``SourceReceipt`` for a bound status, or ``None``
        for an unbound status that is intentionally ignored.
        """
        data = self.status_to_dict(status)
        status_id = data.get("id")
        if not status_id:
            raise ValidationError(
                "No 'id' in TAXII Status for receipt reconciliation."
            )

        updated_at = self.now()
        if batch_id is None:
            batch_id = self.status_bindings.get(status_id)
        else:
            self._get_batch(batch_id)
            self.bind_status(batch_id, status_id)

        if batch_id is None:
            self.unbound_status_updates.append(OrderedDict([
                ("at", updated_at),
                ("status_id", status_id),
                ("status", data.get("status")),
                ("reason_code", REASON_UNBOUND_STATUS),
            ]))
            return None

        batch = self._get_batch(batch_id)
        receipt = self.receipts[batch_id]
        receipt.taxii_status_id = status_id

        server_counts = OrderedDict()
        for field in ("total_count", "success_count", "failure_count",
                      "pending_count"):
            if field in data:
                server_counts[field] = data.get(field)

        issues = []
        issues.extend(self._count_reconciliation_issues(data, batch))

        matched_indices = set()
        id_cursors = defaultdict(int)
        for outcome, field_name in (
                (ACCEPTED, "successes"),
                (FAILED, "failures"),
                (PENDING, "pendings")):
            entries = data.get(field_name) or []
            if not isinstance(entries, list):
                raise ValidationError(
                    "TAXII Status field '{}' must be a list.".format(field_name)
                )
            for entry in entries:
                entry_id, entry_data = self.entry_parts(entry)
                delivery = self._match_delivery(
                    batch, entry_id, id_cursors, matched_indices
                )
                if delivery is None:
                    self.manual_reviews.record(
                        entry_id,
                        status_id,
                        updated_at,
                        outcome=outcome,
                        context_batch_id=batch_id,
                        raw_entry=entry_data,
                    )
                    continue

                matched_indices.add(delivery.index)
                if outcome == ACCEPTED:
                    reason = self.reason_policy.reason_for_state(ACCEPTED)
                elif outcome == PENDING:
                    reason = self.reason_policy.reason_for_state(PENDING)
                else:
                    message = entry_data.get("message") if isinstance(
                        entry_data, Mapping) else None
                    code = entry_data.get("code") if isinstance(
                        entry_data, Mapping) else None
                    reason = self.reason_policy.reason_for_failure(
                        message=message, code=code
                    )
                server_version = entry_data.get("version") if isinstance(
                    entry_data, Mapping) else None
                delivery.apply(
                    outcome, reason, status_id, updated_at, server_version
                )

        terminal = str(data.get("status") or "").lower() == STATUS_COMPLETE
        has_detail_lists = any(
            field in data for field in ("successes", "failures", "pendings")
        )
        if terminal and has_detail_lists:
            gap_reason = self.reason_policy.reason_for_code(REASON_STATUS_GAP)
            for delivery in batch.deliveries:
                if delivery.index not in matched_indices and delivery.state == PENDING:
                    delivery.apply(
                        MANUAL_REVIEW, gap_reason, status_id, updated_at
                    )

        receipt.rebuild(
            batch,
            updated_at,
            server_counts=server_counts,
            issues=issues,
        )
        return receipt

    def _match_delivery(self, batch, entry_id, id_cursors, matched_indices):
        if entry_id is None:
            return None
        candidates = batch._object_index.get(str(entry_id), [])
        cursor = id_cursors[str(entry_id)]
        while cursor < len(candidates) and candidates[cursor].index in matched_indices:
            cursor += 1
            id_cursors[str(entry_id)] = cursor
        if cursor >= len(candidates):
            return None
        delivery = candidates[cursor]
        id_cursors[str(entry_id)] = cursor + 1
        return delivery

    def _count_reconciliation_issues(self, data, batch):
        issues = []
        total_count = data.get("total_count")
        if isinstance(total_count, int) and total_count != len(batch.deliveries):
            reason = self.reason_policy.reason_for_code(REASON_COUNT_MISMATCH)
            issue = reason.to_dict()
            issues.append(issue)
            self.reconciliation_issues.append(OrderedDict([
                ("at", self.now()),
                ("batch_id", batch.batch_id),
                ("source_id", batch.source_id),
                ("status_id", data.get("id")),
                ("code", REASON_COUNT_MISMATCH),
                ("server_total_count", total_count),
                ("recomputed_delivered", len(batch.deliveries)),
            ]))

        count_fields = ("success_count", "failure_count", "pending_count")
        counts = [data.get(field) for field in count_fields]
        if all(isinstance(value, int) for value in counts) and isinstance(
                total_count, int):
            if sum(counts) != total_count:
                reason = self.reason_policy.reason_for_code(REASON_COUNT_MISMATCH)
                issues.append(reason.to_dict())
        return issues

    @staticmethod
    def status_to_dict(status):
        if isinstance(status, Mapping):
            return dict(status)
        raw = getattr(status, "_raw", None)
        if isinstance(raw, Mapping):
            return dict(raw)
        data = {}
        for field in ReceiptCoordinator.STATUS_FIELDS:
            if hasattr(status, field):
                data[field] = getattr(status, field)
        if data.get("id"):
            return data
        raise TypeError(
            "Unsupported TAXII status payload type '{}'".format(
                type(status).__name__)
        )

    @classmethod
    def status_identifier(cls, status):
        return cls.status_to_dict(status).get("id")

    @staticmethod
    def entry_parts(entry):
        if isinstance(entry, Mapping):
            return entry.get("id"), dict(entry)
        if isinstance(entry, str):
            return entry, {"id": entry}
        return None, {"value": entry}

    def receipts_for_source(self, source_id):
        return [
            receipt for receipt in self.receipts.values()
            if receipt.source_id == source_id
        ]

    def receipt_for_batch(self, batch_id):
        return self.receipts.get(batch_id)

    def receipt_for_source(self, source_id, batch_id=None):
        if batch_id is not None:
            return self.receipts.get(batch_id)
        receipts = self.receipts_for_source(source_id)
        return receipts[-1] if receipts else None

    def public_receipt_dict(self, source_id=None, batch_id=None):
        receipt = self.receipt_for_source(source_id, batch_id)
        if receipt is None:
            return None
        return receipt.to_dict()

    def write_receipts(self, directory, batch_ids=None):
        if batch_ids is None:
            receipts = list(self.receipts.values())
        else:
            receipts = [self._get_batch_receipt(batch_id) for batch_id in batch_ids]
        os.makedirs(directory, exist_ok=True)
        paths = []
        for receipt in receipts:
            filename = "receipt-{}-{}.json".format(
                safe_filename(receipt.source_id),
                safe_filename(receipt.batch_id),
            )
            paths.append(receipt.write(os.path.join(directory, filename)))
        return paths

    def _get_batch_receipt(self, batch_id):
        receipt = self.receipts.get(batch_id)
        if receipt is None:
            raise InvalidArgumentsError("Unknown receipt batch '{}'".format(batch_id))
        return receipt

    def write_manual_review(self, path, include_evidence=True):
        return self.manual_reviews.write(path, include_evidence=include_evidence)
