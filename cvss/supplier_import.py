"""
Provenance-aware offline import for supplier CVSS 3.1 scores.

This module does not implement CVSS mathematics.  It separates an inbound
supplier submission into sourced and sign-off layers, keeps customer-owned
environment fields locked, builds the effective CVSS 3.1 vector, and delegates
scoring to the existing cvss.cvss3.CVSS3 kernel.

The default merge rule is deliberately conservative:

* supplier base/temporal metrics are allowed to update the score;
* supplier environment metrics are retained as external claims;
* a customer-locked environment field always wins;
* an unadopted or missing environment field is omitted so the CVSS 3.1 kernel
  applies its own Not Defined and modified-metric inheritance rules.

Example::

    from cvss.supplier_import import LockedEnvironmentRegistry, import_supplier_score

    registry = LockedEnvironmentRegistry()
    registry.lock("asset-42", "CR", "H", signed_by="security-owner")
    result = import_supplier_score({
        "subject_id": "asset-42",
        "supplier_id": "acme",
        "signoff_status": "signed_off",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }, registry)
    print(result.scores, result.report())
"""

from __future__ import unicode_literals

import argparse
import csv
import json
import os
import re
import sys
from collections import OrderedDict
from decimal import Decimal

from .constants3 import (
    ENVIRONMENTAL_METRICS,
    METRICS_ABBREVIATIONS,
    METRICS_ABBREVIATIONS_JSON,
    METRICS_MANDATORY,
    METRICS_VALUES,
    TEMPORAL_METRICS,
)
from .cvss3 import CVSS3
from .exceptions import CVSSError

CVSS_31_PREFIX = "CVSS:3.1/"
DEFAULT_SUBJECT_ID = "default"
DEFAULT_CUSTOMER_SOURCE = "customer-security-owner"

BASE_LAYER = "base"
TEMPORAL_LAYER = "temporal"
SUPPLIER_ENVIRONMENT_LAYER = "supplier_environment"
LOCAL_ENVIRONMENT_LAYER = "local_environment"

SOURCE_SUPPLIER = "supplier"
SOURCE_CUSTOMER = "customer"
SOURCE_KERNEL = "cvss_kernel"

STATUS_RECEIVED = "received"
STATUS_VERIFIED = "verified"
STATUS_SIGNED_OFF = "signed_off"
STATUS_LOCKED = "locked"
STATUS_PENDING = "pending"
STATUS_REJECTED = "rejected"

_SIGNOFF_ALIASES = {
    "acknowledged": STATUS_RECEIVED,
    "received": STATUS_RECEIVED,
    "submitted": STATUS_RECEIVED,
    "unverified": STATUS_PENDING,
    "pending": STATUS_PENDING,
    "verified": STATUS_VERIFIED,
    "accepted": STATUS_VERIFIED,
    "confirmed": STATUS_VERIFIED,
    "signed": STATUS_SIGNED_OFF,
    "signed_off": STATUS_SIGNED_OFF,
    "approved": STATUS_SIGNED_OFF,
    "locked": STATUS_LOCKED,
    "rejected": STATUS_REJECTED,
    "refused": STATUS_REJECTED,
}

DISPOSITION_SUPPLIER_BASE = "effective_supplier_base"
DISPOSITION_SUPPLIER_TEMPORAL = "effective_supplier_temporal"
DISPOSITION_LOCKED_LOCAL = "effective_locked_local_environment"
DISPOSITION_LOCKED_OVERRIDE = "locked_local_overrides_supplier_claim"
DISPOSITION_ADOPTED_ENVIRONMENT = "customer_adopted_supplier_environment"
DISPOSITION_EXTERNAL_CLAIM_NOT_ADOPTED = "external_environment_claim_recorded_only"
DISPOSITION_KERNEL_NOT_DEFINED = "cvss_kernel_not_defined_neutral"
DISPOSITION_KERNEL_INHERITED_BASE = "cvss_kernel_inherited_from_base"
DISPOSITION_EXTERNAL_CLAIM_INHERITED_BASE = (
    "external_environment_claim_not_adopted_kernel_inherited_base"
)

ENVIRONMENT_REQUIREMENT_METRICS = ("CR", "IR", "AR")
MODIFIED_BASE_METRICS = (
    "MAV",
    "MAC",
    "MPR",
    "MUI",
    "MS",
    "MC",
    "MI",
    "MA",
)
MODIFIED_TO_BASE = OrderedDict(
    (
        ("MAV", "AV"),
        ("MAC", "AC"),
        ("MPR", "PR"),
        ("MUI", "UI"),
        ("MS", "S"),
        ("MC", "C"),
        ("MI", "I"),
        ("MA", "A"),
    )
)

METRIC_CATEGORIES = OrderedDict()
for _metric in METRICS_MANDATORY:
    METRIC_CATEGORIES[_metric] = BASE_LAYER
for _metric in TEMPORAL_METRICS:
    METRIC_CATEGORIES[_metric] = TEMPORAL_LAYER
for _metric in ENVIRONMENT_REQUIREMENT_METRICS:
    METRIC_CATEGORIES[_metric] = "environment_requirement"
for _metric in MODIFIED_BASE_METRICS:
    METRIC_CATEGORIES[_metric] = "modified_base"

_METRIC_ALIASES = {}
for _metric in METRICS_ABBREVIATIONS:
    _METRIC_ALIASES[_metric.lower()] = _metric
for _metric, _json_name in METRICS_ABBREVIATIONS_JSON.items():
    _compact = re.sub(r"[^A-Za-z0-9]", "", _json_name).lower()
    _METRIC_ALIASES[_compact] = _metric


class SupplierImportError(CVSSError):
    """Base class for offline supplier score import failures."""


class InvalidSupplierScoreError(SupplierImportError):
    """Raised when a supplier record or CVSS 3.1 metric is invalid."""


class LockedFieldConflictError(SupplierImportError):
    """Raised when an import or caller tries to change a locked local field."""


class OfflineImportFileError(SupplierImportError):
    """Raised when an offline batch file cannot be read or decoded."""


def normalize_signoff_status(value):
    """Return the canonical sign-off status for a supplied status value."""
    if value is None:
        return STATUS_RECEIVED
    text = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    return _SIGNOFF_ALIASES.get(text, text)


def normalize_metric_name(name):
    """Normalize a CVSS abbreviation or JSON schema metric name."""
    if not isinstance(name, str) or not name.strip():
        raise InvalidSupplierScoreError("CVSS metric name must be a non-empty string")
    compact = re.sub(r"[^A-Za-z0-9]", "", name).lower()
    metric = _METRIC_ALIASES.get(compact)
    if metric is None:
        raise InvalidSupplierScoreError('Unknown CVSS 3.1 metric "{0}"'.format(name))
    return metric


def normalize_metric_value(metric, value):
    """Validate and canonicalize one CVSS 3.1 metric value."""
    if value is None:
        return None
    text = str(value).strip().upper()
    if text not in METRICS_VALUES[metric]:
        allowed = ", ".join(sorted(METRICS_VALUES[metric]))
        raise InvalidSupplierScoreError(
            'Invalid value "{0}" for CVSS 3.1 metric {1}; expected one of {2}'.format(
                value, metric, allowed
            )
        )
    return text


def normalize_metric_map(data, context="supplier metrics"):
    """Normalize a mapping of metric names to CVSS codes."""
    if data is None:
        return OrderedDict()
    if not isinstance(data, dict):
        raise InvalidSupplierScoreError(
            "{0} must be a mapping, got {1}".format(context, type(data).__name__)
        )
    result = OrderedDict()
    for raw_name, raw_value in data.items():
        metric = normalize_metric_name(raw_name)
        value = normalize_metric_value(metric, raw_value)
        if value is None:
            continue
        if metric in result and result[metric] != value:
            raise InvalidSupplierScoreError(
                "Conflicting values for metric {0}: {1} and {2}".format(
                    metric, result[metric], value
                )
            )
        result[metric] = value
    return result


def build_cvss31_vector(metrics):
    """Build a canonical-order CVSS 3.1 vector from normalized metric codes."""
    fields = []
    for metric in METRICS_ABBREVIATIONS:
        if metric in metrics:
            fields.append("{0}:{1}".format(metric, metrics[metric]))
    return CVSS_31_PREFIX + "/".join(fields)


def _decimal_to_float(value):
    if isinstance(value, Decimal):
        return float(value)
    return value


def _is_flat_environment_mapping(data):
    if not isinstance(data, dict) or not data:
        return False
    for key in data:
        try:
            metric = normalize_metric_name(key)
        except SupplierImportError:
            return False
        if metric not in ENVIRONMENTAL_METRICS:
            return False
    return True


class InputLayer(object):
    """A sourced layer of metric assignments with receipt/sign-off metadata."""

    def __init__(
        self,
        layer_id,
        role,
        source,
        metrics=None,
        signoff_status=STATUS_RECEIVED,
        signed_by=None,
        received_at=None,
        note=None,
    ):
        self.layer_id = layer_id
        self.role = role
        self.source = source or SOURCE_SUPPLIER
        self.metrics = normalize_metric_map(metrics, role)
        self.signoff_status = normalize_signoff_status(signoff_status)
        self.signed_by = signed_by
        self.received_at = received_at
        self.note = note

    def as_dict(self):
        return OrderedDict(
            (
                ("layer_id", self.layer_id),
                ("role", self.role),
                ("source", self.source),
                ("signoff_status", self.signoff_status),
                ("signed_by", self.signed_by),
                ("received_at", self.received_at),
                ("note", self.note),
                ("metrics", dict(self.metrics)),
            )
        )


class LockedField(object):
    """One customer-owned, immutable environment metric lock."""

    def __init__(
        self,
        metric,
        value,
        source=DEFAULT_CUSTOMER_SOURCE,
        signed_by=None,
        locked_at=None,
        reason=None,
    ):
        self.metric = normalize_metric_name(metric)
        if self.metric not in ENVIRONMENTAL_METRICS:
            raise LockedFieldConflictError(
                'Only CVSS environmental metrics can be locked, got "{0}"'.format(metric)
            )
        self.value = normalize_metric_value(self.metric, value)
        self.source = source or DEFAULT_CUSTOMER_SOURCE
        self.signoff_status = STATUS_LOCKED
        self.signed_by = signed_by
        self.locked_at = locked_at
        self.reason = reason

    def as_dict(self):
        return OrderedDict(
            (
                ("metric", self.metric),
                ("value", self.value),
                ("source", self.source),
                ("signoff_status", self.signoff_status),
                ("signed_by", self.signed_by),
                ("locked_at", self.locked_at),
                ("reason", self.reason),
            )
        )


class LockedEnvironmentRegistry(object):
    """
    Customer-owned environment locks keyed by subject (asset/vulnerability).

    Supplier imports never call lock and therefore cannot replace a locked
    value.  A security owner can explicitly replace a lock with replace=True
    during a separate maintenance action.
    """

    def __init__(self, locks=None, source=DEFAULT_CUSTOMER_SOURCE):
        self.source = source
        self._locks = OrderedDict()
        if locks is not None:
            self.add_lock_payload(locks)

    @property
    def subjects(self):
        return list(self._locks.keys())

    def lock(
        self,
        subject_id,
        metric,
        value,
        source=None,
        signed_by=None,
        locked_at=None,
        reason=None,
        replace=False,
    ):
        subject = str(subject_id or DEFAULT_SUBJECT_ID)
        metric = normalize_metric_name(metric)
        if metric not in ENVIRONMENTAL_METRICS:
            raise LockedFieldConflictError(
                'Only CVSS environmental metrics can be locked, got "{0}"'.format(metric)
            )
        value = normalize_metric_value(metric, value)
        subject_locks = self._locks.setdefault(subject, OrderedDict())
        existing = subject_locks.get(metric)
        if existing is not None and existing.value != value and not replace:
            raise LockedFieldConflictError(
                'Locked field {0}/{1} is "{2}"; refusing supplier or duplicate '
                'write of "{3}". Use replace=True through the customer owner API.'.format(
                    subject, metric, existing.value, value
                )
            )
        field = LockedField(
            metric,
            value,
            source=source or self.source,
            signed_by=signed_by,
            locked_at=locked_at,
            reason=reason,
        )
        subject_locks[metric] = field
        return field

    def lock_many(self, subject_id, metrics, **metadata):
        normalized = normalize_metric_map(metrics, "locked environment metrics")
        return [
            self.lock(subject_id, metric, value, **metadata) for metric, value in normalized.items()
        ]

    def get(self, subject_id, metric):
        subject_locks = self._locks.get(str(subject_id or DEFAULT_SUBJECT_ID))
        if subject_locks is None:
            return None
        return subject_locks.get(normalize_metric_name(metric))

    def fields(self, subject_id):
        subject_locks = self._locks.get(str(subject_id or DEFAULT_SUBJECT_ID), OrderedDict())
        return OrderedDict((metric, field.value) for metric, field in subject_locks.items())

    def local_layer(self, subject_id):
        fields = self.fields(subject_id)
        if not fields:
            return None
        return InputLayer(
            "customer-locked-environment:{0}".format(subject_id or DEFAULT_SUBJECT_ID),
            LOCAL_ENVIRONMENT_LAYER,
            self.source,
            fields,
            signoff_status=STATUS_LOCKED,
            note="Customer security owner maintained and locked environment values",
        )

    def add_mapping(self, data):
        if not isinstance(data, dict):
            raise LockedFieldConflictError("Lock mapping must be a dictionary")
        for subject, mapping in data.items():
            if (
                isinstance(mapping, dict)
                and "metrics" in mapping
                and isinstance(mapping["metrics"], dict)
            ):
                self.lock_many(
                    subject,
                    mapping["metrics"],
                    source=mapping.get("source") or self.source,
                    signed_by=mapping.get("signed_by"),
                    locked_at=mapping.get("locked_at"),
                    reason=mapping.get("reason"),
                )
            elif isinstance(mapping, dict):
                for metric, entry in mapping.items():
                    if isinstance(entry, LockedField):
                        self._locks.setdefault(subject, OrderedDict())[entry.metric] = entry
                    elif isinstance(entry, dict):
                        self.lock(
                            subject,
                            metric,
                            entry.get("value"),
                            source=entry.get("source") or self.source,
                            signed_by=entry.get("signed_by"),
                            locked_at=entry.get("locked_at"),
                            reason=entry.get("reason"),
                        )
                    else:
                        self.lock(subject, metric, entry)
            else:
                raise LockedFieldConflictError(
                    'Lock entry for subject "{0}" must be a mapping'.format(subject)
                )
        return self

    def add_lock_payload(self, payload, default_subject_id=DEFAULT_SUBJECT_ID):
        if isinstance(payload, list):
            for record in payload:
                self._add_lock_record(record)
        elif isinstance(payload, dict):
            if "subjects" in payload and isinstance(payload["subjects"], dict):
                if payload.get("source"):
                    self.source = payload["source"]
                self.add_mapping(payload["subjects"])
            elif "locks" in payload:
                if payload.get("source"):
                    self.source = payload["source"]
                self.add_mapping(payload["locks"])
            elif "subject_id" in payload and "metrics" in payload:
                self._add_lock_record(payload)
            elif _is_flat_environment_mapping(payload):
                self._add_lock_record({"subject_id": default_subject_id, "metrics": payload})
            else:
                self.add_mapping(payload)
        else:
            raise LockedFieldConflictError("Unsupported lock payload")
        return self

    def _add_lock_record(self, record):
        if not isinstance(record, dict):
            raise LockedFieldConflictError("Each lock record must be a dictionary")
        subject = record.get("subject_id") or record.get("subject") or DEFAULT_SUBJECT_ID
        metrics = record.get("metrics") or record.get("locked_metrics") or {}
        self.lock_many(
            subject,
            metrics,
            source=record.get("source") or self.source,
            signed_by=record.get("signed_by"),
            locked_at=record.get("locked_at"),
            reason=record.get("reason"),
        )
        return self

    def snapshot(self):
        return OrderedDict(
            (
                ("format", "cvss-supplier-locks/1"),
                ("source", self.source),
                (
                    "subjects",
                    OrderedDict(
                        (
                            subject,
                            OrderedDict(
                                (metric, field.as_dict()) for metric, field in fields.items()
                            ),
                        )
                        for subject, fields in self._locks.items()
                    ),
                ),
            )
        )

    def save(self, path):
        write_json_file(path, self.snapshot())
        return path

    @classmethod
    def load(cls, path):
        return cls().add_lock_payload(read_json_or_jsonl(path))


class FieldResolution(object):
    """Explanation of the effective value and disposition for one metric."""

    def __init__(
        self,
        metric,
        category,
        effective_value,
        source,
        layer_role,
        disposition,
        explanation,
        signoff_status=None,
        requested_value=None,
        candidates=None,
    ):
        self.metric = metric
        self.category = category
        self.requested_value = requested_value
        self.effective_value = effective_value
        self.source = source
        self.layer_role = layer_role
        self.signoff_status = signoff_status
        self.disposition = disposition
        self.explanation = explanation
        self.candidates = candidates or []
        self.kernel_metric_value = effective_value
        self.kernel_weight = None

    def as_dict(self):
        return OrderedDict(
            (
                ("metric", self.metric),
                ("category", self.category),
                ("requested_value", self.requested_value),
                ("effective_value", self.effective_value),
                ("kernel_metric_value", self.kernel_metric_value),
                ("kernel_weight", self.kernel_weight),
                ("source", self.source),
                ("layer_role", self.layer_role),
                ("signoff_status", self.signoff_status),
                ("disposition", self.disposition),
                ("explanation", self.explanation),
                ("candidates", self.candidates),
            )
        )


class SupplierImportResult(object):
    """Scored result plus complete layer and field provenance."""

    def __init__(
        self,
        submission,
        layers,
        resolutions,
        cvss_object,
        effective_vector,
        locked_overrides,
        ignored_claims,
        warnings,
        adopted_environment=False,
    ):
        self.submission = submission
        self.layers = layers
        self.resolutions = resolutions
        self.cvss = cvss_object
        self.vector = effective_vector
        self.locked_overrides = locked_overrides
        self.ignored_claims = ignored_claims
        self.warnings = warnings
        self.adopted_environment = adopted_environment

    @property
    def scores(self):
        return self.cvss.scores()

    @property
    def severities(self):
        return self.cvss.severities()

    def resolution(self, metric):
        for resolution in self.resolutions:
            if resolution.metric == normalize_metric_name(metric):
                return resolution
        raise KeyError(metric)

    def report(self):
        submission = self.submission
        lines = [
            "CVSS 3.1 supplier score import report",
            "subject: {0}".format(submission["subject_id"]),
            "supplier: {0} ({1})".format(submission["supplier_id"], submission["source"]),
            "batch: {0}; record: {1}".format(
                submission.get("batch_id") or "-", submission.get("record_id") or "-"
            ),
            "supplier sign-off: {0}{1}{2}".format(
                submission["signoff_status"],
                " by {0}".format(submission["signed_by"]) if submission.get("signed_by") else "",
                (
                    " at {0}".format(submission["received_at"])
                    if submission.get("received_at")
                    else ""
                ),
            ),
            "scores base/temporal/environmental: {0}".format(
                ", ".join(str(score) for score in self.scores)
            ),
            "severities base/temporal/environmental: {0}".format(", ".join(self.severities)),
            "effective CVSS 3.1 vector: {0}".format(self.cvss.clean_vector()),
            "",
            "Field resolution:",
        ]
        for resolution in self.resolutions:
            weight = "n/a" if resolution.kernel_weight is None else str(resolution.kernel_weight)
            lines.append(
                "- {metric} [{category}] effective={effective} kernel={kernel} "
                "weight={weight} source={source} status={status} disposition={disposition}".format(
                    metric=resolution.metric,
                    category=resolution.category,
                    effective=resolution.effective_value,
                    kernel=resolution.kernel_metric_value,
                    weight=weight,
                    source=resolution.source,
                    status=resolution.signoff_status or "-",
                    disposition=resolution.disposition,
                )
            )
            lines.append("  explanation: {0}".format(resolution.explanation))

        if self.locked_overrides:
            lines.extend(["", "Locked customer fields protected:"])
            for item in self.locked_overrides:
                lines.append(
                    "- {metric}: locked {locked} from {source}; supplier claim "
                    "{metric}:{supplier_claim} from {supplier_source} was not written".format(
                        **item
                    )
                )
        if self.ignored_claims:
            lines.extend(["", "External claims retained as evidence only:"])
            for item in self.ignored_claims:
                lines.append(
                    "- {metric}: supplier value {value} from {source} ({status})".format(**item)
                )
        if self.warnings:
            lines.extend(["", "Warnings:"])
            lines.extend("- {0}".format(warning) for warning in self.warnings)
        return "\n".join(lines)

    def as_dict(self):
        submission = self.submission
        return OrderedDict(
            (
                ("status", "imported"),
                ("subject_id", submission["subject_id"]),
                ("supplier_id", submission["supplier_id"]),
                ("source", submission["source"]),
                ("batch_id", submission.get("batch_id")),
                ("record_id", submission.get("record_id")),
                ("signoff_status", submission["signoff_status"]),
                ("signed_by", submission.get("signed_by")),
                ("received_at", submission.get("received_at")),
                ("adopt_unlocked_environment", self.adopted_environment),
                ("vector", self.vector),
                ("clean_vector", self.cvss.clean_vector()),
                (
                    "scores",
                    OrderedDict(
                        (
                            ("base", self.scores[0]),
                            ("temporal", self.scores[1]),
                            ("environmental", self.scores[2]),
                        )
                    ),
                ),
                (
                    "severities",
                    OrderedDict(
                        (
                            ("base", self.severities[0]),
                            ("temporal", self.severities[1]),
                            ("environmental", self.severities[2]),
                        )
                    ),
                ),
                ("layers", [layer.as_dict() for layer in self.layers]),
                ("resolutions", [resolution.as_dict() for resolution in self.resolutions]),
                ("locked_overrides", self.locked_overrides),
                ("ignored_external_claims", self.ignored_claims),
                ("warnings", self.warnings),
                ("report", self.report()),
            )
        )


class ImportFailure(object):
    """A failed record in a batch import."""

    def __init__(self, index, record, error):
        self.index = index
        self.record_id = record.get("record_id") if isinstance(record, dict) else None
        self.subject_id = record.get("subject_id") if isinstance(record, dict) else None
        self.supplier_id = record.get("supplier_id") if isinstance(record, dict) else None
        self.error = str(error)
        self.error_type = type(error).__name__

    def as_dict(self):
        return OrderedDict(
            (
                ("index", self.index),
                ("record_id", self.record_id),
                ("subject_id", self.subject_id),
                ("supplier_id", self.supplier_id),
                ("error_type", self.error_type),
                ("error", self.error),
            )
        )


class BatchImportReport(object):
    """Per-record outcomes for an offline supplier batch."""

    def __init__(self):
        self.results = []
        self.failures = []

    @property
    def ok(self):
        return not self.failures

    def as_dict(self):
        return OrderedDict(
            (
                (
                    "status",
                    "completed" if not self.failures else "completed_with_failures",
                ),
                ("imported", len(self.results)),
                ("failed", len(self.failures)),
                ("results", [result.as_dict() for result in self.results]),
                ("failures", [failure.as_dict() for failure in self.failures]),
            )
        )


def _metrics_from_vector(vector_text):
    if not isinstance(vector_text, str):
        raise InvalidSupplierScoreError("CVSS vector must be a string")
    vector_text = vector_text.strip()
    if not vector_text.startswith(CVSS_31_PREFIX):
        raise InvalidSupplierScoreError(
            "Layered supplier import requires a CVSS:3.1 vector; use CVSS3 directly "
            "for legacy CVSS 3.0 or bare vectors"
        )
    metrics = OrderedDict()
    for field in vector_text[len(CVSS_31_PREFIX) :].split("/"):
        if not field:
            raise InvalidSupplierScoreError(
                'Empty field in CVSS 3.1 vector "{0}"'.format(vector_text)
            )
        try:
            raw_metric, raw_value = field.split(":", 1)
        except ValueError:
            raise InvalidSupplierScoreError('Malformed CVSS field "{0}"'.format(field))
        metric = normalize_metric_name(raw_metric)
        value = normalize_metric_value(metric, raw_value)
        if metric in metrics and metrics[metric] != value:
            raise InvalidSupplierScoreError(
                'Duplicate conflicting metric "{0}" in supplier vector'.format(metric)
            )
        metrics[metric] = value
    return metrics


def _mapping_from_record(record, keys):
    for key in keys:
        value = record.get(key)
        if value is None:
            continue
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                raise InvalidSupplierScoreError(
                    'Metric section "{0}" must be a mapping or JSON object'.format(key)
                )
        if not isinstance(value, dict):
            raise InvalidSupplierScoreError(
                'Metric section "{0}" must be a mapping, got {1}'.format(key, type(value).__name__)
            )
        return value
    return OrderedDict()


def _prepare_submission(record):
    if isinstance(record, SupplierImportResult):
        raise InvalidSupplierScoreError("Import result cannot be imported again as a record")
    if isinstance(record, str):
        record = {"vector": record}
    if not isinstance(record, dict):
        raise InvalidSupplierScoreError("Supplier score record must be a mapping")

    signoff = record.get("signoff")
    if isinstance(signoff, dict):
        status = signoff.get("status", record.get("signoff_status"))
        signed_by = signoff.get("signed_by", record.get("signed_by"))
        received_at = signoff.get("received_at", record.get("received_at"))
    else:
        status = record.get("signoff_status") or signoff
        signed_by = record.get("signed_by")
        received_at = record.get("received_at")

    supplier_id = str(
        record.get("supplier_id")
        or record.get("vendor_id")
        or record.get("source_id")
        or "unknown-supplier"
    )
    source = str(record.get("source") or "{0}:{1}".format(SOURCE_SUPPLIER, supplier_id))
    subject_id = str(
        record.get("subject_id")
        or record.get("asset_id")
        or record.get("target_id")
        or DEFAULT_SUBJECT_ID
    )

    supplier_metrics = OrderedDict()

    def merge_metrics(metrics, label):
        normalized = normalize_metric_map(metrics, label)
        for metric, value in normalized.items():
            if metric in supplier_metrics and supplier_metrics[metric] != value:
                raise InvalidSupplierScoreError(
                    "Conflicting {0} value for metric {1}: {2} and {3}".format(
                        label, metric, supplier_metrics[metric], value
                    )
                )
            supplier_metrics[metric] = value

    vector_text = record.get("vector") or record.get("cvss_vector")
    if vector_text:
        merge_metrics(_metrics_from_vector(vector_text), "vector")

    merge_metrics(record.get("metrics"), "metrics")
    merge_metrics(_mapping_from_record(record, ("base_metrics", "base")), "base_metrics")
    merge_metrics(
        _mapping_from_record(record, ("temporal_metrics", "temporal")),
        "temporal_metrics",
    )
    merge_metrics(
        _mapping_from_record(
            record,
            ("environment_metrics", "environmental_metrics", "environment", "environmental"),
        ),
        "environment_metrics",
    )

    base_metrics = OrderedDict()
    temporal_metrics = OrderedDict()
    environment_metrics = OrderedDict()
    for metric, value in supplier_metrics.items():
        category = METRIC_CATEGORIES[metric]
        if category == BASE_LAYER:
            base_metrics[metric] = value
        elif category == TEMPORAL_LAYER:
            temporal_metrics[metric] = value
        else:
            environment_metrics[metric] = value

    missing_base = [metric for metric in METRICS_MANDATORY if metric not in base_metrics]
    if missing_base:
        raise InvalidSupplierScoreError(
            "Supplier base layer is missing mandatory CVSS 3.1 metrics: {0}".format(
                ", ".join(missing_base)
            )
        )

    return OrderedDict(
        (
            ("subject_id", subject_id),
            ("supplier_id", supplier_id),
            ("source", source),
            ("batch_id", record.get("batch_id")),
            ("record_id", record.get("record_id") or record.get("id")),
            ("signoff_status", normalize_signoff_status(status)),
            ("signed_by", signed_by),
            ("received_at", received_at),
            ("adoption_authority", record.get("adoption_authority")),
            ("base_metrics", base_metrics),
            ("temporal_metrics", temporal_metrics),
            ("environment_metrics", environment_metrics),
        )
    )


def _candidate(source, value, status, role, adopted=False, signed_by=None, received_at=None):
    return OrderedDict(
        (
            ("source", source),
            ("role", role),
            ("value", value),
            ("signoff_status", normalize_signoff_status(status)),
            ("signed_by", signed_by),
            ("received_at", received_at),
            ("adopted", adopted),
        )
    )


def _resolve_fields(submission, registry, adopt_unlocked_environment):
    resolutions = []
    merged_metrics = OrderedDict()
    locked_overrides = []
    ignored_claims = []
    warnings = []

    subject_id = submission["subject_id"]
    supplier_source = submission["source"]
    supplier_status = submission["signoff_status"]
    supplier_signed_by = submission["signed_by"]
    supplier_received_at = submission["received_at"]
    adoption_authority = submission.get("adoption_authority") or DEFAULT_CUSTOMER_SOURCE

    if supplier_status == STATUS_REJECTED:
        warnings.append(
            "Supplier layer {0} has rejected sign-off; its environment claims "
            "remain evidence only".format(supplier_source)
        )
    if not submission.get("signed_by") and not submission.get("received_at"):
        warnings.append(
            "Supplier record has no signer or receipt timestamp; status is {0}".format(
                supplier_status
            )
        )
    if adopt_unlocked_environment:
        warnings.append(
            "Unlocked supplier environment claims are explicitly adopted by {0}; "
            "this opt-in does not occur during normal supplier import".format(adoption_authority)
        )

    for metric in METRICS_ABBREVIATIONS:
        category = METRIC_CATEGORIES[metric]
        supplier_value = None
        if category == BASE_LAYER:
            supplier_value = submission["base_metrics"][metric]
        elif category == TEMPORAL_LAYER:
            supplier_value = submission["temporal_metrics"].get(metric)
        else:
            supplier_value = submission["environment_metrics"].get(metric)

        lock = registry.get(subject_id, metric) if registry is not None else None

        if category == BASE_LAYER:
            merged_metrics[metric] = supplier_value
            resolutions.append(
                FieldResolution(
                    metric,
                    category,
                    supplier_value,
                    supplier_source,
                    BASE_LAYER,
                    DISPOSITION_SUPPLIER_BASE,
                    "Supplier-updated mandatory base metric {0}={1} is authoritative for the "
                    "base score and is passed to CVSS 3.1.".format(metric, supplier_value),
                    signoff_status=supplier_status,
                    requested_value=supplier_value,
                    candidates=[
                        _candidate(
                            supplier_source,
                            supplier_value,
                            supplier_status,
                            BASE_LAYER,
                            signed_by=supplier_signed_by,
                            received_at=supplier_received_at,
                        )
                    ],
                )
            )
            continue

        if category == TEMPORAL_LAYER:
            if supplier_value is not None:
                merged_metrics[metric] = supplier_value
                disposition = DISPOSITION_SUPPLIER_TEMPORAL
                explanation = (
                    "Supplier temporal metric {0}={1} is included in the effective CVSS 3.1 "
                    "vector and affects temporal scoring.".format(metric, supplier_value)
                )
                effective = supplier_value
                source = supplier_source
                layer_role = TEMPORAL_LAYER
                status = supplier_status
            else:
                effective = "X"
                disposition = DISPOSITION_KERNEL_NOT_DEFINED
                explanation = (
                    "Temporal metric {0} is absent from the supplier layer. "
                    "CVSS 3.1 uses Not Defined (X), whose multiplier is 1.0; "
                    "no temporal value is invented.".format(metric)
                )
                source = SOURCE_KERNEL
                layer_role = SOURCE_KERNEL
                status = None
            resolutions.append(
                FieldResolution(
                    metric,
                    category,
                    effective,
                    source,
                    layer_role,
                    disposition,
                    explanation,
                    signoff_status=status,
                    requested_value=supplier_value,
                    candidates=(
                        []
                        if supplier_value is None
                        else [
                            _candidate(
                                supplier_source,
                                supplier_value,
                                supplier_status,
                                TEMPORAL_LAYER,
                                signed_by=supplier_signed_by,
                                received_at=supplier_received_at,
                            )
                        ]
                    ),
                )
            )
            continue

        supplier_candidate = None
        if supplier_value is not None:
            supplier_candidate = _candidate(
                supplier_source,
                supplier_value,
                supplier_status,
                SUPPLIER_ENVIRONMENT_LAYER,
                adopted=False,
                signed_by=supplier_signed_by,
                received_at=supplier_received_at,
            )

        if lock is not None:
            merged_metrics[metric] = lock.value
            candidates = []
            if supplier_candidate is not None:
                candidates.append(supplier_candidate)
            candidates.append(
                _candidate(
                    lock.source,
                    lock.value,
                    lock.signoff_status,
                    LOCAL_ENVIRONMENT_LAYER,
                    adopted=True,
                    signed_by=lock.signed_by,
                    received_at=lock.locked_at,
                )
            )
            if supplier_value is not None and supplier_value != lock.value:
                disposition = DISPOSITION_LOCKED_OVERRIDE
                explanation = (
                    "Customer-locked {metric}={locked} from {lock_source} takes precedence over "
                    "the supplier claim {supplier}={claimed}. The supplier value is preserved as "
                    "provenance but cannot overwrite the local security-owner fact.".format(
                        metric=metric,
                        locked=lock.value,
                        lock_source=lock.source,
                        supplier=supplier_source,
                        claimed=supplier_value,
                    )
                )
                locked_overrides.append(
                    OrderedDict(
                        (
                            ("metric", metric),
                            ("locked", lock.value),
                            ("supplier_claim", supplier_value),
                            ("source", lock.source),
                            ("supplier_source", supplier_source),
                        )
                    )
                )
            else:
                disposition = DISPOSITION_LOCKED_LOCAL
                explanation = (
                    "Customer-owned locked environment metric {0}={1} from {2} "
                    "is the effective value for CVSS 3.1 environmental scoring.".format(
                        metric, lock.value, lock.source
                    )
                )
            resolutions.append(
                FieldResolution(
                    metric,
                    category,
                    lock.value,
                    lock.source,
                    LOCAL_ENVIRONMENT_LAYER,
                    disposition,
                    explanation,
                    signoff_status=lock.signoff_status,
                    requested_value=supplier_value,
                    candidates=candidates,
                )
            )
            continue

        if (
            adopt_unlocked_environment
            and supplier_value is not None
            and supplier_status != STATUS_REJECTED
        ):
            merged_metrics[metric] = supplier_value
            supplier_candidate["adopted"] = True
            resolutions.append(
                FieldResolution(
                    metric,
                    category,
                    supplier_value,
                    adoption_authority,
                    LOCAL_ENVIRONMENT_LAYER,
                    DISPOSITION_ADOPTED_ENVIRONMENT,
                    "The supplier environment claim {0}={1} is used only because the caller "
                    "explicitly opts into customer adoption by {2}; normal imports do not promote "
                    "external claims to local facts.".format(
                        metric, supplier_value, adoption_authority
                    ),
                    signoff_status=STATUS_SIGNED_OFF,
                    requested_value=supplier_value,
                    candidates=[supplier_candidate],
                )
            )
            continue

        if supplier_value is not None:
            ignored_claims.append(
                OrderedDict(
                    (
                        ("metric", metric),
                        ("value", supplier_value),
                        ("source", supplier_source),
                        ("status", supplier_status),
                    )
                )
            )

        if category == "environment_requirement":
            effective = "X"
            source = SOURCE_KERNEL
            layer_role = SOURCE_KERNEL
            if supplier_value is not None:
                disposition = DISPOSITION_EXTERNAL_CLAIM_NOT_ADOPTED
                explanation = (
                    "Supplier-reported {metric}={claimed} from {source} ({status}) is retained as "
                    "an external claim but has no customer lock or adoption. The field is omitted; "
                    "CVSS 3.1 leaves {metric} as Not Defined (X), with multiplier 1.0, so the "
                    "supplier value does not become a local environment fact.".format(
                        metric=metric,
                        claimed=supplier_value,
                        source=supplier_source,
                        status=supplier_status,
                    )
                )
            else:
                disposition = DISPOSITION_KERNEL_NOT_DEFINED
                explanation = (
                    "{0} is absent from both local and supplier layers. CVSS 3.1 uses Not Defined "
                    "(X) with multiplier 1.0; the vacancy is resolved by the scoring kernel rather "
                    "than by inventing a value.".format(metric)
                )
            resolutions.append(
                FieldResolution(
                    metric,
                    category,
                    effective,
                    source,
                    layer_role,
                    disposition,
                    explanation,
                    signoff_status=None,
                    requested_value=supplier_value,
                    candidates=[] if supplier_candidate is None else [supplier_candidate],
                )
            )
        else:
            base_metric = MODIFIED_TO_BASE[metric]
            inherited_value = submission["base_metrics"][base_metric]
            effective = inherited_value
            source = SOURCE_KERNEL
            layer_role = SOURCE_KERNEL
            if supplier_value is not None:
                disposition = DISPOSITION_EXTERNAL_CLAIM_INHERITED_BASE
                explanation = (
                    "No customer lock or adoption covers modified metric {metric}. "
                    "Supplier claim {claimed} is recorded only. The omitted optional "
                    "{metric} is inherited by the CVSS 3.1 kernel from base metric "
                    "{base_metric}={base_value}; the kernel uses that base semantics "
                    "for the environmental calculation.".format(
                        metric=metric,
                        claimed=supplier_value,
                        base_metric=base_metric,
                        base_value=inherited_value,
                    )
                )
            else:
                disposition = DISPOSITION_KERNEL_INHERITED_BASE
                explanation = (
                    "Modified metric {metric} is vacant. CVSS 3.1's optional-metric "
                    "rule copies base metric {base_metric}={base_value} into {metric}; "
                    "this inheritance is part of the existing scoring kernel.".format(
                        metric=metric,
                        base_metric=base_metric,
                        base_value=inherited_value,
                    )
                )
            resolutions.append(
                FieldResolution(
                    metric,
                    category,
                    effective,
                    source,
                    layer_role,
                    disposition,
                    explanation,
                    signoff_status=None,
                    requested_value=supplier_value,
                    candidates=[] if supplier_candidate is None else [supplier_candidate],
                )
            )

    return resolutions, merged_metrics, locked_overrides, ignored_claims, warnings


def _coerce_registry(registry, subject_id):
    if registry is None:
        return LockedEnvironmentRegistry()
    if isinstance(registry, LockedEnvironmentRegistry):
        return registry
    if isinstance(registry, dict):
        return LockedEnvironmentRegistry().add_lock_payload(registry, default_subject_id=subject_id)
    raise InvalidSupplierScoreError(
        "registry must be a LockedEnvironmentRegistry or a lock mapping"
    )


def import_supplier_score(
    record, registry=None, adopt_unlocked_environment=False, adoption_authority=None
):
    """
    Import one supplier score through sourced layers and score it with CVSS 3.1.

    Args:
        record: Mapping with supplier identity/sign-off and either a CVSS 3.1
            vector or explicit base/temporal/environment metric mappings.
        registry: Optional LockedEnvironmentRegistry with customer locks.
        adopt_unlocked_environment: Explicit opt-in to use supplier environment
            values when no lock exists. Normal import leaves this False.
        adoption_authority: Customer authority recorded for an opt-in adoption.

    Returns:
        SupplierImportResult with scores, effective vector, layers and explanations.
    """
    submission = _prepare_submission(record)
    registry = _coerce_registry(registry, submission["subject_id"])
    if adoption_authority is not None:
        submission["adoption_authority"] = adoption_authority

    record_identity = submission["record_id"] or submission["supplier_id"]
    layers = [
        InputLayer(
            "{0}:base".format(record_identity),
            BASE_LAYER,
            submission["source"],
            submission["base_metrics"],
            signoff_status=submission["signoff_status"],
            signed_by=submission["signed_by"],
            received_at=submission["received_at"],
            note="Supplier-maintained mandatory base indicators",
        ),
        InputLayer(
            "{0}:temporal".format(record_identity),
            TEMPORAL_LAYER,
            submission["source"],
            submission["temporal_metrics"],
            signoff_status=submission["signoff_status"],
            signed_by=submission["signed_by"],
            received_at=submission["received_at"],
            note="Supplier-reported temporal indicators",
        ),
        InputLayer(
            "{0}:supplier-environment".format(record_identity),
            SUPPLIER_ENVIRONMENT_LAYER,
            submission["source"],
            submission["environment_metrics"],
            signoff_status=submission["signoff_status"],
            signed_by=submission["signed_by"],
            received_at=submission["received_at"],
            note="External environment assessment; not a local fact unless locked or adopted",
        ),
    ]
    local_layer = registry.local_layer(submission["subject_id"])
    if local_layer is not None:
        layers.append(local_layer)

    resolutions, merged_metrics, locked_overrides, ignored_claims, warnings = _resolve_fields(
        submission, registry, adopt_unlocked_environment
    )
    effective_vector = build_cvss31_vector(merged_metrics)
    try:
        cvss_object = CVSS3(effective_vector)
    except CVSSError as exc:
        raise InvalidSupplierScoreError(
            "Merged layered input is not a valid CVSS 3.1 vector: {0}".format(exc)
        )

    for resolution in resolutions:
        resolution.kernel_metric_value = cvss_object.metrics.get(
            resolution.metric, resolution.effective_value
        )
        try:
            resolution.kernel_weight = _decimal_to_float(cvss_object.get_value(resolution.metric))
        except (KeyError, TypeError, ValueError):
            resolution.kernel_weight = None

    return SupplierImportResult(
        submission,
        layers,
        resolutions,
        cvss_object,
        effective_vector,
        locked_overrides,
        ignored_claims,
        warnings,
        adopted_environment=adopt_unlocked_environment,
    )


def import_supplier_batch(
    records, registry=None, adopt_unlocked_environment=False, adoption_authority=None
):
    """Import records sequentially against one shared lock registry."""
    if registry is None:
        registry = LockedEnvironmentRegistry()
    return [
        import_supplier_score(
            record,
            registry,
            adopt_unlocked_environment=adopt_unlocked_environment,
            adoption_authority=adoption_authority,
        )
        for record in records
    ]


# Descriptive alias for callers that prefer the plural workflow name.
import_supplier_scores = import_supplier_batch


def write_json_file(path, payload):
    directory = os.path.dirname(os.path.abspath(str(path)))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
    return path


def read_json_or_jsonl(path):
    path = os.fspath(path)
    suffix = os.path.splitext(path)[1].lower()
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    if suffix == ".jsonl":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        if suffix in (".json", ""):
            raise OfflineImportFileError('File "{0}" is not valid JSON'.format(path))
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def _records_from_data(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("records", "suppliers", "scores", "items"):
            value = data.get(key)
            if isinstance(value, list):
                return value
        return [data]
    raise OfflineImportFileError("Supplier batch must be a JSON list or object containing records")


def _read_csv_records(path):
    records = []
    with open(path, "r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            record = {}
            for key, value in row.items():
                if key is None or value is None:
                    continue
                value = str(value).strip()
                if value:
                    record[key] = value
            metrics = OrderedDict()
            for key in list(record.keys()):
                try:
                    metric = normalize_metric_name(key)
                except SupplierImportError:
                    continue
                if metric in METRICS_ABBREVIATIONS:
                    metrics[metric] = record[key]
            if metrics:
                record["metrics"] = dict(metrics)
            records.append(record)
    return records


def read_supplier_records(path):
    """Read supplier records from JSON, JSONL, or a flat CVSS-metric CSV file."""
    path = os.fspath(path)
    suffix = os.path.splitext(path)[1].lower()
    if suffix == ".csv":
        return _read_csv_records(path)
    return _records_from_data(read_json_or_jsonl(path))


class OfflineSupplierImporter(object):
    """Offline batch workflow with per-record success/failure reporting."""

    def __init__(self, registry=None, adopt_unlocked_environment=False, adoption_authority=None):
        self.registry = registry or LockedEnvironmentRegistry()
        self.adopt_unlocked_environment = adopt_unlocked_environment
        self.adoption_authority = adoption_authority

    def import_record(self, record):
        return import_supplier_score(
            record,
            self.registry,
            adopt_unlocked_environment=self.adopt_unlocked_environment,
            adoption_authority=self.adoption_authority,
        )

    def import_records(self, records, continue_on_error=True):
        report = BatchImportReport()
        for index, record in enumerate(records):
            try:
                report.results.append(self.import_record(record))
            except SupplierImportError as exc:
                report.failures.append(ImportFailure(index, record, exc))
                if not continue_on_error:
                    raise
        return report

    def import_file(self, input_path, output_path=None):
        report = self.import_records(read_supplier_records(input_path))
        if output_path is not None:
            write_json_file(output_path, report.as_dict())
        return report


def build_argument_parser():
    parser = argparse.ArgumentParser(
        description="Import supplier CVSS 3.1 scores with layered provenance and locks."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    import_parser = subparsers.add_parser("import", help="import an offline supplier batch")
    import_parser.add_argument("suppliers", help="JSON, JSONL, or CSV supplier batch file")
    import_parser.add_argument("--local-locks", help="customer-owned locked environment JSON/JSONL")
    import_parser.add_argument("--output", "-o", help="write the JSON import report to this path")
    import_parser.add_argument(
        "--adopt-unlocked-environment",
        action="store_true",
        help="explicitly adopt unlocked supplier environment claims (normally disabled)",
    )
    import_parser.add_argument(
        "--adoption-authority",
        default="cli-security-operator",
        help="customer authority recorded for explicit environment adoption",
    )
    import_parser.add_argument(
        "--strict", action="store_true", help="stop on the first invalid supplier record"
    )
    import_parser.add_argument(
        "--save-locks", help="write the customer lock snapshot to this JSON path after import"
    )
    return parser


def main(argv=None):
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    try:
        registry = (
            LockedEnvironmentRegistry.load(args.local_locks)
            if args.local_locks
            else LockedEnvironmentRegistry()
        )
        importer = OfflineSupplierImporter(
            registry,
            adopt_unlocked_environment=args.adopt_unlocked_environment,
            adoption_authority=args.adoption_authority,
        )
        records = read_supplier_records(args.suppliers)
        report = importer.import_records(records, continue_on_error=not args.strict)
        payload = report.as_dict()
        report_text = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)
        if args.output:
            write_json_file(args.output, payload)
        else:
            print(report_text)
        if args.save_locks:
            registry.save(args.save_locks)
        return 1 if report.failures else 0
    except (SupplierImportError, OfflineImportFileError, OSError, ValueError, csv.Error) as exc:
        print("cvss supplier import failed: {0}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
