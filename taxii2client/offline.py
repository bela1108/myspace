"""Offline verification of TAXII manifests against archived object samples.

This module provides an offline entry point for re-checking whether locally
archived object samples can support a TAXII manifest (e.g. one received
periodically from a partner), without contacting the live TAXII server.

It reuses the client library's media type constants and object version
representation, and distinguishes three failure categories:

- ArchiveStatus.MISSING_REFERENCE: the manifest references an object that
  is not present in the archive at all.
- ArchiveStatus.SAMPLE_INCOMPLETE: the object is known to the archive,
  but not every version referenced by the manifest entry was sampled
  (including manifest items explicitly marked as not sampled).
- ArchiveStatus.IDENTITY_MISMATCH: archived material exists for the
  object, but its identity does not match the manifest entry (e.g. a
  response assigned the wrong object version, a wrong object id, or an
  unexpected media type).

Each manifest entry produces its own ManifestFinding, so the archival
status and the supporting evidence of every item can be queried separately
via ManifestVerificationReport.
"""
from __future__ import unicode_literals

import six

from . import MEDIA_TYPE_TAXII_V21
from .common import _ensure_datetime_to_string
from .exceptions import InvalidArgumentsError


class ArchiveStatus(object):
    """Archival status values assigned to each manifest entry."""
    SUPPORTED = "supported"
    MISSING_REFERENCE = "missing-reference"
    SAMPLE_INCOMPLETE = "sample-incomplete"
    IDENTITY_MISMATCH = "identity-mismatch"

    ALL = (SUPPORTED, MISSING_REFERENCE, SAMPLE_INCOMPLETE, IDENTITY_MISMATCH)


class ManifestFinding(object):
    """Verification outcome for a single manifest entry.

    Attributes:
        object_id (str): The id referenced by the manifest entry.
        status (str): One of the ArchiveStatus values.
        media_type (str): The media type the entry was checked against.
        expected_versions (list): Versions the manifest entry references,
            in the client's string representation.
        archived_versions (list): Versions actually present in the archive
            for this object.
        evidence (dict): Structured justification for the status, e.g.
            missing_versions and per-record mismatches.
    """

    def __init__(self, object_id, status, media_type, expected_versions,
                 archived_versions, evidence):
        self.object_id = object_id
        self.status = status
        self.media_type = media_type
        self.expected_versions = expected_versions
        self.archived_versions = archived_versions
        self.evidence = evidence

    @property
    def supported(self):
        """Whether the archived samples support this manifest entry."""
        return self.status == ArchiveStatus.SUPPORTED

    def __repr__(self):
        return "ManifestFinding(object_id={!r}, status={!r})".format(
            self.object_id, self.status)


class ManifestVerificationReport(object):
    """Item-by-item result of an offline manifest verification.

    Findings can be queried per manifest item, either by indexing with the
    object id or via status_of() / evidence_of(), and can be grouped by
    archival status via by_status().
    """

    def __init__(self, findings):
        self._findings = list(findings)
        self._by_id = {}
        for finding in self._findings:
            self._by_id.setdefault(finding.object_id, []).append(finding)

    def __iter__(self):
        return iter(self._findings)

    def __len__(self):
        return len(self._findings)

    def __getitem__(self, object_id):
        findings = self._by_id.get(object_id)
        if not findings:
            raise KeyError(object_id)
        return findings[0]

    @property
    def findings(self):
        """All per-item findings, in manifest order."""
        return list(self._findings)

    @property
    def supported(self):
        """Whether every manifest entry is supported by the archive."""
        return all(finding.supported for finding in self._findings)

    def get(self, object_id, default=None):
        """Return the finding for object_id, or default if absent."""
        try:
            return self[object_id]
        except KeyError:
            return default

    def status_of(self, object_id):
        """Return the archival status of a single manifest item."""
        return self[object_id].status

    def evidence_of(self, object_id):
        """Return the supporting evidence of a single manifest item."""
        return self[object_id].evidence

    def by_status(self, status):
        """Return all findings with the given ArchiveStatus value."""
        if status not in ArchiveStatus.ALL:
            raise InvalidArgumentsError(
                "Unknown archive status '{}'".format(status))
        return [finding for finding in self._findings
                if finding.status == status]


def _normalize_version(value):
    """Reuse the client's version representation for comparison."""
    return _ensure_datetime_to_string(value)


def _normalize_entry(entry, default_media_type):
    """Normalize a TAXII 2.0 or 2.1 manifest entry.

    Returns:
        tuple: (object_id, expected_versions, media_type)
    """
    object_id = entry.get("id")
    if not object_id:
        raise InvalidArgumentsError(
            "Manifest entry without 'id': {!r}".format(entry))

    if "version" in entry:  # TAXII 2.1 style: a single version per entry
        raw_versions = [entry["version"]]
    else:  # TAXII 2.0 style: a list of versions per entry
        raw_versions = entry.get("versions") or []
    expected_versions = [_normalize_version(version)
                         for version in raw_versions]

    media_type = entry.get("media_type")
    if not media_type:
        media_types = entry.get("media_types") or []
        media_type = media_types[0] if media_types else default_media_type

    return object_id, expected_versions, media_type


def _normalize_record(record):
    """Normalize one archived sample record.

    A record is either a raw archived object (a dict with an id), or a
    mapping with any of the keys object, version, media_type and sampled.
    sampled defaults to True; set it to False for manifest items that were
    explicitly not sampled.

    Returns:
        dict: normalized record with keys object, object_id, version,
        actual_version, media_type and sampled.
    """
    if "object" in record or "sampled" in record or "version" in record:
        obj = record.get("object")
        sampled = record.get("sampled", True)
        declared_version = record.get("version")
        media_type = record.get("media_type")
    else:
        obj = record
        sampled = True
        declared_version = None
        media_type = None

    object_id = obj.get("id") if isinstance(obj, dict) else None
    actual_version = obj.get("modified") if isinstance(obj, dict) else None
    version = declared_version if declared_version is not None \
        else actual_version

    return {
        "object": obj,
        "object_id": object_id,
        "version": _normalize_version(version) if version is not None else None,
        "actual_version": (_normalize_version(actual_version)
                           if actual_version is not None else None),
        "media_type": media_type,
        "sampled": sampled,
    }


def _normalize_archive(archive):
    """Normalize the archive into a mapping of object id to record lists."""
    if hasattr(archive, "items"):
        grouped = {}
        for object_id, records in six.iteritems(archive):
            if isinstance(records, dict):
                records = [records]
            grouped[object_id] = [_normalize_record(record)
                                  for record in records]
        return grouped

    grouped = {}
    for record in archive:
        normalized = _normalize_record(record)
        object_id = normalized["object_id"]
        if object_id is None:
            raise InvalidArgumentsError(
                "Archived record without an object id: {!r}".format(record))
        grouped.setdefault(object_id, []).append(normalized)
    return grouped


def _iter_entries(manifest):
    """Yield manifest entries from a manifest resource or a plain list."""
    if isinstance(manifest, dict):
        return manifest.get("objects", [])
    return manifest


def _check_record_identity(object_id, media_type, record):
    """Collect identity mismatches for a single archived record."""
    mismatches = []
    if record["object_id"] is not None and record["object_id"] != object_id:
        mismatches.append({
            "detail": "archived object id does not match manifest reference",
            "expected": object_id,
            "actual": record["object_id"],
        })
    if (record["actual_version"] is not None
            and record["version"] != record["actual_version"]):
        mismatches.append({
            "detail": "archived record version does not match object version",
            "expected": record["actual_version"],
            "actual": record["version"],
        })
    if record["version"] is None:
        mismatches.append({
            "detail": "archived material carries no version information",
            "expected": None,
            "actual": None,
        })
    if (media_type is not None and record["media_type"] is not None
            and record["media_type"] != media_type):
        mismatches.append({
            "detail": "archived media type does not match manifest entry",
            "expected": media_type,
            "actual": record["media_type"],
        })
    return mismatches


def _verify_entry(entry, archive, default_media_type):
    """Verify a single manifest entry against the normalized archive."""
    object_id, expected_versions, media_type = _normalize_entry(
        entry, default_media_type)
    records = archive.get(object_id, [])
    archived_versions = [record["version"] for record in records
                         if record["version"] is not None]

    evidence = {
        "expected_versions": list(expected_versions),
        "archived_versions": list(archived_versions),
        "missing_versions": [],
        "not_sampled_versions": [],
        "mismatches": [],
        "media_type": media_type,
    }

    if not records:
        evidence["reason"] = "manifest reference not present in archive"
        evidence["missing_versions"] = list(expected_versions)
        return ManifestFinding(object_id, ArchiveStatus.MISSING_REFERENCE,
                               media_type, expected_versions,
                               archived_versions, evidence)

    for record in records:
        evidence["mismatches"].extend(
            _check_record_identity(object_id, media_type, record))
        if not record["sampled"] and record["version"] is not None:
            evidence["not_sampled_versions"].append(record["version"])

    sampled_versions = set(
        record["version"] for record in records
        if record["sampled"] and record["version"] is not None)
    evidence["missing_versions"] = [
        version for version in expected_versions
        if version not in sampled_versions]

    if evidence["mismatches"]:
        evidence["reason"] = ("archived material identity does not match "
                              "manifest entry")
        status = ArchiveStatus.IDENTITY_MISMATCH
    elif evidence["missing_versions"] or evidence["not_sampled_versions"]:
        evidence["reason"] = ("archived samples do not cover every version "
                              "referenced by the manifest entry")
        status = ArchiveStatus.SAMPLE_INCOMPLETE
    else:
        evidence["reason"] = "archived samples support the manifest entry"
        status = ArchiveStatus.SUPPORTED

    return ManifestFinding(object_id, status, media_type, expected_versions,
                           archived_versions, evidence)


def verify_manifest(manifest, archive, media_type=MEDIA_TYPE_TAXII_V21):
    """Offline check of whether archived samples support a TAXII manifest.

    No network access is performed; only the provided manifest and archive
    are compared.

    Args:
        manifest: A TAXII manifest resource (a mapping with an objects
            list) or a plain list of manifest entries.  Both TAXII 2.1
            entries (id, version, media_type) and TAXII 2.0 entries
            (id, versions, media_types) are accepted.
        archive: The locally archived samples, either as a mapping of
            object id to a record (or list of records), or as a flat
            iterable of records.  A record is a raw archived object or a
            mapping with object, version, media_type and sampled keys;
            sampled=False marks a manifest item that was explicitly not
            sampled.
        media_type (str): Media type to assume for manifest entries that do
            not carry one. Defaults to the client's TAXII 2.1 media type.

    Returns:
        ManifestVerificationReport: per-item findings, queryable by object
        id via report[object_id], report.status_of(object_id) and
        report.evidence_of(object_id), or grouped via report.by_status().
    """
    normalized_archive = _normalize_archive(archive)
    findings = [
        _verify_entry(entry, normalized_archive, media_type)
        for entry in _iter_entries(manifest)
    ]
    return ManifestVerificationReport(findings)
