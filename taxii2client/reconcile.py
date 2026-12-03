"""Client-side reconciliation for repeated TAXII manifest batches.

A TAXII manifest resource identifies a STIX object version by id and
version in TAXII 2.1 (or by id plus a versions list in TAXII 2.0).  The
same (id, version) can therefore be observed in more than one receiving batch
without representing a new object version.

The reconciler keeps the evidence for each observation separate from the
deduplicated final manifest:

* server-provided date_added values are retained with provenance;
* client observation order is preserved as batches and manifest entries are
  processed;
* entries without a reliable identity, or present in a final manifest but not
  supported by a received batch, are kept in an unconfirmed bucket.
"""

from __future__ import unicode_literals

import datetime
import json
import re
from collections.abc import Mapping

import six

from .exceptions import InvalidArgumentsError

RECONCILIATION_SCHEMA = "taxii2client.manifest-reconciliation/1"

__all__ = [
    "RECONCILIATION_SCHEMA",
    "ManifestBatch",
    "ManifestReconciler",
    "reconcile_manifest_batches",
    "reconcile_manifest",
    "reconcile_manifests",
    "reconcile_batch_reports",
    "fetch_manifest_batches",
    "reconcile_collection_manifests",
]

_UTC = datetime.timezone.utc
_TIMESTAMP_RE = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})"
    r"[T ](?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:\.(?P<fraction>\d{1,9}))?"
    r"(?P<offset>Z|[+-]\d{2}:?\d{2})?$"
)


class ManifestBatch(object):
    """A single client-observed manifest batch.

    Args:
        manifest: A TAXII manifest envelope, a list of manifest resources,
            a JSON string, or a TaxiiResponse/requests response.
        batch_id: Stable identifier used when reports from two processing
            orders are compared. Defaults to batch-<position>.
        sequence: The batch's declared or assigned sequence number.
        source: URL or other provenance for the fake/real HTTP response.
        observed_at: Optional client observation timestamp.
    """

    def __init__(self, manifest, batch_id=None, sequence=None, source=None, observed_at=None):
        self.manifest = manifest
        self.batch_id = batch_id
        self.sequence = sequence
        self.source = source
        self.observed_at = observed_at

    @classmethod
    def from_response(cls, response, batch_id=None, sequence=None, source=None, observed_at=None):
        """Create a batch from a client/HTTP response object."""
        manifest = response
        if hasattr(response, "json") and callable(response.json):
            try:
                manifest = response.json()
            except ValueError:
                manifest = response
        if source is None:
            source = _response_url(response)
        return cls(
            manifest,
            batch_id=batch_id,
            sequence=sequence,
            source=source,
            observed_at=observed_at,
        )


def _response_url(response):
    request = getattr(response, "request", None)
    return getattr(request, "url", None)


def _parse_timestamp(value):
    """Parse a STIX-style timestamp as UTC, returning None if unsupported."""
    if not isinstance(value, six.string_types) or not value.strip():
        return None

    match = _TIMESTAMP_RE.match(value.strip())
    if match is None:
        for fmt in (
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
        ):
            try:
                parsed = datetime.datetime.strptime(value.strip(), fmt)
            except ValueError:
                continue
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=_UTC)
            return parsed.astimezone(_UTC)
        return None

    groups = match.groupdict()
    fraction = groups["fraction"] or "0"
    microsecond = int((fraction + "000000")[:6])
    offset = groups["offset"] or "Z"

    if offset == "Z":
        timezone = _UTC
    else:
        sign = 1 if offset[0] == "+" else -1
        offset_digits = offset[1:].replace(":", "")
        offset_hours = int(offset_digits[:2])
        offset_minutes = int(offset_digits[2:4]) if len(offset_digits) >= 4 else 0
        timezone = datetime.timezone(sign * datetime.timedelta(hours=offset_hours, minutes=offset_minutes))

    try:
        parsed = datetime.datetime(
            int(groups["year"]),
            int(groups["month"]),
            int(groups["day"]),
            int(groups["hour"]),
            int(groups["minute"]),
            int(groups["second"]),
            microsecond,
            tzinfo=timezone,
        )
    except ValueError:
        return None
    return parsed.astimezone(_UTC)


def _timestamp_sort_key(value):
    parsed = _parse_timestamp(value)
    if parsed is not None:
        return parsed
    return datetime.datetime.max.replace(tzinfo=_UTC)


def _canonical_version_key(object_id, version):
    parsed = _parse_timestamp(version)
    if parsed is None:
        version_key = six.text_type(version)
    else:
        version_key = parsed.strftime("%Y-%m-%dT%H:%M:%S")
        if parsed.microsecond:
            version_key += ".{:06d}".format(parsed.microsecond)
        version_key += "Z"
    return "{}::{}".format(six.text_type(object_id), version_key)


def _earliest_raw_timestamp(values):
    candidates = []
    for value in values:
        if value is None:
            continue
        parsed = _parse_timestamp(value)
        if parsed is None:
            parsed = datetime.datetime.max.replace(tzinfo=_UTC)
        candidates.append((parsed, six.text_type(value)))
    if not candidates:
        return None
    return min(candidates, key=lambda item: (item[0], item[1]))[1]


def _manifest_objects(manifest):
    if manifest is None:
        return []

    if hasattr(manifest, "json") and callable(manifest.json) and not isinstance(manifest, Mapping):
        try:
            manifest = manifest.json()
        except ValueError:
            pass

    if isinstance(manifest, Mapping):
        objects = manifest.get("objects")
        if objects is None:
            raise InvalidArgumentsError("Manifest response must contain an 'objects' list")
        if not isinstance(objects, (list, tuple)):
            raise InvalidArgumentsError("Manifest 'objects' must be a list")
        return list(objects)

    if isinstance(manifest, (list, tuple)):
        return list(manifest)

    if isinstance(manifest, six.string_types):
        try:
            parsed = json.loads(manifest)
        except ValueError:
            raise InvalidArgumentsError("Manifest batch is not valid JSON")
        return _manifest_objects(parsed)

    raise InvalidArgumentsError("Unsupported manifest batch type: {}".format(type(manifest).__name__))


def _coerce_batch(batch, fallback_sequence):
    if isinstance(batch, ManifestBatch):
        if batch.batch_id is None:
            batch.batch_id = "batch-{}".format(fallback_sequence)
        if batch.sequence is None:
            batch.sequence = fallback_sequence
        return batch

    if isinstance(batch, Mapping):
        wrapped = None
        for key in ("manifest", "payload", "manifest_response", "response"):
            if batch.get(key) is not None:
                wrapped = batch[key]
                break

        metadata = {
            "batch_id": (batch.get("batch_id") or batch.get("id") or batch.get("name")),
            "sequence": batch.get("sequence"),
            "source": (batch.get("source") or batch.get("url") or batch.get("endpoint")),
            "observed_at": (batch.get("observed_at") or batch.get("received_at")),
        }
        if wrapped is not None:
            if metadata["source"] is None:
                metadata["source"] = _response_url(wrapped)
            return ManifestBatch(wrapped, **metadata)

        if metadata["source"] is None:
            metadata["source"] = _response_url(batch)
        if metadata["batch_id"] is None:
            metadata["batch_id"] = "batch-{}".format(fallback_sequence)
        if metadata["sequence"] is None:
            metadata["sequence"] = fallback_sequence
        return ManifestBatch(batch, **metadata)

    if hasattr(batch, "json") or isinstance(batch, (list, tuple, six.string_types)):
        return ManifestBatch(
            batch,
            batch_id="batch-{}".format(fallback_sequence),
            sequence=fallback_sequence,
            source=_response_url(batch),
        )

    raise InvalidArgumentsError("Unsupported manifest batch type: {}".format(type(batch).__name__))


def _version_values(entry):
    if not isinstance(entry, Mapping):
        return []

    values = []
    singular = entry.get("version")
    if singular is not None:
        if isinstance(singular, (list, tuple)):
            values.extend(singular)
        else:
            values.append(singular)

    plural = entry.get("versions")
    if plural is not None:
        if isinstance(plural, six.string_types):
            values.append(plural)
        elif isinstance(plural, (list, tuple)):
            values.extend(plural)
        else:
            values.append(plural)

    unique_values = []
    seen = set()
    for value in values:
        marker = six.text_type(value)
        if marker not in seen:
            seen.add(marker)
            unique_values.append(value)
    return unique_values


def _new_record(key, observation):
    return {
        "id": observation["id"],
        "version": observation["version"],
        "version_key": key,
        "media_type": observation["media_type"],
        "date_added": observation["date_added"],
        "server_added_values": [],
        "server_added_observations": [],
        "version_aliases": [],
        "batch_ids": [],
        "observations": [],
        "observation_count": 0,
        "batch_count": 0,
        "duplicate": False,
    }


def _add_observation(record, observation):
    date_added = observation["date_added"]
    if date_added is not None and date_added not in record["server_added_values"]:
        record["server_added_values"].append(date_added)

    version = observation["version"]
    if version not in record["version_aliases"]:
        record["version_aliases"].append(version)

    batch_id = observation["batch_id"]
    if batch_id not in record["batch_ids"]:
        record["batch_ids"].append(batch_id)

    record["server_added_observations"].append(
        {
            "sequence": observation["sequence"],
            "batch_id": batch_id,
            "date_added": date_added,
            "source": observation["source"],
        }
    )
    record["observations"].append(dict(observation))
    record["observation_count"] += 1
    record["batch_count"] = len(record["batch_ids"])
    record["duplicate"] = record["observation_count"] > 1

    if not record["media_type"] and observation["media_type"]:
        record["media_type"] = observation["media_type"]


def _finalize_record(record):
    record["date_added"] = _earliest_raw_timestamp(record["server_added_values"])
    record["batch_ids"] = sorted(record["batch_ids"])
    if record["version_aliases"]:
        record["version_aliases"] = sorted(six.text_type(value) for value in record["version_aliases"])
        record["version"] = sorted(six.text_type(value) for value in record["version_aliases"])[0]
    media_types = [observation["media_type"] for observation in record["observations"] if observation["media_type"]]
    if media_types:
        record["media_type"] = sorted(set(media_types))[0]
    return record


def _reference_entries(final_manifest):
    objects = _manifest_objects(final_manifest)
    references = {}
    unresolved = []
    for position, entry in enumerate(objects):
        versions = _version_values(entry)
        if not versions:
            versions = [None]
        for version_index, version in enumerate(versions):
            object_id = entry.get("id") if isinstance(entry, Mapping) else None
            if object_id is None or version is None:
                unresolved.append(
                    {
                        "reason": "missing_identity",
                        "position": position,
                        "version_index": version_index,
                        "raw_entry": entry,
                    }
                )
                continue
            key = _canonical_version_key(object_id, version)
            references[key] = {
                "key": key,
                "id": object_id,
                "version": version,
                "date_added": entry.get("date_added"),
                "media_type": entry.get("media_type"),
                "position": position,
                "version_index": version_index,
                "raw_entry": entry,
            }
    return references, unresolved


def reconcile_manifest_batches(batches, final_manifest=None):
    """Reconcile ordered manifest batches into one deduplicated manifest.

    Args:
        batches: An iterable of ManifestBatch objects, manifest envelopes,
            manifest resource lists, or mapping wrappers containing a
            manifest/payload/response key. Iteration order is the client's
            observation order.
        final_manifest: Optional authoritative/current manifest payload. Keys
            present here but absent from all batches are reported as
            source-unconfirmed objects.

    Returns:
        A JSON-serializable reconciliation report. The canonical manifest
        contains one record per (id, normalized version); batch reports and
        observation_order retain the original arrival/response ordering.
    """
    if isinstance(batches, (ManifestBatch, Mapping)) or hasattr(batches, "json") or isinstance(batches, six.string_types):
        batch_iterable = [batches]
    else:
        batch_iterable = list(batches)

    canonical = {}
    observation_order = []
    batch_reports = []
    unresolved_objects = []

    resource_sequence = 0
    occurrence_sequence = 0
    valid_occurrence_count = 0

    for batch_position, raw_batch in enumerate(batch_iterable, start=1):
        batch = _coerce_batch(raw_batch, batch_position)
        objects = _manifest_objects(batch.manifest)

        report = {
            "batch_id": batch.batch_id,
            "sequence": batch.sequence,
            "source": batch.source,
            "observed_at": batch.observed_at,
            "object_count": len(objects),
            "version_occurrence_count": 0,
            "confirmed_count": 0,
            "unconfirmed_count": 0,
            "entries": [],
            "unique_keys": [],
            "duplicate_keys": [],
        }
        batch_key_counts = {}

        for position, entry in enumerate(objects):
            resource_sequence += 1
            versions = _version_values(entry)
            if not versions:
                versions = [None]

            for version_index, version in enumerate(versions):
                occurrence_sequence += 1
                report["version_occurrence_count"] += 1

                object_id = entry.get("id") if isinstance(entry, Mapping) else None
                date_added = entry.get("date_added") if isinstance(entry, Mapping) else None
                media_type = entry.get("media_type") if isinstance(entry, Mapping) else None

                reason = None
                key = None
                if not isinstance(entry, Mapping):
                    reason = "entry_not_object"
                elif object_id is None or six.text_type(object_id) == "":
                    reason = "missing_id"
                elif version is None or six.text_type(version) == "":
                    reason = "missing_version"
                else:
                    key = _canonical_version_key(object_id, version)

                observation = {
                    "sequence": occurrence_sequence,
                    "entry_sequence": resource_sequence,
                    "batch_sequence": batch.sequence,
                    "batch_id": batch.batch_id,
                    "position": position,
                    "version_index": version_index,
                    "id": object_id,
                    "version": version,
                    "version_key": key,
                    "date_added": date_added,
                    "media_type": media_type,
                    "source": batch.source,
                    "observed_at": batch.observed_at,
                    "status": "confirmed" if key is not None else "unconfirmed",
                }

                report_entry = dict(observation)
                if reason is not None:
                    report_entry["reason"] = reason
                report["entries"].append(report_entry)
                observation_order.append(dict(observation))

                if key is None:
                    report["unconfirmed_count"] += 1
                    unresolved_objects.append(
                        {
                            "reason": reason,
                            "sequence": occurrence_sequence,
                            "entry_sequence": resource_sequence,
                            "batch_id": batch.batch_id,
                            "batch_sequence": batch.sequence,
                            "position": position,
                            "version_index": version_index,
                            "source": batch.source,
                            "raw_entry": entry,
                        }
                    )
                    continue

                valid_occurrence_count += 1
                report["confirmed_count"] += 1
                batch_key_counts[key] = batch_key_counts.get(key, 0) + 1

                if key not in canonical:
                    canonical[key] = _new_record(key, observation)
                _add_observation(canonical[key], observation)

        report["unique_keys"] = list(batch_key_counts.keys())
        report["duplicate_keys"] = [key for key, count in batch_key_counts.items() if count > 1]
        batch_reports.append(report)

    records = [_finalize_record(record) for record in canonical.values()]
    records.sort(
        key=lambda record: (
            _timestamp_sort_key(record["date_added"]),
            six.text_type(record["id"]),
            record["version_key"],
        )
    )

    manifest_by_key = {record["version_key"]: record for record in records}
    server_added_times = {}
    for record in records:
        server_added_times[record["version_key"]] = {
            "id": record["id"],
            "version": record["version"],
            "date_added": record["date_added"],
            "values": record["server_added_values"],
            "observations": record["server_added_observations"],
        }

    source_unconfirmed = []
    comparison = None
    reference_unresolved = []
    if final_manifest is not None:
        reference_keys, reference_unresolved = _reference_entries(final_manifest)
        observed_keys = set(canonical.keys())
        reference_key_set = set(reference_keys.keys())

        final_only_keys = sorted(reference_key_set - observed_keys)
        observed_only_keys = sorted(observed_keys - reference_key_set)
        matched_keys = sorted(observed_keys & reference_key_set)

        for key in final_only_keys:
            reference = reference_keys[key]
            source_unconfirmed.append(
                {
                    "reason": "present_in_final_manifest_without_batch_observation",
                    "key": key,
                    "id": reference["id"],
                    "version": reference["version"],
                    "date_added": reference["date_added"],
                    "source": None,
                    "raw_entry": reference["raw_entry"],
                }
            )

        metadata_conflicts = []
        for key in matched_keys:
            reference_date = reference_keys[key]["date_added"]
            observed_dates = manifest_by_key[key]["server_added_values"]
            if reference_date is not None and reference_date not in observed_dates:
                metadata_conflicts.append(
                    {
                        "key": key,
                        "final_date_added": reference_date,
                        "batch_date_added_values": list(observed_dates),
                    }
                )

        comparison = {
            "matched_keys": matched_keys,
            "observed_only_keys": observed_only_keys,
            "final_only_keys": final_only_keys,
            "metadata_conflicts": metadata_conflicts,
            "unresolved_final_entries": reference_unresolved,
        }
        unresolved_objects.extend(reference_unresolved)

    unconfirmed_objects = list(unresolved_objects)
    unconfirmed_objects.extend(source_unconfirmed)

    reports_by_batch_id = {}
    for report in batch_reports:
        reports_by_batch_id[report["batch_id"]] = report

    return {
        "schema": RECONCILIATION_SCHEMA,
        "batch_count": len(batch_reports),
        "raw_occurrence_count": occurrence_sequence,
        "valid_occurrence_count": valid_occurrence_count,
        "unique_object_version_count": len(records),
        "duplicate_observation_count": (valid_occurrence_count - len(records)),
        "batch_reports": batch_reports,
        "reports_by_batch_id": reports_by_batch_id,
        "observation_order": observation_order,
        "server_added_times": server_added_times,
        "manifest": records,
        "manifest_by_key": manifest_by_key,
        "unresolved_objects": unresolved_objects,
        "source_unconfirmed_objects": source_unconfirmed,
        "unconfirmed_objects": unconfirmed_objects,
        "final_manifest_comparison": comparison,
        "summary": {
            "batch_count": len(batch_reports),
            "raw_occurrence_count": occurrence_sequence,
            "valid_occurrence_count": valid_occurrence_count,
            "unique_object_version_count": len(records),
            "duplicate_observation_count": (valid_occurrence_count - len(records)),
            "unconfirmed_count": len(unconfirmed_objects),
        },
    }


class ManifestReconciler(object):
    """Stateful convenience wrapper around reconcile_manifest_batches.

    Batch order is the order in which batches are added. The returned report
    is the same JSON-serializable mapping produced by the functional API.
    """

    def __init__(self, batches=None, final_manifest=None):
        self.batches = list(batches or [])
        self.final_manifest = final_manifest

    def add_batch(self, batch):
        """Append one ordered batch and return this reconciler."""
        self.batches.append(batch)
        return self

    def reconcile(self, final_manifest=None):
        """Reconcile all added batches."""
        manifest = self.final_manifest if final_manifest is None else final_manifest
        return reconcile_manifest_batches(self.batches, final_manifest=manifest)


reconcile_manifest = reconcile_manifest_batches
reconcile_manifests = reconcile_manifest_batches
reconcile_batch_reports = reconcile_manifest_batches


def fetch_manifest_batches(collection, batch_requests, batch_ids=None, sources=None):
    """Fetch manifest batches through a TAXII client collection.

    batch_requests is an iterable of keyword-argument mappings passed to
    Collection.get_manifest. Request iteration order is the client observation
    order. The returned ManifestBatch objects retain the real/fake response
    URL as the source when no explicit source is given.
    """
    if isinstance(batch_requests, Mapping):
        batch_requests = [batch_requests]
    batch_requests = list(batch_requests)

    batches = []
    for index, request_kwargs in enumerate(batch_requests):
        if request_kwargs is None:
            request_kwargs = {}
        response = collection.get_manifest(**request_kwargs)
        batch_id = None
        if batch_ids is not None and index < len(batch_ids):
            batch_id = batch_ids[index]
        source = None
        if sources is not None and index < len(sources):
            source = sources[index]
        batches.append(
            ManifestBatch.from_response(
                response,
                batch_id=batch_id or "batch-{}".format(index + 1),
                sequence=index + 1,
                source=source,
            )
        )
    return batches


def reconcile_collection_manifests(collection, batch_requests, final_manifest_request=None, batch_ids=None, sources=None, **reconcile_kwargs):
    """Fetch ordered manifest batches from a client and reconcile them.

    If final_manifest_request is a mapping, it is passed to
    Collection.get_manifest after all batch requests and the parsed JSON
    response is used as the optional final manifest comparison.
    """
    batches = fetch_manifest_batches(
        collection,
        batch_requests,
        batch_ids=batch_ids,
        sources=sources,
    )

    final_manifest = None
    if final_manifest_request is not None:
        response = collection.get_manifest(**final_manifest_request)
        if hasattr(response, "json") and callable(response.json):
            final_manifest = response.json()
        else:
            final_manifest = response

    return reconcile_manifest_batches(batches, final_manifest=final_manifest, **reconcile_kwargs)
