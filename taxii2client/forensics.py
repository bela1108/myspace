"""Replay and classify repeated TAXII object deliveries."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

RETRY = "client_auto_retry"
PAGINATION = "pagination_duplicate"
NEW_VERSION = "server_new_version"
INSUFFICIENT = "insufficient_granularity"


def _first_present(mapping: Dict[str, Any], names: Sequence[str]) -> Any:
    for name in names:
        if name in mapping:
            return mapping[name]
    lowered = {str(key).lower(): value for key, value in mapping.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def _header(record: Dict[str, Any], name: str) -> Any:
    headers = (
        _first_present(record, ("request_headers", "requestHeaders", "headers")) or {}
    )
    return _first_present(headers, (name,))


def _response_header(record: Dict[str, Any], name: str) -> Any:
    headers = (
        _first_present(record, ("response_headers", "responseHeaders"))
        or _first_present(record, ("headers",))
        or {}
    )
    return _first_present(headers, (name,))


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _query(record: Dict[str, Any]) -> Dict[str, Any]:
    query = _first_present(record, ("query", "query_params", "params"))
    if isinstance(query, dict):
        return query
    url_query = record.get("url_query", {})
    return dict(url_query) if isinstance(url_query, dict) else {}


def _request_id(record: Dict[str, Any]) -> Optional[str]:
    value = _header(record, "X-Request-ID") or _header(record, "X-Correlation-ID")
    return None if value is None else str(value)


def _connection_id(record: Dict[str, Any]) -> Optional[str]:
    value = _first_present(
        record,
        ("connection_id", "connectionId", "conn_id", "connId", "socket_id", "socketId"),
    )
    return None if value is None else str(value)


def _timestamp(record: Dict[str, Any]) -> Optional[str]:
    value = _first_present(
        record,
        ("timestamp", "time", "request_time", "requestTime", "sent_at", "sentAt"),
    )
    return None if value is None else str(value)


def _sequence(record: Dict[str, Any]) -> Tuple[int, int]:
    return (
        int(
            _first_present(
                record, ("sequence", "seq", "request_number", "requestNumber")
            )
            or 0
        ),
        int(
            _first_present(record, ("attempt", "attempt_number", "attemptNumber")) or 0
        ),
    )


def _status(record: Dict[str, Any]) -> Optional[int]:
    value = _first_present(
        record,
        ("status", "status_code", "statusCode", "response_status", "responseStatus"),
    )
    try:
        return None if value is None else int(value)
    except (TypeError, ValueError):
        return None


def _object_identity(obj: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    object_id = str(_first_present(obj, ("id", "object_id", "objectId")))
    version = _first_present(obj, ("modified", "version", "date_added", "dateAdded"))
    return object_id, None if version is None else str(version)


def _iter_objects(record: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    response = _first_present(
        record, ("response", "response_body", "responseBody", "body", "json")
    )
    if isinstance(response, str):
        try:
            response = json.loads(response)
        except ValueError:
            response = {}
    if not isinstance(response, dict):
        response = {}
    for obj in _as_list(response.get("objects", [])):
        if isinstance(obj, dict):
            yield obj


def _pagination_key(record: Dict[str, Any]) -> str:
    query = _query(record)
    page_marker = (
        query.get("next")
        or _header(record, "Range")
        or _response_header(record, "Content-Range")
        or ""
    )
    return str(page_marker)


def _same_pagination_window(left: Dict[str, Any], right: Dict[str, Any]) -> bool:
    left_marker = _pagination_key(left)
    right_marker = _pagination_key(right)
    return bool(left_marker and left_marker == right_marker)


def _retry_evidence(previous: Dict[str, Any], current: Dict[str, Any]) -> List[str]:
    evidence = []
    if _request_id(previous) and _request_id(previous) == _request_id(current):
        evidence.append("request correlation ID is reused")
    if _connection_id(previous) and _connection_id(previous) == _connection_id(current):
        evidence.append("connection/socket ID remains unchanged")
    if _same_pagination_window(previous, current):
        evidence.append("page marker or Range window is unchanged")
    previous_status = _status(previous)
    if previous_status is not None and previous_status >= 400:
        evidence.append(
            "preceding attempt ended with status {}".format(previous_status)
        )
    if (
        _timestamp(previous)
        and _timestamp(current)
        and _timestamp(previous) < _timestamp(current)
    ):
        evidence.append("current attempt follows the failed attempt in time")
    return evidence


def _version_evidence(
    object_id: str,
    previous: Dict[str, Any],
    current: Dict[str, Any],
    previous_version: Optional[str],
    current_version: Optional[str],
) -> List[str]:
    evidence = []
    if object_id:
        evidence.append("STIX object ID is unchanged")
    if previous_version and current_version and previous_version != current_version:
        evidence.append("object version/modified timestamp changed")
    if _request_id(previous) and _request_id(previous) != _request_id(current):
        evidence.append("requests have distinct correlation IDs")
    if _connection_id(previous) and _connection_id(previous) != _connection_id(current):
        evidence.append("requests use different connection/socket IDs")
    return evidence


@dataclass
class Observation:
    object_id: str
    object_version: Optional[str]
    record: Dict[str, Any]
    object_index: int


@dataclass
class Finding:
    object_id: str
    observations: List[Observation]
    classification: str
    rationale: str
    evidence: List[str] = field(default_factory=list)
    alternatives: List[str] = field(default_factory=list)


def load_records(source: Any) -> List[Dict[str, Any]]:
    if isinstance(source, str):
        text = source
    elif hasattr(source, "read"):
        text = source.read()
    else:
        text = str(source)
    try:
        parsed = json.loads(text)
        records = parsed.get("records", parsed) if isinstance(parsed, dict) else parsed
    except ValueError:
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
    if not isinstance(records, list):
        raise ValueError(
            "TAXII replay input must be a list or an object containing a records list"
        )
    return [record for record in records if isinstance(record, dict)]


def replay(records: Sequence[Dict[str, Any]]) -> List[Finding]:
    ordered = sorted(
        records, key=lambda record: (_timestamp(record) or "", *_sequence(record))
    )
    observations_by_object: Dict[str, List[Observation]] = {}
    for record in ordered:
        for object_index, obj in enumerate(_iter_objects(record)):
            object_id, object_version = _object_identity(obj)
            observations_by_object.setdefault(object_id, []).append(
                Observation(object_id, object_version, record, object_index)
            )

    findings = []
    for object_id, observations in observations_by_object.items():
        if len(observations) < 2:
            continue
        retry_groups: Dict[Tuple[str, str, str], List[Observation]] = {}
        request_groups: Dict[str, List[Observation]] = {}
        pagination_groups: Dict[str, List[Observation]] = {}
        version_groups: Dict[Optional[str], List[Observation]] = {}

        for observation in observations:
            request_id = _request_id(observation.record)
            connection_id = _connection_id(observation.record)
            page_key = _pagination_key(observation.record)
            retry_key = (request_id or "", connection_id or "", page_key)
            if request_id and connection_id and page_key:
                retry_groups.setdefault(retry_key, []).append(observation)
            if request_id:
                request_groups.setdefault(request_id, []).append(observation)
            if page_key:
                pagination_groups.setdefault(page_key, []).append(observation)
            if observation.object_version:
                version_groups.setdefault(observation.object_version, []).append(
                    observation
                )

        classified_ids = set()
        for group in request_groups.values():
            if len(group) < 2:
                continue
            connection_ids = {
                _connection_id(observation.record) for observation in group
            }
            page_keys = {_pagination_key(observation.record) for observation in group}
            if len(connection_ids) == 1 and len(page_keys) == 1:
                continue
            for observation in group:
                classified_ids.add(id(observation))
            findings.append(
                Finding(
                    object_id,
                    group,
                    INSUFFICIENT,
                    "A reused correlation ID is not enough to prove a retry because connection or page facts differ.",
                    [
                        "request correlation ID is reused",
                        "connection/socket or pagination window is not unchanged",
                    ],
                    [
                        "client retry after connection re-establishment remains possible",
                        "independent server-side request carrying a propagated correlation ID remains possible",
                    ],
                )
            )

        for group in retry_groups.values():
            if len(group) < 2:
                continue
            for observation in group:
                classified_ids.add(id(observation))
            findings.append(
                Finding(
                    object_id,
                    group,
                    RETRY,
                    "Reused correlation ID, unchanged connection, and unchanged request window identify an automatic retry.",
                    _retry_evidence(group[0].record, group[1].record),
                )
            )

        for group in pagination_groups.values():
            group = [
                observation
                for observation in group
                if id(observation) not in classified_ids
            ]
            if len(group) < 2:
                continue
            request_ids = {_request_id(observation.record) for observation in group}
            if len(request_ids) < 2:
                continue
            for observation in group:
                classified_ids.add(id(observation))
            findings.append(
                Finding(
                    object_id,
                    group,
                    PAGINATION,
                    "Distinct requests returned the same object while occupying the same pagination window.",
                    [
                        "pagination marker or Range/Content-Range identifies the same window",
                        "requests have distinct correlation IDs",
                    ],
                )
            )

        if len(version_groups) >= 2:
            version_observations = [
                observation
                for group in version_groups.values()
                for observation in group
                if id(observation) not in classified_ids
            ]
            if len(version_observations) >= 2:
                for observation in version_observations:
                    classified_ids.add(id(observation))
                findings.append(
                    Finding(
                        object_id,
                        version_observations,
                        NEW_VERSION,
                        "The same STIX ID was delivered with a different object version from a distinct request window.",
                        _version_evidence(
                            object_id,
                            version_observations[0].record,
                            version_observations[-1].record,
                            version_observations[0].object_version,
                            version_observations[-1].object_version,
                        ),
                    )
                )

        for observation in observations:
            if id(observation) in classified_ids:
                continue
            findings.append(
                Finding(
                    object_id,
                    [observation],
                    INSUFFICIENT,
                    "The truncated record lacks enough connection, timestamp, page, or object-version evidence to choose one cause.",
                    [],
                    [
                        "retry cannot be tested without complete correlation ID, connection, and page facts",
                        "pagination overlap cannot be tested without a page marker",
                        "new server version cannot be tested without object version granularity",
                    ],
                )
            )
    return findings


def finding_to_dict(finding: Finding) -> Dict[str, Any]:
    return {
        "object_id": finding.object_id,
        "classification": finding.classification,
        "rationale": finding.rationale,
        "evidence": finding.evidence,
        "alternatives": finding.alternatives,
        "time_chain": [
            {
                "timestamp": _timestamp(observation.record),
                "request_id": _request_id(observation.record),
                "connection_id": _connection_id(observation.record),
                "pagination": _pagination_key(observation.record),
                "status": _status(observation.record),
                "object_version": observation.object_version,
            }
            for observation in finding.observations
        ],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replay TAXII request records and classify repeated object deliveries"
    )
    parser.add_argument(
        "record_file",
        help="JSON array or JSONL file containing replayable TAXII request records",
    )
    args = parser.parse_args(argv)
    with open(args.record_file, encoding="utf-8") as stream:
        records = load_records(stream)
    print(
        json.dumps(
            [finding_to_dict(finding) for finding in replay(records)],
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
