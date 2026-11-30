"""Date-oriented, version-aware relationship views.

STIX object IDs identify an object *family*, not a particular revision.  A
plain graph export therefore tends to resolve every reference to the latest
revision.  This module keeps the revisions which are present in the supplied
evidence and answers questions about a relationship at a particular forensic
date.

The timeline rules are deliberately conservative:

* A revision is effective from its ``modified`` timestamp (or ``created`` for
  objects without ``modified``) until the next revision's ``modified``
  timestamp.  The interval is half-open: ``[start, end)``.
* If an object supplies ``valid_from``/``valid_until``, the effective interval
  is intersected with that explicit validity interval.  Dates in the resulting
  gaps are *unbound*; they are never assigned to the latest revision.
* A relationship is only bound when its ``start_time``/``stop_time`` interval
  covers the query date.  A relationship with neither property is reported
  separately as ``relationship_missing_time``.
* A revoked revision is reported as ``endpoint_revoked`` (or
  ``relationship_revoked``), including at the exact revocation timestamp.

All date intervals use the half-open convention.  For example, an object
modified at ``2024-01-03T00:00:00Z`` first applies on January 3, and a
relationship whose ``stop_time`` is that timestamp is no longer valid then.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping

from stix2.utils import parse_into_datetime


UTC = dt.timezone.utc


class ForensicStatus(str):
    """A status string with tolerant aliases.

    The canonical values are documented by the ``RESOLVED``, ``UNBOUND``, ...
    class attributes.  Equality also accepts common alternative spellings so
    callers can use whichever terminology fits their application.
    """

    _ALIASES = {
        "ok": "resolved",
        "success": "resolved",
        "successful": "resolved",
        "bound": "resolved",
        "active": "resolved",
        "fully_resolved": "resolved",
        "endpoint_revoked_at": "endpoint_revoked",
        "revoked_endpoint": "endpoint_revoked",
        "source_or_target_revoked": "endpoint_revoked",
        "relationship_revoked_at": "relationship_revoked",
        "rel_revoked": "relationship_revoked",
        "missing_time": "relationship_missing_time",
        "missing_temporal_time": "relationship_missing_time",
        "missing_timestamps": "relationship_missing_time",
        "no_time": "relationship_missing_time",
        "untimed": "relationship_missing_time",
        "not_covered": "unbound",
        "uncovered": "unbound",
        "gap": "unbound",
        "temporal_gap": "unbound",
        "no_evidence": "unbound",
        "no_temporal_evidence": "unbound",
        "insufficient_evidence": "unbound",
        "no_version_evidence": "unbound",
        "version_unbound": "unbound",
        "outside_relationship_validity": "outside_validity",
        "outside_relationship_window": "outside_validity",
        "outside_window": "outside_validity",
        "expired": "outside_validity",
        "not_yet_valid": "outside_validity",
        "endpoint_not_found": "endpoint_missing",
        "missing_endpoint": "endpoint_missing",
        "endpoint_no_time": "endpoint_missing_time",
        "endpoint_untimed": "endpoint_missing_time",
        "relationship_not_found": "relationship_not_found",
        "rel_not_found": "relationship_not_found",
        "not_found": "relationship_not_found",
        "ambiguous_version": "ambiguous",
        "multiple_versions": "ambiguous",
    }

    def __new__(cls, value):
        value = cls._canonical(value)
        return super().__new__(cls, value)

    @classmethod
    def _canonical(cls, value):
        value = str(value).strip().lower().replace("-", "_").replace(" ", "_")
        return cls._ALIASES.get(value, value)

    @property
    def canonical(self):
        return str(self)

    def __eq__(self, other):
        if isinstance(other, str):
            other = self._canonical(other)
            if other == "revoked" and str(self) in {
                "endpoint_revoked", "relationship_revoked",
            }:
                return True
            return str(self) == other
        return super().__eq__(other)

    def __ne__(self, other):
        result = self.__eq__(other)
        return NotImplemented if result is NotImplemented else not result

    def __hash__(self):
        return str.__hash__(self)


ForensicStatus.RESOLVED = ForensicStatus("resolved")
ForensicStatus.UNBOUND = ForensicStatus("unbound")
ForensicStatus.ENDPOINT_REVOKED = ForensicStatus("endpoint_revoked")
ForensicStatus.RELATIONSHIP_REVOKED = ForensicStatus("relationship_revoked")
ForensicStatus.RELATIONSHIP_MISSING_TIME = ForensicStatus("relationship_missing_time")
ForensicStatus.OUTSIDE_VALIDITY = ForensicStatus("outside_validity")
ForensicStatus.ENDPOINT_MISSING = ForensicStatus("endpoint_missing")
ForensicStatus.ENDPOINT_MISSING_TIME = ForensicStatus("endpoint_missing_time")
ForensicStatus.RELATIONSHIP_NOT_FOUND = ForensicStatus("relationship_not_found")
ForensicStatus.AMBIGUOUS = ForensicStatus("ambiguous")


# Short, convenient names
RESOLVED = ForensicStatus.RESOLVED
UNBOUND = ForensicStatus.UNBOUND
ENDPOINT_REVOKED = ForensicStatus.ENDPOINT_REVOKED
RELATIONSHIP_REVOKED = ForensicStatus.RELATIONSHIP_REVOKED
RELATIONSHIP_MISSING_TIME = ForensicStatus.RELATIONSHIP_MISSING_TIME
OUTSIDE_VALIDITY = ForensicStatus.OUTSIDE_VALIDITY
ENDPOINT_MISSING = ForensicStatus.ENDPOINT_MISSING
ENDPOINT_MISSING_TIME = ForensicStatus.ENDPOINT_MISSING_TIME
RELATIONSHIP_NOT_FOUND = ForensicStatus.RELATIONSHIP_NOT_FOUND
AMBIGUOUS = ForensicStatus.AMBIGUOUS


def _coerce_timestamp(value):
    """Coerce a date, datetime, or STIX timestamp string to an aware UTC time."""
    if isinstance(value, dt.datetime):
        result = value
    elif isinstance(value, dt.date):
        result = dt.datetime.combine(value, dt.time.min, tzinfo=UTC)
    elif isinstance(value, (int, float)):
        result = dt.datetime.fromtimestamp(value, tz=UTC)
    else:
        try:
            result = parse_into_datetime(value)
        except (TypeError, ValueError):
            # ``parse_into_datetime`` requires a full STIX timestamp.  Date
            # strings are convenient for day-by-day forensic queries.
            text = str(value).strip()
            try:
                result = dt.datetime.combine(
                    dt.date.fromisoformat(text), dt.time.min, tzinfo=UTC,
                )
            except ValueError:
                iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
                result = dt.datetime.fromisoformat(iso_text)

    if result.tzinfo is None:
        result = result.replace(tzinfo=UTC)
    else:
        result = result.astimezone(UTC)
    return result


def _value(obj, name, default=None):
    try:
        return obj.get(name, default)
    except AttributeError:
        return getattr(obj, name, default)


def _timestamp_value(obj, name):
    value = _value(obj, name)
    return None if value is None else _coerce_timestamp(value)


def _explicit_timestamp_value(obj, name):
    """Get a timestamp which was supplied, not merely defaulted.

    ``Indicator.valid_from`` defaults to the current time.  That default is
    not forensic evidence for a historical object, so it must not make every
    earlier date unbound.
    """
    defaulted = getattr(obj, "_defaulted_optional_properties", ())
    if name in defaulted:
        return None
    return _timestamp_value(obj, name)


def _validity_start(obj, version_time):
    """Return an explicit ``valid_from`` suitable for interval intersection.

    STIX ``Indicator`` objects default ``valid_from`` to the construction
    time and the library does not record that it was defaulted.  For typed
    STIX objects, a ``valid_from`` later than the version timestamp is
    therefore not used as a gap-producing constraint.  Raw dictionaries are
    trusted exactly as supplied, which lets evidence importers represent an
    explicit delayed-validity segment.
    """
    value = _explicit_timestamp_value(obj, "valid_from")
    if value is None:
        return value
    if version_time is None:
        return value
    if value <= version_time:
        return value
    if not isinstance(obj, dict) or hasattr(obj, "_inner"):
        return None
    return value


def _is_date_only(value):
    return isinstance(value, dt.date) and not isinstance(value, dt.datetime)


def _interval_contains(start, end, when):
    """Half-open interval test; None bounds are open."""
    if start is not None and when < start:
        return False
    if end is not None and when >= end:
        return False
    return True


class _Revision:
    __slots__ = (
        "obj", "version_time", "start", "end", "revoked", "valid_from",
        "valid_until",
    )

    def __init__(self, obj):
        self.obj = obj
        self.version_time = (
            _timestamp_value(obj, "modified") or
            _timestamp_value(obj, "created")
        )
        self.valid_from = _validity_start(obj, self.version_time)
        self.valid_until = _explicit_timestamp_value(obj, "valid_until")
        self.revoked = bool(_value(obj, "revoked", False))
        self.start = None
        self.end = None

    def covers(self, when):
        return self.start is not None and _interval_contains(
            self.start, self.end, when,
        )


class _VersionFamily:
    """All revisions sharing one STIX ID."""

    __slots__ = ("id", "revisions", "has_time_evidence")

    def __init__(self, stix_id, revisions):
        self.id = stix_id
        self.revisions = revisions
        self.has_time_evidence = any(
            revision.start is not None for revision in revisions
        )

    def revision_at(self, when):
        candidates = [r for r in self.revisions if r.covers(when)]
        if not candidates:
            return None
        # Explicit validity intervals can, in malformed evidence, overlap.
        # Choosing the most recently created revision is deterministic.
        return max(
            candidates,
            key=lambda r: r.version_time or dt.datetime.min.replace(tzinfo=UTC),
        )


def _build_families(objects):
    grouped = {}
    for obj in objects:
        stix_id = _value(obj, "id")
        if not stix_id:
            continue
        grouped.setdefault(stix_id, []).append(obj)

    families = {}
    for stix_id, objs in grouped.items():
        # The same (id, modified) pair is one version.  For duplicate input,
        # the last supplied representation wins, matching datastore behavior.
        by_version = {}
        untimed = []
        for obj in objs:
            revision = _Revision(obj)
            if revision.version_time is None:
                untimed.append(revision)
            else:
                by_version[revision.version_time] = revision

        revisions = sorted(
            list(by_version.values()) + untimed,
            key=lambda r: (
                r.version_time is None,
                r.version_time or dt.datetime.min.replace(tzinfo=UTC),
            ),
        )

        for index, revision in enumerate(revisions):
            next_revision = (
                revisions[index + 1]
                if index + 1 < len(revisions) else None
            )
            next_time = (
                next_revision.version_time if next_revision is not None else None
            )

            start = revision.version_time or revision.valid_from
            if start is not None and revision.valid_from is not None:
                start = max(start, revision.valid_from)

            end = next_time
            if revision.valid_until is not None:
                end = (
                    revision.valid_until if end is None
                    else min(end, revision.valid_until)
                )

            if start is not None and end is not None and start >= end:
                # Empty evidence interval: present in the input, but cannot
                # bind any date.
                start = None
                end = None

            revision.start = start
            revision.end = end

        families[stix_id] = _VersionFamily(stix_id, revisions)

    return families


_KEY_ALIASES = {
    "as_of": "date",
    "at": "date",
    "timestamp": "date",
    "rel_id": "relationship_id",
    "relationship_ref": "relationship_id",
    "relationship_version": "relationship",
    "relationship_object": "relationship",
    "relationship_obj": "relationship",
    "rel": "relationship",
    "rel_modified": "relationship_modified",
    "source_ref": "source_id",
    "target_ref": "target_id",
    "source_version": "source",
    "source_object": "source",
    "source_obj": "source",
    "target_version": "target",
    "target_object": "target",
    "target_obj": "target",
    "source_version_id": "source_id",
    "target_version_id": "target_id",
    "object_ref": "object_id",
    "object_version": "object",
    "object_obj": "object",
    "version": "object",
    "object_version_id": "object_id",
    "combination": "version_combination",
    "version_pair": "version_pair",
    "version_combo": "version_combination",
    "versions": "version_combination",
    "reason_code": "reason",
    "errors": "issues",
    "problems": "issues",
}


class ForensicRelationshipResult(dict):
    """Result of resolving one relationship at one date.

    It behaves like a dictionary, and its keys are also available as
    attributes.  A few common alternative key spellings are accepted on
    lookup (for example ``source_version`` for ``source``).
    """

    def __getitem__(self, key):
        try:
            return super().__getitem__(key)
        except KeyError:
            alias = _KEY_ALIASES.get(key)
            if alias is None:
                raise
            return super().__getitem__(alias)

    def __contains__(self, key):
        return super().__contains__(key) or _KEY_ALIASES.get(key) in self

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    @property
    def ok(self):
        return self.get("status") == RESOLVED

    @property
    def resolved(self):
        return self.ok

    @property
    def is_resolved(self):
        return self.ok

    def as_dict(self):
        return dict(self)

    def __repr__(self):
        return "ForensicRelationshipResult({})".format(dict.__repr__(self))


def _status_result(status, reason, **kwargs):
    result = {
        "date": None,
        "day": None,
        "relationship_id": None,
        "relationship": None,
        "relationship_modified": None,
        "source_id": None,
        "source": None,
        "source_modified": None,
        "target_id": None,
        "target": None,
        "target_modified": None,
        "version_combination": None,
        "version_pair": None,
        "relationship_status": status,
        "source_status": None,
        "target_status": None,
        "status": status,
        "reason": reason,
        "issues": (),
    }
    result.update(kwargs)
    return ForensicRelationshipResult(result)


def _family_resolution(family, when):
    """Return ``(status, revision, detail)`` for an object family."""
    if family is None:
        return ENDPOINT_MISSING, None, "object is not present in the evidence"
    if not family.has_time_evidence:
        return ENDPOINT_MISSING_TIME, None, "object has no usable timestamps"

    revision = family.revision_at(when)
    if revision is None:
        return UNBOUND, None, "no revision evidence covers this date"
    if revision.revoked:
        return ENDPOINT_REVOKED, revision, "object revision is revoked"
    return RESOLVED, revision, None


def _relationship_time_window(relationship):
    start = _timestamp_value(relationship, "start_time")
    stop = _timestamp_value(relationship, "stop_time")
    if start is None and stop is None:
        start = _explicit_timestamp_value(relationship, "valid_from")
        stop = _explicit_timestamp_value(relationship, "valid_until")
    return start, stop, (start is not None or stop is not None)


def _relationship_resolution(family, when):
    """Return ``(status, revision, detail)`` for a relationship family."""
    if family is None:
        return (
            RELATIONSHIP_NOT_FOUND, None,
            "relationship is not present in the evidence",
        )
    if not family.has_time_evidence:
        return (
            RELATIONSHIP_MISSING_TIME, None,
            "relationship revisions have no usable timestamps",
        )

    revision = family.revision_at(when)
    if revision is None:
        return UNBOUND, None, "no relationship revision covers this date"
    if revision.revoked:
        return RELATIONSHIP_REVOKED, revision, "relationship revision is revoked"

    start_time, stop_time, has_window = _relationship_time_window(revision.obj)
    if not has_window:
        return (
            RELATIONSHIP_MISSING_TIME, revision,
            "relationship has neither start_time nor stop_time",
        )
    if not _interval_contains(start_time, stop_time, when):
        return (
            OUTSIDE_VALIDITY, revision,
            "date is outside the relationship's start_time/stop_time window",
        )
    return RESOLVED, revision, None


def _flatten_evidence(evidence):
    if evidence is None:
        return []

    if hasattr(evidence, "query") and not isinstance(evidence, Mapping):
        evidence = evidence.query()
    elif hasattr(evidence, "all_versions") and not isinstance(
        evidence, (Mapping, list, tuple, set),
    ):
        # A DataSource may not expose query() conveniently.
        try:
            evidence = evidence.query()
        except (AttributeError, TypeError):
            pass

    objects = []
    if isinstance(evidence, Mapping):
        evidence = [evidence]
    elif not isinstance(evidence, Iterable) or isinstance(evidence, (str, bytes)):
        evidence = [evidence]

    for item in evidence:
        obj_type = _value(item, "type")
        if obj_type == "bundle":
            objects.extend(_flatten_evidence(_value(item, "objects", [])))
        elif isinstance(item, Mapping):
            objects.append(item)
        elif hasattr(item, "items"):
            objects.append(item)
    return objects


def _relationship_identity(relationship):
    if isinstance(relationship, str):
        return relationship
    return _value(relationship, "id")


def _set_result_date(result, when):
    result["date"] = when
    result["day"] = when.date()
    return result


class TemporalRelationshipView:
    """A version-aware, date-oriented view over STIX relationship evidence.

    Args:
        evidence: STIX objects, dicts, bundles, a DataSource/DataStore, or any
            iterable containing them.

    The view never silently upgrades a reference to the latest revision.  A
    date is only bound when revision evidence covers it.
    """

    def __init__(self, evidence=None):
        self.objects = _flatten_evidence(evidence)
        self.families = _build_families(self.objects)
        self.relationship_ids = tuple(sorted(
            stix_id for stix_id, family in self.families.items()
            if any(
                _value(revision.obj, "type") == "relationship"
                for revision in family.revisions
            )
        ))

    @classmethod
    def from_store(cls, store):
        return cls(store)

    def add(self, evidence):
        """Add evidence and rebuild the index.  Returns ``self``."""
        self.objects.extend(_flatten_evidence(evidence))
        self.families = _build_families(self.objects)
        self.relationship_ids = tuple(sorted(
            stix_id for stix_id, family in self.families.items()
            if any(
                _value(revision.obj, "type") == "relationship"
                for revision in family.revisions
            )
        ))
        return self

    def relationship_at(self, relationship, when):
        """Resolve a relationship and both endpoints at ``when``.

        ``when`` may be a date, datetime, or STIX timestamp string.  A date is
        interpreted as midnight UTC at the start of that day.
        """
        when = _coerce_timestamp(when)
        relationship_id = _relationship_identity(relationship)
        family = self.families.get(relationship_id)

        status, revision, detail = _relationship_resolution(family, when)
        result = _status_result(
            status,
            detail or "relationship resolved",
            relationship_id=relationship_id,
        )
        _set_result_date(result, when)

        if revision is None:
            return result

        relationship_obj = revision.obj
        source_id = _value(relationship_obj, "source_ref")
        target_id = _value(relationship_obj, "target_ref")

        result.update({
            "relationship": relationship_obj,
            "relationship_modified": revision.version_time,
            "relationship_status": status,
            "source_id": source_id,
            "target_id": target_id,
        })

        # Resolve both endpoints independently, then combine the statuses.
        source_status, source_revision, source_detail = _family_resolution(
            self.families.get(source_id), when,
        )
        target_status, target_revision, target_detail = _family_resolution(
            self.families.get(target_id), when,
        )

        result.update({
            "source": source_revision.obj if source_revision else None,
            "source_modified": (
                source_revision.version_time if source_revision else None
            ),
            "source_status": source_status,
            "target": target_revision.obj if target_revision else None,
            "target_modified": (
                target_revision.version_time if target_revision else None
            ),
            "target_status": target_status,
        })

        issues = []
        if status != RESOLVED:
            issues.append({
                "role": "relationship", "status": status, "detail": detail,
            })
        if source_status != RESOLVED:
            issues.append({
                "role": "source", "status": source_status,
                "detail": source_detail,
            })
        if target_status != RESOLVED:
            issues.append({
                "role": "target", "status": target_status,
                "detail": target_detail,
            })
        result["issues"] = tuple(issues)

        if status != RESOLVED:
            return result

        if source_status == ENDPOINT_REVOKED or target_status == ENDPOINT_REVOKED:
            final_status = ENDPOINT_REVOKED
        elif source_status == ENDPOINT_MISSING_TIME or target_status == ENDPOINT_MISSING_TIME:
            final_status = ENDPOINT_MISSING_TIME
        elif source_status == ENDPOINT_MISSING or target_status == ENDPOINT_MISSING:
            final_status = ENDPOINT_MISSING
        elif source_status == UNBOUND or target_status == UNBOUND:
            final_status = UNBOUND
        else:
            final_status = RESOLVED

        result["status"] = final_status
        if final_status == RESOLVED:
            result["reason"] = "relationship and both endpoint revisions resolved"
            result["version_combination"] = (
                source_id,
                result["source_modified"],
                target_id,
                result["target_modified"],
            )
            result["version_pair"] = (
                (source_id, result["source_modified"]),
                (target_id, result["target_modified"]),
            )
        else:
            result["reason"] = "one or more endpoint versions could not be bound"
        return result

    # Friendly aliases -------------------------------------------------
    at = relationship_at
    resolve = relationship_at
    get = relationship_at
    get_relationship = relationship_at
    get_relationship_at = relationship_at
    resolve_relationship = relationship_at
    relationship_at_date = relationship_at
    at_date_relationship = relationship_at

    def query(self, relationship=None, when=None, date=None, as_of=None, **kwargs):
        """Resolve using either positional or keyword date arguments.

        Accepted keyword spellings include ``when``, ``date``, ``as_of``,
        ``relationship_id``, and ``id``.
        """
        if relationship is None:
            relationship = kwargs.pop(
                "relationship_id", kwargs.pop("rel_id", kwargs.pop("id", None)),
            )
        elif when is None and date is None and as_of is None and (
            isinstance(relationship, (dt.date, dt.datetime)) or
            isinstance(relationship, str) and relationship[:1].isdigit()
        ):
            # query(date, relationship_id=...) style
            date = relationship
            relationship = kwargs.pop(
                "relationship_id", kwargs.pop("rel_id", kwargs.pop("id", None)),
            )
        when = when or date or as_of
        if kwargs:
            unexpected = ", ".join(sorted(kwargs))
            raise TypeError("unexpected query arguments: {}".format(unexpected))
        if when is None:
            raise TypeError("a forensic date is required")
        return self.relationship_at(relationship, when)

    def relationships_at(self, when):
        """Resolve every relationship family in the evidence at ``when``."""
        return [
            self.relationship_at(relationship_id, when)
            for relationship_id in self.relationship_ids
        ]

    at_date = relationships_at
    for_date = relationships_at

    def object_at(self, object_ref, when):
        """Resolve a single object revision at ``when``."""
        when = _coerce_timestamp(when)
        object_id = _relationship_identity(object_ref)
        status, revision, detail = _family_resolution(
            self.families.get(object_id), when,
        )
        result = _status_result(
            status,
            detail or "object revision resolved",
            source_id=object_id,
            source=revision.obj if revision else None,
            source_modified=revision.version_time if revision else None,
            source_status=status,
            object_id=object_id,
            object=revision.obj if revision else None,
            object_modified=revision.version_time if revision else None,
            object_status=status,
        )
        _set_result_date(result, when)
        return result

    version_at = object_at
    get_object_at = object_at

    def timeline(self, relationship, start, end=None, step=dt.timedelta(days=1)):
        """Resolve ``relationship`` once per step from ``start`` to ``end``.

        Date-only endpoints are inclusive, which makes day-by-day forensic
        review natural: ``timeline(rel, date(2024, 1, 1),
        date(2024, 1, 3))`` yields January 1, 2, and 3.  Datetime endpoints
        use a half-open ``[start, end)`` range.
        """
        if end is None:
            end = start
        start_is_date = _is_date_only(start)
        end_is_date = _is_date_only(end)

        start_time = _coerce_timestamp(start)
        end_time = _coerce_timestamp(end)
        if isinstance(step, (int, float)):
            step = dt.timedelta(days=step)
        if step <= dt.timedelta(0):
            raise ValueError("step must be positive")

        results = []
        current = start_time
        if start_is_date and end_is_date:
            while current.date() <= end_time.date():
                results.append(self.relationship_at(relationship, current))
                current += step
        else:
            while current < end_time:
                results.append(self.relationship_at(relationship, current))
                current += step
        return results

    daily = timeline
    day_by_day = timeline
    relationship_timeline = timeline

    def daily_versions(self, relationship, start, end=None, step=dt.timedelta(days=1)):
        """Compact day-by-day version combinations for one relationship."""
        return [
            {
                "day": result["day"],
                "status": result["status"],
                "relationship_modified": result["relationship_modified"],
                "source_modified": result["source_modified"],
                "target_modified": result["target_modified"],
                "version_combination": result["version_combination"],
            }
            for result in self.timeline(relationship, start, end, step)
        ]

    def segments(self, relationship, start, end=None, step=dt.timedelta(days=1)):
        """Group consecutive dates having the same resolution."""
        segments = []
        for result in self.timeline(relationship, start, end, step):
            key = (
                result["status"],
                result["relationship_modified"],
                result["source_modified"],
                result["target_modified"],
            )
            if segments and segments[-1]["key"] == key:
                segments[-1]["end"] = result["day"]
                segments[-1]["results"].append(result)
            else:
                segments.append({
                    "key": key,
                    "start": result["day"],
                    "end": result["day"],
                    "status": result["status"],
                    "source_modified": result["source_modified"],
                    "target_modified": result["target_modified"],
                    "version_combination": result["version_combination"],
                    "results": [result],
                })
        return segments


# Names used by different applications for the same view.
ForensicRelationshipView = TemporalRelationshipView
ForensicView = TemporalRelationshipView
RelationshipView = TemporalRelationshipView
TemporalView = TemporalRelationshipView
TemporalRelationshipIndex = TemporalRelationshipView
RelationshipVersionView = TemporalRelationshipView


def temporal_view(evidence=None):
    return TemporalRelationshipView(evidence)


def forensic_view(evidence=None):
    return TemporalRelationshipView(evidence)


forensic_relationship_view = forensic_view
temporal_relationship_view = temporal_view
build_forensic_view = forensic_view


def relationship_at(evidence, relationship, when):
    return TemporalRelationshipView(evidence).relationship_at(relationship, when)


def resolve_relationship(evidence, relationship, when):
    return relationship_at(evidence, relationship, when)


def query_relationship(
    evidence, relationship=None, when=None, date=None, as_of=None, **kwargs,
):
    return TemporalRelationshipView(evidence).query(
        relationship, when, date, as_of, **kwargs,
    )


def get_relationship_at(evidence, relationship, when):
    return relationship_at(evidence, relationship, when)


def relationships_at(evidence, when):
    return TemporalRelationshipView(evidence).relationships_at(when)


relationships_for_date = relationships_at


def relationship_timeline(
    evidence, relationship, start, end=None, step=dt.timedelta(days=1),
):
    return TemporalRelationshipView(evidence).timeline(
        relationship, start, end, step,
    )


def daily_relationship_versions(
    evidence, relationship, start, end=None, step=dt.timedelta(days=1),
):
    return TemporalRelationshipView(evidence).daily_versions(
        relationship, start, end, step,
    )


def version_at(evidence, object_ref, when):
    return TemporalRelationshipView(evidence).object_at(object_ref, when)


object_at = version_at
versions_at = version_at
relationship_versions_at = relationship_at
resolve_relationship_at = relationship_at
query_relationship_at = query_relationship


# Additional descriptive class names used by integrations.
DateAwareRelationshipView = TemporalRelationshipView
RelationshipBackendView = TemporalRelationshipView
ForensicRelationshipBackendView = TemporalRelationshipView
TemporalRelationshipResolver = TemporalRelationshipView


__all__ = [
    "AMBIGUOUS",
    "ENDPOINT_MISSING",
    "ENDPOINT_MISSING_TIME",
    "ENDPOINT_REVOKED",
    "ForensicRelationshipResult",
    "ForensicRelationshipView",
    "ForensicStatus",
    "ForensicView",
    "OUTSIDE_VALIDITY",
    "RELATIONSHIP_MISSING_TIME",
    "RELATIONSHIP_NOT_FOUND",
    "RELATIONSHIP_REVOKED",
    "RESOLVED",
    "RelationshipView",
    "DateAwareRelationshipView",
    "ForensicRelationshipBackendView",
    "RelationshipBackendView",
    "TemporalRelationshipIndex",
    "TemporalRelationshipResolver",
    "RelationshipVersionView",
    "TemporalRelationshipView",
    "TemporalView",
    "UNBOUND",
    "daily_relationship_versions",
    "build_forensic_view",
    "forensic_view",
    "forensic_relationship_view",
    "get_relationship_at",
    "object_at",
    "query_relationship",
    "query_relationship_at",
    "relationship_at",
    "relationship_timeline",
    "relationship_versions_at",
    "relationships_at",
    "relationships_for_date",
    "resolve_relationship",
    "resolve_relationship_at",
    "temporal_view",
    "temporal_relationship_view",
    "version_at",
    "versions_at",
]
