"""Compliance-aware union of same-id STIX object versions.

An analyst may receive copies of the same STIX object (identical id)
from several suppliers, where each copy carries its own visibility (data
markings, e.g. TLP) and its own version timestamps.  This module merges
those copies into a single "version union" while enforcing compliance
rules:

* The actual source and visibility of every copy is recorded *before* a
  winning version is selected, so staff can always explain where each
  common property came from.
* Missing (defaultable) timestamps are tolerated: modified falls back
  to created, and objects with neither (e.g. SCOs) are treated as the
  oldest possible version.
* The default merge never takes the widest permission: the merged object
  carries the union of all sources' markings (the most restrictive
  combination), not the most permissive single one.
* A public view can be derived which contains only properties contributed
  by sources visible at or below a configurable ceiling.  Properties
  unique to restricted sources (e.g. their private observations) and the
  restricted sources' own identities (created_by_ref) never leak into
  the public view.
"""

from collections.abc import Mapping
import copy
import datetime as dt
import json

import pytz

from .exceptions import MergeConflictError
from .parsing import parse
from .utils import parse_into_datetime
from .v21.common import TLP_AMBER, TLP_GREEN, TLP_RED, TLP_WHITE

# Restrictiveness ranks for TLP levels; higher means more restrictive.
TLP_RANKS = {
    "clear": 0,
    "white": 0,
    "green": 1,
    "amber": 2,
    "red": 3,
}

#: Rank used for markings we cannot identify.  Compliance fail-safe: an
#: unrecognized marking can never be assumed to be widely shareable, so it
#: is treated as most restrictive.
RESTRICTED_RANK = TLP_RANKS["red"]

_TLP_DEFINITION_RANKS = {
    TLP_WHITE.id: (TLP_RANKS["white"], "TLP:WHITE"),
    TLP_GREEN.id: (TLP_RANKS["green"], "TLP:GREEN"),
    TLP_AMBER.id: (TLP_RANKS["amber"], "TLP:AMBER"),
    TLP_RED.id: (TLP_RANKS["red"], "TLP:RED"),
}

_EPOCH = dt.datetime(1, 1, 1, tzinfo=pytz.utc)

#: Marking combination policies for VersionUnion.
RESTRICTIVE_POLICY = "restrictive"
SELECTED_POLICY = "selected"
_MARKING_POLICIES = (RESTRICTIVE_POLICY, SELECTED_POLICY)


def _as_plain_dict(obj):
    """Convert a STIX object or mapping into a plain JSON-style dict."""
    if hasattr(obj, "serialize"):
        return json.loads(obj.serialize())
    if isinstance(obj, Mapping):
        return copy.deepcopy(dict(obj))
    raise TypeError(
        "contributions must be STIX objects or mappings, got %r" % type(obj),
    )


def _marking_id(ref):
    """Normalize a marking reference (id string or object) to its id."""
    if isinstance(ref, str):
        return ref
    if isinstance(ref, Mapping):
        return ref.get("id")
    return getattr(ref, "id", None)


def _visibility_of(marking_refs):
    """
    Derive a (rank, label) visibility from object-level marking refs.

    The most restrictive marking wins.  Unknown markings are treated as
    most restrictive (fail-safe).  Unmarked objects are rank 0.
    """
    rank = 0
    label = "unmarked"
    for ref in marking_refs:
        ref_rank, ref_label = _TLP_DEFINITION_RANKS.get(
            _marking_id(ref), (RESTRICTED_RANK, "unknown-marking"),
        )
        if ref_rank > rank:
            rank, label = ref_rank, ref_label
    return rank, label


def _normalize_rank(value):
    """Normalize a TLP name or numeric rank into a numeric rank."""
    if isinstance(value, str):
        name = value.lower().replace("tlp:", "").strip()
        try:
            return TLP_RANKS[name]
        except KeyError:
            raise ValueError(
                "unknown TLP level %r; expected one of %s"
                % (value, sorted(TLP_RANKS)),
            )
    return int(value)


def _version_timestamp(data):
    """
    Version timestamp of an object, tolerating defaultable properties:
    modified falls back to created; objects with neither are treated as
    the oldest possible version.
    """
    ts = data.get("modified") or data.get("created")
    if ts is None:
        return _EPOCH
    if isinstance(ts, dt.datetime):
        return ts if ts.tzinfo else pytz.utc.localize(ts)
    return parse_into_datetime(ts)


def _dedup_markings(marking_refs):
    """Dedup marking refs (normalized to id strings), preserving order."""
    seen = set()
    result = []
    for ref in marking_refs:
        ref_id = _marking_id(ref)
        if ref_id is not None and ref_id not in seen:
            seen.add(ref_id)
            result.append(ref_id)
    return result


def _dedup_granular(granular_markings):
    """Dedup granular marking dicts, preserving order."""
    seen = set()
    result = []
    for marking in granular_markings:
        key = json.dumps(marking, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            result.append(marking)
    return result


def _overlay(contributions):
    """
    Union of contribution dicts: every property of every contribution is
    present, with the newest version winning on conflicts.
    """
    merged = {}
    for contrib in sorted(contributions, key=lambda c: c.timestamp):
        merged.update(copy.deepcopy(contrib.data))
    return merged


class Contribution:
    """
    One supplier's copy of a STIX object, recording its actual source and
    visibility before any version selection takes place.

    :param obj: A STIX object or mapping.
    :param source: Name of the supplier/source.  Defaults to the object's
        created_by_ref, or "<unknown>".
    :param visibility: Optional explicit visibility, as a TLP name
        (e.g. "amber") or numeric rank.  Defaults to the rank derived
        from the object's own object_marking_refs.
    """

    def __init__(self, obj, source=None, visibility=None):
        self.obj = obj
        self.data = _as_plain_dict(obj)
        self.source = (
            source or self.data.get("created_by_ref") or "<unknown>"
        )
        self.markings = _dedup_markings(self.data.get("object_marking_refs", []))
        if visibility is None:
            self.visibility, self.visibility_label = _visibility_of(self.markings)
        else:
            self.visibility = _normalize_rank(visibility)
            self.visibility_label = (
                "TLP:%s" % visibility.upper()
                if isinstance(visibility, str)
                else "rank-%d" % visibility
            )
        self.timestamp = _version_timestamp(self.data)

    def __repr__(self):
        return "Contribution(source=%r, visibility=%r, id=%r)" % (
            self.source, self.visibility_label, self.data.get("id"),
        )


class VersionUnion:
    """
    A compliance-checked union of same-id STIX object versions from
    multiple sources.

    Provenance of every contribution (source and visibility) is recorded
    first; only then is the newest version selected as the merge base.
    The merged object never takes the widest permission by default: its
    markings are the union of all contributions' markings.

    :param contributions: Iterable of Contribution instances, STIX
        objects, or mappings.  All must share the same type and id.
    :param public_max: Visibility ceiling for public_view(), as a TLP
        name or numeric rank (default "green").
    :param marking_policy: "restrictive" (default; union of all markings)
        or "selected" (keep only the selected version's markings).  The
        default never widens permissions.
    """

    def __init__(
        self, contributions, public_max="green",
        marking_policy=RESTRICTIVE_POLICY,
    ):
        if marking_policy not in _MARKING_POLICIES:
            raise ValueError(
                "marking_policy must be one of %s" % (list(_MARKING_POLICIES),),
            )
        contribs = [
            c if isinstance(c, Contribution) else Contribution(c)
            for c in contributions
        ]
        if not contribs:
            raise MergeConflictError(
                "cannot build a version union without contributions",
            )

        ids = {c.data.get("id") for c in contribs}
        types = {c.data.get("type") for c in contribs}
        if len(ids) != 1 or len(types) != 1:
            raise MergeConflictError(
                "version union requires a single object id and type; "
                "got ids=%s types=%s" % (sorted(map(str, ids)), sorted(map(str, types))),
            )
        spec_versions = {c.data.get("spec_version", "2.0") for c in contribs}
        if len(spec_versions) != 1:
            raise MergeConflictError(
                "cannot union versions across STIX spec versions: %s"
                % sorted(spec_versions),
            )

        # 1. Record actual source and visibility of every contribution,
        #    before any version is selected.
        self._contributions = contribs
        self._field_sources = {}
        for contrib in contribs:
            for field in contrib.data:
                self._field_sources.setdefault(field, []).append(contrib)

        # 2. Select the winning version: newest timestamp; ties resolve to
        #    the first contribution, deterministically.
        self._base = max(contribs, key=lambda c: c.timestamp)

        # 3. Merge.  Markings default to the most restrictive union, never
        #    the widest single permission.
        self._public_max = _normalize_rank(public_max)
        self._merged_dict = self._merge(contribs, marking_policy)
        self._merged_obj = None

    def _merge(self, contribs, marking_policy):
        merged = _overlay(contribs)
        if marking_policy == RESTRICTIVE_POLICY:
            all_markings = _dedup_markings(
                ref for c in contribs for ref in c.markings
            )
            if all_markings:
                merged["object_marking_refs"] = all_markings
            else:
                merged.pop("object_marking_refs", None)
            granular = _dedup_granular(
                g for c in contribs for g in c.data.get("granular_markings", [])
            )
            if granular:
                merged["granular_markings"] = granular
            else:
                merged.pop("granular_markings", None)
        else:
            if self._base.markings:
                merged["object_marking_refs"] = list(self._base.markings)
            else:
                merged.pop("object_marking_refs", None)
        return merged

    @property
    def contributions(self):
        """All recorded contributions, in input order."""
        return list(self._contributions)

    @property
    def sources(self):
        """Names of all recorded sources."""
        return [c.source for c in self._contributions]

    @property
    def base(self):
        """The Contribution selected as the merge base."""
        return self._base

    @property
    def visibility(self):
        """Restrictiveness rank of the merged object (most restrictive source)."""
        return max(c.visibility for c in self._contributions)

    @property
    def markings(self):
        """Marking refs of the merged object."""
        return list(self._merged_dict.get("object_marking_refs", []))

    @property
    def merged(self):
        """The merged STIX object (internal use; most restrictive markings)."""
        if self._merged_obj is None:
            self._merged_obj = parse(
                copy.deepcopy(self._merged_dict), allow_custom=True,
            )
        return self._merged_obj

    @property
    def merged_dict(self):
        """The merged object as a plain dict."""
        return copy.deepcopy(self._merged_dict)

    def provenance(self, field):
        """Names of all sources which contributed the given property."""
        return [c.source for c in self._field_sources.get(field, [])]

    def selected_source(self, field):
        """Name of the source whose value for the field won the merge."""
        for contrib in sorted(
            self._contributions, key=lambda c: c.timestamp, reverse=True,
        ):
            if field in contrib.data:
                return contrib.source
        return None

    def explain(self, field=None):
        """
        Human-readable provenance of one property (or all properties), so
        staff can explain where each common field came from.
        """
        fields = [field] if field is not None else sorted(self._field_sources)
        lines = []
        for name in fields:
            sources = self._field_sources.get(name)
            if not sources:
                lines.append("%s: not present in any contribution" % name)
                continue
            selected = self.selected_source(name)
            parts = []
            for contrib in sources:
                label = "%s [%s]" % (contrib.source, contrib.visibility_label)
                if contrib.source == selected:
                    label += " (selected)"
                parts.append(label)
            lines.append("%s: %s" % (name, "; ".join(parts)))
        return "\n".join(lines)

    def common_fields(self):
        """
        Properties present in more than one contribution, mapped to each
        source's value, so common fields can be jointly checked.
        """
        return {
            field: {c.source: c.data[field] for c in sources}
            for field, sources in self._field_sources.items()
            if len(sources) > 1
        }

    def check_common_fields(self):
        """
        Joint consistency check of common fields across all contributions.

        :return: dict mapping each common field to {"consistent": bool,
            "values": {source: value}}.
        """
        report = {}
        for field, values in self.common_fields().items():
            serialized = {
                json.dumps(v, sort_keys=True, default=str)
                for v in values.values()
            }
            report[field] = {
                "consistent": len(serialized) == 1,
                "values": values,
            }
        return report

    def public_view(self):
        """
        A plain-dict view safe to share externally: only properties from
        contributions visible at or below the public ceiling.  Properties
        unique to restricted sources (e.g. their private observations) and
        restricted sources' identities never appear here.
        """
        public = [
            c for c in self._contributions if c.visibility <= self._public_max
        ]
        if not public:
            raise MergeConflictError(
                "no contribution is visible at or below the public ceiling",
            )
        view = _overlay(public)
        markings = _dedup_markings(ref for c in public for ref in c.markings)
        if markings:
            view["object_marking_refs"] = markings
        else:
            view.pop("object_marking_refs", None)
        granular = _dedup_granular(
            g for c in public for g in c.data.get("granular_markings", [])
        )
        if granular:
            view["granular_markings"] = granular
        else:
            view.pop("granular_markings", None)
        return view


def merge_versions(
    contributions, public_max="green", marking_policy=RESTRICTIVE_POLICY,
):
    """
    Build a compliance-checked VersionUnion of same-id STIX object
    versions from multiple sources.  See VersionUnion for the compliance
    rules applied.
    """
    return VersionUnion(
        contributions, public_max=public_max, marking_policy=marking_policy,
    )

