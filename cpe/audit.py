#! /usr/bin/env python
# -*- coding: utf-8 -*-

"""
Migration audit for inventories described with CPE Names.

The audit answers a narrow question that is easy to get wrong when a CPE
catalogue entry is split into two model entries:

* which assets are accepted by both new entries (double claim),
* which applicable assets are accepted by neither entry (lost ownership),
* which assets have an unknown model instead of being out of scope,
* whether old and new counts describe the same set of assets, and
* whether equal counts hide a swap of ownership.

CPE name matching in :mod:`cpe.cpeset2_3` is intentionally guidance-oriented:
``name_match`` asks whether a guidance rule applies to a known platform.  An
inventory audit needs the inverse question: does an asset (usually the more
specific name) intersect a catalogue entry?  For that reason this module uses
``cpe_disjoint`` as the primary primitive and only uses subset/superset for
diagnostics.  An asset with an ``ANY`` model is therefore *indeterminate* and
is not silently treated as out of scope.

The public entry point is :func:`audit_migration`; ``python -m cpe.audit`` is
a small command line wrapper around it.
"""

from __future__ import absolute_import, print_function, unicode_literals

import hashlib
import io
import json
import os
import re
import sys
from collections import OrderedDict

from .cpe import CPE
from .cpe2_3_wfn import CPE2_3_WFN
from .comp.cpecomp import CPEComponent
from .comp.cpecomp2_3_wfn import CPEComponent2_3_WFN
from .cpeset2_3 import CPESet2_3

try:  # pragma: no cover - Python 2 compatibility
    string_types = (basestring,)  # noqa: F821
except NameError:  # pragma: no cover - Python 3
    string_types = (str,)


SCHEMA = "cpe-migration-audit/1.0"

# Per-asset status values.  They are deliberately strings so that a report can
# be stored and replayed without importing this module.
STATUS_OWNED = "owned"
STATUS_DOUBLE_CLAIMED = "double_claimed"
STATUS_LOST = "lost"
STATUS_UNKNOWN_MODEL = "unknown_model"
STATUS_OUT_OF_SCOPE = "out_of_scope"
STATUS_GAINED = "gained"
STATUS_INVALID = "invalid"

# Aliases in the vocabulary used by inventory reports.
OWNED = STATUS_OWNED
DOUBLE_CLAIMED = STATUS_DOUBLE_CLAIMED
LOST = STATUS_LOST
UNKNOWN_MODEL = STATUS_UNKNOWN_MODEL
OUT_OF_SCOPE = STATUS_OUT_OF_SCOPE
GAINED = STATUS_GAINED

SEVERITY_BLOCKING = "blocking"
SEVERITY_REVIEW = "review"
SEVERITY_INFO = "info"

ATTRIBUTES = tuple(CPEComponent.CPE_COMP_KEYS_EXTENDED)
# Attributes that identify the kind of device/product.  A vendor can be
# unknown without making the model unknown when both new entries name the
# same vendor; the discriminating-attribute check below covers that case.
CORE_IDENTITY_ATTRIBUTES = ("part", "product")
ANY = CPEComponent2_3_WFN.VALUE_ANY
NA = CPEComponent2_3_WFN.VALUE_NA


class AuditError(ValueError):
    """Raised when the audit input cannot be interpreted."""


class AuditResult(dict):
    """Dictionary-shaped audit result with a few convenience accessors."""

    @property
    def ok(self):
        return bool(self.get("ok"))

    @property
    def blocked(self):
        return bool(self.get("blocked"))

    @property
    def counts(self):
        return self.get("counts", {})

    @property
    def assets(self):
        return self.get("assets", [])

    @property
    def findings(self):
        return self.get("findings", [])

    @property
    def exit_code(self):
        return 0 if self.ok else 2

    def as_dict(self):
        return dict(self)

    to_dict = as_dict

    def to_json(self, pretty=False, sort_keys=True):
        if pretty:
            return json.dumps(self, indent=2, sort_keys=sort_keys,
                              ensure_ascii=False)
        return json.dumps(self, sort_keys=sort_keys, separators=(",", ":"),
                          ensure_ascii=False)

    def count_rows(self):
        """Return a stable old/new count table suitable for a report."""
        counts = self.get("counts", {})
        rows = [{"view": "old", "count": counts.get("old", 0)}]
        for name, model_counts in counts.get("by_model", {}).items():
            rows.append({"view": "new.{0}.matched".format(name),
                         "count": model_counts.get("matched", 0)})
            rows.append({"view": "new.{0}.owned".format(name),
                         "count": model_counts.get("owned", 0)})
        for view in ("new_unique", "new_naive", "new_owned", "double_claimed",
                     "lost", "unknown_model", "out_of_scope", "gained"):
            rows.append({"view": view, "count": counts.get(view, 0)})
        return rows

    def count_table(self):
        """Return the count comparison as a Markdown table."""
        lines = ["| view | count |", "| --- | ---: |"]
        for row in self.count_rows():
            lines.append("| {0} | {1} |".format(row["view"], row["count"]))
        return "\n".join(lines)


def _is_any(value):
    return value == ANY


def _is_na(value):
    return value == NA


def _unquote(value):
    if (isinstance(value, string_types) and len(value) >= 2 and
            value.startswith('"') and value.endswith('"')):
        return value[1:-1]
    return value


def _escape_wfn(value):
    """Escape a concrete fact value for use in a WFN string."""
    value = "{0}".format(value)
    value = value.replace("\\", "\\\\")
    value = value.replace('"', '\\"')
    value = value.replace("*", "\\*")
    value = value.replace("?", "\\?")
    return value


def _coerce_wfn(value):
    """Return a CPE2_3_WFN for a WFN, URI, FS, v1.1 or v2.2 input."""
    if isinstance(value, CPE2_3_WFN):
        return CPE2_3_WFN(value.as_wfn())
    if isinstance(value, CPE):
        return CPE2_3_WFN(value.as_wfn())
    if not isinstance(value, string_types):
        raise AuditError("CPE value must be a string or CPE object, got {0!r}".format(
            type(value).__name__))

    text = value.strip()
    if not text:
        raise AuditError("empty CPE value")

    try:
        if text.lower().startswith("wfn:"):
            parsed = CPE2_3_WFN(text)
        elif text.lower().startswith("cpe:2.3:"):
            parsed = CPE(text)
        else:
            parsed = CPE(text)
        return CPE2_3_WFN(parsed.as_wfn())
    except Exception as exc:
        raise AuditError("cannot parse CPE {0!r}: {1}".format(value, exc))


def _attributes_of(wfn):
    """Return raw WFN attribute values (logical values remain ANY/NA)."""
    values = OrderedDict()
    for attribute in ATTRIBUTES:
        try:
            values[attribute] = wfn.get_attribute_values(attribute)[0]
        except Exception:
            values[attribute] = ANY
    return values


def _display_attributes(raw):
    display = OrderedDict()
    for key, value in raw.items():
        if _is_any(value) or _is_na(value):
            display[key] = value
        else:
            display[key] = _unescape_literal(_unquote(value))
    return display


def _model_string(wfn):
    return wfn.as_wfn()


def _string_value(raw):
    if isinstance(raw, string_types) and len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    return raw


def _pattern_tokens(value):
    """Return (regex, has_wildcard, literal_prefix, literal_suffix)."""
    pieces = []
    prefix = []
    suffix = []
    has_wildcard = False
    seeking_prefix = True
    i = 0
    while i < len(value):
        char = value[i]
        if char == "\\" and i + 1 < len(value):
            literal = value[i + 1]
            pieces.append(re.escape(literal))
            if seeking_prefix:
                prefix.append(literal)
            suffix.append(literal)
            i += 2
            continue
        if char == "*":
            pieces.append(".*")
            has_wildcard = True
            seeking_prefix = False
            suffix = []
        elif char == "?":
            pieces.append(".")
            has_wildcard = True
            seeking_prefix = False
            suffix = []
        else:
            pieces.append(re.escape(char))
            if seeking_prefix:
                prefix.append(char)
            suffix.append(char)
        i += 1
    return "".join(pieces), has_wildcard, "".join(prefix), "".join(suffix)


def _unescape_literal(value):
    pieces = []
    i = 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value):
            pieces.append(value[i + 1])
            i += 2
        else:
            pieces.append(value[i])
            i += 1
    return "".join(pieces)


def _fullmatch(pattern, value):
    try:
        return re.fullmatch(pattern, value)
    except AttributeError:  # pragma: no cover - Python 2.7
        return re.match("(?:{0})\\Z".format(pattern), value)


def _intersects_strings(source, target):
    """Set-intersection test for two WFN attribute values.

    ``cpe_disjoint`` follows the name-matching rule that wildcards in the
    *target* make the result undefined.  For an inventory we can do better
    with two concrete/wildcard languages, so this helper evaluates the
    wildcard intersection directly and falls back to a conservative literal
    prefix/suffix check when both sides contain wildcards.
    """
    if source == ANY or target == ANY:
        return True
    if source == NA or target == NA:
        return source == target

    source = _string_value(source)
    target = _string_value(target)
    if not isinstance(source, string_types) or not isinstance(target, string_types):
        return source == target
    source = source.lower()
    target = target.lower()

    source_re, source_wild, source_prefix, source_suffix = _pattern_tokens(source)
    target_re, target_wild, target_prefix, target_suffix = _pattern_tokens(target)
    source_literal = _unescape_literal(source)
    target_literal = _unescape_literal(target)

    if source_wild and not target_wild:
        return _fullmatch(source_re, target_literal) is not None
    if target_wild and not source_wild:
        return _fullmatch(target_re, source_literal) is not None
    if not source_wild and not target_wild:
        return source_literal == target_literal

    # Both are patterns.  A literal prefix or suffix that disagrees proves
    # the languages are disjoint; otherwise treat them as potentially
    # overlapping rather than silently losing an asset.
    if source_prefix and target_prefix:
        if not (source_prefix.startswith(target_prefix) or target_prefix.startswith(source_prefix)):
            return False
    if source_suffix and target_suffix:
        if not (source_suffix.endswith(target_suffix) or target_suffix.endswith(source_suffix)):
            return False
    return True


def _compatible_raw(first, second):
    for attribute in ATTRIBUTES:
        if not _intersects_strings(first[attribute], second[attribute]):
            return False
    return True


def _compatible_wfns(first, second):
    return _compatible_raw(_attributes_of(first), _attributes_of(second))


def _looks_like_facts(value):
    return (isinstance(value, dict) and
            ("old" in value or "old_entry" in value) and
            ("new" in value or "models" in value or "new_models" in value))


def _first(mapping, names, default=None):
    for name in names:
        if name in mapping and mapping[name] is not None:
            return mapping[name]
    return default


def _part_value(value):
    if value is None:
        return None
    value = "{0}".format(value).strip().lower()
    aliases = {
        "h": "h", "hw": "h", "hardware": "h", "device": "h",
        "o": "o", "os": "o", "operating_system": "o", "operating-system": "o",
        "a": "a", "app": "a", "application": "a", "software": "a", "sw": "a",
        "u": "u", "undef": "u", "undefined": "u",
    }
    return aliases.get(value, value)


def _wfn_from_attributes(facts):
    """Build a WFN from a plain attribute dictionary (no CPE parser needed)."""
    order = {
        "part": "part",
        "device_type": "part",
        "type": "part",
        "vendor": "vendor",
        "vendor_name": "vendor",
        "product": "product",
        "product_name": "product",
        "version": "version",
        "model": "version",
        "model_name": "version",
        "model_number": "version",
        "update": "update",
        "edition": "edition",
        "language": "language",
        "sw_edition": "sw_edition",
        "target_sw": "target_sw",
        "target_hw": "target_hw",
        "other": "other",
    }

    pieces = []
    seen = set()
    for source, target in order.items():
        if target in seen or source not in facts or facts[source] is None:
            continue
        value = facts[source]
        seen.add(target)
        if target == "part":
            value = _part_value(value)

        if isinstance(value, string_types):
            logical = value.strip().upper()
            if logical in (ANY, NA):
                pieces.append('{0}={1}'.format(target, logical))
                continue
            if logical == "*":
                pieces.append('{0}=ANY'.format(target))
                continue

        pieces.append('{0}="{1}"'.format(target, _escape_wfn(value)))

    if not pieces:
        pieces.append("part=ANY")
    return _coerce_wfn("wfn:[{0}]".format(", ".join(pieces)))


def _normalise_model_entry(name, value):
    if isinstance(value, dict):
        cpe_value = _first(value, ("cpe", "wfn", "cpe_name", "value"))
        label = _first(value, ("label", "id", "name", "model"), name)
        if cpe_value is None:
            attribute_keys = set(ATTRIBUTES) | {"model", "model_number", "model_name"}
            if any(key in value and value[key] is not None for key in attribute_keys):
                label = _first(value, ("label", "id", "name"), name)
                return "{0}".format(label), _wfn_from_attributes(value)
            if isinstance(value.get("name"), string_types) and (
                    value["name"].lower().startswith(("cpe:", "wfn:"))):
                cpe_value = value["name"]
            elif label != name:
                cpe_value = label
        if cpe_value is None:
            raise AuditError("model {0!r} has no CPE value".format(name))
        name = label
    else:
        cpe_value = value
    return "{0}".format(name), _coerce_wfn(cpe_value)


def _normalise_models(new):
    """Normalise a model mapping/sequence into an ordered list of pairs."""
    if new is None:
        raise AuditError("new model entry/entries are required")

    pairs = []
    if isinstance(new, dict):
        # A facts dictionary is accepted in this position as a convenience.
        if "new" in new and len(new) <= 4:
            new = new["new"]
        else:
            for name, value in new.items():
                pairs.append(_normalise_model_entry(name, value))
    elif isinstance(new, (list, tuple)):
        for index, item in enumerate(new):
            default_name = chr(ord("A") + index) if index < 26 else "M{0}".format(index + 1)
            if isinstance(item, dict):
                cpe_value = _first(item, ("cpe", "wfn", "cpe_name", "value"))
                name = _first(item, ("label", "id", "model", "name"), default_name)
                if cpe_value is None:
                    cpe_value = item
                pairs.append(_normalise_model_entry(name, cpe_value))
            else:
                pairs.append(_normalise_model_entry(default_name, item))
    else:
        pairs.append(_normalise_model_entry("A", new))

    if not pairs:
        raise AuditError("at least one new model is required")

    names = [name for name, _ in pairs]
    duplicates = sorted(set(name for name in names if names.count(name) > 1))
    if duplicates:
        raise AuditError("duplicate model label(s): {0}".format(", ".join(duplicates)))
    return pairs


def _normalise_assets(assets):
    if assets is None:
        return []
    if isinstance(assets, dict):
        if "assets" in assets or "devices" in assets or "inventory" in assets:
            assets = _first(assets, ("assets", "devices", "inventory"))
        elif "cpe" in assets or "id" in assets or "asset_id" in assets:
            assets = [assets]
        else:
            assets = [{"id": key, "cpe": value} for key, value in assets.items()]
    if not isinstance(assets, (list, tuple)):
        raise AuditError("assets must be a sequence or a mapping")

    normalised = []
    for index, item in enumerate(assets):
        synthesized_id = "asset-{0:04d}".format(index + 1)
        if isinstance(item, string_types) or isinstance(item, CPE):
            record = {"id": synthesized_id, "cpe": item, "metadata": {}}
        elif isinstance(item, dict):
            record = dict(item.get("facts", {})) if isinstance(item.get("facts"), dict) else {}
            record.update(item)
            record["id"] = _first(record, ("id", "asset_id", "device_id", "name"), synthesized_id)
            record["cpe"] = _first(record, ("cpe", "cpe_name", "cpe23", "wfn", "platform"))
            if record["cpe"] is None:
                # Allow a fact-domain record that describes the CPE components
                # directly instead of carrying a CPE string.
                attribute_keys = set(ATTRIBUTES) | {"model", "model_number"}
                if any(key in record and record[key] is not None for key in attribute_keys):
                    record["cpe"] = _wfn_from_attributes(record)
            record.setdefault("metadata", {})
        else:
            raise AuditError("asset #{0} must be a CPE or a mapping".format(index + 1))

        if record.get("cpe") is None:
            record["cpe"] = _wfn_from_attributes(record)
        record["id"] = "{0}".format(record["id"])
        normalised.append(record)
    return normalised


def _normalise_expected(expected, assets):
    result = OrderedDict()
    if expected:
        if isinstance(expected, dict):
            for asset_id, owner in expected.items():
                result["{0}".format(asset_id)] = _as_owner_list(owner)
        elif isinstance(expected, (list, tuple)):
            for item in expected:
                if not isinstance(item, dict):
                    raise AuditError("expected entries must be mappings")
                asset_id = _first(item, ("id", "asset_id", "device_id"))
                owner = _first(item, ("owner", "model", "expected", "expected_owner"))
                if asset_id is None:
                    raise AuditError("expected entry has no asset id")
                result["{0}".format(asset_id)] = _as_owner_list(owner)
        else:
            raise AuditError("expected must be a mapping or a sequence")

    for asset in assets:
        owner = _first(asset, ("expected_owner", "expected_model", "assign_to",
                               "assigned_to", "owner"))
        if owner is not None and asset["id"] not in result:
            result[asset["id"]] = _as_owner_list(owner)

        previous = _first(asset, ("old_owner", "previous_owner", "prior_owner"))
        if previous is not None:
            asset["_old_owner"] = _as_owner_list(previous)
    return result


def _as_owner_list(owner):
    if owner is None:
        return []
    if isinstance(owner, string_types):
        return [owner]
    if isinstance(owner, (list, tuple, set)):
        return ["{0}".format(item) for item in owner]
    return ["{0}".format(owner)]


def _normalise_arguments(args, kwargs):
    """Accept the common call shapes without forcing one brittle signature."""
    options = dict(kwargs)
    facts = None

    if (len(args) == 1 and isinstance(args[0], string_types) and
            (args[0].lstrip().startswith("{") or
             (args[0].lower().endswith(".json") and os.path.exists(args[0])))):
        candidate = args[0]
        if candidate.lower().endswith(".json") and os.path.exists(candidate):
            with io.open(candidate, "r", encoding="utf-8") as handle:
                facts = json.load(handle)
        else:
            facts = json.loads(candidate)
        args = ()

    if len(args) == 1 and _looks_like_facts(args[0]):
        facts = args[0]
        args = ()
    elif len(args) == 1 and isinstance(args[0], dict) and "assets" in args[0]:
        facts = args[0]
        args = ()

    if facts is not None:
        old = _first(facts, ("old", "old_entry", "old_product", "legacy", "source", "from"))
        new = _first(facts, ("new", "new_models", "new_entries", "models", "split", "targets"))
        assets = _first(facts, ("assets", "devices", "inventory", "items", "equipment"), [])
        expected = _first(facts, ("expected", "expected_owners", "truth", "assignments"))
        # Preserve unknown facts keys as options only when they are known
        # switches; this avoids mistaking an asset fact for an option.
        for key in ("strict_unknown", "include_facts", "sort_assets"):
            if key in facts:
                options[key] = facts[key]
    else:
        old = options.pop("old", options.pop("old_entry", options.pop("old_product", None)))
        new = options.pop("new", options.pop("new_models", options.pop("new_entries", options.pop("models", None))))
        assets = options.pop("assets", options.pop("devices", options.pop("inventory", options.pop("equipment", None))))
        expected = options.pop("expected", options.pop("expected_owners", None))

        if args:
            old = args[0]
        if len(args) == 2:
            new = args[1]
        elif len(args) == 3:
            # Either (old, [A, B], assets) or (old, A, B) -- the third value is
            # disambiguated by whether it looks like a list of assets.
            second = args[1]
            third = args[2]
            if isinstance(second, (list, tuple)) and len(second) == 2 and not isinstance(third, (list, tuple, dict)):
                new = second
                if assets is None:
                    assets = [third]
            elif isinstance(third, (list, tuple, dict)):
                new = [second, third] if not isinstance(second, (list, tuple, dict)) else second
                if assets is None:
                    assets = third if isinstance(third, (list, tuple)) else [third]
            elif (isinstance(second, string_types) and isinstance(third, string_types) and
                  second.lower().startswith(("cpe:", "wfn:")) and
                  third.lower().startswith(("cpe:", "wfn:"))):
                new = [second, third]
            else:
                new = second
                if assets is None:
                    assets = [third]
        elif len(args) >= 4:
            old, first_model, second_model = args[0], args[1], args[2]
            new = [first_model, second_model]
            if assets is None:
                assets = args[3]

    # Common keyword aliases for a two-model split.
    if new is None:
        new_a = options.pop("new_a", options.pop("model_a", options.pop("a", None)))
        new_b = options.pop("new_b", options.pop("model_b", options.pop("b", None)))
        if new_a is not None and new_b is not None:
            new = {"A": new_a, "B": new_b}

    if old is None:
        raise AuditError("old entry is required")
    if new is None:
        raise AuditError("two new models are required (new=...)")

    allowed_options = {
        "strict_unknown": options.get("strict_unknown", True),
        "include_facts": options.get("include_facts", True),
        "sort_assets": options.get("sort_assets", True),
    }
    options = allowed_options
    return old, new, assets, expected, options


def _attribute_comparison(source, target):
    return CPESet2_3._compare(source, target)


def _discriminating_attributes(model_pairs):
    attributes = []
    for index, (name, wfn) in enumerate(model_pairs):
        raw = _attributes_of(wfn)
        for other_name, other_wfn in model_pairs[index + 1:]:
            other = _attributes_of(other_wfn)
            for attribute in ATTRIBUTES:
                if attribute not in attributes:
                    if _attribute_comparison(raw[attribute], other[attribute]) != CPESet2_3.LOGICAL_VALUE_EQUAL:
                        attributes.append(attribute)
    return attributes


def _relation(source, target):
    if not _compatible_wfns(source, target):
        return "disjoint"
    if CPESet2_3.cpe_equal(source, target):
        return "equal"
    if CPESet2_3.cpe_subset(source, target):
        return "subset"
    if CPESet2_3.cpe_superset(source, target):
        return "superset"
    return "overlap"


def _digest(value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class MigrationAudit(object):
    """Replayable audit of one old catalogue entry split into new models."""

    def __init__(self, old=None, new=None, assets=None, expected=None,
                 strict_unknown=True, include_facts=True, sort_assets=True,
                 **kwargs):
        if old is None or new is None:
            raise AuditError("old and new model entries are required")
        self.old_input = old
        if isinstance(old, dict):
            old_value = _first(old, ("cpe", "wfn", "cpe_name", "value"))
            self.old_wfn = _coerce_wfn(old_value) if old_value is not None else _wfn_from_attributes(old)
        else:
            self.old_wfn = _coerce_wfn(old)
        self.models = _normalise_models(new)
        self.assets = _normalise_assets(assets)
        self.expected = _normalise_expected(expected, self.assets)
        self._model_lookup = {name.lower(): name for name, _ in self.models}
        for asset_id, owners in list(self.expected.items()):
            self.expected[asset_id] = [self._canonical_owner(owner) for owner in owners]
        for asset in self.assets:
            if asset.get("_old_owner"):
                asset["_old_owner"] = [self._canonical_owner(owner)
                                       for owner in asset["_old_owner"]]
        self.strict_unknown = bool(strict_unknown)
        self.include_facts = bool(include_facts)
        self.sort_assets = bool(sort_assets)
        self.options = dict(kwargs)
        self._result = None

    def _canonical_owner(self, owner):
        return self._model_lookup.get("{0}".format(owner).lower(), "{0}".format(owner))

    @classmethod
    def from_args(cls, *args, **kwargs):
        old, new, assets, expected, options = _normalise_arguments(args, kwargs)
        return cls(old=old, new=new, assets=assets, expected=expected, **options)

    def run(self):
        if self._result is None:
            self._result = self._build_result()
        return self._result

    audit = run

    def to_dict(self):
        return dict(self.run())

    as_dict = to_dict

    def to_json(self, pretty=False, sort_keys=True):
        return self.run().to_json(pretty=pretty, sort_keys=sort_keys)

    # ------------------------------------------------------------------
    # Result construction
    # ------------------------------------------------------------------

    def _build_result(self):
        old_raw = _attributes_of(self.old_wfn)
        discriminators = _discriminating_attributes(self.models)
        model_info = []
        model_raws = []
        for name, wfn in self.models:
            raw = _attributes_of(wfn)
            model_raws.append((name, raw))
            model_info.append({
                "name": name,
                "cpe": _model_string(wfn),
                "attributes": _display_attributes(raw),
            })

        model_relations = self._model_relations()
        findings = []
        asset_results = []
        seen_ids = {}

        for asset in self.assets:
            result = self._classify_asset(asset, old_raw, discriminators, model_raws)
            asset_results.append(result)
            seen_ids[result["id"]] = seen_ids.get(result["id"], 0) + 1

        duplicate_ids = sorted(asset_id for asset_id, count in seen_ids.items() if count > 1)
        if duplicate_ids:
            findings.append(_finding(
                "duplicate_asset_id", SEVERITY_BLOCKING,
                "duplicate asset id(s): {0}".format(", ".join(duplicate_ids)),
                assets=duplicate_ids))

        invalid = [asset["id"] for asset in asset_results if asset["status"] == STATUS_INVALID]
        if invalid:
            findings.append(_finding(
                "invalid_asset", SEVERITY_BLOCKING,
                "CPE value could not be parsed for {0} asset(s)".format(len(invalid)),
                assets=invalid))

        if not asset_results:
            findings.append(_finding(
                "empty_inventory", SEVERITY_REVIEW,
                "asset inventory is empty; only model relations were audited"))

        if self.sort_assets:
            asset_results.sort(key=lambda item: (item["id"], item["cpe"]))

        counts = self._counts(asset_results)
        reconciliation = self._reconciliation(asset_results, counts)

        double_assets = [item["id"] for item in asset_results if item["double_claimed"]]
        if double_assets:
            findings.append(_finding(
                "double_claimed", SEVERITY_BLOCKING,
                "{0} asset(s) are accepted by both new entries".format(len(double_assets)),
                assets=double_assets))

        lost_assets = [item["id"] for item in asset_results if item["lost"]]
        if lost_assets:
            findings.append(_finding(
                "lost_ownership", SEVERITY_BLOCKING,
                "{0} applicable asset(s) are accepted by neither new entry".format(len(lost_assets)),
                assets=lost_assets))

        gained_assets = [item["id"] for item in asset_results if item["gained"]]
        if gained_assets:
            findings.append(_finding(
                "out_of_scope_gain", SEVERITY_BLOCKING,
                "{0} asset(s) outside the old entry are accepted by a new entry".format(len(gained_assets)),
                assets=gained_assets))

        unknown_assets = [item["id"] for item in asset_results if item["unknown_model"]]
        if unknown_assets:
            severity = SEVERITY_BLOCKING if self.strict_unknown else SEVERITY_REVIEW
            findings.append(_finding(
                "unknown_model", severity,
                "{0} asset(s) have an unknown/indeterminate model and cannot be assigned uniquely".format(len(unknown_assets)),
                assets=unknown_assets))

        if reconciliation["count_preserving_substitution"]:
            findings.append(_finding(
                "count_preserving_substitution", SEVERITY_BLOCKING,
                "old and new totals are equal but the asset sets differ",
                assets=reconciliation["lost_ids"] + reconciliation["gained_ids"],
                details={"equal_count_views": reconciliation["equal_count_views"],
                         "lost": reconciliation["lost_ids"],
                         "gained": reconciliation["gained_ids"]}))

        if reconciliation["owner_swaps"]:
            findings.append(_finding(
                "ownership_swap", SEVERITY_BLOCKING,
                "{0} ownership cycle(s) found despite matching counts".format(
                    len(reconciliation["owner_swaps"])),
                details=reconciliation["owner_swaps"]))

        mismatches = [item for item in reconciliation["expected_mismatches"]]
        if mismatches:
            findings.append(_finding(
                "expected_owner_mismatch", SEVERITY_BLOCKING,
                "{0} asset(s) do not have their expected owner".format(len(mismatches)),
                assets=[item["id"] for item in mismatches],
                details=mismatches))

        for relation in model_relations["new_pairwise"]:
            if not relation["disjoint"]:
                findings.append(_finding(
                    "new_models_overlap", SEVERITY_BLOCKING,
                    "new entries {0} and {1} are not disjoint ({2})".format(
                        relation["left"], relation["right"], relation["relation"]),
                    details=relation))

        for relation in model_relations["new_vs_old"]:
            if relation["disjoint_from_old"]:
                findings.append(_finding(
                    "new_model_outside_old", SEVERITY_BLOCKING,
                    "new entry {0} is disjoint from the old entry".format(relation["name"]),
                    details=relation))
            elif relation["broader_than_old"]:
                findings.append(_finding(
                    "new_model_broader_than_old", SEVERITY_REVIEW,
                    "new entry {0} is broader than the old entry".format(relation["name"]),
                    details=relation))

        blockers = []
        for finding in findings:
            if finding["severity"] == SEVERITY_BLOCKING:
                blockers.append(finding["code"])

        facts = self._facts()
        ledger = self._ledger(asset_results)
        result = AuditResult({
            "schema": SCHEMA,
            "ok": not blockers,
            "blocked": bool(blockers),
            "verdict": "blocked" if blockers else "pass",
            "models": {
                "old": {
                    "cpe": _model_string(self.old_wfn),
                    "attributes": _display_attributes(old_raw),
                },
                "new": model_info,
                "discriminators": discriminators,
            },
            "model_relations": model_relations,
            "counts": counts,
            "reconciliation": reconciliation,
            "findings": findings,
            "blockers": sorted(set(blockers)),
            "assets": asset_results,
            "replay": {
                "command": "python -m cpe.audit --replay REPORT.json",
                "facts_sha256": _digest(facts),
                "ledger_sha256": _digest(ledger),
                "ledger": ledger,
            },
        })
        if self.include_facts:
            result["facts"] = facts
        return result

    def _model_relations(self):
        pairwise = []
        for index, (left_name, left) in enumerate(self.models):
            for right_name, right in self.models[index + 1:]:
                pairwise.append({
                    "left": left_name,
                    "right": right_name,
                    "relation": _relation(left, right),
                    "disjoint": not _compatible_wfns(left, right),
                    "equal": CPESet2_3.cpe_equal(left, right),
                    "left_subset_right": CPESet2_3.cpe_subset(left, right),
                    "left_superset_right": CPESet2_3.cpe_superset(left, right),
                })

        vs_old = []
        for name, wfn in self.models:
            row = {
                "name": name,
                "relation_to_old": _relation(wfn, self.old_wfn),
                "disjoint_from_old": not _compatible_wfns(wfn, self.old_wfn),
                "equal_to_old": CPESet2_3.cpe_equal(wfn, self.old_wfn),
                "subset_of_old": CPESet2_3.cpe_subset(wfn, self.old_wfn),
                "broader_than_old": CPESet2_3.cpe_superset(wfn, self.old_wfn),
            }
            vs_old.append(row)
        return {"new_pairwise": pairwise, "new_vs_old": vs_old}

    def _classify_asset(self, asset, old_raw, discriminators, model_raws):
        raw_cpe = asset.get("cpe")
        metadata = asset.get("metadata") or {}
        explicit_in_scope = _first(asset, ("in_scope", "purchased", "applicable",
                                          "in_procurement_scope"), metadata.get("in_scope"))
        explicit_model_known = _first(asset, ("model_known", "known_model"),
                                      metadata.get("model_known"))
        if explicit_model_known is None:
            model_unknown = _first(asset, ("model_unknown", "unknown_model"),
                                   metadata.get("model_unknown"))
            if model_unknown is not None:
                explicit_model_known = not bool(model_unknown)
        result = {
            "id": asset["id"],
            "cpe": "{0}".format(raw_cpe),
            "wfn": None,
            "attributes": {},
            "status": STATUS_INVALID,
            "owners": [],
            "new_matches": [],
            "old_match": False,
            "applicable": False,
            "in_scope": None,
            "model_known": None,
            "unknown_model": False,
            "unknown_attributes": [],
            "not_applicable_attributes": [],
            "double_claimed": False,
            "lost": False,
            "gained": False,
            "expected_owner": list(self.expected.get(asset["id"], [])),
            "previous_owner": list(asset.get("_old_owner", [])),
            "reasons": [],
        }

        try:
            wfn = _coerce_wfn(raw_cpe)
        except AuditError as exc:
            result["reasons"].append("{0}".format(exc))
            return result

        raw = _attributes_of(wfn)
        result["wfn"] = _model_string(wfn)
        result["attributes"] = _display_attributes(raw)

        old_compatible = _compatible_raw(raw, old_raw)
        new_matches = []
        for name, model_raw in model_raws:
            if _compatible_raw(raw, model_raw):
                new_matches.append(name)

        result["old_match"] = old_compatible
        result["new_matches"] = new_matches
        result["owners"] = list(new_matches)

        # A device that is provably outside the old procurement scope is not
        # an "applicable item".  Do this check before treating ANY as unknown:
        # an unknown model on a different product is still out of scope.
        if explicit_in_scope is False:
            old_compatible = False
            result["old_match"] = False

        unknown_attributes = []
        na_attributes = [attribute for attribute in ATTRIBUTES if _is_na(raw[attribute])]
        for attribute in CORE_IDENTITY_ATTRIBUTES:
            if _is_any(raw[attribute]) and attribute not in unknown_attributes:
                unknown_attributes.append(attribute)
        if _is_any(raw["version"]) and "version" in discriminators and "version" not in unknown_attributes:
            unknown_attributes.append("version")
        for attribute in discriminators:
            if (_is_any(raw[attribute]) or _is_na(raw[attribute])) and attribute not in unknown_attributes:
                unknown_attributes.append(attribute)

        if explicit_model_known is False:
            for attribute in ("part", "vendor", "product", "version"):
                if attribute not in unknown_attributes:
                    unknown_attributes.append(attribute)
        elif explicit_model_known is True and "version" in unknown_attributes and "version" not in discriminators:
            # A caller can explicitly vouch for the model even when version is
            # not present; keep the flag but do not make it indeterminate.
            unknown_attributes.remove("version")

        result["unknown_attributes"] = unknown_attributes
        result["not_applicable_attributes"] = na_attributes
        result["in_scope"] = old_compatible
        result["model_known"] = not unknown_attributes

        double_claimed = len(new_matches) >= 2
        result["double_claimed"] = double_claimed
        result["lost"] = bool(old_compatible and not new_matches)
        result["gained"] = bool((not old_compatible) and new_matches)
        result["applicable"] = bool(old_compatible)

        if not old_compatible and not new_matches:
            result["status"] = STATUS_OUT_OF_SCOPE
            result["reasons"].append("disjoint from the old entry")
        elif not old_compatible and new_matches:
            result["status"] = STATUS_GAINED
            result["reasons"].append("accepted by a new entry although outside the old entry")
        elif unknown_attributes:
            result["status"] = STATUS_UNKNOWN_MODEL
            result["reasons"].append(
                "indeterminate attribute(s): {0}".format(", ".join(unknown_attributes)))
        elif double_claimed:
            result["status"] = STATUS_DOUBLE_CLAIMED
            result["reasons"].append("accepted by both new entries")
        elif not new_matches:
            result["status"] = STATUS_LOST
            result["reasons"].append("accepted by neither new entry")
        else:
            result["status"] = STATUS_OWNED
            result["reasons"].append("uniquely accepted by {0}".format(new_matches[0]))

        # Scope can be proved from vendor/product even when the model is not
        # known.  Such a device is out of scope, not a model-unknown review
        # item; keep the attribute diagnostic but do not count it as unknown.
        result["unknown_model"] = bool(unknown_attributes) and result["status"] != STATUS_OUT_OF_SCOPE
        return result

    def _counts(self, assets):
        by_model = OrderedDict()
        for name, _ in self.models:
            by_model[name] = {
                "matched": sum(1 for asset in assets if name in asset["new_matches"]),
                "owned": sum(1 for asset in assets if asset["status"] == STATUS_OWNED and asset["new_matches"] == [name]),
            }

        new_naive = sum(len(asset["new_matches"]) for asset in assets)
        new_unique = sum(1 for asset in assets if asset["new_matches"])
        return {
            "assets": len(assets),
            "old": sum(1 for asset in assets if asset["old_match"]),
            # ``new`` is the total obtained by summing the two entry counts;
            # a double claim increases it.  The unique/owned views are
            # explicit to avoid hiding that overcount.
            "new": new_naive,
            "new_total": new_naive,
            "new_unique": new_unique,
            "new_naive": new_naive,
            "new_owned": sum(1 for asset in assets if asset["status"] == STATUS_OWNED),
            "owned": sum(1 for asset in assets if asset["status"] == STATUS_OWNED),
            "double_claimed": sum(1 for asset in assets if asset["double_claimed"]),
            "double": sum(1 for asset in assets if asset["double_claimed"]),
            "lost": sum(1 for asset in assets if asset["lost"]),
            "unowned": sum(1 for asset in assets if asset["old_match"] and len(asset["new_matches"]) != 1),
            "unique_ownership_lost": sum(1 for asset in assets if asset["old_match"] and asset["status"] != STATUS_OWNED),
            "gained": sum(1 for asset in assets if asset["gained"]),
            "unknown_model": sum(1 for asset in assets if asset["unknown_model"]),
            "unknown": sum(1 for asset in assets if asset["unknown_model"]),
            "out_of_scope": sum(1 for asset in assets if asset["status"] == STATUS_OUT_OF_SCOPE),
            "outside_scope": sum(1 for asset in assets if asset["status"] == STATUS_OUT_OF_SCOPE),
            "out_of_old_scope": sum(1 for asset in assets if asset["status"] in (STATUS_OUT_OF_SCOPE, STATUS_GAINED)),
            "invalid": sum(1 for asset in assets if asset["status"] == STATUS_INVALID),
            "by_model": by_model,
        }

    def _reconciliation(self, assets, counts):
        old_ids = sorted(asset["id"] for asset in assets if asset["old_match"])
        new_ids = sorted(asset["id"] for asset in assets if asset["new_matches"])
        lost_ids = sorted(set(old_ids) - set(new_ids))
        gained_ids = sorted(set(new_ids) - set(old_ids))
        counts_equal = counts["old"] == counts["new_naive"]
        unique_counts_equal = counts["old"] == counts["new_unique"]
        equal_count_views = []
        for view, value in (("new_unique", counts["new_unique"]),
                            ("new_naive", counts["new_naive"]),
                            ("new_owned", counts["new_owned"])):
            if counts["old"] == value:
                equal_count_views.append(view)
        count_views_equal = bool(equal_count_views)

        substitutions = []
        if count_views_equal and (lost_ids or gained_ids):
            for lost, gained in zip(lost_ids, gained_ids):
                substitutions.append({"lost": lost, "gained": gained})

        expected_mismatches = self._expected_mismatches(assets)
        owner_swaps = self._owner_swaps(assets)

        ledger = self._ledger(assets)
        facts = self._facts()
        return {
            "old_count": counts["old"],
            "new_count": counts["new_naive"],
            "new_unique_count": counts["new_unique"],
            "new_naive_count": counts["new_naive"],
            "new_owned_count": counts["new_owned"],
            "delta": counts["new_naive"] - counts["old"],
            "unique_delta": counts["new_unique"] - counts["old"],
            "counts_equal": counts_equal,
            "unique_counts_equal": unique_counts_equal,
            "equal_count_views": equal_count_views,
            "naive_counts_equal": counts["old"] == counts["new_naive"],
            "old_ids": old_ids,
            "new_ids": new_ids,
            "lost_ids": lost_ids,
            "gained_ids": gained_ids,
            "sets_equal": old_ids == new_ids,
            "count_preserving_substitution": bool(count_views_equal and old_ids != new_ids),
            "substitutions": substitutions,
            "expected_mismatches": expected_mismatches,
            "owner_swaps": owner_swaps,
            "facts_sha256": _digest(facts),
            "ledger_sha256": _digest(ledger),
            "replayable": True,
        }

    def _expected_mismatches(self, assets):
        mismatches = []
        for asset in assets:
            expected = self.expected.get(asset["id"])
            if not expected:
                expected = asset.get("previous_owner") or asset.get("_old_owner")
            if not expected:
                continue
            expected = sorted(set(expected))
            actual = sorted(set(asset["new_matches"]))
            if expected != actual or (len(expected) == 1 and asset["status"] == STATUS_UNKNOWN_MODEL):
                mismatches.append({
                    "id": asset["id"],
                    "expected": expected,
                    "actual": actual,
                    "status": asset["status"],
                })
        return mismatches

    def _owner_swaps(self, assets):
        """Find 2-cycles (and longer cycles) where owners exchange assets."""
        pairs = []
        for asset in assets:
            expected = self.expected.get(asset["id"])
            if expected is None or len(expected) != 1:
                expected = asset.get("previous_owner") or asset.get("_old_owner")
            if expected is None or len(expected) != 1:
                continue
            actual = asset["new_matches"]
            if len(actual) != 1:
                continue
            if expected[0] != actual[0]:
                pairs.append((asset["id"], expected[0], actual[0]))

        cycles = []
        by_expected = {}
        for asset_id, expected, actual in pairs:
            by_expected.setdefault(expected, []).append((asset_id, actual))

        for start_id, start_expected, start_actual in pairs:
            chain = [{"id": start_id, "expected": start_expected, "actual": start_actual}]
            current_expected = start_actual
            seen = set([start_id])
            while True:
                candidates = [item for item in by_expected.get(current_expected, []) if item[0] not in seen]
                if not candidates:
                    break
                next_id, next_actual = candidates[0]
                chain.append({"id": next_id, "expected": current_expected, "actual": next_actual})
                seen.add(next_id)
                current_expected = next_actual
                if next_actual == start_expected:
                    if len(chain) >= 2:
                        cycles.append(chain)
                    break
        # De-duplicate cycles by their sorted id tuple.
        unique = OrderedDict()
        for cycle in cycles:
            key = tuple(sorted(item["id"] for item in cycle))
            if key not in unique:
                unique[key] = cycle
        return list(unique.values())

    def _ledger(self, assets):
        return [
            {
                "id": asset["id"],
                "old_match": bool(asset["old_match"]),
                "new_matches": sorted(asset["new_matches"]),
                "status": asset["status"],
            }
            for asset in sorted(assets, key=lambda item: item["id"])
        ]

    def _facts(self):
        return {
            "old": _model_string(self.old_wfn),
            "new": OrderedDict((name, _model_string(wfn)) for name, wfn in self.models),
            "assets": [
                {
                    "id": asset["id"],
                    "cpe": "{0}".format(asset["cpe"]),
                    "in_scope": asset.get("in_scope"),
                    "model_known": asset.get("model_known"),
                    "old_owner": asset.get("old_owner", asset.get("previous_owner", asset.get("_old_owner"))),
                }
                for asset in sorted(self.assets, key=lambda item: item["id"])
            ],
            "expected": OrderedDict(
                (key, list(value)) for key, value in sorted(self.expected.items())
            ),
            "strict_unknown": self.strict_unknown,
        }


def _finding(code, severity, message, assets=None, details=None):
    finding = {
        "code": code,
        "severity": severity,
        "message": message,
    }
    if assets is not None:
        finding["assets"] = list(assets)
    if details is not None:
        finding["details"] = details
    return finding


def audit_migration(*args, **kwargs):
    """Audit one old CPE entry split into two new CPE model entries.

    Accepted call shapes include::

        audit_migration(old, {"A": cpe_a, "B": cpe_b}, assets)
        audit_migration(old, [cpe_a, cpe_b], assets)
        audit_migration(old, cpe_a, cpe_b, assets)
        audit_migration({"old": old, "new": [...], "assets": [...]})
        audit_migration(old=old, new_a=cpe_a, new_b=cpe_b, assets=assets)

    Assets may be CPE strings/objects or mappings with an ``id`` and ``cpe``.
    A mapping without ``cpe`` may provide ``part``, ``vendor``, ``product``,
    ``version``/``model`` facts directly.  ``expected_owner`` (or an
    ``expected`` mapping) enables explicit ownership-swap detection.
    """
    return MigrationAudit.from_args(*args, **kwargs).run()


def replay_audit(report):
    """Re-run an audit from the ``facts`` block embedded in a report."""
    if isinstance(report, string_types):
        with io.open(report, "r", encoding="utf-8") as handle:
            report = json.load(handle)
    if not isinstance(report, dict) or "facts" not in report:
        raise AuditError("report has no replayable 'facts' block")
    replayed = audit_migration(report["facts"])
    expected = report.get("replay", {})
    replayed["replay_check"] = {
        "facts_sha256_match": replayed["replay"]["facts_sha256"] == expected.get("facts_sha256"),
        "ledger_sha256_match": replayed["replay"]["ledger_sha256"] == expected.get("ledger_sha256"),
        "counts_match": replayed["counts"] == report.get("counts"),
    }
    replayed["replay_check"]["identical"] = all(replayed["replay_check"].values())
    return replayed


# Friendly aliases used by different call sites.
audit = audit_migration
migration_audit = audit_migration
audit_cpe_migration = audit_migration
reconcile = audit_migration
reconcile_migration = audit_migration
MigrationAuditor = MigrationAudit
Audit = MigrationAudit
MigrationReport = AuditResult

__all__ = [
    "SCHEMA",
    "AuditError",
    "AuditResult",
    "MigrationAudit",
    "MigrationAuditor",
    "Audit",
    "MigrationReport",
    "audit",
    "audit_cpe_migration",
    "audit_migration",
    "migration_audit",
    "reconcile",
    "reconcile_migration",
    "replay_audit",
    "STATUS_OWNED",
    "STATUS_DOUBLE_CLAIMED",
    "STATUS_LOST",
    "STATUS_UNKNOWN_MODEL",
    "STATUS_OUT_OF_SCOPE",
    "STATUS_GAINED",
    "STATUS_INVALID",
    "OWNED",
    "DOUBLE_CLAIMED",
    "LOST",
    "UNKNOWN_MODEL",
    "OUT_OF_SCOPE",
    "GAINED",
]


def main(argv=None):
    """Command line entry point: ``python -m cpe.audit FACTS.json``."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="cpe.audit",
        description="Audit a CPE catalogue split and emit a replayable report.",
    )
    parser.add_argument("facts", nargs="?", help="JSON facts file, or - for stdin")
    parser.add_argument("--old", dest="old", help="old CPE entry")
    parser.add_argument("--new-a", dest="new_a", help="first new model CPE")
    parser.add_argument("--new-b", dest="new_b", help="second new model CPE")
    parser.add_argument("--assets", dest="assets", help="JSON file containing the asset list")
    parser.add_argument("--expected", dest="expected", help="JSON file with expected owners")
    parser.add_argument("--replay", dest="replay", help="replay an existing report")
    parser.add_argument("--pretty", action="store_true", help="pretty-print JSON")
    parser.add_argument("--table", action="store_true",
                        help="print the old/new count comparison as a Markdown table")
    parser.add_argument("--output", "-o", help="write report to a file")
    parser.add_argument("--allow-unknown", action="store_true",
                        help="treat unknown models as review items, not blockers")
    parser.add_argument("--no-facts", action="store_true",
                        help="omit the embedded facts block (disables self-replay)")
    args = parser.parse_args(argv)

    def load(path):
        if path == "-":
            return json.load(sys.stdin)
        with io.open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)

    try:
        if args.replay:
            result = replay_audit(load(args.replay))
        else:
            facts = load(args.facts) if args.facts else None
            if facts is not None and not isinstance(facts, dict):
                raise AuditError("facts JSON must be an object")
            if facts is None:
                facts = {}
            if args.old:
                facts["old"] = args.old
            if args.new_a is not None and args.new_b is not None:
                facts["new"] = {"A": args.new_a, "B": args.new_b}
            if args.assets:
                facts["assets"] = load(args.assets)
            if args.expected:
                facts["expected"] = load(args.expected)
            if args.allow_unknown:
                facts["strict_unknown"] = False
            else:
                facts.setdefault("strict_unknown", True)
            if args.no_facts:
                facts["include_facts"] = False
            else:
                facts.setdefault("include_facts", True)
            result = audit_migration(facts)
    except Exception as exc:
        error = {"ok": False, "blocked": True, "error": "{0}: {1}".format(
            type(exc).__name__, exc)}
        sys.stdout.write(json.dumps(error, sort_keys=True, ensure_ascii=False) + "\n")
        return 1

    if args.table:
        payload = result.count_table()
    else:
        payload = result.to_json(pretty=args.pretty)
    if args.output:
        with io.open(args.output, "w", encoding="utf-8") as handle:
            handle.write(payload + "\n")
    else:
        sys.stdout.write(payload + "\n")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
