# -*- coding: utf-8 -*-

"""Offline generation and verification of public verification views.

The signedjson package signs a canonical JSON payload together with a
signatures map and an optional unsigned block that is not covered by any
signature.  When internal signed materials have to be handed to external
customers, the raw object may contain internal archive signatures and
business descriptions that must not leave the organisation.

This module implements a public verification view: a marked, self-describing
envelope that is itself a normal signedjson object.  A PurposeList (a
purpose list) describes, for one disclosure purpose, which dotted paths are:

* reveal      -- released verbatim as original facts, covered by the
                 signature on the view;
* summarize   -- replaced by a cryptographic digest commitment (and an
                 optional prose summary) of the original value, so only the
                 summary remains;
* omit        -- removed entirely.

The original signatures map is filtered with the same purpose list: signers
such as the internal archive signer can be dropped from the view completely,
while retained original signature blocks are copied into
public_view.original_signatures as labelled attestations.  The view is then
signed offline by the publishing organisation's own key, so the public side
can independently verify the exact disclosed scope with the published
verify key.

A redacted projection is never presented as the original object:

* every view carries the signedjson.public-view format marker plus the
  purpose, the full policy and a digest commitment to the exact original
  protected payload;
* verify_public_view reports the precise verification scope per field and
  per signature instead of claiming that a redacted object is the original;
* when the original source object is supplied to the verifier (the internal
  audit side), the source binding, every summary digest and the retained
  original signatures are checked as well.
"""

from __future__ import annotations

import argparse
import copy
import dataclasses
import hashlib
import json
import sys
from dataclasses import dataclass, field
from typing import (
    Any,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from canonicaljson import encode_canonical_json

from signedjson.key import decode_verify_key_base64, read_signing_keys
from signedjson.sign import (
    SignatureVerifyException,
    sign_json,
    verify_signed_json,
)
from signedjson.types import SigningKey, VerifyKey

JsonDict = Dict[str, Any]

PUBLIC_VIEW_FORMAT = "signedjson.public-view"
PUBLIC_VIEW_VERSION = 1
DIGEST_ALGORITHM = "sha256"
SUMMARY_MARKER_TYPE = "signedjson.public-view/summary/v1"

MODE_REVEAL = "reveal"
MODE_SUMMARIZE = "summarize"
MODE_OMIT = "omit"
VALID_MODES = (MODE_REVEAL, MODE_SUMMARIZE, MODE_OMIT)

STATUS_VERIFIABLE_FACT = "verifiable_fact"
STATUS_SUMMARY_ONLY = "summary_only"
STATUS_WITHHELD = "withheld"
STATUS_INCONSISTENT = "inconsistent"

_OMITTED = object()


class PublicViewError(Exception):
    """A public view could not be built or processed."""


class PublicViewVerificationError(PublicViewError):
    """A public view failed verification."""


@dataclass(frozen=True)
class FieldRule:
    """One entry of a purpose list.

    Args:
        path: Dotted path into the signed (protected) payload, e.g.
            facts.entity_name.  A rule may address any JSON value, including
            an object or array, in which case the whole subtree is handled.
        mode: One of MODE_REVEAL, MODE_SUMMARIZE or MODE_OMIT.
        label: Optional human-readable label used in verification reports.
        summary: Optional prose summary released for a summarize rule.  The
            cryptographic digest is always generated from the original
            value regardless of this text.
    """

    path: str
    mode: str = MODE_REVEAL
    label: Optional[str] = None
    summary: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not self.path:
            raise PublicViewError("FieldRule.path must be a non-empty string")
        if self.mode not in VALID_MODES:
            raise PublicViewError(
                "Unknown field mode %r; expected one of %s"
                % (self.mode, ", ".join(VALID_MODES))
            )

    def to_dict(self) -> JsonDict:
        result: JsonDict = {"path": self.path, "mode": self.mode}
        if self.label is not None:
            result["label"] = self.label
        if self.summary is not None:
            result["summary"] = self.summary
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "FieldRule":
        return cls(
            path=str(data["path"]),
            mode=str(data.get("mode", MODE_REVEAL)),
            label=data.get("label"),
            summary=data.get("summary"),
        )


class PurposeList:
    """A named disclosure purpose and its list of field / signer rules.

    Use the purpose_list() helper for a concise constructor or
    PurposeList.from_dict to load a JSON policy file.
    """

    def __init__(
        self,
        name: str,
        rules: Optional[Sequence[FieldRule]] = None,
        *,
        description: str = "",
        default_mode: str = MODE_REVEAL,
        hide_signers: Sequence[str] = (),
        retain_signers: Optional[Sequence[str]] = None,
        include_unsigned: bool = True,
    ) -> None:
        if not isinstance(name, str) or not name:
            raise PublicViewError("PurposeList.name must be a non-empty string")
        if default_mode not in VALID_MODES:
            raise PublicViewError(
                "Unknown default mode %r; expected one of %s"
                % (default_mode, ", ".join(VALID_MODES))
            )
        self.name = name
        self.description = description
        self.rules: List[FieldRule] = list(rules or [])
        self.default_mode = default_mode
        self.hide_signers = tuple(hide_signers)
        self.retain_signers = None if retain_signers is None else tuple(retain_signers)
        self.include_unsigned = bool(include_unsigned)

    def to_dict(self) -> JsonDict:
        return {
            "name": self.name,
            "description": self.description,
            "default_mode": self.default_mode,
            "rules": [rule.to_dict() for rule in self.rules],
            "hide_signers": list(self.hide_signers),
            "retain_signers": (
                None if self.retain_signers is None else list(self.retain_signers)
            ),
            "include_unsigned": self.include_unsigned,
        }

    @classmethod
    def from_dict(cls, data: Union["PurposeList", Mapping[str, Any]]) -> "PurposeList":
        if isinstance(data, PurposeList):
            return data
        if not isinstance(data, Mapping):
            raise PublicViewError("PurposeList must be a mapping or PurposeList")

        rules_data = data.get("rules")
        if rules_data is None:
            rules: List[FieldRule] = []
            shorthand = (
                (MODE_REVEAL, "reveal"),
                (MODE_SUMMARIZE, "summarize"),
                (MODE_OMIT, "omit"),
            )
            for mode, key in shorthand:
                for item in data.get(key, []) or []:
                    if isinstance(item, str):
                        rules.append(FieldRule(path=item, mode=mode))
                    else:
                        rule_data = dict(item)
                        rule_data.setdefault("mode", mode)
                        rules.append(FieldRule.from_dict(rule_data))
        else:
            rules = [FieldRule.from_dict(rule) for rule in rules_data]

        retain = data.get("retain_signers")
        return cls(
            name=str(data["name"]),
            rules=rules,
            description=str(data.get("description", "")),
            default_mode=str(data.get("default_mode", MODE_REVEAL)),
            hide_signers=list(data.get("hide_signers", []) or []),
            retain_signers=(None if retain is None else list(retain)),
            include_unsigned=bool(data.get("include_unsigned", True)),
        )

    @classmethod
    def coerce(cls, purpose: Union["PurposeList", Mapping[str, Any]]) -> "PurposeList":
        return cls.from_dict(purpose)


def purpose_list(
    name: str,
    *,
    reveal: Sequence[str] = (),
    summarize: Sequence[Union[str, Mapping[str, Any]]] = (),
    omit: Sequence[str] = (),
    description: str = "",
    default_mode: str = MODE_REVEAL,
    hide_signers: Sequence[str] = (),
    retain_signers: Optional[Sequence[str]] = None,
    include_unsigned: bool = True,
) -> PurposeList:
    """Build a PurposeList from compact path lists.

    summarize entries may be plain dotted paths or mappings with
    path/label/summary keys.
    """
    rules: List[FieldRule] = [FieldRule(path=path, mode=MODE_REVEAL) for path in reveal]
    for item in summarize:
        if isinstance(item, str):
            rules.append(FieldRule(path=item, mode=MODE_SUMMARIZE))
        else:
            rule_data = dict(item)
            rule_data["mode"] = MODE_SUMMARIZE
            rules.append(FieldRule.from_dict(rule_data))
    rules.extend(FieldRule(path=path, mode=MODE_OMIT) for path in omit)
    return PurposeList(
        name,
        rules,
        description=description,
        default_mode=default_mode,
        hide_signers=hide_signers,
        retain_signers=retain_signers,
        include_unsigned=include_unsigned,
    )


def json_type_name(value: Any) -> str:
    """Return the JSON type name of a decoded JSON value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return type(value).__name__


def canonical_bytes(value: Any) -> bytes:
    """Encode a value with the canonical JSON encoding signedjson uses."""
    return encode_canonical_json(value)


def digest_value(value: Any, algorithm: str = DIGEST_ALGORITHM) -> str:
    """Return an alg:hex commitment to the canonical JSON value."""
    if algorithm != DIGEST_ALGORITHM:
        raise PublicViewError("Unsupported digest algorithm %r" % (algorithm,))
    digest = hashlib.sha256(encode_canonical_json(value)).hexdigest()
    return "%s:%s" % (algorithm, digest)


def source_protected_object(source: JsonDict) -> JsonDict:
    """Return the payload that the original signatures cover.

    This mirrors sign_json and verify_signed_json: the signatures and
    unsigned top-level keys are excluded from the signed message.
    """
    return {
        key: copy.deepcopy(value)
        for key, value in source.items()
        if key not in ("signatures", "unsigned")
    }


def source_digest(source: JsonDict) -> str:
    """Digest commitment to the exact protected payload of a source object."""
    return digest_value(source_protected_object(source))


def get_path(root: Any, path: str) -> Tuple[bool, Any]:
    """Resolve a dotted path; return the pair (found, value)."""
    current = root
    if path == "":
        return True, current
    for part in path.split("."):
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return False, None
    return True, current


def is_summary_marker(value: Any) -> bool:
    return (
        isinstance(value, Mapping)
        and value.get("type") == SUMMARY_MARKER_TYPE
        and isinstance(value.get("digest"), str)
    )


def summary_marker(disposition: Mapping[str, Any]) -> JsonDict:
    marker: JsonDict = {
        "type": SUMMARY_MARKER_TYPE,
        "path": disposition["path"],
        "digest_alg": disposition["digest_alg"],
        "digest": disposition["digest"],
    }
    if disposition.get("summary"):
        marker["summary"] = disposition["summary"]
    return marker


def apply_purpose(
    payload: JsonDict, purpose: Union[PurposeList, Mapping[str, Any]]
) -> Tuple[JsonDict, List[JsonDict]]:
    """Project a protected payload through a purpose list.

    Returns the pair (projection, dispositions) where projection is the
    redacted object (revealed values in place, summary markers at summarized
    paths, omitted paths removed) and dispositions describes every handled
    path with its effective mode and digest commitment.
    """
    policy = PurposeList.from_dict(purpose)
    rules_by_path: Dict[str, FieldRule] = {}
    for rule in policy.rules:
        rules_by_path.setdefault(rule.path, rule)

    dispositions: List[JsonDict] = []

    def record_reveal(path: str, rule: Optional[FieldRule], origin: str) -> JsonDict:
        record: JsonDict = {"path": path, "mode": MODE_REVEAL, "origin": origin}
        if rule is not None and rule.label:
            record["label"] = rule.label
        dispositions.append(record)
        return record

    def record_omit(path: str, rule: Optional[FieldRule], origin: str) -> JsonDict:
        record = {"path": path, "mode": MODE_OMIT, "origin": origin}
        if rule is not None and rule.label:
            record["label"] = rule.label
        dispositions.append(record)
        return record

    def record_summary(
        path: str, value: Any, rule: Optional[FieldRule], origin: str
    ) -> JsonDict:
        canonical = encode_canonical_json(value)
        record = {
            "path": path,
            "mode": MODE_SUMMARIZE,
            "origin": origin,
            "digest_alg": DIGEST_ALGORITHM,
            "digest": digest_value(value),
            "value_type": json_type_name(value),
            "value_size": len(canonical),
        }
        if rule is not None and rule.label:
            record["label"] = rule.label
        if rule is not None and rule.summary:
            record["summary"] = rule.summary
        dispositions.append(record)
        return record

    def transform(node: Any, path: str) -> Any:
        rule = rules_by_path.get(path)
        if rule is not None:
            if rule.mode == MODE_REVEAL:
                record_reveal(path, rule, "rule")
                return copy.deepcopy(node)
            if rule.mode == MODE_OMIT:
                record_omit(path, rule, "rule")
                return _OMITTED
            record = record_summary(path, node, rule, "rule")
            return summary_marker(record)

        if isinstance(node, Mapping):
            projected: JsonDict = {}
            for key, child in node.items():
                child_path = "%s.%s" % (path, key) if path else str(key)
                transformed = transform(child, child_path)
                if transformed is not _OMITTED:
                    projected[key] = transformed
            return projected

        if policy.default_mode == MODE_REVEAL:
            record_reveal(path, None, "default")
            return copy.deepcopy(node)
        if policy.default_mode == MODE_OMIT:
            record_omit(path, None, "default")
            return _OMITTED
        record = record_summary(path, node, None, "default")
        return summary_marker(record)

    projection = transform(copy.deepcopy(payload), "")
    if not isinstance(projection, Mapping):
        raise PublicViewError("Source payload must be a JSON object")
    return dict(projection), dispositions


def filter_original_signatures(
    signatures: Optional[Mapping[str, Mapping[str, str]]], purpose: PurposeList
) -> Tuple[JsonDict, List[str]]:
    """Split a source signatures map into retained and hidden signers.

    Returns the pair (retained, hidden_signer_names).  Retained blocks are
    copied (the nested key-id map is shallow-copied); hidden signers are not
    copied into the view at all.
    """
    source_signatures = signatures or {}
    retained: JsonDict = {}
    hidden: List[str] = []
    allowed = (
        set(purpose.retain_signers)
        if purpose.retain_signers is not None
        else set(source_signatures.keys())
    )
    blocked = set(purpose.hide_signers)
    for signer, blocks in source_signatures.items():
        if signer in blocked or signer not in allowed:
            hidden.append(signer)
            continue
        retained[signer] = dict(blocks)
    return retained, hidden


def is_public_view(obj: Any) -> bool:
    """Return whether obj is a marked signedjson public verification view."""
    return (
        isinstance(obj, Mapping)
        and isinstance(obj.get("public_view"), Mapping)
        and obj["public_view"].get("format") == PUBLIC_VIEW_FORMAT
    )


def assert_public_view(obj: Any) -> None:
    if not is_public_view(obj):
        raise PublicViewError(
            "Object is not a signedjson public view (missing %r marker)"
            % PUBLIC_VIEW_FORMAT
        )


def build_public_view(
    source: JsonDict,
    purpose: Union[PurposeList, Mapping[str, Any]],
    *,
    carry_unsigned: bool = True,
    extra_unsigned: Optional[Mapping[str, Any]] = None,
    generated_at: Optional[str] = None,
    source_label: Optional[str] = None,
) -> JsonDict:
    """Build an unsigned public verification view envelope from a source.

    The returned dict carries the public_view marker and the filtered
    disclosure manifest but no top-level signatures.  Sign it with
    sign_public_view or use create_public_view for the one-step flow.
    """
    if not isinstance(source, Mapping):
        raise PublicViewError("source must be a JSON object")
    policy = PurposeList.from_dict(purpose)
    protected = source_protected_object(source)

    missing = [
        rule.path for rule in policy.rules if not get_path(protected, rule.path)[0]
    ]
    if missing:
        raise PublicViewError(
            "Purpose list %r references paths absent from the source object: %s"
            % (policy.name, ", ".join(missing))
        )

    projection, dispositions = apply_purpose(protected, policy)
    retained_signatures, hidden_signers = filter_original_signatures(
        source.get("signatures"), policy
    )

    source_commitment: JsonDict = {
        "digest_alg": DIGEST_ALGORITHM,
        "digest": digest_value(protected),
        "signer_names": sorted((source.get("signatures") or {}).keys()),
    }
    if source_label is not None:
        source_commitment["label"] = source_label

    manifest: JsonDict = {
        "format": PUBLIC_VIEW_FORMAT,
        "version": PUBLIC_VIEW_VERSION,
        "purpose": policy.name,
        "description": policy.description,
        "policy": policy.to_dict(),
        "source": source_commitment,
        "projection": projection,
        "dispositions": dispositions,
        "original_signatures": retained_signatures,
        "hidden_signers": hidden_signers,
    }
    if generated_at is not None:
        manifest["generated_at"] = generated_at

    view: JsonDict = {"public_view": manifest}

    unsigned: JsonDict = {}
    if carry_unsigned and isinstance(source.get("unsigned"), Mapping):
        unsigned.update(copy.deepcopy(dict(source["unsigned"])))
    if extra_unsigned:
        unsigned.update(copy.deepcopy(dict(extra_unsigned)))
    if policy.include_unsigned is False:
        unsigned = {}
    if unsigned:
        view["unsigned"] = unsigned

    return view


def sign_public_view(
    view: JsonDict, publisher_name: str, signing_key: SigningKey
) -> JsonDict:
    """Sign a built public view with the publishing organisation's key."""
    assert_public_view(view)
    return sign_json(view, publisher_name, signing_key)


def create_public_view(
    source: JsonDict,
    purpose: Union[PurposeList, Mapping[str, Any]],
    publisher_name: str,
    signing_key: SigningKey,
    *,
    carry_unsigned: bool = True,
    extra_unsigned: Optional[Mapping[str, Any]] = None,
    generated_at: Optional[str] = None,
    source_label: Optional[str] = None,
) -> JsonDict:
    """Offline one-step generation: build the view and sign it.

    The resulting object is a standard signedjson object; the publisher's
    signature is stored under the top-level signatures key and can be
    checked with verify_signed_json or verify_public_view.
    """
    view = build_public_view(
        source,
        purpose,
        carry_unsigned=carry_unsigned,
        extra_unsigned=extra_unsigned,
        generated_at=generated_at,
        source_label=source_label,
    )
    return sign_public_view(view, publisher_name, signing_key)


@dataclass
class SignatureScope:
    """Verification outcome for one signature block."""

    signer: str
    key_id: Optional[str] = None
    location: str = "view"
    present: bool = True
    verified: Optional[bool] = None
    error: Optional[str] = None
    detail: Optional[str] = None

    def to_dict(self) -> JsonDict:
        return dataclasses.asdict(self)


@dataclass
class FieldScope:
    """Verification scope for one purpose-list path."""

    path: str
    mode: str
    status: str
    origin: str = "rule"
    digest: Optional[str] = None
    value_type: Optional[str] = None
    label: Optional[str] = None
    summary: Optional[str] = None
    detail: Optional[str] = None

    def to_dict(self) -> JsonDict:
        return dataclasses.asdict(self)


@dataclass
class PublicViewReport:
    """Structured result of verify_public_view."""

    is_public_view: bool = False
    format: Optional[str] = None
    purpose: Optional[str] = None
    fields: List[FieldScope] = field(default_factory=list)
    view_signatures: List[SignatureScope] = field(default_factory=list)
    original_attestations: List[SignatureScope] = field(default_factory=list)
    source_signatures: List[SignatureScope] = field(default_factory=list)
    hidden_signers: List[str] = field(default_factory=list)
    source_digest: Optional[str] = None
    source_binding_verified: Optional[bool] = None
    summary_digests_verified: Optional[bool] = None
    projection_faithful: Optional[bool] = None
    consistency_errors: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def verifiable_paths(self) -> List[str]:
        return [f.path for f in self.fields if f.status == STATUS_VERIFIABLE_FACT]

    @property
    def summary_paths(self) -> List[str]:
        return [f.path for f in self.fields if f.status == STATUS_SUMMARY_ONLY]

    @property
    def withheld_paths(self) -> List[str]:
        return [f.path for f in self.fields if f.status == STATUS_WITHHELD]

    @property
    def view_valid(self) -> bool:
        if not self.is_public_view or self.consistency_errors:
            return False
        present = [scope for scope in self.view_signatures if scope.present]
        if not present:
            return False
        if any(scope.verified is False for scope in present):
            return False
        return any(scope.verified is True for scope in present)

    @property
    def valid(self) -> bool:
        """Whether every check that could be performed succeeded."""
        if not self.view_valid or self.errors:
            return False
        if self.source_binding_verified is False:
            return False
        if self.summary_digests_verified is False:
            return False
        if self.projection_faithful is False:
            return False
        if any(scope.verified is False for scope in self.source_signatures):
            return False
        return True

    def raise_if_invalid(self) -> None:
        if not self.valid:
            raise PublicViewVerificationError(
                "Public view verification failed: %s"
                % "; ".join(self.errors + self.consistency_errors)
            )

    def to_dict(self) -> JsonDict:
        return {
            "is_public_view": self.is_public_view,
            "format": self.format,
            "purpose": self.purpose,
            "valid": self.valid,
            "view_valid": self.view_valid,
            "verifiable_paths": self.verifiable_paths,
            "summary_paths": self.summary_paths,
            "withheld_paths": self.withheld_paths,
            "source_digest": self.source_digest,
            "source_binding_verified": self.source_binding_verified,
            "summary_digests_verified": self.summary_digests_verified,
            "projection_faithful": self.projection_faithful,
            "fields": [item.to_dict() for item in self.fields],
            "view_signatures": [item.to_dict() for item in self.view_signatures],
            "original_attestations": [
                item.to_dict() for item in self.original_attestations
            ],
            "source_signatures": [item.to_dict() for item in self.source_signatures],
            "hidden_signers": list(self.hidden_signers),
            "consistency_errors": list(self.consistency_errors),
            "errors": list(self.errors),
        }

    def render_text(self) -> str:
        lines: List[str] = []
        if not self.is_public_view:
            lines.append(
                "NOT A PUBLIC VIEW: this object has no %r marker" % PUBLIC_VIEW_FORMAT
            )
            for error in self.errors:
                lines.append("  ERROR: %s" % error)
            return chr(10).join(lines)

        lines.append(
            "Public verification view - purpose=%r format=%s/%s"
            % (self.purpose, PUBLIC_VIEW_FORMAT, PUBLIC_VIEW_VERSION)
        )
        state_text = {True: "VERIFIED", False: "INVALID", None: "NOT CHECKED"}
        for scope in self.view_signatures:
            location = "view signature" if scope.location == "view" else scope.location
            presence = "present" if scope.present else "absent"
            lines.append(
                "  signature %s %s (%s, %s) [%s]"
                % (
                    scope.signer,
                    scope.key_id or "?",
                    location,
                    presence,
                    state_text[scope.verified],
                )
            )
            if scope.error:
                lines.append("      %s" % scope.error)

        lines.append(
            "  verifiable original facts: %d -> %s"
            % (len(self.verifiable_paths), ", ".join(self.verifiable_paths) or "-")
        )
        for field_scope in self.fields:
            if field_scope.status == STATUS_SUMMARY_ONLY:
                lines.append(
                    "  summary-only %s %s (original content withheld)"
                    % (field_scope.path, field_scope.digest or "")
                )
            elif field_scope.status == STATUS_WITHHELD:
                lines.append("  withheld      %s" % field_scope.path)
            elif field_scope.status == STATUS_INCONSISTENT:
                lines.append(
                    "  INCONSISTENT  %s (%s)"
                    % (field_scope.path, field_scope.detail or "")
                )

        if self.hidden_signers:
            lines.append(
                "  hidden signers (signature blocks withheld): %s"
                % ", ".join(self.hidden_signers)
            )
        for scope in self.original_attestations:
            lines.append(
                "  original attestation embedded: %s %s (verify against source)"
                % (scope.signer, scope.key_id or "?")
            )
        if self.source_digest:
            lines.append("  source commitment: %s" % self.source_digest)
        if self.source_binding_verified is not None:
            lines.append(
                "  internal source checks: binding=%s summary-digests=%s "
                "projection=%s"
                % (
                    self.source_binding_verified,
                    self.summary_digests_verified,
                    self.projection_faithful,
                )
            )
            for scope in self.source_signatures:
                lines.append(
                    "  source signature %s %s [%s]"
                    % (scope.signer, scope.key_id or "?", state_text[scope.verified])
                )
        for error in self.errors + self.consistency_errors:
            lines.append("  ERROR: %s" % error)
        lines.append("  overall: %s" % ("VALID" if self.valid else "NOT VERIFIED"))
        return chr(10).join(lines)


def _normalize_keys(
    keys: Optional[Union[Mapping[str, VerifyKey], Sequence[VerifyKey], VerifyKey]],
) -> Tuple[Dict[str, VerifyKey], List[VerifyKey]]:
    if keys is None:
        return {}, []
    if isinstance(keys, Mapping):
        return dict(keys), []
    if hasattr(keys, "verify") and hasattr(keys, "alg"):
        return {}, [keys]  # type: ignore[list-item]
    return {}, list(keys)  # type: ignore[arg-type]


def _find_key_by_id(keys: Sequence[VerifyKey], key_id: str) -> Optional[VerifyKey]:
    for key in keys:
        if "%s:%s" % (getattr(key, "alg", ""), getattr(key, "version", "")) == key_id:
            return key
    return None


def _check_scope(obj: JsonDict, scope: SignatureScope, key: VerifyKey) -> None:
    try:
        verify_signed_json(obj, scope.signer, key)
        scope.verified = True
    except SignatureVerifyException as error:
        scope.verified = False
        scope.error = str(error)
    except Exception as error:  # pragma: no cover - defensive
        scope.verified = False
        scope.error = "%s: %s" % (type(error).__name__, error)


def verify_object_signatures(
    obj: JsonDict,
    verify_keys: Optional[
        Union[Mapping[str, VerifyKey], Sequence[VerifyKey], VerifyKey]
    ] = None,
) -> List[SignatureScope]:
    """Verify every signature block of an ordinary signedjson object.

    Keys may be a NAME-to-VerifyKey mapping or a sequence of verify keys
    matched by their alg:version key id.
    """
    key_map, key_seq = _normalize_keys(verify_keys)
    scopes: List[SignatureScope] = []
    signatures = obj.get("signatures") or {}
    for signer, blocks in signatures.items():
        for key_id in blocks:
            scope = SignatureScope(signer=signer, key_id=key_id, location="object")
            key = key_map.get(signer)
            if key is None:
                key = _find_key_by_id(key_seq, key_id)
            if key is None:
                scope.verified = None
                scope.detail = "no verify key supplied"
            else:
                _check_scope(obj, scope, key)
            scopes.append(scope)
    for signer, key in key_map.items():
        if signer not in signatures:
            scopes.append(
                SignatureScope(
                    signer=signer,
                    key_id="%s:%s" % (key.alg, key.version),
                    location="object",
                    present=False,
                    verified=None,
                    detail="no signature block for this signer",
                )
            )
    return scopes


STATUS_FOR_MODE = {
    MODE_REVEAL: STATUS_VERIFIABLE_FACT,
    MODE_SUMMARIZE: STATUS_SUMMARY_ONLY,
    MODE_OMIT: STATUS_WITHHELD,
}


def _check_projection_consistency(report: PublicViewReport, manifest: JsonDict) -> None:
    projection = manifest.get("projection")
    if not isinstance(projection, Mapping):
        report.consistency_errors.append("view manifest has no object projection")
        return
    for disposition in manifest.get("dispositions", []):
        path = str(disposition.get("path", ""))
        mode = disposition.get("mode")
        field = FieldScope(
            path=path,
            mode=str(mode),
            status=STATUS_FOR_MODE.get(mode, STATUS_INCONSISTENT),
            origin=str(disposition.get("origin", "rule")),
            digest=disposition.get("digest"),
            value_type=disposition.get("value_type"),
            label=disposition.get("label"),
            summary=disposition.get("summary"),
        )
        found, value = get_path(projection, path)
        if mode == MODE_REVEAL:
            if not found or is_summary_marker(value):
                field.status = STATUS_INCONSISTENT
                field.detail = (
                    "revealed path is missing or replaced by a summary marker"
                )
                report.consistency_errors.append("%s: %s" % (path, field.detail))
        elif mode == MODE_SUMMARIZE:
            marker_digest = value.get("digest") if is_summary_marker(value) else None
            if not is_summary_marker(value) or marker_digest != disposition.get(
                "digest"
            ):
                field.status = STATUS_INCONSISTENT
                field.detail = "summary marker missing or digest mismatch"
                report.consistency_errors.append("%s: %s" % (path, field.detail))
            else:
                field.status = STATUS_SUMMARY_ONLY
        elif mode == MODE_OMIT:
            if found:
                field.status = STATUS_INCONSISTENT
                field.detail = "omitted path still present in projection"
                report.consistency_errors.append("%s: %s" % (path, field.detail))
            else:
                field.status = STATUS_WITHHELD
        report.fields.append(field)


def _check_source(
    report: PublicViewReport,
    manifest: JsonDict,
    source: JsonDict,
    source_keys: Optional[
        Union[Mapping[str, VerifyKey], Sequence[VerifyKey], VerifyKey]
    ],
) -> None:
    source_commitment = manifest.get("source") or {}
    expected_digest = source_commitment.get("digest")
    actual_digest = source_digest(source)
    report.source_digest = expected_digest
    report.source_binding_verified = expected_digest == actual_digest
    if not report.source_binding_verified:
        report.errors.append(
            "source digest mismatch: view commits to %s but source has %s"
            % (expected_digest, actual_digest)
        )

    report.source_signatures = verify_object_signatures(source, source_keys)
    for scope in report.source_signatures:
        if scope.verified is False:
            report.errors.append(
                "original source signature invalid for %s %s: %s"
                % (scope.signer, scope.key_id, scope.error)
            )

    embedded = manifest.get("original_signatures") or {}
    source_signatures = source.get("signatures") or {}
    for signer, blocks in embedded.items():
        if signer not in source_signatures:
            report.errors.append(
                "view embeds original signatures for unknown signer %r" % signer
            )
        elif dict(source_signatures[signer]) != dict(blocks):
            report.errors.append(
                "embedded original signatures for %r differ from the source" % signer
            )
    for signer in source_signatures:
        if signer in embedded:
            continue
        if signer not in (manifest.get("hidden_signers") or []):
            report.consistency_errors.append(
                "source signer %r is neither retained in original_signatures "
                "nor listed in hidden_signers" % signer
            )

    protected = source_protected_object(source)
    digest_ok = True
    for disposition in manifest.get("dispositions", []):
        if disposition.get("mode") != MODE_SUMMARIZE:
            continue
        path = str(disposition.get("path", ""))
        found, value = get_path(protected, path)
        if not found or digest_value(value) != disposition.get("digest"):
            digest_ok = False
            report.errors.append(
                "summary digest does not match source value at %s" % path
            )
    report.summary_digests_verified = digest_ok

    try:
        policy = PurposeList.from_dict(manifest.get("policy") or {})
        reproduced, _ = apply_purpose(protected, policy)
        report.projection_faithful = encode_canonical_json(
            reproduced
        ) == encode_canonical_json(manifest.get("projection"))
    except PublicViewError as error:
        report.projection_faithful = False
        report.errors.append("cannot reproduce projection from policy: %s" % error)
    if report.projection_faithful is False:
        report.errors.append("view projection is not the policy projection of source")


def verify_public_view(
    view: JsonDict,
    verify_keys: Optional[
        Union[Mapping[str, VerifyKey], Sequence[VerifyKey], VerifyKey]
    ] = None,
    *,
    source: Optional[JsonDict] = None,
    source_keys: Optional[
        Union[Mapping[str, VerifyKey], Sequence[VerifyKey], VerifyKey]
    ] = None,
    expected_purpose: Optional[str] = None,
) -> PublicViewReport:
    """Verify a public view and report the precise verifiable scope.

    Args:
        view: The public view object (as produced by create_public_view).
        verify_keys: Verify keys for the view's own top-level signatures,
            as a signer-name to VerifyKey mapping or a key sequence matched
            by key id.  None performs a structural check only.
        source: Optional original source object.  When supplied (the
            internal audit side), the source commitment, summary digests,
            projection faithfulness and retained original signatures are
            checked too.
        source_keys: Verify keys for the original source signatures, in the
            same formats as verify_keys.
        expected_purpose: Optional purpose name the view must declare.

    Returns:
        A PublicViewReport; signature failures are recorded on the report
        rather than raised.  Use PublicViewReport.raise_if_invalid or
        check_public_view for raising behaviour.
    """
    report = PublicViewReport()
    if not is_public_view(view):
        report.errors.append(
            "object is not a signedjson public view (missing %r marker)"
            % PUBLIC_VIEW_FORMAT
        )
        return report

    manifest = view["public_view"]
    report.is_public_view = True
    report.format = manifest.get("format")
    report.purpose = manifest.get("purpose")
    report.hidden_signers = list(manifest.get("hidden_signers") or [])
    report.source_digest = (manifest.get("source") or {}).get("digest")

    if expected_purpose is not None and report.purpose != expected_purpose:
        report.errors.append(
            "purpose mismatch: view declares %r, expected %r"
            % (report.purpose, expected_purpose)
        )

    _check_projection_consistency(report, manifest)

    key_map, key_seq = _normalize_keys(verify_keys)
    top_signatures = view.get("signatures") or {}
    for signer, blocks in top_signatures.items():
        for key_id in blocks:
            scope = SignatureScope(
                signer=signer, key_id=key_id, location="view", present=True
            )
            key = key_map.get(signer)
            if key is None:
                key = _find_key_by_id(key_seq, key_id)
            if key is None:
                scope.verified = None
                scope.detail = "no verify key supplied for this view signature"
            else:
                _check_scope(view, scope, key)
            report.view_signatures.append(scope)

    for signer, key in key_map.items():
        if signer not in top_signatures:
            report.view_signatures.append(
                SignatureScope(
                    signer=signer,
                    key_id="%s:%s" % (key.alg, key.version),
                    location="view",
                    present=False,
                    verified=None,
                    detail="no signature block for this signer in the public view",
                )
            )

    for signer, blocks in (manifest.get("original_signatures") or {}).items():
        for key_id in blocks:
            report.original_attestations.append(
                SignatureScope(
                    signer=signer,
                    key_id=key_id,
                    location="original_attestation",
                    present=True,
                    verified=None,
                    detail=(
                        "original signature embedded as data; verify it against "
                        "the original source object with source="
                    ),
                )
            )

    if source is not None:
        _check_source(report, manifest, source, source_keys)

    return report


def check_public_view(
    view: JsonDict,
    verify_keys: Optional[
        Union[Mapping[str, VerifyKey], Sequence[VerifyKey], VerifyKey]
    ] = None,
    *,
    source: Optional[JsonDict] = None,
    source_keys: Optional[
        Union[Mapping[str, VerifyKey], Sequence[VerifyKey], VerifyKey]
    ] = None,
    expected_purpose: Optional[str] = None,
) -> PublicViewReport:
    """Verify a public view and raise PublicViewVerificationError on failure."""
    report = verify_public_view(
        view,
        verify_keys,
        source=source,
        source_keys=source_keys,
        expected_purpose=expected_purpose,
    )
    report.raise_if_invalid()
    return report


def view_derived_from(view: JsonDict, source: JsonDict) -> bool:
    """Return whether a view's source commitment matches the given source."""
    if not is_public_view(view):
        return False
    return (view["public_view"].get("source") or {}).get("digest") == source_digest(
        source
    )


def _parse_key_spec(spec: str) -> Tuple[str, str]:
    if "=" not in spec:
        raise argparse.ArgumentTypeError(
            "key specification must be NAME=PATH, got %r" % spec
        )
    name, path = spec.split("=", 1)
    if not name or not path:
        raise argparse.ArgumentTypeError(
            "key specification must be NAME=PATH with both parts, got %r" % spec
        )
    return name, path


def _load_verify_key_file(path: str) -> VerifyKey:
    with open(path, "r", encoding="utf-8") as stream:
        for line in stream:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 3:
                raise PublicViewError(
                    "invalid key line in %r: expected algorithm version base64" % path
                )
            algorithm, version, key_base64 = parts
            return decode_verify_key_base64(algorithm, version, key_base64)
    raise PublicViewError("no key found in %r" % path)


def _load_signing_key_file(path: str) -> SigningKey:
    with open(path, "r", encoding="utf-8") as stream:
        keys = read_signing_keys(stream)
    if not keys:
        raise PublicViewError("no signing key found in %r" % path)
    return keys[0]


def _load_json(path: str) -> JsonDict:
    with open(path, "r", encoding="utf-8") as stream:
        data = json.load(stream)
    if not isinstance(data, dict):
        raise PublicViewError("JSON file %r must contain an object" % path)
    return data


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m signedjson.public_view",
        description=("Offline generation and verification of signedjson public views."),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    build = subparsers.add_parser("build", help="generate and sign a public view")
    build.add_argument("--source", required=True, help="internal signed source JSON")
    build.add_argument("--policy", required=True, help="purpose list JSON")
    build.add_argument(
        "--signing-key", required=True, help="publisher signing key file"
    )
    build.add_argument("--signer-name", required=True, help="publisher signer name")
    build.add_argument("--output", "-o", help="write the view to this file")
    build.add_argument("--generated-at", help="optional deterministic timestamp string")
    build.add_argument("--source-label", help="optional source label")
    build.add_argument(
        "--drop-unsigned",
        action="store_true",
        help="do not carry the source unsigned block into the view",
    )
    build.set_defaults(func=_cmd_build)

    verify = subparsers.add_parser("verify", help="verify a public view")
    verify.add_argument("--view", required=True, help="public view JSON")
    verify.add_argument(
        "--verify-key",
        action="append",
        default=[],
        type=_parse_key_spec,
        metavar="NAME=KEYFILE",
        help="view verify key; repeatable",
    )
    verify.add_argument(
        "--source", help="optional original source JSON for full checks"
    )
    verify.add_argument(
        "--source-verify-key",
        action="append",
        default=[],
        type=_parse_key_spec,
        metavar="NAME=KEYFILE",
        help="original source verify key; repeatable",
    )
    verify.add_argument(
        "--format", choices=("json", "text"), default="json", help="output format"
    )
    verify.set_defaults(func=_cmd_verify)
    return parser


def _cmd_build(args: argparse.Namespace) -> int:
    source = _load_json(args.source)
    policy = PurposeList.from_dict(_load_json(args.policy))
    signing_key = _load_signing_key_file(args.signing_key)
    view = create_public_view(
        source,
        policy,
        args.signer_name,
        signing_key,
        carry_unsigned=not args.drop_unsigned,
        generated_at=args.generated_at,
        source_label=args.source_label,
    )
    rendered = json.dumps(view, ensure_ascii=False, indent=2, sort_keys=True)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as stream:
            stream.write(rendered + chr(10))
        print("wrote %s" % args.output)
    else:
        print(rendered)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    view = _load_json(args.view)
    view_keys = {name: _load_verify_key_file(path) for name, path in args.verify_key}
    source = _load_json(args.source) if args.source else None
    source_keys = {
        name: _load_verify_key_file(path) for name, path in args.source_verify_key
    }
    report = verify_public_view(
        view,
        view_keys or None,
        source=source,
        source_keys=source_keys or None,
    )
    if args.format == "text":
        print(report.render_text())
    else:
        print(
            json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)
        )
    return 0 if report.valid else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except PublicViewError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2


# Friendly / compatibility aliases for the same offline workflow.
generate_public_view = create_public_view
make_public_view = create_public_view
build_public_verification_view = build_public_view
publish_public_view = sign_public_view
verify_public = verify_public_view
verify_public_verification_view = verify_public_view
PublicViewVerificationResult = PublicViewReport
DisclosurePolicy = PurposeList
RedactionPolicy = PurposeList
ViewPolicy = PurposeList
PolicyRule = FieldRule
RedactionRule = FieldRule


__all__ = [
    "PUBLIC_VIEW_FORMAT",
    "PUBLIC_VIEW_VERSION",
    "DIGEST_ALGORITHM",
    "SUMMARY_MARKER_TYPE",
    "MODE_REVEAL",
    "MODE_SUMMARIZE",
    "MODE_OMIT",
    "STATUS_VERIFIABLE_FACT",
    "STATUS_SUMMARY_ONLY",
    "STATUS_WITHHELD",
    "STATUS_INCONSISTENT",
    "PublicViewError",
    "PublicViewVerificationError",
    "FieldRule",
    "PurposeList",
    "purpose_list",
    "canonical_bytes",
    "digest_value",
    "json_type_name",
    "source_protected_object",
    "source_digest",
    "get_path",
    "is_summary_marker",
    "summary_marker",
    "apply_purpose",
    "filter_original_signatures",
    "is_public_view",
    "assert_public_view",
    "build_public_view",
    "sign_public_view",
    "create_public_view",
    "SignatureScope",
    "FieldScope",
    "PublicViewReport",
    "verify_object_signatures",
    "verify_public_view",
    "check_public_view",
    "view_derived_from",
    "main",
    "generate_public_view",
    "make_public_view",
    "build_public_verification_view",
    "publish_public_view",
    "verify_public",
    "verify_public_verification_view",
    "PublicViewVerificationResult",
    "DisclosurePolicy",
    "RedactionPolicy",
    "ViewPolicy",
    "PolicyRule",
    "RedactionRule",
]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
