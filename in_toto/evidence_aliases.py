# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Read-only reconciliation of material paths across archived links.

Archived build machines may record the same logical material under different
working-directory paths.  Reviewers supply an explicit, auditable alias
document that groups those recorded paths.  This module compares the alias
declarations with the materials witnessed by signed in-toto links and reports
the evidence level for every group.

The checker never mutates link metadata or alias input.  The four primary
classifications are:

* ``path_equivalent``: all alias paths have link witnesses, but the records do
  not contain comparable matching hashes.
* ``content_equivalent``: all relevant hash algorithms agree, giving
  cryptographic evidence that the aliased paths refer to the same content.
* ``missing_original_witness``: one or more declared alias paths are absent
  from the loaded link materials.
* ``conflict``: recorded hashes for the same algorithm disagree. Contradictory
  alias ownership or malformed input is reported as ``AliasInputError``.

"""

from __future__ import annotations

import hashlib
import json
import posixpath
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Union

from securesystemslib.exceptions import FormatError

from in_toto.exceptions import AliasInputError, SignatureVerificationError
from in_toto.models.link import Link
from in_toto.models.metadata import Metadata

REPORT_SCHEMA = "in-toto.material-alias-audit/v1"
ALIAS_INPUT_SCHEMA = "in-toto.material-aliases/v1"

PATH_EQUIVALENT = "path_equivalent"
CONTENT_EQUIVALENT = "content_equivalent"
MISSING_ORIGINAL_WITNESS = "missing_original_witness"
CONFLICT = "conflict"

CLASSIFICATIONS = (
    PATH_EQUIVALENT,
    CONTENT_EQUIVALENT,
    MISSING_ORIGINAL_WITNESS,
    CONFLICT,
)

MERGEABLE_CLASSIFICATIONS = {PATH_EQUIVALENT, CONTENT_EQUIVALENT}
MANUAL_REVIEW_CLASSIFICATIONS = {MISSING_ORIGINAL_WITNESS, CONFLICT}

_CANONICAL_KEYS = (
    "canonical_material",
    "canonical",
    "expected_material",
    "target",
    "to",
)
_MEMBER_PATH_KEYS = ("path", "observed_path", "source_path", "name")
_MEMBER_LINK_KEYS = ("link", "link_label", "evidence", "link_name")
_RULE_LIST_KEYS = ("aliases", "rules", "alias_groups", "groups")
_MEMBER_LIST_KEYS = ("paths", "aliases", "members", "entries")
_SINGLE_MEMBER_KEYS = ("from", "path", "observed_path", "source_path")


@dataclass(frozen=True)
class AliasMember:
    """One recorded material path included in an alias group."""

    path: str
    link_label: str | None = None


@dataclass(frozen=True)
class AliasGroup:
    """A reviewer-declared group of paths that name one logical material."""

    canonical: str
    members: tuple[AliasMember, ...]
    rule_id: str | None = None
    reason: str | None = None
    reviewer: str | None = None
    decision: str | None = None


@dataclass(frozen=True)
class AliasInput:
    """Parsed alias document plus audit metadata for its bytes."""

    groups: tuple[AliasGroup, ...]
    document: Mapping[str, Any]
    source_path: str | None = None
    sha256: str | None = None


@dataclass
class LinkEvidence:
    """A loaded link and the result of optional signature verification."""

    label: str
    path: Path
    metadata: Metadata
    link: Link
    file_sha256: str
    signature_status: str = "not_requested"
    signature_keyids: list[str] = field(default_factory=list)
    signature_error: str | None = None


LinkPathInput = Union[str, Path, LinkEvidence]
AliasInputInput = Union[str, Path, Mapping[str, Any], AliasInput]


def normalize_path(path: str) -> str:
    """Normalize a recorded or declared path without touching the filesystem.

    Archived evidence may contain POSIX paths from another build host.  We use
    lexical normalization only; resolving symlinks or ``..`` against the local
    reviewer machine would invent evidence.
    """

    if not isinstance(path, str):
        raise AliasInputError(
            f"alias path must be a string, got {type(path)!r}"
        )

    normalized = path.replace("\\", "/")
    if normalized.startswith("file:"):
        normalized = normalized[len("file:") :]
        normalized = normalized.removeprefix("//")

    return posixpath.normpath(normalized)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_sha256(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _nonempty_string(value: Any, description: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AliasInputError(f"{description} must be a non-empty string")
    return value


def _review_metadata(raw: Mapping[str, Any]) -> tuple[str | None, ...]:
    review = raw.get("review")
    if not isinstance(review, Mapping):
        review = {}

    def first(*keys: str) -> str | None:
        for key in keys:
            value = raw.get(key, review.get(key))
            if isinstance(value, str) and value.strip():
                return value
        return None

    return (
        first("id", "rule_id", "name"),
        first("reason", "rationale", "note"),
        first("reviewer", "reviewed_by", "author"),
        first("decision", "status", "review_decision"),
    )


def _parse_member(raw: Any) -> AliasMember:
    if isinstance(raw, str):
        return AliasMember(path=_nonempty_string(raw, "alias member path"))

    if isinstance(raw, (list, tuple)) and len(raw) == 2:
        path, link_label = raw
        return AliasMember(
            path=_nonempty_string(path, "alias member path"),
            link_label=link_label if isinstance(link_label, str) else None,
        )

    if isinstance(raw, Mapping):
        path = None
        for key in _MEMBER_PATH_KEYS:
            if key in raw:
                path = raw[key]
                break
        if path is None:
            raise AliasInputError(
                "alias member must contain one of "
                f"{', '.join(_MEMBER_PATH_KEYS)}"
            )

        link_label = None
        for key in _MEMBER_LINK_KEYS:
            value = raw.get(key)
            if isinstance(value, str) and value.strip():
                link_label = value
                break

        return AliasMember(
            path=_nonempty_string(path, "alias member path"),
            link_label=link_label,
        )

    raise AliasInputError(
        "alias member must be a path string, [path, link_label], or object"
    )


def _parse_rule(raw: Any) -> AliasGroup:  # noqa: C901 - schema compatibility branches
    if isinstance(raw, AliasGroup):
        return raw

    if isinstance(raw, (list, tuple)) and len(raw) == 2:
        observed, canonical = raw
        return AliasGroup(
            canonical=_nonempty_string(canonical, "canonical material"),
            members=(AliasMember(_nonempty_string(observed, "alias path")),),
        )

    if not isinstance(raw, Mapping):
        raise AliasInputError(
            "each alias rule must be an object or [path, canonical]"
        )

    canonical = None
    for key in _CANONICAL_KEYS:
        if key in raw:
            canonical = raw[key]
            break
    if canonical is None:
        raise AliasInputError(
            f"alias rule must contain one of {', '.join(_CANONICAL_KEYS)}"
        )
    canonical = _nonempty_string(canonical, "canonical material")

    rule_id, reason, reviewer, decision = _review_metadata(raw)
    members: list[AliasMember] = []

    for key in _MEMBER_LIST_KEYS:
        value = raw.get(key)
        if value is None:
            continue
        if not isinstance(value, list):
            raise AliasInputError(f"alias rule field '{key}' must be a list")
        members.extend(_parse_member(item) for item in value)

    members.extend(
        _parse_member(raw[key])
        for key in _SINGLE_MEMBER_KEYS
        if key in raw and raw[key] is not None
    )

    if not members:
        raise AliasInputError(
            f"alias group '{canonical}' must declare at least one observed path"
        )

    return AliasGroup(
        canonical=canonical,
        members=tuple(members),
        rule_id=rule_id,
        reason=reason,
        reviewer=reviewer,
        decision=decision,
    )


def parse_alias_document(  # noqa: C901 - accepts several review file shapes
    document: Mapping[str, Any],
) -> tuple[AliasGroup, ...]:
    """Parse a reviewable alias JSON document or a flat path mapping.

    Supported documents are either ``{"aliases": [rule, ...]}`` or a flat
    ``{"observed/path": "canonical/material"}`` mapping.  Rule objects may
    include reviewer/provenance fields and explicit member link labels.
    """

    if not isinstance(document, Mapping):
        raise AliasInputError("alias input must be a JSON object")

    schema = document.get("schema", document.get("$schema"))
    if isinstance(schema, str) and schema not in {
        ALIAS_INPUT_SCHEMA,
        "https://in-toto.io/schemas/material-aliases/v1",
    }:
        raise AliasInputError(f"unsupported alias input schema: {schema}")

    raw_rules: list[Any] = []
    for key in _RULE_LIST_KEYS:
        value = document.get(key)
        if value is not None:
            if not isinstance(value, list):
                raise AliasInputError(f"alias field '{key}' must be a list")
            raw_rules.extend(value)

    mappings = document.get("mappings")
    if isinstance(mappings, Mapping):
        raw_rules.extend(
            [[path, canonical] for path, canonical in mappings.items()]
        )

    if not raw_rules and all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in document.items()
    ):
        raw_rules = [[path, canonical] for path, canonical in document.items()]

    groups: dict[str, AliasGroup] = {}
    for raw_rule in raw_rules:
        group = _parse_rule(raw_rule)
        existing = groups.get(group.canonical)
        if existing is None:
            groups[group.canonical] = group
            continue

        groups[group.canonical] = AliasGroup(
            canonical=existing.canonical,
            members=existing.members + group.members,
            rule_id=existing.rule_id or group.rule_id,
            reason=existing.reason or group.reason,
            reviewer=existing.reviewer or group.reviewer,
            decision=existing.decision or group.decision,
        )

    path_owners: dict[str, str] = {}
    for group in groups.values():
        for member in group.members:
            path_key = normalize_path(member.path)
            owner = path_owners.get(path_key)
            if owner is not None and owner != group.canonical:
                raise AliasInputError(
                    f"path '{member.path}' is mapped to both "
                    f"'{owner}' and '{group.canonical}'"
                )
            path_owners[path_key] = group.canonical

    return tuple(groups.values())


def load_alias_input(path: str | Path) -> AliasInput:
    """Load and parse an alias JSON file, retaining its byte hash for review."""

    alias_path = Path(path)
    try:
        raw_bytes = alias_path.read_bytes()
    except OSError as exc:
        raise AliasInputError(
            f"cannot read alias file '{alias_path}': {exc}"
        ) from exc

    try:
        document = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AliasInputError(
            f"invalid alias JSON in '{alias_path}': {exc}"
        ) from exc

    if not isinstance(document, Mapping):
        raise AliasInputError("alias input must contain a JSON object")

    return AliasInput(
        groups=parse_alias_document(document),
        document=document,
        source_path=str(alias_path),
        sha256=_sha256_bytes(raw_bytes),
    )


def _coerce_alias_input(alias_input: AliasInputInput) -> AliasInput:
    if isinstance(alias_input, AliasInput):
        return alias_input

    if isinstance(alias_input, Mapping):
        groups = parse_alias_document(alias_input)
        canonical_bytes = json.dumps(
            alias_input, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return AliasInput(
            groups=groups,
            document=alias_input,
            sha256=_sha256_bytes(canonical_bytes),
        )

    if isinstance(alias_input, (str, Path)):
        path = Path(alias_input)
        if path.is_file():
            return load_alias_input(path)
        try:
            document = json.loads(str(alias_input))
        except json.JSONDecodeError as exc:
            raise AliasInputError(
                f"alias input is neither an existing file nor valid JSON: {exc}"
            ) from exc
        if not isinstance(document, Mapping):
            raise AliasInputError("alias JSON must be an object")
        return AliasInput(
            groups=parse_alias_document(document),
            document=document,
            sha256=_sha256_bytes(str(alias_input).encode("utf-8")),
        )

    raise AliasInputError(
        f"unsupported alias input type: {type(alias_input)!r}"
    )


def _signature_keyids(metadata: Metadata) -> list[str]:
    signatures = getattr(metadata, "signatures", [])
    if isinstance(signatures, Mapping):
        return [str(keyid) for keyid in signatures]
    if isinstance(signatures, list):
        return [
            str(signature["keyid"])
            for signature in signatures
            if isinstance(signature, Mapping) and signature.get("keyid")
        ]
    return []


def load_link_evidence(
    path: str | Path,
    label: str | None = None,
    public_keys: Sequence[Mapping[str, Any]] | None = None,
) -> LinkEvidence:
    """Load one link read-only and optionally verify its signature."""

    link_path = Path(path)
    try:
        metadata = Metadata.load(str(link_path))
    except (OSError, ValueError, FormatError) as exc:
        raise AliasInputError(f"cannot load link '{link_path}': {exc}") from exc

    payload = metadata.get_payload()
    if not isinstance(payload, Link):
        raise AliasInputError(f"metadata '{link_path}' is not an in-toto link")

    evidence = LinkEvidence(
        label=label or link_path.name,
        path=link_path,
        metadata=metadata,
        link=payload,
        file_sha256=_read_sha256(link_path),
        signature_keyids=_signature_keyids(metadata),
    )

    if public_keys:
        errors: list[str] = []
        for key in public_keys:
            try:
                metadata.verify_signature(key)
            except (
                SignatureVerificationError,
                FormatError,
                KeyError,
                TypeError,
            ) as exc:
                errors.append(f"{type(exc).__name__}: {exc}")
            else:
                evidence.signature_status = "valid"
                evidence.signature_keyids = [str(key.get("keyid"))]
                evidence.signature_error = None
                break
        else:
            evidence.signature_status = "invalid"
            evidence.signature_error = (
                "; ".join(errors) or "no matching valid signature"
            )

    return evidence


def _coerce_link_evidence(
    link: LinkPathInput,
    public_keys: Sequence[Mapping[str, Any]] | None = None,
) -> LinkEvidence:
    if isinstance(link, LinkEvidence):
        return link
    return load_link_evidence(link, public_keys=public_keys)


def _label_matches(selector: str, evidence: LinkEvidence) -> bool:
    candidates = {evidence.label, evidence.path.name, str(evidence.path)}
    return selector in candidates or Path(selector).name in candidates


def _observation(
    evidence: LinkEvidence,
    requested_path: str,
    recorded_path: str,
    hashes: Mapping[str, str],
) -> dict[str, Any]:
    workdir = evidence.link.environment.get("workdir")
    return {
        "link_label": evidence.label,
        "link_path": str(evidence.path),
        "requested_path": requested_path,
        "recorded_path": recorded_path,
        "link_workdir": workdir if isinstance(workdir, str) else None,
        "hashes": dict(hashes),
        "signature_status": evidence.signature_status,
    }


def _compare_hashes(
    observations: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    digests_by_algorithm: dict[str, dict[str, str]] = {}
    for index, observation in enumerate(observations):
        observation_id = (
            f"{observation['link_label']}:{observation['recorded_path']}"
        )
        for algorithm, digest in observation["hashes"].items():
            algorithm_key = str(algorithm).lower()
            digest_by_observation = digests_by_algorithm.setdefault(
                algorithm_key, {}
            )
            digest_by_observation[observation_id or str(index)] = str(
                digest
            ).lower()

    matching: list[str] = []
    conflicting: list[str] = []
    shared: list[str] = []

    for algorithm, digest_by_observation in sorted(
        digests_by_algorithm.items()
    ):
        if len(digest_by_observation) < 2:
            continue
        shared.append(algorithm)
        if len(set(digest_by_observation.values())) == 1:
            matching.append(algorithm)
        else:
            conflicting.append(algorithm)

    return {
        "available_algorithms": sorted(digests_by_algorithm),
        "shared_algorithms": shared,
        "matching_algorithms": matching,
        "conflicting_algorithms": conflicting,
    }


def _reconcile_group(  # noqa: C901, PLR0912 - evidence state machine
    group: AliasGroup, links: Sequence[LinkEvidence]
) -> dict[str, Any]:
    observations: list[dict[str, Any]] = []
    missing_members: list[AliasMember] = []
    seen_observations: set[tuple[str, str]] = set()

    for member in group.members:
        member_matches = 0
        for evidence in links:
            if member.link_label and not _label_matches(
                member.link_label, evidence
            ):
                continue

            for recorded_path, hashes in evidence.link.materials.items():
                if normalize_path(recorded_path) != normalize_path(member.path):
                    continue

                observation_key = (evidence.label, recorded_path)
                if observation_key in seen_observations:
                    continue
                seen_observations.add(observation_key)
                observations.append(
                    _observation(evidence, member.path, recorded_path, hashes)
                )
                member_matches += 1

        if member_matches == 0:
            missing_members.append(member)

    comparison = _compare_hashes(observations)
    findings: list[dict[str, str]] = []

    for member in missing_members:
        selector = f" (link '{member.link_label}')" if member.link_label else ""
        findings.append(
            {
                "code": "original_witness_missing",
                "message": (
                    f"Alias path '{member.path}'{selector} has no matching "
                    "material in the loaded links."
                ),
            }
        )

    findings.extend(
        {
            "code": "hash_conflict",
            "message": (
                f"Recorded '{algorithm}' digests disagree for alias group "
                f"'{group.canonical}'."
            ),
        }
        for algorithm in comparison["conflicting_algorithms"]
    )

    if (
        observations
        and not comparison["matching_algorithms"]
        and not comparison["conflicting_algorithms"]
    ):
        findings.append(
            {
                "code": "content_evidence_unavailable",
                "message": (
                    "Alias paths are witnessed, but no shared hash algorithm "
                    "provides matching content evidence."
                ),
            }
        )

    if comparison["conflicting_algorithms"]:
        classification = CONFLICT
    elif missing_members:
        classification = MISSING_ORIGINAL_WITNESS
    elif comparison["matching_algorithms"]:
        classification = CONTENT_EQUIVALENT
    else:
        classification = PATH_EQUIVALENT

    return {
        "id": group.rule_id,
        "canonical_material": group.canonical,
        "classification": classification,
        "mergeable": classification in MERGEABLE_CLASSIFICATIONS,
        "merge_basis": (
            "content_hash"
            if classification == CONTENT_EQUIVALENT
            else "reviewed_path_alias"
        ),
        "requires_manual_review": classification
        in MANUAL_REVIEW_CLASSIFICATIONS,
        "alias_review": {
            "reviewer": group.reviewer,
            "reason": group.reason,
            "decision": group.decision,
        },
        "members": [
            {"path": member.path, "link_label": member.link_label}
            for member in group.members
        ],
        "observations": observations,
        "comparison": comparison,
        "findings": findings,
    }


def _signature_summary(links: Sequence[LinkEvidence]) -> dict[str, Any]:
    if not links or all(
        link.signature_status == "not_requested" for link in links
    ):
        return {"status": "not_requested", "verified_keyids": [], "errors": []}

    invalid = [link for link in links if link.signature_status == "invalid"]
    errors = [
        f"{link.label}: {link.signature_error}"
        for link in invalid
        if link.signature_error
    ]
    verified_keyids = sorted(
        {
            keyid
            for link in links
            if link.signature_status == "valid"
            for keyid in link.signature_keyids
        }
    )
    return {
        "status": "invalid" if invalid else "valid",
        "verified_keyids": verified_keyids,
        "errors": errors,
    }


def reconcile_material_aliases(
    links: Sequence[LinkPathInput],
    alias_input: AliasInputInput,
    *,
    public_keys: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Reconcile alias groups against loaded link evidence.

    ``links`` may be paths, :class:`LinkEvidence` objects, or a mixture.  When
    paths are passed and ``public_keys`` are supplied, each link signature is
    checked with the provided public keys.  The returned report is JSON
    serializable and does not modify any input metadata.
    """

    alias = _coerce_alias_input(alias_input)
    evidence = [_coerce_link_evidence(link, public_keys) for link in links]
    groups = [_reconcile_group(group, evidence) for group in alias.groups]
    counts = dict.fromkeys(CLASSIFICATIONS, 0)
    for group in groups:
        counts[group["classification"]] += 1

    signature_summary = _signature_summary(evidence)
    manual_review_count = sum(
        counts[status] for status in MANUAL_REVIEW_CLASSIFICATIONS
    )
    ok = manual_review_count == 0 and signature_summary["status"] != "invalid"

    return {
        "schema": REPORT_SCHEMA,
        "ok": ok,
        "alias_input": {
            "source_path": alias.source_path,
            "sha256": alias.sha256,
            "rule_count": len(alias.groups),
        },
        "links": [
            {
                "label": link.label,
                "path": str(link.path),
                "sha256": link.file_sha256,
                "link_name": link.link.name,
                "workdir": link.link.environment.get("workdir"),
                "signature_status": link.signature_status,
                "signature_keyids": link.signature_keyids,
                "signature_error": link.signature_error,
            }
            for link in evidence
        ],
        "groups": groups,
        "summary": {
            "total_groups": len(groups),
            "counts": counts,
            "mergeable_groups": sum(
                counts[status] for status in MERGEABLE_CLASSIFICATIONS
            ),
            "manual_review_groups": manual_review_count,
            "signature": signature_summary,
        },
    }


def audit_material_alias_files(
    link_paths: Sequence[str | Path],
    alias_file: str | Path,
    *,
    public_keys: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Load link and alias files from disk and produce an audit report."""

    return reconcile_material_aliases(
        list(link_paths),
        load_alias_input(alias_file),
        public_keys=public_keys,
    )


def render_text_report(report: Mapping[str, Any]) -> str:
    """Render a concise human-readable summary of a JSON audit report."""

    lines = [
        "in-toto material alias audit",
        f"overall: {'mergeable' if report['ok'] else 'manual review required'}",
        (
            "counts: "
            + ", ".join(
                f"{status}={report['summary']['counts'][status]}"
                for status in CLASSIFICATIONS
            )
        ),
        f"signatures: {report['summary']['signature']['status']}",
    ]

    for group in report["groups"]:
        lines.append(
            f"- [{group['classification']}] {group['canonical_material']}"
            f" (mergeable={str(group['mergeable']).lower()})"
        )
        for observation in group["observations"]:
            hashes = ", ".join(
                f"{algorithm}:{digest[:12]}"
                for algorithm, digest in observation["hashes"].items()
            )
            lines.append(
                f"    {observation['link_label']}: {observation['recorded_path']}"
                + (f" [{hashes}]" if hashes else " [no hashes]")
            )
        lines.extend(
            f"    ! {finding['code']}: {finding['message']}"
            for finding in group["findings"]
        )

    return "\n".join(lines)


def render_report(
    report: Mapping[str, Any], output_format: str = "json"
) -> str:
    """Render the audit report as JSON or plain text."""

    if output_format == "json":
        return json.dumps(report, indent=2, ensure_ascii=False)
    if output_format == "text":
        return render_text_report(report)
    raise AliasInputError(f"unsupported report format: {output_format}")
