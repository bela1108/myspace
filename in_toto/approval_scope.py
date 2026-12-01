# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Offline reconciliation of approval sharing across build lines.

The same change may be built on more than one line (for example a
prerelease line and a release line) and both lines may present the same
approver record.  Reusing an approval is only sound inside the scope the
approver actually signed:

* which material revisions (path plus exact digest) are approved, and
* which layout set (layout id plus optional layout digest) the approval
  is bound to.

Facts that cross the boundary between build lines must additionally be
covered by an explicit sharing permit in the supplied offline sharing
policy.  When two lines use a file with the same name but different
source digests, an approval that pins one digest cannot attest the other
revision; the report names the exact package item on the formal line
that is left without usable attestation.

The module is read-only and works on plain JSON-compatible bundles, on
in-toto Link/Layout objects via the adapter helpers, or on files through
the command line interface (python -m in_toto.approval_scope --bundle
bundle.json --key approver-public.pem).  The CLI exits 0 when the
reconciled scope is clean and 1 when a scope violation or a missing
attestation is found.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import logging
from pathlib import Path
from typing import Any

from securesystemslib.exceptions import UnverifiedSignatureError
from securesystemslib.signer import Key, Signature

from in_toto import __version__
from in_toto.common_args import (
    QUIET_ARGS,
    QUIET_KWARGS,
    VERBOSE_ARGS,
    VERBOSE_KWARGS,
)
from in_toto.exceptions import ApprovalScopeError
from in_toto.models._signer import load_public_key_from_file

LOG = logging.getLogger("in_toto")

NEWLINE = chr(10)
SCHEMA_VERSION = "in-toto-approval-scope/v1"

STATUS_PASS = "pass"  # noqa: S105 - report status constant
STATUS_FAIL = "fail"

ITEM_USABLE = "usable"
ITEM_SHARED_PERMITTED = "shared_permitted"
ITEM_WITHOUT_PROOF = "without_usable_attestation"

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"

KIND_MATERIAL = "material"
KIND_LAYOUT = "layout"

CODE_ITEM_WITHOUT_PROOF = "ITEM_WITHOUT_USABLE_ATTESTATION"
CODE_LAYOUT_OUT_OF_SCOPE = "LAYOUT_NOT_COVERED_BY_APPROVAL"
CODE_SIGNATURE_INVALID = "APPROVAL_SIGNATURE_INVALID"
CODE_SIGNATURE_UNCHECKED = "APPROVAL_SIGNATURE_NOT_CHECKED"
CODE_SIGNATURE_UNSIGNED = "APPROVAL_SIGNATURE_MISSING"
CODE_UNKNOWN_APPROVAL = "UNKNOWN_APPROVAL_REFERENCE"
CODE_LINE_NOT_DECLARED = "APPROVAL_LINE_NOT_DECLARED"
CODE_NAME_DIGEST_CONFLICT = "SAME_NAME_DIFFERENT_SOURCE_DIGEST"


# ---------------------------------------------------------------------------
# Generic normalization and digest helpers
# ---------------------------------------------------------------------------


def load_json(source: str | Path | dict[str, Any]) -> dict[str, Any]:
    """Load a JSON object from a path or return a deep copy of a mapping."""
    if isinstance(source, dict):
        return copy.deepcopy(source)
    path = Path(source)
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise ApprovalScopeError(
            f"cannot read JSON file '{path}': {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise ApprovalScopeError(f"invalid JSON in '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise ApprovalScopeError(f"expected a JSON object in '{path}'")
    return data


def canonical_bytes(value: Any) -> bytes:
    """Return the deterministic UTF-8 JSON encoding used for signatures."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of the given bytes."""
    return hashlib.sha256(data).hexdigest()


def digest_id(hashes: dict[str, str] | None) -> str:
    """Return a stable identity string for a hash dictionary."""
    if not hashes:
        return ""
    return ";".join(f"{alg}:{hashes[alg]}" for alg in sorted(hashes))


def digest_text(hashes: dict[str, str] | None) -> str:
    """Render a hash dictionary for human-readable reports."""
    if not hashes:
        return "<unpinned digest>"
    return ", ".join(
        f"{alg}:{digest}" for alg, digest in sorted(hashes.items())
    )


def digest_match(
    left: dict[str, str] | None, right: dict[str, str] | None
) -> bool | None:
    """Compare two hash dictionaries.

    Return True when a shared algorithm has equal digests, False when
    pinned digests disagree and None when comparison is inconclusive
    (missing digests or no shared algorithm).
    """
    if not left or not right:
        return None
    common = set(left) & set(right)
    if not common:
        return None
    return any(
        str(left[alg]).lower() == str(right[alg]).lower() for alg in common
    )


def _coerce_hashes(raw: Any) -> dict[str, str]:
    """Normalize the hash spellings accepted in scope documents."""
    if raw is None:
        return {}
    if isinstance(raw, str):
        if ":" in raw:
            alg, digest = raw.split(":", 1)
            raw = {alg.strip(): digest.strip()}
        else:
            raw = {"sha256": raw}
    if not isinstance(raw, dict):
        raise ApprovalScopeError(f"expected a hash dictionary, got {raw!r}")
    return {str(alg): str(digest) for alg, digest in raw.items() if digest}


def normalize_fact(
    kind: str, ref: str, hashes: dict[str, str] | None = None
) -> dict[str, Any]:
    """Create a normalized {kind, ref, hashes} fact."""
    if not ref:
        raise ApprovalScopeError(f"{kind} fact is missing its identifier")
    return {"kind": kind, "ref": str(ref), "hashes": _coerce_hashes(hashes)}


def grant_fact(raw: dict[str, Any], kind: str) -> dict[str, Any]:
    """Normalize a material or layout grant/observation into a fact."""
    hashes = _coerce_hashes(
        raw.get("hashes") or raw.get("digests") or raw.get("digest")
    )
    if kind == KIND_LAYOUT:
        ref = (
            raw.get("layout_id")
            or raw.get("layout")
            or raw.get("id")
            or raw.get("ref")
            or raw.get("name")
        )
    else:
        ref = (
            raw.get("path")
            or raw.get("file")
            or raw.get("name")
            or raw.get("ref")
            or raw.get("source")
        )
    if isinstance(ref, dict):
        return grant_fact(ref, kind)
    if ref is None or ref == "":
        raise ApprovalScopeError(f"{kind} fact is missing its identifier")
    return normalize_fact(kind, str(ref), hashes)


def fact_covers(
    grant: dict[str, Any], observed: dict[str, Any]
) -> tuple[bool, str]:
    """Check whether an approved grant covers an observed fact.

    The basis is exact-digest, path-only, digest-mismatch or
    different-reference/different-kind.
    """
    if grant["kind"] != observed["kind"]:
        return False, "different-kind"
    if grant["ref"] != observed["ref"]:
        return False, "different-reference"
    match = digest_match(grant["hashes"], observed["hashes"])
    if match is True:
        return True, "exact-digest"
    if match is False:
        return False, "digest-mismatch"
    return True, "path-only"


# ---------------------------------------------------------------------------
# Bundle document normalization
# ---------------------------------------------------------------------------


def normalize_approval(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize one approval record and keep its signed body."""
    if not isinstance(raw, dict):
        raise ApprovalScopeError("approval must be a JSON object")
    approval_id = raw.get("approval_id") or raw.get("id")
    if not approval_id:
        raise ApprovalScopeError("approval is missing 'approval_id'")
    declared = raw.get("lines") or raw.get("applies_to_lines") or []
    if isinstance(declared, str):
        declared = [declared]
    body = {
        key: copy.deepcopy(value)
        for key, value in raw.items()
        if key != "signatures"
    }
    return {
        "approval_id": str(approval_id),
        "change_id": raw.get("change_id"),
        "approver": str(
            raw.get("approver")
            or raw.get("approver_name")
            or raw.get("signer")
            or "<unknown-approver>"
        ),
        "approver_keyid": raw.get("approver_keyid") or raw.get("keyid"),
        "issued_at": raw.get("issued_at") or raw.get("timestamp"),
        "summary": str(raw.get("summary") or raw.get("description") or ""),
        "declared_lines": [str(line) for line in declared],
        "materials": [
            grant_fact(material, KIND_MATERIAL)
            for material in (raw.get("materials") or [])
        ],
        "layouts": [
            grant_fact(layout, KIND_LAYOUT)
            for layout in (raw.get("layouts") or [])
        ],
        "signatures": copy.deepcopy(raw.get("signatures") or []),
        "body": body,
        "signature": {"status": "not_checked", "keyid": None, "error": None},
    }


def normalize_policy(raw: Any) -> list[dict[str, Any]]:
    """Normalize the explicit cross-line sharing permits."""
    if raw is None:
        return []
    data = load_json(raw)
    if not isinstance(data, dict):
        raise ApprovalScopeError("sharing policy must be a JSON object")
    permits_raw = data.get("permits") or data.get("sharing_permits") or []
    permits: list[dict[str, Any]] = []
    for index, entry in enumerate(permits_raw):
        if not isinstance(entry, dict):
            raise ApprovalScopeError(
                f"sharing permit #{index + 1} is not an object"
            )
        fact_raw = (
            entry.get("fact") if isinstance(entry.get("fact"), dict) else entry
        )
        kind = fact_raw.get("kind") or (
            KIND_LAYOUT if "layout_id" in fact_raw else KIND_MATERIAL
        )
        fact = grant_fact(fact_raw, kind)
        permit_id = (
            entry.get("permit_id") or entry.get("id") or f"permit-{index + 1}"
        )
        shared_lines = entry.get("lines")
        if shared_lines:
            line_set = {str(line) for line in shared_lines}
            sources, targets = line_set, line_set
        else:
            sources = (
                {str(entry["from_line"])} if entry.get("from_line") else set()
            )
            targets = {str(entry["to_line"])} if entry.get("to_line") else {"*"}
        permits.append(
            {
                "permit_id": str(permit_id),
                "fact": fact,
                "sources": sources,
                "targets": targets,
                "granted_by": entry.get("granted_by")
                or entry.get("approver")
                or "",
                "reason": entry.get("reason") or "",
            }
        )
    return permits


def normalize_item(raw: dict[str, Any], index: int) -> dict[str, Any]:
    """Normalize one package item and its source fact."""
    if not isinstance(raw, dict):
        raise ApprovalScopeError(f"package item #{index + 1} is not an object")
    item_id = raw.get("item_id") or raw.get("id") or f"item-{index + 1}"
    package = str(raw.get("package") or raw.get("package_path") or "")
    source_raw = (
        raw.get("source") if isinstance(raw.get("source"), dict) else raw
    )
    kind = raw.get("kind") or (
        KIND_LAYOUT if "layout_id" in source_raw else KIND_MATERIAL
    )
    fact = grant_fact(source_raw, kind)
    name = str(raw.get("name") or raw.get("member") or fact["ref"])
    return {
        "item_id": str(item_id),
        "package": package,
        "name": name,
        "fact": fact,
    }


def normalize_line(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize one build line (prerelease or formal/release)."""
    if not isinstance(raw, dict):
        raise ApprovalScopeError("build line must be a JSON object")
    line_id = raw.get("line_id") or raw.get("id")
    if not line_id:
        raise ApprovalScopeError("build line is missing 'line_id'")
    line_id = str(line_id)
    layout_raw = raw.get("layout")
    if isinstance(layout_raw, dict) and layout_raw:
        layout = grant_fact(layout_raw, KIND_LAYOUT)
    else:
        layout = normalize_fact(KIND_LAYOUT, f"layout-{line_id}")
    items_raw = raw.get("items")
    if items_raw is None:
        materials = raw.get("materials") or []
        items_raw = [
            {
                "path": material.get("path") or material.get("name"),
                "hashes": material.get("hashes") or material.get("digests"),
            }
            for material in materials
            if isinstance(material, dict)
        ]
    items = [
        normalize_item(item, index) for index, item in enumerate(items_raw)
    ]
    approval_ids = raw.get("approval_ids") or raw.get("approvals") or []
    if isinstance(approval_ids, str):
        approval_ids = [approval_ids]
    return {
        "line_id": line_id,
        "role": str(raw.get("role") or line_id),
        "label": str(raw.get("label") or ""),
        "layout": layout,
        "items": items,
        "approval_ids": [str(identifier) for identifier in approval_ids],
    }


def normalize_bundle(bundle: Any) -> dict[str, Any]:
    """Validate and normalize a review bundle mapping or manifest path."""
    if isinstance(bundle, (str, Path)):
        bundle = load_bundle(bundle)
    data = (
        load_json(bundle)
        if not isinstance(bundle, dict)
        else copy.deepcopy(bundle)
    )
    lines_raw = data.get("lines")
    if not isinstance(lines_raw, list) or not lines_raw:
        raise ApprovalScopeError(
            "review bundle requires a non-empty 'lines' list"
        )
    approvals_raw = data.get("approvals") or []
    if isinstance(approvals_raw, dict):
        approvals_raw = [approvals_raw]
    return {
        "change_id": data.get("change_id"),
        "lines": [normalize_line(line) for line in lines_raw],
        "approvals": [
            normalize_approval(approval) for approval in approvals_raw
        ],
        "sharing_policy": normalize_policy(data.get("sharing_policy")),
    }


def load_bundle(path: str | Path) -> dict[str, Any]:
    """Load a bundle manifest and resolve relative approval/policy refs."""
    manifest = load_json(path)
    base_dir = Path(path).resolve().parent
    approvals = manifest.get("approvals") or []
    if isinstance(approvals, (str, dict)):
        approvals = [approvals]
    resolved: list[Any] = []
    for reference in approvals:
        if isinstance(reference, str):
            resolved.append(load_json(base_dir / reference))
        elif isinstance(reference, dict) and isinstance(
            reference.get("path"), str
        ):
            resolved.append(load_json(base_dir / reference["path"]))
        else:
            resolved.append(reference)
    manifest["approvals"] = resolved
    policy = manifest.get("sharing_policy")
    if isinstance(policy, str):
        manifest["sharing_policy"] = load_json(base_dir / policy)
    elif isinstance(policy, dict) and isinstance(policy.get("path"), str):
        manifest["sharing_policy"] = load_json(base_dir / policy["path"])
    return manifest


# ---------------------------------------------------------------------------
# Approval signatures (offline, key-supplied verification)
# ---------------------------------------------------------------------------


def approval_signable_bytes(approval: dict[str, Any]) -> bytes:
    """Return the canonical bytes covered by an approval signature."""
    return canonical_bytes(approval.get("body", approval))


def sign_approval(approval: dict[str, Any], signer: Any) -> dict[str, Any]:
    """Sign an approval mapping with a securesystemslib signer.

    The signature is appended to the mapping's signatures list and also
    returned as a serialized signature dictionary.
    """
    body = {
        key: value for key, value in approval.items() if key != "signatures"
    }
    signature_dict = signer.sign(canonical_bytes(body)).to_dict()
    approval.setdefault("signatures", []).append(signature_dict)
    return signature_dict


def verify_approval_signature(
    approval: dict[str, Any], approver_keys: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Verify an approval signature against supplied offline public keys."""
    if not approver_keys:
        return {"status": "not_checked", "keyid": None, "error": None}
    signatures = approval.get("signatures") or []
    if not signatures:
        return {
            "status": "unsigned",
            "keyid": None,
            "error": "approval carries no signatures",
        }
    last_error = "no signature keyid matched a supplied verification key"
    for signature in signatures:
        keyid = signature.get("keyid")
        key_dict = approver_keys.get(keyid) if keyid else None
        if key_dict is None:
            last_error = f"no verification key for keyid '{keyid}'"
            continue
        try:
            key = Key.from_dict(str(keyid), copy.deepcopy(key_dict))
            parsed = Signature.from_dict(copy.deepcopy(signature))
            key.verify_signature(parsed, approval_signable_bytes(approval))
        except (
            KeyError,
            TypeError,
            ValueError,
            UnverifiedSignatureError,
        ) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            continue
        return {"status": "verified", "keyid": str(keyid), "error": None}
    return {"status": "invalid", "keyid": None, "error": last_error}


# ---------------------------------------------------------------------------
# Scope reconciliation
# ---------------------------------------------------------------------------


def make_finding(
    code: str,
    severity: str,
    line_id: str,
    message: str,
    item_id: str | None = None,
) -> dict[str, Any]:
    """Create a structured review finding."""
    finding = {
        "code": code,
        "severity": severity,
        "line_id": line_id,
        "message": message,
    }
    if item_id is not None:
        finding["item_id"] = item_id
    return finding


def find_permit(
    permits: list[dict[str, Any]],
    fact: dict[str, Any],
    to_line: str,
    from_line: str | None = None,
) -> dict[str, Any] | None:
    """Find an explicit sharing permit covering fact toward to_line."""
    for permit in permits:
        covered, _basis = fact_covers(permit["fact"], fact)
        if not covered:
            continue
        if (
            permit["targets"]
            and "*" not in permit["targets"]
            and to_line not in permit["targets"]
        ):
            continue
        if (
            from_line is not None
            and permit["sources"]
            and from_line not in permit["sources"]
        ):
            continue
        return permit
    return None


def name_digest_conflicts(lines: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect same-named facts pinned to different source digests."""
    index: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for line in lines:
        observations: list[tuple[str, dict[str, Any], str | None]] = [
            (KIND_LAYOUT, line["layout"], None)
        ]
        observations.extend(
            (KIND_MATERIAL, item["fact"], item["item_id"])
            for item in line["items"]
        )
        for kind, fact, item_id in observations:
            index.setdefault((kind, fact["ref"]), []).append(
                {
                    "line_id": line["line_id"],
                    "item_id": item_id,
                    "hashes": fact["hashes"],
                    "digest": digest_id(fact["hashes"]),
                }
            )
    conflicts = []
    for (kind, ref), occurrences in index.items():
        pinned = {
            occurrence["digest"]
            for occurrence in occurrences
            if occurrence["digest"]
        }
        if len(pinned) > 1:
            conflicts.append(
                {
                    "code": CODE_NAME_DIGEST_CONFLICT,
                    "kind": kind,
                    "ref": ref,
                    "occurrences": occurrences,
                }
            )
    return conflicts


def _usage_index(
    lines: list[dict[str, Any]],
) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Index exact facts by (kind, ref, digest identity) and using lines."""
    usage: dict[tuple[str, str, str], dict[str, Any]] = {}

    def index_fact(
        fact: dict[str, Any], line_id: str, item_id: str | None = None
    ) -> None:
        key = (fact["kind"], fact["ref"], digest_id(fact["hashes"]))
        entry = usage.setdefault(
            key, {"fact": fact, "lines": set(), "occurrences": []}
        )
        entry["lines"].add(line_id)
        entry["occurrences"].append({"line_id": line_id, "item_id": item_id})

    for line in lines:
        index_fact(line["layout"], line["line_id"])
        for item in line["items"]:
            index_fact(item["fact"], line["line_id"], item["item_id"])
    return usage


def _failure_explanation(  # noqa: PLR0913
    item: dict[str, Any],
    fact: dict[str, Any],
    same_name_digest: list[dict[str, Any]],
    exact_matches: list[dict[str, Any]],
    line: dict[str, Any],
    usage: dict[tuple[str, str, str], dict[str, Any]],
) -> tuple[list[str], str]:
    """Build reason codes and the explicit missing-attestation message."""
    coordinate = item["item_id"]
    observed = digest_text(fact["hashes"])
    role_word = (
        "formal/release"
        if line["role"] in ("release", "formal")
        else line["role"]
    )

    if same_name_digest:
        reasons = ["same_name_different_digest"]
        approved_bits = []
        for entry in same_name_digest:
            fact_key = (
                KIND_MATERIAL,
                fact["ref"],
                digest_id(entry["hashes"]),
            )
            other_lines = sorted(
                usage.get(fact_key, {}).get("lines", set()) - {line["line_id"]}
            )
            where = (
                f" (same digest observed on line(s): {', '.join(other_lines)})"
                if other_lines
                else ""
            )
            approved_bits.append(
                f"approval '{entry['approval_id']}' by {entry['approver']} "
                f"pins {digest_text(entry['hashes'])}{where}"
            )
        message = (
            f"{role_word} package item '{coordinate}' has no usable attestation: "
            f"the item source '{fact['ref']}' uses {observed}, but "
            + "; ".join(approved_bits)
            + ". The same-named file carries a different source digest, so "
            "the approval proves another source revision and cannot attest "
            "this item."
        )
        return reasons, message

    if exact_matches:
        reasons = ["cross_line_fact_not_permitted"]
        candidate = exact_matches[0]
        message = (
            f"{role_word} package item '{coordinate}' has no usable attestation: "
            f"approval '{candidate['approval_id']}' pins the exact source "
            f"{observed}, but that approval's layout scope does not include "
            f"line '{line['line_id']}' and no explicit sharing permit "
            "authorizes cross-line use of this fact."
        )
        return reasons, message

    return (
        ["material_not_covered"],
        f"{role_word} package item '{coordinate}' has no usable attestation: "
        "no referenced approval covers "
        f"'{fact['ref']}' at {observed}.",
    )


def _ledger_entries(  # noqa: PLR0913
    item: dict[str, Any],
    fact: dict[str, Any],
    line_id: str,
    usage: dict[tuple[str, str, str], dict[str, Any]],
    chosen: dict[str, Any] | None,
    permit: dict[str, Any] | None,
    permits: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Record directed cross-line fact reliances and their permission."""
    key = (fact["kind"], fact["ref"], digest_id(fact["hashes"]))
    usage_entry = usage.get(key)
    if not usage_entry:
        return []
    entries = []
    for native_line in sorted(usage_entry["lines"] - {line_id}):
        permitted = False
        basis = "none"
        permit_id = None
        if chosen is not None and chosen.get("layout_covered"):
            permitted = True
            basis = "approval-scope"
        else:
            matching = find_permit(
                permits, fact, line_id, from_line=native_line
            )
            if matching is None and permit is not None:
                matching = permit
            if matching is not None:
                permitted = True
                basis = "explicit-permit"
                permit_id = matching["permit_id"]
        entries.append(
            {
                "fact": fact,
                "from_line": native_line,
                "to_line": line_id,
                "item_id": item["item_id"],
                "permitted": permitted,
                "basis": basis,
                "permit_id": permit_id,
            }
        )
    return entries


def _evaluate_item(  # noqa: PLR0913, C901, PLR0912
    item: dict[str, Any],
    line: dict[str, Any],
    layout_scope: dict[str, bool],
    approvals_by_id: dict[str, dict[str, Any]],
    permits: list[dict[str, Any]],
    usage: dict[tuple[str, str, str], dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Evaluate one package item against approvals and sharing permits."""
    fact = item["fact"]
    line_id = line["line_id"]
    referenced = line["approval_ids"] or list(approvals_by_id)

    exact_matches: list[dict[str, Any]] = []
    same_name_digest: list[dict[str, Any]] = []
    for approval_id in referenced:
        approval = approvals_by_id.get(approval_id)
        if approval is None:
            continue
        layout_covered = layout_scope.get(approval_id, False)
        for grant in approval["materials"]:
            if grant["ref"] != fact["ref"]:
                continue
            _covered, basis = fact_covers(grant, fact)
            if basis in ("exact-digest", "path-only"):
                exact_matches.append(
                    {
                        "approval_id": approval_id,
                        "grant": grant,
                        "basis": basis,
                        "layout_covered": layout_covered,
                    }
                )
            elif basis == "digest-mismatch":
                same_name_digest.append(
                    {
                        "approval_id": approval_id,
                        "approver": approval["approver"],
                        "hashes": grant["hashes"],
                    }
                )

    chosen: dict[str, Any] | None = None
    permit: dict[str, Any] | None = None
    status = ITEM_WITHOUT_PROOF
    match_basis = None

    if exact_matches:
        scope_matches = [
            match for match in exact_matches if match["layout_covered"]
        ]
        if scope_matches:
            chosen = sorted(
                scope_matches,
                key=lambda match: 0 if match["basis"] == "exact-digest" else 1,
            )[0]
            status = ITEM_USABLE
            match_basis = f"approval-scope:{chosen['basis']}"
        else:
            for candidate in exact_matches:
                permit = find_permit(permits, fact, line_id)
                if permit is not None:
                    chosen = candidate
                    status = ITEM_SHARED_PERMITTED
                    match_basis = f"explicit-permit:{permit['permit_id']}"
                    break

    findings: list[dict[str, Any]] = []
    reasons: list[str] = []
    message = ""
    if status == ITEM_USABLE:
        message = (
            f"item '{item['item_id']}' is covered by approval "
            f"'{chosen['approval_id']}' ({chosen['basis']}) within the "
            "line's approved layout scope"
        )
    elif status == ITEM_SHARED_PERMITTED:
        message = (
            f"item '{item['item_id']}' matches approval "
            f"'{chosen['approval_id']}' at the exact digest and the "
            "cross-line fact is explicitly permitted by sharing permit "
            f"'{permit['permit_id']}'"
        )
    else:
        reasons, message = _failure_explanation(
            item, fact, same_name_digest, exact_matches, line, usage
        )
        findings.append(
            make_finding(
                CODE_ITEM_WITHOUT_PROOF,
                SEVERITY_ERROR,
                line_id,
                message,
                item["item_id"],
            )
        )

    ledger = _ledger_entries(
        item, fact, line_id, usage, chosen, permit, permits
    )
    result = {
        "item_id": item["item_id"],
        "package": item["package"],
        "name": item["name"],
        "fact": fact,
        "status": status,
        "approval_id": chosen["approval_id"] if chosen else None,
        "match_basis": match_basis,
        "permit_id": permit["permit_id"] if permit else None,
        "approved_same_name_digests": same_name_digest,
        "reasons": reasons,
        "message": message,
    }
    return result, findings, ledger


def _evaluate_line(  # noqa: C901
    line: dict[str, Any],
    approvals_by_id: dict[str, dict[str, Any]],
    permits: list[dict[str, Any]],
    usage: dict[tuple[str, str, str], dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    """Evaluate layout scope, approval bindings and all line items."""
    findings: list[dict[str, Any]] = []
    ledger: list[dict[str, Any]] = []
    referenced = line["approval_ids"] or list(approvals_by_id)
    bindings: list[dict[str, Any]] = []
    layout_scope: dict[str, bool] = {}

    for approval_id in referenced:
        approval = approvals_by_id.get(approval_id)
        if approval is None:
            layout_scope[approval_id] = False
            findings.append(
                make_finding(
                    CODE_UNKNOWN_APPROVAL,
                    SEVERITY_ERROR,
                    line["line_id"],
                    f"line '{line['line_id']}' references approval "
                    f"'{approval_id}', which is not present in the bundle",
                )
            )
            continue

        signature = approval["signature"]
        if signature["status"] == "invalid":
            findings.append(
                make_finding(
                    CODE_SIGNATURE_INVALID,
                    SEVERITY_ERROR,
                    line["line_id"],
                    f"approval '{approval_id}' from {approval['approver']} "
                    f"has an invalid signature: {signature['error']}",
                )
            )
        elif signature["status"] == "unsigned":
            findings.append(
                make_finding(
                    CODE_SIGNATURE_UNSIGNED,
                    SEVERITY_WARNING,
                    line["line_id"],
                    f"approval '{approval_id}' from {approval['approver']} "
                    "carries no signature",
                )
            )
        elif signature["status"] == "not_checked":
            findings.append(
                make_finding(
                    CODE_SIGNATURE_UNCHECKED,
                    SEVERITY_INFO,
                    line["line_id"],
                    f"approval '{approval_id}' from {approval['approver']} "
                    "was not signature-checked (pass --key to verify)",
                )
            )

        layout_covered = False
        layout_basis = None
        for grant in approval["layouts"]:
            covered, basis = fact_covers(grant, line["layout"])
            if covered:
                layout_covered = True
                layout_basis = basis
                break
        layout_scope[approval_id] = layout_covered

        if not layout_covered:
            approved_layouts = (
                "; ".join(
                    f"{grant['ref']} [{digest_id(grant['hashes']) or 'unpinned'}]"
                    for grant in approval["layouts"]
                )
                or "<none declared>"
            )
            findings.append(
                make_finding(
                    CODE_LAYOUT_OUT_OF_SCOPE,
                    SEVERITY_ERROR,
                    line["line_id"],
                    f"line '{line['line_id']}' uses layout "
                    f"'{line['layout']['ref']}' "
                    f"[{digest_id(line['layout']['hashes']) or 'unpinned'}] "
                    f"but approval '{approval_id}' ({approval['approver']}) "
                    f"covers layout set: {approved_layouts}",
                )
            )

        if (
            approval["declared_lines"]
            and line["line_id"] not in approval["declared_lines"]
        ):
            findings.append(
                make_finding(
                    CODE_LINE_NOT_DECLARED,
                    SEVERITY_WARNING,
                    line["line_id"],
                    f"approval '{approval_id}' declares build lines "
                    f"{approval['declared_lines']}; line '{line['line_id']}' "
                    "is not among them",
                )
            )

        bindings.append(
            {
                "approval_id": approval_id,
                "approver": approval["approver"],
                "approver_keyid": approval["approver_keyid"]
                or signature.get("keyid"),
                "signature_status": signature["status"],
                "signature_keyid": signature.get("keyid"),
                "declared_lines": approval["declared_lines"],
                "layout_covered": layout_covered,
                "layout_basis": layout_basis,
                "approved_materials": approval["materials"],
                "approved_layouts": approval["layouts"],
            }
        )

    item_results: list[dict[str, Any]] = []
    for item in line["items"]:
        result, item_findings, item_ledger = _evaluate_item(
            item, line, layout_scope, approvals_by_id, permits, usage
        )
        item_results.append(result)
        findings.extend(item_findings)
        ledger.extend(item_ledger)

    has_error = any(
        finding["severity"] == SEVERITY_ERROR for finding in findings
    )
    line_report = {
        "line_id": line["line_id"],
        "role": line["role"],
        "label": line["label"],
        "status": STATUS_FAIL if has_error else STATUS_PASS,
        "layout": line["layout"],
        "approval_ids": referenced,
        "bindings": bindings,
        "items": item_results,
        "findings": findings,
    }
    return line_report, findings, ledger


def _approval_summary(approval: dict[str, Any]) -> dict[str, Any]:
    """Project an internal approval into the public report."""
    return {
        "approval_id": approval["approval_id"],
        "change_id": approval["change_id"],
        "approver": approval["approver"],
        "approver_keyid": approval["approver_keyid"]
        or approval["signature"]["keyid"],
        "issued_at": approval["issued_at"],
        "declared_lines": approval["declared_lines"],
        "signature_status": approval["signature"]["status"],
        "signature_keyid": approval["signature"]["keyid"],
        "materials": approval["materials"],
        "layouts": approval["layouts"],
    }


def _build_verdict(
    line_reports: list[dict[str, Any]],
    error_count: int,
) -> str:
    """Return the one-line audit verdict."""
    missing = [
        item
        for line_report in line_reports
        for item in line_report["items"]
        if item["status"] == ITEM_WITHOUT_PROOF
    ]
    if missing:
        coordinates = ", ".join(item["item_id"] for item in missing)
        return (
            f"FAIL: {len(missing)} package item(s) lack usable attestation: "
            f"{coordinates}"
        )
    if error_count:
        return (
            "FAIL: approval scope reconciliation found "
            f"{error_count} error finding(s)"
        )
    return (
        "PASS: approval sharing scope reconciled across "
        f"{len(line_reports)} build line(s)"
    )


def review_approval_sharing(
    bundle: dict[str, Any] | str | Path,
    approver_keys: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Reconcile approval scope and cross-line sharing for a bundle.

    Arguments:
        bundle: A normalized bundle mapping or a path to a bundle JSON
            manifest.
        approver_keys: Optional mapping of keyid to securesystemslib
            public key dictionaries used to verify approval signatures.

    Returns:
        A JSON-serializable report with per-line bindings, per-item
        attestation states, a sharing ledger, name/digest conflicts and
        structured findings.
    """
    data = normalize_bundle(bundle)
    keys = approver_keys or {}
    approvals_by_id = {
        approval["approval_id"]: approval for approval in data["approvals"]
    }
    for approval in data["approvals"]:
        approval["signature"] = verify_approval_signature(approval, keys)

    usage = _usage_index(data["lines"])
    conflicts = name_digest_conflicts(data["lines"])

    line_reports: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    ledger: list[dict[str, Any]] = []
    for line in data["lines"]:
        line_report, findings, entries = _evaluate_line(
            line, approvals_by_id, data["sharing_policy"], usage
        )
        line_reports.append(line_report)
        all_findings.extend(findings)
        ledger.extend(entries)

    item_results = [
        item for line_report in line_reports for item in line_report["items"]
    ]
    error_count = sum(
        1 for finding in all_findings if finding["severity"] == SEVERITY_ERROR
    )
    warning_count = sum(
        1 for finding in all_findings if finding["severity"] == SEVERITY_WARNING
    )
    info_count = sum(
        1 for finding in all_findings if finding["severity"] == SEVERITY_INFO
    )
    report_status = STATUS_FAIL if error_count else STATUS_PASS

    return {
        "schema": SCHEMA_VERSION,
        "change_id": data["change_id"],
        "status": report_status,
        "verdict": _build_verdict(line_reports, error_count),
        "summary": {
            "lines": len(data["lines"]),
            "lines_passed": sum(
                line_report["status"] == STATUS_PASS
                for line_report in line_reports
            ),
            "lines_failed": sum(
                line_report["status"] == STATUS_FAIL
                for line_report in line_reports
            ),
            "approvals": len(data["approvals"]),
            "approvals_signature_verified": sum(
                approval["signature"]["status"] == "verified"
                for approval in data["approvals"]
            ),
            "items": len(item_results),
            "items_usable": sum(
                item["status"] == ITEM_USABLE for item in item_results
            ),
            "items_shared_permitted": sum(
                item["status"] == ITEM_SHARED_PERMITTED for item in item_results
            ),
            "items_without_attestation": sum(
                item["status"] == ITEM_WITHOUT_PROOF for item in item_results
            ),
            "cross_line_fact_reliances": len(ledger),
            "cross_line_facts_permitted": sum(
                entry["permitted"] for entry in ledger
            ),
            "name_digest_conflicts": len(conflicts),
            "findings_error": error_count,
            "findings_warning": warning_count,
            "findings_info": info_count,
        },
        "approvals": [
            _approval_summary(approval) for approval in data["approvals"]
        ],
        "lines": line_reports,
        "sharing_ledger": ledger,
        "name_digest_conflicts": conflicts,
        "findings": all_findings,
    }


# ---------------------------------------------------------------------------
# Human-readable output
# ---------------------------------------------------------------------------


def render_text(  # noqa: C901, PLR0912, PLR0915
    report: dict[str, Any],
) -> str:
    """Render the reconciliation report as a readable offline audit text."""
    output: list[str] = []
    output.append("in-toto approval-scope offline review")
    output.append(f"schema: {report['schema']}")
    if report.get("change_id"):
        output.append(f"change: {report['change_id']}")
    output.append(f"verdict: {report['verdict']}")
    output.append("")
    output.append("Approvals (who approved which material and layout set):")
    for approval in report["approvals"]:
        keyid = (
            approval.get("approver_keyid")
            or approval.get("signature_keyid")
            or "-"
        )
        output.append(
            f"  - {approval['approval_id']}: approver={approval['approver']} "
            f"keyid={keyid} signature={approval['signature_status']}"
        )
        if approval.get("issued_at"):
            output.append(f"    issued_at: {approval['issued_at']}")
        if approval.get("declared_lines"):
            output.append(
                "    declared lines: " + ", ".join(approval["declared_lines"])
            )
        output.extend(
            [
                f"    material: {material['ref']} "
                f"[{digest_text(material['hashes'])}]"
                for material in approval["materials"]
            ]
        )
        output.extend(
            [
                f"    layout:   {layout['ref']} "
                f"[{digest_text(layout['hashes'])}]"
                for layout in approval["layouts"]
            ]
        )
    output.append("")

    item_tags = {
        ITEM_USABLE: "USABLE",
        ITEM_SHARED_PERMITTED: "SHARED-PERMITTED",
        ITEM_WITHOUT_PROOF: "MISSING USABLE ATTESTATION",
    }
    for line_report in report["lines"]:
        title = line_report["line_id"]
        if (
            line_report["role"]
            and line_report["role"] != line_report["line_id"]
        ):
            title += f" ({line_report['role']})"
        if line_report.get("label"):
            title += f" - {line_report['label']}"
        output.append(f"Build line {title} - {line_report['status'].upper()}")
        output.append(
            f"  layout used: {line_report['layout']['ref']} "
            f"[{digest_text(line_report['layout']['hashes'])}]"
        )
        for binding in line_report["bindings"]:
            state = "COVERED" if binding["layout_covered"] else "NOT COVERED"
            basis = (
                f" via {binding['layout_basis']}"
                if binding["layout_covered"] and binding.get("layout_basis")
                else ""
            )
            output.append(
                f"  approval {binding['approval_id']} by "
                f"{binding['approver']} (signature "
                f"{binding['signature_status']}): layout {state}{basis}"
            )
        for item in line_report["items"]:
            tag = item_tags[item["status"]]
            output.append(
                f"    [{tag}] {item['item_id']} "
                f"[{digest_text(item['fact']['hashes'])}]"
            )
            if item.get("approval_id"):
                output.append(
                    f"        proof: approval {item['approval_id']} / "
                    f"{item.get('match_basis')}"
                )
            if item.get("permit_id"):
                output.append(f"        sharing permit: {item['permit_id']}")
            if item["status"] == ITEM_WITHOUT_PROOF:
                output.append(f"        -> {item['message']}")
        output.append("")

    output.append(
        "Cross-line sharing ledger (only explicitly permitted facts may cross):"
    )
    if report["sharing_ledger"]:
        for entry in report["sharing_ledger"]:
            flag = "PERMITTED" if entry["permitted"] else "NOT PERMITTED"
            via = entry.get("permit_id") or entry.get("basis") or "none"
            output.append(
                f"  [{flag}] {entry['fact']['kind']} {entry['fact']['ref']} "
                f"[{digest_text(entry['fact']['hashes'])}] "
                f"{entry['from_line']} -> {entry['to_line']} "
                f"(basis={via}, item={entry.get('item_id')})"
            )
    else:
        output.append("  (no exact-digest fact is shared across lines)")
    output.append("")

    output.append("Same-name / different-source-digest conflicts:")
    if report["name_digest_conflicts"]:
        for conflict in report["name_digest_conflicts"]:
            occurrences = "; ".join(
                f"{occurrence['line_id']}={digest_text(occurrence['hashes'])}"
                for occurrence in conflict["occurrences"]
            )
            output.append(
                f"  - {conflict['kind']} '{conflict['ref']}': {occurrences}"
            )
    else:
        output.append("  (none)")
    output.append("")

    output.append("Findings:")
    if report["findings"]:
        for finding in report["findings"]:
            location = finding["line_id"]
            if finding.get("item_id"):
                location += f"/{finding['item_id']}"
            output.append(
                f"  [{finding['severity'].upper()}] {finding['code']} "
                f"({location}): {finding['message']}"
            )
    else:
        output.append("  (none)")
    output.append("")
    output.append(f"Conclusion: {report['verdict']}")
    return NEWLINE.join(output)


def format_report(report: dict[str, Any], fmt: str = "text") -> str:
    """Render the report as text or a JSON string."""
    if fmt == "json":
        return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False)
    return render_text(report)


# ---------------------------------------------------------------------------
# Adapters for native in-toto metadata objects
# ---------------------------------------------------------------------------


def _payload(obj: Any) -> Any:
    """Unwrap a Metadata/Metablock/Envelope container to its payload."""
    if hasattr(obj, "get_payload"):
        try:
            return obj.get_payload()
        except Exception:  # noqa: BLE001
            return obj
    if hasattr(obj, "signed"):
        return obj.signed
    return obj


def facts_from_link(link: Any) -> list[dict[str, Any]]:
    """Extract normalized material facts from a Link, Metadata or dict."""
    payload = _payload(link)
    materials = getattr(payload, "materials", None)
    if materials is None and isinstance(payload, dict):
        materials = payload.get("materials", {})
    return [
        normalize_fact(
            KIND_MATERIAL,
            str(path),
            dict(hashes) if isinstance(hashes, dict) else {},
        )
        for path, hashes in (materials or {}).items()
    ]


def layout_fact_from_layout(
    layout: Any, layout_id: str | None = None
) -> dict[str, Any]:
    """Build a layout fact whose digest covers the canonical layout bytes."""
    payload = _payload(layout)
    signable = getattr(payload, "signable_bytes", None)
    if callable(signable):
        layout_digest = sha256_hex(signable())
    elif isinstance(payload, dict):
        layout_digest = sha256_hex(canonical_bytes(payload))
    else:
        layout_digest = sha256_hex(
            canonical_bytes(getattr(payload, "__dict__", {}))
        )
    ref = layout_id or f"layout-{layout_digest[:12]}"
    return normalize_fact(KIND_LAYOUT, ref, {"sha256": layout_digest})


# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for the offline approval-scope review."""
    parser = argparse.ArgumentParser(
        prog="in-toto-approval-scope",
        description=(
            "Offline scope check for an approval shared between build "
            "lines. Verifies who approved which materials and layout set, "
            "enforces explicit cross-line sharing permits and reports "
            "release package items without usable attestation."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "EXAMPLE:"
            + NEWLINE
            + "  python -m in_toto.approval_scope --bundle bundle.json "
            + "--key approver-public.pem --format text"
        ),
    )
    parser.add_argument(
        "--bundle",
        required=True,
        metavar="<path>",
        help="path to the review bundle JSON manifest (lines, approvals, "
        "sharing policy).",
    )
    parser.add_argument(
        "--key",
        dest="keys",
        nargs="*",
        default=[],
        metavar="<pem>",
        help="public key PEM file(s) used to verify approval signatures.",
    )
    parser.add_argument(
        "--output",
        metavar="<path>",
        help="write the full JSON report to this file.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="output format for stdout (default: text).",
    )
    parser.add_argument(*VERBOSE_ARGS, **VERBOSE_KWARGS)
    parser.add_argument(*QUIET_ARGS, **QUIET_KWARGS)
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    LOG.setLevelVerboseOrQuiet(args.verbose, args.quiet)
    try:
        bundle = load_bundle(args.bundle)
        approver_keys: dict[str, dict[str, Any]] = {}
        for key_path in args.keys:
            key = load_public_key_from_file(key_path)
            approver_keys[str(key["keyid"])] = key
        report = review_approval_sharing(bundle, approver_keys)
    except Exception as exc:  # noqa: BLE001
        LOG.error("(in-toto-approval-scope) %s: %s", type(exc).__name__, exc)
        return 1

    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False),
            encoding="utf-8",
        )

    if args.format == "json":
        print(format_report(report, "json"))
    else:
        print(render_text(report))
    return 0 if report["status"] == STATUS_PASS else 1


if __name__ == "__main__":
    raise SystemExit(main())
