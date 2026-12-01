"""
Offline license-follow review for CFB (Compound File Binary) streams.

Scenario addressed by this module
---------------------------------

A published report (an explicit release) grants permission to use one CFB
stream identified by its directory location in that release.  A later version
moves the same content into another storage whose ownership is independent.

This module implements an offline review interface (library API + CLI) that
decides, for every occurrence of the licensed content in a reviewed artifact,
whether the permission follows the stream.  The decision always explains the
three anchors required by the review:

1. the explicit published release (bundle field published.release);
2. the original directory location of the licensed stream in that release
   (published.original_path);
3. the explicit owner approval of the storage that now hosts the occurrence
   (the approvals block together with the ownership registry).

The engine also distinguishes two topologies that a content hash alone cannot
tell apart:

* duplicate -- the same bytes appear twice because the original location still
  holds the stream while another copy exists (copy / shared content);
* moved -- the original directory slot is absent or repurposed and the
  identical content now lives at a new location (a genuine relocation).

Only sources whose license is actually established are returned in
ReviewReport.licensed_sources; every other occurrence is reported with
machine-readable blockers and a human-readable explanation.

The review is fully offline: inputs are local CFB files plus a JSON bundle
(see LICENSE_REVIEW.md for the schema and the worked demo).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import olefile


SCHEMA_VERSION = "cfb-license-review/1"
BUNDLE_SCHEMA_VERSION = "cfb-license-review-bundle/1"

KIND_ANCHOR = "anchor"
KIND_UNCHANGED = "unchanged"
KIND_MOVED = "moved"
KIND_DUPLICATE = "duplicate"
KIND_MISSING = "missing"

ROLE_GRANT_ANCHOR = "published_grant_anchor"
ROLE_ORIGINAL_LOCATION = "original_location"
ROLE_RELOCATED = "relocated"
ROLE_DUPLICATE = "duplicate"

CONTEXT_PUBLISHED = "published_anchor"
CONTEXT_TARGET = "target_occurrence"

_APPROVED_DECISIONS = {"approved", "approve", "granted", "allow", "allowed", "yes"}

_REASON_TEXT = {
    "missing_explicit_owner_approval": "缺少独立 storage 拥有者的明确批准",
    "no_matching_owner_approval": "没有批准同时满足 owner、storage 范围、内容、原位置与发布版绑定",
    "approval_decision_not_approved": "批准记录的决定不是 approved",
    "approval_revoked": "批准已被撤销",
    "approval_expired": "批准已过有效期",
    "approval_not_yet_valid": "批准尚未到生效时间",
    "approval_owner_mismatch": "批准作出者不是该 storage 的归属 owner",
    "approval_storage_mismatch": "批准的 storage 范围不覆盖候选位置",
    "approval_content_mismatch": "批准绑定的内容哈希与候选流不一致",
    "approval_source_path_mismatch": "批准绑定的目录原位置与发布锚点不一致",
    "approval_release_mismatch": "批准绑定的发布版与明确发布版不一致",
    "approval_target_release_mismatch": "批准绑定的目标版本与受审版本不一致",
    "original_location_ownership_changed": "目录原位置所在 storage 的归属已变更为独立 owner",
}


class LicenseReviewError(Exception):
    """Base class for offline review failures."""


class BundleError(LicenseReviewError):
    """The review bundle or one of its referenced artifacts is invalid."""


class GrantAnchorError(LicenseReviewError):
    """The published grant anchor (release/path/content) cannot be resolved."""


def normalize_path(value: Union[str, Sequence[str], None]) -> Tuple[str, ...]:
    """Normalize a CFB path (slash-separated string or component list)."""
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        parts = [str(part).strip() for part in value]
    else:
        parts = str(value).replace("\\", "/").split("/")
        parts = [part.strip() for part in parts]
    return tuple(part for part in parts if part)


def path_text(parts: Sequence[str]) -> str:
    return "/".join(parts)


def path_key(parts: Sequence[str]) -> str:
    """Case-insensitive path key, matching CFB name comparison semantics."""
    return "/".join(str(part).lower() for part in parts)


def path_is_prefix(prefix: Sequence[str], parts: Sequence[str]) -> bool:
    prefix_key = [str(part).lower() for part in prefix]
    parts_key = [str(part).lower() for part in parts]
    return len(prefix_key) <= len(parts_key) and parts_key[: len(prefix_key)] == prefix_key


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_datetime(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _resolve_artifact(base_dir: Optional[Path], reference: str) -> Path:
    candidate = Path(reference).expanduser()
    if not candidate.is_absolute() and base_dir is not None:
        candidate = base_dir / candidate
    return candidate


@dataclass(frozen=True)
class StreamRecord:
    """One stream found in a CFB container."""

    path: str
    parts: Tuple[str, ...]
    name: str
    size: int
    sha256: str


@dataclass
class CfbInventory:
    artifact: Path
    streams: List[StreamRecord] = field(default_factory=list)
    storages: List[str] = field(default_factory=list)
    entry_types: Dict[str, int] = field(default_factory=dict)


def inspect_cfb(artifact: Union[str, Path]) -> CfbInventory:
    """Enumerate every stream/storage in a CFB file and hash stream bytes."""
    path = Path(artifact)
    if not path.is_file():
        raise BundleError("CFB artifact does not exist: %s" % path)
    inventory = CfbInventory(artifact=path)
    try:
        with olefile.OleFileIO(str(path)) as ole:
            for components in ole.listdir(streams=True):
                parts = tuple(str(component) for component in components)
                data = ole.openstream(list(parts)).read()
                inventory.streams.append(
                    StreamRecord(
                        path=path_text(parts),
                        parts=parts,
                        name=parts[-1] if parts else "",
                        size=len(data),
                        sha256=sha256_bytes(data),
                    )
                )
                inventory.entry_types[path_key(parts)] = olefile.STGTY_STREAM
            for components in ole.listdir(streams=False, storages=True):
                parts = tuple(str(component) for component in components)
                inventory.storages.append(path_text(parts))
                inventory.entry_types[path_key(parts)] = olefile.STGTY_STORAGE
    except LicenseReviewError:
        raise
    except Exception as exc:
        raise BundleError("cannot read CFB artifact %s: %s" % (path, exc)) from exc
    return inventory


def find_stream(inventory: CfbInventory, target_parts: Sequence[str]) -> Optional[StreamRecord]:
    target = path_key(target_parts)
    for record in inventory.streams:
        if path_key(record.parts) == target:
            return record
    return None


@dataclass(frozen=True)
class OwnershipRule:
    storage: Tuple[str, ...]
    owner: str


def parse_ownership(raw: Any) -> List[OwnershipRule]:
    """Parse the ownership block (list of mappings or path->owner dict)."""
    rules: List[OwnershipRule] = []
    if not raw:
        return rules
    if isinstance(raw, dict):
        items = [(storage, owner) for storage, owner in raw.items()]
    elif isinstance(raw, list):
        items = []
        for entry in raw:
            if not isinstance(entry, dict):
                raise BundleError("ownership entries must be objects: %r" % (entry,))
            storage = entry.get("storage") or entry.get("path") or entry.get("storage_path")
            owner = entry.get("owner") or entry.get("owner_id")
            items.append((storage, owner))
    else:
        raise BundleError("ownership must be a list or an object")
    for storage, owner in items:
        storage_parts = normalize_path(storage)
        owner_text = str(owner).strip() if owner is not None else ""
        if not storage_parts or not owner_text:
            raise BundleError("ownership rule needs both storage and owner: %r" % ((storage, owner),))
        rules.append(OwnershipRule(storage=storage_parts, owner=owner_text))
    rules.sort(key=lambda rule: len(rule.storage), reverse=True)
    return rules


def resolve_owner(parts: Sequence[str], rules: Sequence[OwnershipRule]) -> Optional[str]:
    """Longest matching ownership prefix for a stream path."""
    for rule in rules:
        if path_is_prefix(rule.storage, parts):
            return rule.owner
    return None


@dataclass
class Approval:
    approval_id: str
    decision: str
    owner: Optional[str]
    storage: Optional[Tuple[str, ...]]
    published_release: Optional[str]
    source_path: Optional[Tuple[str, ...]]
    content_sha256: Optional[str]
    target_release: Optional[str]
    scope: List[str]
    issued_at: Optional[str]
    valid_from: Optional[str]
    expires_at: Optional[str]
    note: str
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Approval":
        if not isinstance(data, dict):
            raise BundleError("each approval must be an object")
        approval_id = data.get("approval_id") or data.get("id")
        if not approval_id:
            raise BundleError("approval is missing approval_id: %r" % (data,))
        scope = data.get("scope") or []
        if isinstance(scope, str):
            scope = [scope]
        return cls(
            approval_id=str(approval_id),
            decision=str(data.get("decision", "")).strip(),
            owner=(str(data["owner"]).strip() if data.get("owner") else None),
            storage=normalize_path(data.get("storage") or data.get("storage_path")),
            published_release=(str(data["published_release"]).strip()
                               if data.get("published_release") is not None else None),
            source_path=normalize_path(data.get("source_path") or data.get("original_path")),
            content_sha256=(str(data["content_sha256"]).strip().lower()
                            if data.get("content_sha256") else None),
            target_release=(str(data["target_release"]).strip()
                            if data.get("target_release") is not None else None),
            scope=[str(item) for item in scope],
            issued_at=(str(data["issued_at"]) if data.get("issued_at") else None),
            valid_from=(str(data["valid_from"]) if data.get("valid_from") else None),
            expires_at=(str(data["expires_at"]) if data.get("expires_at") else None),
            note=str(data.get("note", "")),
            raw=dict(data),
        )

    @property
    def is_approved(self) -> bool:
        return self.decision.lower() in _APPROVED_DECISIONS and not self.raw.get("revoked")

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.raw)


def evaluate_approval(
    approval: Approval,
    *,
    candidate_parts: Sequence[str],
    candidate_owner: Optional[str],
    candidate_hash: str,
    anchor_release: str,
    anchor_parts: Sequence[str],
    target_release: Optional[str],
    now: datetime,
) -> Tuple[bool, List[str]]:
    """Return (covers, failure_codes) for one approval and one occurrence."""
    failures: List[str] = []
    if approval.decision.lower() not in _APPROVED_DECISIONS:
        failures.append("approval_decision_not_approved")
    if approval.raw.get("revoked"):
        failures.append("approval_revoked")
    valid_from = _parse_datetime(approval.valid_from)
    expires_at = _parse_datetime(approval.expires_at)
    if valid_from is not None and now < valid_from:
        failures.append("approval_not_yet_valid")
    if expires_at is not None and now > expires_at:
        failures.append("approval_expired")
    if approval.owner and (candidate_owner is None
                           or approval.owner.lower() != candidate_owner.lower()):
        failures.append("approval_owner_mismatch")
    if approval.storage and not path_is_prefix(approval.storage, candidate_parts):
        failures.append("approval_storage_mismatch")
    if approval.content_sha256 and approval.content_sha256 != candidate_hash.lower():
        failures.append("approval_content_mismatch")
    if approval.source_path and path_key(approval.source_path) != path_key(anchor_parts):
        failures.append("approval_source_path_mismatch")
    if approval.published_release and approval.published_release != str(anchor_release):
        failures.append("approval_release_mismatch")
    if (
        approval.target_release
        and target_release is not None
        and approval.target_release != str(target_release)
    ):
        failures.append("approval_target_release_mismatch")
    return (not failures, failures)


def _reason_sentence(codes: Sequence[str]) -> str:
    seen: List[str] = []
    for code in codes:
        text = _REASON_TEXT.get(code, code)
        if text not in seen:
            seen.append(text)
    return "；".join(seen)


def _approval_checks(
    approvals: Sequence[Approval],
    *,
    candidate_parts: Sequence[str],
    candidate_owner: Optional[str],
    candidate_hash: str,
    anchor_release: str,
    anchor_parts: Sequence[str],
    target_release: Optional[str],
    now: datetime,
) -> Tuple[Optional[Approval], List[Dict[str, Any]], List[str]]:
    checks: List[Dict[str, Any]] = []
    covering: Optional[Approval] = None
    all_failures: List[str] = []
    for approval in approvals:
        covers, failures = evaluate_approval(
            approval,
            candidate_parts=candidate_parts,
            candidate_owner=candidate_owner,
            candidate_hash=candidate_hash,
            anchor_release=anchor_release,
            anchor_parts=anchor_parts,
            target_release=target_release,
            now=now,
        )
        checks.append({
            "approval_id": approval.approval_id,
            "covers": covers,
            "failure_codes": failures,
            "reasons": [_REASON_TEXT.get(code, code) for code in failures],
        })
        if covers and covering is None:
            covering = approval
        all_failures.extend(failures)
    return covering, checks, all_failures


@dataclass
class SourceVerdict:
    context: str
    artifact: str
    artifact_name: str
    release: Optional[str]
    path: str
    parts: Tuple[str, ...]
    storage: str
    owner: Optional[str]
    size: int
    sha256: str
    role: str
    topology_kind: str
    licensed: bool
    basis: List[str] = field(default_factory=list)
    blockers: List[str] = field(default_factory=list)
    approval_id: Optional[str] = None
    approval_checks: List[Dict[str, Any]] = field(default_factory=list)
    explanation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "context": self.context,
            "artifact": self.artifact,
            "artifact_name": self.artifact_name,
            "release": self.release,
            "path": self.path,
            "path_parts": list(self.parts),
            "storage": self.storage,
            "owner": self.owner,
            "size": self.size,
            "sha256": self.sha256,
            "role": self.role,
            "topology_kind": self.topology_kind,
            "licensed": self.licensed,
            "license_basis": self.basis,
            "blockers": self.blockers,
            "approval_id": self.approval_id,
            "approval_checks": self.approval_checks,
            "explanation": self.explanation,
        }


@dataclass
class TargetReview:
    release: str
    artifact: str
    artifact_name: str
    label: Optional[str]
    stream_count: int
    storage_count: int
    topology: Dict[str, Any]
    occurrences: List[SourceVerdict] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "release": self.release,
            "artifact": self.artifact,
            "artifact_name": self.artifact_name,
            "label": self.label,
            "stream_count": self.stream_count,
            "storage_count": self.storage_count,
            "topology": self.topology,
            "occurrences": [verdict.to_dict() for verdict in self.occurrences],
        }


@dataclass
class ReviewReport:
    published_release: str
    published_artifact: str
    original_path: str
    licensed_sha256: str
    anchor: Dict[str, Any]
    ownership: List[Dict[str, str]]
    approvals: List[Dict[str, Any]]
    targets: List[TargetReview]
    sources: List[SourceVerdict]
    summary: Dict[str, Any]
    verdict: str
    schema: str = SCHEMA_VERSION
    bundle_schema: str = BUNDLE_SCHEMA_VERSION

    @property
    def licensed_sources(self) -> List[SourceVerdict]:
        return [source for source in self.sources if source.licensed]

    @property
    def unlicensed_sources(self) -> List[SourceVerdict]:
        return [source for source in self.sources if not source.licensed]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "bundle_schema": self.bundle_schema,
            "verdict": self.verdict,
            "published_release": self.published_release,
            "published_artifact": self.published_artifact,
            "original_path": self.original_path,
            "licensed_sha256": self.licensed_sha256,
            "anchor": self.anchor,
            "ownership": self.ownership,
            "approvals": self.approvals,
            "targets": [target.to_dict() for target in self.targets],
            "sources": [source.to_dict() for source in self.sources],
            "licensed_sources": [source.to_dict() for source in self.licensed_sources],
            "unlicensed_sources": [source.to_dict() for source in self.unlicensed_sources],
            "summary": self.summary,
        }


def _evaluate_occurrence(
    record: StreamRecord,
    *,
    context: str,
    artifact_path: Path,
    release: Optional[str],
    role: str,
    kind: str,
    anchor_release: str,
    anchor_parts: Tuple[str, ...],
    anchor_owner: Optional[str],
    ownership_rules: Sequence[OwnershipRule],
    approvals: Sequence[Approval],
    now: datetime,
) -> SourceVerdict:
    owner = resolve_owner(record.parts, ownership_rules)
    storage = path_text(record.parts[:-1])
    is_original_location = path_key(record.parts) == path_key(anchor_parts)
    basis: List[str] = []
    blockers: List[str] = []
    approval_id: Optional[str] = None
    checks: List[Dict[str, Any]] = []
    licensed = False
    explanation = ""

    grant_basis = "published_report_grant:%s" % anchor_release
    location_basis = "original_directory_location:%s" % path_text(anchor_parts)

    if context == CONTEXT_PUBLISHED and role == ROLE_GRANT_ANCHOR:
        licensed = True
        basis = [grant_basis, location_basis, "content_sha256:%s" % record.sha256]
        explanation = (
            "已发布报告 %s 明确许可目录原位置「%s」的小流（sha256=%s），"
            "该出处就是许可锚点本身。"
            % (anchor_release, path_text(anchor_parts), record.sha256[:16])
        )
    elif is_original_location:
        owner_changed = bool(
            owner and anchor_owner and owner.lower() != str(anchor_owner).lower()
        )
        if not owner_changed:
            licensed = True
            basis = [grant_basis, location_basis, "directory_location_preserved"]
            explanation = (
                "候选仍位于明确发布版 %s 的目录原位置「%s」，目录位置与归属未变，"
                "发布报告的许可沿原目录位置直接覆盖该流。"
                % (anchor_release, path_text(anchor_parts))
            )
        else:
            covering, checks, failures = _approval_checks(
                approvals,
                candidate_parts=record.parts,
                candidate_owner=owner,
                candidate_hash=record.sha256,
                anchor_release=anchor_release,
                anchor_parts=anchor_parts,
                target_release=release,
                now=now,
            )
            if covering is not None:
                licensed = True
                approval_id = covering.approval_id
                basis = [grant_basis, location_basis, "ownership_changed",
                         "owner_approval:%s" % approval_id]
                explanation = (
                    "目录原位置「%s」所在 storage 的归属已变为独立 owner「%s」；"
                    "明确批准 %s 由该 owner 作出并绑定本流，许可随目录位置上的流继续有效。"
                    % (path_text(anchor_parts), owner, approval_id)
                )
            else:
                blockers = ["original_location_ownership_changed"]
                if not approvals:
                    blockers.append("missing_explicit_owner_approval")
                else:
                    blockers.append("no_matching_owner_approval")
                blockers.extend(code for code in failures if code not in blockers)
                explanation = (
                    "候选虽在目录原位置「%s」，但该 storage 现归独立 owner「%s」所有；"
                    "缺少与该归属和本流绑定的明确批准：%s。"
                    % (path_text(anchor_parts), owner, _reason_sentence(blockers))
                )
    else:
        covering, checks, failures = _approval_checks(
            approvals,
            candidate_parts=record.parts,
            candidate_owner=owner,
            candidate_hash=record.sha256,
            anchor_release=anchor_release,
            anchor_parts=anchor_parts,
            target_release=release,
            now=now,
        )
        if covering is not None:
            licensed = True
            approval_id = covering.approval_id
            basis = [
                grant_basis,
                location_basis,
                "content_identity:sha256:%s" % record.sha256,
                "owner_approval:%s" % approval_id,
            ]
            binding = []
            if covering.storage:
                binding.append("storage=「%s」" % path_text(covering.storage))
            if covering.content_sha256:
                binding.append("content-sha256")
            if covering.source_path:
                binding.append("source-path=「%s」" % path_text(covering.source_path))
            if covering.published_release:
                binding.append("published-release=%s" % covering.published_release)
            explanation = (
                "候选内容与发布版 %s 在原位置「%s」被许可的流完全一致（sha256=%s）；"
                "它位于归属独立的 storage「%s」（owner=「%s」）。明确批准 %s 由该 owner 作出%s，"
                "因此许可随流的搬迁或复制跟随到该出处。"
                % (
                    anchor_release,
                    path_text(anchor_parts),
                    record.sha256[:16],
                    storage or "(root)",
                    owner or "未登记",
                    approval_id,
                    ("，绑定 " + "、".join(binding)) if binding else "",
                )
            )
        else:
            if not approvals:
                blockers.append("missing_explicit_owner_approval")
            else:
                blockers.append("no_matching_owner_approval")
            blockers.extend(code for code in failures if code not in blockers)
            explanation = (
                "候选与被许可流内容相同（sha256=%s），但位于独立归属 storage「%s」"
                "（owner=「%s」）；CFB 内容相同本身不转移许可，跨归属使用必须有该 owner 的"
                "明确批准。当前判定：%s。"
                % (record.sha256[:16], storage or "(root)", owner or "未登记",
                   _reason_sentence(blockers))
            )

    return SourceVerdict(
        context=context,
        artifact=str(artifact_path),
        artifact_name=artifact_path.name,
        release=release,
        path=record.path,
        parts=record.parts,
        storage=storage,
        owner=owner,
        size=record.size,
        sha256=record.sha256,
        role=role,
        topology_kind=kind,
        licensed=licensed,
        basis=basis,
        blockers=blockers,
        approval_id=approval_id,
        approval_checks=checks,
        explanation=explanation,
    )


def _topology_explanation(kind: str, *, original_path: str, original_state: str,
                           matches: Sequence[StreamRecord]) -> str:
    locations = "、".join("「%s」" % record.path for record in matches)
    if kind == KIND_MISSING:
        return "新版本中没有任何流与发布锚点内容哈希一致（原位置「%s」）。" % original_path
    if kind == KIND_UNCHANGED:
        return "同一内容仍只出现在目录原位置「%s」，目录位置与内容均未变化。" % original_path
    if kind == KIND_DUPLICATE:
        extra = "、".join(
            "「%s」" % record.path for record in matches
            if path_key(record.parts) != path_key(normalize_path(original_path))
        )
        return (
            "同一内容在新版本中出现 %d 次：目录原位置「%s」仍保留同一内容，另外 %s 也有一份；"
            "这是同一内容出现两次（复制/共享），不是流的真正搬迁。"
            % (len(matches), original_path, extra or "其他位置")
        )
    state_text = {
        "absent": "已不存在",
        "changed_content": "仍有条目但内容已不同",
        "occupied_by_other_entry": "已被其他类型条目占用",
        "same_content": "仍为同一内容",
    }.get(original_state, original_state)
    return (
        "目录原位置「%s」%s；同一内容现在出现在 %s。原位置腾空或改作他用而内容迁移到新目录，"
        "判定为真正发生搬迁（共 %d 个内容匹配出处）。"
        % (original_path, state_text, locations, len(matches))
    )


def _build_overall_verdict(summary: Dict[str, Any], original_path: str, anchor_hash: str) -> str:
    parts = [
        "离线审查完成：锚点为明确发布版「%s」的目录原位置「%s」流（sha256=%s）。"
        % (summary["published_release"], original_path, anchor_hash[:16])
    ]
    if summary["moved_targets"]:
        parts.append("版本 %s 判定为真正搬迁。" % "、".join(summary["moved_targets"]))
    if summary["duplicate_targets"]:
        parts.append("版本 %s 存在同一内容出现两次的复制/共享情形。"
                     % "、".join(summary["duplicate_targets"]))
    if summary["missing_targets"]:
        parts.append("版本 %s 未找到该内容。" % "、".join(summary["missing_targets"]))
    parts.append(
        "最终有许可出处 %d 个（含发布锚点），未许可出处 %d 个；"
        "licensed_sources 只保留有许可的出处。"
        % (summary["licensed_sources"], summary["unlicensed_sources"])
    )
    return "".join(parts)


def review_bundle(
    bundle: Union[Dict[str, Any], str, Path],
    base_dir: Optional[Union[str, Path]] = None,
    now: Optional[datetime] = None,
) -> ReviewReport:
    """Review one offline bundle (mapping or path to a JSON bundle file).

    :param bundle: bundle mapping, or path to a review bundle JSON file.
    :param base_dir: directory used to resolve relative artifact paths;
        defaults to the bundle file's directory when a path is given.
    :param now: optional reference time for approval validity windows.
    """
    if isinstance(bundle, (str, Path)):
        bundle_path = Path(bundle)
        data = json.loads(bundle_path.read_text(encoding="utf-8"))
        if base_dir is None:
            base_dir = bundle_path.parent
    else:
        data = bundle
    if not isinstance(data, dict):
        raise BundleError("review bundle must be a JSON object")

    base = Path(base_dir) if base_dir is not None else None
    reference_now = now or _parse_datetime((data.get("options") or {}).get("now"))
    if reference_now is None:
        reference_now = datetime.now(timezone.utc)

    published = data.get("published")
    if not isinstance(published, dict):
        raise BundleError("bundle.published object is required")
    published_release = published.get("release") or published.get("version")
    if not published_release:
        raise BundleError("published.release (explicit published version) is required")
    published_ref = published.get("artifact") or published.get("cfb") or published.get("file")
    if not published_ref:
        raise BundleError("published.artifact (CFB path) is required")
    original_ref = (
        published.get("original_path")
        or published.get("directory_path")
        or published.get("path")
    )
    if not original_ref:
        raise BundleError("published.original_path (directory original location) is required")
    original_parts = normalize_path(original_ref)
    if not original_parts:
        raise BundleError("published.original_path must name a CFB stream path")
    original_path_text = path_text(original_parts)

    published_artifact = _resolve_artifact(base, str(published_ref))
    published_inventory = inspect_cfb(published_artifact)
    anchor = find_stream(published_inventory, original_parts)
    if anchor is None:
        available = ", ".join(record.path for record in published_inventory.streams) or "(no streams)"
        raise GrantAnchorError(
            "published stream not found at original directory location "
            "「%s」 in %s; available streams: %s"
            % (original_path_text, published_artifact.name, available)
        )
    pinned_hash = published.get("content_sha256") or published.get("sha256")
    if pinned_hash and str(pinned_hash).strip().lower() != anchor.sha256:
        raise GrantAnchorError(
            "published content_sha256 pin does not match stream at 「%s」: "
            "bundle=%s actual=%s"
            % (original_path_text, str(pinned_hash).lower(), anchor.sha256)
        )

    ownership_rules = parse_ownership(data.get("ownership"))
    approvals = [Approval.from_dict(item) for item in (data.get("approvals") or [])]
    anchor_owner = resolve_owner(anchor.parts, ownership_rules) or (
        str(published["owner"]).strip() if published.get("owner") else None
    )

    anchor_info = {
        "release": str(published_release),
        "artifact": str(published_artifact),
        "artifact_ref": str(published_ref),
        "path": anchor.path,
        "path_parts": list(anchor.parts),
        "storage": path_text(anchor.parts[:-1]),
        "owner": anchor_owner,
        "size": anchor.size,
        "sha256": anchor.sha256,
        "license": published.get("license") or {},
    }

    sources: List[SourceVerdict] = []
    sources.append(
        _evaluate_occurrence(
            anchor,
            context=CONTEXT_PUBLISHED,
            artifact_path=published_artifact,
            release=str(published_release),
            role=ROLE_GRANT_ANCHOR,
            kind=KIND_ANCHOR,
            anchor_release=str(published_release),
            anchor_parts=original_parts,
            anchor_owner=anchor_owner,
            ownership_rules=ownership_rules,
            approvals=approvals,
            now=reference_now,
        )
    )

    targets: List[TargetReview] = []
    target_raws = data.get("targets") or []
    if not isinstance(target_raws, list):
        raise BundleError("bundle.targets must be a list")
    for index, target_raw in enumerate(target_raws):
        if isinstance(target_raw, str):
            target_data: Dict[str, Any] = {
                "artifact": target_raw,
                "release": data.get("target_release"),
            }
        elif isinstance(target_raw, dict):
            target_data = target_raw
        else:
            raise BundleError("targets[%d] must be a path string or object" % index)
        target_ref = target_data.get("artifact") or target_data.get("cfb") or target_data.get("file")
        if not target_ref:
            raise BundleError("targets[%d] is missing artifact" % index)
        target_release = (
            target_data.get("release")
            or target_data.get("version")
            or "target-%d" % (index + 1)
        )
        target_artifact = _resolve_artifact(base, str(target_ref))
        inventory = inspect_cfb(target_artifact)

        original_record = None
        for record in inventory.streams:
            if path_key(record.parts) == path_key(original_parts):
                original_record = record
                break
        if original_record is None:
            original_state = "absent"
            type_at_origin = inventory.entry_types.get(path_key(original_parts))
            if type_at_origin == olefile.STGTY_STORAGE:
                original_state = "occupied_by_other_entry"
        elif original_record.sha256 == anchor.sha256:
            original_state = "same_content"
        else:
            original_state = "changed_content"

        matches = [record for record in inventory.streams if record.sha256 == anchor.sha256]
        matches.sort(key=lambda record: record.path.lower())
        original_matches = [
            record for record in matches
            if path_key(record.parts) == path_key(original_parts)
        ]
        if not matches:
            kind = KIND_MISSING
        elif original_matches and len(matches) == len(original_matches):
            kind = KIND_UNCHANGED
        elif original_matches:
            kind = KIND_DUPLICATE
        else:
            kind = KIND_MOVED

        topology = {
            "kind": kind,
            "original_path": original_path_text,
            "original_state": original_state,
            "occurrence_count": len(matches),
            "match_paths": [record.path for record in matches],
            "duplicate_detected": kind == KIND_DUPLICATE,
            "move_detected": kind == KIND_MOVED,
            "explanation": _topology_explanation(
                kind,
                original_path=original_path_text,
                original_state=original_state,
                matches=matches,
            ),
        }

        target_review = TargetReview(
            release=str(target_release),
            artifact=str(target_artifact),
            artifact_name=target_artifact.name,
            label=target_data.get("label"),
            stream_count=len(inventory.streams),
            storage_count=len(inventory.storages),
            topology=topology,
        )
        for record in matches:
            at_original = path_key(record.parts) == path_key(original_parts)
            if at_original:
                role = ROLE_ORIGINAL_LOCATION
            elif kind == KIND_DUPLICATE:
                role = ROLE_DUPLICATE
            else:
                role = ROLE_RELOCATED
            verdict = _evaluate_occurrence(
                record,
                context=CONTEXT_TARGET,
                artifact_path=target_artifact,
                release=str(target_release),
                role=role,
                kind=kind,
                anchor_release=str(published_release),
                anchor_parts=original_parts,
                anchor_owner=anchor_owner,
                ownership_rules=ownership_rules,
                approvals=approvals,
                now=reference_now,
            )
            target_review.occurrences.append(verdict)
            sources.append(verdict)
        targets.append(target_review)

    licensed = [source for source in sources if source.licensed]
    unlicensed = [source for source in sources if not source.licensed]
    summary = {
        "published_release": str(published_release),
        "targets_reviewed": len(targets),
        "approvals_considered": len(approvals),
        "content_match_occurrences": sum(len(target.occurrences) for target in targets),
        "candidate_sources": len(sources),
        "licensed_sources": len(licensed),
        "unlicensed_sources": len(unlicensed),
        "moved_targets": [target.release for target in targets if target.topology["kind"] == KIND_MOVED],
        "duplicate_targets": [target.release for target in targets if target.topology["kind"] == KIND_DUPLICATE],
        "unchanged_targets": [target.release for target in targets if target.topology["kind"] == KIND_UNCHANGED],
        "missing_targets": [target.release for target in targets if target.topology["kind"] == KIND_MISSING],
    }
    verdict = _build_overall_verdict(summary, original_path_text, anchor.sha256)

    return ReviewReport(
        published_release=str(published_release),
        published_artifact=str(published_artifact),
        original_path=original_path_text,
        licensed_sha256=anchor.sha256,
        anchor=anchor_info,
        ownership=[
            {"storage": path_text(rule.storage), "owner": rule.owner}
            for rule in ownership_rules
        ],
        approvals=[approval.to_dict() for approval in approvals],
        targets=targets,
        sources=sources,
        summary=summary,
        verdict=verdict,
    )


def review_bundle_file(path: Union[str, Path], now: Optional[datetime] = None) -> ReviewReport:
    return review_bundle(Path(path), now=now)


def review_scenario(
    *,
    published_cfb: Union[str, Path],
    published_release: str,
    original_path: str,
    targets: Sequence[Union[str, Path, Dict[str, Any], Tuple[str, str]]],
    ownership: Optional[Any] = None,
    approvals: Optional[Sequence[Dict[str, Any]]] = None,
    published_content_sha256: Optional[str] = None,
    now: Optional[datetime] = None,
) -> ReviewReport:
    """Convenience API: review CFB paths directly without writing a bundle."""
    target_data: List[Dict[str, Any]] = []
    for index, target in enumerate(targets):
        if isinstance(target, dict):
            target_data.append(dict(target))
        elif isinstance(target, tuple):
            release, artifact = target
            target_data.append({"release": release, "artifact": str(artifact)})
        else:
            target_data.append({"release": "target-%d" % (index + 1), "artifact": str(target)})
    bundle = {
        "schema": BUNDLE_SCHEMA_VERSION,
        "published": {
            "release": published_release,
            "artifact": str(published_cfb),
            "original_path": original_path,
            "content_sha256": published_content_sha256,
        },
        "targets": target_data,
        "ownership": ownership or [],
        "approvals": approvals or [],
    }
    return review_bundle(bundle, now=now)


review = review_bundle


def render_text(report: ReviewReport) -> str:
    lines: List[str] = []
    lines.append("CFB 流许可跟随离线审查报告")
    lines.append("=" * 60)
    lines.append(report.verdict)
    lines.append("")
    lines.append("[发布锚点]")
    lines.append("  明确发布版 : %s" % report.published_release)
    lines.append("  发布 CFB   : %s" % report.published_artifact)
    lines.append("  目录原位置 : %s" % report.original_path)
    lines.append("  内容 SHA256: %s" % report.licensed_sha256)
    lines.append("  归属 owner : %s" % (report.anchor.get("owner") or "未登记"))
    lines.append("")
    lines.append("[归属登记]")
    if report.ownership:
        for rule in report.ownership:
            lines.append("  %-28s -> %s" % (rule["storage"], rule["owner"]))
    else:
        lines.append("  (未提供)")
    lines.append("")
    lines.append("[明确批准]")
    if report.approvals:
        for approval in report.approvals:
            lines.append(
                "  %s decision=%s owner=%s storage=%s"
                % (
                    approval.get("approval_id"),
                    approval.get("decision"),
                    approval.get("owner"),
                    approval.get("storage"),
                )
            )
            if approval.get("note"):
                lines.append("    note: %s" % approval.get("note"))
    else:
        lines.append("  (无)")
    lines.append("")
    for target in report.targets:
        topology = target.topology
        lines.append("[受审版本 %s] %s" % (target.release, target.artifact_name))
        lines.append("  拓扑判定: %s | %s" % (topology["kind"], topology["explanation"]))
        if not target.occurrences:
            lines.append("  （没有与锚点内容一致的流出处）")
        for verdict in target.occurrences:
            state = "有许可" if verdict.licensed else "无许可"
            lines.append("  - [%s] %s" % (state, verdict.path))
            lines.append(
                "      storage=%s owner=%s role=%s"
                % (verdict.storage or "(root)", verdict.owner or "未登记", verdict.role)
            )
            lines.append("      %s" % verdict.explanation)
            if verdict.approval_id:
                lines.append("      依据: %s" % ", ".join(verdict.basis))
            elif verdict.blockers:
                lines.append("      阻断: %s" % _reason_sentence(verdict.blockers))
        lines.append("")
    lines.append("[最终有许可的出处] (licensed_sources)")
    for source in report.licensed_sources:
        lines.append(
            "  * [%s/%s] %s (%s bytes, owner=%s, approval=%s)"
            % (
                source.context,
                source.release or "-",
                source.artifact_name + "!" + source.path,
                source.size,
                source.owner or "未登记",
                source.approval_id or "发布授权",
            )
        )
    if report.unlicensed_sources:
        lines.append("")
        lines.append("[已排除的无许可出处]")
        for source in report.unlicensed_sources:
            lines.append(
                "  x %s!%s -- %s"
                % (source.artifact_name, source.path, _reason_sentence(source.blockers))
            )
    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m olefile.license_review",
        description="Offline CFB stream license-follow review (release/path/owner-approval).",
    )
    parser.add_argument("bundle", nargs="?", help="path to the review bundle JSON")
    parser.add_argument("--bundle", dest="bundle_opt", help="path to the review bundle JSON")
    parser.add_argument("--report-out", help="write the full JSON review report here")
    parser.add_argument(
        "--licensed-out",
        help="write only the licensed provenance sources JSON here",
    )
    parser.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="stdout format when --report-out is not used (default: json)",
    )
    parser.add_argument(
        "--fail-on-unlicensed",
        action="store_true",
        help="exit with code 3 if any target occurrence is unlicensed",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    bundle_ref = args.bundle_opt or args.bundle
    if not bundle_ref:
        parser.error("a bundle JSON path is required (positional or --bundle)")
    try:
        report = review_bundle_file(bundle_ref)
    except LicenseReviewError as exc:
        print("license review failed: %s" % exc, file=sys.stderr)
        return 1

    report_dict = report.to_dict()
    if args.report_out:
        report_path = Path(args.report_out)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report_dict, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    if args.licensed_out:
        licensed_path = Path(args.licensed_out)
        licensed_path.parent.mkdir(parents=True, exist_ok=True)
        licensed_payload = {
            "schema": SCHEMA_VERSION,
            "bundle_schema": BUNDLE_SCHEMA_VERSION,
            "published_release": report.published_release,
            "original_path": report.original_path,
            "licensed_sha256": report.licensed_sha256,
            "count": len(report.licensed_sources),
            "licensed_sources": [source.to_dict() for source in report.licensed_sources],
        }
        licensed_path.write_text(
            json.dumps(licensed_payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    if args.format == "text":
        print(render_text(report))
    elif not args.report_out:
        print(json.dumps(report_dict, ensure_ascii=False, indent=2))
    else:
        print("full review report written to %s" % args.report_out, file=sys.stderr)
        if args.licensed_out:
            print("licensed sources written to %s" % args.licensed_out, file=sys.stderr)

    if args.fail_on_unlicensed and report.unlicensed_sources:
        return 3
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
