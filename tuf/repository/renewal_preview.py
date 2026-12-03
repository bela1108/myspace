# Copyright 2026 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline, reviewable renewal previews for TUF roles.

This module implements a read-only rehearsal planner for role renewal
operations. A maintainer can feed the current metadata graph (loaded from
the metadata API or through a :class:`tuf.repository.Repository`
implementation), a fixed reference clock, an organization approval policy
and renewal requests. The planner then checks:

* the parent/child delegation binding of every role (top-level roles are
  delegated by ``root``, delegated roles by their delegating targets
  metadata);
* which metadata version the existing signatures cover and whether the
  current version meets the parent-defined signature threshold;
* monotonic version and expiry constraints that forbid rollback, evaluated
  against the injected fixed clock;
* the organization agreement on maximum renewal span that the on-call duty
  may approve directly, and whether the attached approval records are
  sufficient.

The verdict separates two very different situations:

* ``READY``: the metadata object is concretely valid and the approval chain
  covers the requested span; when fixture signers are supplied the
  proposed new version is also signed and verified;
* ``PENDING_APPROVAL``: the object itself passes every check but the approval
  evidence is incomplete (for example a span beyond the on-call authority
  cap lacks the required maintainer approval);
* ``INVALID``: the metadata object or the requested configuration is
  concretely defective (missing delegation, failed signature, version or
  expiry rollback, ...).

The planner never mutates the input metadata: proposed renewed metadata is
built on deep copies and returned as draft objects for review.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from securesystemslib import exceptions as sslib_exceptions

from tuf.api.metadata import (
    TOP_LEVEL_ROLE_NAMES,
    Metadata,
    Role,
    Root,
    Signed,
    Targets,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from securesystemslib.signer import Signer

    from tuf.repository._repository import Repository

# Verdicts
VERDICT_READY = "READY"
VERDICT_PENDING_APPROVAL = "PENDING_APPROVAL"
VERDICT_INVALID = "INVALID"

# Issue categories and severities
CATEGORY_OBJECT = "object"
CATEGORY_APPROVAL = "approval"
CATEGORY_POLICY = "policy"
SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"
SEVERITY_INFO = "info"

# Stable issue codes used by reports, tests and review tooling
CODE_ROLE_METADATA_MISSING = "ROLE_METADATA_MISSING"
CODE_DELEGATION_NOT_FOUND = "DELEGATION_NOT_FOUND"
CODE_PARENT_KEY_MISSING = "PARENT_DELEGATION_KEY_MISSING"
CODE_CURRENT_THRESHOLD_NOT_MET = "CURRENT_SIGNATURE_THRESHOLD_NOT_MET"
CODE_SIGNATURE_VERIFICATION_FAILED = "SIGNATURE_VERIFICATION_FAILED"
CODE_UNEXPECTED_SIGNER = "UNEXPECTED_SIGNER"
CODE_VERSION_ROLLBACK = "VERSION_ROLLBACK"
CODE_EXPIRY_ROLLBACK = "EXPIRY_ROLLBACK"
CODE_EXPIRY_NO_EXTENSION = "EXPIRY_NO_EXTENSION"
CODE_SPAN_NON_POSITIVE = "RENEWAL_SPAN_NON_POSITIVE"
CODE_ONCALL_SPAN_EXCEEDED = "ONCALL_SPAN_EXCEEDED"
CODE_APPROVAL_MISSING = "APPROVAL_MISSING"
CODE_UNKNOWN_APPROVER = "UNKNOWN_APPROVER"
CODE_DRAFT_THRESHOLD_NOT_MET = "DRAFT_SIGNATURE_THRESHOLD_NOT_MET"
CODE_DRAFT_SIGNER_ABSENT = "DRAFT_FIXTURE_SIGNER_ABSENT"
CODE_PARENT_EXPIRY_BEFORE_CHILD = "PARENT_EXPIRY_BEFORE_CHILD"

TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def format_utc(value: datetime) -> str:
    """Format a timezone-aware datetime as the TUF ``expires`` wire string."""
    return value.astimezone(UTC).strftime(TIMESTAMP_FORMAT)


def span_days(span: timedelta) -> float:
    """Return a timedelta expressed as (possibly fractional) days."""
    return span.total_seconds() / 86400


@dataclass(frozen=True)
class Approval:
    """A single approval record attached to a renewal request.

    Attributes:
        approver: Policy role of the approver (for example ``oncall`` or
            ``maintainer``). The role must be known to the
            :class:`RenewalPolicy` authorities.
        ticket: External change/approval ticket identifier for audit.
        granted: ``True`` if the approval was granted; rejected records do
            not contribute authority.
        note: Optional human-readable note.
    """

    approver: str
    ticket: str
    granted: bool = True
    note: str = ""


@dataclass(frozen=True)
class RenewalRequest:
    """A requested role renewal to be rehearsed.

    Attributes:
        role: Role name as keyed in the :class:`RenewalGraph`.
        renew_for: Renewal span measured from the fixed rehearsal clock;
            the proposed expiry is ``clock + renew_for``.
        approvals: Approval records covering the requested span.
        requested_version: Explicit proposed metadata version. When ``None``
            the planner proposes ``current_version + 1``.
        reason: Optional free-form renewal reason.
    """

    role: str
    renew_for: timedelta
    approvals: Sequence[Approval] = field(default_factory=tuple)
    requested_version: int | None = None
    reason: str = ""


@dataclass(frozen=True)
class RenewalPolicy:
    """Organization agreement for role renewal authority.

    Attributes:
        oncall_max_span: Maximum renewal span (from the rehearsal clock) the
            on-call duty may approve directly without escalation.
        escalation_approver: Policy role used as the default escalated
            authority when a span exceeds the on-call cap.
        authorities: Mapping of approver policy role to the maximum span it
            may approve. When ``None`` a default table with ``oncall``
            (matching ``oncall_max_span``) and ``maintainer`` (365 days) is
            used.
    """

    oncall_max_span: timedelta = timedelta(days=30)
    escalation_approver: str = "maintainer"
    authorities: Mapping[str, timedelta] | None = None

    def __post_init__(self) -> None:
        if self.oncall_max_span <= timedelta(0):
            raise ValueError("oncall_max_span must be positive")
        authorities = (
            dict(self.authorities)
            if self.authorities is not None
            else {
                "oncall": self.oncall_max_span,
                self.escalation_approver: timedelta(days=365),
            }
        )
        authorities.setdefault("oncall", self.oncall_max_span)
        for approver, authority in authorities.items():
            if authority <= timedelta(0):
                raise ValueError(f"authority for {approver!r} must be positive")
        object.__setattr__(self, "authorities", authorities)

    def authority_for(self, approver: str) -> timedelta | None:
        """Return the maximum span an approver role may authorize."""
        authorities = self.authorities or {}
        return authorities.get(approver)

    def required_approver(self, span: timedelta) -> str | None:
        """Return the least-privilege approver role whose authority covers
        ``span``, or ``None`` if no policy authority covers it.
        """
        authorities = self.authorities or {}
        candidates = sorted(authorities.items(), key=lambda item: item[1])
        for approver, authority in candidates:
            if authority >= span:
                return approver
        return None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the policy to a JSON-safe dictionary."""
        authorities = self.authorities or {}
        return {
            "oncall_max_span_days": span_days(self.oncall_max_span),
            "escalation_approver": self.escalation_approver,
            "authorities": {
                approver: span_days(authority)
                for approver, authority in authorities.items()
            },
        }


@dataclass
class Issue:
    """A single review finding.

    Attributes:
        code: Stable machine-readable code.
        category: ``object`` (metadata/config defect), ``approval``
            (authorization gap) or ``policy`` (policy configuration).
        severity: ``error`` blocks the corresponding verdict; ``warning``
            and ``info`` are advisory.
        message: Human-readable description.
        details: Structured context (JSON-safe).
    """

    code: str
    category: str
    severity: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the issue to a JSON-safe dictionary."""
        return {
            "code": self.code,
            "category": self.category,
            "severity": self.severity,
            "message": self.message,
            "details": self.details,
        }


@dataclass
class SignatureCoverage:
    """Coverage audit for one key in the parent-defined role.

    Attributes:
        keyid: Signing key identifier.
        authorized: Whether the keyid is listed in the parent role definition.
        signature_present: Whether a signature with this keyid exists.
        verifies: Verification result against the current signed bytes;
            ``None`` when verification could not be attempted.
        covers_version: Metadata version embedded in the signed payload that
            the signature covers (the current version for existing sigs).
        detail: Short audit note.
    """

    keyid: str
    authorized: bool
    signature_present: bool
    verifies: bool | None
    covers_version: int | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the coverage row to a JSON-safe dictionary."""
        return {
            "keyid": self.keyid,
            "authorized": self.authorized,
            "signature_present": self.signature_present,
            "verifies": self.verifies,
            "covers_version": self.covers_version,
            "detail": self.detail,
        }


@dataclass
class RoleRenewalPreview:
    """Reviewable preview for a single role renewal."""

    role: str
    parent: str | None
    delegation_chain: list[str]
    verdict: str
    clock: str
    current_version: int | None
    current_expires: str | None
    proposed_version: int | None
    proposed_expires: str | None
    requested_span_days: float | None
    extension_days: float | None
    parent_threshold: int | None
    parent_keyids: list[str]
    signature_coverage: list[SignatureCoverage]
    current_threshold_met: bool
    time_check: dict[str, Any]
    approval_summary: dict[str, Any]
    issues: list[Issue]
    draft_signed: bool
    draft_signature_keyids: list[str]
    draft_verified: bool | None
    draft: Metadata | None = field(default=None, repr=False, compare=False)

    def to_dict(self, *, include_draft: bool = True) -> dict[str, Any]:
        """Serialize the preview (and optionally the draft metadata)."""
        result: dict[str, Any] = {
            "role": self.role,
            "parent": self.parent,
            "delegation_chain": self.delegation_chain,
            "verdict": self.verdict,
            "clock": self.clock,
            "current": {
                "version": self.current_version,
                "expires": self.current_expires,
                "signature_threshold_met": self.current_threshold_met,
            },
            "proposed": {
                "version": self.proposed_version,
                "expires": self.proposed_expires,
                "requested_span_days": self.requested_span_days,
                "extension_days": self.extension_days,
            },
            "parent_binding": {
                "threshold": self.parent_threshold,
                "keyids": self.parent_keyids,
            },
            "signature_coverage": [
                row.to_dict() for row in self.signature_coverage
            ],
            "time_check": self.time_check,
            "approval": self.approval_summary,
            "issues": [issue.to_dict() for issue in self.issues],
            "draft": {
                "signed": self.draft_signed,
                "signature_keyids": self.draft_signature_keyids,
                "verified_by_parent": self.draft_verified,
            },
        }
        if include_draft and self.draft is not None:
            result["draft_metadata"] = self.draft.to_dict()
        return result


@dataclass
class RenewalPreviewReport:
    """Full review bundle for a rehearsal run."""

    clock: datetime
    actor: str
    policy: RenewalPolicy
    roles: list[RoleRenewalPreview]

    @property
    def ready_roles(self) -> list[RoleRenewalPreview]:
        """Roles whose renewal is fully ready (object valid and approved)."""
        return [role for role in self.roles if role.verdict == VERDICT_READY]

    @property
    def pending_roles(self) -> list[RoleRenewalPreview]:
        """Roles blocked only by incomplete approval."""
        return [
            role
            for role in self.roles
            if role.verdict == VERDICT_PENDING_APPROVAL
        ]

    @property
    def invalid_roles(self) -> list[RoleRenewalPreview]:
        """Roles whose metadata or request is concretely invalid."""
        return [role for role in self.roles if role.verdict == VERDICT_INVALID]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete report to a JSON-safe dictionary."""
        return {
            "schema": "tuf.renewal-preview/1",
            "clock": format_utc(self.clock),
            "actor": self.actor,
            "policy": self.policy.to_dict(),
            "summary": {
                "total": len(self.roles),
                "ready": len(self.ready_roles),
                "pending_approval": len(self.pending_roles),
                "invalid": len(self.invalid_roles),
            },
            "roles": [role.to_dict() for role in self.roles],
        }

    def to_json(self, indent: int = 2) -> str:
        """Return the report as deterministic JSON text."""
        return json.dumps(
            self.to_dict(), ensure_ascii=False, indent=indent, sort_keys=False
        )

    def write_json(self, path: str | Path) -> None:
        """Write the report JSON to ``path`` (parent directories must exist)."""
        Path(path).write_text(self.to_json() + "\n", encoding="utf-8")

    def render_text(self) -> str:
        """Render a compact plain-text review summary for the console."""
        lines = [
            "TUF role renewal preview (offline rehearsal)",
            f"clock: {format_utc(self.clock)}  actor: {self.actor}",
            "policy: "
            f"oncall_max_span={self.policy.to_dict()['oncall_max_span_days']}d "
            f"authorities={self.policy.to_dict()['authorities']}",
            "",
        ]
        for preview in self.roles:
            lines.append(
                f"[{preview.verdict:>18}] {preview.role} "
                f"(parent: {preview.parent or '-'}, "
                f"chain: {'/'.join(preview.delegation_chain)})"
            )
            if preview.current_version is not None:
                lines.append(
                    f"    version {preview.current_version} -> "
                    f"{preview.proposed_version}; expires {preview.current_expires} -> "
                    f"{preview.proposed_expires} "
                    f"(span {preview.requested_span_days}d)"
                )
            for issue in preview.issues:
                lines.append(
                    f"    - {issue.severity.upper():7} {issue.category:8} "
                    f"{issue.code}: {issue.message}"
                )
            if preview.draft is not None:
                lines.append(
                    f"    draft: signed={preview.draft_signed} "
                    f"verified={preview.draft_verified} "
                    f"signers={','.join(preview.draft_signature_keyids) or '-'}"
                )
        summary = self.to_dict()["summary"]
        lines.append("")
        lines.append(
            f"summary: ready={summary['ready']} "
            f"pending_approval={summary['pending_approval']} "
            f"invalid={summary['invalid']} "
            f"total={summary['total']}"
        )
        return "\n".join(lines)

    def render_markdown(self) -> str:
        """Render a reviewable Markdown report (Chinese narrative, stable codes)."""
        policy = self.policy.to_dict()
        lines = [
            "# TUF 角色续期预览（离线预演）",
            "",
            "本报告由 `tuf.repository.renewal_preview` 基于**固定时钟**与"
            "**合成签名夹具**生成，不触碰线上仓库；所有结论均可在 "
            "`renewal-preview-report.json` 中逐字段核对。",
            "",
            f"- 固定时钟：`{format_utc(self.clock)}`",
            f"- 预演值班身份：`{self.actor}`",
            f"- 组织约定：值班可直接批准的最大续期跨度为 "
            f"`{policy['oncall_max_span_days']:g}` 天",
            f"- 审批权限表（天）：`{json.dumps(policy['authorities'], ensure_ascii=False)}`",
            "",
            "## 结论汇总",
            "",
            "| 角色 | 父子链 | 当前版本/到期 | 提议版本/到期 | 跨度(天) | 结论 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        verdict_label = {
            VERDICT_READY: "✅ 可续期 (READY)",
            VERDICT_PENDING_APPROVAL: "🟡 审批待办 (PENDING_APPROVAL)",
            VERDICT_INVALID: "❌ 对象无效 (INVALID)",
        }
        for preview in self.roles:
            current = (
                f"v{preview.current_version}/{preview.current_expires}"
                if preview.current_version is not None
                else "缺失"
            )
            proposed = (
                f"v{preview.proposed_version}/{preview.proposed_expires}"
                if preview.proposed_version is not None
                else "-"
            )
            span = (
                f"{preview.requested_span_days:g}"
                if preview.requested_span_days is not None
                else "-"
            )
            chain = " → ".join(preview.delegation_chain)
            lines.append(
                f"| `{preview.role}` | {chain} | {current} | {proposed} | "
                f"{span} | {verdict_label[preview.verdict]} |"
            )
        lines.extend(["", "## 逐角色核对", ""])
        for preview in self.roles:
            lines.extend(_render_role_markdown(preview))
        lines.extend(["## 待办与处置", ""])
        if self.pending_roles:
            lines.append("### 审批尚缺（对象本身有效，等待授权）")
            lines.append("")
            for preview in self.pending_roles:
                missing = preview.approval_summary.get("missing_approvers", [])
                required = preview.approval_summary.get("required_approver")
                lines.append(
                    f"- `{preview.role}`：请求跨度 "
                    f"{preview.requested_span_days:g} 天超过值班权限 "
                    f"{policy['oncall_max_span_days']:g} 天；"
                    f"尚缺审批角色 `{', '.join(missing) or required or '未知'}`。"
                    f"请在审批系统补齐对应工单后重新预演。"
                )
            lines.append("")
        if self.invalid_roles:
            lines.append("### 对象具体无效（需修复元数据/请求）")
            lines.append("")
            for preview in self.invalid_roles:
                codes = ", ".join(
                    issue.code
                    for issue in preview.issues
                    if issue.severity == SEVERITY_ERROR
                )
                lines.append(
                    f"- `{preview.role}`：硬性缺陷 `{codes}`；不得进入续期签发。"
                )
            lines.append("")
        if self.ready_roles:
            lines.append("### 已成功续期（含合成签名草稿）")
            lines.append("")
            for preview in self.ready_roles:
                lines.append(
                    f"- `{preview.role}`：草稿 v{preview.proposed_version} "
                    f"到期 {preview.proposed_expires}，由 "
                    f"{', '.join(preview.draft_signature_keyids) or '无夹具签名'} "
                    f"签名，父角色校验="
                    f"{preview.draft_verified}。"
                )
            lines.append("")
        lines.append(
            "> 说明：`PENDING_APPROVAL` 表示元数据与时间约束全部通过、"
            "仅审批记录不完整；`INVALID` 表示对象或请求本身存在可定位的"
            "硬性缺陷。两类问题在报告中以 `category` 与 `code` 区分。"
        )
        lines.append("")
        return "\n".join(lines)


def _render_role_markdown(preview: RoleRenewalPreview) -> list[str]:
    """Render the per-role detail section of the Markdown report."""
    lines = [
        f"### `{preview.role}` — {preview.verdict}",
        "",
        "**父子角色**",
        "",
        f"- 直接父角色：`{preview.parent or '未找到'}`；委托链："
        f"`{' → '.join(preview.delegation_chain)}`",
        f"- 父角色阈值：`{preview.parent_threshold}`；授权 keyids："
        f"`{', '.join(preview.parent_keyids) or '-'}`",
        f"- 当前版本签名阈值满足：`{preview.current_threshold_met}`",
        "",
        "**已有签名覆盖的版本**",
        "",
        "| keyid | 父角色授权 | 签名存在 | 校验通过 | 覆盖版本 | 说明 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in preview.signature_coverage:
        lines.append(
            f"| `{row.keyid}` | {row.authorized} | {row.signature_present} | "
            f"{row.verifies if row.verifies is not None else '-'} | "
            f"v{row.covers_version if row.covers_version is not None else '-'} | "
            f"{row.detail} |"
        )
    lines.extend(
        [
            "",
            "**时间与回退约束（固定时钟）**",
            "",
            f"- 时钟：`{preview.time_check.get('clock')}`",
            f"- 当前到期：`{preview.current_expires}`；提议到期："
            f"`{preview.proposed_expires}`",
            f"- 请求跨度：`{preview.requested_span_days}` 天；相对当前到期延长："
            f"`{preview.extension_days}` 天",
            f"- 版本回退：`{preview.time_check.get('version_rollback')}`；"
            f"到期回退：`{preview.time_check.get('expiry_rollback')}`；"
            f"提议到期在时钟之后："
            f"`{preview.time_check.get('proposed_expires_in_future')}`",
            "",
            "**审批核对**",
            "",
            f"- 值班可直接批准上限："
            f"`{preview.approval_summary.get('oncall_max_span_days')}` 天；"
            f"本次跨度：`{preview.approval_summary.get('requested_span_days')}` 天",
            f"- 现有审批：`{json.dumps(preview.approval_summary.get('approvals', []), ensure_ascii=False)}`",
            f"- 权限覆盖完整：`{preview.approval_summary.get('complete')}`；"
            f"尚缺审批角色："
            f"`{', '.join(preview.approval_summary.get('missing_approvers', [])) or '-'}`",
            "",
        ]
    )
    if preview.issues:
        lines.extend(["**核对发现**", ""])
        for issue in preview.issues:
            lines.append(
                f"- `[{issue.severity}/{issue.category}]` `{issue.code}`："
                f"{issue.message}"
            )
        lines.append("")
    lines.extend(
        [
            "**续期草稿**",
            "",
            f"- 已生成草稿：`{preview.draft is not None}`；"
            f"已用合成夹具签名：`{preview.draft_signed}`；"
            f"父角色复核：`{preview.draft_verified}`",
            "",
        ]
    )
    return lines


class RenewalGraph:
    """Current metadata graph indexed by role name.

    The graph is the read-only input to :func:`preview_renewals`. It can be
    built from in-memory :class:`Metadata` objects, from a metadata directory
    (one ``<role>.json`` file per role) or from a
    :class:`tuf.repository.Repository` implementation.
    """

    def __init__(self, metadata: Mapping[str, Metadata]) -> None:
        self.metadata: dict[str, Metadata] = dict(metadata)
        self._parents = self._resolve_parents()

    @classmethod
    def from_directory(
        cls, directory: str | Path, roles: Sequence[str] | None = None
    ) -> RenewalGraph:
        """Load ``<role>.json`` metadata files from ``directory``."""
        base = Path(directory)
        if roles is None:
            roles = sorted(
                path.stem for path in base.glob("*.json") if path.is_file()
            )
        return cls(
            {
                role: Metadata.from_file(str(base / f"{role}.json"))
                for role in roles
            }
        )

    @classmethod
    def from_repository(
        cls, repo: Repository, roles: Sequence[str]
    ) -> RenewalGraph:
        """Load current metadata for ``roles`` through a Repository instance."""
        return cls({role: repo.open(role) for role in roles})

    def parent_of(self, role: str) -> str | None:
        """Return the direct parent role name of ``role``."""
        return self._parents.get(role)

    def delegation_chain(self, role: str) -> list[str]:
        """Return the ordered trust chain from ``root`` to ``role``."""
        chain = [role]
        seen = {role}
        current = role
        while True:
            parent = self._parents.get(current)
            if parent is None or parent in seen:
                break
            chain.append(parent)
            seen.add(parent)
            current = parent
        chain.reverse()
        return chain

    def delegator_for(self, role: str) -> tuple[str, Signed] | None:
        """Return ``(parent_role, parent_signed)`` that defines the delegation.

        For ``root`` the root metadata itself defines the self-signature
        role; for top-level roles the parent is ``root``; for delegated
        roles the parent is the delegating targets metadata.
        """
        parent_name = self._parents.get(role)
        if parent_name is None:
            return None
        parent_md = self.metadata.get(parent_name)
        if parent_md is None or not isinstance(
            parent_md.signed, (Root, Targets)
        ):
            return None
        return parent_name, parent_md.signed

    def _resolve_parents(self) -> dict[str, str]:
        parents: dict[str, str] = {}
        root_metadata = next(
            (
                md
                for md in self.metadata.values()
                if isinstance(md.signed, Root)
            ),
            None,
        )
        if root_metadata is not None:
            for role_name in TOP_LEVEL_ROLE_NAMES:
                parents[role_name] = Root.type
            parents[Root.type] = Root.type
        for role_name, md in self.metadata.items():
            signed = md.signed
            if (
                isinstance(signed, Targets)
                and signed.delegations is not None
                and signed.delegations.roles is not None
            ):
                for child_name in signed.delegations.roles:
                    parents.setdefault(child_name, role_name)
        return parents


def preview_renewals(
    graph: RenewalGraph,
    requests: Sequence[RenewalRequest],
    policy: RenewalPolicy | None = None,
    *,
    clock: datetime,
    actor: str = "oncall",
    signers: Mapping[str, Sequence[Signer]] | None = None,
) -> RenewalPreviewReport:
    """Evaluate all renewal requests and build a reviewable report.

    Args:
        graph: Current metadata graph.
        requests: Renewal requests to rehearse.
        policy: Organization approval policy; defaults to a 30-day on-call
            cap with a 365-day maintainer authority.
        clock: Fixed reference time (timezone-aware; converted to UTC).
        actor: Name of the duty actor performing the rehearsal.
        signers: Optional fixture signers per role used to sign READY
            drafts. Keys must match the parent-defined role keyids.

    Returns:
        A :class:`RenewalPreviewReport` with per-role verdicts and drafts.
    """
    if clock.tzinfo is None or clock.utcoffset() is None:
        raise ValueError("clock must be a timezone-aware datetime")
    fixed_clock = clock.astimezone(UTC)
    active_policy = policy or RenewalPolicy()
    fixture_signers = signers or {}
    previews = [
        _evaluate_role(
            graph,
            request,
            active_policy,
            fixed_clock,
            fixture_signers.get(request.role, ()),
        )
        for request in requests
    ]
    return RenewalPreviewReport(
        clock=fixed_clock,
        actor=actor,
        policy=active_policy,
        roles=previews,
    )


def _evaluate_role(
    graph: RenewalGraph,
    request: RenewalRequest,
    policy: RenewalPolicy,
    clock: datetime,
    role_signers: Sequence[Signer],
) -> RoleRenewalPreview:
    """Evaluate a single renewal request."""
    clock_text = format_utc(clock)
    issues: list[Issue] = []
    chain = graph.delegation_chain(request.role)
    parent_name = graph.parent_of(request.role)
    md = graph.metadata.get(request.role)

    if md is None:
        issues.append(
            Issue(
                CODE_ROLE_METADATA_MISSING,
                CATEGORY_OBJECT,
                SEVERITY_ERROR,
                f"No current metadata for role {request.role!r} in the graph",
                {"role": request.role},
            )
        )
        return RoleRenewalPreview(
            role=request.role,
            parent=parent_name,
            delegation_chain=chain,
            verdict=VERDICT_INVALID,
            clock=clock_text,
            current_version=None,
            current_expires=None,
            proposed_version=request.requested_version,
            proposed_expires=None,
            requested_span_days=span_days(request.renew_for),
            extension_days=None,
            parent_threshold=None,
            parent_keyids=[],
            signature_coverage=[],
            current_threshold_met=False,
            time_check={"clock": clock_text},
            approval_summary=_evaluate_approval(request, policy, issues),
            issues=issues,
            draft_signed=False,
            draft_signature_keyids=[],
            draft_verified=None,
        )

    current_version = md.signed.version
    current_expires = md.signed.expires

    parent_threshold, parent_keyids, coverage, threshold_met = _audit_parent(
        graph, request.role, md, current_version, issues
    )
    time_check, proposed_version, proposed_expires = _check_time_constraints(
        request, current_version, current_expires, clock, issues
    )
    _check_parent_expiry_alignment(
        graph, request.role, parent_name, proposed_expires, issues
    )
    approval_summary = _evaluate_approval(request, policy, issues)

    object_errors = [
        issue
        for issue in issues
        if issue.severity == SEVERITY_ERROR
        and issue.category in (CATEGORY_OBJECT, CATEGORY_POLICY)
    ]
    approval_errors = [
        issue
        for issue in issues
        if issue.severity == SEVERITY_ERROR
        and issue.category == CATEGORY_APPROVAL
    ]

    draft: Metadata | None = None
    draft_signed = False
    draft_keyids: list[str] = []
    draft_verified: bool | None = None

    if object_errors:
        verdict = VERDICT_INVALID
    elif approval_errors:
        verdict = VERDICT_PENDING_APPROVAL
        if proposed_version is not None and proposed_expires is not None:
            draft = _build_draft(md, proposed_version, proposed_expires)
    else:
        verdict = VERDICT_READY
        if proposed_version is None or proposed_expires is None:
            # Defensive: positive span guarantees both values.
            verdict = VERDICT_INVALID
            issues.append(
                Issue(
                    CODE_SPAN_NON_POSITIVE,
                    CATEGORY_OBJECT,
                    SEVERITY_ERROR,
                    "Renewal span must be positive",
                )
            )
        else:
            draft = _build_draft(md, proposed_version, proposed_expires)
            draft_signed, draft_keyids, draft_verified = _sign_and_verify_draft(
                draft, graph, request.role, role_signers, issues
            )
            if not draft_signed and not role_signers:
                issues.append(
                    Issue(
                        CODE_DRAFT_SIGNER_ABSENT,
                        CATEGORY_OBJECT,
                        SEVERITY_INFO,
                        "No fixture signer supplied for READY draft; "
                        "draft payload is unsigned",
                        {"role": request.role},
                    )
                )
            if draft_verified is False:
                verdict = VERDICT_INVALID

    extension_days = (
        span_days(proposed_expires - current_expires)
        if proposed_expires is not None
        else None
    )

    return RoleRenewalPreview(
        role=request.role,
        parent=parent_name,
        delegation_chain=chain,
        verdict=verdict,
        clock=clock_text,
        current_version=current_version,
        current_expires=format_utc(current_expires),
        proposed_version=proposed_version,
        proposed_expires=(
            format_utc(proposed_expires)
            if proposed_expires is not None
            else None
        ),
        requested_span_days=span_days(request.renew_for),
        extension_days=extension_days,
        parent_threshold=parent_threshold,
        parent_keyids=parent_keyids,
        signature_coverage=coverage,
        current_threshold_met=threshold_met,
        time_check=time_check,
        approval_summary=approval_summary,
        issues=issues,
        draft_signed=draft_signed,
        draft_signature_keyids=draft_keyids,
        draft_verified=draft_verified,
        draft=draft,
    )


def _audit_parent(  # noqa: C901 - linear key/coverage audit with branches
    graph: RenewalGraph,
    role: str,
    md: Metadata,
    current_version: int,
    issues: list[Issue],
) -> tuple[int | None, list[str], list[SignatureCoverage], bool]:
    """Check parent-child binding and audit existing signature coverage."""
    delegator_pair = graph.delegator_for(role)
    if delegator_pair is None:
        issues.append(
            Issue(
                CODE_DELEGATION_NOT_FOUND,
                CATEGORY_OBJECT,
                SEVERITY_ERROR,
                f"Role {role!r} is not bound by any parent delegation in "
                "the graph (top-level roles require root metadata)",
                {"role": role, "parent": graph.parent_of(role)},
            )
        )
        return None, [], [], False

    parent_name, delegator = delegator_pair
    try:
        role_definition: Role = delegator.get_delegated_role(role)
    except ValueError:
        issues.append(
            Issue(
                CODE_DELEGATION_NOT_FOUND,
                CATEGORY_OBJECT,
                SEVERITY_ERROR,
                f"Parent {parent_name!r} does not define role {role!r}",
                {"role": role, "parent": parent_name},
            )
        )
        return None, [], [], False

    keyids = list(role_definition.keyids)
    coverage: list[SignatureCoverage] = []
    valid_count = 0
    payload = md.signed_bytes

    for keyid in keyids:
        signature = md.signatures.get(keyid)
        try:
            key = delegator.get_key(keyid)
        except ValueError:
            coverage.append(
                SignatureCoverage(
                    keyid=keyid,
                    authorized=True,
                    signature_present=signature is not None,
                    verifies=None,
                    covers_version=current_version
                    if signature is not None
                    else None,
                    detail="parent role lists keyid but parent key store lacks it",
                )
            )
            issues.append(
                Issue(
                    CODE_PARENT_KEY_MISSING,
                    CATEGORY_OBJECT,
                    SEVERITY_ERROR,
                    f"Parent {parent_name!r} references key {keyid!r} that "
                    "is not present in its key store",
                    {"role": role, "parent": parent_name, "keyid": keyid},
                )
            )
            continue

        if signature is None:
            coverage.append(
                SignatureCoverage(
                    keyid=keyid,
                    authorized=True,
                    signature_present=False,
                    verifies=None,
                    covers_version=None,
                    detail="no signature from this authorized key",
                )
            )
            continue

        try:
            key.verify_signature(signature, payload)
        except sslib_exceptions.UnverifiedSignatureError:
            verifies = False
            issues.append(
                Issue(
                    CODE_SIGNATURE_VERIFICATION_FAILED,
                    CATEGORY_OBJECT,
                    SEVERITY_ERROR,
                    f"Signature from authorized key {keyid!r} does not verify "
                    f"over {role} v{current_version} signed bytes",
                    {
                        "role": role,
                        "version": current_version,
                        "keyid": keyid,
                        "parent": parent_name,
                    },
                )
            )
        else:
            verifies = True
            valid_count += 1

        coverage.append(
            SignatureCoverage(
                keyid=keyid,
                authorized=True,
                signature_present=True,
                verifies=verifies,
                covers_version=current_version,
                detail=(
                    f"valid signature covers {role} v{current_version}"
                    if verifies
                    else f"invalid signature over {role} v{current_version}"
                ),
            )
        )

    authorized_set = set(keyids)
    for keyid, signature in md.signatures.items():
        if keyid in authorized_set:
            continue
        verifies: bool | None = None
        try:
            key = delegator.get_key(keyid)
            key.verify_signature(signature, payload)
            verifies = True
        except (ValueError, sslib_exceptions.UnverifiedSignatureError):
            verifies = False
        coverage.append(
            SignatureCoverage(
                keyid=keyid,
                authorized=False,
                signature_present=True,
                verifies=verifies,
                covers_version=current_version,
                detail="signature keyid is not authorized by the parent role",
            )
        )
        issues.append(
            Issue(
                CODE_UNEXPECTED_SIGNER,
                CATEGORY_OBJECT,
                SEVERITY_WARNING,
                f"{role} v{current_version} carries a signature from "
                f"unauthorized keyid {keyid!r}",
                {"role": role, "version": current_version, "keyid": keyid},
            )
        )

    threshold_met = valid_count >= role_definition.threshold
    if not threshold_met:
        issues.append(
            Issue(
                CODE_CURRENT_THRESHOLD_NOT_MET,
                CATEGORY_OBJECT,
                SEVERITY_ERROR,
                f"{role} v{current_version} has {valid_count}/"
                f"{role_definition.threshold} valid authorized signatures",
                {
                    "role": role,
                    "version": current_version,
                    "valid_signatures": valid_count,
                    "threshold": role_definition.threshold,
                },
            )
        )

    return role_definition.threshold, keyids, coverage, threshold_met


def _check_parent_expiry_alignment(
    graph: RenewalGraph,
    role: str,
    parent_name: str | None,
    proposed_expires: datetime | None,
    issues: list[Issue],
) -> None:
    """Add an advisory when a proposed child expiry outlives its parent.

    TUF does not forbid this, but repositories commonly renew the parent
    role first; the finding is warning-level and never changes the verdict.
    """
    if proposed_expires is None or parent_name is None or parent_name == role:
        return
    delegator_pair = graph.delegator_for(role)
    if delegator_pair is None:
        return
    _, parent_signed = delegator_pair
    if proposed_expires > parent_signed.expires:
        issues.append(
            Issue(
                CODE_PARENT_EXPIRY_BEFORE_CHILD,
                CATEGORY_OBJECT,
                SEVERITY_WARNING,
                f"Proposed expiry {format_utc(proposed_expires)} for {role!r} "
                f"is later than direct parent {parent_name!r} current expiry "
                f"{format_utc(parent_signed.expires)}; consider renewing the "
                "parent role first",
                {
                    "role": role,
                    "parent": parent_name,
                    "parent_expires": format_utc(parent_signed.expires),
                    "proposed_expires": format_utc(proposed_expires),
                },
            )
        )


def _check_time_constraints(
    request: RenewalRequest,
    current_version: int,
    current_expires: datetime,
    clock: datetime,
    issues: list[Issue],
) -> tuple[dict[str, Any], int | None, datetime | None]:
    """Evaluate fixed-clock and no-rollback time/version constraints."""
    span = request.renew_for
    proposed_version = (
        request.requested_version
        if request.requested_version is not None
        else current_version + 1
    )
    proposed_expires = clock + span if span > timedelta(0) else None

    if span <= timedelta(0):
        issues.append(
            Issue(
                CODE_SPAN_NON_POSITIVE,
                CATEGORY_OBJECT,
                SEVERITY_ERROR,
                f"Renewal span must be positive, got {span}",
                {"role": request.role, "span_seconds": span.total_seconds()},
            )
        )

    version_rollback = proposed_version <= current_version
    if version_rollback:
        issues.append(
            Issue(
                CODE_VERSION_ROLLBACK,
                CATEGORY_OBJECT,
                SEVERITY_ERROR,
                f"Proposed version v{proposed_version} is not greater than "
                f"current v{current_version}; version rollback is forbidden",
                {
                    "role": request.role,
                    "current_version": current_version,
                    "proposed_version": proposed_version,
                },
            )
        )

    expiry_rollback = False
    expiry_no_extension = False
    proposed_future = False
    if proposed_expires is not None:
        proposed_future = proposed_expires > clock
        if proposed_expires < current_expires:
            expiry_rollback = True
            issues.append(
                Issue(
                    CODE_EXPIRY_ROLLBACK,
                    CATEGORY_OBJECT,
                    SEVERITY_ERROR,
                    f"Proposed expiry {format_utc(proposed_expires)} is earlier "
                    f"than current expiry {format_utc(current_expires)}; "
                    "expiry rollback is forbidden",
                    {
                        "role": request.role,
                        "current_expires": format_utc(current_expires),
                        "proposed_expires": format_utc(proposed_expires),
                    },
                )
            )
        elif proposed_expires == current_expires:
            expiry_no_extension = True
            issues.append(
                Issue(
                    CODE_EXPIRY_NO_EXTENSION,
                    CATEGORY_OBJECT,
                    SEVERITY_ERROR,
                    "Proposed expiry equals current expiry; renewal must "
                    "extend validity",
                    {
                        "role": request.role,
                        "current_expires": format_utc(current_expires),
                    },
                )
            )

    time_check = {
        "clock": format_utc(clock),
        "current_expires": format_utc(current_expires),
        "proposed_expires": (
            format_utc(proposed_expires)
            if proposed_expires is not None
            else None
        ),
        "requested_span_days": span_days(span),
        "current_expired_at_clock": clock >= current_expires,
        "version_bump": proposed_version - current_version,
        "version_rollback": version_rollback,
        "expiry_rollback": expiry_rollback,
        "expiry_no_extension": expiry_no_extension,
        "proposed_expires_in_future": proposed_future,
    }
    return time_check, proposed_version, proposed_expires


def _evaluate_approval(
    request: RenewalRequest,
    policy: RenewalPolicy,
    issues: list[Issue],
) -> dict[str, Any]:
    """Evaluate the organization span policy and approval evidence."""
    span = request.renew_for
    oncall_cap = policy.oncall_max_span
    direct_allowed = span <= oncall_cap

    approvals_info: list[dict[str, Any]] = []
    granted_authority = timedelta(0)
    granted_approvers: set[str] = set()
    for approval in request.approvals:
        authority = policy.authority_for(approval.approver)
        approvals_info.append(
            {
                "approver": approval.approver,
                "ticket": approval.ticket,
                "granted": approval.granted,
                "note": approval.note,
                "authority_days": span_days(authority) if authority else None,
            }
        )
        if not approval.granted:
            continue
        if authority is None:
            issues.append(
                Issue(
                    CODE_UNKNOWN_APPROVER,
                    CATEGORY_APPROVAL,
                    SEVERITY_WARNING,
                    f"Approver {approval.approver!r} is not in the policy "
                    "authority table and contributes no authority",
                    {"role": request.role, "approver": approval.approver},
                )
            )
            continue
        granted_approvers.add(approval.approver)
        granted_authority = max(granted_authority, authority)

    if span > oncall_cap:
        issues.append(
            Issue(
                CODE_ONCALL_SPAN_EXCEEDED,
                CATEGORY_APPROVAL,
                SEVERITY_INFO,
                f"Requested span {span_days(span):g}d exceeds the on-call "
                f"direct-approval limit {span_days(oncall_cap):g}d "
                "(organization agreement); escalated approval is required",
                {
                    "role": request.role,
                    "requested_span_days": span_days(span),
                    "oncall_max_span_days": span_days(oncall_cap),
                },
            )
        )

    complete = granted_authority >= span > timedelta(0)
    missing_approvers: list[str] = []
    required_approver = (
        policy.required_approver(span) if span > timedelta(0) else None
    )
    if not complete and span > timedelta(0):
        for approver, authority in (policy.authorities or {}).items():
            if authority >= span and approver not in granted_approvers:
                missing_approvers.append(approver)
        if not request.approvals:
            code_message = (
                "No approval records attached; the renewal cannot be approved "
                "by the on-call duty"
            )
        else:
            code_message = (
                f"Approval authority covers {span_days(granted_authority):g}d "
                f"but the request spans {span_days(span):g}d; approval chain "
                "is incomplete"
            )
        issues.append(
            Issue(
                CODE_APPROVAL_MISSING,
                CATEGORY_APPROVAL,
                SEVERITY_ERROR,
                code_message,
                {
                    "role": request.role,
                    "requested_span_days": span_days(span),
                    "granted_authority_days": span_days(granted_authority),
                    "missing_approvers": missing_approvers,
                    "required_approver": required_approver,
                },
            )
        )

    return {
        "oncall_max_span_days": span_days(oncall_cap),
        "requested_span_days": span_days(span),
        "direct_oncall_allowed": direct_allowed,
        "approvals": approvals_info,
        "granted_authority_days": span_days(granted_authority),
        "complete": complete,
        "missing_approvers": missing_approvers,
        "required_approver": required_approver,
    }


def _build_draft(
    md: Metadata, proposed_version: int, proposed_expires: datetime
) -> Metadata:
    """Return a deep-copied draft with the proposed version and expiry."""
    draft = copy.deepcopy(md)
    draft.signed.version = proposed_version
    draft.signed.expires = proposed_expires
    draft.signatures.clear()
    return draft


def _sign_and_verify_draft(
    draft: Metadata,
    graph: RenewalGraph,
    role: str,
    role_signers: Sequence[Signer],
    issues: list[Issue],
) -> tuple[bool, list[str], bool | None]:
    """Sign the draft with fixture signers and verify against the parent."""
    if not role_signers:
        return False, [], None

    keyids: list[str] = []
    for index, signer in enumerate(role_signers):
        signature = draft.sign(signer, append=index > 0)
        keyids.append(signature.keyid)

    delegator_pair = graph.delegator_for(role)
    if delegator_pair is None:
        issues.append(
            Issue(
                CODE_DELEGATION_NOT_FOUND,
                CATEGORY_OBJECT,
                SEVERITY_ERROR,
                f"Cannot verify draft for {role!r}: parent delegation missing",
            )
        )
        return True, keyids, False

    _, delegator = delegator_pair
    try:
        result = delegator.get_verification_result(
            role, draft.signed_bytes, draft.signatures
        )
    except ValueError:
        issues.append(
            Issue(
                CODE_DELEGATION_NOT_FOUND,
                CATEGORY_OBJECT,
                SEVERITY_ERROR,
                f"Parent does not define {role!r} for draft verification",
            )
        )
        return True, keyids, False

    verified = result.verified
    if not verified:
        issues.append(
            Issue(
                CODE_DRAFT_THRESHOLD_NOT_MET,
                CATEGORY_OBJECT,
                SEVERITY_ERROR,
                f"Renewed draft for {role} fails parent threshold "
                f"({len(result.signed)}/{result.threshold} valid signatures)",
                {
                    "role": role,
                    "valid_signatures": len(result.signed),
                    "threshold": result.threshold,
                },
            )
        )
    return True, keyids, verified
