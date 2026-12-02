"""Recorded Bleach callback chain for notification-page links.

The chain is a list of ordinary Bleach callbacks (same signature as
bleach.callbacks.nofollow).  Bleach stops the chain as soon as a callback
returns None and drops the anchor to plain text; this chain records the name
of the callback that returned None on the LinkAction so the receipt always
keeps the decision source.
"""

from __future__ import annotations

from dataclasses import dataclass

from urllib.parse import urlsplit

from bleach import callbacks as bleach_callbacks

from notify_receipt.model import (
    CODE_ATTR,
    CallbackDecision,
    DECISION_AUTO_APPROVED,
    DECISION_APPROVED,
    DECISION_PENDING_APPROVAL,
    DECISION_REJECTED,
    EDITOR_REASON_KEY,
    HREF_KEY,
    KIND_AUTO_EMAIL,
    KIND_AUTO_URL,
    KIND_EDITOR_EXTERNAL,
    KIND_EXISTING_LINK,
    MIN_EDITOR_REASON_CHARS,
    RC_APPROVAL_GRANTED,
    RC_APPROVAL_MISSING,
    RC_APPROVAL_REJECTED,
    RC_AUTO_POLICY_APPROVED,
    RC_AUTO_URL_DETECTED,
    RC_AWAITING_EDITOR_APPROVAL,
    RC_DOMAIN_NOT_ALLOWLISTED,
    RC_EDITOR_REASON_RECORDED,
    RC_MISSING_EDITOR_REASON,
    RC_SCHEME_NOT_ALLOWED,
    RECEIPT_ID_ATTR,
    ROUTE_ATTR,
    ROUTE_AUTO_URL_POLICY,
    ROUTE_EDITOR_REASON_APPROVAL,
    STATUS_ATTR,
    STAGE_PREVIEW,
    ApprovalRecord,
    LinkAction,
    compute_action_id,
    host_of,
    redact_href,
    sha256_hex,
)


@dataclass(frozen=True)
class PolicyConfig:
    """Policy knobs shared by the callback gates and the receipt policy."""

    allowed_host_suffixes: tuple[str, ...]
    allowed_schemes: tuple[str, ...]
    local_tlds: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "allowed_host_suffixes": list(self.allowed_host_suffixes),
            "allowed_schemes": list(self.allowed_schemes),
            "local_tlds": list(self.local_tlds),
        }


def classify_link(href: str, is_new: bool, attrs: dict) -> tuple[str, str]:
    """Classify a link the way the shared editor sees it.

    is_new=True means Bleach created the anchor from a matched URL/email in
    text (auto recognition).  is_new=False means the anchor already existed
    in the editor HTML; an editor reason attribute moves it onto the
    editor-reason approval route, otherwise it is an unannotated existing
    link that still has to satisfy the reason rule.
    """
    if is_new:
        if href.startswith("mailto:"):
            return KIND_AUTO_EMAIL, ROUTE_AUTO_URL_POLICY
        return KIND_AUTO_URL, ROUTE_AUTO_URL_POLICY

    reason = attrs.get(EDITOR_REASON_KEY, "")
    if isinstance(reason, str) and reason.strip():
        return KIND_EDITOR_EXTERNAL, ROUTE_EDITOR_REASON_APPROVAL
    return KIND_EXISTING_LINK, ROUTE_EDITOR_REASON_APPROVAL


class AuditCallbackChain:
    """A Bleach callback list that builds a per-link decision trail."""

    def __init__(
        self,
        *,
        article_id: str,
        stage: str,
        policy: PolicyConfig,
        actions: list[LinkAction],
        approvals=None,
    ) -> None:
        self.article_id = article_id
        self.stage = stage
        self.policy = policy
        self.actions = actions
        self.approvals = approvals
        self._occurrence = 0
        self._current: LinkAction | None = None
        self.callbacks = [
            self.begin_link,
            self.reason_gate,
            self.protocol_gate,
            self.domain_gate,
            self.approval_gate,
            self.nofollow_stage,
            self.target_blank_stage,
            self.stamp_receipt,
        ]

    def _record(self, callback: str, outcome: str, note: str = "") -> None:
        if self._current is not None:
            self._current.callback_trail.append(
                CallbackDecision(callback=callback, outcome=outcome, note=note)
            )

    def _reject(
        self,
        action: LinkAction,
        source: str,
        code: str,
        reason: str,
        note: str = "",
    ) -> None:
        action.decision = DECISION_REJECTED
        action.reject_source = source
        action.reason_code = code
        action.review_reason = reason
        self._record(source, "rejected", note or reason)

    def begin_link(self, attrs: dict, new: bool = False) -> dict:
        href = str(attrs.get(HREF_KEY, "") or "")
        anchor_text = str(attrs.get("_text", "") or "")
        self._occurrence += 1
        occurrence = self._occurrence
        kind, route = classify_link(href, new, attrs)
        action = LinkAction(
            action_id=compute_action_id(self.article_id, href, anchor_text, occurrence),
            article_id=self.article_id,
            stage=self.stage,
            order=occurrence,
            kind=kind,
            route=route,
            anchor_text=anchor_text,
            href_redacted=redact_href(href),
            host=host_of(href),
            url_digest=sha256_hex(href)[:16],
        )
        self._current = action
        self.actions.append(action)
        self._record(
            "ChainBegin",
            "passed",
            f"new={new}; kind={kind}; route={route}; order={occurrence}",
        )
        return attrs

    def reason_gate(self, attrs: dict, new: bool = False) -> dict | None:
        action = self._current
        assert action is not None
        if action.route != ROUTE_EDITOR_REASON_APPROVAL:
            action.reason_code = RC_AUTO_URL_DETECTED
            action.review_reason = (
                "Bleach linkifier 自动识别的普通 URL，无需编辑注明原因，"
                "走普通 URL 自动审批通道"
            )
            self._record(
                "EditorReasonGate",
                "passed",
                "auto-detected URL is exempt from the editor-reason rule",
            )
            return attrs

        raw_reason = attrs.get(EDITOR_REASON_KEY, "")
        reason = raw_reason.strip() if isinstance(raw_reason, str) else ""
        action.editor_reason = reason or None
        if len(reason) < MIN_EDITOR_REASON_CHARS:
            self._reject(
                action,
                "EditorReasonGate",
                RC_MISSING_EDITOR_REASON,
                "通知页外部跳转必须由编辑注明原因（data-link-reason 为空或过短），"
                "该链接在回调阶段被拒绝并退回编辑补充",
                note=f"reason_length={len(reason)}",
            )
            return None

        action.reason_code = RC_EDITOR_REASON_RECORDED
        action.review_reason = f"编辑已注明跳转原因：{reason}"
        self._record(
            "EditorReasonGate",
            "passed",
            f"editor reason recorded ({len(reason)} chars)",
        )
        return attrs

    def protocol_gate(self, attrs: dict, new: bool = False) -> dict | None:
        action = self._current
        assert action is not None
        href = str(attrs.get(HREF_KEY, "") or "")
        scheme = urlsplit(href).scheme.lower()
        if scheme and scheme not in self.policy.allowed_schemes:
            self._reject(
                action,
                "ProtocolSafetyCallback",
                RC_SCHEME_NOT_ALLOWED,
                f"链接协议 {scheme!r} 不在允许列表 "
                f"{list(self.policy.allowed_schemes)}，回调拒绝生成可点击链接",
                note=f"href={action.href_redacted}",
            )
            return None
        self._record(
            "ProtocolSafetyCallback",
            "passed",
            f"scheme={scheme or 'relative'} allowed",
        )
        return attrs

    def domain_gate(self, attrs: dict, new: bool = False) -> dict | None:
        action = self._current
        assert action is not None
        href = str(attrs.get(HREF_KEY, "") or "")
        scheme = urlsplit(href).scheme.lower()
        if scheme in ("http", "https"):
            host = action.host or ""
            allowed = self.policy.allowed_host_suffixes
            matched = host == "" or any(
                host == suffix or host.endswith("." + suffix) for suffix in allowed
            )
            if not matched:
                self._reject(
                    action,
                    "LocalDomainAllowlist",
                    RC_DOMAIN_NOT_ALLOWLISTED,
                    f"域名 {host!r} 不在通知页允许的本地域名清单 {list(allowed)}；"
                    "linkifier 能识别该域名，但发布策略在回调阶段拒绝",
                )
                return None
            self._record(
                "LocalDomainAllowlist",
                "passed",
                f"host {host} matches a local allowlist suffix",
            )
            return attrs

        self._record(
            "LocalDomainAllowlist",
            "passed",
            f"scheme={scheme or 'relative'}; host allowlist not applied",
        )
        return attrs

    def approval_gate(self, attrs: dict, new: bool = False) -> dict | None:
        action = self._current
        assert action is not None

        if self.stage == STAGE_PREVIEW:
            if action.route == ROUTE_AUTO_URL_POLICY:
                action.decision = DECISION_AUTO_APPROVED
                action.reason_code = RC_AUTO_POLICY_APPROVED
                action.review_reason = (
                    "预审：自动识别 URL 已通过协议与本地域名策略，走普通 URL 自动审批"
                )
            else:
                action.decision = DECISION_PENDING_APPROVAL
                action.reason_code = RC_AWAITING_EDITOR_APPROVAL
                action.review_reason = (
                    "预审：编辑原因与策略校验通过，等待编辑审批流；"
                    "与自动 URL 使用同一编辑器但走不同审批通道"
                )
            self._record(
                "ApprovalGate",
                "passed",
                f"preview stage decision={action.decision}",
            )
            return attrs

        if action.route == ROUTE_AUTO_URL_POLICY:
            action.decision = DECISION_APPROVED
            action.approval = ApprovalRecord(
                action_id=action.action_id,
                decision="approved",
                approver="system:auto-url-policy",
                reason="协议与本地域名回调全部通过，普通 URL 自动审批",
                record_id="AUTO-POLICY",
            )
            action.reason_code = RC_AUTO_POLICY_APPROVED
            action.review_reason = (
                "发布：普通 URL 自动审批通过（本地域名与协议策略均通过）"
            )
            self._record("ApprovalGate", "passed", "auto URL approved by policy")
            return attrs

        record = self.approvals.get(action.action_id) if self.approvals else None
        if record is None:
            self._reject(
                action,
                "ApprovalGate",
                RC_APPROVAL_MISSING,
                "发布：该编辑注明原因的外部跳转没有对应的审批记录，"
                "不予发布为可点击链接",
                note="approval ledger miss",
            )
            return None

        action.approval = record
        if record.decision != "approved":
            self._reject(
                action,
                "ApprovalGate",
                RC_APPROVAL_REJECTED,
                f"发布：编辑审批被拒绝（审批记录 {record.record_id}，"
                f"审批人 {record.approver}）：{record.reason}",
                note=(f"upstream decision source={record.record_id}/{record.approver}"),
            )
            return None

        action.decision = DECISION_APPROVED
        action.reason_code = RC_APPROVAL_GRANTED
        action.review_reason = (
            f"发布：编辑原因与跳转经 {record.approver} 审批通过"
            f"（审批记录 {record.record_id}）"
        )
        self._record(
            "ApprovalGate",
            "passed",
            f"approved via {record.record_id} by {record.approver}",
        )
        return attrs

    def nofollow_stage(self, attrs: dict, new: bool = False) -> dict:
        attrs = bleach_callbacks.nofollow(attrs, new)
        self._record("BleachNofollow", "passed", "Bleach nofollow callback applied")
        return attrs

    def target_blank_stage(self, attrs: dict, new: bool = False) -> dict:
        attrs = bleach_callbacks.target_blank(attrs, new)
        self._record(
            "BleachTargetBlank", "passed", "Bleach target_blank callback applied"
        )
        return attrs

    def stamp_receipt(self, attrs: dict, new: bool = False) -> dict:
        action = self._current
        assert action is not None
        rel_key = (None, "rel")
        rel_values = [value for value in attrs.get(rel_key, "").split(" ") if value]
        for token in ("noopener", "noreferrer"):
            if token not in rel_values:
                rel_values.append(token)
        attrs[rel_key] = " ".join(rel_values)
        attrs[(None, RECEIPT_ID_ATTR)] = action.action_id
        attrs[(None, ROUTE_ATTR)] = action.route
        attrs[(None, STATUS_ATTR)] = action.decision
        attrs[(None, CODE_ATTR)] = action.reason_code or ""
        self._record(
            "ReceiptStamp",
            "passed",
            f"stamped {RECEIPT_ID_ATTR}={action.action_id}",
        )
        return attrs
