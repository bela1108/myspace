"""Data model for low-sensitivity link action receipts.

The receipt intentionally records *actions on links* rather than the full
article body:

* the article body is only represented by a SHA-256 fingerprint;
* URLs are redacted to ``scheme://host/path`` (user info, query string and
  fragment are dropped) and the full URL is only retained as a short digest;
* the editor-provided reason and the system audit reason are kept because
  they are the mandatory review evidence the workflow is built around.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

RECEIPT_VERSION = "1.0"

#: Link kinds as classified by the callback chain.
KIND_AUTO_URL = "auto_url"
KIND_AUTO_EMAIL = "auto_email"
KIND_EDITOR_EXTERNAL = "editor_external"
KIND_EXISTING_LINK = "existing_link"

#: Approval routes.  Editor-annotated jumps and auto-recognized URLs share
#: one editor surface but never share an approval channel.
ROUTE_AUTO_URL_POLICY = "auto_url_policy"
ROUTE_EDITOR_REASON_APPROVAL = "editor_reason_approval"

#: Pipeline stages.
STAGE_PREVIEW = "preview"
STAGE_PUBLISH = "publish"

#: Terminal decisions recorded on a link action.
DECISION_DETECTED = "detected"
DECISION_AUTO_APPROVED = "auto_approved"
DECISION_PENDING_APPROVAL = "pending_editor_approval"
DECISION_APPROVED = "approved"
DECISION_REJECTED = "rejected"

#: Stable reason codes (safe for query filters and dashboards).
RC_MISSING_EDITOR_REASON = "missing_editor_reason"
RC_EDITOR_REASON_RECORDED = "editor_reason_recorded"
RC_AUTO_URL_DETECTED = "auto_url_detected"
RC_SCHEME_NOT_ALLOWED = "scheme_not_allowed"
RC_DOMAIN_NOT_ALLOWLISTED = "domain_not_allowlisted"
RC_AWAITING_EDITOR_APPROVAL = "awaiting_editor_approval"
RC_AUTO_POLICY_APPROVED = "auto_policy_approved"
RC_APPROVAL_MISSING = "approval_missing"
RC_APPROVAL_REJECTED = "approval_rejected"
RC_APPROVAL_GRANTED = "approval_granted"

#: Bleach attribute-map keys.
HREF_KEY = (None, "href")
EDITOR_REASON_KEY = (None, "data-link-reason")
RECEIPT_ID_ATTR = "data-receipt-id"
ROUTE_ATTR = "data-review-route"
STATUS_ATTR = "data-review-status"
CODE_ATTR = "data-review-code"

#: Fully local / reserved TLDs used to build the demo linkifier regex.
DEFAULT_LOCAL_TLDS = ("local", "localhost", "test", "example", "invalid")

#: Stricter publishing allowlist: only these local host suffixes may reach
#: the published notification page.
DEFAULT_ALLOWED_HOST_SUFFIXES = (
    "notify.local",
    "alert.localhost",
    "docs.test",
    "example.test",
)

#: Schemes allowed in final links.  Empty scheme means a relative link.
DEFAULT_ALLOWED_SCHEMES = ("http", "https", "mailto")

#: Minimum meaningful length for an editor-supplied reason.
MIN_EDITOR_REASON_CHARS = 2


def utc_now_iso() -> str:
    """Return a timezone-aware UTC timestamp in ISO-8601 seconds."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def compute_action_id(
    article_id: str, href: str, anchor_text: str, occurrence: int
) -> str:
    """Deterministic action id shared by preview and publish passes."""
    raw = "\x1f".join((article_id, href or "", anchor_text or "", str(occurrence)))
    return "ACT-" + sha256_hex(raw)[:16]


def article_fingerprint(body: str) -> str:
    """Fingerprint of the article body; the body itself is never stored."""
    return "sha256:" + sha256_hex(body)


def host_of(href: str) -> str | None:
    """Lower-cased hostname for an absolute URL, or ``None``."""
    if not href:
        return None
    try:
        host = urlsplit(href).hostname
    except ValueError:
        return None
    return host.lower() if host else None


def redact_href(href: str) -> str:
    """Redact a URL for receipt storage.

    HTTP(S) URLs keep scheme/host/port/path but lose user info, query and
    fragment.  ``mailto:`` addresses are fully redacted.  Other schemes keep
    only the scheme and path component.
    """
    if not href:
        return ""
    try:
        parts = urlsplit(href)
    except ValueError:
        return href.split("?", 1)[0].split("#", 1)[0]

    scheme = parts.scheme.lower()
    if scheme in ("http", "https"):
        host = parts.hostname or ""
        if parts.port and not (
            (scheme == "http" and parts.port == 80)
            or (scheme == "https" and parts.port == 443)
        ):
            host = f"{host}:{parts.port}"
        return f"{scheme}://{host}{parts.path or '/'}"
    if scheme == "mailto":
        return "mailto:<redacted>"
    if scheme:
        return f"{scheme}:{parts.path or ''}"
    return href.split("?", 1)[0].split("#", 1)[0]


@dataclass
class CallbackDecision:
    """One callback stage observation for a single link."""

    callback: str
    outcome: str  # "passed" or "rejected"
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "callback": self.callback,
            "outcome": self.outcome,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CallbackDecision":
        return cls(
            callback=data["callback"],
            outcome=data["outcome"],
            note=data.get("note", ""),
        )


@dataclass
class ApprovalRecord:
    """An external approval decision (the publishing system's source)."""

    action_id: str
    decision: str  # "approved" or "rejected"
    approver: str
    reason: str
    record_id: str
    decided_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "decision": self.decision,
            "approver": self.approver,
            "reason": self.reason,
            "record_id": self.record_id,
            "decided_at": self.decided_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ApprovalRecord":
        return cls(
            action_id=data["action_id"],
            decision=data["decision"],
            approver=data["approver"],
            reason=data["reason"],
            record_id=data["record_id"],
            decided_at=data.get("decided_at"),
        )


class ApprovalLedger:
    """In-memory approval decisions keyed by deterministic ``action_id``.

    In a real deployment this is the publishing system's approval queue;
    the demo seeds it from the preview receipt query.
    """

    def __init__(self, records: list[ApprovalRecord] | None = None) -> None:
        self._records: dict[str, ApprovalRecord] = {}
        for record in records or []:
            self.add(record)

    def add(self, record: ApprovalRecord) -> None:
        self._records[record.action_id] = record

    def record(
        self,
        action_id: str,
        decision: str,
        *,
        approver: str,
        reason: str,
        record_id: str,
        decided_at: str | None = None,
    ) -> ApprovalRecord:
        record = ApprovalRecord(
            action_id=action_id,
            decision=decision,
            approver=approver,
            reason=reason,
            record_id=record_id,
            decided_at=decided_at,
        )
        self.add(record)
        return record

    def get(self, action_id: str) -> ApprovalRecord | None:
        return self._records.get(action_id)

    def all(self) -> list[ApprovalRecord]:
        return list(self._records.values())


@dataclass
class LinkAction:
    """One link action in a receipt (the unit the publishing system queries)."""

    action_id: str
    article_id: str
    stage: str
    order: int
    kind: str
    route: str
    anchor_text: str
    href_redacted: str
    host: str | None
    url_digest: str
    editor_reason: str | None = None
    decision: str = DECISION_DETECTED
    reason_code: str | None = None
    review_reason: str = ""
    reject_source: str | None = None
    callback_trail: list[CallbackDecision] = field(default_factory=list)
    approval: ApprovalRecord | None = None
    rendered_as_link: bool = False
    final_anchor_text: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "article_id": self.article_id,
            "stage": self.stage,
            "order": self.order,
            "kind": self.kind,
            "route": self.route,
            "anchor_text": self.anchor_text,
            "href_redacted": self.href_redacted,
            "host": self.host,
            "url_digest": self.url_digest,
            "editor_reason": self.editor_reason,
            "decision": self.decision,
            "reason_code": self.reason_code,
            "review_reason": self.review_reason,
            "reject_source": self.reject_source,
            "callback_trail": [item.to_dict() for item in self.callback_trail],
            "approval": self.approval.to_dict() if self.approval else None,
            "rendered_as_link": self.rendered_as_link,
            "final_anchor_text": self.final_anchor_text,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LinkAction":
        return cls(
            action_id=data["action_id"],
            article_id=data["article_id"],
            stage=data["stage"],
            order=data["order"],
            kind=data["kind"],
            route=data["route"],
            anchor_text=data["anchor_text"],
            href_redacted=data["href_redacted"],
            host=data.get("host"),
            url_digest=data["url_digest"],
            editor_reason=data.get("editor_reason"),
            decision=data.get("decision", DECISION_DETECTED),
            reason_code=data.get("reason_code"),
            review_reason=data.get("review_reason", ""),
            reject_source=data.get("reject_source"),
            callback_trail=[
                CallbackDecision.from_dict(item)
                for item in data.get("callback_trail", [])
            ],
            approval=(
                ApprovalRecord.from_dict(data["approval"])
                if data.get("approval")
                else None
            ),
            rendered_as_link=data.get("rendered_as_link", False),
            final_anchor_text=data.get("final_anchor_text"),
        )


@dataclass
class ActionReceipt:
    """A queryable receipt for one article in one pipeline stage."""

    receipt_id: str
    article_id: str
    stage: str
    generated_at: str
    article_fingerprint: str
    policy: dict[str, Any]
    actions: list[LinkAction]
    receipt_version: str = RECEIPT_VERSION

    def summary(self) -> dict[str, Any]:
        decision_counts: dict[str, int] = {}
        reject_sources: set[str] = set()
        for action in self.actions:
            decision_counts[action.decision] = (
                decision_counts.get(action.decision, 0) + 1
            )
            if action.reject_source:
                reject_sources.add(action.reject_source)
        return {
            "action_count": len(self.actions),
            "clickable_count": sum(
                1 for action in self.actions if action.rendered_as_link
            ),
            "rejected_count": sum(
                1 for action in self.actions if action.decision == DECISION_REJECTED
            ),
            "pending_count": sum(
                1
                for action in self.actions
                if action.decision == DECISION_PENDING_APPROVAL
            ),
            "decision_counts": decision_counts,
            "reject_sources": sorted(reject_sources),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_version": self.receipt_version,
            "receipt_id": self.receipt_id,
            "article_id": self.article_id,
            "stage": self.stage,
            "generated_at": self.generated_at,
            "article_fingerprint": self.article_fingerprint,
            "policy": self.policy,
            "summary": self.summary(),
            "actions": [action.to_dict() for action in self.actions],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(
            self.to_dict(), ensure_ascii=False, indent=indent, sort_keys=False
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ActionReceipt":
        return cls(
            receipt_id=data["receipt_id"],
            article_id=data["article_id"],
            stage=data["stage"],
            generated_at=data["generated_at"],
            article_fingerprint=data["article_fingerprint"],
            policy=data.get("policy", {}),
            actions=[LinkAction.from_dict(item) for item in data.get("actions", [])],
            receipt_version=data.get("receipt_version", RECEIPT_VERSION),
        )


Clock = Callable[[], str]
