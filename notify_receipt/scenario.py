"""The local-domain notification article used by the demo and tests.

Every http(s) host is a fully local / reserved domain
(.local, .localhost, .test).  The article deliberately contains the four
interesting outcomes: editor-annotated jump, auto-recognized plain URL,
unannotated existing link, policy-rejected domain, unsafe scheme and an
approval-rejected editor jump.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any

from notify_receipt.model import (
    ActionReceipt,
    LinkAction,
)

DEMO_ARTICLE_ID = "ART-NOTIFY-20261203-064"
DEMO_TITLE = "通知聚合日报（2026-12-03）"

DEMO_BODY = """<h2>通知聚合日报（2026-12-03）</h2>
<p>各位用户好：今日通知中的外部跳转都在同一个编辑器内处理；编辑手工插入的跳转必须注明原因，纯文本 URL 由 Bleach 自动识别，两者走不同审批。</p>
<p>1. 您的取件包裹已到达西区驿站，请<a href="https://notice.notify.local/parcel/8848?station=west" data-link-reason="通知正文需要跳转到取件详情页，供用户核对取件码与驿站营业时间">查看取件详情</a>。</p>
<p>2. 告警平台状态页可直接访问：https://status.alert.localhost/incident/20261203 （只读状态页，无需登录）。</p>
<p>3. 链接审核规范请参考 <a href="https://review.docs.test/policy/links">链接审核规范</a>，新编辑发布前必读。</p>
<p>4. 去年同期归档公告：<a href="https://archive.notify.local/old/2025/notice-1203" data-link-reason="本期通知引用历史归档，需跳转本地归档站核对原文">2025 年 12 月归档</a>。</p>
<p>5. 第三方物流跟踪演练链接：<a href="https://track.third-party.test/click/abc123" data-link-reason="编辑注明：需要跳转物流跟踪页展示实时轨迹">物流跟踪</a>。</p>
<p>6. 异常脏数据（安全演练）：<a href="javascript:alert(1)" data-link-reason="安全演练使用的脚本协议链接">脚本协议链接</a>。</p>
<p>纯标点段落：……！！？？??? ... ,,, ——</p>
"""

#: Approval decisions the publishing system records after querying the preview
#: receipt.  Matching is by redacted URL prefix (query strings are redacted).
DEMO_APPROVAL_PLAN: list[dict[str, str]] = [
    {
        "href_prefix": "https://notice.notify.local/parcel/8848",
        "decision": "approved",
        "approver": "reviewer-lin",
        "record_id": "APR-20261203-01",
        "reason": "跳转目标为通知平台自有取件详情页，编辑原因明确，同意发布",
    },
    {
        "href_prefix": "https://archive.notify.local/old/2025/notice-1203",
        "decision": "rejected",
        "approver": "reviewer-lin",
        "record_id": "APR-20261203-02",
        "reason": "本期通知与 2025 年归档内容无关，归档链接不进入本期发布",
    },
]

#: Edge-case inputs called out by the task.
EMPTY_BODY = ""
PUNCTUATION_BODY = "……！！？？??? ... ,,, ——"
EXISTING_LINKS_BODY = (
    '<p>帮助入口：<a href="https://help.docs.test/start" '
    'data-link-reason="通知页帮助中心跳转，供用户查阅操作指引">使用帮助</a>；'
    '规则原文：<a href="https://review.docs.test/rules">'
    "https://review.docs.test/rules</a>。</p>"
)


@dataclass
class ComparisonRow:
    """One logical link joined across the preview and publish receipts."""

    action_id: str
    order: int
    kind: str
    route: str
    anchor_text: str
    host: str | None
    preview_clickable: bool
    preview_decision: str
    preview_reason: str
    preview_source: str | None
    publish_clickable: bool
    publish_decision: str
    publish_reason: str
    publish_source: str | None
    approval_record: dict[str, Any] | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _row_from_actions(
    preview_action: LinkAction, publish_action: LinkAction | None
) -> ComparisonRow:
    if publish_action is None:
        publish_action = preview_action
    return ComparisonRow(
        action_id=preview_action.action_id,
        order=preview_action.order,
        kind=preview_action.kind,
        route=preview_action.route,
        anchor_text=preview_action.anchor_text,
        host=preview_action.host,
        preview_clickable=preview_action.rendered_as_link,
        preview_decision=preview_action.decision,
        preview_reason=preview_action.review_reason,
        preview_source=preview_action.reject_source,
        publish_clickable=publish_action.rendered_as_link,
        publish_decision=publish_action.decision,
        publish_reason=publish_action.review_reason,
        publish_source=publish_action.reject_source,
        approval_record=(
            publish_action.approval.to_dict()
            if publish_action.approval is not None
            else None
        ),
    )


def build_comparison(
    preview_receipt: ActionReceipt, publish_receipt: ActionReceipt
) -> list[ComparisonRow]:
    """Join preview and publish actions by deterministic action id."""
    publish_by_id = {action.action_id: action for action in publish_receipt.actions}
    rows: list[ComparisonRow] = []
    for preview_action in sorted(preview_receipt.actions, key=lambda item: item.order):
        rows.append(
            _row_from_actions(
                preview_action, publish_by_id.get(preview_action.action_id)
            )
        )
    return rows


def render_comparison_markdown(
    rows: list[ComparisonRow], *, article_id: str = DEMO_ARTICLE_ID
) -> str:
    """Render the human-readable preview-vs-publish comparison report."""
    lines = [
        f"# 通知链接预审 / 发布对比（{article_id}）",
        "",
        "域名全部为完全本地域名（.local / .localhost / .test）。",
        "",
        "| # | 可点击文字 | 域名 | 预审：可点击 / 决定 / 原因来源 | "
        "发布：可点击 / 决定 / 原因来源 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        preview_cell = (
            f"{'可点击' if row.preview_clickable else '纯文本'}；"
            f"{row.preview_decision}；"
            f"来源={row.preview_source or '-'}；{row.preview_reason}"
        )
        publish_cell = (
            f"{'可点击' if row.publish_clickable else '纯文本'}；"
            f"{row.publish_decision}；"
            f"来源={row.publish_source or '-'}；{row.publish_reason}"
        )
        lines.append(
            f"| {row.order} | {row.anchor_text} | {row.host or '-'} | "
            f"{preview_cell} | {publish_cell} |"
        )
    lines.extend(
        [
            "",
            "## 结论",
            "",
            "- 预审阶段保留全部策略通过的链接为可点击状态，并标注审批通道；"
            "策略拒绝的链接在回调阶段已降级为纯文本，拒绝来源写入收据。",
            "- 发布阶段只有自动 URL 策略通过或编辑审批通过的链接保持可点击；"
            "审批被拒绝的编辑链接同样降级为纯文本，并保留审批记录来源。",
            "- 空文本、纯标点不产生任何动作；已有链接只经过回调阶段，"
            "不会被 linkifier 重复包裹。",
            "",
        ]
    )
    return "\n".join(lines)
