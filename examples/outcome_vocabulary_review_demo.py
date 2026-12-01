#!/usr/bin/env python3
"""Demonstrate the post-transformation outcome vocabulary review.

Run with:

    python examples/outcome_vocabulary_review_demo.py

The scenario mirrors the review task: two sources normalize their native status
field into the canonical outcome field. The Chinese source's raw vocabulary
incidentally carries an extra 未知 token whose mapping to unknown is still
pending approval. The report keeps missing mappings and unobserved vocabulary
entries separate, and explains the two events that look identical after
folding by anchoring each one to its concrete vocabulary row or fold step.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sigma.vocabulary_review import (  # noqa: E402
    ApprovalStatus,
    FoldStep,
    MappingEntry,
    OutcomeRule,
    RuleOperator,
    SourceVocabulary,
    review_vocabularies,
)

LINUX_SOURCE = "linux_auth"
WINDOWS_SOURCE = "windows_event"


def build_vocabularies() -> list[SourceVocabulary]:
    linux = SourceVocabulary(
        source=LINUX_SOURCE,
        status_field="status",
        fold_steps=[FoldStep.strip(), FoldStep.casefold()],
        mappings=[
            MappingEntry(LINUX_SOURCE, "success", "success", ApprovalStatus.APPROVED),
            MappingEntry(LINUX_SOURCE, "failure", "failure", ApprovalStatus.APPROVED),
            MappingEntry(LINUX_SOURCE, "unknown", "unknown", ApprovalStatus.APPROVED),
        ],
        description="英文认证来源：状态字段 status，折叠后查词表",
    )
    windows = SourceVocabulary(
        source=WINDOWS_SOURCE,
        status_field="状态",
        mappings=[
            MappingEntry(WINDOWS_SOURCE, "成功", "success", ApprovalStatus.APPROVED),
            MappingEntry(WINDOWS_SOURCE, "失败", "failure", ApprovalStatus.APPROVED),
            MappingEntry(
                WINDOWS_SOURCE,
                "未知",
                "unknown",
                ApprovalStatus.PENDING,
                note="原词表捎带的未知，映射尚未批准",
            ),
            MappingEntry(
                WINDOWS_SOURCE,
                "已取消",
                "cancelled",
                ApprovalStatus.APPROVED,
                note="已登记但本批事件未出现",
            ),
        ],
        description="中文事件来源：状态字段 状态，原词表额外含 未知",
    )
    return [linux, windows]


def build_events() -> list[dict]:
    return [
        {"event_id": "evt-l-001", "source": LINUX_SOURCE, "data": {"status": " Success "}},
        {"event_id": "evt-l-002", "source": LINUX_SOURCE, "data": {"status": "failure"}},
        {"event_id": "evt-l-003", "source": LINUX_SOURCE, "data": {"status": "unknown"}},
        {"event_id": "evt-w-001", "source": WINDOWS_SOURCE, "data": {"状态": "成功"}},
        {"event_id": "evt-w-002", "source": WINDOWS_SOURCE, "data": {"状态": "失败"}},
        {"event_id": "evt-w-003", "source": WINDOWS_SOURCE, "data": {"状态": "未知"}},
        {"event_id": "evt-w-004", "source": WINDOWS_SOURCE, "data": {"状态": "超时"}},
        {"event_id": "evt-w-005", "source": WINDOWS_SOURCE, "data": {"状态": "成功"}},
    ]


def build_rules() -> list[OutcomeRule]:
    return [
        OutcomeRule(
            "rule-outcome-unknown",
            "unknown",
            description="检出 outcome=unknown 的事件（验证批准闸门）",
        ),
        OutcomeRule(
            "rule-outcome-success",
            ["success"],
            operator=RuleOperator.IN,
            description="检出 outcome 属于 success 的事件",
        ),
    ]


def main() -> int:
    report = review_vocabularies(build_vocabularies(), build_events(), build_rules())
    print(report.render_text())

    unknown_group = report.fold_group("unknown")
    if unknown_group is not None:
        approved_member = next(member for member in unknown_group.members if member.authoritative)
        gated_member = next(member for member in unknown_group.members if not member.authoritative)
        print("关键结论：两个事件折叠后同为 outcome='unknown'，差异由词表批准状态解释：")
        print(
            f"  - {approved_member.event_id}（{approved_member.source}）经由 "
            f"{approved_member.mapping_id} [approved]，规则命中；"
        )
        print(
            f"  - {gated_member.event_id}（{gated_member.source}）经由 "
            f"{gated_member.mapping_id} [{gated_member.approval}]，"
            "折叠同形但被批准闸门拦截，不能满足规则条件。"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
