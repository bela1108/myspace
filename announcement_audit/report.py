"""Deterministic Markdown rendering for the offline audit."""

from __future__ import annotations

from typing import Any

from announcement_audit.audit import (
    EVIDENCE_CONFIG_MISSING,
    EVIDENCE_PUBLISHED_ONLY,
    EVIDENCE_RECREATABLE,
    RENDER_CHANGED,
    RENDER_EQUIVALENT,
    RENDER_UNKNOWN,
    sha256_text,
)

STATE_LABELS = {
    EVIDENCE_RECREATABLE: "可重做清洗",
    EVIDENCE_PUBLISHED_ONLY: "只能重看公布副本",
    EVIDENCE_CONFIG_MISSING: "配置声明缺失",
}

RENDER_LABELS = {
    RENDER_EQUIVALENT: "渲染等价",
    RENDER_CHANGED: "实际渲染改变",
    RENDER_UNKNOWN: "证据不足，无法判定",
}


def render_markdown(audit: dict[str, Any], source_path: str) -> str:
    lines: list[str] = []
    tool = audit["tool"]
    lines.extend(
        [
            "# 旧公告清洗离线对照报告",
            "",
            "## 方法与证据口径",
            "",
            f"- 清洗器：Bleach {tool['version']} 的 `bleach.sanitizer.Cleaner`。",
            f"- HTML serializer：`{tool['serializer']}`，先解析片段再做确定性序列化。",
            "- 变更按实际渲染结果分类：比较渲染视图（可见文本、呈现属性、链接等功能性属性），不按原始字节差异下结论。",
            "- 可重做清洗：原文、清洗配置、公布副本三者齐全，报告给出完整结论。",
            "- 只能重看公布副本：原文已被收起或删除，仅核对仍公开的可见文本与旧公告链接。",
            "- 配置声明缺失：缺少可重建 Cleaner 的配置，不出具完整结论。",
            "- 从原文被收起的内容不重新公开；仅报告标签名/属性名、计数与 SHA-256 指纹。",
            "",
            "## 汇总",
            "",
            f"- 输入文件：`{source_path}`（SHA-256：`{_file_hash(source_path)}`）",
            f"- 记录总数：{audit['record_count']}",
        ]
    )
    for state, count in sorted(audit["evidence_summary"].items()):
        lines.append(f"- {STATE_LABELS[state]}：{count} 条")
    for state, count in sorted(audit["render_summary"].items()):
        lines.append(f"- {RENDER_LABELS[state]}：{count} 条")

    lines.extend(["", "## 逐条对照", ""])
    for result in audit["results"]:
        lines.extend(_render_record(result))
    lines.append("")
    return "\n".join(lines)


def _render_record(result: dict[str, Any]) -> list[str]:
    state = result["evidence_state"]
    lines = [
        f"### 记录 {result['record_id']}",
        "",
        f"- 证据状态：{STATE_LABELS[state]}",
        f"- 完整结论：{'是' if result['complete_conclusion'] else '否'}",
        f"- 渲染分类：{RENDER_LABELS[result['render_classification']]}",
    ]
    if result.get("announcement_url"):
        lines.append(f"- 旧公告链接：`{result['announcement_url']}`")
    lines.extend(
        [
            f"- 公布副本规范化指纹：`{result['published_canonical_sha256']}`",
            f"- 公布副本渲染视图指纹：`{result['published_render_view_sha256']}`",
            f"- 可核对链接：{', '.join(f'`{link}`' for link in result['published_links']) or '无'}",
            f"- 仍可见的普通字符：{result['published_visible_text']}",
            "",
        ]
    )

    if state == EVIDENCE_PUBLISHED_ONLY:
        lines.extend([f"- 限制：{result['limitation']}", ""])
    elif state == EVIDENCE_CONFIG_MISSING:
        lines.extend(
            [
                f"- 原文指纹（不公开原文）：`{result['source_sha256']}`",
                f"- 限制：{result['limitation']}",
                "",
            ]
        )
    else:
        lines.extend(_render_recreatable(result))
    return lines


def _render_recreatable(result: dict[str, Any]) -> list[str]:
    config = result["config"]
    changes = result["sanitization_changes"]
    lines = [
        f"- 原文指纹（不公开原文）：`{result['source_sha256']}`",
        f"- 重清洗结果指纹：`{result['recleaned_canonical_sha256']}`",
        f"- 重清洗渲染视图指纹：`{result['recleaned_render_view_sha256']}`",
        (
            "- 与公布副本：序列化字节 "
            + ("一致" if result["recleaned_matches_published_bytes"] else "不同")
            + "；实际渲染 "
            + ("一致" if result["recleaned_matches_published_render"] else "不同")
            + "。"
        ),
        "- 声明配置："
        + (
            f"tags={config['tags']}，protocols={config['protocols']}，"
            f"strip={config['strip']}，strip_comments={config['strip_comments']}"
        ),
        "- 被移除标签（名称=数量，不含标签内容）："
        + _format_counts(changes["removed_tag_counts"]),
        "- 被移除属性（名称=数量，不含属性值）："
        + _format_counts(changes["removed_attribute_counts"]),
        f"- 被移除 HTML 注释数：{changes['removed_comment_count']}",
        "- 属性移除对渲染的影响："
        + (
            _format_counts(changes["attribute_render_effects"])
            if changes["attribute_render_effects"]
            else "无"
        ),
        "",
    ]
    return lines


def _format_counts(values: dict[str, int]) -> str:
    if not values:
        return "无"
    return ", ".join(f"{name}={count}" for name, count in sorted(values.items()))


def _file_hash(path: str) -> str:
    with open(path, "rb") as handle:
        return sha256_text(handle.read().decode("utf-8"))
