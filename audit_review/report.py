"""Render and persist the audit review checklist report."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .service import OrderRun


def render_markdown(runs: list[OrderRun], lifecycle: dict[str, Any]) -> str:
    """Render a human-readable checklist Markdown report."""
    lines: list[str] = [
        "# 审计服务能力约束 — 审查清单",
        "",
        "财务参数（`ledger` / `accounts`）只投影给注册时已审批的实现；",
        "清单行来自执行位置的实际调用记录，并与插件侧 CallBook 交叉核对。",
        "",
        "## 三种本地插件的六种挂载顺序",
        "",
    ]
    for index, run in enumerate(runs, start=1):
        order = " → ".join(run.order)
        status = "✅ 与实际调用一致" if run.consistent else "❌ 不一致"
        lines.extend(
            [
                f"### 顺序 {index}/6：`{order}` — {status}",
                "",
                "| 清单# | 深度 | 钩子 | 实际被调用的审批实现 | 类型 | "
                "所需能力 | 授予能力 | 裁决规则 |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for row in run.checklist_rows:
            impl = f"`{row['plugin']}.{row['implementation']}`"
            required = ", ".join(row.get("required_capabilities", [])) or "—"
            granted = ", ".join(row.get("granted_capabilities", [])) or "—"
            lines.append(
                f"| {row['order']} | {row['depth']} | `{row['hook']}` | {impl} | "
                f"{row['wrapper_kind']} | {required} | {granted} | `{row['rule']}` |"
            )
        actual = run.book.names_for_hook("audit_review")
        lines.append("")
        lines.append(f"插件侧 CallBook 实际财务调用顺序：`{actual}`")
        if run.mismatches:
            lines.append("")
            for mismatch in run.mismatches:
                lines.append(f"- ❌ {mismatch}")
        lines.append("")

    lines.extend(
        [
            "## 动态注册 / 注销 / 递归钩子规则验证",
            "",
        ]
    )
    sections = (
        (
            "dynamic_registration",
            "动态注册（调度中注册，当前调度不纳入，下次调度生效）",
        ),
        ("deregistration", "注销（调度中注销，在途回调使用一致快照继续完成）"),
        ("recursive_hooks", "递归钩子（嵌套钩子按自身投影裁决，共享快照与轨迹）"),
    )
    for key, title in sections:
        demo = lifecycle[key]
        mark = "✅" if demo["consistent"] else "❌"
        lines.extend([f"### {mark} {title}", "", f"规则：{demo['rule']}", ""])
        if key == "dynamic_registration":
            lines.append(f"- 首次调度实际调用：`{demo['call1_called']}`")
            lines.append(f"- 第二次调度实际调用：`{demo['call2_called']}`")
        elif key == "deregistration":
            lines.append(f"- 注销当次调度实际调用：`{demo['call1_called']}`")
            lines.append(f"- 注销后下次调度实际调用：`{demo['call2_called']}`")
            lines.append(
                f"- 当次调度决策快照版本：`{demo['snapshot_versions_in_dispatch']}`"
            )
        else:
            lines.append(f"- 递归调度 ID：`{demo['dispatch_id']}`")
            lines.append(
                f"- 嵌套通知调用数：{len(demo['nested_notification_invocations'])}"
            )
            lines.append(f"- 共享快照版本：`{demo['snapshot_versions']}`")
        lines.append("")

    overall = (
        "✅ 全部顺序与生命周期规则验证通过"
        if lifecycle["all_consistent"]
        else "❌ 存在不一致"
    )
    lines.extend(["---", "", f"**总体结论：{overall}**", ""])
    return "\n".join(lines)


def write_reports(
    runs: list[OrderRun],
    lifecycle: dict[str, Any],
    out_dir: Path,
) -> tuple[Path, Path]:
    """Write ``audit_checklist.json`` and ``AUDIT_CHECKLIST.md``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "scenario": "pluggy capability approval constraint - audit service",
        "all_orders_consistent": all(run.consistent for run in runs),
        "lifecycle": lifecycle,
        "orders": [run.to_dict() for run in runs],
    }
    json_path = out_dir / "audit_checklist.json"
    md_path = out_dir / "AUDIT_CHECKLIST.md"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    md_path.write_text(render_markdown(runs, lifecycle))
    return json_path, md_path
