"""JSON and Markdown evidence report rendering."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

from .models import AnalysisReport


def render_json(report: AnalysisReport) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=False)


def write_json(report: AnalysisReport, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_json(report), encoding="utf-8")
    return path


def _md_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |")
    return "\n".join(lines)


def render_markdown(report: AnalysisReport) -> str:
    data = report.to_dict()
    summary = data["summary"]
    lines: list[str] = []
    lines.append("# 双点会话合并证据报告")
    lines.append("")
    lines.append(f"- 生成时间(UTC): `{report.generated_at}`")
    lines.append(f"- 服务: `{report.tool}` v{report.version} (dpkt 离线解析)")
    if report.source_paths:
        for point_id, path in report.source_paths.items():
            lines.append(f"- 采集点 `{point_id}`: `{path}`")
    lines.append("")
    lines.append("## 1. 结论概览")
    lines.append("")
    lines.append(_md_table(
        ["指标", "数值"],
        [
            ["各点报文数", ", ".join(f"{pid}={n}" for pid, n in summary["packets_per_point"].items())],
            ["观测五元组流", summary["observed_flows"]],
            ["证据会话(已证/未证/单点)",
             f"{summary['evidence_sessions'].get('proven', 0)} / "
             f"{summary['evidence_sessions'].get('unproven', 0)} / "
             f"{summary['evidence_sessions'].get('standalone', 0)}"],
            ["合并依据", ", ".join(f"{k}={v}" for k, v in summary["merge_basis"].items()) or "-"],
            ["关联裁决(已证/未证/拒绝)",
             f"{summary['correlation_decisions'].get('proven', 0)} / "
             f"{summary['correlation_decisions'].get('unproven', 0)} / "
             f"{summary['correlation_decisions'].get('rejected', 0)}"],
            ["重传关系", summary["relations"].get("retransmission", 0)],
            ["重复采集关系", summary["relations"].get("duplicate_capture", 0)],
            ["同五元组接续", summary["relations"].get("same_five_tuple_continuation", 0)],
        ],
    ))
    lines.append("")

    lines.append("## 2. 映射事件(明确证据)")
    lines.append("")
    if report.mapping_events:
        rows = []
        for event in report.mapping_events:
            rows.append([
                event.event_id,
                event.kind,
                event.gateway_id,
                f"{event.inside}",
                f"{event.outside}",
                f"{event.valid_from:.3f}..{event.valid_to if event.valid_to is not None else '∞'}",
                event.replaces or "-",
            ])
        lines.append(_md_table(
            ["事件", "类型", "网关", "映射前(内点)", "映射后(外点)", "有效窗口", "替代"],
            rows,
        ))
    else:
        lines.append("(未提供映射事件)")
    lines.append("")

    lines.append("## 3. 已合并证据段(proven)")
    lines.append("")
    proven = [s for s in report.sessions if s.status == "proven"]
    if not proven:
        lines.append("(无已证合并)")
    for session in proven:
        lines.append(f"### `{session.evidence_id}` {session.title}")
        lines.append("")
        lines.append(f"- 合并依据: `{session.basis}`; 映射事件: {', '.join(session.mapping_event_ids) or '-'}")
        for reason in session.reasons:
            lines.append(f"- 依据: {reason}")
        if session.alignment:
            align = session.alignment
            if "alignment_score" in align:
                lines.append(
                    f"- 序列对齐: 匹配 {align.get('matched_segments')} 段 "
                    f"(A {align.get('segments_leg_a')} / B {align.get('segments_leg_b')}), "
                    f"得分 {align.get('alignment_score')}, "
                    f"序列空间一致={align.get('sequence_space_consistent')}"
                )
            elif "duplicate_packet_pairs" in align:
                lines.append(f"- 重复报文对: {align['duplicate_packet_pairs']} (逐字节一致)")
        lines.append("")
        lines.append(_md_table(
            ["采集点", "观测端点", "对端", "报文数", "时间窗口", "映射事件"],
            [
                [
                    leg.point_id,
                    leg.observed_endpoint,
                    leg.peer_endpoint,
                    leg.packet_count,
                    f"{leg.time_start:.3f}..{leg.time_end:.3f}",
                    leg.mapping_event_id or "-",
                ]
                for leg in session.legs
            ],
        ))
        lines.append("")

    lines.append("## 4. 未证候选(unproven, 端点缺失留作未证)")
    lines.append("")
    unproven = [s for s in report.sessions if s.status == "unproven"]
    if not unproven:
        lines.append("(无未证候选)")
    for session in unproven:
        lines.append(f"### `{session.evidence_id}` {session.title}")
        lines.append("")
        for reason in session.reasons:
            lines.append(f"- {reason}")
        for note in session.notes:
            lines.append(f"- 备注: {note}")
        lines.append("")
        lines.append(_md_table(
            ["采集点", "观测端点", "对端", "报文数", "时间窗口", "映射事件"],
            [
                [
                    leg.point_id,
                    leg.observed_endpoint,
                    leg.peer_endpoint,
                    leg.packet_count,
                    f"{leg.time_start:.3f}..{leg.time_end:.3f}",
                    leg.mapping_event_id or "-",
                ]
                for leg in session.legs
            ],
        ))
        lines.append("")

    lines.append("## 5. 拒绝合并与负对照(rejected)")
    lines.append("")
    rejected = [d for d in report.decisions if d.verdict == "rejected"]
    if not rejected:
        lines.append("(无拒绝裁决)")
    for decision in rejected:
        lines.append(
            f"- `{decision.decision_id}` **{decision.reason}**: "
            f"{decision.point_a}/{decision.endpoint_a} (`{decision.incarnation_a}`) "
            f"vs {decision.point_b or '-'}/{decision.endpoint_b or '-'} "
            f"(`{decision.incarnation_b or '-'}`)"
        )
        sim = decision.similarity or {}
        if sim:
            lines.append(
                f"  - 序列相似性: ISN 相等={sim.get('isn_equal')}, "
                f"精确序列/载荷匹配={sim.get('exact_sequence_payload_matches')}/"
                f"{sim.get('data_segments_a')} vs {sim.get('data_segments_b')}, "
                f"similarity={sim.get('similarity')}"
            )
            if sim.get("note"):
                lines.append(f"  - {sim['note']}")
        if decision.mapping_event_ids:
            lines.append(f"  - 涉及映射事件: {', '.join(decision.mapping_event_ids)}")
    lines.append("")

    lines.append("## 6. 关系台账")
    lines.append("")
    lines.append("### 6.1 重传(retransmission)")
    retx = [r for r in report.relations if r.kind == "retransmission"]
    if retx:
        lines.append(_md_table(
            ["关系", "采集点", "报文", "序号", "重传自", "时间"],
            [[r.relation_id, r.detail.get("point_id"), r.detail.get("record_id"),
              r.detail.get("seq"), r.detail.get("retransmit_of") or "-",
              r.detail.get("ts")] for r in retx],
        ))
    else:
        lines.append("(无)")
    lines.append("")
    lines.append("### 6.2 重复采集(duplicate_capture)")
    dups = [r for r in report.relations if r.kind == "duplicate_capture"]
    if dups:
        lines.append(_md_table(
            ["关系", "点A报文", "点B报文", "时间差(s)", "五元组"],
            [[r.relation_id, r.detail.get("packet_a_id"), r.detail.get("packet_b_id"),
              r.detail.get("delta_ts"), r.detail.get("five_tuple")] for r in dups],
        ))
    else:
        lines.append("(无)")
    lines.append("")
    lines.append("### 6.3 同五元组接续(same_five_tuple_continuation)")
    conts = [r for r in report.relations if r.kind == "same_five_tuple_continuation"]
    if conts:
        lines.append(_md_table(
            ["关系", "采集点", "观测五元组", "前一 incarn.", "后一 incarn.", "间隔(s)", "拆分原因", "ISN"],
            [[r.relation_id, r.detail.get("point_id"), r.detail.get("observed_key"),
              r.detail.get("from_incarnation"), r.detail.get("to_incarnation"),
              r.detail.get("gap_seconds"), r.detail.get("split_reason"),
              f"{r.detail.get('from_isn')} -> {r.detail.get('to_isn')}"] for r in conts],
        ))
    else:
        lines.append("(无)")
    lines.append("")

    lines.append("## 7. 单点独立会话(standalone)")
    lines.append("")
    standalone = [s for s in report.sessions if s.status == "standalone"]
    if standalone:
        lines.append(_md_table(
            ["证据ID", "采集点", "端点", "时间窗口", "说明"],
            [[s.evidence_id, s.legs[0].point_id if s.legs else "-",
              f"{s.legs[0].observed_endpoint} -> {s.legs[0].peer_endpoint}" if s.legs else "-",
              f"{s.time_start:.3f}..{s.time_end:.3f}" if s.time_start else "-",
              "; ".join(s.reasons)] for s in standalone],
        ))
    else:
        lines.append("(无)")
    lines.append("")
    return "\n".join(lines)


def write_markdown(report: AnalysisReport, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report), encoding="utf-8")
    return path


def write_reports(
    report: AnalysisReport,
    json_path: Optional[str | Path] = None,
    md_path: Optional[str | Path] = None,
) -> Dict[str, Path]:
    outputs: Dict[str, Path] = {}
    if json_path is not None:
        outputs["json"] = write_json(report, json_path)
    if md_path is not None:
        outputs["markdown"] = write_markdown(report, md_path)
    return outputs
