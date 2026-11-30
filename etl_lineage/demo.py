"""Demonstration with ordinary manual events.

Scenario: endpoint forensics kept only the ETL head buffer (seq 1) and the
tail buffer (seq 20-24); seq 2-19 were overwritten. Two paths are traced
offline from the retained events:

* a fully determined path (login -> file access), and
* a path whose only defect is a pending source (staging activity lost in

  the middle gap).

Run with: python -m etl_lineage.demo
"""

from __future__ import annotations

from etl_lineage.model import CaptureGap, CaptureSpan, Event, GapDirection, TransferRef
from etl_lineage.store import LineageStore, Trace

EVENTS = [
    # Retained head buffer.
    Event("e0", "act-boot", 1, "2026-11-30T09:00:01Z", "manual", "主机启动，初始化日志会话"),
    # seq 2-19 lost: the overwritten middle of the buffer (act-stage lived here).
    # Retained tail buffer.
    Event("e1", "act-login", 20, "2026-11-30T09:14:02Z", "manual", "用户登录会话建立"),
    Event("e2", "act-login", 21, "2026-11-30T09:14:05Z", "manual", "凭据校验通过"),
    Event("e3", "act-open", 22, "2026-11-30T09:14:09Z", "manual", "打开敏感文件"),
    Event("e4", "act-open", 23, "2026-11-30T09:14:11Z", "manual", "写回敏感文件"),
    Event("e5", "act-sync", 24, "2026-11-30T09:14:15Z", "manual", "外发同步到远端"),
]

TRANSFERS = [
    # Causal transfer resolved on both sides within the retained tail buffer.
    TransferRef("e2", "act-login", "act-open", note="登录会话派生文件访问"),
    # Causal transfer whose source activity fell into the middle gap.
    TransferRef("e5", "act-stage", "act-sync", note="暂存目录触发外发同步"),
]

SPANS = [
    CaptureSpan(1, 1, "头缓冲区完整，序列号无跳变"),
    CaptureSpan(20, 24, "尾缓冲区序列号连续，无事件丢失记录"),
]

GAPS = [
    CaptureGap(2, 19, "仅保留头尾缓冲，中间被循环覆盖"),
]


def build_demo_store(path: str = ":memory:") -> LineageStore:
    return LineageStore.build(path, events=EVENTS, transfers=TRANSFERS, spans=SPANS, gaps=GAPS)


def render_trace(store: LineageStore, trace: Trace) -> str:
    lines = [f"路径（起点事件 {trace.start_event_id}）："]
    gaps = store.known_gaps()
    for index, segment in enumerate(trace.segments):
        if index:
            hop = trace.hops[index - 1]
            state = "已解析" if hop.resolved else ("待补来源" if hop.pending is GapDirection.SOURCE else "待补目标")
            lines.append(
                f"  ⇢ 因果转移 T{hop.ref_id}（证据事件 {hop.ref.evidence_event_id}）："
                f"{hop.ref.source_activity_id} → {hop.ref.target_activity_id} [{state}]"
            )
        if segment.present:
            lines.append(f"  活动 {segment.activity_id} [已保留]")
            continuity = {hop.to_event.event_id: hop.continuous for hop in segment.hops}
            for event in segment.events:
                note = ""
                if event.event_id in continuity:
                    mark = "✓" if continuity[event.event_id] else "未证明"
                    note = f"  （同 ID 的另一次活动，连续捕获 {mark}）"
                lines.append(f"    {event.event_id}  seq {event.seq:<3} {event.summary}{note}")
        else:
            where = f"捕获缺口 seq {gaps[0].first_seq}-{gaps[0].last_seq}" if gaps else "未保留区间"
            lines.append(f"  活动 {segment.activity_id} [缺失]（事件落在{where}）")
    if trace.determined:
        verdict = "确定路径（无待补项）"
    else:
        verdict = "；".join(
            defect.replace("pending source", "待补来源")
            .replace("pending target", "待补目标")
            .replace("unproven capture continuity", "连续捕获未证明")
            for defect in trace.defects
        )
    lines.append(f"结论：{verdict}")
    return "\n".join(lines)


def main() -> None:
    store = build_demo_store()

    print("== 路径一：确定路径 ==")
    print(render_trace(store, store.trace("e1")))
    print()
    print("== 路径二：仅有待补来源的路径 ==")
    print(render_trace(store, store.trace("e5")))
    print()
    print("== 相邻性检查 ==")
    connected = any(
        hop.ref.source_activity_id == "act-open" or hop.ref.target_activity_id == "act-open"
        for hop in store.trace("e5").hops
    )
    print("e4(seq 23) 与 e5(seq 24) 相邻且捕获连续，但分属 act-open / act-sync，")
    print(f"无显式转移引用 → 不建立连接（已连接: {connected}）。")
    print()
    print("== 待补引用（按方向分列）==")
    for pending in store.pending(GapDirection.SOURCE):
        print(f"  待补来源：活动 {pending.missing_activity_id}（证据事件 {pending.evidence_event_id}）")
    for pending in store.pending(GapDirection.TARGET):
        print(f"  待补目标：活动 {pending.missing_activity_id}（证据事件 {pending.evidence_event_id}）")


if __name__ == "__main__":
    main()
