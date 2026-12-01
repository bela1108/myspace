# ruff: noqa: RUF001
"""Deterministic Chinese walkthrough of the admission backend.

The scenario mirrors the task brief: one stack observation is fanned out by
event dispatch to two archives (two receipts, one provenance lineage), a
truncated transcript keeps its own receipt without inflating witness or
coverage metrics, and a second session produces content-identical frames that
remain a separate source.

Run with: python -m stack_admission.demo
"""

from __future__ import annotations

from .model import ReceiptRecord
from .store import AdmissionStore

FULL_STACK: list[dict[str, object]] = [
    {"frame_id": "frame-0", "order": 0, "function": "monitor::capture_stack", "module": "monitor.dll", "line": "412"},
    {"frame_id": "frame-1", "order": 1, "function": "monitor::dispatch_event", "module": "monitor.dll", "line": "288"},
    {"frame_id": "frame-2", "order": 2, "function": "worker::process_event", "module": "worker.exe", "line": "104"},
    {"frame_id": "frame-3", "order": 3, "function": "worker::run_loop", "module": "worker.exe", "line": "67"},
    {"frame_id": "frame-4", "order": 4, "function": "main", "module": "worker.exe", "line": "21"},
]

TRUNCATED_STACK: list[dict[str, object]] = FULL_STACK[:2]

REQUIRED_FRAME_IDS = [f"frame-{index}" for index in range(len(FULL_STACK))]
REQUIRED_FIELDS = ["function", "module", "line"]

SESSION_ONE = "sess-origin-01"
SESSION_TWO = "sess-origin-02"
ROOT_ONE = "obs-root-01"
ROOT_TWO = "obs-root-02"
STACK_REF_ONE = "evt-crash-77"
STACK_REF_TWO = "evt-crash-88"


def build_fanout_store() -> AdmissionStore:
    """Build the first beat: one original, one dispatch, two archive receipts."""
    store = AdmissionStore()
    store.register_session(SESSION_ONE, "原会话 S1（崩溃栈采集）", created_at="2026-12-01T09:58:00+08:00")
    store.register_archive("arch-alpha", "归档 Alpha（一号归档）")
    store.register_archive("arch-beta", "归档 Beta（二号归档）")
    store.register_spec("spec-full-stack", REQUIRED_FRAME_IDS, REQUIRED_FIELDS, stack_ref=STACK_REF_ONE)
    store.admit_original(
        observation_id=ROOT_ONE,
        stack_ref=STACK_REF_ONE,
        session_id=SESSION_ONE,
        frames=FULL_STACK,
        session_label="原会话 S1（崩溃栈采集）",
        created_at="2026-12-01T10:00:00+08:00",
    )
    store.admit_copy(
        observation_id="obs-alpha-7701",
        stack_ref=STACK_REF_ONE,
        frames=FULL_STACK,
        archive_id="arch-alpha",
        archive_name="归档 Alpha（一号归档）",
        receipt_id="rcpt-alpha-7701",
        credential="ALPHA:rcpt:20261201:7701",
        source_observation_id=ROOT_ONE,
        forward_id="fwd-alpha-7701",
        dispatch_id="disp-77",
        forwarded_at="2026-12-01T10:05:10+08:00",
        received_at="2026-12-01T10:05:12+08:00",
    )
    store.admit_copy(
        observation_id="obs-beta-7702",
        stack_ref=STACK_REF_ONE,
        frames=FULL_STACK,
        archive_id="arch-beta",
        archive_name="归档 Beta（二号归档）",
        receipt_id="rcpt-beta-7702",
        credential="BETA:receipt:7702",
        source_observation_id=ROOT_ONE,
        forward_id="fwd-beta-7702",
        dispatch_id="disp-77",
        forwarded_at="2026-12-01T10:05:11+08:00",
        received_at="2026-12-01T10:05:13+08:00",
    )
    return store


def add_truncated_copy(store: AdmissionStore) -> str:
    """Add the truncated transcript with its own receipt; return receipt id."""
    store.admit_copy(
        observation_id="obs-gamma-7703",
        stack_ref=STACK_REF_ONE,
        frames=TRUNCATED_STACK,
        archive_id="arch-gamma",
        archive_name="归档 Gamma（截短抄件收件）",
        receipt_id="rcpt-gamma-7703",
        credential="GAMMA#rcpt-7703-T",
        source_observation_id=ROOT_ONE,
        forward_id="fwd-gamma-7703",
        dispatch_id="disp-77-relay",
        note="截短栈抄件：仅保留前两帧；保留独立收件凭据，但不新增见证或完整覆盖",
        forwarded_at="2026-12-01T11:20:00+08:00",
        received_at="2026-12-01T11:20:05+08:00",
    )
    return "rcpt-gamma-7703"


def add_coincident_source(store: AdmissionStore) -> str:
    """Add a second session whose stack content matches O1 exactly."""
    store.register_session(
        SESSION_TWO,
        "原会话 S2（另一案件，栈内容巧合相同）",
        created_at="2026-12-01T12:58:00+08:00",
    )
    store.register_archive("arch-delta", "归档 Delta（独立来源归档）")
    store.admit_original(
        observation_id=ROOT_TWO,
        stack_ref=STACK_REF_TWO,
        session_id=SESSION_TWO,
        frames=FULL_STACK,
        session_label="原会话 S2（另一案件，栈内容巧合相同）",
        created_at="2026-12-01T13:02:00+08:00",
    )
    store.record_receipt(
        ReceiptRecord(
            receipt_id="rcpt-delta-8801",
            archive_id="arch-delta",
            observation_id=ROOT_TWO,
            credential="DELTA/RCpt/20261201/8801",
            received_at="2026-12-01T13:10:00+08:00",
        )
    )
    return "rcpt-delta-8801"


def build_demo_store() -> AdmissionStore:
    """Build the complete canonical scenario used by demo and tests."""
    store = build_fanout_store()
    add_truncated_copy(store)
    add_coincident_source(store)
    return store


def _frame_set_line(present: list[str], required: list[str]) -> str:
    """Format a frame coverage set for the Chinese report."""
    return f"实际覆盖帧 {present}（要求 {required}）"


def render_demo() -> str:
    """Render the deterministic Chinese demonstration report."""
    base = build_fanout_store()
    base_lineage = base.lineage_for_stack_ref(STACK_REF_ONE)
    assert base_lineage is not None

    store = build_demo_store()
    lineage_one = store.lineage_for_stack_ref(STACK_REF_ONE)
    lineage_two = store.lineage_for_stack_ref(STACK_REF_TWO)
    assert lineage_one is not None
    assert lineage_two is not None

    full_digest = store.get_observation(ROOT_ONE).fingerprint()
    content_group = next(group for group in store.content_groups() if group.content_digest == full_digest)
    truncated_view = next(view for view in lineage_one.receipts if view.receipt.receipt_id == "rcpt-gamma-7703")
    trace = store.trace_receipt("rcpt-gamma-7703")
    graph = store.graph()
    edge_kinds: dict[str, int] = {}
    for edge in graph["edges"]:
        edge_kinds[edge["kind"]] = edge_kinds.get(edge["kind"], 0) + 1

    lines: list[str] = []
    lines.append("栈观察离线采信后端 · 可追溯观察图演示")
    lines.append("=" * 64)
    lines.append(
        "场景：事件分发 disp-77 把同一份崩溃栈 evt-crash-77（原会话 "
        f"{SESSION_ONE}）抄送到归档 Alpha 与 Beta；"
        "旧报告把两张收件凭据当成两个独立佐证。"
    )
    lines.append("")
    lines.append("[1] 初次入库：原始观察 + 两个归档抄件（凭据各自独立）")
    lines.append(
        f"  朴素口径（按收件凭据计数）：evt-crash-77 有 "
        f"{base.naive_corroboration_count(STACK_REF_ONE)} 张凭据，"
        "旧报告据此称 2 个独立见证。"
    )
    lines.append(
        f"  采信口径（按原会话/转发登记归谱系）：独立见证数 = "
        f"{base_lineage.independent_witness_count}，"
        f"谱系成员 {base_lineage.member_observation_ids}，"
        f"转发腿 {[leg.forward_id for leg in base_lineage.forwarding_legs]}"
    )
    lines.append(
        f"  完整栈覆盖：complete={base_lineage.complete}；"
        + _frame_set_line(base_lineage.coverage.present_frame_ids, base_lineage.coverage.required_frame_ids)
        + f"；必需字段 {REQUIRED_FIELDS}"
    )
    lines.append("  收件凭据保留：rcpt-alpha-7701=ALPHA:rcpt:20261201:7701；rcpt-beta-7702=BETA:receipt:7702")
    lines.append("")
    lines.append("[2] 截短栈抄件进入 Gamma（仅前 2 帧），保留自己的收件凭据")
    lines.append(
        f"  截短凭据：{truncated_view.receipt.receipt_id} "
        f"凭证 {truncated_view.receipt.credential}，"
        f"该抄件 coverage.complete={truncated_view.coverage.complete}，"
        f"缺帧 {truncated_view.coverage.missing_frame_ids}"
    )
    lines.append(
        f"  加入前：独立见证={base_lineage.independent_witness_count}，"
        f"完整覆盖={base_lineage.complete}，覆盖帧数="
        f"{len(base_lineage.coverage.present_frame_ids)}，凭据数={len(base_lineage.receipts)}"
    )
    lines.append(
        f"  加入后：独立见证={lineage_one.independent_witness_count}（不得增加），"
        f"完整覆盖={lineage_one.complete}（不得增加），覆盖帧数="
        f"{len(lineage_one.coverage.present_frame_ids)}，凭据数={len(lineage_one.receipts)}"
    )
    lines.append("  截短凭据的完整溯源链（凭据 → 归档 → 抄件 → 转发登记 → 原观察 → 原会话）：")
    for step in trace.path:
        lines.append(f"    - {step}")
    lines.append("")
    lines.append("[3] 内容巧合同：另一原会话 S2 的 evt-crash-88 与 O1 帧内容完全一致")
    lines.append(f"  相同内容指纹：{full_digest}")
    lines.append(
        f"  谱系 L1：root={lineage_one.root_observation_id} ← 会话 {lineage_one.origin_session_id}，"
        f"凭据 {[view.receipt.receipt_id for view in lineage_one.receipts]}"
    )
    lines.append(
        f"  谱系 L2：root={lineage_two.root_observation_id} ← 会话 {lineage_two.origin_session_id}，"
        f"凭据 {[view.receipt.receipt_id for view in lineage_two.receipts]}"
    )
    lines.append(
        f"  内容分组 {content_group.content_digest[:16]}…：观察节点 {content_group.observation_ids}，"
        f"来源会话 {content_group.origin_session_ids}，"
        f"按来源计独立见证数={content_group.independent_witness_count}"
    )
    lines.append("  结论：内容相同只触发比较分组；两条来源链各自保留，图中不存在合并边。")
    lines.append("")
    lines.append("[4] 观察图总览")
    report = store.admission_report()
    lines.append(f"  计数：{report.counts}")
    lines.append(f"  图：节点 {len(graph['nodes'])} 个，边 {len(graph['edges'])} 条；边类型分布 {edge_kinds}")
    lines.append("")
    lines.append(
        "不变量核对：扇出两归档 → 独立见证 1（非 2）；截短抄件 → 见证与完整覆盖均不增加；"
        "巧合同内容的 S2 → 独立见证 2 且两个来源同时在图中可追溯。"
    )

    base.close()
    store.close()
    return chr(10).join(lines)


def main() -> int:
    """Print the demo report to standard output."""
    print(render_demo())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
