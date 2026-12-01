# ruff: noqa: RUF001
"""Tests for the offline stack-observation admission backend.

The tests pin the task invariants:

* one dispatch fan-out to two archives yields one independent witness while
  both receipt credentials are retained;
* a truncated copy keeps its own receipt but changes neither the independent
  witness count nor the complete-stack coverage;
* content-identical observations from different sessions stay separate
  provenance sources and count as two independent witnesses;
* provenance traces and the graph export are complete and JSON-serializable;
* the JSONL CLI and SQLite persistence work offline.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from stack_admission import AdmissionStore, StackFrame, content_digest
from stack_admission.cli import build_store_from_records, read_jsonl
from stack_admission.cli import main as cli_main
from stack_admission.demo import (
    FULL_STACK,
    REQUIRED_FIELDS,
    REQUIRED_FRAME_IDS,
    TRUNCATED_STACK,
    add_truncated_copy,
    build_demo_store,
    build_fanout_store,
    render_demo,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_JSONL = REPO_ROOT / "examples" / "stack_observations.jsonl"


def make_full_frames(frame_count: int = 5) -> list[StackFrame]:
    """Build a complete stack with all required fields populated."""
    return [
        StackFrame.create(
            f"frame-{index}",
            index,
            function=f"module::function_{index}",
            module="stack.dll",
            line=str(100 + index * 7),
        )
        for index in range(frame_count)
    ]


@pytest.fixture
def store() -> AdmissionStore:
    backend = AdmissionStore()
    yield backend
    backend.close()


def _fanout_scenario(backend: AdmissionStore) -> None:
    """Populate a minimal one-original/two-archive fan-out scenario."""
    backend.register_session("sess-1", "会话一")
    backend.register_archive("arch-a", "归档 A")
    backend.register_archive("arch-b", "归档 B")
    backend.register_spec(
        "spec-full",
        ["frame-0", "frame-1", "frame-2", "frame-3", "frame-4"],
        ["function", "module", "line"],
        stack_ref="stack-1",
    )
    backend.admit_original(
        observation_id="obs-1",
        stack_ref="stack-1",
        session_id="sess-1",
        frames=make_full_frames(),
    )
    backend.admit_copy(
        observation_id="copy-a",
        stack_ref="stack-1",
        frames=make_full_frames(),
        archive_id="arch-a",
        receipt_id="rcpt-a",
        credential="CRED-A",
        source_observation_id="obs-1",
        forward_id="fwd-a",
        dispatch_id="dispatch-1",
        received_at="2026-12-01T10:05:00+08:00",
    )
    backend.admit_copy(
        observation_id="copy-b",
        stack_ref="stack-1",
        frames=make_full_frames(),
        archive_id="arch-b",
        receipt_id="rcpt-b",
        credential="CRED-B",
        source_observation_id="obs-1",
        forward_id="fwd-b",
        dispatch_id="dispatch-1",
        received_at="2026-12-01T10:06:00+08:00",
    )


def test_fanout_two_archives_is_one_independent_witness(store: AdmissionStore) -> None:
    _fanout_scenario(store)

    lineage = store.lineage_report("obs-1")

    assert lineage.independent_witness_count == 1
    assert lineage.origin_session_id == "sess-1"
    assert len(lineage.receipts) == 2
    assert {view.receipt.credential for view in lineage.receipts} == {"CRED-A", "CRED-B"}
    assert lineage.dispatch_ids == ["dispatch-1"]
    assert store.naive_corroboration_count("stack-1") == 2

    trace = store.trace_receipt("rcpt-a")
    assert trace.root_observation_id == "obs-1"
    assert trace.origin_session_id == "sess-1"
    assert any("fwd-a" in step and "obs-1 → 抄件 copy-a" in step for step in trace.path)
    assert any("CRED-A" in step for step in trace.path)

    graph = store.graph()
    forwarded = [(edge["source"], edge["target"]) for edge in graph["edges"] if edge["kind"] == "forwarded"]
    assert ("obs-1", "copy-a") in forwarded
    assert ("obs-1", "copy-b") in forwarded
    produced = [(edge["source"], edge["target"]) for edge in graph["edges"] if edge["kind"] == "produced"]
    assert produced == [("sess-1", "obs-1")]


def test_each_receipt_keeps_its_own_credential_as_graph_node() -> None:
    demo = build_demo_store()
    try:
        graph = demo.graph()
        receipt_nodes = {node["id"]: node for node in graph["nodes"] if node["kind"] == "receipt"}
        assert set(receipt_nodes) == {
            "rcpt-alpha-7701",
            "rcpt-beta-7702",
            "rcpt-gamma-7703",
            "rcpt-delta-8801",
        }
        assert receipt_nodes["rcpt-gamma-7703"]["attrs"]["credential"] == "GAMMA#rcpt-7703-T"
        assert demo.get_receipt("rcpt-alpha-7701").credential == "ALPHA:rcpt:20261201:7701"
        assert demo.get_receipt("rcpt-delta-8801").credential == "DELTA/RCpt/20261201/8801"
    finally:
        demo.close()


def test_truncated_copy_keeps_receipt_but_does_not_inflate_metrics() -> None:
    store = build_fanout_store()
    try:
        before = store.lineage_for_stack_ref("evt-crash-77")
        assert before is not None
        assert before.independent_witness_count == 1
        assert before.complete is True
        assert REQUIRED_FIELDS == ["function", "module", "line"]
        assert before.coverage.present_frame_ids == REQUIRED_FRAME_IDS
        before_pairs = set(before.coverage.field_pairs)
        assert len(before.receipts) == 2

        receipt_id = add_truncated_copy(store)

        after = store.lineage_for_stack_ref("evt-crash-77")
        assert after is not None
        assert after.independent_witness_count == before.independent_witness_count == 1
        assert after.complete is before.complete is True
        assert after.coverage.present_frame_ids == before.coverage.present_frame_ids == REQUIRED_FRAME_IDS
        assert set(after.coverage.field_pairs) == before_pairs
        assert len(after.receipts) == 3

        truncated = next(view for view in after.receipts if view.receipt.receipt_id == receipt_id)
        assert truncated.frame_count == len(TRUNCATED_STACK) == 2
        assert truncated.coverage.complete is False
        assert truncated.coverage.missing_frame_ids == ["frame-2", "frame-3", "frame-4"]
        assert truncated.coverage.missing_field_pairs == []

        receipt = store.get_receipt(receipt_id)
        assert receipt.credential == "GAMMA#rcpt-7703-T"
        trace = store.trace_receipt(receipt_id)
        assert trace.root_observation_id == "obs-root-01"
        assert trace.origin_session_id == "sess-origin-01"
        assert any("fwd-gamma-7703" in step and "obs-gamma-7703" in step for step in trace.path)

        report = store.admission_report()
        assert report.counts["lineages"] == 1
        assert report.counts["independent_sources"] == 1
        assert report.counts["receipts"] == 3
        assert report.counts["complete_stack_lineages"] == 1
    finally:
        store.close()


def test_coincident_content_from_other_session_stays_separate() -> None:
    demo = build_demo_store()
    try:
        digest_one = demo.get_observation("obs-root-01").fingerprint()
        digest_two = demo.get_observation("obs-root-02").fingerprint()
        assert digest_one == digest_two
        assert digest_one == content_digest(
            [
                StackFrame(
                    frame_id=frame["frame_id"],
                    order=frame["order"],
                    fields={key: str(value) for key, value in frame.items() if key not in ("frame_id", "order")},
                )
                for frame in FULL_STACK
            ]
        )

        group = next(group for group in demo.content_groups() if group.content_digest == digest_one)
        assert set(group.origin_session_ids) == {"sess-origin-01", "sess-origin-02"}
        assert set(group.lineage_root_ids) == {"obs-root-01", "obs-root-02"}
        assert group.independent_witness_count == 2
        assert "rcpt-delta-8801" in group.receipt_ids
        assert "rcpt-gamma-7703" not in group.receipt_ids

        lineage_one = demo.lineage_for_stack_ref("evt-crash-77")
        lineage_two = demo.lineage_for_stack_ref("evt-crash-88")
        assert lineage_one is not None
        assert lineage_two is not None
        assert lineage_one.independent_witness_count == 1
        assert lineage_two.independent_witness_count == 1

        graph = demo.graph()
        forwarded = [(edge["source"], edge["target"]) for edge in graph["edges"] if edge["kind"] == "forwarded"]
        assert all("obs-root-02" not in endpoints for endpoints in forwarded)
        produced = {(edge["source"], edge["target"]) for edge in graph["edges"] if edge["kind"] == "produced"}
        assert ("sess-origin-01", "obs-root-01") in produced
        assert ("sess-origin-02", "obs-root-02") in produced

        gamma_digest = demo.get_observation("obs-gamma-7703").fingerprint()
        assert gamma_digest != digest_one
    finally:
        demo.close()


def test_content_digest_is_order_sensitive_and_id_independent() -> None:
    frame_a = [
        StackFrame.create("local-0", 0, function="a", module="m", line="1"),
        StackFrame.create("local-1", 1, function="b", module="m", line="2"),
    ]
    reordered = [
        StackFrame.create("local-0", 1, function="a", module="m", line="1"),
        StackFrame.create("local-1", 0, function="b", module="m", line="2"),
    ]
    relabelled = [
        StackFrame.create("other-0", 0, function="a", module="m", line="1"),
        StackFrame.create("other-1", 1, function="b", module="m", line="2"),
    ]
    assert content_digest(frame_a) == content_digest(relabelled)
    assert content_digest(frame_a) != content_digest(reordered)


def test_missing_fields_are_reported_per_present_frame(store: AdmissionStore) -> None:
    store.register_session("sess-1")
    store.register_spec("spec", ["f0", "f1"], ["function", "module", "line"], stack_ref="s")

    partial_field_frames = [
        StackFrame.create("f0", 0, function="a", module="m", line="1"),
        StackFrame.create("f1", 1, function="b", module="m"),
    ]
    store.admit_original(observation_id="o-field", stack_ref="s", session_id="sess-1", frames=partial_field_frames)
    lineage = store.lineage_report("o-field")
    assert lineage.complete is False
    assert lineage.root_coverage.missing_frame_ids == []
    assert ("f1", "line") in lineage.root_coverage.missing_field_pairs

    truncated_frames = [StackFrame.create("f0", 0, function="a", module="m", line="1")]
    store.admit_original(observation_id="o-frame", stack_ref="s2", session_id="sess-1", frames=truncated_frames)
    store.register_spec("spec2", ["f0", "f1"], ["function", "module", "line"], stack_ref="s2")
    truncated_lineage = store.lineage_report("o-frame")
    assert truncated_lineage.complete is False
    assert truncated_lineage.root_coverage.missing_frame_ids == ["f1"]
    assert truncated_lineage.root_coverage.missing_field_pairs == []


def test_chained_forward_trace_visits_every_registry_leg(store: AdmissionStore) -> None:
    store.register_session("sess-1")
    store.register_archive("arch-a")
    store.register_archive("arch-b")
    frames = make_full_frames(2)
    store.admit_original(observation_id="o-root", stack_ref="chain", session_id="sess-1", frames=frames)
    store.admit_copy(
        observation_id="c-one",
        stack_ref="chain",
        frames=frames,
        archive_id="arch-a",
        receipt_id="r-one",
        credential="C1",
        source_observation_id="o-root",
        forward_id="f-one",
        dispatch_id="d-chain",
    )
    store.admit_copy(
        observation_id="c-two",
        stack_ref="chain",
        frames=frames,
        archive_id="arch-b",
        receipt_id="r-two",
        credential="C2",
        source_observation_id="c-one",
        forward_id="f-two",
        dispatch_id="d-chain",
    )

    lineage = store.lineage_report("o-root")
    assert lineage.member_observation_ids == ["o-root", "c-one", "c-two"]
    assert lineage.independent_witness_count == 1

    trace = store.trace_receipt("r-two")
    assert trace.root_observation_id == "o-root"
    trace_text = chr(10).join(trace.path)
    assert "f-one" in trace_text
    assert "f-two" in trace_text
    assert "o-root → 抄件 c-one" in trace_text
    assert "c-one → 抄件 c-two" in trace_text
    edge_kinds = {(edge.source, edge.target, edge.kind) for edge in trace.edges}
    assert ("r-two", "c-two", "acknowledges") in edge_kinds
    assert ("arch-b", "r-two", "received") in edge_kinds


def test_origin_session_mismatch_is_rejected(store: AdmissionStore) -> None:
    store.register_session("sess-1")
    store.register_session("sess-2")
    store.register_archive("arch-a")
    frames = make_full_frames(2)
    store.admit_original(observation_id="o-root", stack_ref="s", session_id="sess-1", frames=frames)
    with pytest.raises(ValueError, match="origin session"):
        store.admit_copy(
            observation_id="c-bad",
            stack_ref="s",
            frames=frames,
            archive_id="arch-a",
            receipt_id="r-bad",
            credential="X",
            source_observation_id="o-root",
            origin_session_id="sess-2",
        )


def test_example_jsonl_replay_and_sqlite_persistence(tmp_path: Path) -> None:
    records = read_jsonl(EXAMPLE_JSONL)
    assert len(records) == 13

    db_path = tmp_path / "admission.sqlite"
    store = build_store_from_records(records, db_path=str(db_path))
    try:
        report = store.admission_report().to_dict()
        assert report["counts"]["receipts"] == 4
        assert report["counts"]["lineages"] == 2
        assert report["counts"]["independent_sources"] == 2
        assert report["counts"]["complete_stack_lineages"] == 2
        report_text = json.dumps(report, ensure_ascii=False)
        assert "GAMMA#rcpt-7703-T" in report_text
        gamma_lineage = next(item for item in report["lineages"] if item["root_observation_id"] == "obs-root-01")
        gamma_view = next(item for item in gamma_lineage["receipts"] if item["receipt_id"] == "rcpt-gamma-7703")
        assert gamma_view["coverage"]["complete"] is False
        assert gamma_view["coverage"]["missing_frame_ids"] == ["frame-2", "frame-3", "frame-4"]
    finally:
        store.close()

    reopened = AdmissionStore(db_path)
    try:
        assert reopened.get_receipt("rcpt-gamma-7703").credential == "GAMMA#rcpt-7703-T"
        trace = reopened.trace_receipt("rcpt-gamma-7703").to_dict()
        assert trace["origin_session_id"] == "sess-origin-01"
        assert trace["root_observation_id"] == "obs-root-01"
        assert any("fwd-gamma-7703" in step for step in trace["path"])
    finally:
        reopened.close()


def test_cli_writes_report_and_graph(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report_path = tmp_path / "report.json"
    graph_path = tmp_path / "graph.json"
    db_path = tmp_path / "cli.sqlite"

    exit_code = cli_main(
        [
            "--input",
            str(EXAMPLE_JSONL),
            "--db",
            str(db_path),
            "--report",
            str(report_path),
            "--graph",
            str(graph_path),
        ]
    )
    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["counts"]["independent_sources"] == 2
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    assert len(graph["nodes"]) == 15
    assert len(graph["edges"]) == 13

    stdout_code = cli_main(["--input", str(EXAMPLE_JSONL)])
    assert stdout_code == 0
    stdout_report = json.loads(capsys.readouterr().out)
    assert stdout_report["counts"]["receipts"] == 4

    missing_code = cli_main(["--input", str(tmp_path / "does-not-exist.jsonl")])
    assert missing_code == 2


def test_demo_render_contains_every_invariant() -> None:
    rendered = render_demo()
    assert render_demo() == rendered
    assert "旧报告据此称 2 个独立见证" in rendered
    assert "独立见证数 = 1" in rendered
    assert "GAMMA#rcpt-7703-T" in rendered
    assert "独立见证=1（不得增加）" in rendered
    assert "完整覆盖=True（不得增加）" in rendered
    assert "按来源计独立见证数=2" in rendered
    assert "rcpt-gamma-7703" in rendered
    assert "两条来源链各自保留" in rendered


def test_full_report_and_trace_are_json_serializable() -> None:
    demo = build_demo_store()
    try:
        report_json = json.dumps(demo.admission_report().to_dict(), ensure_ascii=False)
        assert "obs-root-02" in report_json
        trace_json = json.dumps(demo.trace_receipt("rcpt-beta-7702").to_dict(), ensure_ascii=False)
        assert "BETA:receipt:7702" in trace_json
    finally:
        demo.close()
