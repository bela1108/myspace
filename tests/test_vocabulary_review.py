"""Tests for the post-transformation outcome vocabulary review."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sigma.data import mitre_attack, mitre_d3fend
from sigma.vocabulary_review import (
    ApprovalStatus,
    EventRecord,
    FoldDifferenceKind,
    FoldStep,
    MappingEntry,
    OutcomeRule,
    RuleOperator,
    SourceVocabulary,
    VocabularyReviewer,
    review_vocabularies,
)

# The sandbox exposes a read-only user cache; point the MITRE disk caches at a
# writable temp directory before the shared conftest fixture clears them.
_CACHE_DIR = Path(tempfile.gettempdir()) / "pysigma-vocab-review-cache"
mitre_attack.set_cache_dir(str(_CACHE_DIR / "mitre_attack"))
mitre_d3fend.set_cache_dir(str(_CACHE_DIR / "mitre_d3fend"))

LINUX_SOURCE = "linux_auth"
WINDOWS_SOURCE = "windows_event"


def linux_vocabulary() -> SourceVocabulary:
    return SourceVocabulary(
        source=LINUX_SOURCE,
        status_field="status",
        fold_steps=[FoldStep.strip(), FoldStep.casefold()],
        mappings=[
            MappingEntry(LINUX_SOURCE, "success", "success", ApprovalStatus.APPROVED),
            MappingEntry(LINUX_SOURCE, "failure", "failure", ApprovalStatus.APPROVED),
            MappingEntry(LINUX_SOURCE, "unknown", "unknown", ApprovalStatus.APPROVED),
        ],
    )


def windows_vocabulary() -> SourceVocabulary:
    return SourceVocabulary(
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
                note="原词表捎带的未知，映射待审批",
            ),
            MappingEntry(WINDOWS_SOURCE, "已取消", "cancelled", ApprovalStatus.APPROVED),
        ],
    )


def scenario_events() -> list[dict]:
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


def scenario_rules() -> list[OutcomeRule]:
    return [
        OutcomeRule("rule-unknown", "unknown", description="检出未知结果"),
        OutcomeRule("rule-success", ["success"], operator=RuleOperator.IN, description="检出成功"),
    ]


@pytest.fixture
def report():
    return review_vocabularies(
        [linux_vocabulary(), windows_vocabulary()],
        scenario_events(),
        scenario_rules(),
    )


def test_missing_mapping_and_unobserved_are_presented_separately(report):
    windows = next(source for source in report.sources if source.source == WINDOWS_SOURCE)
    missing_keys = {item.folded_key for item in windows.missing_mappings}
    unobserved_raw = {entry.raw_value for entry in windows.unobserved_mappings}
    declared_raw = {
        entry.raw_value for entry in windows.approved_mappings + windows.unapproved_mappings
    }

    assert missing_keys == {"超时"}
    assert unobserved_raw == {"已取消"}
    assert missing_keys.isdisjoint(declared_raw)
    assert unobserved_raw.isdisjoint({item.folded_key for item in windows.missing_mappings})

    missing = windows.missing_mappings[0]
    assert missing.count == 1
    assert missing.event_ids == ["evt-w-004"]
    assert missing.raw_variants == ["超时"]

    unobserved = windows.unobserved_mappings[0]
    assert unobserved.outcome == "cancelled"
    assert unobserved.approval is ApprovalStatus.APPROVED
    assert unobserved.id == f"{WINDOWS_SOURCE}:已取消"

    # The incidental 未知 row exists and was observed; it is an unapproved mapping,
    # not a missing mapping and not an unobserved entry.
    assert {entry.raw_value for entry in windows.unapproved_mappings} == {"未知"}

    linux = next(source for source in report.sources if source.source == LINUX_SOURCE)
    assert linux.missing_mappings == []
    assert linux.unobserved_mappings == []


def test_only_approved_mapping_can_satisfy_rule(report):
    unknown_eval = next(
        evaluation for evaluation in report.rule_evaluations if evaluation.rule_id == "rule-unknown"
    )
    assert unknown_eval.matched_event_ids() == ["evt-l-003"]
    assert {candidate.event_id for candidate in unknown_eval.blocked} == {"evt-w-003"}

    blocked = unknown_eval.blocked[0]
    assert blocked.mapping_id == f"{WINDOWS_SOURCE}:未知"
    assert blocked.approval == "pending"
    assert blocked.outcome == "unknown"
    assert unknown_eval.approved_vocabulary_support is True

    transformations = {item.event_id: item for item in report.transformations}
    assert transformations["evt-l-003"].authoritative is True
    assert transformations["evt-l-003"].resolution == "approved_mapping"
    assert transformations["evt-w-003"].authoritative is False
    assert transformations["evt-w-003"].resolution == "unapproved_mapping"


def test_folded_identical_unknown_pair_report_anchors_to_vocabulary(report):
    group = report.fold_group("unknown")
    assert group is not None
    assert group.kind is FoldDifferenceKind.APPROVAL_DIVERGENCE
    assert group.cross_source is True
    assert group.approval_divergence is True

    members = {member.event_id: member for member in group.members}
    approved_member = members["evt-l-003"]
    pending_member = members["evt-w-003"]

    assert approved_member.mapping_id == f"{LINUX_SOURCE}:unknown"
    assert approved_member.approval == "approved"
    assert approved_member.authoritative is True
    assert f"{LINUX_SOURCE}:unknown" in approved_member.anchor
    assert "已批准" in approved_member.anchor

    assert pending_member.mapping_id == f"{WINDOWS_SOURCE}:未知"
    assert pending_member.approval == "pending"
    assert pending_member.authoritative is False
    assert f"{WINDOWS_SOURCE}:未知" in pending_member.anchor
    assert "待批准" in pending_member.anchor

    assert "evt-l-003" in group.explanation
    assert "evt-w-003" in group.explanation
    assert "批准状态" in group.explanation
    assert "折叠后的 outcome 取值" in group.explanation


def test_folded_success_pair_anchors_to_steps_and_distinct_rows(report):
    group = report.fold_group("success")
    assert group is not None
    assert group.kind is FoldDifferenceKind.PROVENANCE_EQUIVALENCE
    assert group.cross_source is True

    members = {member.event_id: member for member in group.members}
    folded_surface = members["evt-l-001"]
    assert folded_surface.raw_value == " Success "
    assert folded_surface.folded_key == "success"
    assert folded_surface.step_ids == ["strip", "casefold"]
    assert "strip" in folded_surface.anchor
    assert "casefold" in folded_surface.anchor
    assert folded_surface.mapping_id == f"{LINUX_SOURCE}:success"

    chinese_member = members["evt-w-001"]
    assert chinese_member.mapping_id == f"{WINDOWS_SOURCE}:成功"
    assert chinese_member.step_ids == []
    assert f"{WINDOWS_SOURCE}:成功" in chinese_member.anchor

    success_eval = next(
        evaluation for evaluation in report.rule_evaluations if evaluation.rule_id == "rule-success"
    )
    assert set(success_eval.matched_event_ids()) == {
        "evt-l-001",
        "evt-w-001",
        "evt-w-005",
    }
    assert success_eval.blocked == []


def test_fold_steps_record_before_after_trace():
    vocabulary = SourceVocabulary(
        source="s",
        status_field="status",
        fold_steps=[FoldStep.strip(), FoldStep.casefold()],
        mappings=[MappingEntry("s", "abc", "success", ApprovalStatus.APPROVED)],
    )
    review = VocabularyReviewer([vocabulary]).review(
        [{"event_id": "e1", "source": "s", "data": {"status": " AbC "}}]
    )
    transformation = review.transformations[0]
    assert [(trace.before, trace.after, trace.changed) for trace in transformation.steps] == [
        (" AbC ", "AbC", True),
        ("AbC", "abc", True),
    ]
    assert transformation.folded_key == "abc"
    assert transformation.outcome == "success"
    assert transformation.authoritative is True

    unchanged = (
        VocabularyReviewer([vocabulary])
        .review([{"event_id": "e2", "source": "s", "data": {"status": "abc"}}])
        .transformations[0]
    )
    assert all(trace.changed is False for trace in unchanged.steps)


def test_default_pending_and_rejected_mappings_are_not_authoritative():
    vocabulary = SourceVocabulary(
        source="s",
        mappings=[
            MappingEntry("s", "draft", "x"),
            MappingEntry("s", "denied", "y", ApprovalStatus.REJECTED),
            MappingEntry("s", "ok", "z", ApprovalStatus.APPROVED),
        ],
    )
    review = VocabularyReviewer([vocabulary]).review(
        [
            {"event_id": "e1", "source": "s", "data": {"status": "draft"}},
            {"event_id": "e2", "source": "s", "data": {"status": "denied"}},
            {"event_id": "e3", "source": "s", "data": {"status": "ok"}},
        ],
        [
            OutcomeRule("r-x", "x"),
            OutcomeRule("r-y", "y"),
            OutcomeRule("r-z", "z"),
        ],
    )
    transformations = {item.event_id: item for item in review.transformations}
    assert transformations["e1"].authoritative is False
    assert transformations["e1"].resolution == "unapproved_mapping"
    assert transformations["e2"].authoritative is False
    assert transformations["e2"].mapping.approval is ApprovalStatus.REJECTED
    assert transformations["e3"].authoritative is True

    evaluations = {evaluation.rule_id: evaluation for evaluation in review.rule_evaluations}
    assert evaluations["r-x"].matched_event_ids() == []
    assert [candidate.event_id for candidate in evaluations["r-x"].blocked] == ["e1"]
    assert evaluations["r-y"].matched_event_ids() == []
    assert [candidate.event_id for candidate in evaluations["r-y"].blocked] == ["e2"]
    assert evaluations["r-z"].matched_event_ids() == ["e3"]


def test_rule_with_only_unapproved_vocabulary_has_no_support():
    vocabulary = SourceVocabulary(
        source="s",
        mappings=[MappingEntry("s", "未知", "unknown", ApprovalStatus.PENDING)],
    )
    review = VocabularyReviewer([vocabulary]).review(
        [{"event_id": "e1", "source": "s", "data": {"status": "未知"}}],
        [OutcomeRule("r-unknown", "unknown"), OutcomeRule("r-missing", "absent")],
    )
    evaluations = {evaluation.rule_id: evaluation for evaluation in review.rule_evaluations}

    unsupported = evaluations["r-unknown"]
    assert unsupported.approved_vocabulary_support is False
    assert "只有未批准映射支撑" in unsupported.support_reason
    assert unsupported.matches == []
    assert [candidate.event_id for candidate in unsupported.blocked] == ["e1"]

    absent = evaluations["r-missing"]
    assert absent.approved_vocabulary_support is False
    assert "不在任何来源的转换后 outcome 词表中" in absent.support_reason


def test_report_serializes_to_json(report):
    payload = json.loads(report.to_json())
    assert payload["canonical_field"] == "outcome"
    assert {source["source"] for source in payload["sources"]} == {
        LINUX_SOURCE,
        WINDOWS_SOURCE,
    }
    unknown_group = next(group for group in payload["fold_groups"] if group["outcome"] == "unknown")
    assert unknown_group["kind"] == "approval_divergence"
    assert unknown_group["members"][1]["mapping_id"] in {
        f"{LINUX_SOURCE}:unknown",
        f"{WINDOWS_SOURCE}:未知",
    }
    assert report.to_dict()["rule_evaluations"][0]["rule_id"] == "rule-unknown"


def test_vocabulary_rules_and_flat_events_load_from_plain_dicts():
    config = {
        "source": "src",
        "status_field": "state",
        "fold_steps": [{"kind": "strip"}, {"kind": "casefold"}],
        "mappings": [
            {
                "raw_value": "ok",
                "outcome": "success",
                "approval": "approved",
                "mapping_id": "m-ok",
            },
            {"raw_value": "?", "outcome": "unknown", "approval": "pending"},
        ],
    }
    vocabulary = SourceVocabulary.from_dict(config)
    assert vocabulary.mappings[0].id == "m-ok"
    assert [step.kind for step in vocabulary.fold_steps] == ["strip", "casefold"]

    rule = OutcomeRule.from_dict(
        {"rule_id": "r", "expected": ["success", "failure"], "operator": "in"}
    )
    assert rule.operator is RuleOperator.IN
    assert rule.expected_values == ["success", "failure"]

    events = [
        {"id": "e1", "source": "src", "state": "OK"},
        EventRecord(event_id="e2", source="src", data={"state": "? "}),
    ]
    review = VocabularyReviewer([vocabulary]).review(events, [rule])
    transformations = {item.event_id: item for item in review.transformations}

    assert transformations["e1"].folded_key == "ok"
    assert transformations["e1"].outcome == "success"
    assert transformations["e1"].authoritative is True
    assert transformations["e2"].folded_key == "?"
    assert transformations["e2"].outcome == "unknown"
    assert transformations["e2"].authoritative is False


def test_rendered_report_contains_every_required_distinction(report):
    text = report.render_text()
    required = [
        "转换后词表复核报告",
        "一、转换后的 outcome 词表",
        "二、分来源词表复核",
        "三、折叠同形事件差异",
        "四、规则条件满足评估",
        "未知",
        "超时",
        "已取消",
        f"{WINDOWS_SOURCE}:未知",
        f"{LINUX_SOURCE}:unknown",
        "缺少映射",
        "未观察",
        "批准状态分歧",
        "闸门拦截",
        "evt-w-004",
        "evt-w-003",
        "evt-l-003",
    ]
    for needle in required:
        assert needle in text, f"report missing {needle!r}"

    with pytest.raises(ValueError):
        report.render_text("en")


def test_unknown_source_and_missing_status_field_are_tracked():
    review = VocabularyReviewer([linux_vocabulary()]).review(
        [
            {"event_id": "e1", "source": "mystery", "data": {"status": "success"}},
            {"event_id": "e2", "source": LINUX_SOURCE, "data": {"other": "x"}},
        ]
    )
    assert review.unknown_sources == ["mystery"]
    transformations = {item.event_id: item for item in review.transformations}
    assert transformations["e1"].resolution == "unknown_source"
    assert transformations["e1"].outcome is None
    assert transformations["e2"].resolution == "missing_status_field"
    assert transformations["e2"].outcome is None


def test_reviewer_requires_at_least_one_vocabulary():
    with pytest.raises(ValueError):
        VocabularyReviewer([])


def test_duplicate_vocabulary_keys_are_flagged_and_first_row_wins():
    vocabulary = SourceVocabulary(
        source="s",
        mappings=[
            MappingEntry("s", "ok", "success", ApprovalStatus.APPROVED),
            MappingEntry("s", "ok", "success", ApprovalStatus.PENDING),
        ],
    )
    assert vocabulary.duplicate_raw_values == ["ok"]
    review = VocabularyReviewer([vocabulary]).review(
        [{"event_id": "e1", "source": "s", "data": {"status": "ok"}}]
    )
    transformation = review.transformations[0]
    assert transformation.mapping_id == "s:ok"
    assert transformation.authoritative is True
    assert review.sources[0].duplicate_raw_values == ["ok"]


def test_native_sigma_matcher_respects_approval_gate(report):
    """The gate also works when evaluation runs through pySigma's own matcher."""
    pytest.importorskip("typing_extensions")
    from sigma.collection import SigmaCollection
    from sigma.matching import Event, EventLogSource, SigmaMatcher
    from sigma.rule import SigmaRule

    rule = SigmaRule.from_dict(
        {
            "title": "Unknown outcome review gate",
            "logsource": {"category": "vocab_review"},
            "detection": {
                "selection": {"outcome": "unknown"},
                "condition": "selection",
            },
        }
    )
    matcher = SigmaMatcher(SigmaCollection([rule]))
    logsource = EventLogSource(category="vocab_review")

    def match_count(projected_data: dict) -> int:
        event = Event(
            timestamp=datetime.now(timezone.utc),
            logsource=logsource,
            data=projected_data,
        )
        return len(matcher.match(event))

    group = report.fold_group("unknown")
    members = {member.event_id: member for member in group.members}
    naive = {}
    gated = {}
    for event_id, member in members.items():
        naive[event_id] = match_count({"outcome": member.outcome})
        projected = {"outcome": member.outcome} if member.authoritative else {}
        gated[event_id] = match_count(projected)

    # Folding alone presents both events as outcome=unknown.
    assert naive == {"evt-l-003": 1, "evt-w-003": 1}
    # The approval gate removes the unapproved path from the rule projection.
    assert gated == {"evt-l-003": 1, "evt-w-003": 0}


def test_demo_script_renders_the_narrative_report():
    demo_path = (
        Path(__file__).resolve().parent.parent / "examples" / "outcome_vocabulary_review_demo.py"
    )
    result = subprocess.run(
        [sys.executable, str(demo_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "转换后词表复核报告" in result.stdout
    assert "windows_event:未知" in result.stdout
    assert "批准状态分歧" in result.stdout
