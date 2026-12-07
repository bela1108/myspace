#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
验收测试：ds20261207-myspace-py140-040

覆盖题意的全部可验证条件：
* 准备撤回前版本、仅改时间的后续版本、具备独立出处的版本；
* 版本检索与汇聚之间存在明确的地区发布资格闸门；
* 区分原条目描述继承与新证据独立提供；
* 撤回后不再使用“按 modified 取最新”的旧排序捷径；
* 历史版本可审计，审计查询能定位原撤回决定；
* 公开摘要只接纳第三个（乙区独立出处）版本。
"""
from __future__ import annotations

import json
import subprocess
import sys

import pytest
import stix2

import regional_intel_gate as rig


@pytest.fixture
def pipeline():
    fixture = rig.build_fixture()
    return rig.run_pipeline(fixture)


def _decision_by_role(result):
    return {candidate.role: decision for candidate, decision in zip(result.candidates, result.decisions)}


def _legacy_latest_by_modified(versions):
    """旧排序捷径（仅用于对照测试）：按 modified 降序取第一条。"""
    return sorted(versions, key=lambda obj: obj["modified"], reverse=True)[0]


# ---------------------------------------------------------------------------
# 三个准备版本
# ---------------------------------------------------------------------------

def test_three_required_versions_are_prepared():
    fixture = rig.build_fixture()
    roles = {item["role"] for item in fixture.prepared_versions}
    assert {
        rig.ROLE_PRE_WITHDRAWAL,
        rig.ROLE_TIME_ONLY,
        rig.ROLE_INDEPENDENT,
    }.issubset(roles)
    by_role = {item["role"]: item for item in fixture.prepared_versions}
    assert by_role[rig.ROLE_PRE_WITHDRAWAL]["stix_id"] == rig.ENTRY_REPORT_ID
    assert by_role[rig.ROLE_TIME_ONLY]["stix_id"] == rig.ENTRY_REPORT_ID
    assert by_role[rig.ROLE_INDEPENDENT]["stix_id"] == rig.ID_BRAVO_REPORT


def test_pre_withdrawal_version_contains_local_agency_identity(pipeline):
    fixture = pipeline.fixture
    v1 = fixture.prepared_versions[[
        i for i, v in enumerate(fixture.prepared_versions)
        if v["role"] == rig.ROLE_PRE_WITHDRAWAL
    ][0]]["stix_object"]

    assert v1["id"] == rig.ENTRY_REPORT_ID
    assert v1["created_by_ref"] == rig.ID_ALPHA_IDENTITY
    # 正文使用机构简称，完整机构身份登记在发布方 Identity 上
    assert rig.ALPHA_AGENCY_NAME.split("（", 1)[0] in v1["description"]
    assert v1.get("revoked", False) is False

    identity = fixture.store.get(rig.ID_ALPHA_IDENTITY)
    assert identity["name"] == rig.ALPHA_AGENCY_NAME
    assert identity["x_region_code"] == rig.REGION_ALPHA
    assert identity["x_restricted_public_identity"] is True


def test_time_only_followup_differs_from_pre_version_only_in_modified():
    fixture = rig.build_fixture()
    by_role = {item["role"]: item["stix_object"] for item in fixture.prepared_versions}
    v1 = by_role[rig.ROLE_PRE_WITHDRAWAL]
    v2 = by_role[rig.ROLE_TIME_ONLY]

    assert v1["id"] == v2["id"] == rig.ENTRY_REPORT_ID
    differing = sorted(key for key in set(v1) | set(v2) if v1.get(key) != v2.get(key))
    assert differing == ["modified"]
    assert v2["modified"] == "2026-12-01T09:00:00.000Z" or v2["modified"].startswith(
        "2026-12-01T09:00:00"
    )
    assert v2["description"] == v1["description"]
    assert v2["created_by_ref"] == v1["created_by_ref"]
    assert v2["object_refs"] == v1["object_refs"]


def test_independent_version_has_own_region_identity_and_provenance(pipeline):
    bravo = next(c for c in pipeline.candidates if c.role == rig.ROLE_INDEPENDENT)
    assert bravo.stix_id == rig.ID_BRAVO_REPORT
    assert bravo.publisher_region == rig.REGION_BRAVO
    assert bravo.publisher_identity_id == rig.ID_BRAVO_IDENTITY
    assert bravo.lineage == rig.LINEAGE_INDEPENDENT
    assert bravo.contains_restricted_local_identity is False
    assert bravo.evidence_refs
    assert any(src.get("external_id") == rig.BRAVO_SOURCE_EXTERNAL_ID for src in bravo.independent_sources)

    relationship = pipeline.fixture.store.get(rig.ID_RELATED)
    assert relationship["relationship_type"] == "related-to"
    assert relationship["source_ref"] == rig.ID_BRAVO_REPORT
    assert relationship["target_ref"] == rig.ENTRY_REPORT_ID


# ---------------------------------------------------------------------------
# 旧排序捷径被消除，但历史可审计
# ---------------------------------------------------------------------------

def test_legacy_modified_shortcut_would_pick_time_only_version():
    fixture = rig.build_fixture()
    chain = rig.retrieve_chain_versions(fixture.store, rig.ENTRY_REPORT_ID)

    legacy_pick = _legacy_latest_by_modified(chain)
    assert legacy_pick["modified"] == rig.TS_V2_TIME_ONLY
    assert legacy_pick["id"] == rig.ENTRY_REPORT_ID

    # stix2 MemoryStore.get 内部正是 max(modified) 的“最新版本”捷径
    store_latest = fixture.store.get(rig.ENTRY_REPORT_ID)
    assert store_latest["modified"] == rig.TS_V2_TIME_ONLY

    # 完整版本族仍可审计：撤回前 / 撤回 / 仅改时间 三个版本都在
    all_versions = fixture.store.all_versions(rig.ENTRY_REPORT_ID)
    assert len(all_versions) == 3
    modified_set = {obj["modified"] for obj in all_versions}
    assert {rig.TS_V1, rig.TS_WITHDRAWAL, rig.TS_V2_TIME_ONLY} <= modified_set


def test_pipeline_selection_is_order_independent(pipeline):
    fixture = pipeline.fixture
    reversed_candidates = list(reversed(pipeline.candidates))
    reordered_summary = rig.aggregate_public_summary(
        fixture, reversed_candidates, pipeline.decisions,
    )
    assert reordered_summary.accepted_candidate_keys == pipeline.summary.accepted_candidate_keys
    assert reordered_summary.accepted_stix_ids == [rig.ID_BRAVO_REPORT]


# ---------------------------------------------------------------------------
# 地区发布资格闸门
# ---------------------------------------------------------------------------

def test_gate_decisions_reject_chain_and_revoke_only_admit_independent(pipeline):
    decisions = _decision_by_role(pipeline)

    assert decisions[rig.ROLE_PRE_WITHDRAWAL].allowed is False
    assert decisions[rig.ROLE_PRE_WITHDRAWAL].code == rig.DEC_DENY_REGION
    assert decisions[rig.ROLE_WITHDRAWAL_VERSION].allowed is False
    assert decisions[rig.ROLE_WITHDRAWAL_VERSION].code == rig.DEC_DENY_REVOKED
    assert decisions[rig.ROLE_TIME_ONLY].allowed is False
    assert decisions[rig.ROLE_TIME_ONLY].code == rig.DEC_DENY_REGION
    assert decisions[rig.ROLE_INDEPENDENT].allowed is True
    assert decisions[rig.ROLE_INDEPENDENT].code == rig.DEC_ALLOWED

    allowed = [d for d in pipeline.decisions if d.allowed]
    assert len(allowed) == 1
    assert allowed[0].candidate_key == f"{rig.ID_BRAVO_REPORT}|{rig.iso_utc(rig.TS_BRAVO)}"

    # 闸门阶段位置显式
    assert all(d.stage == "region_publication_eligibility_gate" for d in pipeline.decisions)


def test_gate_distinguishes_inherited_description_from_independent_evidence(pipeline):
    time_only = next(c for c in pipeline.candidates if c.role == rig.ROLE_TIME_ONLY)
    assert time_only.lineage == rig.LINEAGE_INHERITED
    assert time_only.changed_fields_vs_original == ()  # 仅时间变化

    pre = next(c for c in pipeline.candidates if c.role == rig.ROLE_PRE_WITHDRAWAL)
    assert pre.lineage == rig.LINEAGE_INHERITED

    independent = next(c for c in pipeline.candidates if c.role == rig.ROLE_INDEPENDENT)
    assert independent.lineage == rig.LINEAGE_INDEPENDENT

    decision = pipeline.fixture.policy.evaluate(time_only)
    assert decision.allowed is False
    assert decision.code == rig.DEC_DENY_REGION
    assert decision.role == rig.ROLE_TIME_ONLY
    assert decision.lineage == rig.LINEAGE_INHERITED

    # 即使发布地区具备资格，纯继承（含仅改时间）版本仍被血缘规则拒绝
    qualified_inherited = rig.PublicationCandidate(
        candidate_key="report--lineage-check|2026-01-01T00:00:00Z",
        entry_id=rig.ENTRY_REPORT_ID,
        stix_id="report--lineage-check",
        modified=rig.TS_V1,
        role=rig.ROLE_TIME_ONLY,
        lineage=rig.LINEAGE_INHERITED,
        publisher_region=rig.REGION_BRAVO,
        publisher_identity_id=rig.ID_BRAVO_IDENTITY,
        contains_restricted_local_identity=False,
        revoked=False,
        changed_fields_vs_original=(),
        evidence_refs=[],
        independent_sources=[],
    )
    lineage_decision = pipeline.fixture.policy.evaluate(qualified_inherited)
    assert lineage_decision.code == rig.DEC_DENY_INHERITED
    assert "继承" in lineage_decision.reason_zh and "时间" in lineage_decision.reason_zh


def test_policy_unit_checks_for_unknown_region_and_missing_provenance():
    policy = rig.RegionPublicationPolicy(rig._region_table())

    unknown = rig.PublicationCandidate(
        candidate_key="report--x|2026-01-01T00:00:00Z", entry_id=rig.ENTRY_REPORT_ID,
        stix_id="report--x", modified=rig.TS_V1, role=rig.ROLE_INDEPENDENT,
        lineage=rig.LINEAGE_INDEPENDENT, publisher_region="R-MARS",
        publisher_identity_id=None, contains_restricted_local_identity=False,
        revoked=False, changed_fields_vs_original=(), evidence_refs=["x"],
        independent_sources=[{"source_name": "s"}],
    )
    assert policy.evaluate(unknown).code == rig.DEC_DENY_UNKNOWN_REGION

    no_provenance = rig.PublicationCandidate(
        candidate_key="report--y|2026-01-01T00:00:00Z", entry_id=rig.ENTRY_REPORT_ID,
        stix_id="report--y", modified=rig.TS_V1, role=rig.ROLE_INDEPENDENT,
        lineage=rig.LINEAGE_INDEPENDENT, publisher_region=rig.REGION_BRAVO,
        publisher_identity_id=rig.ID_BRAVO_IDENTITY,
        contains_restricted_local_identity=False, revoked=False,
        changed_fields_vs_original=(), evidence_refs=[], independent_sources=[],
    )
    assert policy.evaluate(no_provenance).code == rig.DEC_DENY_NO_PROVENANCE

    inherited_but_qualified_region = rig.PublicationCandidate(
        candidate_key="report--z|2026-01-01T00:00:00Z", entry_id=rig.ENTRY_REPORT_ID,
        stix_id="report--z", modified=rig.TS_V1, role=rig.ROLE_TIME_ONLY,
        lineage=rig.LINEAGE_INHERITED, publisher_region=rig.REGION_BRAVO,
        publisher_identity_id=rig.ID_BRAVO_IDENTITY,
        contains_restricted_local_identity=False, revoked=False,
        changed_fields_vs_original=(), evidence_refs=[], independent_sources=[],
    )
    assert policy.evaluate(inherited_but_qualified_region).code == rig.DEC_DENY_INHERITED


# ---------------------------------------------------------------------------
# 公开摘要：只接纳第三个
# ---------------------------------------------------------------------------

def test_public_summary_accepts_only_third_version(pipeline):
    summary = pipeline.summary
    assert summary.accepted_roles == [rig.ROLE_INDEPENDENT]
    assert summary.accepted_stix_ids == [rig.ID_BRAVO_REPORT]
    assert summary.accepted_candidate_keys == [
        f"{rig.ID_BRAVO_REPORT}|{rig.iso_utc(rig.TS_BRAVO)}"
    ]
    assert summary.publisher_region == rig.REGION_BRAVO
    assert summary.time_sort_shortcut_used is False
    assert summary.content_zh == rig.BRAVO_DESCRIPTION
    assert rig.BRAVO_SOURCE_EXTERNAL_ID in json.dumps(summary.independent_sources, ensure_ascii=False)
    assert set(summary.evidence_refs) >= {rig.ID_BRAVO_OBSERVED, rig.ID_BRAVO_IP, rig.ID_BRAVO_DOMAIN}


def test_public_summary_keeps_withdrawal_trace_but_not_local_identity(pipeline):
    summary = pipeline.summary
    trace = summary.withdrawal_trace
    assert trace["decision_id"] == rig.WD_DECISION_ID
    assert trace["entry_id"] == rig.ENTRY_REPORT_ID
    assert trace["reason_code"] == rig.WITHDRAWAL_REASON_CODE
    assert trace["revoked_version_modified"] == rig.iso_utc(rig.TS_WITHDRAWAL)

    # 公开摘要正文不得携带甲区本地机构身份（身份保护），撤回痕迹仅以指针/原因码保留
    assert rig.ALPHA_AGENCY_NAME not in summary.content_zh
    assert rig.ID_ALPHA_IDENTITY not in summary.accepted_stix_ids
    assert rig.ALPHA_DESCRIPTION not in summary.content_zh


# ---------------------------------------------------------------------------
# 审计查询可定位原撤回决定
# ---------------------------------------------------------------------------

def test_audit_query_locates_original_withdrawal_decision(pipeline):
    location = rig.AuditService(pipeline.fixture.ledger, pipeline.fixture.store).locate_withdrawal(
        rig.ENTRY_REPORT_ID,
    )
    assert location["found"] is True
    decision = location["withdrawal_decision"]
    assert decision["decision_id"] == rig.WD_DECISION_ID
    assert decision["reason_code"] == rig.WITHDRAWAL_REASON_CODE
    assert decision["authority_identity_ref"] == rig.ID_GOV_IDENTITY
    assert location["stix_audit_note_id"] == rig.ID_WITHDRAWAL_NOTE
    assert location["revoked_version"]["modified"] == rig.iso_utc(rig.TS_WITHDRAWAL)
    assert location["revoked_version"]["revoked"] is True
    assert location["historical_version_count"] == 3

    note = pipeline.fixture.store.get(rig.ID_WITHDRAWAL_NOTE)
    assert note["x_decision_kind"] == "withdrawal"
    assert note["x_target_entry_id"] == rig.ENTRY_REPORT_ID
    assert note["object_refs"] == [rig.ENTRY_REPORT_ID]

    event_types = [event["event"] for event in pipeline.fixture.ledger.events]
    assert "withdrawal_decision" in event_types


# ---------------------------------------------------------------------------
# 端到端产物
# ---------------------------------------------------------------------------

def test_end_to_end_artifacts_are_valid_and_consistent(tmp_path):
    result = rig.build_and_run(tmp_path)

    expected_files = [
        "stix-bundle.json", "prepared-versions.json", "eligibility-decisions.json",
        "public-summary.json", "audit-trail.json", "pipeline-report.txt",
    ]
    for name in expected_files:
        assert (tmp_path / name).is_file(), name

    bundle = stix2.parse(
        (tmp_path / "stix-bundle.json").read_text(encoding="utf-8"), allow_custom=True,
    )
    assert bundle["type"] == "bundle"
    assert len(bundle["objects"]) == len(result.fixture.objects) == 15

    versions_doc = json.loads((tmp_path / "prepared-versions.json").read_text(encoding="utf-8"))
    roles = {v["role"] for v in versions_doc["versions"]}
    assert {
        rig.ROLE_PRE_WITHDRAWAL, rig.ROLE_TIME_ONLY, rig.ROLE_INDEPENDENT,
    } <= roles

    decisions_doc = json.loads((tmp_path / "eligibility-decisions.json").read_text(encoding="utf-8"))
    assert decisions_doc["stage"] == "region_publication_eligibility_gate"
    assert sum(1 for d in decisions_doc["decisions"] if d["allowed"]) == 1
    allowed = [d for d in decisions_doc["decisions"] if d["allowed"]][0]
    assert allowed["candidate_key"] == f"{rig.ID_BRAVO_REPORT}|{rig.iso_utc(rig.TS_BRAVO)}"

    summary_doc = json.loads((tmp_path / "public-summary.json").read_text(encoding="utf-8"))
    assert summary_doc["accepted_roles"] == [rig.ROLE_INDEPENDENT]
    assert summary_doc["time_sort_shortcut_used"] is False

    audit_doc = json.loads((tmp_path / "audit-trail.json").read_text(encoding="utf-8"))
    assert audit_doc["withdrawal_location"]["found"] is True
    assert audit_doc["withdrawal_location"]["withdrawal_decision"]["decision_id"] == rig.WD_DECISION_ID


def test_artifact_bundle_reloads_into_memory_store_with_full_history(tmp_path):
    rig.build_and_run(tmp_path)
    store = stix2.MemoryStore()
    store.load_from_file(str(tmp_path / "stix-bundle.json"))

    chain = store.all_versions(rig.ENTRY_REPORT_ID)
    assert len(chain) == 3
    assert any(obj.get("revoked") for obj in chain)

    reports = store.query([stix2.Filter("type", "=", "report")])
    assert len(reports) == 4  # 原链 3 个版本 + 乙区独立报告 1 个

    notes = store.query([stix2.Filter("type", "=", "note")])
    assert any(n.get("x_decision_id") == rig.WD_DECISION_ID for n in notes)


def test_cli_main_runs_and_reports_success():
    repo_root = rig.ROOT
    proc = subprocess.run(
        [sys.executable, str(repo_root / "regional_intel_gate.py")],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "[OK]" in proc.stdout
    assert rig.WD_DECISION_ID in proc.stdout
    assert (repo_root / "artifacts" / "public-summary.json").is_file()
