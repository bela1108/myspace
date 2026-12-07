#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
地区发布资格闸门与版本汇聚流水线（任务 ds20261207-myspace-py140-040）。

场景（中文题意）
----------------
一条情报条目最初由甲区本地机构发布，因正文/发布方携带“本地机构身份”
被撤回并留下撤回决定；随后乙区（另一地区）给出独立观察与独立出处。
公共源希望依据乙区的独立证据恢复公开说明，但必须保留撤回痕迹。

本模块在 ``stix2`` 之上把需求落实为四个显式阶段：

1. ``retrieve_chain_versions`` / ``build_candidates``
   版本检索：用 ``MemoryStore.all_versions`` 取同一 ID 的完整版本族，
   并检索跨地区独立发布；刻意不使用 ``MemoryStore.get`` 的
   “按 ``modified`` 取最新”排序捷径。
2. ``RegionPublicationPolicy.evaluate``
   地区发布资格闸门：位于版本检索与汇聚之间，逐候选给出明确的
   地区资格决定（允许/拒绝 + 原因码 + 中文理由），并区分
   ``inherited_description``（继承原条目描述的同链版本，包括仅改时间
   的版本）与 ``independent_evidence``（新地区、新出处、新证据）。
3. ``aggregate_public_summary``
   汇聚：只接纳闸门允许的候选（本场景中只有乙区独立版本），
   不做任何按时间排序取最新的选择；公开摘要附带撤回痕迹指针。
4. ``AuditService.locate_withdrawal``
   审计查询：通过审计台账 + STIX 撤回决定 Note + 被撤回版本，
   仍可定位原撤回决定，历史版本全部可查。

直接运行：

    ./.venv/bin/python regional_intel_gate.py

会在 ``artifacts/`` 下生成 STIX Bundle、准备版本、资格决定、
公开摘要与审计轨迹 JSON。
"""
from __future__ import annotations

import dataclasses as dc
import datetime as dt
import json
from pathlib import Path
from typing import Any

import stix2
from stix2.datastore.filters import Filter
from stix2.datastore.memory import MemoryStore
from stix2.v21 import (
    Bundle,
    DomainName,
    ExternalReference,
    Identity,
    IPv4Address,
    Indicator,
    Note,
    ObservedData,
    Relationship,
    Report,
)

UTC = dt.timezone.utc
ROOT = Path(__file__).resolve().parent
ARTIFACT_DIR = ROOT / "artifacts"

# ---------------------------------------------------------------------------
# 固定场景常量（确定性 ID / 时间，便于审计与复测）
# ---------------------------------------------------------------------------

REGION_ALPHA = "R-ALPHA"        # 原发布地区：本地机构所在地区
REGION_BRAVO = "R-BRAVO"        # 另一地区：独立观察地区
REGION_GOV = "R-PUBLIC-GOV"     # 公共源治理方

ENTRY_REPORT_ID = "report--a1a1a1a1-0001-4000-8000-000000000001"
ID_ALPHA_IDENTITY = "identity--a1a1a1a1-0002-4000-8000-000000000002"
ID_GOV_IDENTITY = "identity--c3c3c3c3-0003-4c00-9000-000000000003"
ID_ALPHA_INDICATOR = "indicator--a1a1a1a1-0004-4000-8000-000000000004"
ID_ALPHA_IP = "ipv4-addr--a1a1a1a1-0005-4000-8000-000000000005"
ID_ALPHA_DOMAIN = "domain-name--a1a1a1a1-0006-4000-8000-000000000006"
ID_WITHDRAWAL_NOTE = "note--b2b2b2b2-0007-4b00-9000-000000000007"

ID_BRAVO_IDENTITY = "identity--b2b2b2b2-0008-4b00-9000-000000000008"
ID_BRAVO_IP = "ipv4-addr--b2b2b2b2-0009-4b00-9000-000000000009"
ID_BRAVO_DOMAIN = "domain-name--b2b2b2b2-000a-4b00-9000-00000000000a"
ID_BRAVO_OBSERVED = "observed-data--b2b2b2b2-000b-4b00-9000-00000000000b"
ID_BRAVO_REPORT = "report--b2b2b2b2-000c-4b00-9000-00000000000c"
ID_RELATED = "relationship--b2b2b2b2-000d-4b00-9000-00000000000d"

WD_DECISION_ID = "WD-20261110-ALPHA-01"

# 时间线（均为 UTC）。注意 v2“仅改时间”的 modified 刻意晚于撤回版本，
# 使“按 modified 取最新”的旧捷径恰好选错对象。
TS_V1 = dt.datetime(2026, 11, 1, 8, 0, 0, tzinfo=UTC)            # 撤回前首发
TS_WITHDRAWAL = dt.datetime(2026, 11, 10, 10, 0, 0, tzinfo=UTC)   # 撤回决定 / 撤回版本
TS_BRAVO_EARLY = dt.datetime(2026, 11, 19, 20, 0, 0, tzinfo=UTC)
TS_BRAVO = dt.datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)         # 乙区独立版本
TS_V2_TIME_ONLY = dt.datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)    # 仅改时间的后续版本

ALPHA_AGENCY_NAME = "甲区本地网络安全应急机构（甲区网信办直属）"
GOV_NAME = "公共源发布治理委员会"
BRAVO_AGENCY_NAME = "乙区独立观测站（乙区跨域威胁观测协作网）"

ALPHA_REPORT_NAME = "跨区域异常网络活动观测情报条目（甲区首发）"
ALPHA_DESCRIPTION = (
    "2026年10月下旬以来，甲区本地网络安全应急机构在辖区边界监测到一组"
    "跨域扫描与回连活动。本条目由甲区本地网络安全应急机构直接发布，"
    "发布方 Identity 即该本地机构，正文保留机构名称与内部工单处置线索；"
    "观测指标包括回连地址 203.0.113.24 与域名 "
    "update-sync.example-alpha.test。"
)

WITHDRAWAL_REASON_CODE = "LOCAL_AGENCY_IDENTITY_EXPOSED"
WITHDRAWAL_REASON_ZH = (
    "原条目含甲区本地机构身份（发布方为甲区本地网络安全应急机构，"
    "正文含机构名称与内部处置线索），不满足公共源跨地区公开的身份保护"
    "与地区发布资格要求，决定对该条目整条撤回；撤回后全部版本与决定"
    "仅保留于审计轨迹，不再进入公开摘要。"
)

BRAVO_REPORT_NAME = "同一跨域异常活动的乙区独立观测报告"
BRAVO_DESCRIPTION = (
    "乙区独立观测站于2026年11月19日在本地区观测网格中独立捕获同一组"
    "跨域扫描与回连活动（回连地址 198.51.100.77、域名 "
    "beacon.example-bravo.test），观测方法、原始日志编号与出处均由乙区"
    "观测站自行留存，并附独立外部出处 BVOBS-20261119-07。本报告不复制"
    "甲区原条目描述，恢复说明的结论由乙区独立证据单独支持。"
)
BRAVO_SOURCE_NAME = "乙区独立观测站·公开观测公报（2026年第47期）"
BRAVO_SOURCE_URL = "https://observatory-bravo.example.invalid/bulletins/2026-W47-independent-c2"
BRAVO_SOURCE_EXTERNAL_ID = "BVOBS-20261119-07"

# 候选角色 / 血缘常量
ROLE_PRE_WITHDRAWAL = "pre_withdrawal"
ROLE_TIME_ONLY = "time_only_followup"
ROLE_WITHDRAWAL_VERSION = "withdrawal_version"
ROLE_INDEPENDENT = "independent_provenance"

LINEAGE_INHERITED = "inherited_description"
LINEAGE_INDEPENDENT = "independent_evidence"

# 闸门决定码
DEC_ALLOWED = "ALLOWED_REGION_QUALIFIED_INDEPENDENT"
DEC_DENY_REVOKED = "DENIED_REVOKED_VERSION"
DEC_DENY_REGION = "DENIED_REGION_NOT_PUBLICATION_QUALIFIED"
DEC_DENY_RESTRICTED_IDENTITY = "DENIED_RESTRICTED_LOCAL_IDENTITY"
DEC_DENY_INHERITED = "DENIED_INHERITED_DESCRIPTION_LINEAGE"
DEC_DENY_NO_PROVENANCE = "DENIED_MISSING_INDEPENDENT_PROVENANCE"
DEC_DENY_UNKNOWN_REGION = "DENIED_UNKNOWN_REGION"


def iso_utc(value: dt.datetime) -> str:
    """格式化为 STIX 风格 UTC 字符串（秒精度）。"""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def jsonable(stix_object: Any) -> dict[str, Any]:
    """把 stix2 对象转成 JSON 安全的普通 dict。"""
    return json.loads(stix_object.serialize(ensure_ascii=False))


# ---------------------------------------------------------------------------
# 领域模型
# ---------------------------------------------------------------------------

@dc.dataclass(frozen=True)
class RegionQualification:
    """一个地区面向公共源的明确发布资格。"""

    code: str
    name_zh: str
    public_publication_eligible: bool
    qualification_note_zh: str


@dc.dataclass
class PublicationCandidate:
    """版本检索产出的一个发布候选（同链版本或跨地区独立发布）。"""

    candidate_key: str
    entry_id: str
    stix_id: str
    modified: dt.datetime
    role: str
    lineage: str
    publisher_region: str
    publisher_identity_id: str | None
    contains_restricted_local_identity: bool
    revoked: bool
    changed_fields_vs_original: tuple[str, ...]
    evidence_refs: list[str]
    independent_sources: list[dict[str, Any]]
    stix_object: Any = dc.field(repr=False, default=None)


@dc.dataclass(frozen=True)
class EligibilityDecision:
    """地区发布资格闸门对单个候选的明确决定。"""

    candidate_key: str
    allowed: bool
    code: str
    reason_zh: str
    stage: str = "region_publication_eligibility_gate"
    region_code: str | None = None
    role: str | None = None
    lineage: str | None = None


@dc.dataclass
class PublicSummary:
    """汇聚产物：公开摘要（只接纳闸门放行的独立版本）。"""

    summary_id: str
    title_zh: str
    content_zh: str
    accepted_candidate_keys: list[str]
    accepted_stix_ids: list[str]
    accepted_roles: list[str]
    evidence_refs: list[str]
    independent_sources: list[dict[str, Any]]
    publisher_region: str
    selection_basis: str
    time_sort_shortcut_used: bool
    withdrawal_trace: dict[str, Any]
    generated_at: str


class AuditLedger:
    """只追加的审计台账，记录准备、撤回、闸门与汇聚事件。"""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def record(self, event_type: str, data: dict[str, Any], *, at: dt.datetime | None = None) -> dict[str, Any]:
        event = {
            "seq": len(self.events) + 1,
            "event": event_type,
            "recorded_at": iso_utc(at or dt.datetime.now(UTC)),
            "data": data,
        }
        self.events.append(event)
        return event

    def withdrawal_decision(self, entry_id: str) -> dict[str, Any] | None:
        for event in self.events:
            if event["event"] == "withdrawal_decision" and event["data"].get("entry_id") == entry_id:
                return event["data"]
        return None

    def to_list(self) -> list[dict[str, Any]]:
        return list(self.events)


class RegionPublicationPolicy:
    """位于版本检索与汇聚之间的地区发布资格闸门。

    资格按地区显式登记；决定同时校验撤回状态、受限本地身份、
    描述血缘与独立出处，杜绝“时间戳最新即有效”的旧捷径。
    """

    def __init__(self, qualifications: dict[str, RegionQualification]) -> None:
        self.qualifications = qualifications

    def evaluate(self, candidate: PublicationCandidate) -> EligibilityDecision:
        base = dict(
            candidate_key=candidate.candidate_key,
            region_code=candidate.publisher_region,
            role=candidate.role,
            lineage=candidate.lineage,
        )

        if candidate.revoked:
            return EligibilityDecision(
                **base, allowed=False, code=DEC_DENY_REVOKED,
                reason_zh="该候选是撤回版本（revoked=true）；撤回痕迹必须保留在审计中，"
                "不能重新进入公开摘要。",
            )

        qualification = self.qualifications.get(candidate.publisher_region)
        if qualification is None:
            return EligibilityDecision(
                **base, allowed=False, code=DEC_DENY_UNKNOWN_REGION,
                reason_zh=f"未登记的发布地区 {candidate.publisher_region!r}，无明确地区发布资格。",
            )

        if not qualification.public_publication_eligible:
            return EligibilityDecision(
                **base, allowed=False, code=DEC_DENY_REGION,
                reason_zh=f"地区 {qualification.code}（{qualification.name_zh}）不具备当前公共源"
                f"发布资格：{qualification.qualification_note_zh}",
            )

        if candidate.contains_restricted_local_identity:
            return EligibilityDecision(
                **base, allowed=False, code=DEC_DENY_RESTRICTED_IDENTITY,
                reason_zh="候选携带受限的本地机构身份，未完成脱敏/身份保护，禁止进入公开汇聚。",
            )

        if candidate.lineage == LINEAGE_INHERITED:
            changed = (
                "仅修改时间（modified）"
                if candidate.changed_fields_vs_original == ()
                else f"相对撤回前版本变更字段：{','.join(candidate.changed_fields_vs_original)}"
            )
            return EligibilityDecision(
                **base, allowed=False, code=DEC_DENY_INHERITED,
                reason_zh=f"候选属于原条目描述的继承链（{changed}）；继承文本不构成新证据，"
                "时间戳更新不能替代地区发布资格与独立出处，不能作为公开恢复依据。",
            )

        if candidate.lineage == LINEAGE_INDEPENDENT:
            if not candidate.evidence_refs or not candidate.independent_sources:
                return EligibilityDecision(
                    **base, allowed=False, code=DEC_DENY_NO_PROVENANCE,
                    reason_zh="标记为独立提供但缺少自有证据引用或独立外部出处，资格不成立。",
                )

        return EligibilityDecision(
            **base, allowed=True, code=DEC_ALLOWED,
            reason_zh=f"地区 {qualification.code}（{qualification.name_zh}）具备公共源发布资格；"
            "候选为另一地区独立提供，含自有证据与独立出处，准许进入公开摘要。",
        )


# ---------------------------------------------------------------------------
# 场景构建：三条要求版本 + 撤回决定 + 独立证据
# ---------------------------------------------------------------------------

@dc.dataclass
class CaseFixture:
    store: MemoryStore
    objects: list[Any]
    ledger: AuditLedger
    policy: RegionPublicationPolicy
    regions: dict[str, RegionQualification]
    withdrawal: dict[str, Any]
    prepared_versions: list[dict[str, Any]]


def _region_table() -> dict[str, RegionQualification]:
    return {
        REGION_ALPHA: RegionQualification(
            code=REGION_ALPHA,
            name_zh="甲区（原条目发布地区）",
            public_publication_eligible=False,
            qualification_note_zh=(
                "甲区首发条目因携带本地机构身份被撤回；在身份脱敏与跨区发布资格"
                "复核完成前，甲区同链版本暂停进入公共源汇聚。"
            ),
        ),
        REGION_BRAVO: RegionQualification(
            code=REGION_BRAVO,
            name_zh="乙区（独立观察地区）",
            public_publication_eligible=True,
            qualification_note_zh="乙区独立观测站已列入公共源跨地区独立发布认可名单，可凭独立出处发布。",
        ),
        REGION_GOV: RegionQualification(
            code=REGION_GOV,
            name_zh="公共源发布治理方",
            public_publication_eligible=True,
            qualification_note_zh="撤回决定与审计记录的发布/治理主体。",
        ),
    }


def _withdrawal_decision() -> dict[str, Any]:
    return {
        "decision_id": WD_DECISION_ID,
        "kind": "entry_withdrawal",
        "entry_id": ENTRY_REPORT_ID,
        "reason_code": WITHDRAWAL_REASON_CODE,
        "reason_zh": WITHDRAWAL_REASON_ZH,
        "authority": GOV_NAME,
        "authority_identity_ref": ID_GOV_IDENTITY,
        "decided_at": iso_utc(TS_WITHDRAWAL),
        "revoked_version_modified": iso_utc(TS_WITHDRAWAL),
        "revoked_object_ref": f"{ENTRY_REPORT_ID}?modified={iso_utc(TS_WITHDRAWAL)}",
        "trace_policy": "撤回不删除任何版本；撤回决定与版本族仅供审计查询，不进入公开摘要。",
    }


def build_fixture() -> CaseFixture:
    """构建完整场景：撤回前版本、仅改时间版本、撤回版本/决定、独立出处版本。"""
    regions = _region_table()
    policy = RegionPublicationPolicy(regions)
    ledger = AuditLedger()
    withdrawal = _withdrawal_decision()

    alpha_identity = Identity(
        id=ID_ALPHA_IDENTITY,
        name=ALPHA_AGENCY_NAME,
        identity_class="organization",
        custom_properties={
            "x_region_code": REGION_ALPHA,
            "x_region_name_zh": "甲区",
            "x_publisher_role": "local_agency",
            "x_restricted_public_identity": True,
        },
    )
    gov_identity = Identity(
        id=ID_GOV_IDENTITY,
        name=GOV_NAME,
        identity_class="organization",
        custom_properties={"x_region_code": REGION_GOV, "x_publisher_role": "public_source_governance"},
    )
    bravo_identity = Identity(
        id=ID_BRAVO_IDENTITY,
        name=BRAVO_AGENCY_NAME,
        identity_class="organization",
        custom_properties={
            "x_region_code": REGION_BRAVO,
            "x_region_name_zh": "乙区",
            "x_publisher_role": "independent_observatory",
            "x_restricted_public_identity": False,
        },
    )

    alpha_ip = IPv4Address(id=ID_ALPHA_IP, value="203.0.113.24")
    alpha_domain = DomainName(id=ID_ALPHA_DOMAIN, value="update-sync.example-alpha.test")
    alpha_indicator = Indicator(
        id=ID_ALPHA_INDICATOR,
        name="甲区原条目回连指标",
        pattern="[ipv4-addr:value = '203.0.113.24']",
        pattern_type="stix",
        created=TS_V1,
        modified=TS_V1,
        valid_from=TS_V1,
        custom_properties={"x_evidence_owner_region": REGION_ALPHA},
    )

    # ① 撤回前版本：含甲区本地机构身份的原始情报条目
    alpha_report_v1 = Report(
        id=ENTRY_REPORT_ID,
        created=TS_V1,
        modified=TS_V1,
        name=ALPHA_REPORT_NAME,
        description=ALPHA_DESCRIPTION,
        published=TS_V1,
        created_by_ref=ID_ALPHA_IDENTITY,
        object_refs=[ID_ALPHA_INDICATOR, ID_ALPHA_IP, ID_ALPHA_DOMAIN],
        custom_properties={
            "x_entry_family": "cross-region-c2-observation",
            "x_original_region": REGION_ALPHA,
        },
    )

    # ② 仅改时间的后续版本：与撤回前版本逐字段相同，只有 modified 变化。
    alpha_report_v2_time_only = stix2.new_version(alpha_report_v1, modified=TS_V2_TIME_ONLY)

    # 撤回版本（revoked=true），对应原撤回决定。
    alpha_report_revoked = stix2.new_version(
        alpha_report_v1, modified=TS_WITHDRAWAL, revoked=True,
    )

    withdrawal_note = Note(
        id=ID_WITHDRAWAL_NOTE,
        created=TS_WITHDRAWAL,
        modified=TS_WITHDRAWAL,
        abstract="情报条目撤回决定（审计记录）",
        content=(
            f"{WITHDRAWAL_REASON_ZH}"
            f"决定编号：{WD_DECISION_ID}；目标条目：{ENTRY_REPORT_ID}；"
            f"撤回版本 modified：{iso_utc(TS_WITHDRAWAL)}。"
        ),
        authors=[GOV_NAME],
        created_by_ref=ID_GOV_IDENTITY,
        object_refs=[ENTRY_REPORT_ID],
        labels=["withdrawal-decision"],
        custom_properties={
            "x_decision_id": WD_DECISION_ID,
            "x_decision_kind": "withdrawal",
            "x_reason_code": WITHDRAWAL_REASON_CODE,
            "x_authority_region": REGION_GOV,
            "x_target_entry_id": ENTRY_REPORT_ID,
            "x_revoked_modified": iso_utc(TS_WITHDRAWAL),
            "x_trace_retention": "audit_only",
        },
    )

    # ③ 乙区独立出处版本：新 ID、新发布方、自有证据与独立外部出处。
    bravo_ip = IPv4Address(id=ID_BRAVO_IP, value="198.51.100.77")
    bravo_domain = DomainName(id=ID_BRAVO_DOMAIN, value="beacon.example-bravo.test")
    bravo_observed = ObservedData(
        id=ID_BRAVO_OBSERVED,
        created=TS_BRAVO,
        modified=TS_BRAVO,
        first_observed=TS_BRAVO_EARLY,
        last_observed=TS_BRAVO,
        number_observed=7,
        object_refs=[ID_BRAVO_IP, ID_BRAVO_DOMAIN],
        created_by_ref=ID_BRAVO_IDENTITY,
        custom_properties={"x_independent_observation_id": BRAVO_SOURCE_EXTERNAL_ID},
    )
    bravo_source = ExternalReference(
        source_name=BRAVO_SOURCE_NAME,
        url=BRAVO_SOURCE_URL,
        description="乙区独立观测原始日志的公开出处；独立于甲区原条目提供。",
        external_id=BRAVO_SOURCE_EXTERNAL_ID,
    )
    bravo_report = Report(
        id=ID_BRAVO_REPORT,
        created=TS_BRAVO,
        modified=TS_BRAVO,
        published=TS_BRAVO,
        name=BRAVO_REPORT_NAME,
        description=BRAVO_DESCRIPTION,
        created_by_ref=ID_BRAVO_IDENTITY,
        object_refs=[ID_BRAVO_OBSERVED, ID_BRAVO_IP, ID_BRAVO_DOMAIN],
        external_references=[bravo_source],
        custom_properties={
            "x_provenance_class": LINEAGE_INDEPENDENT,
            "x_publisher_region": REGION_BRAVO,
            "x_reobservation_of": ENTRY_REPORT_ID,
            "x_independent_source_id": BRAVO_SOURCE_EXTERNAL_ID,
        },
    )
    related_relationship = Relationship(
        id=ID_RELATED,
        relationship_type="related-to",
        source_ref=ID_BRAVO_REPORT,
        target_ref=ENTRY_REPORT_ID,
        created=TS_BRAVO,
        modified=TS_BRAVO,
        custom_properties={
            "x_relationship_nature": "independent_reobservation",
            "x_provenance_separation": True,
        },
    )

    objects = [
        alpha_identity, gov_identity, bravo_identity,
        alpha_ip, alpha_domain, alpha_indicator,
        alpha_report_v1, alpha_report_v2_time_only, alpha_report_revoked,
        withdrawal_note,
        bravo_ip, bravo_domain, bravo_observed, bravo_report,
        related_relationship,
    ]

    store = MemoryStore(allow_custom=True)
    store.add(objects)

    ledger.record(
        "fixture_version_prepared",
        {"role": ROLE_PRE_WITHDRAWAL, "stix_id": ENTRY_REPORT_ID,
         "modified": iso_utc(TS_V1), "contains_local_agency_identity": True},
        at=TS_V1,
    )
    ledger.record(
        "fixture_version_prepared",
        {"role": ROLE_TIME_ONLY, "stix_id": ENTRY_REPORT_ID,
         "modified": iso_utc(TS_V2_TIME_ONLY), "changed_fields_vs_pre": ["modified"]},
        at=TS_V2_TIME_ONLY,
    )
    ledger.record("withdrawal_decision", withdrawal, at=TS_WITHDRAWAL)
    ledger.record(
        "fixture_version_prepared",
        {"role": ROLE_WITHDRAWAL_VERSION, "stix_id": ENTRY_REPORT_ID,
         "modified": iso_utc(TS_WITHDRAWAL), "revoked": True,
         "decision_id": WD_DECISION_ID},
        at=TS_WITHDRAWAL,
    )
    ledger.record(
        "independent_observation_published",
        {"role": ROLE_INDEPENDENT, "stix_id": ID_BRAVO_REPORT,
         "publisher_region": REGION_BRAVO, "source_external_id": BRAVO_SOURCE_EXTERNAL_ID},
        at=TS_BRAVO,
    )

    prepared_versions = [
        {
            "role": ROLE_PRE_WITHDRAWAL,
            "label_zh": "撤回前版本（含本地机构身份）",
            "stix_id": ENTRY_REPORT_ID,
            "modified": iso_utc(TS_V1),
            "changed_fields_vs_previous": [],
            "stix_object": jsonable(alpha_report_v1),
        },
        {
            "role": ROLE_TIME_ONLY,
            "label_zh": "仅改时间的后续版本",
            "stix_id": ENTRY_REPORT_ID,
            "modified": iso_utc(TS_V2_TIME_ONLY),
            "changed_fields_vs_previous": ["modified"],
            "stix_object": jsonable(alpha_report_v2_time_only),
        },
        {
            "role": ROLE_WITHDRAWAL_VERSION,
            "label_zh": "撤回版本（撤回痕迹载体）",
            "stix_id": ENTRY_REPORT_ID,
            "modified": iso_utc(TS_WITHDRAWAL),
            "changed_fields_vs_previous": ["revoked"],
            "decision_id": WD_DECISION_ID,
            "stix_object": jsonable(alpha_report_revoked),
        },
        {
            "role": ROLE_INDEPENDENT,
            "label_zh": "具备独立出处的版本（乙区独立观察）",
            "stix_id": ID_BRAVO_REPORT,
            "modified": iso_utc(TS_BRAVO),
            "changed_fields_vs_previous": None,
            "independent_source": BRAVO_SOURCE_NAME,
            "stix_object": jsonable(bravo_report),
        },
    ]

    return CaseFixture(
        store=store, objects=objects, ledger=ledger, policy=policy,
        regions=regions, withdrawal=withdrawal,
        prepared_versions=prepared_versions,
    )


# ---------------------------------------------------------------------------
# 阶段 1：版本检索（完整版本族，不走 modified 最新捷径）
# ---------------------------------------------------------------------------

def retrieve_chain_versions(store: MemoryStore, entry_id: str) -> list[Report]:
    """取回原条目 ID 的全部版本，按时间升序返回（历史审计顺序）。"""
    versions = store.all_versions(entry_id)
    return sorted(versions, key=lambda obj: obj["modified"])


def retrieve_all_reports(store: MemoryStore) -> list[Report]:
    """检索库中全部 Report 的全部版本（含跨地区独立发布）。"""
    return list(store.query([Filter("type", "=", "report")]))


def _changed_fields(base: dict[str, Any], current: dict[str, Any]) -> tuple[str, ...]:
    """比较两个已序列化 STIX 对象，返回除 modified 外发生变化的字段。"""
    changed = []
    for key, value in current.items():
        if key == "modified":
            continue
        if base.get(key) != value:
            changed.append(key)
    return tuple(sorted(changed))


def _resolve_region(store: MemoryStore, report: Report) -> tuple[str, str | None, bool]:
    identity_ref = report.get("created_by_ref")
    identity = store.get(identity_ref) if identity_ref else None
    region = None
    restricted = False
    if identity is not None:
        region = identity.get("x_region_code")
        restricted = bool(identity.get("x_restricted_public_identity", False))
    if region is None:
        region = report.get("x_publisher_region") or "UNKNOWN"
    return region, identity_ref, restricted


def build_candidates(fixture: CaseFixture) -> list[PublicationCandidate]:
    """把检索结果归一化为带地区与血缘标记的发布候选。"""
    store = fixture.store
    chain = retrieve_chain_versions(store, ENTRY_REPORT_ID)
    if not chain:
        raise RuntimeError(f"版本检索失败：未找到条目 {ENTRY_REPORT_ID} 的任何版本")

    base_serialized = jsonable(chain[0])
    candidates: list[PublicationCandidate] = []

    for report in chain:
        modified = report["modified"]
        changed = _changed_fields(base_serialized, jsonable(report))
        region, identity_ref, restricted = _resolve_region(store, report)
        if report.get("revoked"):
            role = ROLE_WITHDRAWAL_VERSION
        elif changed == ():
            role = (
                ROLE_TIME_ONLY
                if report["id"] == ENTRY_REPORT_ID and modified != chain[0]["modified"]
                else ROLE_PRE_WITHDRAWAL
            )
        else:
            role = ROLE_PRE_WITHDRAWAL if modified == chain[0]["modified"] else "chain_modified_version"

        candidates.append(PublicationCandidate(
            candidate_key=f"{report['id']}|{iso_utc(modified)}",
            entry_id=ENTRY_REPORT_ID,
            stix_id=report["id"],
            modified=modified,
            role=role,
            lineage=LINEAGE_INHERITED,
            publisher_region=region,
            publisher_identity_id=identity_ref,
            contains_restricted_local_identity=restricted,
            revoked=bool(report.get("revoked", False)),
            changed_fields_vs_original=changed,
            evidence_refs=list(report.get("object_refs", [])),
            independent_sources=[],
            stix_object=report,
        ))

    for report in retrieve_all_reports(store):
        if report["id"] == ENTRY_REPORT_ID:
            continue
        if report.get("x_provenance_class") != LINEAGE_INDEPENDENT:
            continue
        modified = report["modified"]
        region, identity_ref, restricted = _resolve_region(store, report)
        sources = [jsonable(ref) for ref in report.get("external_references", [])]
        candidates.append(PublicationCandidate(
            candidate_key=f"{report['id']}|{iso_utc(modified)}",
            entry_id=ENTRY_REPORT_ID,
            stix_id=report["id"],
            modified=modified,
            role=ROLE_INDEPENDENT,
            lineage=LINEAGE_INDEPENDENT,
            publisher_region=region,
            publisher_identity_id=identity_ref,
            contains_restricted_local_identity=restricted,
            revoked=bool(report.get("revoked", False)),
            changed_fields_vs_original=(),
            evidence_refs=list(report.get("object_refs", [])),
            independent_sources=sources,
            stix_object=report,
        ))

    return candidates


# ---------------------------------------------------------------------------
# 阶段 3：汇聚（只采用闸门放行候选；不使用时间排序捷径）
# ---------------------------------------------------------------------------

class PipelineError(RuntimeError):
    """流水线不变量被破坏。"""


def aggregate_public_summary(
    fixture: CaseFixture,
    candidates: list[PublicationCandidate],
    decisions: list[EligibilityDecision],
) -> PublicSummary:
    decision_by_key = {decision.candidate_key: decision for decision in decisions}
    admitted = [candidate for candidate in candidates if decision_by_key[candidate.candidate_key].allowed]

    # 关键约束：选择依据是“地区资格 + 出处血缘”，刻意不按 modified 排序、
    # 也不取 max(modified)；候选顺序变化不得改变汇聚结果。
    if len(admitted) != 1:
        raise PipelineError(
            f"公开摘要要求恰好一个获接纳的独立出处版本，实际 {len(admitted)} 个: "
            f"{[c.candidate_key for c in admitted]}",
        )

    source = admitted[0]
    if source.lineage != LINEAGE_INDEPENDENT or source.role != ROLE_INDEPENDENT:
        raise PipelineError("被接纳的候选必须是具备独立出处的版本，拒绝继承链版本。")

    return PublicSummary(
        summary_id="public-summary--restored-cross-region-intel",
        title_zh="跨区异常活动观察·公开恢复说明（仅依据乙区独立出处）",
        content_zh=source.stix_object["description"],
        accepted_candidate_keys=[source.candidate_key],
        accepted_stix_ids=[source.stix_id],
        accepted_roles=[source.role],
        evidence_refs=list(source.evidence_refs),
        independent_sources=source.independent_sources,
        publisher_region=source.publisher_region,
        selection_basis="region_publication_eligibility_gate + provenance_class(independent_evidence)",
        time_sort_shortcut_used=False,
        withdrawal_trace={
            "decision_id": fixture.withdrawal["decision_id"],
            "entry_id": fixture.withdrawal["entry_id"],
            "reason_code": fixture.withdrawal["reason_code"],
            "reason_zh": fixture.withdrawal["reason_zh"],
            "decided_at": fixture.withdrawal["decided_at"],
            "revoked_version_modified": fixture.withdrawal["revoked_version_modified"],
            "trace_location": "audit-trail.json#withdrawal_location",
            "note_zh": "公开说明已按乙区独立观察恢复；原甲区条目撤回痕迹保留于审计，"
                      "其撤回前/仅改时间版本均未被本摘要接纳。",
        },
        generated_at=iso_utc(dt.datetime.now(UTC)),
    )


# ---------------------------------------------------------------------------
# 阶段 4：审计查询（定位原撤回决定）
# ---------------------------------------------------------------------------

class AuditService:
    def __init__(self, ledger: AuditLedger, store: MemoryStore) -> None:
        self.ledger = ledger
        self.store = store

    def locate_withdrawal(self, entry_id: str) -> dict[str, Any]:
        decision = self.ledger.withdrawal_decision(entry_id)
        notes = list(self.store.query([Filter("type", "=", "note")]))
        note = next(
            (
                item for item in notes
                if item.get("x_decision_kind") == "withdrawal"
                and item.get("x_target_entry_id") == entry_id
            ),
            None,
        )
        revoked_versions = [
            obj for obj in self.store.all_versions(entry_id) if obj.get("revoked")
        ]
        return {
            "query": "AuditService.locate_withdrawal(entry_id)",
            "found": decision is not None and note is not None and bool(revoked_versions),
            "entry_id": entry_id,
            "withdrawal_decision": decision,
            "stix_audit_note_id": note["id"] if note is not None else None,
            "stix_audit_note_modified": iso_utc(note["modified"]) if note is not None else None,
            "revoked_version": {
                "stix_id": entry_id,
                "modified": iso_utc(revoked_versions[0]["modified"]) if revoked_versions else None,
                "revoked": True,
            },
            "historical_version_count": len(self.store.all_versions(entry_id)),
        }


@dc.dataclass
class PipelineResult:
    fixture: CaseFixture
    candidates: list[PublicationCandidate]
    decisions: list[EligibilityDecision]
    summary: PublicSummary
    withdrawal_location: dict[str, Any]


def run_pipeline(fixture: CaseFixture) -> PipelineResult:
    """执行 检索 → 地区资格闸门 → 汇聚 → 审计定位 全流程。"""
    candidates = build_candidates(fixture)
    decisions = [fixture.policy.evaluate(candidate) for candidate in candidates]
    summary = aggregate_public_summary(fixture, candidates, decisions)
    location = AuditService(fixture.ledger, fixture.store).locate_withdrawal(ENTRY_REPORT_ID)

    fixture.ledger.record(
        "pipeline_completed",
        {
            "candidate_count": len(candidates),
            "decision_codes": [decision.code for decision in decisions],
            "accepted_candidate_keys": summary.accepted_candidate_keys,
            "time_sort_shortcut_used": False,
            "withdrawal_decision_located": location["found"],
        },
    )
    return PipelineResult(
        fixture=fixture, candidates=candidates, decisions=decisions,
        summary=summary, withdrawal_location=location,
    )


# ---------------------------------------------------------------------------
# 产物落盘
# ---------------------------------------------------------------------------

def _dataclass_to_jsonable(value: Any) -> Any:
    if dc.is_dataclass(value):
        return {k: _dataclass_to_jsonable(v) for k, v in dc.asdict(value).items()}
    if isinstance(value, dt.datetime):
        return iso_utc(value)
    if isinstance(value, (list, tuple)):
        return [_dataclass_to_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {k: _dataclass_to_jsonable(v) for k, v in value.items()}
    return value


def write_artifacts(result: PipelineResult, out_dir: str | Path) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    bundle = Bundle(result.fixture.objects, allow_custom=True)
    bundle_path = out / "stix-bundle.json"
    bundle_path.write_text(bundle.serialize(pretty=True, ensure_ascii=False), encoding="utf-8")

    versions_path = out / "prepared-versions.json"
    versions_path.write_text(
        json.dumps(
            {
                "task": "ds20261207-myspace-py140-040",
                "required_roles": [
                    ROLE_PRE_WITHDRAWAL, ROLE_TIME_ONLY, ROLE_INDEPENDENT,
                ],
                "withdrawal_trace_role": ROLE_WITHDRAWAL_VERSION,
                "versions": result.fixture.prepared_versions,
            },
            ensure_ascii=False, indent=2,
        ),
        encoding="utf-8",
    )

    decisions_path = out / "eligibility-decisions.json"
    decisions_payload = [_dataclass_to_jsonable(decision) for decision in result.decisions]
    decisions_path.write_text(
        json.dumps(
            {"stage": "region_publication_eligibility_gate", "decisions": decisions_payload},
            ensure_ascii=False, indent=2,
        ),
        encoding="utf-8",
    )

    summary_path = out / "public-summary.json"
    summary_path.write_text(
        json.dumps(_dataclass_to_jsonable(result.summary), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    audit_path = out / "audit-trail.json"
    audit_payload = {
        "entry_id": ENTRY_REPORT_ID,
        "withdrawal_location": result.withdrawal_location,
        "events": result.fixture.ledger.to_list(),
    }
    audit_path.write_text(
        json.dumps(audit_payload, ensure_ascii=False, indent=2), encoding="utf-8",
    )

    report_path = out / "pipeline-report.txt"
    lines = [
        "地区发布资格闸门流水线报告",
        "=" * 48,
        f"候选数: {len(result.candidates)}",
    ]
    for candidate, decision in zip(result.candidates, result.decisions):
        lines.append(
            f"- [{candidate.role}] {candidate.stix_id}@{iso_utc(candidate.modified)} "
            f"region={candidate.publisher_region} lineage={candidate.lineage} "
            f"revoked={candidate.revoked} -> {decision.code} allowed={decision.allowed}"
        )
    lines.extend([
        "",
        f"公开摘要接纳: {result.summary.accepted_candidate_keys}",
        f"摘要地区: {result.summary.publisher_region}; "
        f"时间排序捷径: {result.summary.time_sort_shortcut_used}",
        f"撤回决定定位: found={result.withdrawal_location['found']} "
        f"decision={result.withdrawal_location['withdrawal_decision']['decision_id']}",
        f"审计保留版本数: {result.withdrawal_location['historical_version_count']}",
        "",
        "产物:",
        f"  {bundle_path.name}", f"  {versions_path.name}",
        f"  {decisions_path.name}", f"  {summary_path.name}", f"  {audit_path.name}",
    ])
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return [bundle_path, versions_path, decisions_path, summary_path, audit_path, report_path]


def build_and_run(out_dir: str | Path | None = None) -> PipelineResult:
    fixture = build_fixture()
    result = run_pipeline(fixture)
    if out_dir is not None:
        write_artifacts(result, out_dir)
    return result


def main(argv: list[str] | None = None) -> int:
    import sys

    args = sys.argv[1:] if argv is None else argv
    out_dir = Path(args[0]) if args else ARTIFACT_DIR
    result = build_and_run(out_dir)

    print((out_dir / "pipeline-report.txt").read_text(encoding="utf-8"))

    accepted = result.summary.accepted_candidate_keys
    bravo_key = f"{ID_BRAVO_REPORT}|{iso_utc(TS_BRAVO)}"
    if accepted != [bravo_key]:
        raise SystemExit(f"不变量失败：公开摘要接纳 {accepted}，期望仅 {bravo_key}")
    if not result.withdrawal_location["found"]:
        raise SystemExit("不变量失败：审计未能定位原撤回决定")
    print("\n[OK] 公开摘要仅接纳乙区独立出处版本；审计已定位原撤回决定；"
          "旧时间排序捷径未参与选择。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
