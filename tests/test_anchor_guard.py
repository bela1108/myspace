import io
import json
import sys

import pytest
import yaml
from yaml.composer import ComposerError

from yaml.anchor_guard import (
    AnchorGuard,
    ProjectionResult,
    ProjectionPolicy,
    compose_tracked,
    main,
    project_yaml,
    project_yaml_all,
)


SOURCE_ID = "network-approval-2026-12.yaml"
SECRET_VALUES = [
    "zhang.san@example.test",
    "li.si@example.test",
    "wang.wu@example.test",
    "zhao.liu@example.test",
    "M-1001",
    "M-1002",
]

APPROVAL_YAML = """\
platform: network-approval
public_notice: &public_approval_text
  purpose: 网络审批用途：公开审核员可以阅读用途与流程。
  notice: 本公告只共享获准文本，不包含审批组成员。
  approved_text: PUBLIC_APPROVED_TEXT_2026
internal_group: &internal_network_group
  purpose: 网络审批组（内部锚点）
  usage_scope: 网络准入与变更审批
  approval_ticket: NET-APPROVAL-001
  members:
    - zhang.san@example.test
    - li.si@example.test
  member_ids: [M-1001, M-1002]
  reviewers: [wang.wu@example.test]
public_alias: *public_approval_text
internal_alias: *internal_network_group
derived_group:
  <<: *internal_network_group
  purpose: 网络审批组公开用途（merge 覆盖）
  public_summary: 已脱敏的公开审批摘要
merge_order:
  <<: [*public_approval_text, *internal_network_group]
---
doc_two_root:
  second_group: &internal_network_group
    purpose: 第二份文档的网络审批组
    usage_scope: 跨文档隔离
    members:
      - zhao.liu@example.test
  second_alias: *internal_network_group
"""


@pytest.fixture
def result():
    return project_yaml(APPROVAL_YAML, source_id=SOURCE_ID)


def test_compose_keeps_anchor_maps_per_document():
    documents = compose_tracked(APPROVAL_YAML)

    assert len(documents) == 2
    root_one, anchors_one = documents[0]
    root_two, anchors_two = documents[1]
    assert root_one.tag == "tag:yaml.org,2002:map"
    assert "public_approval_text" in anchors_one
    assert "internal_network_group" in anchors_one
    assert "internal_network_group" in anchors_two
    assert (
        anchors_one["internal_network_group"]
        is not anchors_two["internal_network_group"]
    )


def test_public_projection_keeps_approved_text_and_hides_all_member_fields(result):
    assert result.ok
    public_yaml = result.to_yaml(allow_unicode=True)
    report_text = json.dumps(result.report(), ensure_ascii=False, default=str)
    public_report_text = result.public_report_json()

    for secret in SECRET_VALUES:
        assert secret not in public_yaml
        assert secret not in report_text
        assert secret not in public_report_text
        assert secret not in repr(result)
        assert secret not in str(result)

    assert "members" not in public_report_text
    assert "member_ids" not in public_report_text
    assert "reviewers" not in public_report_text

    first = result.documents[0].data
    assert first["public_notice"]["approved_text"] == "PUBLIC_APPROVED_TEXT_2026"
    assert first["public_alias"]["approved_text"] == "PUBLIC_APPROVED_TEXT_2026"
    assert first["public_alias"]["notice"] == first["public_notice"]["notice"]

    assert first["internal_group"]["purpose"].startswith("网络审批组")
    assert first["internal_group"]["usage_scope"] == "网络准入与变更审批"
    assert first["internal_group"]["approval_ticket"] == "NET-APPROVAL-001"
    assert "members" not in first["internal_group"]
    assert "member_ids" not in first["internal_group"]
    assert "reviewers" not in first["internal_group"]

    assert first["internal_alias"]["purpose"] == first["internal_group"]["purpose"]
    assert (
        first["internal_alias"]["usage_scope"] == first["internal_group"]["usage_scope"]
    )
    assert "members" not in first["internal_alias"]
    assert "member_ids" not in first["internal_alias"]
    assert "reviewers" not in first["internal_alias"]

    assert first["derived_group"]["purpose"] == "网络审批组公开用途（merge 覆盖）"
    assert first["derived_group"]["usage_scope"] == "网络准入与变更审批"
    assert first["derived_group"]["approval_ticket"] == "NET-APPROVAL-001"
    assert first["derived_group"]["public_summary"] == "已脱敏的公开审批摘要"
    assert "members" not in first["derived_group"]

    assert first["merge_order"]["purpose"] == "网络审批组（内部锚点）"
    assert first["merge_order"]["approved_text"] == "PUBLIC_APPROVED_TEXT_2026"
    assert first["merge_order"]["usage_scope"] == "网络准入与变更审批"
    assert "members" not in first["merge_order"]

    second = result.documents[1].data["doc_two_root"]
    assert second["second_group"]["purpose"] == "第二份文档的网络审批组"
    assert second["second_group"]["usage_scope"] == "跨文档隔离"
    assert "members" not in second["second_group"]
    assert second["second_alias"]["purpose"] == "第二份文档的网络审批组"
    assert "members" not in second["second_alias"]

    reloaded = list(yaml.safe_load_all(public_yaml))
    assert len(reloaded) == 2
    assert "members" not in reloaded[0]["internal_alias"]
    assert "members" not in reloaded[1]["doc_two_root"]["second_alias"]


def test_decisions_explain_alias_and_merge_consumption_sites(result):
    redacted_alias = result.find_decision("internal_alias", "members")
    assert redacted_alias is not None
    assert redacted_alias.action == "redacted"
    assert redacted_alias.reason == "protected_member_field"
    assert redacted_alias.anchor == "internal_network_group"
    assert redacted_alias.redacted_key is True
    assert redacted_alias.scope_ids

    redacted_merge = result.find_decision("derived_group", "members")
    assert redacted_merge is not None
    assert redacted_merge.action == "redacted"
    assert redacted_merge.anchor == "internal_network_group"

    purpose = result.find_decision("derived_group", "purpose")
    assert purpose is not None
    assert purpose.action == "allowed"
    assert purpose.candidate_count == 2
    assert purpose.candidate_anchors == ["internal_network_group"]
    operations = [(step.operation, step.detail, step.anchor) for step in purpose.chain]
    assert (
        "merge_inheritance",
        "overridden_candidate",
        "internal_network_group",
    ) in operations
    assert any(
        step.operation == "direct_definition" and step.detail == "winning_candidate"
        for step in purpose.chain
    )

    inherited_scope = result.find_decision("derived_group", "usage_scope")
    assert inherited_scope is not None
    assert inherited_scope.action == "allowed"
    assert inherited_scope.reason == "merge_inherited"
    assert inherited_scope.anchor == "internal_network_group"

    first_references = {
        (tuple(reference.path), reference.anchor, reference.kind)
        for reference in result.documents[0].references
    }
    assert (
        ("internal_group",),
        "internal_network_group",
        "anchor_definition",
    ) in first_references
    assert (
        ("internal_alias",),
        "internal_network_group",
        "alias_reference",
    ) in first_references
    assert (
        ("derived_group", "<<"),
        "internal_network_group",
        "merge_alias",
    ) in first_references
    assert (
        ("public_alias",),
        "public_approval_text",
        "alias_reference",
    ) in first_references

    second_references = {
        (tuple(reference.path), reference.anchor, reference.kind)
        for reference in result.documents[1].references
    }
    assert (
        ("doc_two_root", "second_group"),
        "internal_network_group",
        "anchor_definition",
    ) in second_references
    assert (
        ("doc_two_root", "second_alias"),
        "internal_network_group",
        "alias_reference",
    ) in second_references


def test_scope_ranges_are_stable_across_documents_and_archive_round_trip(result):
    repeated_anchors = [
        scope
        for scope in result.scope_records()
        if scope.anchor == "internal_network_group"
    ]
    assert len(repeated_anchors) == 2
    assert repeated_anchors[0].document_index == 0
    assert repeated_anchors[1].document_index == 1
    assert repeated_anchors[0].scope_id != repeated_anchors[1].scope_id
    assert all(scope.protected for scope in repeated_anchors)
    assert "members" in repeated_anchors[0].protected_keys
    assert "members" in repeated_anchors[1].protected_keys
    assert repeated_anchors[0].reference_count >= 3

    archive = result.dump_archive()
    assert all(secret not in archive for secret in SECRET_VALUES)
    restored = ProjectionResult.load_archive(archive)
    assert restored.scope_ids() == result.scope_ids()
    assert restored.public_documents == result.public_documents
    assert list(yaml.safe_load_all(restored.to_yaml())) == list(
        yaml.safe_load_all(result.to_yaml())
    )
    assert all(secret not in restored.to_yaml() for secret in SECRET_VALUES)

    public_yaml = result.to_yaml()
    reloaded = list(
        yaml.safe_load_all(yaml.safe_dump_all(list(yaml.safe_load_all(public_yaml))))
    )
    reexported = project_yaml(
        yaml.safe_dump_all(reloaded, allow_unicode=True),
        source_id="re-exported.yaml",
    )
    assert all(secret not in reexported.to_yaml() for secret in SECRET_VALUES)


def test_unknown_source_is_reported_and_can_fail_closed():
    unknown = project_yaml(
        "group:\n  purpose: 公开用途\n  members: [unknown-source-secret]\n"
    )
    assert unknown.documents[0].source_id == "unknown"
    assert any(
        diagnostic.code == "UNKNOWN_SOURCE" for diagnostic in unknown.diagnostics()
    )
    assert "unknown-source-secret" not in unknown.to_yaml()
    assert "unknown-source-secret" not in unknown.public_report_json()

    denied = project_yaml(
        "group:\n  members: [unknown-source-secret]\n",
        policy=ProjectionPolicy(unknown_source_policy="deny"),
    )
    assert denied.documents[0].data == {}
    assert any(
        diagnostic.code == "UNKNOWN_SOURCE_DENIED"
        for diagnostic in denied.diagnostics()
    )
    assert "unknown-source-secret" not in denied.to_yaml()

    data_result = AnchorGuard().project_data(
        {"team": {"purpose": "业务用途", "members": ["plain-data-secret"]}},
        source_id="business-object",
    )
    assert "plain-data-secret" not in data_result.to_yaml()
    assert data_result.find_decision("team", "members").action == "redacted"


def test_undefined_alias_is_reported_as_compose_error():
    result = project_yaml("root:\n  alias: *missing_anchor\n", source_id="broken.yaml")
    assert result.ok is False
    assert result.documents[0].parse_error
    assert any(
        diagnostic.code == "COMPOSE_ERROR" for diagnostic in result.diagnostics()
    )

    with pytest.raises(ComposerError):
        compose_tracked("root:\n  alias: *missing_anchor\n")


def test_custom_policy_supports_explicit_and_chinese_fields():
    policy = ProjectionPolicy(
        protected_keys=["hidden_team"],
        protected_key_patterns=[r"^secret_.*$"],
    )
    document = """\
group: &custom_group
  purpose: 自定义用途
  组员: [张三]
  hidden_team: [hidden-one]
  secret_roster: [secret-roster-value]
  public_note: approved
alias: *custom_group
"""
    result = project_yaml(document, source_id="custom.yaml", policy=policy)
    output = result.to_yaml(allow_unicode=True)

    assert "张三" not in output
    assert "hidden-one" not in output
    assert "secret-roster-value" not in output
    assert "hidden_team" not in output
    assert "secret_roster" not in output
    assert "组员" not in output
    assert "自定义用途" in output
    assert "public_note: approved" in output
    assert result.find_decision("group", "组员").action == "redacted"
    assert result.find_decision("group", "hidden_team").action == "redacted"
    assert result.find_decision("group", "secret_roster").action == "redacted"
    assert result.find_decision("alias", "组员").action == "redacted"


def test_recursive_anchor_cycle_terminates_and_remains_redacted():
    document = """\
group: &internal_cycle
  purpose: cyclic public purpose
  members: [cycle-secret]
  self: *internal_cycle
alias: *internal_cycle
"""
    result = project_yaml(document, source_id="cycle.yaml")
    output = result.to_yaml(allow_unicode=True)

    assert "cycle-secret" not in output
    loaded = yaml.safe_load(output)
    assert loaded["group"]["purpose"] == "cyclic public purpose"
    assert loaded["group"]["self"] is loaded["group"]
    assert loaded["alias"]["self"] is loaded["alias"]
    assert "members" not in loaded["group"]
    assert "members" not in loaded["alias"]


def test_invalid_merge_target_is_diagnosed_without_crashing():
    result = project_yaml("root:\n  <<: not-a-mapping\n", source_id="bad-merge.yaml")
    assert any(
        diagnostic.code == "INVALID_MERGE_TARGET" for diagnostic in result.diagnostics()
    )
    assert result.documents[0].data == {"root": {}}


def test_project_yaml_all_keeps_named_sources_separate():
    result = project_yaml_all(
        {
            "public.yaml": "notice: &notice\n  text: shared approved text\n",
            "internal.yaml": "team: &team\n  purpose: internal purpose\n  members: [batch-secret]\n",
        }
    )
    assert len(result.documents) == 2
    assert result.documents[0].source_id == "public.yaml"
    assert result.documents[1].source_id == "internal.yaml"
    assert "batch-secret" not in result.to_yaml()
    assert "shared approved text" in result.to_yaml()


def test_cli_default_yaml_and_report(tmp_path, capsys):
    path = tmp_path / "network-groups.yaml"
    path.write_text(APPROVAL_YAML, encoding="utf-8")

    exit_code = main([str(path)])
    output = capsys.readouterr().out
    assert exit_code == 0
    for secret in SECRET_VALUES:
        assert secret not in output
    assert "网络审批组公开用途" in output

    report_exit = main([str(path), "--report"])
    report_output = capsys.readouterr().out
    assert report_exit == 0
    report = json.loads(report_output)
    assert report["format"] == "pyyaml-anchor-guard-report/1"
    assert any(
        diagnostic["code"] == "PROTECTED_FIELD_WITHHELD"
        for document in report["documents"]
        for diagnostic in document["diagnostics"]
    )
    assert all(secret not in report_output for secret in SECRET_VALUES)


def test_cli_stdin_json(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO("team: &team\n  purpose: 命令行用途\n  members: [cli-secret]\n"),
    )
    exit_code = main(["--json"])
    output = capsys.readouterr().out
    assert exit_code == 0
    payload = json.loads(output)
    assert payload["team"]["purpose"] == "命令行用途"
    assert "members" not in payload["team"]
    assert "cli-secret" not in output


def test_anchor_on_protected_collection_is_tainted_at_every_alias_site():
    document = """\
team:
  members: &member_roster
    - direct-member-secret
    - other-member-secret
  team_alias: *member_roster
outside_alias: *member_roster
"""
    result = project_yaml(document, source_id="direct-range.yaml")
    output = result.to_yaml(allow_unicode=True)
    report = result.public_report_json()
    secrets = ["direct-member-secret", "other-member-secret"]

    for secret in secrets:
        assert secret not in output
        assert secret not in report
        assert secret not in result.dump_archive()

    assert yaml.safe_load(output) == {"team": {}}
    decision_paths = {decision.path: decision.action for decision in result.decisions()}
    assert decision_paths[("team", "members")] == "redacted"
    assert decision_paths[("team", "team_alias")] == "redacted"
    assert decision_paths[("outside_alias",)] == "redacted"
    assert any(
        decision.reason == "protected_anchor_range" for decision in result.decisions()
    )
    assert "members" not in report
    assert "member_roster" not in report

    restored = ProjectionResult.load_archive(result.dump_archive())
    assert any(
        scope.classification == "protected_field" for scope in restored.scope_records()
    )
    assert all(secret not in restored.to_yaml() for secret in secrets)
