from __future__ import annotations

import json
import textwrap
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import yaml

import pytest

from sigma.backends.test.backend import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.retirement import build_plan, load_ledger
from sigma.retirement_cli import main, render_markdown

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_PACKAGE = ROOT / "examples" / "retirement_package"
EXAMPLE_LEDGER = EXAMPLE_PACKAGE / "retirement-ledger.yaml"

TARGET_ID = UUID("11111111-1111-4111-8111-111111111111")
EXPIRED_ID = UUID("22222222-2222-4222-8222-222222222222")
RETAINED_ID = UUID("33333333-3333-4333-8333-333333333333")
PAUSED_ID = UUID("44444444-4444-4444-8444-444444444444")

EVENT_COUNT_CAPABILITY = "event_count_correlation_conversion"
TEMPORAL_CAPABILITY = "temporal_correlation_conversion"


def write_package(tmp_path: Path, rules: dict[str, str], ledger: dict[str, Any]) -> Path:
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    for filename, content in rules.items():
        (rules_dir / filename).write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")
    ledger_path = tmp_path / "retirement-ledger.yaml"
    ledger_path.write_text(yaml.safe_dump(ledger, allow_unicode=True), encoding="utf-8")
    return ledger_path


def test_fictional_package_has_one_retained_and_one_paused_related_rule() -> None:
    ledger = load_ledger(EXAMPLE_LEDGER, as_of_override=date(2026, 12, 4))
    plan = build_plan(ledger, generated_at=datetime(2026, 12, 4, tzinfo=timezone.utc))
    decisions = {decision.rule_id: decision for decision in plan.decisions}

    assert plan.summary["candidate_rules"] == 3
    assert plan.summary["correlation_rules"] == 2
    assert plan.summary["retained_related_rules"] == 1
    assert plan.summary["paused_rules"] == 1
    assert plan.retained_related_rule_ids == [str(RETAINED_ID)]
    assert plan.paused_rule_ids == [str(PAUSED_ID)]
    assert plan.acceptance_examples["retainable_related_rule"]["rule_id"] == str(RETAINED_ID)
    assert plan.acceptance_examples["paused_related_rule"]["rule_id"] == str(PAUSED_ID)

    assert plan.deployable_sets["acme-siem-modern"] == [str(RETAINED_ID)]
    assert plan.deployable_sets["acme-siem-legacy"] == [str(RETAINED_ID)]
    assert plan.paused_sets_by_backend["acme-siem-modern"] == [str(PAUSED_ID)]
    assert plan.paused_sets_by_backend["acme-siem-legacy"] == [str(PAUSED_ID)]

    target = decisions[str(TARGET_ID)]
    retained = decisions[str(RETAINED_ID)]
    paused = decisions[str(PAUSED_ID)]

    assert target.status == "approved_replacement"
    assert target.artifact_role == "referenced_dependency"
    assert retained.status == "retainable"
    assert retained.artifact_role == "correlation"
    assert paused.status == "paused"

    reference_codes = {blocker.code for blocker in paused.reference_blockers}
    assert reference_codes == {
        "stale_name_reference_to_same_id_replacement",
        "reference_to_expired_rule",
    }

    modern = next(
        deployment
        for deployment in paused.backend_deployments
        if deployment.backend_id == "acme-siem-modern"
    )
    legacy = next(
        deployment
        for deployment in paused.backend_deployments
        if deployment.backend_id == "acme-siem-legacy"
    )
    retained_modern = next(
        deployment
        for deployment in retained.backend_deployments
        if deployment.backend_id == "acme-siem-modern"
    )

    assert modern.missing_capabilities == []
    assert legacy.missing_capabilities == [TEMPORAL_CAPABILITY]
    assert retained_modern.required_capabilities == [EVENT_COUNT_CAPABILITY]
    assert retained_modern.missing_capabilities == []

    migration_actions = {action.action for action in paused.migration_actions}
    assert "rewrite_reference_to_same_id" in migration_actions
    assert "pause_until_approved_replacement_or_removal" in migration_actions
    assert "use_capable_backend_or_update_profile" in migration_actions

    serialized = json.dumps(plan.to_dict(), ensure_ascii=False)
    assert str(TARGET_ID) in serialized
    assert "same_id_approved_replacement" in serialized

    markdown = render_markdown(plan)
    assert "Retainable related rule" in markdown
    assert "Must pause related rule" in markdown
    assert str(RETAINED_ID) in markdown
    assert str(PAUSED_ID) in markdown
    assert "stale_name_reference_to_same_id_replacement" in markdown
    assert "reference_to_expired_rule" in markdown


def test_cli_writes_plan_and_markdown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    json_output = tmp_path / "plan.json"
    markdown_output = tmp_path / "plan.md"

    return_code = main(
        [
            "--ledger",
            str(EXAMPLE_LEDGER),
            "--as-of",
            "2026-12-04",
            "--generated-at",
            "2026-12-04T00:00:00+00:00",
            "--output",
            str(json_output),
            "--markdown-output",
            str(markdown_output),
            "--format",
            "markdown",
        ]
    )

    assert return_code == 0
    plan_data = json.loads(json_output.read_text(encoding="utf-8"))
    assert plan_data["acceptance_examples"]["retainable_related_rule"]["rule_id"] == str(
        RETAINED_ID
    )
    markdown = markdown_output.read_text(encoding="utf-8")
    assert "Retainable related rule" in markdown
    assert "Must pause related rule" in markdown
    assert str(RETAINED_ID) in capsys.readouterr().out


def test_cli_fail_on_paused_returns_nonzero() -> None:
    assert (
        main(
            [
                "--ledger",
                str(EXAMPLE_LEDGER),
                "--as-of",
                "2026-12-04",
                "--format",
                "json",
                "--fail-on-paused",
            ]
        )
        == 2
    )


def test_same_id_uuid_replacement_is_retained(tmp_path: Path) -> None:
    target_id = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    correlation_id = UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
    base_rule = f"""
    title: Same ID Replacement Target
    id: {target_id}
    name: same_id_target
    status: stable
    logsource:
      product: windows
      service: security
    detection:
      selection:
        EventID: 4624
      condition: selection
    level: medium
    """
    correlation_rule = f"""
    title: UUID Reference Correlation
    id: {correlation_id}
    correlation:
      type: event_count
      rules:
        - {target_id}
      timespan: 5m
      condition:
        gte: 2
    """
    ledger = {
        "as_of": "2026-12-04",
        "package": {"name": "same-id-unit", "rules_dir": "rules"},
        "retirement_cases": [
            {
                "rule_id": str(target_id),
                "disposition": "same_id_approved_replacement",
                "retired_at": "2026-11-30",
                "replacement": {
                    "rule_id": str(target_id),
                    "approval_id": "APPROVAL-SAME-ID",
                    "approved_by": "SOC Board",
                    "approved_at": "2026-12-01",
                    "same_id": True,
                },
            }
        ],
        "backends": [{"id": "modern", "capabilities": [EVENT_COUNT_CAPABILITY]}],
    }
    ledger_path = write_package(
        tmp_path,
        {"base.yml": base_rule, "correlation.yml": correlation_rule},
        ledger,
    )

    plan = build_plan(load_ledger(ledger_path))
    decision = next(
        decision for decision in plan.decisions if decision.rule_id == str(correlation_id)
    )

    assert decision.status == "retainable"
    assert plan.retained_related_rule_ids == [str(correlation_id)]
    assert plan.deployable_sets["modern"] == [str(correlation_id)]
    assert plan.paused_sets_by_backend["modern"] == []


def test_expired_rule_without_replacement_pauses_reference(tmp_path: Path) -> None:
    expired_id = UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")
    correlation_id = UUID("dddddddd-dddd-4ddd-8ddd-dddddddddddd")
    correlation_rule = f"""
    title: Expired Dependency Correlation
    id: {correlation_id}
    correlation:
      type: temporal
      rules:
        - {expired_id}
      timespan: 10m
      condition:
        gte: 1
    """
    ledger = {
        "as_of": "2026-12-04",
        "package": {"name": "expired-unit", "rules_dir": "rules"},
        "retirement_cases": [
            {
                "rule_id": str(expired_id),
                "title": "Expired Helper",
                "disposition": "expired",
                "retired_at": "2026-10-31",
                "replacement": None,
            }
        ],
        "backends": [
            {
                "id": "modern",
                "capabilities": [TEMPORAL_CAPABILITY],
            }
        ],
    }
    ledger_path = write_package(tmp_path, {"correlation.yml": correlation_rule}, ledger)

    plan = build_plan(load_ledger(ledger_path))
    decision = next(
        decision for decision in plan.decisions if decision.rule_id == str(correlation_id)
    )
    blocker = decision.reference_blockers[0]

    assert decision.status == "paused"
    assert plan.paused_rule_ids == [str(correlation_id)]
    assert plan.deployable_sets["modern"] == []
    assert plan.paused_sets_by_backend["modern"] == [str(correlation_id)]
    assert blocker.code == "reference_to_expired_rule"
    assert blocker.migration is not None
    assert blocker.migration.manual is True
    assert "no approved replacement" in blocker.reason


def test_backend_capability_gate_pauses_unsupported_correlation(tmp_path: Path) -> None:
    target_id = UUID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
    correlation_id = UUID("ffffffff-ffff-4fff-8fff-ffffffffffff")
    base_rule = f"""
    title: Capability Target
    id: {target_id}
    logsource:
      product: windows
    detection:
      selection:
        EventID: 1
      condition: selection
    """
    correlation_rule = f"""
    title: Temporal Correlation
    id: {correlation_id}
    correlation:
      type: temporal
      rules:
        - {target_id}
      timespan: 5m
      condition:
        gte: 2
    """
    ledger = {
        "as_of": "2026-12-04",
        "package": {"name": "backend-capability-unit", "rules_dir": "rules"},
        "retirement_cases": [
            {
                "rule_id": str(target_id),
                "disposition": "same_id_approved_replacement",
                "replacement": {
                    "rule_id": str(target_id),
                    "approval_id": "APPROVAL-CAP",
                    "approved_by": "SOC Board",
                    "same_id": True,
                },
            }
        ],
        "backends": [{"id": "legacy", "capabilities": [EVENT_COUNT_CAPABILITY]}],
    }
    ledger_path = write_package(
        tmp_path,
        {"base.yml": base_rule, "correlation.yml": correlation_rule},
        ledger,
    )

    plan = build_plan(load_ledger(ledger_path))
    decision = next(
        decision for decision in plan.decisions if decision.rule_id == str(correlation_id)
    )
    deployment = decision.backend_deployments[0]

    assert decision.status == "paused"
    assert deployment.status == "paused"
    assert deployment.missing_capabilities == [TEMPORAL_CAPABILITY]
    assert any(blocker.code == "backend_capability_missing" for blocker in deployment.blockers)
    assert plan.deployable_sets["legacy"] == []


def test_retained_example_converts_with_offline_test_backend() -> None:
    collection = SigmaCollection.load_ruleset(
        [
            EXAMPLE_PACKAGE / "rules" / "01_service_account_logon_same_id_replacement.yml",
            EXAMPLE_PACKAGE / "rules" / "02_retained_repeated_service_account_logons.yml",
        ],
        resolve_references=True,
    )

    result = TextQueryTestBackend().convert(collection)

    assert len(result) == 1
    assert "4624" in result[0]
    assert "event_count" in result[0]
    assert "window=5min" in result[0]
