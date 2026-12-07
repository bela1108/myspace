from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from dissect.eventlog.scope_review import (
    DECISION_COVERED_ALIAS,
    DECISION_UNRESOLVED_ORIGINAL,
    MATCHED,
    NOT_MATCHED,
    UNRESOLVED,
    AxisConstraint,
    CaseBundle,
    EventRecord,
    SealRecord,
    SelectorRevision,
    _audit_seal,
    build_parser_fixture_report,
    load_case,
    main,
    match_events,
    reconcile_case,
    reconcile_materials,
)

if TYPE_CHECKING:
    from collections.abc import Callable

MATERIALS_DIR = Path(__file__).resolve().parents[1] / "examples" / "collection_scope" / "materials"


def _selector(
    revision_id: str = "SEL-TEST-V1",
    *,
    provider: tuple[str, ...] | None = ("TestProvider",),
    channel: tuple[str, ...] | None = ("TestChannel",),
    category: tuple[str, ...] | None = ("TestCategory",),
    wildcard_category: bool = False,
) -> SelectorRevision:
    def constraint(values: tuple[str, ...] | None, wildcard: bool = False) -> AxisConstraint:
        if values is None:
            return AxisConstraint(wildcard=True, explicit=False)
        return AxisConstraint(values=values, wildcard=wildcard, explicit=True)

    return SelectorRevision(
        selector_id="SEL-TEST",
        revision_id=revision_id,
        revision=1,
        change_kind="initial",
        axes={
            "provider": constraint(provider),
            "channel": constraint(channel),
            "category": constraint(category, wildcard_category),
        },
    )


def test_exact_three_axis_match() -> None:
    event = EventRecord("E1", "TestProvider", "TestChannel", "TestCategory")
    result = match_events([event], _selector())["E1"]

    assert result.status == MATCHED
    assert all(axis_match.status == MATCHED for axis_match in result.axes.values())


def test_missing_category_is_unresolved_not_assumed_complete() -> None:
    event = EventRecord("E1", "TestProvider", "TestChannel", None)
    explicit_result = match_events([event], _selector())["E1"]
    wildcard_result = match_events([event], _selector(category=None, wildcard_category=True))["E1"]

    assert explicit_result.status == UNRESOLVED
    assert explicit_result.axes["category"].status == UNRESOLVED
    assert wildcard_result.status == UNRESOLVED
    assert wildcard_result.axes["category"].status == UNRESOLVED


def test_category_outside_set_is_not_matched() -> None:
    event = EventRecord("E1", "TestProvider", "TestChannel", "OtherCategory")
    result = match_events([event], _selector())["E1"]

    assert result.status == NOT_MATCHED
    assert result.axes["category"].status == NOT_MATCHED


def test_unverified_rename_mapping_does_not_create_coverage() -> None:
    from dissect.eventlog.scope_review import AliasEntry, AliasLedger

    event = EventRecord("E1", "TestProvider", "TestChannel", "旧类别")
    selector = _selector(category=("新类别",))
    ledger = AliasLedger(
        ledger_id="TEST-ALIAS",
        evidence={"document_id": "TEST"},
        entries=(
            AliasEntry("category", "旧类别", "稳定类别", "EVID-1", verified=False),
            AliasEntry("category", "新类别", "稳定类别", "EVID-1", verified=False),
        ),
    )

    result = match_events([event], selector, ledger)["E1"]

    assert result.status == UNRESOLVED
    assert result.axes["category"].alias_evidence == ("EVID-1",)


def test_verified_rename_mapping_normalizes_selector_and_event() -> None:
    from dissect.eventlog.scope_review import AliasEntry, AliasLedger

    event = EventRecord("E1", "TestProvider", "TestChannel", "稳定类别")
    selector = _selector(category=("旧类别",))
    ledger = AliasLedger(
        ledger_id="TEST-ALIAS",
        evidence={"document_id": "TEST"},
        entries=(AliasEntry("category", "旧类别", "稳定类别", "EVID-1", verified=True),),
    )

    result = match_events([event], selector, ledger)["E1"]

    assert result.status == MATCHED
    assert result.axes["category"].event_canonical == "稳定类别"
    assert result.axes["category"].selector_canonical_values == ("稳定类别",)
    assert result.axes["category"].alias_evidence == ("EVID-1",)


def test_seal_audit_reports_outside_event_and_bad_digest() -> None:
    events = [
        EventRecord("E1", "TestProvider", "TestChannel", "TestCategory"),
        EventRecord("E2", "TestProvider", "TestChannel", "OtherCategory"),
    ]
    selector = _selector()
    matches = match_events(events, selector)
    seal = SealRecord(
        seal_id="SEAL-BAD",
        selector_revision_id="SEL-TEST-V1",
        event_ids=("E1", "E2"),
        digest="incorrect-digest",
    )
    bundle = CaseBundle(
        case_dir=Path("/tmp/test-case"),
        case_id="test",
        title="test",
        scenario="test",
        events=events,
        selectors=[selector],
        seals=[seal],
        aliases=None,
        category_catalog=None,
        original_revision_id="SEL-TEST-V1",
        review_revision_id="SEL-TEST-V1",
    )

    audit = _audit_seal(seal, bundle, matches)

    assert audit["sealed_outside_selector_event_ids"] == ["E2"]
    assert audit["digest_valid"] is False
    assert audit["audit_ok"] is False


def test_valid_seal_digest_and_exact_set_passes_audit() -> None:
    event = EventRecord("E1", "TestProvider", "TestChannel", "TestCategory")
    selector = _selector()
    seal = SealRecord(
        seal_id="SEAL-OK",
        selector_revision_id="SEL-TEST-V1",
        event_ids=("E1",),
        digest=SealRecord("SEAL-OK", "SEL-TEST-V1", ("E1",)).computed_digest,
    )
    bundle = CaseBundle(
        case_dir=Path("/tmp/test-case"),
        case_id="test",
        title="test",
        scenario="test",
        events=[event],
        selectors=[selector],
        seals=[seal],
        aliases=None,
        category_catalog=None,
        original_revision_id="SEL-TEST-V1",
        review_revision_id="SEL-TEST-V1",
    )

    audit = _audit_seal(seal, bundle, match_events([event], selector))

    assert audit["digest_valid"] is True
    assert audit["audit_ok"] is True


def test_materials_batch_loads_and_serializes() -> None:
    batch = reconcile_materials(MATERIALS_DIR)

    assert batch["case_count"] == 3
    assert [case["case_id"] for case in batch["cases"]] == ["extension", "rename", "narrowing"]
    json.dumps(batch, ensure_ascii=False)


@pytest.mark.parametrize("case_id", ["extension", "rename", "narrowing"])
def test_bundled_case_meets_contract(case_id: str) -> None:
    case_dir = next(path for path in MATERIALS_DIR.iterdir() if load_case(path).case_id == case_id)
    bundle = load_case(case_dir)
    report = reconcile_case(bundle)
    summary = report["summary"]

    for key, expected in bundle.expected.items():
        if key in {"verified_rename_event_ids", "later_supplement_without_original_seal"}:
            continue
        assert summary[key] == expected, (case_id, key, summary[key], expected)

    assert summary["seal_audit_ok"] is True
    assert all(audit["audit_ok"] for audit in report["seal_audits"])
    assert report["conclusion"]


def test_rename_case_uses_verified_aliases_and_does_not_merge_without_ledger() -> None:
    case_dir = next(path for path in MATERIALS_DIR.iterdir() if path.name == "02-rename")
    bundle = load_case(case_dir)
    report = reconcile_case(bundle)

    verified_decisions = [
        item["event"]["event_id"]
        for item in report["events"]
        if item["authorization_decision"] == DECISION_COVERED_ALIAS
    ]
    assert verified_decisions == bundle.expected["verified_rename_event_ids"]

    without_ledger = match_events(bundle.events, bundle.original_selector, None)
    assert all(
        without_ledger[event_id].status == NOT_MATCHED for event_id in bundle.expected["verified_rename_event_ids"]
    )

    draft_event = next(item for item in report["events"] if item["event"]["event_id"] == "REN-E10")
    assert draft_event["authorization_decision"] == DECISION_UNRESOLVED_ORIGINAL
    assert draft_event["original_match"]["status"] == UNRESOLVED


def test_narrowing_case_preserves_original_sealed_events_after_revision() -> None:
    case_dir = MATERIALS_DIR / "03-explicit-narrowing"
    report = reconcile_case(load_case(case_dir))
    by_id = {item["event"]["event_id"]: item for item in report["events"]}
    original_seal_audit = next(audit for audit in report["seal_audits"] if audit["seal_id"] == "SEAL-NAR-V1")

    for event_id in ["NAR-E03", "NAR-E04", "NAR-E05"]:
        item = by_id[event_id]
        assert item["authorization_decision"] == "covered_by_original"
        assert item["in_original_sealed_set"] is True
        assert item["in_review_sealed_set"] is False
        assert item["review_match"]["status"] == NOT_MATCHED

    assert original_seal_audit["selector_matched_but_not_in_seal_event_ids"] == ["NAR-E09"]
    later_supplement = by_id["NAR-E09"]
    assert later_supplement["in_original_sealed_set"] is False
    assert later_supplement["authorization_decision"] == "covered_by_original"


def test_parser_fixture_adapter_uses_existing_evtx_and_evt_results() -> None:
    report = build_parser_fixture_report()

    assert report["evtx"]["total_events"] == 5
    assert report["evtx"]["category_1_matched"] == [
        "TestLogX.evtx:evtx:1",
        "TestLogX.evtx:evtx:2",
        "TestLogX.evtx:evtx:3",
        "TestLogX.evtx:evtx:5",
    ]
    assert report["evt"]["total_events"] == 5
    assert report["evt"]["category_1_matched"] == [
        "TestLog.evt:evt:1",
        "TestLog.evt:evt:2",
        "TestLog.evt:evt:3",
        "TestLog.evt:evt:5",
    ]


def test_cli_case_output_is_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output_path = tmp_path / "extension-report.json"
    exit_code = main(["--case", "extension", "--output", str(output_path)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "JSON report written" in captured.out
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["case_count"] == 1
    assert payload["cases"][0]["case_id"] == "extension"


def test_get_absolute_path_fixture_is_available(get_absolute_path: Callable[[str], Path]) -> None:
    assert get_absolute_path("_data/TestLogX.evtx").is_file()
