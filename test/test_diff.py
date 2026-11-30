"""Tests for the audit-observation reconciliation ledger."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from packaging.version import Version

from pip_audit._diff import (
    Snapshot,
    SnapshotError,
    diff_snapshots,
    load_snapshot,
    main,
)
from pip_audit._format import JsonFormat
from pip_audit._service.interface import ResolvedDependency, VulnerabilityResult

ASSETS = Path(__file__).parent / "assets" / "diff"

FIXTURE_PAIRS = [
    ("swap-dependency-before", "swap-dependency-after"),
    ("swap-advisory-before", "swap-advisory-after"),
    ("rename-before", "rename-after"),
    ("missing-service-before", "missing-service-after"),
    ("version-change-before", "version-change-after"),
    ("backfill-before", "backfill-after"),
]


def _report(before: str, after: str):
    """Load a named fixture pair and reconcile it."""

    return diff_snapshots(
        load_snapshot(ASSETS / f"{before}.json"),
        load_snapshot(ASSETS / f"{after}.json"),
    )


def test_swapped_samples_have_equal_totals_and_opposite_attribution() -> None:
    """Two samples with identical totals must not share an attribution answer."""

    dependency = _report("swap-dependency-before", "swap-dependency-after")
    advisory = _report("swap-advisory-before", "swap-advisory-after")

    assert dependency.to_dict()["totals"] == {"before": 0, "after": 2, "delta": 2}
    assert advisory.to_dict()["totals"] == dependency.to_dict()["totals"]

    dependency_summary = dependency.summary["added"]
    advisory_summary = advisory.summary["added"]
    assert dependency_summary["total"] == advisory_summary["total"] == 2

    assert dependency_summary["by_cause"] == {"new_dependency": 2}
    assert advisory_summary["by_cause"] == {"new_advisory": 2}
    assert dependency_summary["by_origin"] == {"dependency-set": 2}
    assert advisory_summary["by_origin"] == {"advisory-publication": 2}
    assert dependency.summary["net_by_group"]["dependency"]["net"] == 2
    assert dependency.summary["net_by_group"]["advisory"]["net"] == 0
    assert advisory.summary["net_by_group"]["dependency"]["net"] == 0
    assert advisory.summary["net_by_group"]["advisory"]["net"] == 2
    assert dependency_summary["dependency_kinds"] == {
        "direct": 1,
        "transitive": 1,
        "unknown": 0,
    }
    assert advisory_summary["dependency_kinds"] == {
        "direct": 0,
        "transitive": 0,
        "unknown": 0,
    }


def test_swapped_items_trace_back_to_their_real_sources() -> None:
    """Every swapped item must carry before/after provenance, not just a total."""

    dependency = _report("swap-dependency-before", "swap-dependency-after")
    advisory = _report("swap-advisory-before", "swap-advisory-after")

    dependency_items = dependency.added_items
    advisory_items = advisory.added_items
    assert {item["package"] for item in dependency_items} == {
        "new-direct",
        "new-transitive",
    }
    assert {item["package"] for item in advisory_items} == {"app-core", "util-lib"}

    for item in dependency_items:
        assert item["cause"] == "new_dependency"
        assert item["origin"] == "dependency-set"
        assert item["provenance"]["before"] is None
        assert item["provenance"]["after"]["snapshot"] == "swap-dependency-after"
        assert item["provenance"]["after"]["advisory"] == item["advisory"]["id"]

    for item in advisory_items:
        assert item["cause"] == "new_advisory"
        assert item["origin"] == "advisory-publication"
        assert item["provenance"]["before"] == {
            "snapshot": "swap-advisory-before",
            "source": str(ASSETS / "swap-advisory-before.json"),
            "package": item["package"],
            "advisory": None,
        }
        assert item["provenance"]["after"]["package"] == item["package"]
        assert item["provenance"]["after"]["advisory"] == item["advisory"]["id"]

    dependency_ids = {item["advisory"]["id"] for item in dependency_items}
    advisory_ids = {item["advisory"]["id"] for item in advisory_items}
    assert dependency_ids.isdisjoint(advisory_ids)


def test_rename_evidence_prevents_double_counting() -> None:
    """A renamed package is paired by shared advisory IDs, not added and removed."""

    report = _report("rename-before", "rename-after")

    assert report.to_dict()["totals"] == {"before": 1, "after": 2, "delta": 1}
    assert len(report.renames) == 1
    rename = report.renames[0]
    assert rename["from"] == "legacy-name"
    assert rename["to"] == "modern-name"
    assert rename["evidence"]["source"] == "shared-advisory-ids"
    assert rename["evidence"]["confidence"] == "medium"
    assert "GHSA-shared-0001" in rename["evidence"]["shared_ids"]
    assert rename["carried_advisories"] == 1
    assert report.targets["added_packages"] == []
    assert report.targets["removed_packages"] == []
    assert [(item["cause"], item["package"]) for item in report.added_items] == [
        ("new_advisory", "modern-name")
    ]
    assert report.removed_items == []


def test_missing_service_is_a_coverage_gap_not_an_advisory_change() -> None:
    """A gap in the before observation prevents a confident advisory attribution."""

    report = _report("missing-service-before", "missing-service-after")
    item = report.added_items[0]

    assert item["cause"] == "service_gap"
    assert item["origin"] == "coverage-gap"
    assert item["cause_group"] == "coverage"
    assert item["evidence"]["missing_services_before"] == ["pypi"]
    assert item["evidence"]["missing_services_after"] == []
    assert item["evidence"]["confidence"] == "low"
    assert report.services["missing_before"] == ["pypi"]
    assert report.summary["added"]["by_cause"] == {"service_gap": 1}
    assert report.summary["added"]["unattributed"] == 1
    assert report.summary["added"]["by_confidence"] == {"high": 0, "medium": 0, "low": 1}
    assert report.checks["reconciles"] is True


def test_version_change_uses_the_affected_interval_start_and_end() -> None:
    """An old advisory becomes applicable because the package moved into its range."""

    report = _report("version-change-before", "version-change-after")
    item = report.added_items[0]

    assert item["cause"] == "version_change"
    assert item["origin"] == "dependency-version"
    assert item["advisory"]["target_range"] == {"start": "2.1", "end": "2.5"}
    assert item["evidence"]["range_contains_before"] is False
    assert item["evidence"]["range_contains_after"] is True
    assert item["evidence"]["confidence"] == "high"
    assert report.summary["added"]["by_cause"] == {"version_change": 1}


def test_backfilled_advisory_is_distinct_from_a_new_dependency() -> None:
    """An advisory published before the baseline is marked as late evidence."""

    report = _report("backfill-before", "backfill-after")
    item = report.added_items[0]

    assert item["cause"] == "new_advisory"
    assert item["origin"] == "advisory-backfill"
    assert item["evidence"]["backfilled"] is True
    assert item["evidence"]["confidence"] == "high"
    assert report.summary["added"]["advisory_origins"] == {
        "new_publication": 0,
        "backfilled": 1,
        "unknown": 0,
    }
    assert report.summary["net_by_group"]["dependency"]["net"] == 0


@pytest.mark.parametrize(("before", "after"), FIXTURE_PAIRS)
def test_reconciliation_invariants_hold_for_every_fixture(before: str, after: str) -> None:
    """Totals, item counts, and per-cause counts must agree for every sample."""

    report = _report(before, after)
    checks = report.checks
    assert checks["reconciles"] is True
    assert checks["delta"] == checks["after_total"] - checks["before_total"]
    assert checks["delta"] == checks["added_total"] - checks["removed_total"]
    assert checks["matched_total"] + checks["added_total"] == checks["after_total"]
    assert checks["matched_total"] + checks["removed_total"] == checks["before_total"]
    assert sum(report.summary["added"]["by_cause"].values()) == checks["added_total"]
    assert sum(report.summary["removed"]["by_cause"].values()) == checks["removed_total"]
    assert all(item["provenance"]["before"] or item["cause"] == "new_dependency" for item in report.items)
    assert all(item["provenance"]["after"] or item["cause"] == "removed_dependency" for item in report.items)


def test_plain_pip_audit_json_is_accepted() -> None:
    """The ledger can consume unannotated `pip-audit --format=json` output."""

    before = Snapshot.from_dict(
        {"dependencies": [{"name": "demo", "version": "1.0", "vulns": []}]},
        label="plain-before",
    )
    after = Snapshot.from_dict(
        {
            "dependencies": [
                {
                    "name": "demo",
                    "version": "1.0",
                    "vulns": [{"id": "GHSA-plain-0001", "fix_versions": ["1.1"]}],
                }
            ]
        },
        label="plain-after",
    )
    report = diff_snapshots(before, after)

    assert report.to_dict()["totals"] == {"before": 0, "after": 1, "delta": 1}
    assert report.added_items[0]["cause"] == "new_advisory"
    assert report.added_items[0]["evidence"]["confidence"] == "medium"
    assert report.observation_window == {"start": None, "end": None, "ordered": None}
    assert report.services["missing_before"] == []


def test_json_format_output_can_be_used_as_a_snapshot() -> None:
    """The native JSON renderer and the snapshot parser stay compatible."""

    dependency = ResolvedDependency(name="demo", version=Version("1.0"))
    vulnerability = VulnerabilityResult(
        id="GHSA-native-0001",
        description="example",
        fix_versions=[Version("1.1")],
        aliases={"CVE-2026-8001"},
    )
    rendered = JsonFormat(output_desc=True, output_aliases=True).format(
        {dependency: [vulnerability]}, []
    )
    snapshot = Snapshot.from_dict(json.loads(rendered), label="native-json")

    assert snapshot.total_advisories() == 1
    assert snapshot.packages["demo"].advisories[0].ids == {
        "GHSA-native-0001",
        "CVE-2026-8001",
    }


def test_top_level_direct_list_annotates_plain_dependencies() -> None:
    """A direct-dependency list makes new transitive dependencies explicit."""

    before = Snapshot.from_dict(
        {
            "id": "direct-list-before",
            "direct": ["app-core"],
            "dependencies": [{"name": "app-core", "version": "1.0"}],
        }
    )
    after = Snapshot.from_dict(
        {
            "id": "direct-list-after",
            "direct": ["app-core"],
            "dependencies": [
                {"name": "app-core", "version": "1.0"},
                {
                    "name": "pulled-in",
                    "version": "0.1",
                    "vulns": [{"id": "GHSA-pulled-0001"}],
                },
            ],
        }
    )
    report = diff_snapshots(before, after)

    assert report.added_items[0]["cause"] == "new_dependency"
    assert report.added_items[0]["dependency_kind"] == "transitive"
    assert report.summary["added"]["dependency_kinds"] == {
        "direct": 0,
        "transitive": 1,
        "unknown": 0,
    }


def test_alias_and_canonical_name_changes_do_not_create_risk_deltas() -> None:
    """Identifier aliases and name normalization are matched before counting."""

    before = Snapshot.from_dict(
        {
            "dependencies": [
                {
                    "name": "PyYAML",
                    "version": "1.0",
                    "vulns": [{"id": "GHSA-alias-0001", "aliases": ["CVE-2026-7001"]}],
                }
            ]
        },
        label="alias-before",
    )
    after = Snapshot.from_dict(
        {
            "dependencies": [
                {
                    "name": "pyyaml",
                    "version": "1.0",
                    "vulns": [{"id": "CVE-2026-7001"}],
                }
            ]
        },
        label="alias-after",
    )
    report = diff_snapshots(before, after)

    assert report.to_dict()["totals"] == {"before": 1, "after": 1, "delta": 0}
    assert report.items == ()
    assert report.checks["reconciles"] is True


def test_explicit_rename_declaration_is_recorded_even_without_shared_ids() -> None:
    """Explicit rename metadata is retained as evidence when advisory IDs differ."""

    before = Snapshot.from_dict(
        {
            "id": "explicit-before",
            "dependencies": [{"name": "old-name", "version": "1.0", "vulns": []}],
        }
    )
    after = Snapshot.from_dict(
        {
            "id": "explicit-after",
            "renames": [
                {
                    "from": "old-name",
                    "to": "new-name",
                    "evidence": ["maintainer-rename-notice"],
                }
            ],
            "dependencies": [
                {
                    "name": "new-name",
                    "version": "1.0",
                    "vulns": [{"id": "GHSA-explicit-0001"}],
                }
            ],
        }
    )
    report = diff_snapshots(before, after)

    assert len(report.renames) == 1
    assert report.renames[0]["evidence"]["source"] == "explicit-metadata"
    assert report.renames[0]["evidence"]["declared_ids"] == ["maintainer-rename-notice"]
    assert report.added_items[0]["cause"] == "new_advisory"
    assert report.targets["added_packages"] == []


def test_cli_emits_json_and_can_fail_on_new_risks(capsys: pytest.CaptureFixture[str]) -> None:
    """The CLI emits the ledger and supports a CI gate exit status."""

    arguments = [
        str(ASSETS / "swap-dependency-before.json"),
        str(ASSETS / "swap-dependency-after.json"),
    ]
    assert main(arguments) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["totals"] == {"before": 0, "after": 2, "delta": 2}
    assert output["checks"]["reconciles"] is True

    assert main([*arguments, "--fail-on-new"]) == 1
    capsys.readouterr()


def test_cli_emits_markdown(capsys: pytest.CaptureFixture[str]) -> None:
    """The CLI can render the same ledger for a human on-call reader."""

    exit_code = main(
        [
            str(ASSETS / "swap-advisory-before.json"),
            str(ASSETS / "swap-advisory-after.json"),
            "--format",
            "markdown",
        ]
    )
    rendered = capsys.readouterr().out

    assert exit_code == 0
    assert "# Audit risk reconciliation" in rendered
    assert "reconciled: **yes**" in rendered
    assert "new_advisory" in rendered


def test_cli_rejects_bad_input(capsys: pytest.CaptureFixture[str]) -> None:
    """Invalid inputs fail closed with a non-zero status."""

    exit_code = main([str(ASSETS / "does-not-exist.json"), str(ASSETS / "rename-after.json")])

    assert exit_code == 2
    assert "error" in capsys.readouterr().err


def test_snapshot_rejects_missing_dependencies() -> None:
    """A snapshot without a dependency list is not silently treated as empty."""

    with pytest.raises(SnapshotError):
        Snapshot.from_dict({"id": "broken"})
