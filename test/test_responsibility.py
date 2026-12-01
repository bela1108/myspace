"""
Tests for the local responsibility-aware lock audit layer.

The fixture set under test/assets/responsibility/ models two teams owning
different lock files, including one package (shared-runtime) that appears in
both responsibility domains and must produce an actionable conclusion for
each team.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from packaging.specifiers import SpecifierSet
from packaging.version import Version

from pip_audit._format.json import JsonFormat
from pip_audit._responsibility import (
    CATEGORY_COORDINATED,
    CATEGORY_DIRECT_FIX,
    CATEGORY_LABELS,
    CATEGORY_MISSING_REGISTRATION,
    AdvisoryRule,
    ResponsibilityMapError,
    audit_responsibilities,
    load_advisory_catalog,
    load_legacy_audit_report,
    load_responsibility_map,
    render_markdown,
    report_to_json,
)
from pip_audit._service.interface import ResolvedDependency, VulnerabilityResult
from pip_audit.responsibility import main as cli_main

ASSETS = Path(__file__).parent / "assets" / "responsibility"
MAP_PATH = ASSETS / "responsibility.toml"
CATALOG_PATH = ASSETS / "advisories.json"
LEGACY_REPORT_PATH = ASSETS / "legacy-pip-audit.json"


@pytest.fixture(scope="module")
def map_data():
    return load_responsibility_map(MAP_PATH)


@pytest.fixture(scope="module")
def report(map_data):
    rules = load_advisory_catalog(CATALOG_PATH)
    return audit_responsibilities(map_data, catalog_rules=rules)


def _find(report, package: str, category: str | None = None):
    matches = [
        finding
        for finding in report.findings
        if finding["package"] == package and (category is None or finding["category"] == category)
    ]
    assert matches, f"no finding for {package!r} category={category!r}"
    return matches[0]


def test_fixture_map_declares_two_domains_and_sources(map_data):
    assert set(map_data.teams) == {"manifest-team", "packaging-team"}
    assert map_data.teams["manifest-team"].role == "top_manifest"
    assert map_data.teams["packaging-team"].role == "target_lock"
    kinds = {(source.path, source.kind, source.team_id) for source in map_data.sources}
    assert ("top-manifest/pyproject.toml", "pyproject_manifest", "manifest-team") in kinds
    assert ("target-locks/pylock.app.toml", "pylock", "packaging-team") in kinds
    assert ("target-locks/pylock.worker.toml", "pylock", "packaging-team") in kinds
    app_source = next(s for s in map_data.sources if s.path.endswith("pylock.app.toml"))
    assert app_source.target == "app-runtime"
    assert "ghost-build-pkg" not in app_source.registration
    assert "shared-runtime" in app_source.registration


def test_summary_counts_match_the_scenario(report):
    summary = report.summary
    assert summary["findings_total"] == 5
    assert summary["actions_total"] == 6
    assert summary["by_category"] == {
        CATEGORY_COORDINATED: 1,
        CATEGORY_DIRECT_FIX: 3,
        CATEGORY_MISSING_REGISTRATION: 1,
    }
    assert summary["actions_by_team"] == {"manifest-team": 2, "packaging-team": 4}
    assert summary["coordination_groups"] == 1
    assert summary["cross_domain_packages"] == 2
    assert summary["evidence_hits"] == 5
    assert report.checks["reconciles"] is True
    assert all(report.checks.values())


def test_json_is_serializable_with_chinese_category_labels(report):
    payload = json.loads(report_to_json(report))
    assert payload["categories"][CATEGORY_COORDINATED] == "需要联动"
    assert payload["categories"][CATEGORY_DIRECT_FIX] == "可直接修正"
    assert payload["categories"][CATEGORY_MISSING_REGISTRATION] == "缺失构建登记"
    assert len(payload["findings"]) == 5


def test_shared_package_in_both_domains_gives_two_actionable_conclusions(report):
    finding = _find(report, "shared-runtime", CATEGORY_COORDINATED)
    assert finding["coordination_id"].startswith("COORD-shared-runtime-")
    assert finding["advisory"]["id"] == "GHSA-SHARED-RUNTIME-085"
    assert "CVE-2026-15085" in finding["advisory"]["aliases"]

    actions_by_domain = {action["domain"]: action for action in finding["actions"]}
    assert set(actions_by_domain) == {"top_manifest", "target_lock"}

    manifest_action = actions_by_domain["top_manifest"]
    packaging_action = actions_by_domain["target_lock"]
    assert manifest_action["team_id"] == "manifest-team"
    assert packaging_action["team_id"] == "packaging-team"
    assert manifest_action["file"] == "top-manifest/pyproject.toml"
    assert packaging_action["file"] == "target-locks/pylock.app.toml"
    assert manifest_action["recommended"] == "shared-runtime>=1.4.2,<2.0"
    assert packaging_action["recommended"] == "shared-runtime==1.4.2"

    # Every action points at a real local file and carries a concrete instruction.
    for action in finding["actions"]:
        assert (ASSETS / action["file"]).is_file()
        assert action["instruction"].strip()
        assert action["id"]
        assert action["coordination_id"] == finding["coordination_id"]

    # The two domain actions are linked to each other.
    assert manifest_action["linked_action_ids"] == [packaging_action["id"]]
    assert packaging_action["linked_action_ids"] == [manifest_action["id"]]


def test_manifest_only_package_is_direct_fix_for_manifest_team(report):
    finding = _find(report, "manifest-direct", CATEGORY_DIRECT_FIX)
    assert len(finding["actions"]) == 1
    action = finding["actions"][0]
    assert action["team_id"] == "manifest-team"
    assert action["domain"] == "top_manifest"
    assert action["file"] == "top-manifest/pyproject.toml"
    assert action["current"] == "manifest-direct==2.0.0"
    assert action["recommended"] == "manifest-direct==2.1.0"
    assert action["coordination_id"] is None


def test_lock_only_packages_are_direct_fixes_for_packaging_team(report):
    transitive = _find(report, "lock-transitive", CATEGORY_DIRECT_FIX)
    action = transitive["actions"][0]
    assert action["team_id"] == "packaging-team"
    assert action["file"] == "target-locks/pylock.app.toml"
    assert action["recommended"] == "lock-transitive==0.9.1"

    worker = _find(report, "worker-job", CATEGORY_DIRECT_FIX)
    worker_action = worker["actions"][0]
    assert worker_action["file"] == "target-locks/pylock.worker.toml"
    assert worker_action["recommended"] == "worker-job==1.2.1"


def test_unregistered_lock_package_is_missing_build_registration(report):
    finding = _find(report, "ghost-build-pkg", CATEGORY_MISSING_REGISTRATION)
    assert finding["advisory"]["id"] == "GHSA-GHOST-BUILD-085"
    action = finding["actions"][0]
    assert action["team_id"] == "packaging-team"
    assert action["kind"] == "register_package"
    assert action["file"] == "target-locks/pylock.app.toml"
    assert "registration" in action["instruction"]
    assert (ASSETS / action["file"]).is_file()


def test_crosswalk_records_both_domains_for_shared_packages(report):
    rows = {row["package"]: row for row in report.crosswalk}
    assert set(rows) == {"shared-runtime", "shared-util"}
    headline = rows["shared-runtime"]
    assert headline["manifest_covers_lock"] is True
    assert headline["related_finding_ids"]
    assert headline["manifest"][0]["file"] == "top-manifest/pyproject.toml"
    assert headline["lock"][0]["file"] == "target-locks/pylock.app.toml"
    assert headline["lock"][0]["registered"] is True

    clean = rows["shared-util"]
    assert clean["manifest_covers_lock"] is True
    assert clean["related_finding_ids"] == []
    assert "一致" in clean["lock"][0]["conclusion"]


def test_markdown_report_groups_categories_and_teams(report):
    markdown = render_markdown(report)
    assert "本地锁定清单责任审核报告" in markdown
    assert CATEGORY_LABELS[CATEGORY_COORDINATED] in markdown
    assert CATEGORY_LABELS[CATEGORY_DIRECT_FIX] in markdown
    assert CATEGORY_LABELS[CATEGORY_MISSING_REGISTRATION] in markdown
    assert "顶层清单团队" in markdown
    assert "打包目标团队" in markdown
    assert "COORD-shared-runtime" in markdown
    assert "shared-runtime>=1.4.2,<2.0" in markdown
    assert "ghost-build-pkg" in markdown


def test_report_is_deterministic(map_data):
    rules = load_advisory_catalog(CATALOG_PATH)
    first = audit_responsibilities(map_data, catalog_rules=rules).to_dict()
    second = audit_responsibilities(map_data, catalog_rules=rules).to_dict()
    assert json.dumps(first, ensure_ascii=False, sort_keys=True) == json.dumps(
        second, ensure_ascii=False, sort_keys=True
    )


def test_legacy_pip_audit_json_is_accepted_as_evidence(map_data):
    hits = load_legacy_audit_report(LEGACY_REPORT_PATH)
    assert len(hits) == 1
    hit = hits[0]
    assert hit.package == "shared-runtime"
    assert hit.version == Version("1.4.0")
    assert hit.advisory_id == "PYSEC-2026-0850"
    assert hit.fixed_versions == ("1.4.2",)
    assert "CVE-2026-15085" in hit.aliases

    report = audit_responsibilities(map_data, legacy_hits=hits)
    assert report.summary["findings_total"] == 2
    assert report.summary["by_category"][CATEGORY_COORDINATED] == 1
    assert report.summary["by_category"][CATEGORY_MISSING_REGISTRATION] == 1
    coordinated = _find(report, "shared-runtime", CATEGORY_COORDINATED)
    assert coordinated["advisory"]["id"] == "PYSEC-2026-0850"
    assert {action["domain"] for action in coordinated["actions"]} == {
        "top_manifest",
        "target_lock",
    }


def test_real_pip_audit_json_format_feeds_the_router(tmp_path, map_data):
    dependency = ResolvedDependency(name="shared-runtime", version=Version("1.4.0"))
    vulnerability = VulnerabilityResult(
        id="PYSEC-COMPAT-001",
        description="compatibility probe",
        aliases={"CVE-COMPAT-001"},
        fix_versions=[Version("1.4.2")],
    )
    legacy_text = JsonFormat(output_desc=True, output_aliases=True).format(
        {dependency: [vulnerability]}, []
    )
    report_file = tmp_path / "pip-audit.json"
    report_file.write_text(legacy_text, encoding="utf-8")

    hits = load_legacy_audit_report(report_file)
    assert hits[0].advisory_id == "PYSEC-COMPAT-001"
    assert hits[0].aliases == ("CVE-COMPAT-001",)

    report = audit_responsibilities(map_data, legacy_hits=hits)
    coordinated = _find(report, "shared-runtime", CATEGORY_COORDINATED)
    assert coordinated["advisory"]["id"] == "PYSEC-COMPAT-001"


def test_derived_registration_closure_from_lock_graph(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "closure-demo"\ndependencies = ["root-pkg>=1.0"]\n',
        encoding="utf-8",
    )
    (tmp_path / "pylock.toml").write_text(
        """lock-version = "1.0"

[[packages]]
name = "root-pkg"
version = "1.0.0"
dependencies = [{ name = "child-pkg" }]

[[packages]]
name = "child-pkg"
version = "0.1.0"

[[packages]]
name = "stray-pkg"
version = "2.0.0"
""",
        encoding="utf-8",
    )
    (tmp_path / "responsibility.toml").write_text(
        """project = "closure-demo"

[[teams]]
id = "manifest-team"
name = "顶层清单团队"
role = "top_manifest"

[[teams]]
id = "packaging-team"
name = "打包目标团队"
role = "target_lock"

[[sources]]
path = "pyproject.toml"
team = "manifest-team"
kind = "pyproject_manifest"

[[sources]]
path = "pylock.toml"
team = "packaging-team"
kind = "pylock"
target = "demo-target"
""",
        encoding="utf-8",
    )
    rmap = load_responsibility_map(tmp_path / "responsibility.toml")
    report = audit_responsibilities(rmap)
    assert report.summary["findings_total"] == 1
    finding = report.findings[0]
    assert finding["category"] == CATEGORY_MISSING_REGISTRATION
    assert finding["package"] == "stray-pkg"
    assert "闭包" in finding["rationale"]
    assert (tmp_path / finding["actions"][0]["file"]).is_file()


def test_constraint_pin_mismatch_creates_structural_coordination(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "mismatch-demo"\ndependencies = ["cross-pkg>=2.0,<3"]\n',
        encoding="utf-8",
    )
    (tmp_path / "pylock.toml").write_text(
        """lock-version = "1.0"

[[packages]]
name = "cross-pkg"
version = "1.9.0"
""",
        encoding="utf-8",
    )
    (tmp_path / "responsibility.toml").write_text(
        """project = "mismatch-demo"

[[teams]]
id = "manifest-team"
name = "顶层清单团队"
role = "top_manifest"

[[teams]]
id = "packaging-team"
name = "打包目标团队"
role = "target_lock"

[[sources]]
path = "pyproject.toml"
team = "manifest-team"
kind = "pyproject_manifest"

[[sources]]
path = "pylock.toml"
team = "packaging-team"
kind = "pylock"
target = "mismatch-target"
registration = ["cross-pkg"]
""",
        encoding="utf-8",
    )
    rmap = load_responsibility_map(tmp_path / "responsibility.toml")
    report = audit_responsibilities(rmap)
    assert report.summary["by_category"][CATEGORY_COORDINATED] == 1
    finding = report.findings[0]
    assert finding["coordination_id"].endswith("-align-mismatch-target")
    actions = {action["domain"]: action for action in finding["actions"]}
    assert set(actions) == {"top_manifest", "target_lock"}
    assert actions["top_manifest"]["recommended"] == "cross-pkg>=1.9.0,<3"
    assert actions["target_lock"]["kind"] == "align_lock"
    row = report.crosswalk[0]
    assert row["package"] == "cross-pkg"
    assert row["manifest_covers_lock"] is False


def test_requirements_manifest_source_is_direct_fix(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "# top-level pinned list\nreq-pkg==1.0.0\n", encoding="utf-8"
    )
    (tmp_path / "responsibility.toml").write_text(
        """project = "requirements-demo"

[[teams]]
id = "manifest-team"
name = "顶层清单团队"
role = "top_manifest"

[[sources]]
path = "requirements.txt"
team = "manifest-team"
kind = "requirements"
""",
        encoding="utf-8",
    )
    rmap = load_responsibility_map(tmp_path / "responsibility.toml")
    rule = AdvisoryRule(
        advisory_id="GHSA-REQ-001",
        package="req-pkg",
        aliases=(),
        specifiers=SpecifierSet("<1.1"),
        fixed_version=Version("1.1"),
        summary=None,
    )
    report = audit_responsibilities(rmap, catalog_rules=[rule])
    finding = _find(report, "req-pkg", CATEGORY_DIRECT_FIX)
    assert finding["actions"][0]["file"] == "requirements.txt"
    assert finding["actions"][0]["recommended"] == "req-pkg==1.1"


def test_map_errors_are_clear(tmp_path):
    with pytest.raises(ResponsibilityMapError):
        load_responsibility_map(tmp_path / "missing.toml")

    bad_team = tmp_path / "bad-team.toml"
    bad_team.write_text(
        """
[[teams]]
id = "only-manifest"
name = "清单"
role = "top_manifest"

[[sources]]
path = "pyproject.toml"
team = "ghost-team"
kind = "pyproject_manifest"
""",
        encoding="utf-8",
    )
    with pytest.raises(ResponsibilityMapError, match="unknown team"):
        load_responsibility_map(bad_team)

    invalid_toml = tmp_path / "invalid.toml"
    invalid_toml.write_text("teams = [\n", encoding="utf-8")
    with pytest.raises(ResponsibilityMapError):
        load_responsibility_map(invalid_toml)


def test_cli_json_end_to_end(capsys):
    rc = cli_main(["--map", str(MAP_PATH), "--format", "json", "--fail-on", "none"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["findings_total"] == 5
    assert payload["checks"]["reconciles"] is True


def test_cli_default_is_gate_with_exit_code(capsys):
    rc = cli_main(["--map", str(MAP_PATH), "--format", "json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["findings_total"] == 5


def test_cli_markdown_writes_output_file(tmp_path, capsys):
    output = tmp_path / "report.md"
    rc = cli_main(
        [
            "--map",
            str(MAP_PATH),
            "--format",
            "markdown",
            "--output",
            str(output),
            "--fail-on",
            "none",
        ]
    )
    assert rc == 0
    assert capsys.readouterr().out == ""
    text = output.read_text(encoding="utf-8")
    assert "需要联动" in text
    assert "可直接修正" in text
    assert "缺失构建登记" in text
    assert "shared-runtime" in text


def test_cli_legacy_report_mode(capsys):
    rc = cli_main(
        [
            "--map",
            str(MAP_PATH),
            "--advisories",
            "none",
            "--audit-report",
            str(LEGACY_REPORT_PATH),
            "--format",
            "json",
            "--fail-on",
            "none",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["findings_total"] == 2
    assert payload["summary"]["by_category"]["coordinated"] == 1


def test_cli_missing_map_returns_error_code(capsys, tmp_path):
    rc = cli_main(["--map", str(tmp_path / "does-not-exist.toml")])
    assert rc == 2
    captured = capsys.readouterr()
    assert "error" in captured.err
