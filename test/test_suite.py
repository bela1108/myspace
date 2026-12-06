"""
Tests for suite-matrix adjudication over mutually exclusive Python extras.

These tests are fully offline: they use the checked-in scenario under
examples/suite-matrix and small tmp-path scenarios with a JSON advisory feed.
They pin the governance invariants from the task:

* each extra combination is adjudicated separately with a reviewable boundary;
* one physical package with different uses under different extras is handled
  per combination;
* unrecognized build environments are presented (and block by default);
* the same vulnerability record in both environments yields findings in both;
* a waiver covers only the combination it names;
* vulnerability descriptions are merged across suites but release
  eligibility is never merged.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from packaging.version import Version

from pip_audit._service.interface import ResolvedDependency, VulnerabilityResult
from pip_audit._suite import (
    AdvisoryLoadError,
    MatrixLoadError,
    OfflineAdvisoryService,
    SuiteMatrixAdjudicator,
    WaiverError,
    build_signoff,
    load_matrix,
    load_waiver,
    merge_suite_findings,
    recognize_build_environment,
    render_json,
    render_markdown,
    render_signoff_json,
    validate_waiver_against_matrix,
)
from pip_audit._suite.adjudicator import merge_descriptions
from pip_audit._suite.model import (
    FindingDisposition,
    GateStatus,
    SuiteDecision,
)
from pip_audit._suite_cli import main as suite_cli_main

FIXTURE_DIR = Path(__file__).parent.parent / "examples" / "suite-matrix"
FIXTURE_MATRIX = FIXTURE_DIR / "suite-matrix.toml"
FIXTURE_ADVISORIES = FIXTURE_DIR / "advisories.json"
FIXTURE_WAIVER = FIXTURE_DIR / "waiver-accel.toml"
FIXTURE_NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)


@pytest.fixture
def report():
    matrix = load_matrix(FIXTURE_MATRIX)
    waiver = load_waiver(FIXTURE_WAIVER)
    validate_waiver_against_matrix(waiver, matrix)
    service = OfflineAdvisoryService.from_file(FIXTURE_ADVISORIES)
    return SuiteMatrixAdjudicator(service, now=FIXTURE_NOW).adjudicate(matrix, waiver)


PYPROJECT_TOML = """[project]
name = "demo-software"
version = "0.1.0"
requires-python = ">=3.10"
dependencies = []

[project.optional-dependencies]
gpu = ["shared-pkg==2.0.0", "gpu-only==1.0.0"]
cpu = ["shared-pkg==2.0.0", "cpu-only==1.0.0"]
"""

MATRIX_TOML = """schema = "pip-audit-suite-matrix/v1"
name = "demo-software"
project_dir = "."

[[exclusive_groups]]
name = "runtime"
extras = ["gpu", "cpu"]

[[suites]]
id = "demo:gpu"
label = "GPU combination"
extras = ["gpu"]
environment = "environments/gpu.toml"

[[suites]]
id = "demo:cpu"
label = "CPU combination"
extras = ["cpu"]
environment = "environments/cpu.toml"
"""

SHARED_ADVISORY = {
    "schema": "pip-audit-offline-advisories/v1",
    "advisories": [
        {
            "id": "VULN-SHARED-1",
            "aliases": ["CVE-TEST-0001"],
            "description": "Shared package vulnerability description.",
            "fix_versions": ["3.0.0"],
            "affected": [
                {"name": "shared-pkg", "ranges": [{"introduced": "1.0.0", "fixed": "3.0.0"}]}
            ],
        }
    ],
}


def env_manifest_toml(suite_id: str, role: str, extra: str, *, recognized: bool = True) -> str:
    if recognized:
        builder, implementation, python_version, platform = (
            "ci",
            "CPython",
            "3.12.13",
            "linux-x86_64",
        )
    else:
        builder, implementation, python_version, platform = (
            "atlas-build-cluster",
            "atlas-py",
            "unknown",
            "atlas-node-7",
        )
    return f"""schema = "pip-audit-suite-environment/v1"
suite = "{suite_id}"

[build_environment]
builder = "{builder}"
implementation = "{implementation}"
python_version = "{python_version}"
platform = "{platform}"
resolver = "test manifest"

[[packages]]
name = "shared-pkg"
version = "2.0.0"
role = "{role}"
extra = "{extra}"
purpose = "Independent use under the {extra} extra."

[[packages]]
name = "other-pkg"
version = "1.0.0"
"""


def write_scenario(
    tmp_path: Path,
    *,
    cpu_recognized: bool = True,
    gpu_recognized: bool = True,
    advisory: dict | None = None,
) -> Path:
    root = tmp_path / "scenario"
    (root / "environments").mkdir(parents=True)
    (root / "pyproject.toml").write_text(PYPROJECT_TOML, encoding="utf-8")
    (root / "suite-matrix.toml").write_text(MATRIX_TOML, encoding="utf-8")
    (root / "environments" / "gpu.toml").write_text(
        env_manifest_toml("demo:gpu", "gpu-purpose", "gpu", recognized=gpu_recognized),
        encoding="utf-8",
    )
    (root / "environments" / "cpu.toml").write_text(
        env_manifest_toml("demo:cpu", "cpu-purpose", "cpu", recognized=cpu_recognized),
        encoding="utf-8",
    )
    (root / "advisories.json").write_text(
        json.dumps(SHARED_ADVISORY if advisory is None else advisory), encoding="utf-8"
    )
    return root


def adjudicate_root(
    root: Path,
    waiver_name: str | None = "waiver.toml",
    *,
    allow_unrecognized: bool = False,
    now: datetime = FIXTURE_NOW,
):
    matrix = load_matrix(root / "suite-matrix.toml")
    service = OfflineAdvisoryService.from_file(root / "advisories.json")
    waiver = load_waiver(root / waiver_name) if waiver_name is not None else None
    if waiver is not None:
        validate_waiver_against_matrix(waiver, matrix)
    return SuiteMatrixAdjudicator(
        service, allow_unrecognized_environment=allow_unrecognized, now=now
    ).adjudicate(matrix, waiver)


def write_waiver(root: Path, text: str, name: str = "waiver.toml") -> Path:
    path = root / name
    path.write_text(text, encoding="utf-8")
    return path


class TestCheckedInScenario:
    """The canonical two-extras scenario shipped under examples/suite-matrix."""

    def test_fixture_files_exist(self):
        for path in (
            FIXTURE_MATRIX,
            FIXTURE_ADVISORIES,
            FIXTURE_WAIVER,
            FIXTURE_DIR / "pyproject.toml",
            FIXTURE_DIR / "environments" / "accel.toml",
            FIXTURE_DIR / "environments" / "lite.toml",
        ):
            assert path.is_file(), path

    def test_matrix_preserves_two_mutually_exclusive_suites(self):
        matrix = load_matrix(FIXTURE_MATRIX)
        assert matrix.name == "atlas-mesh"
        assert [group.name for group in matrix.exclusive_groups] == ["runtime"]
        group = matrix.exclusive_groups[0]
        assert set(group.extras) == {"accel", "lite"}
        assert [suite.suite_id for suite in matrix.suites] == [
            "atlas-mesh:accel",
            "atlas-mesh:lite",
        ]
        accel, lite = matrix.suites
        assert accel.extras == ("accel",)
        assert lite.extras == ("lite",)
        # The directory stage reads the exact extra requirements.
        assert "edge-mesh==1.8.0" in matrix.project_extra_requirements["accel"]
        assert "edge-mesh==1.8.0" in matrix.project_extra_requirements["lite"]
        # One physical package, two independent uses.
        assert accel.use_for("edge-mesh").role == "gpu-dataplane"
        assert lite.use_for("edge-mesh").role == "cpu-control-plane"
        assert accel.use_for("edge-mesh").extra == "accel"
        assert lite.use_for("edge-mesh").extra == "lite"
        assert accel.package_names() >= {"edge-mesh", "gpu-bridge", "click"}
        assert lite.package_names() >= {"edge-mesh", "cpu-router", "click"}

    def test_build_environment_recognition_is_presented(self):
        matrix = load_matrix(FIXTURE_MATRIX)
        accel, lite = matrix.suites
        assert accel.build_environment.recognized is True
        assert accel.build_environment.implementation == "cpython"
        assert accel.build_environment.python_version == "3.12.13"
        assert lite.build_environment.recognized is False
        reasons = " ".join(lite.build_environment.recognition_reasons)
        assert "atlas-py" in reasons
        assert "unknown" in reasons
        assert "atlas-node-7" in reasons

    def test_same_vulnerability_record_matches_both_environments(self):
        service = OfflineAdvisoryService.from_file(FIXTURE_ADVISORIES)
        spec = ResolvedDependency(name="edge-mesh", version=Version("1.8.0"))
        _, vulns = service.query(spec)
        assert len(vulns) == 1
        record = vulns[0]
        assert record.id == "ADV-ATLAS-2026-007"
        assert record.aliases == {"CVE-2026-51824"}
        assert record.fix_versions == [Version("1.9.0")]

        _, fixed = service.query(ResolvedDependency(name="edge-mesh", version=Version("1.9.0")))
        assert fixed == []
        _, unrelated = service.query(
            ResolvedDependency(name="cpu-router", version=Version("2.1.0"))
        )
        assert unrelated == []

    def test_gate_approves_only_waiver_named_combination(self, report):
        assert report.gate.status is GateStatus.FAIL
        assert report.gate.approved_suite_ids == ("atlas-mesh:accel",)
        assert report.gate.blocked_suite_ids == ("atlas-mesh:lite",)
        by_id = {result.suite.suite_id: result for result in report.suites}
        accel = by_id["atlas-mesh:accel"]
        lite = by_id["atlas-mesh:lite"]
        assert accel.decision is SuiteDecision.PASS
        assert accel.release_eligible is True
        assert lite.decision is SuiteDecision.FAIL
        assert lite.release_eligible is False

    def test_findings_are_scoped_per_combination(self, report):
        by_id = {result.suite.suite_id: result for result in report.suites}
        accel_finding = by_id["atlas-mesh:accel"].findings[0]
        lite_finding = by_id["atlas-mesh:lite"].findings[0]
        assert accel_finding.dependency == lite_finding.dependency
        assert accel_finding.vulnerability.id == lite_finding.vulnerability.id
        assert accel_finding.use.role == "gpu-dataplane"
        assert lite_finding.use.role == "cpu-control-plane"
        assert accel_finding.disposition is FindingDisposition.WAIVED
        assert accel_finding.waiver_id == "WAIVER-ATLAS-2026-007"
        assert lite_finding.disposition is FindingDisposition.OPEN
        assert lite_finding.waiver_id is None

    def test_boundary_links_all_three_stages(self, report):
        for result in report.suites:
            boundary = result.boundary
            assert boundary.directory_dependency.stage == "directory_dependency"
            assert boundary.directory_dependency.reference.endswith("pyproject.toml")
            assert boundary.environment_resolution.stage == "environment_resolution"
            assert boundary.environment_resolution.reference.endswith(".toml")
            assert boundary.approval.stage == "approval"
        accel = next(r for r in report.suites if r.suite.suite_id == "atlas-mesh:accel")
        lite = next(r for r in report.suites if r.suite.suite_id == "atlas-mesh:lite")
        assert accel.boundary.approval.detail["waiver_id"] == "WAIVER-ATLAS-2026-007"
        assert len(accel.boundary.approval.detail["scopes_targeting_suite"]) == 1
        assert lite.boundary.approval.detail["scopes_targeting_suite"] == []

    def test_merged_summary_merges_description_but_not_eligibility(self, report):
        assert len(report.vulnerabilities) == 1
        merged = report.vulnerabilities[0]
        assert merged.id == "ADV-ATLAS-2026-007"
        assert set(merged.aliases) == {"CVE-2026-51824"}
        assert "越界读" in merged.description
        assert merged.eligibility == {
            "atlas-mesh:accel": "waived:WAIVER-ATLAS-2026-007",
            "atlas-mesh:lite": "open",
        }
        roles = {occurrence.suite_id: occurrence.role for occurrence in merged.occurrences}
        assert roles == {
            "atlas-mesh:accel": "gpu-dataplane",
            "atlas-mesh:lite": "cpu-control-plane",
        }

    def test_signoff_record_is_per_combination(self, report):
        signoff = build_signoff(report)
        assert signoff["schema"] == "pip-audit-suite-signoff/v1"
        combinations = {item["suite_id"]: item for item in signoff["combinations"]}
        assert combinations["atlas-mesh:accel"]["release_eligible"] is True
        assert combinations["atlas-mesh:accel"]["waived_vulnerability_ids"] == [
            "ADV-ATLAS-2026-007"
        ]
        assert combinations["atlas-mesh:lite"]["release_eligible"] is False
        assert combinations["atlas-mesh:lite"]["open_vulnerability_ids"] == ["ADV-ATLAS-2026-007"]

    def test_rendered_json_and_markdown(self, report):
        json_text = render_json(report)
        markdown = render_markdown(report)
        data = json.loads(json_text)
        assert data["schema"] == "pip-audit-suite-report/v1"
        assert data["gate"]["approved_suite_ids"] == ["atlas-mesh:accel"]
        for needle in (
            "atlas-mesh:accel",
            "atlas-mesh:lite",
            "gpu-dataplane",
            "cpu-control-plane",
            "ADV-ATLAS-2026-007",
            "WAIVER-ATLAS-2026-007",
            "atlas-py",
            "unrecognized",
            "越界读",
        ):
            assert needle in json_text
            assert needle in markdown
        assert "Merged Vulnerability Summary" in markdown
        assert "none targets this combination" in markdown
        assert json.loads(render_signoff_json(report))["gate"]["status"] == "fail"

    def test_cli_writes_report_and_signoff_and_exits_one(self, tmp_path, capsys):
        report_path = tmp_path / "report.json"
        signoff_path = tmp_path / "signoff.json"
        exit_code = suite_cli_main(
            [
                "--matrix",
                str(FIXTURE_MATRIX),
                "--advisories",
                str(FIXTURE_ADVISORIES),
                "--waiver",
                str(FIXTURE_WAIVER),
                "--format",
                "json",
                "--output",
                str(report_path),
                "--approval-output",
                str(signoff_path),
            ]
        )
        assert exit_code == 1
        report_data = json.loads(report_path.read_text(encoding="utf-8"))
        assert report_data["gate"]["approved_suite_ids"] == ["atlas-mesh:accel"]
        signoff_data = json.loads(signoff_path.read_text(encoding="utf-8"))
        assert signoff_data["gate"]["blocked_suite_ids"] == ["atlas-mesh:lite"]
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "FAIL" in captured.err

    def test_cli_markdown_to_stdout(self, capsys):
        exit_code = suite_cli_main(
            [
                "--matrix",
                str(FIXTURE_MATRIX),
                "--advisories",
                str(FIXTURE_ADVISORIES),
                "--waiver",
                str(FIXTURE_WAIVER),
                "--format",
                "markdown",
            ]
        )
        assert exit_code == 1
        output = capsys.readouterr().out
        assert "# Suite Matrix Adjudication Report" in output
        assert "atlas-mesh:accel" in output
        assert "atlas-mesh:lite" in output


GPU_COMBO_WAIVER = """schema = "pip-audit-waiver/v1"
waiver_id = "W-COMBO-GPU"
title = "GPU combination only"
signer = "Risk Board"
signed_at = "2026-12-01T00:00:00+08:00"
[[scopes]]
combination = ["gpu"]
vuln_ids = ["VULN-SHARED-1", "CVE-TEST-0001"]
reason = "Only the gpu combination is accepted."
expires_at = "2027-01-01T00:00:00+08:00"
"""

BOTH_COMBOS_WAIVER = """schema = "pip-audit-waiver/v1"
waiver_id = "W-BOTH"
signer = "Risk Board"
[[scopes]]
suite_id = "demo:gpu"
vuln_ids = ["VULN-SHARED-1"]
[[scopes]]
suite_id = "demo:cpu"
vuln_ids = ["CVE-TEST-0001"]
"""

EXPIRED_GPU_WAIVER = """schema = "pip-audit-waiver/v1"
waiver_id = "W-EXPIRED"
[[scopes]]
suite_id = "demo:gpu"
vuln_ids = ["VULN-SHARED-1"]
expires_at = "2020-01-01T00:00:00+00:00"
"""


class TestCombinationScoping:
    def test_combination_scoped_waiver_covers_only_named_extra(self, tmp_path):
        root = write_scenario(tmp_path)
        write_waiver(root, GPU_COMBO_WAIVER)
        report = adjudicate_root(root)

        assert report.gate.approved_suite_ids == ("demo:gpu",)
        assert report.gate.blocked_suite_ids == ("demo:cpu",)
        by_id = {result.suite.suite_id: result for result in report.suites}

        gpu_finding = by_id["demo:gpu"].findings[0]
        cpu_finding = by_id["demo:cpu"].findings[0]
        assert gpu_finding.disposition is FindingDisposition.WAIVED
        assert gpu_finding.waiver_id == "W-COMBO-GPU"
        assert gpu_finding.use.role == "gpu-purpose"
        assert cpu_finding.disposition is FindingDisposition.OPEN
        assert cpu_finding.waiver_id is None
        assert cpu_finding.use.role == "cpu-purpose"

        merged = report.vulnerabilities[0]
        assert merged.eligibility["demo:gpu"] == "waived:W-COMBO-GPU"
        assert merged.eligibility["demo:cpu"] == "open"

    def test_no_waiver_leaves_both_combinations_open(self, tmp_path):
        root = write_scenario(tmp_path)
        report = adjudicate_root(root, waiver_name=None)
        assert report.gate.status is GateStatus.FAIL
        assert set(report.gate.blocked_suite_ids) == {"demo:gpu", "demo:cpu"}
        for result in report.suites:
            assert len(result.findings) == 1
            assert result.findings[0].disposition is FindingDisposition.OPEN

    def test_waiver_covering_both_combinations_passes_gate_and_cli_zero(self, tmp_path, capsys):
        root = write_scenario(tmp_path)
        write_waiver(root, BOTH_COMBOS_WAIVER)
        report = adjudicate_root(root)
        assert report.gate.status is GateStatus.PASS
        assert report.gate.approved_suite_ids == ("demo:gpu", "demo:cpu")
        assert all(result.release_eligible for result in report.suites)

        exit_code = suite_cli_main(
            [
                "--matrix",
                str(root / "suite-matrix.toml"),
                "--advisories",
                str(root / "advisories.json"),
                "--waiver",
                str(root / "waiver.toml"),
                "--format",
                "json",
            ]
        )
        assert exit_code == 0
        assert "PASS" in capsys.readouterr().err

    def test_expired_waiver_does_not_cover(self, tmp_path):
        root = write_scenario(tmp_path)
        write_waiver(root, EXPIRED_GPU_WAIVER)
        report = adjudicate_root(root, now=FIXTURE_NOW)
        gpu = next(result for result in report.suites if result.suite.suite_id == "demo:gpu")
        assert gpu.findings[0].disposition is FindingDisposition.OPEN
        assert not gpu.release_eligible
        assert report.gate.approved_suite_ids == ()

    def test_unknown_suite_scope_is_rejected(self, tmp_path):
        root = write_scenario(tmp_path)
        write_waiver(
            root,
            """schema = "pip-audit-waiver/v1"
waiver_id = "W-BAD"
[[scopes]]
suite_id = "demo:nowhere"
vuln_ids = ["VULN-SHARED-1"]
""",
        )
        matrix = load_matrix(root / "suite-matrix.toml")
        waiver = load_waiver(root / "waiver.toml")
        with pytest.raises(WaiverError, match="unknown suite_id"):
            validate_waiver_against_matrix(waiver, matrix)

        exit_code = suite_cli_main(
            [
                "--matrix",
                str(root / "suite-matrix.toml"),
                "--advisories",
                str(root / "advisories.json"),
                "--waiver",
                str(root / "waiver.toml"),
            ]
        )
        assert exit_code == 2

    def test_unknown_combination_scope_is_rejected(self, tmp_path):
        root = write_scenario(tmp_path)
        write_waiver(
            root,
            """schema = "pip-audit-waiver/v1"
waiver_id = "W-BAD-COMBO"
[[scopes]]
combination = ["gpu", "cpu"]
vuln_ids = ["VULN-SHARED-1"]
""",
        )
        waiver = load_waiver(root / "waiver.toml")
        matrix = load_matrix(root / "suite-matrix.toml")
        with pytest.raises(WaiverError, match="unknown combination"):
            validate_waiver_against_matrix(waiver, matrix)

    def test_missing_waiver_id_is_rejected(self, tmp_path):
        root = write_scenario(tmp_path)
        write_waiver(
            root,
            'schema = "pip-audit-waiver/v1"\nscopes = []\n',
        )
        with pytest.raises(WaiverError, match="waiver_id"):
            load_waiver(root / "waiver.toml")


class TestBuildEnvironmentPresentation:
    def test_unrecognized_env_blocks_by_default(self, tmp_path):
        root = write_scenario(tmp_path, cpu_recognized=False)
        # Empty advisory service means the only blocker is the environment.
        matrix = load_matrix(root / "suite-matrix.toml")
        service = OfflineAdvisoryService(records=())
        report = SuiteMatrixAdjudicator(service, now=FIXTURE_NOW).adjudicate(matrix, None)
        by_id = {result.suite.suite_id: result for result in report.suites}
        assert by_id["demo:gpu"].release_eligible is True
        cpu = by_id["demo:cpu"]
        assert cpu.release_eligible is False
        assert any("unrecognized build environment" in blocker for blocker in cpu.blockers)
        data = json.loads(render_json(report))
        cpu_json = next(s for s in data["suites"] if s["suite_id"] == "demo:cpu")
        assert cpu_json["environment"]["status"] == "unrecognized"
        assert cpu_json["environment"]["recognition_reasons"]

    def test_allow_flag_keeps_unrecognized_env_visible_but_nonblocking(self, tmp_path):
        root = write_scenario(tmp_path, cpu_recognized=False)
        matrix = load_matrix(root / "suite-matrix.toml")
        service = OfflineAdvisoryService(records=())
        report = SuiteMatrixAdjudicator(
            service, allow_unrecognized_environment=True, now=FIXTURE_NOW
        ).adjudicate(matrix, None)
        assert report.gate.status is GateStatus.PASS
        cpu = next(r for r in report.suites if r.suite.suite_id == "demo:cpu")
        assert cpu.release_eligible is True
        assert any("presented as warning" in blocker for blocker in cpu.blockers)
        markdown = render_markdown(report)
        assert "**unrecognized**" in markdown
        assert "atlas-node-7" in markdown

    @pytest.mark.parametrize(
        "raw,recognized",
        [
            (
                {
                    "implementation": "CPython",
                    "python_version": "3.12.13",
                    "platform": "linux-x86_64",
                },
                True,
            ),
            (
                {
                    "implementation": "pypy",
                    "python_version": "3.11.9",
                    "platform": "macosx-14.0-arm64",
                },
                True,
            ),
            (
                {
                    "implementation": "atlas-py",
                    "python_version": "unknown",
                    "platform": "atlas-node-7",
                },
                False,
            ),
            (
                {
                    "implementation": "cpython",
                    "python_version": "not-a-version",
                    "platform": "linux-x86_64",
                },
                False,
            ),
            (
                {
                    "implementation": "cpython",
                    "python_version": "3.12",
                    "platform": "weird-platform",
                },
                False,
            ),
            ({}, False),
        ],
    )
    def test_recognize_build_environment(self, raw, recognized):
        env = recognize_build_environment(raw)
        assert env.recognized is recognized
        if not recognized:
            assert env.recognition_reasons


class TestManifestAndAdvisoryValidation:
    def test_matrix_rejects_mutually_exclusive_combination(self, tmp_path):
        root = write_scenario(tmp_path)
        bad_matrix = """schema = "pip-audit-suite-matrix/v1"
name = "demo-software"
project_dir = "."

[[exclusive_groups]]
name = "runtime"
extras = ["gpu", "cpu"]

[[suites]]
id = "demo:both"
extras = ["gpu", "cpu"]
environment = "environments/gpu.toml"
"""
        bad_path = root / "bad-matrix.toml"
        bad_path.write_text(bad_matrix, encoding="utf-8")
        with pytest.raises(MatrixLoadError, match="mutually exclusive"):
            load_matrix(bad_path)

    def test_matrix_rejects_extra_not_declared_in_pyproject(self, tmp_path):
        root = write_scenario(tmp_path)
        bad_matrix = """schema = "pip-audit-suite-matrix/v1"
name = "demo-software"
project_dir = "."

[[exclusive_groups]]
name = "runtime"
extras = ["gpu", "cpu"]

[[suites]]
id = "demo:unknown"
extras = ["unknown"]
environment = "environments/gpu.toml"
"""
        bad_path = root / "bad-extra-matrix.toml"
        bad_path.write_text(bad_matrix, encoding="utf-8")
        with pytest.raises(MatrixLoadError, match="not declared"):
            load_matrix(bad_path)

    def test_cli_missing_matrix_returns_usage_error(self, tmp_path):
        exit_code = suite_cli_main(
            [
                "--matrix",
                str(tmp_path / "missing-matrix.toml"),
                "--advisories",
                str(tmp_path / "advisories.json"),
            ]
        )
        assert exit_code == 2

    def test_advisory_missing_file(self, tmp_path):
        with pytest.raises(AdvisoryLoadError, match="not found"):
            OfflineAdvisoryService.from_file(tmp_path / "missing.json")

    def test_advisory_invalid_json(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(AdvisoryLoadError, match="valid JSON"):
            OfflineAdvisoryService.from_file(path)

    def test_advisory_without_advisories_list(self, tmp_path):
        path = tmp_path / "empty.json"
        path.write_text(json.dumps({"schema": "x"}), encoding="utf-8")
        with pytest.raises(AdvisoryLoadError, match="advisories"):
            OfflineAdvisoryService.from_file(path)

    def test_advisory_without_affected(self, tmp_path):
        path = tmp_path / "no-affected.json"
        path.write_text(
            json.dumps({"advisories": [{"id": "V1", "description": "d"}]}),
            encoding="utf-8",
        )
        with pytest.raises(AdvisoryLoadError, match="affected"):
            OfflineAdvisoryService.from_file(path)


class TestDescriptionMergeWithoutEligibilityMerge:
    def test_merge_descriptions_dedupes_and_preserves_variants(self):
        merged, variants = merge_descriptions(
            ["Same text.", "  Same   text. ", "Different wording."]
        )
        assert variants == ("Same text.", "Different wording.")
        assert "Same text." in merged
        assert "Different wording." in merged

    def test_merge_suite_findings_keeps_per_suite_eligibility(self):
        from pip_audit._suite.model import SuiteFinding

        def make_finding(suite_id, description, disposition, waiver_id=None):
            dependency = ResolvedDependency(name="shared-pkg", version=Version("2.0.0"))
            vulnerability = VulnerabilityResult(
                id="VULN-MERGE",
                description=description,
                fix_versions=[Version("3.0.0")],
                aliases={"CVE-MERGE"},
            )
            return SuiteFinding(
                suite_id=suite_id,
                dependency=dependency,
                use=None,
                vulnerability=vulnerability,
                disposition=disposition,
                waiver_id=waiver_id,
            )

        results = (
            SimpleNamespace(
                suite=SimpleNamespace(suite_id="s1"),
                findings=(
                    make_finding("s1", "First suite description.", FindingDisposition.WAIVED, "W1"),
                ),
            ),
            SimpleNamespace(
                suite=SimpleNamespace(suite_id="s2"),
                findings=(
                    make_finding("s2", "Second suite description.", FindingDisposition.OPEN),
                ),
            ),
        )

        merged = merge_suite_findings(results)
        assert len(merged) == 1
        item = merged[0]
        assert item.id == "VULN-MERGE"
        assert set(item.aliases) == {"CVE-MERGE"}
        assert "First suite description." in item.description
        assert "Second suite description." in item.description
        assert item.eligibility == {"s1": "waived:W1", "s2": "open"}
        dispositions = {
            occurrence.suite_id: occurrence.disposition for occurrence in item.occurrences
        }
        assert dispositions["s1"] is FindingDisposition.WAIVED
        assert dispositions["s2"] is FindingDisposition.OPEN
        waiver_ids = {occurrence.suite_id: occurrence.waiver_id for occurrence in item.occurrences}
        assert waiver_ids == {"s1": "W1", "s2": None}
