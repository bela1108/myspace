import json
from pathlib import Path

from bandit.gate import GateAggregator
from bandit.gate import GatePolicy
from bandit.gate import Observation
from bandit.gate import ScopeSpec
from bandit.gate import evaluate_gate
from bandit.gate import observation_from_bandit_report
from bandit.gate.cli import run_spec
from bandit.gate.cli import main
from bandit.gate.config import config_fingerprint


FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "gate"


def _bandit_report(metrics=(), results=(), errors=()):
    metrics_data = {
        name: {
            "loc": 5,
            "nosec": 0,
            "SEVERITY.HIGH": 0,
            "SEVERITY.MEDIUM": 0,
            "SEVERITY.LOW": 0,
        }
        for name in metrics
    }
    metrics_data["_totals"] = {"loc": 5, "nosec": 0}
    return {
        "errors": list(errors),
        "metrics": metrics_data,
        "results": list(results),
    }


def _high_finding(filename="src/app.py", line=10):
    return {
        "filename": filename,
        "issue_confidence": "HIGH",
        "issue_severity": "HIGH",
        "issue_text": "shell injection",
        "line_number": line,
        "line_range": [line],
        "test_name": "subprocess_popen_with_shell_equals_true",
        "test_id": "B602",
        "issue_cwe": {"id": 78},
    }


def test_same_config_runs_are_one_lens():
    config = {"tests": ["B101", "B602"]}
    observations = [
        Observation(
            observation_id="run-1",
            config=config,
            covered_paths=("src/app.py",),
            source="first.json",
        ),
        Observation(
            observation_id="run-2",
            config=config,
            covered_paths=("src/app.py",),
            source="second.json",
        ),
    ]

    result = evaluate_gate(["src/app.py"], observations)

    assert result.failed
    assert result.independent_observation_count == 1
    assert result.coverage.complete
    assert result.coverage.union_covers_scope
    assert result.coverage.mode == "duplicate_only"
    assert len(result.duplicates) == 1
    assert result.duplicates[0].observation_ids == ("run-1", "run-2")
    assert result.reasons[0].code == "insufficient_independent_observations"
    assert result.to_dict()["checks"] == {
        "independent_observations": False,
        "coverage": True,
        "findings": True,
        "scan_errors": True,
    }


def test_explicit_lens_ids_do_not_split_a_shared_config():
    config = {"tests": ["B101"]}
    observations = [
        Observation(
            observation_id="run-1",
            config=config,
            lens_id="alpha",
            covered_paths=("src/app.py",),
        ),
        Observation(
            observation_id="run-2",
            config=config,
            lens_id="beta",
            covered_paths=("src/app.py",),
        ),
    ]

    result = evaluate_gate(["src/app.py"], observations)

    assert result.independent_observation_count == 1
    assert result.duplicates[0].observation_ids == ("run-1", "run-2")


def test_complementary_configs_cover_different_scope_parts():
    observations = [
        Observation(
            observation_id="file-side",
            config={"tests": ["B101", "B602"]},
            domain="files",
            covered_paths=("src/app.py",),
        ),
        Observation(
            observation_id="config-entry",
            config={"tests": ["B105", "B108"]},
            domain="config-entry",
            covered_paths=("setup.py",),
        ),
    ]

    result = evaluate_gate(["src/app.py", "setup.py"], observations)

    assert result.passed
    assert result.independent_observation_count == 2
    assert result.coverage.mode == "complementary"
    assert result.coverage.union_covers_scope
    assert result.coverage.uncovered == ()
    assert {item.observation_ids for item in result.coverage.items} == {
        ("file-side",),
        ("config-entry",),
    }


def test_per_artifact_redundancy_can_be_required():
    observations = [
        Observation(
            observation_id="file-side",
            config={"tests": ["B101"]},
            covered_paths=("src/app.py",),
        ),
        Observation(
            observation_id="config-entry",
            config={"tests": ["B105"]},
            covered_paths=("setup.py",),
        ),
    ]

    result = evaluate_gate(
        ["src/app.py", "setup.py"],
        observations,
        policy=GatePolicy(min_observers_per_artifact=2),
    )

    assert result.failed
    assert result.coverage.union_covers_scope
    assert not result.coverage.complete
    assert {reason.code for reason in result.reasons} == {
        "artifact_under_observed"
    }


def test_high_finding_keeps_full_provenance():
    observations = [
        Observation(
            observation_id="file-side",
            config={"tests": ["B602"]},
            domain="files",
            covered_paths=("src/app.py",),
            findings=(_high_finding(),),
            source="reports/file-side.json",
        ),
        Observation(
            observation_id="config-entry",
            config={"tests": ["B105"]},
            domain="config-entry",
            covered_paths=("setup.py",),
        ),
    ]

    result = evaluate_gate(["src/app.py", "setup.py"], observations)

    assert result.failed
    assert len(result.blocking_findings) == 1
    finding = result.blocking_findings[0]
    assert finding.finding.test_id == "B602"
    assert finding.sources[0].observation_id == "file-side"
    assert finding.sources[0].domain == "files"
    assert finding.sources[0].source == "reports/file-side.json"
    assert finding.sources[0].config_fingerprint == (
        observations[0].config_fingerprint
    )
    reason = [
        item for item in result.reasons if item.code == "blocking_findings"
    ][0]
    assert reason.data["finding_keys"][0]["test_id"] == "B602"
    assert reason.data["finding_keys"][0]["sources"][0][
        "observation_id"
    ] == "file-side"


def test_high_finding_outside_scope_is_still_traceable_and_blocking():
    observation = Observation(
        observation_id="audit-run",
        config={"tests": ["B602"]},
        covered_paths=("src/app.py",),
        findings=(_high_finding("scripts/publish.py", 7),),
        source="audit.json",
    )

    result = evaluate_gate(["src/app.py"], [observation])

    assert result.failed
    assert result.blocking_findings[0].in_scope is False
    assert result.blocking_findings[0].sources[0].observation_id == "audit-run"


def test_duplicate_reports_merge_the_finding_but_keep_both_sources():
    config = {"tests": ["B602"]}
    observations = [
        Observation(
            observation_id="run-1",
            config=config,
            covered_paths=("src/app.py",),
            findings=(_high_finding(),),
            source="first.json",
        ),
        Observation(
            observation_id="run-2",
            config=config,
            covered_paths=("src/app.py",),
            findings=(_high_finding(),),
            source="second.json",
        ),
    ]

    result = evaluate_gate(["src/app.py"], observations)

    assert result.counts_by_severity()["HIGH"] == 1
    finding = result.blocking_findings[0]
    assert {source.observation_id for source in finding.sources} == {
        "run-1",
        "run-2",
    }
    assert {source.source for source in finding.sources} == {
        "first.json",
        "second.json",
    }


def test_scan_error_removes_a_file_from_observed_coverage():
    report = _bandit_report(
        metrics=("src/bad.py",),
        errors=(
            {
                "filename": "src/bad.py",
                "reason": "syntax error while parsing AST",
            },
        ),
    )
    observation = observation_from_bandit_report(
        report, "broken-run", config={"tests": ["B101"]}
    )

    result = evaluate_gate(["src/bad.py"], [observation])

    assert observation.covered_paths == ()
    assert result.failed
    assert {reason.code for reason in result.reasons} == {
        "insufficient_independent_observations",
        "scope_not_observed",
        "scan_errors",
    }
    assert result.scan_errors[0].observation_id == "broken-run"


def test_error_overrides_directory_coverage():
    observation = Observation(
        observation_id="dir-run",
        config={"tests": ["B101"]},
        covered_paths=("src",),
        errors=(
            {
                "filename": "src/bad.py",
                "reason": "syntax error while parsing AST",
            },
        ),
    )

    result = evaluate_gate(
        ["src/bad.py"],
        [observation],
        policy=GatePolicy(
            min_independent_observations=1, block_on_scan_errors=False
        ),
    )

    assert result.failed
    assert result.coverage.uncovered == ("src/bad.py",)
    assert {reason.code for reason in result.reasons} == {
        "scope_not_observed"
    }


def test_zero_alert_fixture_still_fails_uncovered_scope():
    spec_path = FIXTURES / "zero_alert" / "gate.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    result = run_spec(spec, base_dir=str(spec_path.parent))

    assert [item.finding_count for item in result.observations] == [0, 0]
    assert result.failed
    assert result.independent_observation_count == 2
    assert result.coverage.mode == "partial"
    assert result.coverage.uncovered == ("scripts/publish.py",)
    assert any(
        reason.code == "scope_not_observed" for reason in result.reasons
    )
    assert not result.blocking_findings
    assert result.to_dict()["checks"]["independent_observations"] is True
    assert result.to_dict()["checks"]["coverage"] is False


def test_cli_returns_nonzero_for_the_zero_alert_gap(capsys):
    spec_path = FIXTURES / "zero_alert" / "gate.json"

    exit_code = main([str(spec_path), "--format", "text"])
    output = capsys.readouterr().out

    assert exit_code == 1
    assert "gate: FAIL" in output
    assert "coverage: 2/3 artifacts observed" in output
    assert "uncovered: scripts/publish.py" in output


def test_glob_scope_expands_against_a_real_root_and_fails_closed(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (source / "release.py").write_text("print('release')\n", encoding="utf-8")

    observation = Observation(
        observation_id="file-side",
        config={"tests": ["B101"]},
        covered_paths=("src/app.py",),
    )

    result = evaluate_gate(
        ScopeSpec(required=("src/*.py",), root=str(tmp_path)),
        [observation],
        policy=GatePolicy(min_independent_observations=1),
    )

    assert result.coverage.artifacts == ("src/app.py", "src/release.py")
    assert result.coverage.uncovered == ("src/release.py",)
    assert result.failed


def test_presentation_settings_do_not_create_a_new_lens():
    base = {"tests": ["B101", "B602"], "skips": ["B101"]}
    noisy = {
        "tests": ["B602", "B101"],
        "skips": ["B101"],
        "format": "json",
        "verbose": True,
    }
    different = {"tests": ["B105"], "skips": []}

    assert config_fingerprint(base) == config_fingerprint(noisy)
    assert config_fingerprint(base) != config_fingerprint(different)


def test_scope_targeting_does_not_create_a_new_lens():
    file_side = {"tests": ["B101"], "targets": ["src"]}
    entry_side = {"tests": ["B101"], "targets": ["setup.py"]}
    different_rules = {"tests": ["B105"], "targets": ["src"]}

    assert config_fingerprint(file_side) == config_fingerprint(entry_side)
    assert config_fingerprint(file_side) != config_fingerprint(
        different_rules
    )

    observations = [
        Observation(
            observation_id="file-side",
            config=file_side,
            covered_paths=("src/app.py",),
        ),
        Observation(
            observation_id="entry-side",
            config=entry_side,
            covered_paths=("setup.py",),
        ),
    ]
    result = evaluate_gate(["src/app.py", "setup.py"], observations)

    assert result.coverage.union_covers_scope
    assert result.independent_observation_count == 1
    assert result.coverage.mode == "duplicate_only"
    assert result.failed


def test_config_file_formats_share_identity_for_same_rules(tmp_path):
    yaml_a = tmp_path / "a.yaml"
    yaml_a.write_text(
        "tests:\n  - B101\nexclude_dirs:\n  - setup.py\n",
        encoding="utf-8",
    )
    yaml_b = tmp_path / "b.yaml"
    yaml_b.write_text(
        "tests: [B101]\ntargets: [setup.py]\n",
        encoding="utf-8",
    )
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        "[tool.bandit]\ntests = [\"B101\"]\ntargets = [\"src\"]\n",
        encoding="utf-8",
    )
    setup_cfg = tmp_path / "setup.cfg"
    setup_cfg.write_text(
        "[bandit]\ntests = B101\nexclude_dirs = setup.py\n",
        encoding="utf-8",
    )

    fingerprints = {
        config_fingerprint(str(path))
        for path in (yaml_a, yaml_b, pyproject, setup_cfg)
    }

    assert len(fingerprints) == 1

    different = tmp_path / "different.yaml"
    different.write_text("tests: [B105]\n", encoding="utf-8")
    assert config_fingerprint(str(different)) not in fingerprints


def test_adapter_uses_metrics_for_zero_finding_coverage():
    report = _bandit_report(metrics=("src/app.py", "setup.py"))
    observation = observation_from_bandit_report(
        report, "zero-run", config={"tests": ["B101"]}
    )

    assert observation.findings == ()
    assert observation.covered_paths == ("src/app.py", "setup.py")


def test_adapter_relativizes_absolute_metric_paths(tmp_path):
    absolute = str(tmp_path / "src" / "app.py")
    report = _bandit_report(metrics=(absolute,))

    observation = observation_from_bandit_report(
        report,
        "absolute-run",
        config={"tests": ["B101"]},
        root=str(tmp_path),
    )

    assert observation.covered_paths == ("src/app.py",)


def test_aggregator_is_callable():
    aggregator = GateAggregator(
        ["src/app.py", "setup.py"],
        policy=GatePolicy(min_independent_observations=2),
    )
    aggregator.add(
        Observation(
            observation_id="file-side",
            config={"tests": ["B101"]},
            covered_paths=("src/app.py",),
        )
    )
    aggregator.add(
        Observation(
            observation_id="config-entry",
            config={"tests": ["B105"]},
            covered_paths=("setup.py",),
        )
    )

    result = aggregator()

    assert result.passed
    assert result.independent_observation_count == 2
    assert result.coverage.mode == "complementary"
