from __future__ import annotations

from pathlib import Path

import pytest
from packaging.version import Version

from pip_audit._remediation_matrix.cli import main
from pip_audit._remediation_matrix.engine import MatrixChecker, Scenario
from pip_audit._remediation_matrix.model import (
    Environment,
    FixTarget,
    RemediationPlan,
    evaluate_marker,
)
from pip_audit._remediation_matrix.sources import (
    SourceError,
    load_advisories,
    load_candidate_graph,
    load_environments,
    load_lock_branch,
    load_pyproject_declaration,
    load_requirements_branch,
    load_requirements_declaration,
)

ASSETS = Path(__file__).parent / "assets" / "remediation_matrix"


def _materials():
    graph = load_candidate_graph(ASSETS / "candidates.json")
    advisories = load_advisories(ASSETS / "advisories.json")
    environments = load_environments(ASSETS / "environments.json")
    before = load_pyproject_declaration(ASSETS / "pyproject.before.toml")
    after = load_pyproject_declaration(ASSETS / "pyproject.after.toml")
    fixed = load_lock_branch(ASSETS / "pylock.fixed.toml", name="fixed")
    locked = load_lock_branch(ASSETS / "pylock.locked.toml", name="locked")
    requirements = load_requirements_branch(ASSETS / "requirements.py310.txt", name="requirements")
    plan = RemediationPlan(targets=(FixTarget("app", Version("2.0.0"), "root upgrade"),))
    return graph, advisories, environments, before, after, fixed, locked, requirements, plan


def _check(priority: tuple[str, ...]):
    graph, advisories, environments, before, after, fixed, locked, requirements, plan = _materials()
    checker = MatrixChecker(
        graph=graph,
        before=Scenario("before", before, (locked, requirements)),
        after=Scenario("after", after, (fixed, locked, requirements)),
        advisories=advisories,
        branch_order=priority,
        plan=plan,
    )
    return checker.check(environments)


def test_pylock_branch_parser_preserves_environment_scope():
    fixed = load_lock_branch(ASSETS / "pylock.fixed.toml", name="fixed")
    assert fixed.name == "fixed"
    assert fixed.environments == ("python_version >= '3.11'",)
    assert fixed.requires_python == ">=3.11"
    assert fixed.package_for("app", Environment("py312", "3.12.8")).version == Version("2.0.0")
    assert fixed.roots_from_packages is False


def test_pyproject_parser_keeps_extras_separate_from_roots():
    before = load_pyproject_declaration(ASSETS / "pyproject.before.toml")
    assert [spec.canonical_name for spec in before.roots] == ["app"]
    assert set(before.extras) == {"plugin"}
    assert before.extras["plugin"][0].canonical_name == "plugin"
    assert before.fingerprint(Environment("py312", "3.12.8")) != (
        load_pyproject_declaration(ASSETS / "pyproject.after.toml").fingerprint(
            Environment("py312", "3.12.8")
        )
    )


def test_requirements_parser_treats_exact_pins_as_installed_roots():
    declaration = load_requirements_declaration(ASSETS / "requirements.py310.txt")
    branch = load_requirements_branch(ASSETS / "requirements.py310.txt", name="requirements")
    assert {spec.canonical_name for spec in declaration.roots} == {
        "app",
        "plugin",
        "sharedlib",
        "vulnlib",
    }
    assert branch.roots_from_packages is True
    assert branch.package_for("vulnlib", Environment("py310", "3.10.14")).version == Version(
        "1.0.0"
    )


def test_marker_evaluation_never_invents_missing_variables():
    environment = Environment("py311", "3.11.9", extras=("plugin",))
    assert evaluate_marker("python_version >= '3.11'", environment.marker_environment()) is True
    assert evaluate_marker("python_version < '3.11'", environment.marker_environment()) is False
    assert evaluate_marker("sys_platform == 'win32'", environment.marker_environment()) is None
    assert evaluate_marker("extra == 'plugin'", environment.marker_environment("plugin")) is True
    assert evaluate_marker("extra == 'plugin'", environment.marker_environment()) is False


def test_fixed_first_reduces_risk_only_where_the_new_branch_is_hit():
    report = _check(("fixed", "locked", "requirements"))
    assert report.risk_reduced_environments == (
        "py312-base",
        "py312-plugin",
        "py311-plugin",
    )
    assert report.declaration_only_environments == ("py310-req",)

    by_name = {result.environment.name: result for result in report.results}
    assert by_name["py312-base"].before_ids == ("ADV-APP", "ADV-SHARED")
    assert by_name["py312-plugin"].after.branch == "fixed"
    assert by_name["py312-plugin"].before_ids == ("ADV-APP", "ADV-SHARED", "ADV-VULN")
    assert by_name["py312-plugin"].after_ids == ()
    assert by_name["py312-plugin"].status == "risk-reduced"
    assert by_name["py310-req"].after.branch == "requirements"
    assert by_name["py310-req"].status == "declaration-only"


def test_locked_first_recomputes_the_same_materials_to_a_different_matrix():
    fixed_first = _check(("fixed", "locked", "requirements"))
    locked_first = _check(("locked", "fixed", "requirements"))

    assert fixed_first.risk_reduced_environments == (
        "py312-base",
        "py312-plugin",
        "py311-plugin",
    )
    assert locked_first.risk_reduced_environments == ()
    assert locked_first.declaration_only_environments == (
        "py312-base",
        "py312-plugin",
        "py311-plugin",
        "py310-req",
    )
    assert {result.environment.name: result.after.branch for result in locked_first.results} == {
        "py312-base": "locked",
        "py312-plugin": "locked",
        "py311-plugin": "locked",
        "py310-req": "requirements",
    }


def test_checker_with_priority_recomputes_instead_of_reusing_verdicts():
    graph, advisories, environments, before, after, fixed, locked, requirements, plan = _materials()
    checker = MatrixChecker(
        graph=graph,
        before=Scenario("before", before, (locked, requirements)),
        after=Scenario("after", after, (fixed, locked, requirements)),
        advisories=advisories,
        branch_order=("fixed", "locked", "requirements"),
        plan=plan,
    )
    fixed_first = checker.check(environments)
    locked_first = checker.with_priority(("locked", "fixed", "requirements")).check(environments)
    assert fixed_first.risk_reduced_environments != locked_first.risk_reduced_environments
    assert fixed_first.results[1].after.branch == "fixed"
    assert locked_first.results[1].after.branch == "locked"


def test_declaration_only_records_that_the_locked_version_did_not_move():
    report = _check(("fixed", "locked", "requirements"))
    result = next(item for item in report.results if item.environment.name == "py310-req")
    assert result.declaration_changed is True
    assert result.after.selected["app"].version == Version("1.0.0")
    assert any(
        "app" in mismatch and "does not satisfy" in mismatch for mismatch in result.mismatches
    )
    assert result.after_ids == result.before_ids
    assert all(finding.responsible is None for finding in result.before_findings)


def test_responsibility_points_to_the_dependency_that_actually_changed():
    report = _check(("fixed", "locked", "requirements"))
    result = next(item for item in report.results if item.environment.name == "py312-plugin")
    closed = {finding.id: finding for finding in result.closed}

    assert closed["ADV-APP"].responsible == "app"
    assert closed["ADV-SHARED"].responsible == "app"
    assert closed["ADV-SHARED"].responsible_version == Version("2.0.0")
    assert closed["ADV-VULN"].responsible == "vulnlib"
    assert closed["ADV-VULN"].responsible_version == Version("2.0.0")


def test_json_report_is_machine_readable_and_explains_the_sets():
    report = _check(("fixed", "locked", "requirements"))
    payload = report.to_json()
    assert payload["risk_reduced"] == ["py312-base", "py312-plugin", "py311-plugin"]
    assert payload["declaration_only"] == ["py310-req"]
    assert payload["plan"][0]["package"] == "app"
    assert payload["environments"][0]["before_branch"] == "locked"
    assert payload["environments"][0]["after_branch"] == "fixed"


def test_columns_report_prints_branch_and_declaration_only_marker():
    report = _check(("locked", "fixed", "requirements"))
    rendered = report.render_columns()
    assert "declaration-only: py312-base, py312-plugin, py311-plugin, py310-req" in rendered
    assert "py312-plugin" in rendered
    assert "locked" in rendered


def test_cli_columns_and_exit_code(capsys):
    exit_code = main(
        [
            "--graph",
            str(ASSETS / "candidates.json"),
            "--advisories",
            str(ASSETS / "advisories.json"),
            "--environments",
            str(ASSETS / "environments.json"),
            "--before-pyproject",
            str(ASSETS / "pyproject.before.toml"),
            "--after-pyproject",
            str(ASSETS / "pyproject.after.toml"),
            "--before-branch",
            f"locked={ASSETS / 'pylock.locked.toml'}",
            "--before-branch",
            f"requirements={ASSETS / 'requirements.py310.txt'}",
            "--after-branch",
            f"fixed={ASSETS / 'pylock.fixed.toml'}",
            "--after-branch",
            f"locked={ASSETS / 'pylock.locked.toml'}",
            "--after-branch",
            f"requirements={ASSETS / 'requirements.py310.txt'}",
            "--priority",
            "fixed,locked,requirements",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "risk-reduced: py312-base, py312-plugin, py311-plugin" in captured.out
    assert "declaration-only: py310-req" in captured.out


def test_cli_json_and_bad_material(capsys):
    exit_code = main(
        [
            "--graph",
            str(ASSETS / "candidates.json"),
            "--advisories",
            str(ASSETS / "advisories.json"),
            "--environments",
            str(ASSETS / "environments.json"),
            "--before-branch",
            f"locked={ASSETS / 'pylock.locked.toml'}",
            "--after-branch",
            f"locked={ASSETS / 'pylock.locked.toml'}",
            "--format",
            "json",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 1
    assert '"risk_reduced": []' in captured.out

    bad = main(
        [
            "--graph",
            str(ASSETS / "missing.json"),
            "--advisories",
            str(ASSETS / "advisories.json"),
            "--environments",
            str(ASSETS / "environments.json"),
        ]
    )
    assert bad == 2


def test_bad_lock_version_is_rejected(tmp_path: Path):
    path = tmp_path / "pylock.bad.toml"
    path.write_text('lock-version = "666"\n[[packages]]\nname = "app"\nversion = "1.0"\n')
    with pytest.raises(SourceError):
        load_lock_branch(path)
