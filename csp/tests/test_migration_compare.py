"""Tests for the old CSP_* settings to 4.0 dict migration comparison workbench.

Everything runs in-process through RequestFactory and the real
CSPMiddleware/decorators against csp.tests.settings; no browser or external
service is involved.
"""

from __future__ import annotations

import copy
import json
from typing import TYPE_CHECKING

from django.test.utils import override_settings

import pytest

from csp.checks import OUTDATED_SETTINGS, migrate_settings
from csp.constants import NONCE
from csp.migration_compare import (
    CATEGORY_EXPLICIT_EMPTY,
    CATEGORY_INHERIT_DEFAULT,
    CORRECTED_NEW_POLICY,
    LEGACY_CSP_SETTINGS,
    NAIVE_NEW_POLICY,
    NONCE_PLACEHOLDER,
    SCENARIOS,
    build_provenance,
    effective_directive_sources,
    fold_legacy_to_new,
    legacy_directive_config,
    render_text,
    run_comparison,
)
from csp.migration_compare import (
    main as run_cli,
)

if TYPE_CHECKING:
    from pytest import CaptureFixture


def test_legacy_interpretation_keeps_empty_list_and_folds_nonce() -> None:
    directives = legacy_directive_config(LEGACY_CSP_SETTINGS)

    assert directives["connect-src"] == []
    assert directives["script-src"] == ["'self'", "https://js.example.net", NONCE]
    assert directives["upgrade-insecure-requests"] is True
    assert directives["report-uri"] == ["/csp-report/"]
    assert directives["default-src"] == ["'self'", "https://cdn.example.net"]
    # Folding the NONCE sentinel must not mutate the shared example fixture.
    assert NONCE not in LEGACY_CSP_SETTINGS["CSP_SCRIPT_SRC"]


def test_fold_matches_corrected_fixture_and_scales_report_percentage() -> None:
    folded = fold_legacy_to_new(LEGACY_CSP_SETTINGS)

    assert folded.report_only is False
    assert folded.policy["EXCLUDE_URL_PREFIXES"] == ["/admin/", "/internal/"]
    assert folded.policy["REPORT_PERCENTAGE"] == 25.0
    assert folded.policy["DIRECTIVES"]["connect-src"] == []
    assert folded.policy == CORRECTED_NEW_POLICY

    naive_script_src = NAIVE_NEW_POLICY["DIRECTIVES"]["script-src"]
    # The look-alike translation copies the sources verbatim ...
    assert naive_script_src == ["'self'", "https://js.example.net"]
    # ... but silently drops the NONCE sentinel driven by CSP_INCLUDE_NONCE_IN.
    assert NONCE not in naive_script_src


def test_official_migrator_drops_explicit_empty_directive() -> None:
    with override_settings(**copy.deepcopy(LEGACY_CSP_SETTINGS)):
        config, report_only = migrate_settings()

    assert report_only is False
    assert config["REPORT_PERCENTAGE"] == 25.0
    assert config["EXCLUDE_URL_PREFIXES"] == ["/admin/", "/internal/"]
    # The check-command draft treats the falsy empty list as "not configured".
    assert "connect-src" not in config["DIRECTIVES"]
    assert config["DIRECTIVES"]["script-src"][-1] is NONCE
    assert config["DIRECTIVES"]["script-src"][:-1] == ["'self'", "https://js.example.net"]


def test_corrected_translation_matches_legacy_in_every_scenario() -> None:
    report = run_comparison(new_policy=CORRECTED_NEW_POLICY, candidate_name="corrected")

    assert [scenario.key for scenario in report.scenarios] == [spec.key for spec in SCENARIOS]
    assert report.all_match, render_text(report)


@pytest.mark.parametrize(
    "scenario_key",
    [
        "plain",
        "nonce_view",
        "decorator_update",
        "decorator_replace",
        "decorator_update_empty_connect",
        "decorator_csp_override",
        "decorator_stack",
        "decorator_exempt",
        "report_only",
    ],
)
def test_each_scenario_matches_with_corrected_fold(scenario_key: str) -> None:
    report = run_comparison(new_policy=CORRECTED_NEW_POLICY, scenario_keys=[scenario_key])

    assert not report.scenarios[0].drifts, render_text(report)


def test_nonce_scenario_canonicalises_the_random_nonce() -> None:
    report = run_comparison(new_policy=CORRECTED_NEW_POLICY, scenario_keys=["nonce_view"])
    scenario = report.scenario("nonce_view")

    assert NONCE_PLACEHOLDER in scenario.legacy_directives["script-src"]
    assert NONCE_PLACEHOLDER in scenario.candidate_directives["script-src"]
    assert not scenario.drifts


def test_naive_translation_has_exactly_the_planted_nonce_drift() -> None:
    report = run_comparison(new_policy=NAIVE_NEW_POLICY, candidate_name="naive")

    drifted_scenarios = [scenario for scenario in report.scenarios if scenario.drifts]
    assert [scenario.key for scenario in drifted_scenarios] == ["nonce_view"]

    nonce_scenario = report.scenario("nonce_view")
    script_diff = next(diff for diff in nonce_scenario.diffs if diff.directive == "script-src")
    assert script_diff.status == "drift"
    assert any("nonce-" in token for token in script_diff.legacy_tokens)
    assert not any("nonce-" in token for token in script_diff.candidate_tokens)
    assert "NONCE" in script_diff.note

    # The trap is latent on the plain view that never generates a nonce, and
    # every decorator/report-only combination otherwise stays equivalent.
    assert not report.scenario("plain").drifts
    for scenario_key in (
        "decorator_update",
        "decorator_replace",
        "decorator_update_empty_connect",
        "decorator_csp_override",
        "decorator_stack",
        "decorator_exempt",
        "report_only",
    ):
        assert not report.scenario(scenario_key).drifts, scenario_key


def test_effective_resolver_distinguishes_empty_and_default_inheritance() -> None:
    effective = effective_directive_sources(
        {
            "default-src": ["'self'", "https://cdn.example.net"],
            "font-src": ["https://fonts.example.net"],
            "connect-src": [],
            "frame-ancestors": ["'self'"],
        }
    )

    # Explicit directive wins: no default-src inheritance for font-src.
    assert effective["font-src"] == frozenset({"https://fonts.example.net"})
    # Explicit empty list stays empty instead of falling back to default-src.
    assert effective["connect-src"] == frozenset()
    # Absent fetch directive inherits the default-src source set.
    assert effective["media-src"] == frozenset({"'self'", "https://cdn.example.net"})
    # Non-fetch directives have no default-src fallback.
    assert effective["form-action"] == frozenset()
    assert effective["frame-ancestors"] == frozenset({"'self'"})


def test_provenance_classifies_default_empty_and_explicit_slots() -> None:
    folded = fold_legacy_to_new(LEGACY_CSP_SETTINGS).policy
    items = build_provenance(LEGACY_CSP_SETTINGS, folded)
    by_setting = {item.setting: item for item in items}

    assert len(items) == len(OUTDATED_SETTINGS)
    assert by_setting["CSP_CONNECT_SRC"].category == CATEGORY_EXPLICIT_EMPTY
    assert by_setting["CSP_MEDIA_SRC"].category == CATEGORY_INHERIT_DEFAULT
    assert by_setting["CSP_BASE_URI"].category == "explicit"
    assert "NONCE" in by_setting["CSP_SCRIPT_SRC"].note_zh

    report = run_comparison(new_policy=CORRECTED_NEW_POLICY)
    text = render_text(report)
    assert "显式空策略" in text
    assert "缺省项" in text
    assert "继承" in text


def test_cli_corrected_mode_exits_zero(capsys: CaptureFixture[str]) -> None:
    rc = run_cli(["--mode", "corrected"])
    output = capsys.readouterr().out

    assert rc == 0
    assert "漂移指令数: 0" in output
    assert "所有场景的生效策略一致" in output


def test_cli_naive_mode_catches_planted_trap(capsys: CaptureFixture[str]) -> None:
    rc = run_cli(["--mode", "naive"])
    output = capsys.readouterr().out

    assert rc == 1
    assert "nonce_view" in output
    assert "script-src" in output
    assert "缺少 NONCE 哨兵" in output


def test_cli_json_report_is_machine_readable(capsys: CaptureFixture[str]) -> None:
    rc = run_cli(["--mode", "corrected", "--json"])
    payload = json.loads(capsys.readouterr().out)

    assert rc == 0
    assert payload["corrected-fold"]["all_match"] is True
    assert payload["corrected-fold"]["drift_count"] == 0
    assert len(payload["corrected-fold"]["scenarios"]) == len(SCENARIOS)
