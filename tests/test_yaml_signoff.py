"""Tests for the selectable PyYAML sign-off round-trip audit."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from yaml_signoff import (  # noqa: E402
    build_ticket_report,
    render_signoff_markdown,
    run_roundtrip,
    run_yaml_text,
)
from yaml_signoff.cli import main  # noqa: E402
from yaml_signoff.paths import find_composite_key_paths, render_path  # noqa: E402

FIXTURES = ROOT / "examples" / "yaml_signoff"
PAIR_A = FIXTURES / "guard-toggle-plain.yaml"
PAIR_B = FIXTURES / "guard-toggle-quoted.yaml"
APPROVED = FIXTURES / "approved-guard-config.yaml"

TAG_YAML = """guard:
  feature_toggle: !guard/token on
"""


@pytest.fixture(scope="module")
def approved_object():
    return yaml.safe_load(APPROVED.read_text(encoding="utf-8"))


def test_fixture_files_parse_to_bool_vs_string():
    plain = yaml.safe_load(PAIR_A.read_text(encoding="utf-8"))
    quoted = yaml.safe_load(PAIR_B.read_text(encoding="utf-8"))
    assert plain["guard"]["feature_toggle"] is True
    assert type(plain["guard"]["feature_toggle"]).__name__ == "bool"
    assert quoted["guard"]["feature_toggle"] == "on"
    assert isinstance(quoted["guard"]["feature_toggle"], str)


def test_pair_audit_reports_shortest_path_str_to_bool_rule(approved_object):
    result_a = run_yaml_text(
        PAIR_A.read_text(encoding="utf-8"),
        name="A", loader="safe", approved=approved_object)
    result_b = run_yaml_text(
        PAIR_B.read_text(encoding="utf-8"),
        name="B", loader="safe", approved=approved_object)

    assert result_a.status == "rejected"
    assert len(result_a.findings) == 1
    finding = result_a.findings[0]
    assert finding.path == "guard.feature_toggle"
    assert finding.location == "value"
    assert finding.expected_type == "str"
    assert finding.actual_type == "bool"
    assert finding.expected_repr == "'on'"
    assert finding.actual_repr == "True"
    assert finding.actual_tag == "!!bool"
    assert finding.actual_style == "plain"
    assert finding.rule_id == "DELIV-RULE-YAML-01"
    assert finding.trace is not None
    assert finding.trace["matched_tag"] == "!!bool"
    assert "on|On|ON" in finding.trace["matched_pattern"]
    assert finding.anchors and finding.anchors[0]["file"].endswith(
        "lib/yaml/resolver.py")

    assert result_b.status == "approved"
    assert result_b.findings == []
    toggle = next(row for row in result_b.node_inventory
                  if row["path"] == "guard.feature_toggle")
    assert toggle["tag"] == "!!str"
    assert toggle["style"] == "single-quoted"


def test_default_safe_to_safe_roundtrip_keeps_string_via_default_quoting():
    result = run_roundtrip(
        {"guard": {"feature_toggle": "on"}}, name="default",
        dumper="safe", loader="safe")
    assert result.status == "approved", result.findings
    assert result.dump_options == {}
    assert "feature_toggle: 'on'" in result.emitted_yaml
    trace = [entry for entry in result.emitter_trace if entry["value"] == "on"]
    assert trace and trace[0]["chosen_style"] == "single-quoted"
    assert trace[0]["implicit"] == [False, True]


def test_empty_resolver_dumper_to_safe_loader_reproduces_drift():
    result = run_roundtrip(
        {"guard": {"feature_toggle": "on"}}, name="cross-profile",
        dumper="empty-resolver", loader="safe")
    assert result.status == "rejected"
    finding = result.findings[0]
    assert finding.path == "guard.feature_toggle"
    assert finding.expected_type == "str"
    assert finding.actual_type == "bool"
    assert finding.rule_id == "DELIV-RULE-YAML-01"
    assert any(line == "  feature_toggle: on"
               for line in result.emitted_yaml.splitlines())
    trace = [entry for entry in result.emitter_trace if entry["value"] == "on"][0]
    assert trace["chosen_style"] == "plain"
    assert trace["implicit"] == [True, True]


def test_composite_tuple_key_safe_failure_preserves_reason_and_path():
    result = run_roundtrip(
        {("route", "v1"): "deny"}, name="composite-safe",
        dumper="safe", loader="safe")
    assert result.status == "rejected"
    by_kind = {finding.kind: finding for finding in result.findings}
    assert "load-error" in by_kind
    assert "composite-key" in by_kind
    error_finding = by_kind["load-error"]
    assert error_finding.path == "[('route', 'v1')]"
    assert error_finding.error["type"] == "ConstructorError"
    assert "unhashable key" in error_finding.error["message"]
    assert error_finding.rule_id == "DELIV-RULE-YAML-04"
    composite = by_kind["composite-key"]
    assert composite.path == "[('route', 'v1')]"
    assert composite.expected_type == "tuple"


def test_composite_tuple_key_unsafe_profile_roundtrips():
    result = run_roundtrip(
        {("route", "v1"): "deny"}, name="composite-unsafe",
        dumper="unsafe", loader="unsafe")
    assert result.status == "approved", result.findings
    assert "!!python/tuple" in result.emitted_yaml
    assert result.readback_repr is not None and "route" in result.readback_repr


def test_unknown_custom_tag_error_is_preserved_with_rule():
    result = run_yaml_text(TAG_YAML, name="custom-tag", loader="safe")
    assert result.status == "rejected"
    finding = result.findings[0]
    assert finding.kind == "load-error"
    assert finding.path == "guard.feature_toggle"
    assert finding.rule_id == "DELIV-RULE-YAML-03"
    assert finding.error["type"] == "ConstructorError"
    assert "could not determine a constructor" in finding.error["message"]
    assert finding.error.get("line") == 2


def test_yaml12_loader_does_not_treat_on_as_bool():
    result = run_yaml_text(
        PAIR_A.read_text(encoding="utf-8"), name="yaml12", loader="yaml12")
    assert result.status == "approved"
    toggle = next(row for row in result.node_inventory
                  if row["path"] == "guard.feature_toggle")
    assert toggle["tag"] == "!!str"


def test_path_rendering_is_short_and_business_friendly():
    assert render_path([("key", "guard"), ("key", "feature_toggle")]) == (
        "guard.feature_toggle")
    assert render_path([("key", "feature-toggle")]) == '["feature-toggle"]'
    assert render_path([("key", ("route", "v1"))]) == "[('route', 'v1')]"
    assert render_path([("index", 0), ("key", "id")]) == "[0].id"
    paths = find_composite_key_paths({("a", "b"): 1, "plain": [1, 2]})
    assert paths[0][0] == "[('a', 'b')]"


def test_ticket_report_bundle_is_complete_and_json_serializable():
    report = build_ticket_report(FIXTURES)
    assert len(report.runs) == 8
    encoded = json.dumps(report.to_dict(), ensure_ascii=False)
    assert "DELIV-RULE-YAML-01" in encoded
    markdown = render_signoff_markdown(report)
    assert "DELIV-RULE-YAML-01" in markdown
    assert "lib/yaml/resolver.py:170" in markdown
    assert "on|On|ON" in markdown
    assert "guard.feature_toggle" in markdown
    assert "两份肉眼很像" in markdown
    assert "ConstructorError" in markdown
    assert "[('route', 'v1')]" in markdown


def test_cli_ticket_writes_json_and_markdown(tmp_path):
    json_path = tmp_path / "report.json"
    md_path = tmp_path / "report.md"
    rc = main(["ticket", "--fixtures-dir", str(FIXTURES),
               "--out-json", str(json_path), "--out-md", str(md_path)])
    assert rc == 0
    assert json_path.exists() and md_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["ticket_id"] == "DS20261202-MYSPACE-PY130-049"
    assert len(data["runs"]) == 8


def test_cli_pair_gate_fails_on_plain_pair_and_check_passes():
    rc_gate = main(["pair", str(PAIR_A), str(PAIR_B),
                    "--loader", "safe", "--approved", str(APPROVED),
                    "--gate"])
    assert rc_gate == 1
    rc_check = main(["check", str(APPROVED), "--dumper", "safe",
                     "--loader", "safe", "--gate"])
    assert rc_check == 0


def test_profiles_command_lists_selectable_components(capsys):
    rc = main(["profiles"])
    assert rc == 0
    output = capsys.readouterr().out
    assert "safe" in output
    assert "empty-resolver" in output
    assert "yaml12" in output
