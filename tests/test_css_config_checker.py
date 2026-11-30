"""Tests for scripts/css_config_checker.py (offline CSSSanitizer config
comparison). Runs without tinycss2; when tinycss2 is installed it also
validates the builtin reference sanitizer against the real CSSSanitizer.
"""

import importlib.util
import os
import sys

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts"))

import css_config_checker as checker  # noqa: E402

EXAMPLES = os.path.join(REPO_ROOT, "scripts", "css_config_examples")
DEPARTMENT = os.path.join(EXAMPLES, "department.json")
TENANT_TIGHTENED = os.path.join(EXAMPLES, "tenant_tightened.json")
TENANT_UNKNOWN = os.path.join(EXAMPLES, "tenant_unknown_extension.json")
TENANT_LOOSENED = os.path.join(EXAMPLES, "tenant_loosened.json")

HAS_TINYCSS2 = importlib.util.find_spec("tinycss2") is not None


def test_known_sets_extracted_from_source():
    known_html, known_svg = checker.load_known_property_sets()
    assert "color" in known_html
    assert "fill" in known_svg
    assert "scroll-behavior" not in known_html | known_svg


def test_tightened_verdict_and_duplicates_reported():
    report = checker.build_report(DEPARTMENT, TENANT_TIGHTENED)
    assert report["verdict"] == checker.VERDICT_TIGHTENED
    effective_removed = {
        d["property"]
        for d in report["diffs"]
        if d["scope"] == "effective" and d["direction"] == "removed"
    }
    # harmless property dropped by the tenant
    assert effective_removed == {"color", "stroke-width"}
    # duplicate declarations were normalized and reported
    dup_entries = [e for d in report["duplicates"] for e in d["entries"]]
    assert "text-align" in dup_entries
    assert "fill" in dup_entries


def test_unknown_verdict_on_extension():
    report = checker.build_report(DEPARTMENT, TENANT_UNKNOWN)
    assert report["verdict"] == checker.VERDICT_UNKNOWN
    extension_diffs = [d for d in report["diffs"] if d["category"] == "extension"]
    assert {d["property"] for d in extension_diffs} == {"scroll-behavior"}


def test_loosened_verdict():
    report = checker.build_report(DEPARTMENT, TENANT_LOOSENED)
    assert report["verdict"] == checker.VERDICT_LOOSENED


def test_equal_verdict():
    report = checker.build_report(DEPARTMENT, DEPARTMENT)
    assert report["verdict"] == checker.VERDICT_EQUAL
    assert report["diffs"] == []


def test_cross_check_matches_prediction():
    report = checker.build_report(DEPARTMENT, TENANT_TIGHTENED, verify=True)
    cross = report["cross_check"]
    assert cross["ok"], cross["mismatches"]
    # the harmless 'color' property is present in department output and
    # absent from tenant output
    assert "color" in checker.observed_properties(cross["department_output"])
    assert "color" not in checker.observed_properties(cross["tenant_output"])


def test_main_exit_codes(capsys):
    assert checker.main([DEPARTMENT, TENANT_TIGHTENED]) == 0
    assert checker.main([DEPARTMENT, TENANT_UNKNOWN]) == 2
    assert checker.main([DEPARTMENT, TENANT_LOOSENED]) == 1


def test_reference_sanitize_drops_disallowed_and_at_rules():
    style = "color: red; position: absolute; width: 10px"
    out = checker.reference_sanitize(style, {"color", "width"})
    assert checker.observed_properties(out) == {"color", "width"}


@pytest.mark.skipif(not HAS_TINYCSS2, reason="real engine comparison needs tinycss2")
class TestAgainstRealCSSSanitizer:
    """With tinycss2 available, the cross-check must use the real
    CSSSanitizer and the builtin reference must agree with it."""

    @pytest.mark.parametrize(
        "style",
        [
            "color: red; float: left; background-color: blue",
            "position: absolute; width: 10px",
            "fill: red; stroke-width: 2; cursor: pointer",
            "color: red !important; text-align: center",
        ],
    )
    def test_reference_matches_real(self, style):
        from bleach.css_sanitizer import (
            ALLOWED_CSS_PROPERTIES,
            ALLOWED_SVG_PROPERTIES,
            CSSSanitizer,
        )

        allowed = ALLOWED_CSS_PROPERTIES | ALLOWED_SVG_PROPERTIES
        real = CSSSanitizer(
            allowed_css_properties=allowed, allowed_svg_properties=frozenset()
        ).sanitize_css(style)
        reference = checker.reference_sanitize(style, allowed)
        assert checker.observed_properties(real) == checker.observed_properties(reference)

    def test_cross_check_uses_real_engine(self):
        report = checker.build_report(DEPARTMENT, TENANT_TIGHTENED, verify=True)
        assert report["cross_check"]["engine"] == "bleach.CSSSanitizer"
        assert report["cross_check"]["ok"]
