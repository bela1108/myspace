import json
import re
import unicodedata

import pytest

from bleach.text_audit import (
    DEFAULT_CASES,
    FORMAT_TAGS,
    DiscardedRange,
    compare_text,
    main,
    render_markdown,
    run_audit,
    run_pipeline,
)


def _results_by_id(report):
    return {result.case.case_id: result for result in report.results}


def test_default_corpus_has_no_order_mismatch():
    report = run_audit()

    assert report.ok is True
    assert report.counts == {
        "exact": 13,
        "nfc-equivalent": 1,
        "mismatch": 0,
    }
    assert len(DEFAULT_CASES) == len(report.results)

    for result in report.results:
        assert result.reviewed.serializer_errors == () or all(
            error.startswith("Entity #") and error.endswith(" not recognized")
            for error in result.reviewed.serializer_errors
        )


def test_named_numeric_and_encoded_entities_are_decoded_in_order():
    named = run_pipeline("Caf&eacute;")
    decimal = run_pipeline("Caf&#233;")
    hexadecimal = run_pipeline("Caf&#xE9;")
    encoded_markup = run_pipeline("&lt;em&gt;x&lt;/em&gt;")

    assert named.visible_text == "Café"
    assert decimal.visible_text == "Café"
    assert hexadecimal.visible_text == "Café"
    assert named.html == "Caf&eacute;"
    assert decimal.html == "Caf&#233;"
    assert hexadecimal.html == "Caf&#xE9;"
    assert encoded_markup.visible_text == "<em>x</em>"
    assert encoded_markup.html == "&lt;em&gt;x&lt;/em&gt;"


def test_combining_marks_keep_code_point_order():
    report = run_audit()
    result = _results_by_id(report)["combining-literal-order"]
    text = result.reviewed.visible_text

    assert text == ("Cafe\u0301 Nai\u0308ve x\u0301 \u0645\u064f \u0915\u0947")
    assert text[text.index("x") + 1] == "\u0301"
    arabic_index = text.index("\u0645")
    assert text[arabic_index + 1] == "\u064f"
    devanagari_index = text.index("\u0915")
    assert text[devanagari_index + 1] == "\u0947"
    assert unicodedata.normalize("NFC", text) != text


def test_entity_and_combining_equivalence_is_reported_as_minimal_span():
    comparison = compare_text("Café", "Cafe\u0301")

    assert comparison.exact is False
    assert comparison.nfc_equivalent is True
    assert comparison.verdict == "nfc-equivalent"
    assert len(comparison.spans) == 1

    span = comparison.spans[0]
    assert (
        span.operation,
        span.expected_start,
        span.expected_end,
        span.actual_start,
        span.actual_end,
    ) == ("replace", 3, 4, 3, 5)
    assert span.expected_text == "\u00e9"
    assert span.actual_text == "e\u0301"
    assert [ord(char) for char in span.actual_text] == [0x65, 0x301]

    report = run_audit()
    result = _results_by_id(report)["combining-entity-nfc-equivalent"]
    assert result.verdict == "nfc-equivalent"
    assert result.comparison.spans[0].actual_start == 3
    assert result.comparison.spans[0].actual_end == 5

    group = next(
        group for group in report.equivalence_groups if group.group_id == "cafe-accent"
    )
    assert group.nfc_equivalent is True
    assert group.case_ids == (
        "combining-entity-nfc-equivalent",
        "entity-named-composed",
        "literal-composed",
    )


def test_order_mismatch_span_is_locatable():
    comparison = compare_text("ab", "acb")

    assert comparison.verdict == "mismatch"
    assert len(comparison.spans) == 1
    span = comparison.spans[0]
    assert span.operation == "insert"
    assert (span.expected_start, span.expected_end) == (1, 1)
    assert (span.actual_start, span.actual_end) == (1, 2)
    assert span.actual_text == "c"


@pytest.mark.parametrize(
    "case_id, expected",
    [
        (
            "whitespace-inline-preserved",
            "a  b\t c\n d x  y",
        ),
        ("whitespace-nbsp-entity", "A\u00a0B\u00a0C"),
        ("whitespace-pre-preserved", "line1\n  line2\tkeep"),
        ("whitespace-block-newlines", "First\nSecond\nThird"),
    ],
)
def test_whitespace_rules_remain_distinct(case_id, expected):
    result = _results_by_id(run_audit())[case_id]

    assert result.reviewed.visible_text == expected
    if case_id != "whitespace-nbsp-entity":
        assert "\u00a0" not in result.reviewed.visible_text
    else:
        assert result.reviewed.visible_text != "A B C"


def test_block_stripping_uses_bleach_newline_rule():
    result = _results_by_id(run_audit())["whitespace-block-newlines"]

    assert result.reviewed.html == "First\nSecond\nThird"
    assert result.native_strip.html == result.reviewed.html


def test_comment_range_is_recorded_and_removed():
    result = _results_by_id(run_audit())["discard-comment-range"]

    assert result.reviewed.html == "BeforeAfter <em>keep</em>"
    assert result.reviewed.visible_text == "BeforeAfter keep"
    assert result.reviewed.discarded_ranges == (
        DiscardedRange("comment", "comment", " review note "),
    )


def test_script_and_style_ranges_are_explicitly_discarded():
    result = _results_by_id(run_audit())["discard-script-style-ranges"]

    assert result.reviewed.html == "BeforeMiddleAfter<em>ok</em>"
    assert result.reviewed.visible_text == "BeforeMiddleAfterok"
    assert result.reviewed.discarded_ranges == (
        DiscardedRange("element", "script", "alert(1)"),
        DiscardedRange("element", "style", "body{color:red}"),
    )
    assert "alert(1)" not in result.reviewed.html
    assert "color:red" not in result.reviewed.html

    assert result.native_strip.visible_text == (
        "Beforealert(1)Middlebody{color:red}Afterok"
    )


def test_only_approved_format_tags_are_serialized():
    result = _results_by_id(run_audit())["format-allowlist"]

    assert result.reviewed.html == ("<em>Bonjour</em><strong>monde</strong>")
    assert "title" not in result.reviewed.html
    assert "lang" not in result.reviewed.html

    tag_names = set(re.findall(r"</?([A-Za-z][A-Za-z0-9]*)", result.reviewed.html))
    assert tag_names <= FORMAT_TAGS


def test_markdown_report_gives_reviewer_locations():
    report = run_audit()
    markdown = render_markdown(report)

    assert "# Multilingual markup text-fidelity review" in markdown
    assert "entity-equivalence" in markdown
    assert "combining-order" in markdown
    assert "whitespace" in markdown
    assert "explicit-discard" in markdown
    assert "[3:4]" in markdown
    assert "[3:5]" in markdown
    assert "U+0301" in markdown
    assert "`discard-script-style-ranges`" in markdown
    assert "Native Bleach `strip=True` projection" in markdown


def test_cli_json_and_markdown_outputs(tmp_path, capsys):
    assert main(["--format", "json"]) == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert payload["counts"]["mismatch"] == 0
    assert len(payload["results"]) == len(DEFAULT_CASES)

    report_path = tmp_path / "review.md"
    assert main(["--format", "markdown", "--output", str(report_path)]) == 0
    report_text = report_path.read_text(encoding="utf-8")
    assert "Locatable differences" in report_text
    assert "discard-script-style-ranges" in report_text

    assert main(["--strict-exact", "--format", "markdown"]) == 1


def test_compare_text_reports_exact_match_without_spans():
    comparison = compare_text("multi語言", "multi語言")

    assert comparison.verdict == "exact"
    assert comparison.exact is True
    assert comparison.nfc_equivalent is True
    assert comparison.spans == ()
