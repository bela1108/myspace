import json

import pytest

from announcement_audit.audit import (
    EVIDENCE_CONFIG_MISSING,
    EVIDENCE_PUBLISHED_ONLY,
    EVIDENCE_RECREATABLE,
    RENDER_CHANGED,
    RENDER_EQUIVALENT,
    RENDER_UNKNOWN,
    audit_record,
    audit_records,
    canonical_html,
    load_records,
    render_view,
)
from announcement_audit.cli import main
from announcement_audit.report import render_markdown


RECORDS_PATH = "announcement_audit/data/announcement_records.json"
COLLAPSED_SECRETS = (
    "ROLLBACK-KEY-9F8E",
    "INTERNAL-TOKEN-7771",
    "TRACE-5523",
    "javascript:alert(1)",
)


def test_canonical_html_normalizes_quotes_but_keeps_comments():
    html = "<a href='https://example.com' title='t'>label</a>"
    canonical = canonical_html(html)
    assert canonical == '<a href="https://example.com" title="t">label</a>'
    assert canonical_html(canonical) == canonical


def test_render_view_ignores_comments_but_keeps_functional_attributes():
    view = render_view(
        '<!-- note --><a href="https://example.com" data-id="x">label</a>'
    )
    assert ("element", "a", (("href", "https://example.com"),)) in view
    assert not any(token == ("text", " note ") for token in view)
    assert all("data-id" not in str(token) for token in view)


def test_visible_text_excludes_non_rendering_element_contents():
    record = {
        "record_id": "rendering-only",
        "source_html": "<style>.secret{}</style><script>secret()</script><p>公开字符</p>",
        "published_html": "<style>.secret{}</style><script>secret()</script><p>公开字符</p>",
        "cleaning_config": {
            "tags": ["p"],
            "attributes": {},
            "protocols": ["http", "https"],
            "strip": True,
            "strip_comments": True,
        },
    }
    result = audit_record(record)

    assert result["published_visible_text"] == "公开字符"
    assert ".secret{}" not in json.dumps(result, ensure_ascii=False)
    assert "secret()" not in json.dumps(result, ensure_ascii=False)


def test_fixture_has_one_complete_and_one_collapsed_record():
    records = load_records(RECORDS_PATH)
    assert len(records) == 2
    assert records[0]["source_html"] is not None
    assert records[1]["source_html"] is None


def test_recreatable_record_gets_complete_render_conclusion():
    record = load_records(RECORDS_PATH)[0]
    result = audit_record(record)

    assert result["evidence_state"] == EVIDENCE_RECREATABLE
    assert result["complete_conclusion"] is True
    assert result["render_classification"] == RENDER_CHANGED
    assert result["recleaned_matches_published_bytes"] is False
    assert result["recleaned_matches_published_render"] is True
    assert "href" in result["sanitization_changes"]["removed_attribute_names"]
    assert result["sanitization_changes"]["removed_comment_count"] == 1


def test_collapsed_record_only_reviews_published_copy():
    record = load_records(RECORDS_PATH)[1]
    result = audit_record(record)

    assert result["evidence_state"] == EVIDENCE_PUBLISHED_ONLY
    assert result["complete_conclusion"] is False
    assert result["render_classification"] == RENDER_UNKNOWN
    assert result["published_links"] == [
        "https://announce.example.com/old/2024-03"
    ]
    assert "维护公告" in result["published_visible_text"]
    assert "source_sha256" not in result


def test_missing_config_is_a_distinct_incomplete_state():
    record = {
        "record_id": "missing-config",
        "source_html": "<p>source</p>",
        "published_html": "<p>source</p>",
        "cleaning_config": {"tags": ["p"]},
    }
    result = audit_record(record)

    assert result["evidence_state"] == EVIDENCE_CONFIG_MISSING
    assert result["complete_conclusion"] is False
    assert result["render_classification"] == RENDER_UNKNOWN
    assert "source_sha256" in result


def test_render_equivalent_classification_ignores_serialization_surface():
    record = {
        "record_id": "equivalent",
        "source_html": '<p class="note">hello</p>',
        "published_html": "<!-- snapshot --><p class='note'>hello</p>",
        "cleaning_config": {
            "tags": ["p"],
            "attributes": {"p": ["class"]},
            "protocols": ["http", "https"],
            "strip": True,
            "strip_comments": True,
        },
    }
    result = audit_record(record)

    assert result["evidence_state"] == EVIDENCE_RECREATABLE
    assert result["render_classification"] == RENDER_EQUIVALENT
    assert result["recleaned_matches_published_bytes"] is False
    assert result["recleaned_matches_published_render"] is True


def test_report_never_republishes_collapsed_source_material(tmp_path):
    records = load_records(RECORDS_PATH)
    audit = audit_records(records)
    markdown = render_markdown(audit, RECORDS_PATH)
    json_text = json.dumps(audit, ensure_ascii=False, sort_keys=True)

    for secret in COLLAPSED_SECRETS:
        assert secret not in markdown
        assert secret not in json_text

    # Ordinary visible characters and public links remain checkable.
    assert "维护公告" in markdown
    assert "https://announce.example.com/old/2024-03" in markdown


def test_cli_outputs_are_deterministic(tmp_path):
    json_one = tmp_path / "one.json"
    markdown_one = tmp_path / "one.md"
    json_two = tmp_path / "two.json"
    markdown_two = tmp_path / "two.md"

    assert main([
        "--input", RECORDS_PATH,
        "--json-output", str(json_one),
        "--markdown-output", str(markdown_one),
    ]) == 0
    assert main([
        "--input", RECORDS_PATH,
        "--json-output", str(json_two),
        "--markdown-output", str(markdown_two),
    ]) == 0

    assert json_one.read_text(encoding="utf-8") == json_two.read_text(encoding="utf-8")
    assert (
        markdown_one.read_text(encoding="utf-8")
        == markdown_two.read_text(encoding="utf-8")
    )


def test_audit_records_summarizes_evidence_and_render_states():
    audit = audit_records(load_records(RECORDS_PATH))
    assert audit["evidence_summary"] == {
        "published_only": 1,
        "recreatable": 1,
    }
    assert audit["render_summary"] == {
        "render_changed": 1,
        "render_unknown": 1,
    }
    assert audit["tool"]["name"] == "bleach"


def test_only_evidence_complete_record_receives_full_conclusion():
    results = audit_records(load_records(RECORDS_PATH))["results"]

    complete = [result for result in results if result["complete_conclusion"]]
    incomplete = [result for result in results if not result["complete_conclusion"]]

    assert len(complete) == 1
    assert complete[0]["record_id"] == "ann-2024-03-complete"
    assert len(incomplete) == 1
    assert incomplete[0]["record_id"] == "ann-2024-03-source-collapsed"


@pytest.mark.parametrize("secret", COLLAPSED_SECRETS)
def test_individual_collapsed_tokens_are_absent_from_outputs(secret):
    audit = audit_records(load_records(RECORDS_PATH))
    assert secret not in json.dumps(audit, ensure_ascii=False)
    assert secret not in render_markdown(audit, RECORDS_PATH)
