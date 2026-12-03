"""Tests for the offline change rehearsal and layered config provenance."""

import json
from pathlib import Path
from textwrap import dedent

import pytest

from sigma.processing.pipeline import ProcessingPipeline
from sigma.processing.rehearsal import (
    AuditedVocabulary,
    ChangeRehearsal,
    ConfigLayer,
    build_pipeline_collecting,
    main as rehearsal_main,
    merge_config_layers,
    rehearse_files,
    rehearse_layers,
)
from sigma.rule import SigmaRule

FIXTURE_DIR = Path(__file__).parent / "files" / "rehearsal"
SHARED_CONFIG = FIXTURE_DIR / "shared-base.yml"
SITE_CONFIG = FIXTURE_DIR / "site-override.yml"
REGIONAL_RULE = FIXTURE_DIR / "regional-rule.yml"


@pytest.fixture(scope="module")
def rehearsal_report():
    return rehearse_files([SHARED_CONFIG, SITE_CONFIG], REGIONAL_RULE)


def test_canonical_two_configs_and_rule_reproduce_override_order(rehearsal_report):
    report = rehearsal_report

    assert [layer.source for layer in report.layers] == [
        "shared-base.yml",
        "site-override.yml",
    ]

    hostname = [record for record in report.field_replacements if record.field == "Hostname"]
    assert len(hostname) == 1
    assert hostname[0].targets == ["host.alias"]
    assert hostname[0].source is not None
    assert hostname[0].source.source == "site-override.yml"
    assert hostname[0].source.pointer == ('transformations[0].mapping["Hostname"]')

    field_targets = {record.field: record.targets for record in report.field_replacements}
    assert field_targets["User"] == ["user.name"]
    assert field_targets["ProcessName"] == ["process.name"]

    resolution = next(
        item
        for item in report.name_resolutions
        if item.kind == "mapping_key" and item.name == "Hostname"
    )
    assert [candidate.source for candidate in resolution.candidates] == [
        "shared-base.yml",
        "site-override.yml",
    ]
    assert resolution.effective.source == "site-override.yml"
    assert resolution.effective.pointer == 'transformations[0].mapping["Hostname"]'

    name_resolution = next(item for item in report.name_resolutions if item.kind == "pipeline_name")
    assert name_resolution.name == "regional-vocab-pipeline"
    assert name_resolution.effective.source == "site-override.yml"


def test_merged_pipeline_applies_the_winning_override_to_a_rule_copy():
    merge = merge_config_layers([SHARED_CONFIG, SITE_CONFIG])
    pipeline, issues = build_pipeline_collecting(
        merge.config, position_sources=merge.position_sources
    )
    assert pipeline is not None
    assert [issue.code for issue in issues] == ["processing_item_build_error"]

    rule = SigmaRule.from_yaml(REGIONAL_RULE.read_text(encoding="utf-8"))
    pipeline.apply(rule)

    selection = rule.detection.detections["selection"]
    fields = {item.field for item in selection.detection_items}
    assert "host.alias" in fields
    assert "host.name" not in fields
    assert "user.name" in fields
    assert "process.name" in fields


def test_referenced_lookup_tables_keep_only_used_entries(rehearsal_report):
    tables = {
        (table.transformation_type, table.table_id): table
        for table in rehearsal_report.lookup_tables
    }
    field_table = tables[("field_name_mapping", "shared-field-map")]
    assert {entry.key for entry in field_table.entries} == {
        "Hostname",
        "User",
        "ProcessName",
    }
    hostname_entry = next(entry for entry in field_table.entries if entry.key == "Hostname")
    assert hostname_entry.targets == ["host.alias"]
    assert hostname_entry.source is not None
    assert hostname_entry.source.source == "site-override.yml"
    assert "SiteField" in field_table.declared_keys

    value_table = tables[("map_string", "shared-value-map")]
    assert {entry.key for entry in value_table.entries} == {"Critical"}
    critical_entry = next(entry for entry in value_table.entries if entry.key == "Critical")
    assert critical_entry.targets == ["crit"]
    assert critical_entry.source is not None
    assert critical_entry.source.pointer == 'transformations[1].mapping["Critical"]'

    value_record = next(
        record for record in rehearsal_report.value_replacements if record.lookup_key == "Critical"
    )
    assert value_record.input == "Critical"
    assert value_record.outputs == ["crit"]


def test_condition_name_mapping_records_names_types_and_references(rehearsal_report):
    assert len(rehearsal_report.condition_name_mappings) == 1
    mapping = rehearsal_report.condition_name_mappings[0]
    assert mapping.item_id == "shared-field-map"
    assert mapping.group == "rule"
    assert mapping.expression == "win_logsource"
    assert len(mapping.bindings) == 1
    binding = mapping.bindings[0]
    assert binding.name == "win_logsource"
    assert binding.condition_type == "logsource"
    assert binding.referenced is True
    assert binding.definition == {"type": "logsource", "product": "windows"}
    assert binding.source is not None
    assert binding.source.source == "site-override.yml"


def test_invalid_configs_are_recorded_with_locations(rehearsal_report):
    vocabulary_issues = [
        issue for issue in rehearsal_report.invalid_configs if issue.code == "vocabulary_violation"
    ]
    assert len(vocabulary_issues) == 1
    assert vocabulary_issues[0].source == "site-override.yml"
    assert vocabulary_issues[0].pointer == 'transformations[0].mapping["ForbiddenField"]'
    assert "audited vocabulary" in vocabulary_issues[0].message

    build_issues = [
        issue
        for issue in rehearsal_report.invalid_configs
        if issue.code == "processing_item_build_error"
    ]
    assert len(build_issues) == 1
    assert build_issues[0].source == "site-override.yml"
    assert build_issues[0].pointer == "transformations[2]"
    assert "not_a_real_condition_type" in build_issues[0].message

    assert rehearsal_report.ok is False


def test_backend_differences_use_unified_taxonomy(rehearsal_report):
    differences = {item.backend: item for item in rehearsal_report.backend_differences}
    assert set(differences) == {"elasticsearch", "splunk"}
    elastic = differences["elasticsearch"]
    assert elastic.effective is False
    assert elastic.status == "dropped_by_later_layer"
    assert [ref.source for ref in elastic.declared_in] == ["shared-base.yml"]
    assert elastic.effective_source is not None
    assert elastic.effective_source.source == "site-override.yml"

    splunk = differences["splunk"]
    assert splunk.effective is True
    assert [ref.source for ref in splunk.declared_in] == ["shared-base.yml", "site-override.yml"]

    categories = {table.category for table in rehearsal_report.lookup_tables}
    assert categories == {"field_replacement", "value_replacement"}


def test_short_report_is_short_and_names_approval_entry(rehearsal_report):
    short = rehearsal_report.short_report()
    lines = short.splitlines()
    assert len(lines) <= 7
    assert "离线变更预演" in lines[0]
    assert rehearsal_report.approval_entry is not None
    assert rehearsal_report.approval_entry.source == "site-override.yml"
    assert "Hostname" in rehearsal_report.approval_entry.pointer
    assert "批准改变入口" in short
    assert 'mapping["Hostname"]' in short
    assert "无效配置" in short
    assert "ForbiddenField" in short


def test_report_is_json_serializable(rehearsal_report):
    payload = json.loads(rehearsal_report.to_json())
    assert payload["approval_entry"]["source"] == "site-override.yml"
    assert payload["summary"]["field_replacements"] == 3
    assert payload["summary"]["invalid_configs"] == 2
    assert payload["summary"]["effective_overrides"] >= 3


def test_original_rule_is_not_mutated_by_rehearsal():
    rule = SigmaRule.from_yaml(REGIONAL_RULE.read_text(encoding="utf-8"))
    before = rule.to_dict()
    rehearse_files([SHARED_CONFIG, SITE_CONFIG], REGIONAL_RULE)
    assert rule.to_dict() == before
    first_item = rule.detection.detections["selection"].detection_items[0]
    assert first_item.field == "Hostname"


def test_pipeline_rehearse_method_does_not_mutate_rule():
    pipeline_yaml = dedent("""
        name: inline-rehearsal-pipeline
        transformations:
          - id: inline-field-map
            type: field_name_mapping
            mapping:
              Hostname: host.name
        """)
    pipeline = ProcessingPipeline.from_yaml(pipeline_yaml)
    rule = SigmaRule.from_yaml(REGIONAL_RULE.read_text(encoding="utf-8"))

    report = pipeline.rehearse(rule)

    hostname = [record for record in report.field_replacements if record.field == "Hostname"]
    assert hostname[0].targets == ["host.name"]
    assert rule.detection.detections["selection"].detection_items[0].field == "Hostname"

    # Probes are removed after the dry run; the pipeline still applies normally.
    pipeline.apply(rule)
    assert rule.detection.detections["selection"].detection_items[0].field == "host.name"


def test_inline_unknown_transformation_is_collected_as_invalid():
    layer = ConfigLayer.from_yaml(
        dedent("""
            name: inline-invalid
            transformations:
              - id: broken-item
                type: does_not_exist
                some_param: value
            """),
        source="inline-invalid.yml",
    )
    report = rehearse_layers([layer], rule=None)
    assert any(
        issue.code == "processing_item_build_error" and "does_not_exist" in issue.message
        for issue in report.invalid_configs
    )
    assert report.lookup_tables == []
    assert report.condition_name_mappings == []


def test_vocabulary_rejects_out_of_scope_override_without_layers_vocab():
    shared = ConfigLayer.from_yaml(
        dedent("""
            transformations:
              - id: vocab-field-map
                type: field_name_mapping
                mapping:
                  AllowedField: allowed.target
            """),
        source="shared.yml",
        order=0,
    )
    site = ConfigLayer.from_yaml(
        dedent("""
            transformations:
              - id: vocab-field-map
                type: field_name_mapping
                mapping:
                  AllowedField: allowed.override
                  RogueField: rogue.target
            """),
        source="site.yml",
        order=1,
    )
    vocabulary = AuditedVocabulary(
        name="test-vocab",
        fields=frozenset({"AllowedField"}),
    )
    merge = merge_config_layers([shared, site], vocabulary)
    assert merge.config["transformations"][0]["mapping"] == {"AllowedField": "allowed.override"}
    assert [issue.code for issue in merge.issues] == ["vocabulary_violation"]
    assert "RogueField" in merge.issues[0].pointer
    resolution = next(item for item in merge.resolutions if item.name == "AllowedField")
    assert resolution.effective.source == "site.yml"


def test_cli_short_report(capsys, monkeypatch):
    exit_code = rehearsal_main([str(SHARED_CONFIG), str(SITE_CONFIG), "--rule", str(REGIONAL_RULE)])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "批准改变入口" in captured.out
    assert "site-override.yml" in captured.out


def test_cli_json_output(capsys):
    exit_code = rehearsal_main(
        [str(SHARED_CONFIG), str(SITE_CONFIG), "--rule", str(REGIONAL_RULE), "--json"]
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["summary"]["layers"] == 2


def test_change_rehearsal_can_be_used_directly():
    pipeline = ProcessingPipeline(
        items=[],
        name="empty-pipeline",
    )
    rule = SigmaRule.from_yaml(REGIONAL_RULE.read_text(encoding="utf-8"))
    report = ChangeRehearsal(pipeline).run(rule)
    assert report.field_replacements == []
    assert report.lookup_tables == []
    assert report.approval_entry is None
