"""Tests for the endpoint-by-endpoint release verification (publish check).

The scenario models a main site (主站) and a sub-site (分站) that use different
field mappings. Rules compile on both endpoints, but only the main site has the
verified field catalogue and external evidence required for review. The release
check must record verified fields, pipeline scope and evidence, report each
endpoint's coverage, keep the input-less endpoint explicitly pending review and
gate rule package approval on every endpoint.
"""

import json
from pathlib import Path

import pytest
import yaml

from sigma.backends.test import TextQueryTestBackend
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaReleaseApprovalError
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.release import (
    EndpointStatus,
    EndpointTarget,
    EvidenceKind,
    ExternalEvidence,
    FieldStatus,
    PackageStatus,
    ReleaseVerifier,
    verify_release,
)
from sigma.release_check import (
    ReleaseChecker,
    SiteEndpoint,
    verify_publish,
)

MAIN_MAPPING = {
    "User": "main_user",
    "Image": "main_image",
    "DestinationHostname": "main_dst_host",
}
SUB_MAPPING = {
    "User": "sub_account",
    "Image": "sub_exe_path",
    "DestinationHostname": "sub_destination",
}
MAIN_CATALOG = ["main_user", "main_image", "main_dst_host", "CommandLine", "Initiated"]
SUB_CATALOG = ["sub_account", "sub_exe_path", "sub_destination", "CommandLine", "Initiated"]

RULE_PACKAGE_YAML = """
title: Main site suspicious process
id: 11111111-1111-4111-8111-111111111111
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: "cmd.exe"
    CommandLine|contains: "whoami"
    User: "admin"
  condition: selection
fields:
  - User
  - Image
---
title: Sub site lateral connection
id: 22222222-2222-4222-8222-222222222222
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    DestinationHostname|endswith: ".evil.example"
    Initiated: true
  keyword:
    - "mimikatz"
  condition: selection or keyword
fields:
  - DestinationHostname
"""

RULE_A_ID = "11111111-1111-4111-8111-111111111111"
RULE_B_ID = "22222222-2222-4222-8222-222222222222"


def make_pipeline(mapping: dict[str, str], name: str, item_id: str) -> ProcessingPipeline:
    return ProcessingPipeline(
        name=name,
        items=[
            ProcessingItem(
                FieldMappingTransformation(dict(mapping)),
                identifier=item_id,
            )
        ],
    )


@pytest.fixture
def main_backend() -> TextQueryTestBackend:
    return TextQueryTestBackend(
        make_pipeline(MAIN_MAPPING, "main-site-field-map", "main-field-map")
    )


@pytest.fixture
def sub_backend() -> TextQueryTestBackend:
    return TextQueryTestBackend(make_pipeline(SUB_MAPPING, "sub-site-field-map", "sub-field-map"))


@pytest.fixture
def main_evidence() -> ExternalEvidence:
    return ExternalEvidence(
        title="主站日志字段字典 2026.11",
        kind=EvidenceKind.FIELD_DICTIONARY.value,
        reference="field-dictionaries/main-site.yaml",
        summary="主站 SIEM 实际摄入字段清单",
        provider="平台运维组",
        checksum="sha256:main-dictionary",
        fields=["User", "Image", "CommandLine", "DestinationHostname", "Initiated"],
    )


def main_endpoint(
    main_backend: TextQueryTestBackend, main_evidence: ExternalEvidence
) -> EndpointTarget:
    return EndpointTarget(
        name="main",
        label="主站",
        backend=main_backend,
        field_mapping=MAIN_MAPPING,
        known_fields=MAIN_CATALOG,
        evidence=[main_evidence],
    )


def sub_endpoint_without_inputs(sub_backend: TextQueryTestBackend) -> EndpointTarget:
    return EndpointTarget(
        name="sub",
        label="分站",
        backend=sub_backend,
        field_mapping=SUB_MAPPING,
    )


def test_both_endpoints_convert_and_report_distinct_coverage(
    main_backend: TextQueryTestBackend, sub_backend: TextQueryTestBackend
) -> None:
    main = EndpointTarget(
        name="main",
        label="主站",
        backend=main_backend,
        field_mapping=MAIN_MAPPING,
        known_fields=MAIN_CATALOG,
    )
    sub = EndpointTarget(
        name="sub",
        label="分站",
        backend=sub_backend,
        field_mapping=SUB_MAPPING,
        known_fields=SUB_CATALOG,
    )

    report = verify_release(RULE_PACKAGE_YAML, [main, sub], package_name="myspace-pack")

    assert report.status == PackageStatus.APPROVED.value
    assert report.can_approve is True
    assert [endpoint.endpoint for endpoint in report.endpoints] == ["main", "sub"]

    main_report = report.endpoint("main")
    sub_report = report.endpoint("sub")
    assert main_report is not None and sub_report is not None

    expected_targets = {
        "main": {"main_user", "main_image", "main_dst_host"},
        "sub": {"sub_account", "sub_exe_path", "sub_destination"},
    }
    for endpoint_report in (main_report, sub_report):
        coverage = endpoint_report.coverage
        assert coverage.total_rules == 2
        assert coverage.converted_rules == 2
        assert coverage.failed_rules == 0
        assert coverage.converted_rule_ids == [RULE_A_ID, RULE_B_ID]
        assert coverage.rule_coverage_ratio == 1.0
        assert coverage.total_source_fields == 5
        assert coverage.mapped_fields == 3
        assert coverage.verified_fields == 5
        assert coverage.field_verification_ratio == 1.0
        assert coverage.total_queries >= 2
        assert expected_targets[endpoint_report.endpoint].issubset(set(coverage.target_fields))

    main_queries = " ".join(
        query for record in main_report.rule_records for query in record.queries
    )
    sub_queries = " ".join(query for record in sub_report.rule_records for query in record.queries)
    assert "main_user" in main_queries and "main_image" in main_queries
    assert "sub_account" in sub_queries and "sub_exe_path" in sub_queries
    assert "main_user" not in sub_queries
    assert "sub_account" not in main_queries


def test_main_passes_but_inputless_subsite_is_pending_review(
    main_backend: TextQueryTestBackend,
    sub_backend: TextQueryTestBackend,
    main_evidence: ExternalEvidence,
) -> None:
    main = main_endpoint(main_backend, main_evidence)
    sub = sub_endpoint_without_inputs(sub_backend)

    report = ReleaseVerifier(
        [main, sub], package_name="myspace-pack", package_version="1.4.0"
    ).verify(SigmaCollection.from_yaml(RULE_PACKAGE_YAML))

    assert report.package.name == "myspace-pack"
    assert report.package.version == "1.4.0"
    assert report.status == PackageStatus.PENDING_REVIEW.value
    assert report.can_approve is False

    main_report = report.endpoint("main")
    sub_report = report.endpoint("sub")
    assert main_report is not None and sub_report is not None

    assert main_report.status == EndpointStatus.PASSED.value
    assert main_report.status_label == "核查通过"
    assert main_report.can_approve is True
    assert main_report.coverage.converted_rules == 2
    assert main_report.coverage.verified_fields == 5

    user_check = next(check for check in main_report.field_checks if check.source_field == "User")
    assert user_check.target_fields == ["main_user"]
    assert user_check.status == FieldStatus.VERIFIED.value
    assert user_check.mapping_source == "pipeline_tracking"
    assert RULE_A_ID in user_check.rule_ids
    assert user_check.evidence_ids == ["main-evidence-1"]

    assert len(main_report.evidence) == 1
    assert main_report.evidence[0].kind == EvidenceKind.FIELD_DICTIONARY.value
    assert main_report.pipeline_scope is not None
    assert main_report.pipeline_scope.name == "main-site-field-map"
    assert main_report.pipeline_scope.backend_name == "Test backend"
    assert main_report.pipeline_scope.declared_field_mappings["User"] == ["main_user"]
    scope_item = main_report.pipeline_scope.items[0]
    assert scope_item.identifier == "main-field-map"
    assert scope_item.transformation == "FieldMappingTransformation"
    assert scope_item.mapping is not None and scope_item.mapping["Image"] == ["main_image"]
    assert set(scope_item.applied_rule_ids) == {RULE_A_ID, RULE_B_ID}

    assert sub_report.status == EndpointStatus.PENDING_REVIEW.value
    assert sub_report.status_label == "留待复核"
    assert sub_report.can_approve is False
    assert {"field_catalog", "field_attestation", "external_evidence"}.issubset(
        set(sub_report.missing_inputs)
    )
    assert any("留待复核" in reason for reason in sub_report.review_reasons)
    assert sub_report.coverage.converted_rules == 2
    assert sub_report.coverage.verified_fields == 0
    sub_user = next(check for check in sub_report.field_checks if check.source_field == "User")
    assert sub_user.target_fields == ["sub_account"]
    assert sub_user.status == FieldStatus.MAPPED.value

    with pytest.raises(SigmaReleaseApprovalError) as exc_info:
        report.approve(approver="reviewer@example.com")
    assert exc_info.value.report is report

    approval = report.approve(approver="reviewer@example.com", strict=False)
    assert approval.approved is False
    assert approval.status == PackageStatus.PENDING_REVIEW.value
    assert approval.approver == "reviewer@example.com"
    assert len(approval.endpoints) == 2
    sub_decision = next(item for item in approval.endpoints if item["endpoint"] == "sub")
    assert sub_decision["status"] == EndpointStatus.PENDING_REVIEW.value
    assert sub_decision["missing_inputs"]
    assert len(approval.report_digest or "") == 64


def test_subsite_completed_inputs_allows_approval_with_signoff(
    main_backend: TextQueryTestBackend,
    sub_backend: TextQueryTestBackend,
    main_evidence: ExternalEvidence,
) -> None:
    main = main_endpoint(main_backend, main_evidence)
    sub = EndpointTarget(
        name="sub",
        label="分站",
        backend=sub_backend,
        field_mapping=SUB_MAPPING,
        known_fields=SUB_CATALOG,
        evidence=[
            ExternalEvidence(
                title="分站字段字典",
                kind=EvidenceKind.FIELD_DICTIONARY.value,
                reference="field-dictionaries/sub-site.yaml",
            )
        ],
    )

    report = verify_release(RULE_PACKAGE_YAML, [main, sub])
    assert report.status == PackageStatus.APPROVED.value

    approval = report.approve(approver="release-manager", note="主站/分站逐端核对完成")
    assert approval.approved is True
    assert approval.approver == "release-manager"
    assert approval.note == "主站/分站逐端核对完成"
    assert all(item["can_approve"] for item in approval.endpoints)
    assert report.approval is approval


def test_conversion_failure_makes_endpoint_failed_and_package_rejected() -> None:
    failing_pipeline = ProcessingPipeline(
        name="strict-empty-map",
        items=[
            ProcessingItem(
                FieldMappingTransformation({}, strict=True),
                identifier="strict-empty-mapping",
            )
        ],
    )
    backend = TextQueryTestBackend(failing_pipeline)
    endpoint = EndpointTarget(
        name="broken",
        label="故障端",
        backend=backend,
        known_fields=["User"],
    )

    report = verify_release(RULE_PACKAGE_YAML, [endpoint])
    endpoint_report = report.endpoint("broken")
    assert endpoint_report is not None
    assert endpoint_report.status == EndpointStatus.FAILED.value
    assert endpoint_report.status_label == "核查不通过"
    assert endpoint_report.can_approve is False
    assert endpoint_report.coverage.converted_rules == 0
    assert endpoint_report.coverage.failed_rules == 2
    assert endpoint_report.conversion_errors
    assert any("strict" in issue or "转换失败" in issue for issue in endpoint_report.issues)
    assert report.status == PackageStatus.REJECTED.value

    with pytest.raises(SigmaReleaseApprovalError):
        report.approve()


def test_unknown_catalog_target_is_failed() -> None:
    backend = TextQueryTestBackend(make_pipeline(MAIN_MAPPING, "main-map", "main-field-map"))
    endpoint = EndpointTarget(
        name="main",
        backend=backend,
        field_mapping=MAIN_MAPPING,
        known_fields=["completely_different_field"],
    )

    report = verify_release(
        """
title: One rule
logsource: {category: process_creation}
detection:
  selection:
    User: admin
  condition: selection
fields:
  - User
""",
        [endpoint],
    )
    endpoint_report = report.endpoint("main")
    assert endpoint_report is not None
    assert endpoint_report.status == EndpointStatus.FAILED.value
    user_check = next(
        check for check in endpoint_report.field_checks if check.source_field == "User"
    )
    assert user_check.status == FieldStatus.UNKNOWN_TARGET.value
    assert any("字段字典" in issue for issue in user_check.issues)
    assert report.status == PackageStatus.REJECTED.value


def test_endpoint_without_backend_is_explicitly_pending() -> None:
    endpoint = EndpointTarget(name="sub", label="分站")
    report = verify_release(RULE_PACKAGE_YAML, [endpoint])
    endpoint_report = report.endpoint("sub")
    assert endpoint_report is not None
    assert endpoint_report.status == EndpointStatus.PENDING_REVIEW.value
    assert endpoint_report.missing_inputs == ["backend"]
    assert endpoint_report.coverage.total_rules == 2
    assert any("留待复核" in reason for reason in endpoint_report.review_reasons)
    assert report.status == PackageStatus.PENDING_REVIEW.value


def test_required_input_gate_blocks_approval_even_when_fields_verified(
    main_backend: TextQueryTestBackend,
) -> None:
    endpoint = EndpointTarget(
        name="main",
        backend=main_backend,
        field_mapping=MAIN_MAPPING,
        known_fields=MAIN_CATALOG,
        required_inputs=["external_evidence"],
    )
    report = verify_release(RULE_PACKAGE_YAML, [endpoint])
    endpoint_report = report.endpoint("main")
    assert endpoint_report is not None
    assert endpoint_report.coverage.verified_fields == 5
    assert endpoint_report.status == EndpointStatus.PENDING_REVIEW.value
    assert "external_evidence" in endpoint_report.missing_inputs
    assert any("批准所要求的输入" in reason for reason in endpoint_report.review_reasons)


def test_keyword_detection_is_recorded_but_not_counted_as_field(
    sub_backend: TextQueryTestBackend,
) -> None:
    endpoint = EndpointTarget(
        name="sub",
        backend=sub_backend,
        field_mapping=SUB_MAPPING,
        known_fields=SUB_CATALOG,
    )
    report = verify_release(RULE_PACKAGE_YAML, [endpoint])
    endpoint_report = report.endpoint("sub")
    assert endpoint_report is not None
    keyword_check = next(check for check in endpoint_report.field_checks if check.is_keyword)
    assert keyword_check.source_field is None
    assert keyword_check.status == FieldStatus.KEYWORD.value
    assert endpoint_report.coverage.total_source_fields == 5


def test_original_rule_collection_is_not_mutated(
    main_backend: TextQueryTestBackend, sub_backend: TextQueryTestBackend
) -> None:
    collection = SigmaCollection.from_yaml(RULE_PACKAGE_YAML)
    original_user_fields = [
        item.field
        for rule in collection.rules
        for detection in rule.detection.detections.values()
        for item in detection.detection_items
        if hasattr(item, "field")
    ]
    assert "User" in original_user_fields
    assert "main_user" not in original_user_fields
    assert "sub_account" not in original_user_fields

    report = verify_release(
        collection,
        [
            EndpointTarget(name="main", backend=main_backend, known_fields=MAIN_CATALOG),
            EndpointTarget(name="sub", backend=sub_backend, known_fields=SUB_CATALOG),
        ],
    )
    assert report.can_approve is True

    for rule in collection.rules:
        assert rule._conversion_result is None
    after_fields = [
        item.field
        for rule in collection.rules
        for detection in rule.detection.detections.values()
        for item in detection.detection_items
        if hasattr(item, "field")
    ]
    assert "User" in after_fields
    assert "main_user" not in after_fields
    assert "sub_account" not in after_fields


def test_report_serializes_to_json_and_yaml(tmp_path: Path) -> None:
    main_backend = TextQueryTestBackend(
        make_pipeline(MAIN_MAPPING, "main-site-field-map", "main-field-map")
    )
    sub_backend = TextQueryTestBackend(
        make_pipeline(SUB_MAPPING, "sub-site-field-map", "sub-field-map")
    )
    report = verify_release(
        RULE_PACKAGE_YAML,
        [
            EndpointTarget(
                name="main", label="主站", backend=main_backend, known_fields=MAIN_CATALOG
            ),
            EndpointTarget(name="sub", label="分站", backend=sub_backend),
        ],
    )

    payload = report.to_dict()
    assert payload["schema_version"] == "1.0"
    json_text = report.to_json()
    assert json.loads(json_text)["endpoints"][1]["status"] == "pending_review"

    json_path = report.write(tmp_path / "release-report.json")
    json_payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert json_payload["schema_version"] == "1.0"
    assert len(json_payload["endpoints"]) == 2

    yaml_text = report.to_yaml()
    assert "留待复核" in yaml_text
    yaml_data = yaml.safe_load(yaml_text)
    assert yaml_data["endpoints"][1]["missing_inputs"]

    yaml_path = report.write(tmp_path / "release-report.yaml")
    assert yaml.safe_load(yaml_path.read_text(encoding="utf-8"))["schema_version"] == "1.0"

    text_report = report.render_text()
    assert "Sigma 规则包发布核查" in text_report
    assert "[留待复核]" in text_report
    assert "主站" in text_report and "分站" in text_report


def test_dict_endpoint_specs_and_backend_release_check_method(
    main_backend: TextQueryTestBackend,
) -> None:
    report = verify_release(
        RULE_PACKAGE_YAML,
        {
            "main": {
                "label": "主站",
                "backend": main_backend,
                "field_mapping": MAIN_MAPPING,
                "known_fields": MAIN_CATALOG,
            }
        },
    )
    assert report.endpoint("main").status == EndpointStatus.PASSED.value

    single = main_backend.release_check(
        RULE_PACKAGE_YAML,
        endpoint_name="main",
        label="主站",
        field_mapping=MAIN_MAPPING,
        known_fields=MAIN_CATALOG,
    )
    assert single.status == EndpointStatus.PASSED.value
    assert set(single.verified_field_names) == {
        "Image",
        "CommandLine",
        "User",
        "DestinationHostname",
        "Initiated",
    }


def test_release_check_alias_module_exports() -> None:
    assert ReleaseChecker is ReleaseVerifier
    assert SiteEndpoint is EndpointTarget
    assert verify_publish is verify_release


def test_unknown_endpoint_name_returns_none() -> None:
    report = verify_release(
        """
title: t
logsource: {category: test}
detection: {sel: {User: a}, condition: sel}
""",
        [EndpointTarget(name="main", backend=TextQueryTestBackend(ProcessingPipeline()))],
    )
    assert report.endpoint("missing") is None
