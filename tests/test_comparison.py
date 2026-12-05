import pytest

from rfc3986.comparison import ComparisonReason
from rfc3986.comparison import ComparisonRecord
from rfc3986.comparison import ComparisonResult
from rfc3986.comparison import EquivalenceAssertion
from rfc3986.comparison import compare
from rfc3986.uri import URIReference


BASE_URI = "https://example.com/base/index"


def record(value, source, **kwargs):
    return ComparisonRecord.from_string(value, source, **kwargs)


def test_observed_equality_uses_observed_components():
    result = compare(record("https://example.com/a", "snapshot"), record(
        "https://example.com/a", "snapshot"
    ))

    assert result.result is ComparisonResult.EQUIVALENT
    assert ComparisonReason.OBSERVED_COMPONENT in result.reasons
    assert ComparisonReason.NORMALIZED_DISPLAY not in result.reasons


def test_normalized_display_equality_is_distinct_from_observed_equality():
    result = compare(
        record("HTTPS://EXAMPLE.COM/path", "left"),
        record("https://example.com/path", "right"),
    )

    assert result.result is ComparisonResult.EQUIVALENT
    assert ComparisonReason.NORMALIZED_DISPLAY in result.reasons
    scheme = next(
        item for item in result.components if item.component == "scheme"
    )
    host = next(
        item for item in result.components if item.component == "host"
    )
    assert ComparisonReason.OBSERVED_COMPONENT not in scheme.reasons
    assert ComparisonReason.OBSERVED_COMPONENT not in host.reasons
    assert ComparisonReason.SOURCE_MISMATCH in result.reasons
    assert result.left is not result.right


def test_equal_display_from_different_sources_remains_separate():
    value = "https://example.com/same"
    left = record(value, "first-source")
    right = record(value, "second-source")

    result = compare(left, right)

    assert result.result is ComparisonResult.EQUIVALENT
    assert result.left.source == "first-source"
    assert result.right.source == "second-source"
    assert ComparisonReason.SOURCE_MISMATCH in result.reasons


def test_masked_authority_component_is_unknown():
    result = compare(
        record(
            "https://user@example.com/a",
            "masked-index",
            masked_components=("userinfo",),
        ),
        record("https://example.com/a", "observed-record"),
    )

    assert result.result is ComparisonResult.UNKNOWN
    userinfo = next(
        item
        for item in result.components
        if item.component == "userinfo"
    )
    assert userinfo.result is ComparisonResult.UNKNOWN
    assert ComparisonReason.MASKED_COMPONENT in userinfo.reasons


def test_masked_entire_authority_is_unknown():
    result = compare(
        record(
            "https://user@example.com/a",
            "masked-index",
            masked_components=("authority",),
        ),
        record("https://example.com/a", "observed-record"),
    )

    assert result.result is ComparisonResult.UNKNOWN
    authority = next(
        item for item in result.components if item.component == "authority"
    )
    assert authority.result is ComparisonResult.UNKNOWN


def test_unknown_port_cannot_be_resolved_by_default_port_display():
    result = compare(
        record(
            "https://example.com/a",
            "masked-index",
            unknown_ports=("*",),
        ),
        record("https://example.com/a", "observed-record"),
    )

    assert result.result is ComparisonResult.UNKNOWN
    port = next(
        item for item in result.components if item.component == "port"
    )
    assert port.result is ComparisonResult.UNKNOWN
    assert ComparisonReason.UNKNOWN_PORT in port.reasons
    assert port.observed == (("*",), None)
    assert ComparisonReason.NORMALIZED_DISPLAY in result.reasons


def test_relative_reference_resolution_provides_equivalence_evidence():
    result = compare(
        record("/path", "relative-source"),
        record("https://example.com/path", "absolute-source"),
        base_uri=BASE_URI,
    )

    assert result.result is ComparisonResult.EQUIVALENT
    assert ComparisonReason.RESOLVED_REFERENCE in result.reasons
    assert "rfc3986#section-5" in result.evidence
    assert "rfc3986#section-6" in result.evidence


def test_relative_and_absolute_pair_keeps_verifiable_sources():
    left = record("relative/path", "relative-source")
    right = record(
        "https://example.com/base/relative/path",
        "absolute-source",
    )

    result = compare(left, right, base_uri=BASE_URI)

    assert result.left.source == "relative-source"
    assert result.right.source == "absolute-source"
    assert result.result is ComparisonResult.EQUIVALENT
    assert ComparisonReason.RESOLVED_REFERENCE in result.reasons


def test_relative_reference_without_base_is_not_force_merged():
    result = compare(
        record("https://example.com/path", "absolute-source"),
        record("/path", "relative-source"),
    )

    assert result.result is ComparisonResult.DIFFERENT
    assert ComparisonReason.RESOLVED_REFERENCE not in result.reasons


def test_source_assertion_allows_equivalent_versions_with_unknown_port():
    assertion = EquivalenceAssertion(
        left_source="v1",
        right_source="v2",
        case_id="case-1",
    )
    result = compare(
        record(
            "https://example.com/a",
            "v1",
            case_id="case-1",
            version="1",
            unknown_ports=("*",),
        ),
        record(
            "https://example.com/a",
            "v2",
            case_id="case-1",
            version="2",
            unknown_ports=("*",),
        ),
        assertions=(assertion,),
    )

    assert result.result is ComparisonResult.EQUIVALENT
    assert ComparisonReason.SOURCE_ASSERTION in result.reasons
    assert "source-assertion" in result.evidence


def test_source_assertion_does_not_override_observed_difference():
    assertion = EquivalenceAssertion(
        left_source="v1",
        right_source="v2",
        case_id="case-2",
    )
    result = compare(
        record("https://example.com/a", "v1", case_id="case-2"),
        record("https://example.com/b", "v2", case_id="case-2"),
        assertions=(assertion,),
    )

    assert result.result is ComparisonResult.DIFFERENT
    assert ComparisonReason.SOURCE_ASSERTION not in result.reasons


def test_assertion_is_scoped_to_case_sources_and_versions():
    assertion = EquivalenceAssertion(
        left_source="v1",
        right_source="v2",
        case_id="case-3",
        versions=("1", "2"),
    )
    result = compare(
        record(
            "https://example.com/a",
            "v1",
            case_id="case-3",
            version="1",
            unknown_ports=("*",),
        ),
        record(
            "https://example.com/a",
            "v2",
            case_id="case-3",
            version="3",
            unknown_ports=("*",),
        ),
        assertions=(assertion,),
    )

    assert result.result is ComparisonResult.UNKNOWN
    assert ComparisonReason.SOURCE_ASSERTION not in result.reasons


def test_same_case_versions_remain_unknown_without_finite_assertion():
    result = compare(
        record(
            "https://example.com/a",
            "v1",
            case_id="case-4",
            version="1",
            unknown_ports=("*",),
        ),
        record(
            "https://example.com/a",
            "v2",
            case_id="case-4",
            version="2",
            unknown_ports=("*",),
        ),
    )

    assert result.result is ComparisonResult.UNKNOWN
    assert ComparisonReason.SOURCE_ASSERTION not in result.reasons


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("https://example.com/a", "https://example.com/b"),
        ("https://example.com/a", "https://other.example/a"),
        ("https://example.com/a?x=1", "https://example.com/a?x=2"),
    ],
)
def test_different_components_are_different(left, right):
    result = compare(record(left, "left"), record(right, "right"))

    assert result.result is ComparisonResult.DIFFERENT


def test_accepts_existing_uri_references():
    result = compare(
        ComparisonRecord(
            URIReference.from_string("https://example.com/a"), "left"
        ),
        ComparisonRecord(
            URIReference.from_string("https://example.com/a"), "right"
        ),
    )

    assert result.result is ComparisonResult.EQUIVALENT


def test_uri_reference_exposes_compare_method():
    reference = URIReference.from_string("HTTPS://example.com/path")

    result = reference.compare("https://example.com/path")

    assert result.result is ComparisonResult.EQUIVALENT
    assert ComparisonReason.NORMALIZED_DISPLAY in result.reasons
