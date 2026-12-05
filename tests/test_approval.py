import pytest

from rfc3986 import approval
from rfc3986 import ApprovalRecord
from rfc3986 import ApprovalRegistry
from rfc3986 import EquivalenceProof
from rfc3986 import URIReference
from rfc3986.exceptions import AmbiguousBaseURIError
from rfc3986.exceptions import ApprovalProofError
from rfc3986.exceptions import MissingBaseURIError


def test_rfc3986_normalization_preserves_approval_identity():
    proof = EquivalenceProof.prove("HTTPS://EXAMPLE.COM/a/b/../c%2f?x=%2a#f")

    assert proof.policy_version == approval.DEFAULT_IDENTITY_POLICY
    assert proof.canonical_uri == "https://example.com/a/c%2F?x=%2A#f"
    assert "scheme-case" in proof.rules
    assert "host-case" in proof.rules
    assert "dot-segments" in proof.rules
    assert "percent-encoding-case" in proof.rules
    assert "decode-unreserved-percent-encoding" in proof.rules
    assert proof.verify() is True
    assert proof.equivalent_to(
        EquivalenceProof.prove("https://example.com/a/c%2f?x=%2a#f")
    )


def test_default_port_is_a_versioned_identity_rule():
    v1 = EquivalenceProof.prove(
        "https://example.com:443/resource",
        policy_version=approval.IDENTITY_POLICY_V1,
    )
    v2 = EquivalenceProof.prove(
        "https://example.com:443/resource",
        policy_version=approval.IDENTITY_POLICY_V2,
    )

    assert v1.canonical_uri == "https://example.com:443/resource"
    assert v2.canonical_uri == "https://example.com/resource"
    assert (
        approval.is_identity_rule("default-port", approval.IDENTITY_POLICY_V1)
        is False
    )
    assert (
        approval.is_identity_rule("default-port", approval.IDENTITY_POLICY_V2)
        is True
    )


def test_display_rules_are_not_identity_rules():
    for rule in approval.DISPLAY_ONLY_RULES:
        assert approval.is_display_only_rule(rule) is True
        assert approval.is_identity_rule(rule) is False


def test_display_normalization_is_isolated_from_identity():
    source = "https://example.com/a?b=2&a=1#section"
    displayed = approval.display_normalize(
        source,
        ("sort-query", "drop-fragment", "add-trailing-slash"),
    )

    assert displayed == "https://example.com/a/?a=1&b=2"
    assert approval.canonical_identity(source) == (
        "https://example.com/a?b=2&a=1#section"
    )


def test_unreserved_percent_decoding_preserves_identity():
    assert (
        approval.canonical_identity("https://example.com/%7Euser")
        == "https://example.com/~user"
    )
    assert (
        approval.canonical_identity("https://example.com/%7Euser/%2Ffile")
        == "https://example.com/~user/%2Ffile"
    )


def test_display_normalization_rejects_identity_rules():
    with pytest.raises(ApprovalProofError):
        approval.display_normalize("HTTPS://EXAMPLE.COM", ("host-case",))


def test_relative_reference_requires_and_records_complete_base():
    proof = EquivalenceProof.prove(
        "../record", "https://example.com/base/path/context"
    )

    assert proof.base_uri == "https://example.com/base/path/context"
    assert proof.canonical_uri == "https://example.com/base/record"
    assert proof.verify() is True


def test_relative_reference_without_base_cannot_establish_identity():
    with pytest.raises(MissingBaseURIError):
        EquivalenceProof.prove("../record")


def test_relative_base_must_itself_have_a_scheme():
    with pytest.raises(MissingBaseURIError):
        EquivalenceProof.prove("../record", "/base/path/context")


def test_invalid_base_cannot_be_used_for_identity():
    with pytest.raises(MissingBaseURIError):
        EquivalenceProof.prove("record", "relative/base")


def test_same_output_without_base_still_requires_separate_approval():
    registry = ApprovalRegistry()
    approved = registry.approve(
        "../record", "https://example.com/base/path/context"
    )

    assert approved.proof.canonical_uri == ("https://example.com/base/record")
    assert registry.is_approved(
        "../record", "https://example.com/base/path/context"
    )
    assert registry.is_approved("../record") is False
    with pytest.raises(MissingBaseURIError):
        registry.require_approval("../record")


def test_multiple_matching_bases_remain_ambiguous():
    registry = ApprovalRegistry()
    registry.approve("record", "https://one.example.com/base/context")
    registry.approve("record", "https://two.example.com/base/context")

    matches = registry.find_matching_bases("record")
    assert matches == (
        "https://one.example.com/base/context",
        "https://two.example.com/base/context",
    )
    with pytest.raises(AmbiguousBaseURIError):
        registry.require_approval("record")
    assert registry.is_approved("record") is False


def test_explicit_base_disambiguates_matching_targets():
    registry = ApprovalRegistry()
    registry.approve("record", "https://one.example.com/base/context")
    registry.approve("record", "https://two.example.com/base/context")

    record = registry.require_approval(
        "record", "https://one.example.com/base/context"
    )
    assert record.proof.canonical_uri == (
        "https://one.example.com/base/record"
    )


def test_find_matching_bases_ignores_absolute_references_and_records():
    registry = ApprovalRegistry()
    registry.approve("https://example.com/record")

    assert registry.find_matching_bases("https://example.com/record") == ()
    assert registry.find_matching_bases("record") == ()


def test_registry_does_not_match_unrelated_approval():
    registry = ApprovalRegistry()
    registry.approve("https://example.com/allowed")

    assert registry.is_approved("https://example.com/blocked") is False
    with pytest.raises(ApprovalProofError):
        registry.require_approval("https://example.com/blocked")


def test_old_authorization_remains_valid_after_compatible_rule_upgrade():
    old_registry = ApprovalRegistry(approval.IDENTITY_POLICY_V1)
    record = old_registry.approve("https://example.com:443/record")

    upgraded = ApprovalRegistry(approval.IDENTITY_POLICY_V2)
    upgraded._records = old_registry._records

    assert record.proof.policy_version == approval.IDENTITY_POLICY_V1
    assert record.proof.verify(approval.IDENTITY_POLICY_V2) is True
    assert upgraded.is_approved("https://example.com:443/record")
    assert upgraded.require_approval("https://example.com/record") == record


def test_old_authorization_is_rejected_after_incompatible_change():
    proof = EquivalenceProof.prove(
        "https://example.com/record",
        policy_version=approval.IDENTITY_POLICY_V2,
    )
    altered = EquivalenceProof(
        source_uri=proof.source_uri,
        canonical_uri=proof.canonical_uri,
        policy_version=approval.IDENTITY_POLICY_V1,
        rules=proof.rules,
        base_uri=proof.base_uri,
    )

    assert altered.verify() is False
    assert altered.verify(approval.IDENTITY_POLICY_V1) is False


def test_tampered_proof_fails_verification():
    proof = EquivalenceProof.prove("https://example.com/record")
    tampered = EquivalenceProof(
        source_uri="https://example.com/other",
        canonical_uri=proof.canonical_uri,
        policy_version=proof.policy_version,
        rules=proof.rules,
        base_uri=proof.base_uri,
    )

    assert tampered.verify() is False


def test_proof_verification_rejects_policy_downgrade_and_unverifiable_base():
    proof = EquivalenceProof.prove(
        "record", "https://example.com/base/context"
    )
    assert proof.verify(approval.IDENTITY_POLICY_V1) is False

    unverifiable = EquivalenceProof(
        source_uri="record",
        canonical_uri=proof.canonical_uri,
        policy_version=proof.policy_version,
        rules=proof.rules,
        base_uri=None,
    )
    assert unverifiable.verify() is False


def test_registry_rejects_tampered_stored_proof():
    registry = ApprovalRegistry()
    record = registry.approve("https://example.com/record")
    tampered = ApprovalRecord(
        proof=EquivalenceProof(
            source_uri="https://example.com/other",
            canonical_uri=record.proof.canonical_uri,
            policy_version=record.proof.policy_version,
            rules=record.proof.rules,
            base_uri=record.proof.base_uri,
        )
    )
    registry._records[record.canonical_uri] = [tampered]

    assert registry.is_approved("https://example.com/record") is False
    with pytest.raises(ApprovalProofError):
        registry.require_approval("https://example.com/record")


def test_legacy_lookup_keeps_valid_and_invalid_records_separate():
    registry = ApprovalRegistry(approval.IDENTITY_POLICY_V1)
    record = registry.approve("https://example.com/record")
    registry.policy_version = approval.IDENTITY_POLICY_V2

    altered_policy = ApprovalRecord(
        proof=EquivalenceProof(
            source_uri=record.proof.source_uri,
            canonical_uri=record.proof.canonical_uri,
            policy_version="rfc3986-identity-v3",
            rules=record.proof.rules + ("future-rule",),
            base_uri=record.proof.base_uri,
        )
    )
    registry._records = {record.canonical_uri: [record, altered_policy]}

    assert registry.is_approved("https://example.com/record")


def test_legacy_record_that_cannot_recompute_is_rejected():
    registry = ApprovalRegistry(approval.IDENTITY_POLICY_V1)
    record = registry.approve("https://example.com/record")
    registry.policy_version = approval.IDENTITY_POLICY_V2
    relative_only = ApprovalRecord(
        proof=EquivalenceProof(
            source_uri="record",
            canonical_uri=record.proof.canonical_uri,
            policy_version=approval.IDENTITY_POLICY_V1,
            rules=record.proof.rules,
            base_uri=None,
        )
    )
    registry._records = {record.proof.canonical_uri: [relative_only]}

    assert registry.is_approved("https://example.com/record") is False


def test_default_port_removal_ignores_non_default_ports_and_non_authority():
    assert (
        approval.canonical_identity("mailto:user@example.com")
        == "mailto:user@example.com"
    )
    assert (
        approval.canonical_identity("https://example.com:8443/record")
        == "https://example.com:8443/record"
    )


def test_display_normalization_preserves_empty_path_and_existing_slash():
    assert (
        approval.display_normalize(
            "https://example.com?a=1", ("add-trailing-slash",)
        )
        == "https://example.com?a=1"
    )
    assert (
        approval.display_normalize(
            "https://example.com/", ("add-trailing-slash",)
        )
        == "https://example.com/"
    )


def test_unknown_policy_and_display_rule_are_rejected():
    with pytest.raises(ApprovalProofError):
        approval.identity_rules("future-policy")
    with pytest.raises(ApprovalProofError):
        EquivalenceProof.prove(
            "https://example.com", policy_version="future-policy"
        )


def test_proof_accepts_uri_reference_and_bytes():
    proof = EquivalenceProof.prove(
        URIReference.from_string("HTTPS://EXAMPLE.COM/record")
    )
    bytes_proof = EquivalenceProof.prove(b"HTTPS://EXAMPLE.COM/record")

    assert proof.canonical_uri == "https://example.com/record"
    assert bytes_proof == proof


def test_canonical_identity_helper_and_approval_record_metadata():
    registry = ApprovalRegistry()
    record = registry.approve(
        "https://example.com/record",
        record_id="record-1",
        metadata={"actor": "reviewer"},
    )

    assert record.canonical_uri == approval.canonical_identity(
        "https://example.com/record"
    )
    assert registry.approvals_for(record.canonical_uri) == (record,)
