"""Module containing the tests for purpose-granular attestation."""

import pytest

from rfc3986 import attestation
from rfc3986 import builder
from rfc3986 import uri_reference


APPROVAL = attestation.ApprovalRule(
    rule_id="COMP-2026-001", approver="compliance-officer"
)


def make_ledger():
    """Ledger with preview and export permits sharing one host."""
    ledger = attestation.PermitLedger()
    ledger.grant(
        "preview",
        hosts=["Reports.Example.com"],
        path_prefixes=["/reports/preview"],
        rule=APPROVAL,
        granted_at="2026-11-01T09:00:00Z",
    )
    ledger.grant(
        "export",
        hosts=["reports.example.com"],
        path_prefixes=["/reports/export"],
        rule=APPROVAL,
        granted_at="2026-11-01T09:05:00Z",
    )
    return ledger


def test_grant_normalizes_parameters():
    """Hosts and schemes are normalized when the permit is granted."""
    ledger = make_ledger()
    permit = ledger.active_permit("preview")
    assert permit.hosts == ("reports.example.com",)
    assert permit.schemes == ("https",)
    assert permit.path_prefixes == ("/reports/preview",)
    assert permit.is_active


def test_grant_while_active_raises():
    """A purpose with an active permit cannot be granted again."""
    ledger = make_ledger()
    with pytest.raises(attestation.PermitError):
        ledger.grant(
            "preview",
            hosts=["reports.example.com"],
            rule=APPROVAL,
            granted_at="2026-11-02T09:00:00Z",
        )


def test_revoke_without_active_permit_raises():
    """Revoking an unknown or already revoked purpose fails."""
    ledger = make_ledger()
    with pytest.raises(attestation.PermitError):
        ledger.revoke("unknown", revoked_at="2026-11-02T09:00:00Z")
    ledger.revoke("export", revoked_at="2026-11-02T09:00:00Z")
    with pytest.raises(attestation.PermitError):
        ledger.revoke("export", revoked_at="2026-11-03T09:00:00Z")


def test_history_keeps_revoked_permits():
    """Revocation is recorded without erasing the approval history."""
    ledger = make_ledger()
    ledger.revoke("export", revoked_at="2026-11-02T09:00:00Z")
    history = ledger.history("export")
    assert len(history) == 1
    assert history[0].revoked_at == "2026-11-02T09:00:00Z"
    assert not history[0].is_active
    assert ledger.history("unknown") == []


def test_active_permit_none_for_unknown_purpose():
    """Unknown purposes have no active permit."""
    ledger = make_ledger()
    assert ledger.active_permit("unknown") is None


def test_permit_allows_within_scope():
    """A permit accepts URIs matching scheme, host, and path prefix."""
    ledger = make_ledger()
    permit = ledger.active_permit("preview")
    assert permit.allows(
        uri_reference("https://reports.example.com/reports/preview")
    )
    assert permit.allows(
        uri_reference("https://reports.example.com/reports/preview/daily")
    )
    assert permit.allows(uri_reference("https://reports.example.com")) is False


def test_permit_rejects_out_of_scope():
    """A permit rejects other schemes, hosts, and sibling paths."""
    ledger = make_ledger()
    permit = ledger.active_permit("preview")
    assert not permit.allows(
        uri_reference("http://reports.example.com/reports/preview")
    )
    assert not permit.allows(
        uri_reference("https://other.example.com/reports/preview")
    )
    assert not permit.allows(
        uri_reference("https://reports.example.com/reports/export")
    )
    assert not permit.allows(
        uri_reference("https://reports.example.com/reports/previewish")
    )


def test_revoked_permit_allows_nothing():
    """A revoked permit no longer allows any URI."""
    ledger = make_ledger()
    permit = ledger.revoke("export", revoked_at="2026-11-02T09:00:00Z")
    assert not permit.allows(
        uri_reference("https://reports.example.com/reports/export")
    )


def test_proof_covers_parameters_rule_and_history():
    """The local proof covers parameters, approval rule, and history."""
    ledger = make_ledger()
    ledger.revoke("export", revoked_at="2026-11-02T09:00:00Z")
    ledger.grant(
        "export",
        hosts=["reports.example.com"],
        path_prefixes=["/reports/export"],
        rule=attestation.ApprovalRule(
            rule_id="COMP-2026-002", approver="compliance-officer"
        ),
        granted_at="2026-11-03T09:00:00Z",
    )
    proof = ledger.proof("export")
    assert proof["purpose"] == "export"
    assert proof["active"]
    assert proof["parameters"] == {
        "schemes": ["https"],
        "hosts": ["reports.example.com"],
        "path_prefixes": ["/reports/export"],
    }
    assert proof["rule"] == {
        "rule_id": "COMP-2026-002",
        "approver": "compliance-officer",
    }
    assert [entry["rule_id"] for entry in proof["history"]] == [
        "COMP-2026-001",
        "COMP-2026-002",
    ]
    assert proof["history"][0]["revoked_at"] == "2026-11-02T09:00:00Z"
    assert proof["history"][1]["revoked_at"] is None


def test_proof_unknown_purpose_raises():
    """No proof can be built for a purpose without permits."""
    ledger = make_ledger()
    with pytest.raises(attestation.PermitError):
        ledger.proof("unknown")


def test_reconcile_checks_generated_uris():
    """Reconciliation flags URIs outside the attested scope."""
    ledger = make_ledger()
    report = ledger.reconcile(
        "preview",
        [
            "https://reports.example.com/reports/preview/daily",
            uri_reference("https://reports.example.com/reports/export"),
        ],
    )
    assert report["purpose"] == "preview"
    assert report["permit_active"]
    assert not report["compliant"]
    assert report["results"] == [
        {
            "uri": "https://reports.example.com/reports/preview/daily",
            "allowed": True,
        },
        {
            "uri": "https://reports.example.com/reports/export",
            "allowed": False,
        },
    ]


def test_reconcile_without_active_permit():
    """Reconciliation after revocation marks every URI as not allowed."""
    ledger = make_ledger()
    ledger.revoke("export", revoked_at="2026-11-02T09:00:00Z")
    report = ledger.reconcile(
        "export", ["https://reports.example.com/reports/export/daily"]
    )
    assert report["permit_active"] is False
    assert not report["compliant"]
    assert report["results"][0]["allowed"] is False


def test_scoped_builder_finalize_within_scope():
    """The scoped builder finalizes URIs inside the attested scope."""
    ledger = make_ledger()
    scoped = attestation.ScopedBuilder(
        ledger,
        "preview",
        builder.URIBuilder()
        .add_scheme("https")
        .add_host("reports.example.com")
        .add_path("/reports/preview/daily"),
    )
    reference = scoped.finalize()
    assert (
        reference.unsplit()
        == "https://reports.example.com/reports/preview/daily"
    )


def test_scoped_builder_geturl():
    """The scoped builder can return the finalized URI as a string."""
    ledger = make_ledger()
    scoped = attestation.ScopedBuilder(
        ledger,
        "export",
        builder.URIBuilder()
        .add_scheme("https")
        .add_host("reports.example.com")
        .add_path("/reports/export/weekly"),
    )
    assert (
        scoped.geturl() == "https://reports.example.com/reports/export/weekly"
    )


def test_scoped_builder_defaults_to_empty_builder():
    """A scoped builder without an explicit builder starts empty."""
    ledger = make_ledger()
    scoped = attestation.ScopedBuilder(ledger, "preview")
    assert isinstance(scoped.builder, builder.URIBuilder)


def test_scoped_builder_without_permit_raises():
    """Finalizing without an active permit is rejected."""
    ledger = make_ledger()
    scoped = attestation.ScopedBuilder(
        ledger,
        "unknown",
        builder.URIBuilder()
        .add_scheme("https")
        .add_host("reports.example.com")
        .add_path("/reports/preview"),
    )
    with pytest.raises(attestation.PermitError):
        scoped.finalize()


def test_scoped_builder_out_of_scope_raises():
    """Finalizing a URI outside the attested scope is rejected."""
    ledger = make_ledger()
    scoped = attestation.ScopedBuilder(
        ledger,
        "preview",
        builder.URIBuilder()
        .add_scheme("https")
        .add_host("reports.example.com")
        .add_path("/reports/export/daily"),
    )
    with pytest.raises(attestation.PermitError):
        scoped.finalize()


def test_acceptance_revoke_export_preview_still_reconciles():
    """Acceptance: revoking export leaves preview independently usable."""
    ledger = make_ledger()
    ledger.revoke("export", revoked_at="2026-11-15T10:00:00Z")

    preview_report = ledger.reconcile(
        "preview",
        [
            "https://reports.example.com/reports/preview/daily",
            "https://reports.example.com/reports/preview/weekly",
        ],
    )
    assert preview_report["permit_active"]
    assert preview_report["compliant"]

    preview_proof = ledger.proof("preview")
    assert preview_proof["active"]
    assert preview_proof["parameters"]["hosts"] == ["reports.example.com"]

    export_proof = ledger.proof("export")
    assert not export_proof["active"]
    assert export_proof["history"][0]["revoked_at"] == "2026-11-15T10:00:00Z"
