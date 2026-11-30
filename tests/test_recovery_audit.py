from datetime import date
from xml.dom.minidom import parseString

import pytest

from msoffcrypto.format.ooxml import _parse_recovery_protectors
from msoffcrypto.recovery_audit import (
    ProtectionDescription,
    Protector,
    RecoveryAuditError,
    RecoveryRosterEntry,
)


AGILE_PROTECTION_XML = """<?xml version="1.0" encoding="UTF-8"?>
<encryption
    xmlns="http://schemas.microsoft.com/office/2006/encryption"
    xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password"
    xmlns:c="http://schemas.microsoft.com/office/2006/keyEncryptor/certificate">
  <keyEncryptors>
    <keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">
      <p:encryptedKey saltValue="cGFzc3dvcmQtc2FsdA==" />
    </keyEncryptor>
    <keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/certificate">
      <c:encryptedKey certVerifier="ZmFrZS1jZXJ0LWYx" encryptedKeyValue="ZmFrZS1rZXktMQ==" />
    </keyEncryptor>
    <keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/certificate">
      <c:encryptedKey certVerifier="ZmFrZS1jZXJ0LWYy" encryptedKeyValue="ZmFrZS1rZXktMg==" />
    </keyEncryptor>
  </keyEncryptors>
</encryption>
"""


def make_description():
    return ProtectionDescription(
        container_id="archive-2026",
        protectors=(
            Protector("escrow-a", maintenance_owner_id="unit-a"),
            Protector("escrow-b", maintenance_owner_id="unit-b"),
        ),
    )


def make_roster():
    return (
        RecoveryRosterEntry(
            subject_id="unit-a",
            protector_id="escrow-a",
            maintains_protector=True,
            capability_valid_from=date(2026, 1, 1),
            capability_valid_to=date(2029, 12, 31),
        ),
        RecoveryRosterEntry(
            subject_id="unit-b",
            protector_id="escrow-b",
            maintains_protector=True,
            capability_valid_from=date(2026, 1, 1),
            capability_valid_to=date(2032, 12, 31),
        ),
    )


def test_reports_first_year_when_independent_recovery_coverage_interrupts():
    report = make_description().audit(make_roster(), start_year=2026)

    assert report.first_interruption_year == 2030
    assert report.is_covered_in(2029) is True
    assert report.is_covered_in(2030) is False

    first_protector = report.protector_coverage[0]
    assert first_protector.subject_id == "unit-a"
    assert first_protector.first_failure_year == 2030
    assert first_protector.conditions_by_year[2029].satisfied is True
    assert first_protector.conditions_by_year[2030].capability_verifiable is False


def test_mid_year_expiry_interrupts_that_calendar_year():
    roster = (
        RecoveryRosterEntry(
            subject_id="unit-a",
            protector_id="escrow-a",
            maintains_protector=True,
            capability_valid_from=date(2026, 1, 1),
            capability_valid_to=date(2029, 6, 30),
        ),
        RecoveryRosterEntry(
            subject_id="unit-b",
            protector_id="escrow-b",
            maintains_protector=True,
            capability_valid_from=date(2026, 1, 1),
            capability_valid_to=date(2032, 12, 31),
        ),
    )

    report = make_description().audit(roster, start_year=2026)

    assert report.protector_coverage[0].first_failure_year == 2029
    assert report.protector_coverage[0].conditions_by_year[2028].satisfied is True
    assert report.protector_coverage[0].conditions_by_year[2029].capability_verifiable is False


def test_each_protector_requires_an_independent_subject():
    roster = (
        RecoveryRosterEntry(
            subject_id="shared-unit",
            protector_id="escrow-a",
            maintains_protector=True,
            capability_valid_from="2026-01-01",
            capability_valid_to="2099-12-31",
        ),
        RecoveryRosterEntry(
            subject_id="shared-unit",
            protector_id="escrow-b",
            maintains_protector=True,
            capability_valid_from="2026-01-01",
            capability_valid_to="2099-12-31",
        ),
    )

    report = make_description().audit(roster, start_year=2026)

    assert report.first_interruption_year == 2026
    assert all(
        item.conditions_by_year[2026].independent_subject is False
        for item in report.protector_coverage
    )
    assert all(
        item.conditions_by_year[2026].satisfied is False
        for item in report.protector_coverage
    )


def test_missing_or_non_maintaining_subject_fails_independent_conditions():
    roster = (
        RecoveryRosterEntry(
            subject_id="other-unit",
            protector_id="escrow-a",
            maintains_protector=True,
            capability_valid_from="2026-01-01",
            capability_valid_to="2099-12-31",
        ),
    )

    report = make_description().audit(roster, start_year=2026)

    assert report.first_interruption_year == 2026
    missing = next(
        item for item in report.protector_coverage if item.protector_id == "escrow-b"
    )
    assert missing.conditions_by_year[2026].maintenance_responsible is False
    mismatched = next(
        item for item in report.protector_coverage if item.protector_id == "escrow-a"
    )
    assert mismatched.conditions_by_year[2026].independent_subject is False
    assert mismatched.conditions_by_year[2026].satisfied is False


def test_invalid_roster_dates_are_rejected_without_a_password_attempt():
    roster = (
        RecoveryRosterEntry(
            subject_id="unit-a",
            protector_id="escrow-a",
            maintains_protector=True,
            capability_valid_from="2026-01-01",
            capability_valid_to="not-a-date",
        ),
        RecoveryRosterEntry(
            subject_id="unit-b",
            protector_id="escrow-b",
            maintains_protector=True,
            capability_valid_from=date(2026, 1, 1),
            capability_valid_to=date(2032, 12, 31),
        ),
    )

    with pytest.raises(RecoveryAuditError, match="YYYY-MM-DD"):
        make_description().audit(roster, start_year=2026)


def test_maintenance_responsibility_is_reported_independently_from_capability():
    roster = (
        RecoveryRosterEntry(
            subject_id="unit-a",
            protector_id="escrow-a",
            maintains_protector=False,
            capability_valid_from=date(2026, 1, 1),
            capability_valid_to=date(2099, 12, 31),
        ),
        RecoveryRosterEntry(
            subject_id="unit-b",
            protector_id="escrow-b",
            maintains_protector=True,
            capability_valid_from=date(2026, 1, 1),
            capability_valid_to=date(2099, 12, 31),
        ),
    )

    report = make_description().audit(roster, start_year=2026)
    conditions = report.protector_coverage[0].conditions_by_year[2026]

    assert report.first_interruption_year == 2026
    assert conditions.protector_present is True
    assert conditions.maintenance_responsible is False
    assert conditions.capability_verifiable is True
    assert conditions.independent_subject is True
    assert conditions.satisfied is False


def test_agile_public_protection_metadata_exposes_recovery_protectors():
    protectors = _parse_recovery_protectors(parseString(AGILE_PROTECTION_XML))

    assert [protector.protector_id for protector in protectors] == [
        "certificate-1",
        "certificate-2",
    ]
    assert all(protector.protector_type == "certificate" for protector in protectors)

    description = ProtectionDescription(container_id="synthetic", protectors=protectors)
    roster = tuple(
        RecoveryRosterEntry(
            subject_id=f"unit-{index}",
            protector_id=f"certificate-{index}",
            maintains_protector=True,
            capability_valid_from=date(2026, 1, 1),
            capability_valid_to=date(2030, 12, 31),
        )
        for index in (1, 2)
    )

    report = description.audit(roster, start_year=2026)
    assert report.first_interruption_year == 2031
    assert report.protector_coverage[0].conditions_by_year[2030].satisfied is True
