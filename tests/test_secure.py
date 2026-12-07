from __future__ import annotations

import datetime
from typing import BinaryIO

import pytest

from dissect.ntfs.ntfs import NTFS
from dissect.ntfs.secure import (
    ACE,
    ACL,
    AccountNameRecord,
    AccountRegistry,
    IdentityResolutionStatus,
    Secure,
    SecurityDescriptor,
    SecurityPrincipalRole,
    build_security_identity_report,
)


def test_secure(ntfs_bin: BinaryIO) -> None:
    fs = NTFS(ntfs_bin)

    assert fs.secure

    sd = fs.secure.lookup(256)
    assert sd.owner == "S-1-5-18"
    assert sd.group == "S-1-5-32-544"

    assert sd.dacl
    assert len(sd.dacl.ace) == 2
    assert sd.dacl.ace[0].type.name == "ACCESS_ALLOWED"
    assert sd.dacl.ace[0].mask == 0x120089
    assert sd.dacl.ace[0].sid == "S-1-5-18"
    assert sd.dacl.ace[1].type.name == "ACCESS_ALLOWED"
    assert sd.dacl.ace[1].mask == 0x120089
    assert sd.dacl.ace[1].sid == "S-1-5-32-544"

    with pytest.raises(KeyError):
        fs.secure.lookup(1337)

    assert len(list(fs.secure.descriptors())) == 24


def test_secure_file(sds_bin: BinaryIO) -> None:
    secure = Secure(sds=sds_bin)

    sd = secure.lookup(256)
    assert sd.owner == "S-1-5-18"
    assert sd.group == "S-1-5-32-544"


def test_secure_complex_acl(sds_complex_bin: BinaryIO) -> None:
    secure = Secure(sds=sds_complex_bin)

    sd = secure.lookup(259)
    assert sd.owner == "S-1-5-21-3090333131-159632407-777084872-1001"
    assert sd.group == "S-1-5-21-3090333131-159632407-777084872-513"
    assert len(sd.sacl.ace) == 2
    assert list(map(repr, sd.sacl.ace)) == [
        "<SYSTEM_MANDATORY_LABEL mask=0x7 sid=S-1-16-4096>",
        "<SYSTEM_ACCESS_FILTER mask=0x1200a9 sid=S-1-1-0>",
    ]
    assert len(sd.dacl.ace) == 3
    assert list(map(repr, sd.dacl.ace)) == [
        "<ACCESS_ALLOWED_COMPOUND mask=0x1f01ff type=COMPOUND_ACE_IMPERSONATION server_sid=S-1-5-11 client_sid=S-1-5-32-545>",  # noqa: E501
        "<ACCESS_ALLOWED_OBJECT mask=0x1f01ff flags=0 object_type=None inherited_object_type=None sid=S-1-1-0>",
        "<ACCESS_ALLOWED_CALLBACK_OBJECT mask=0x1f01ff flags=3 object_type=01234567-89ab-cdef-1111-111111111111 inherited_object_type=22222222-2222-2222-0123-456789abcdef sid=S-1-5-32-545>",  # noqa: E501
    ]


def test_secure_fail() -> None:
    with pytest.raises(ValueError, match="Either record or SDS stream is required"):
        Secure()


def descriptor_for_identity_tests() -> SecurityDescriptor:
    descriptor = object.__new__(SecurityDescriptor)
    descriptor.header = None
    descriptor.owner = "S-1-5-18"
    descriptor.group = "S-1-5-32-544"
    descriptor.sacl = None

    owner_ace = object.__new__(ACE)
    owner_ace.sid = "S-1-5-18"
    owner_ace.server_sid = None
    group_ace = object.__new__(ACE)
    group_ace.sid = "S-1-5-32-544"
    group_ace.server_sid = None
    descriptor.dacl = object.__new__(ACL)
    descriptor.dacl.ace = [owner_ace, group_ace]
    return descriptor


def test_identity_report_without_account_registry() -> None:
    descriptor = descriptor_for_identity_tests()

    report = build_security_identity_report(descriptor)

    assert [reference.sid for reference in report.sid_references] == [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-18",
        "S-1-5-32-544",
    ]
    assert {principal.sid for principal in report.principals} == {"S-1-5-18", "S-1-5-32-544"}
    assert {principal.role for principal in report.principals} == {
        SecurityPrincipalRole.OWNER,
        SecurityPrincipalRole.GROUP,
        SecurityPrincipalRole.DACL_ACE,
    }
    assert all(principal.status == IdentityResolutionStatus.UNMAPPED for principal in report.principals)
    assert all(principal.account_name is None for principal in report.principals)
    assert report.conclusions == (
        "owner: S-1-5-18 (no external account name mapping)",
        "group: S-1-5-32-544 (no external account name mapping)",
        "dacl_ace: S-1-5-18 (no external account name mapping)",
        "dacl_ace: S-1-5-32-544 (no external account name mapping)",
    )


def test_identity_report_keeps_sid_and_registration_time_for_unique_mapping() -> None:
    registered_at = datetime.datetime(2024, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
    registry = AccountRegistry(
        [
            AccountNameRecord("S-1-5-18", "LOCAL SYSTEM", registered_at, "external-audit"),
            AccountNameRecord("s-1-5-32-544", "Administrators", registered_at),
        ]
    )

    report = descriptor_for_identity_tests().identity_report(registry)

    assert all(principal.status == IdentityResolutionStatus.RESOLVED for principal in report.principals)
    owner = report.principals[0]
    assert owner.sid == "S-1-5-18"
    assert owner.role == SecurityPrincipalRole.OWNER
    assert owner.account_name == "LOCAL SYSTEM"
    assert owner.registered_at == registered_at
    assert report.conclusions[0] == "owner: LOCAL SYSTEM (S-1-5-18)"


def test_identity_report_conflicting_names_never_selects_person_name() -> None:
    first_seen = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
    second_seen = datetime.datetime(2024, 2, 1, tzinfo=datetime.timezone.utc)
    registry = AccountRegistry(
        [
            AccountNameRecord("S-1-5-18", "TEMP-ALICE", first_seen),
            AccountNameRecord("S-1-5-18", "TEMP-BOB", second_seen),
            AccountNameRecord("S-1-5-32-544", "TEMP-CHARLIE", first_seen),
            AccountNameRecord("S-1-5-32-544", "TEMP-DANA", second_seen),
        ]
    )

    report = descriptor_for_identity_tests().identity_report(registry)

    assert all(principal.status == IdentityResolutionStatus.CONFLICTING for principal in report.principals)
    assert all(principal.is_name_conflict for principal in report.principals)
    assert all(principal.account_name is None for principal in report.principals)
    assert all(principal.registered_at is None for principal in report.principals)
    assert {record.name for record in report.principals[0].account_records} == {"TEMP-ALICE", "TEMP-BOB"}
    assert [record.registered_at for record in report.principals[0].account_records] == [first_seen, second_seen]
    assert "TEMP-ALICE" not in report.conclusions[0]
    assert "TEMP-BOB" not in report.conclusions[0]
    assert report.conclusions[0] == "owner: S-1-5-18 (conflicting external account names)"


def test_identity_report_duplicate_unique_name_remains_resolved() -> None:
    registered_at = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
    rechecked_at = datetime.datetime(2024, 3, 1, tzinfo=datetime.timezone.utc)
    registry = AccountRegistry(
        [
            AccountNameRecord("S-1-5-18", "SYSTEM", registered_at),
            AccountNameRecord("S-1-5-18", "SYSTEM", rechecked_at),
        ]
    )

    owner = descriptor_for_identity_tests().identity_report(registry).principals[0]

    assert owner.status == IdentityResolutionStatus.RESOLVED
    assert owner.account_name == "SYSTEM"
    assert owner.registered_at == registered_at
    assert [record.registered_at for record in owner.account_records] == [registered_at, rechecked_at]


def test_identity_report_separates_compound_ace_roles() -> None:
    descriptor = object.__new__(SecurityDescriptor)
    descriptor.header = None
    descriptor.owner = None
    descriptor.group = None
    descriptor.sacl = None

    compound_ace = object.__new__(ACE)
    compound_ace.server_sid = "S-1-5-11"
    compound_ace.sid = "S-1-5-32-545"
    descriptor.dacl = object.__new__(ACL)
    descriptor.dacl.ace = [compound_ace]

    references = descriptor.principal_references()

    compound_roles = [
        reference
        for reference in references
        if reference.role in (SecurityPrincipalRole.DACL_ACE, SecurityPrincipalRole.DACL_COMPOUND_SERVER)
        and reference.acl_index == 0
    ]
    assert [(reference.sid, reference.role) for reference in compound_roles] == [
        ("S-1-5-11", SecurityPrincipalRole.DACL_COMPOUND_SERVER),
        ("S-1-5-32-545", SecurityPrincipalRole.DACL_ACE),
    ]
