from copy import deepcopy
from dataclasses import FrozenInstanceError

import cbor2
import pytest

from pycose.algorithms import A128GCM, A128KW, Direct, DirectHKDFSHA256
from pycose.approval import build_approval_evidence
from pycose.headers import Algorithm, IV, KID
from pycose.keys import SymmetricKey
from pycose.messages import EncMessage
from pycose.messages.recipient import DirectEncryption, KeyWrap


def _symmetric_test_key(fill):
    # Fixed, test-only key material; no production key is used by these tests.
    return SymmetricKey(k=fill * 16)


def _sealed_archive():
    leaf = DirectEncryption(
        uhdr={Algorithm: Direct, KID: b"records-leaf", "Department": "records"}
    )
    middle = KeyWrap(
        uhdr={Algorithm: A128KW, KID: b"records-wrap"},
        key=_symmetric_test_key(b"M"),
        payload=b"0123456789abcdef",
        recipients=[leaf],
    )
    department_a = KeyWrap(
        uhdr={Algorithm: A128KW, KID: b"department-a"},
        key=_symmetric_test_key(b"A"),
        recipients=[middle],
    )
    department_b = KeyWrap(
        uhdr={Algorithm: A128KW, KID: b"department-b"},
        key=_symmetric_test_key(b"B"),
    )
    message = EncMessage(
        phdr={Algorithm: A128GCM},
        uhdr={IV: b"0" * 12},
        payload=b"internal archive",
        recipients=[department_a, department_b],
    )
    return message.encode()


def _nested_approvals():
    return [
        {"approval_id": "AP-A", "path": [0], "kid": "department-a", "purpose": "archive"},
        {"approval_id": "AP-M", "path": "0/0", "kid": b"records-wrap", "purpose": "inventory"},
        {
            "approval_id": "AP-L",
            "path": [0, 0, 0],
            "department": "records",
            "purpose": "audit",
        },
        {"approval_id": "AP-B", "path": [1], "kid": "department-b", "purpose": "archive"},
    ]


def test_nested_recipient_evidence_is_read_only_and_keeps_branch_paths():
    sealed = _sealed_archive()
    decoded = EncMessage.decode(sealed)
    approvals = _nested_approvals()
    approvals_before = deepcopy(approvals)
    recipient_snapshot = [
        (tuple(recipient.uhdr.items()), len(recipient.recipients))
        for recipient in decoded.recipients
    ]

    evidence = build_approval_evidence(sealed, approvals)

    assert evidence.valid
    assert evidence.paths == ((0,), (0, 0), (0, 0, 0), (1,))
    assert evidence.branch((0,)).children == ((0, 0),)
    assert evidence.branch((0, 0)).children == ((0, 0, 0),)
    assert evidence.branch((0, 0, 0)).children == ()
    assert evidence.branch((0, 0, 0)).purposes == ("audit",)
    assert evidence.branch((1,)).kid == b"department-b"

    # The evidence builder only reads the message and approval table.
    assert EncMessage.decode(sealed).recipients[0].recipients[0].recipients[0].uhdr[KID] == b"records-leaf"
    assert approvals == approvals_before
    assert [
        (tuple(recipient.uhdr.items()), len(recipient.recipients))
        for recipient in decoded.recipients
    ] == recipient_snapshot

    with pytest.raises(FrozenInstanceError):
        evidence.branch((0,)).valid = False


def test_header_source_and_exact_protected_bytes_are_retained():
    recipient = DirectEncryption(
        phdr={Algorithm: DirectHKDFSHA256, KID: b"protected-dept"},
        uhdr={"Department": "protected-dept"},
    )
    message = EncMessage(
        phdr={Algorithm: A128GCM},
        uhdr={IV: b"1" * 12},
        payload=b"internal archive",
        key=_symmetric_test_key(b"P"),
        recipients=[recipient],
    )

    sealed = message.encode()
    evidence = build_approval_evidence(
        EncMessage.decode(sealed),
        [{"approval_id": "AP-P", "path": [0], "kid": "protected-dept", "purpose": "audit"}],
    )
    branch = evidence.branch((0,))

    assert evidence.valid
    assert branch.sources_of("ALG") == ("protected",)
    assert branch.sources_of("KID") == ("protected",)
    assert branch.sources_of("Department") == ("unprotected",)
    assert cbor2.loads(branch.protected_header_encoded) == {
        Algorithm.identifier: DirectHKDFSHA256.identifier,
        KID.identifier: b"protected-dept",
    }

    algorithm = next(field for field in branch.header_fields if field.name == "ALG")
    kid = next(field for field in branch.header_fields if field.name == "KID")
    assert algorithm.value == DirectHKDFSHA256
    assert algorithm.raw_value == DirectHKDFSHA256.identifier
    assert kid.source == "protected"
    assert kid.raw_value == b"protected-dept"


def test_one_approval_cannot_cover_two_recipient_branches():
    evidence = build_approval_evidence(
        _sealed_archive(),
        [
            {"approval_id": "SAME", "path": [0], "purpose": "archive"},
            {"approval_id": "SAME", "path": [1], "purpose": "archive"},
        ],
    )

    assert not evidence.valid
    assert not evidence.branch((0,)).valid
    assert not evidence.branch((1,)).valid
    assert evidence.branch((0,)).effective_approval_ids == ()
    assert evidence.branch((1,)).effective_approval_ids == ()
    assert {"APPROVAL_REUSED", "MISSING_APPROVAL"} <= {
        issue.code for issue in evidence.issues_for((0,))
    }
    assert {"APPROVAL_REUSED", "MISSING_APPROVAL"} <= {
        issue.code for issue in evidence.issues_for((1,))
    }
    assert all(not registration.effective for registration in evidence.registrations)


def test_duplicate_approval_registration_is_not_silently_deduplicated():
    evidence = build_approval_evidence(
        _sealed_archive(),
        [
            {"approval_id": "DUP", "path": [0], "purpose": "archive"},
            {"approval_id": "DUP", "path": [0], "purpose": "archive"},
            {"approval_id": "AP-M", "path": [0, 0], "purpose": "inventory"},
            {"approval_id": "AP-L", "path": [0, 0, 0], "purpose": "audit"},
            {"approval_id": "AP-B", "path": [1], "purpose": "archive"},
        ],
    )

    assert not evidence.valid
    assert not evidence.branch((0,)).valid
    assert [issue.code for issue in evidence.issues_for((0,))].count("DUPLICATE_APPROVAL") == 2
    assert all(
        not registration.effective
        for registration in evidence.registrations
        if registration.approval_id == "DUP"
    )


def test_conflicting_purposes_cannot_be_approved_together():
    evidence = build_approval_evidence(
        _sealed_archive(),
        [
            {"approval_id": "KEEP", "path": [0], "purpose": "retention"},
            {"approval_id": "DROP", "path": [0], "purpose": "destruction"},
            {"approval_id": "AP-M", "path": [0, 0], "purpose": "inventory"},
            {"approval_id": "AP-L", "path": [0, 0, 0], "purpose": "audit"},
            {"approval_id": "AP-B", "path": [1], "purpose": "archive"},
        ],
        conflicting_purposes={("retention", "destruction")},
    )

    branch = evidence.branch((0,))
    assert not evidence.valid
    assert not branch.valid
    assert branch.effective_approval_ids == ()
    assert "CONFLICTING_PURPOSES" in {issue.code for issue in branch.issues}
    assert evidence.branch((1,)).valid


def test_duplicate_recipient_registration_is_reported():
    first = KeyWrap(
        uhdr={Algorithm: A128KW, KID: b"duplicate-dept"},
        key=_symmetric_test_key(b"D"),
    )
    second = KeyWrap(
        uhdr={Algorithm: A128KW, KID: b"duplicate-dept"},
        key=_symmetric_test_key(b"E"),
    )
    message = EncMessage(
        phdr={Algorithm: A128GCM},
        uhdr={IV: b"2" * 12},
        payload=b"internal archive",
        recipients=[first, second],
    )

    evidence = build_approval_evidence(
        message.encode(),
        [
            {"approval_id": "A", "path": [0], "purpose": "audit"},
            {"approval_id": "B", "path": [1], "purpose": "audit"},
        ],
    )

    assert not evidence.valid
    assert [branch.duplicate_registration for branch in evidence.branches] == [True, True]
    assert all(not branch.valid for branch in evidence.branches)
    assert all(
        "DUPLICATE_RECIPIENT" in {issue.code for issue in branch.issues}
        for branch in evidence.branches
    )
