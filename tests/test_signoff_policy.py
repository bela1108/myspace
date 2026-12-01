import json

import pytest

from pycose.algorithms import EdDSA, Es256
from pycose.headers import Algorithm, KID
from pycose.keys.ec2 import EC2Key
from pycose.keys.okp import OKPKey
from pycose.messages.sign1message import Sign1Message
from pycose.messages.signmessage import SignMessage
from pycose.messages.signer import CoseSignature
from pycose.policy import (
    CODE_ALGORITHM_NOT_APPROVED,
    CODE_INDEPENDENT_WITNESS_MISSING,
    CODE_POLICY_FAMILY_UNCOVERED,
    CODE_SIGNATURE_INVALID,
    CODE_SIGNER_UNKNOWN,
    ApprovalTable,
    SignerApproval,
    evaluate_signoff,
)

PAYLOAD = b"archive department algorithm-switch sign-off package\n"
ECDSA_FAMILY = "algorithm-switch/ecdsa"
EDDSA_FAMILY = "algorithm-switch/eddsa"
ON_CALL_PARTY = "oncall-zhao"
INDEPENDENT_WITNESS = "archive-witness-qian"
REQUIRED_FAMILIES = [ECDSA_FAMILY, EDDSA_FAMILY]


def _generate_keys():
    ecdsa_key = EC2Key.generate_key(crv="P_256", optional_params={"ALG": Es256})
    ecdsa_key.kid = b"kid-ecdsa-01"

    eddsa_key = OKPKey.generate_key(crv="ED25519", optional_params={"ALG": EdDSA})
    eddsa_key.kid = b"kid-eddsa-01"

    return ecdsa_key, eddsa_key


def _build_two_family_message():
    ecdsa_key, eddsa_key = _generate_keys()
    ecdsa_signer = CoseSignature(
        phdr={Algorithm: Es256, KID: ecdsa_key.kid},
        key=ecdsa_key,
    )
    eddsa_signer = CoseSignature(
        phdr={Algorithm: EdDSA, KID: eddsa_key.kid},
        key=eddsa_key,
    )
    message = SignMessage(
        phdr={},
        payload=PAYLOAD,
        signers=[ecdsa_signer, eddsa_signer],
    )
    encoded = message.encode()
    decoded = SignMessage.decode(encoded)
    return decoded, ecdsa_key, eddsa_key, encoded


def _same_oncall_table(ecdsa_key, eddsa_key, *, required_families=None, **options):
    return ApprovalTable(
        [
            SignerApproval(
                kid=ecdsa_key.kid,
                algorithms=["ES256"],
                families=[ECDSA_FAMILY],
                responsible_party=ON_CALL_PARTY,
                role="duty_signer",
                signer_id="duty-key-ecdsa",
                key=ecdsa_key,
            ),
            SignerApproval(
                kid=eddsa_key.kid,
                algorithms=[EdDSA],
                families=[EDDSA_FAMILY],
                responsible_party=ON_CALL_PARTY,
                role="duty_signer",
                signer_id="duty-key-eddsa",
                key=eddsa_key,
            ),
        ],
        required_families=required_families or REQUIRED_FAMILIES,
        **options,
    )


def test_two_valid_different_algorithm_signatures_still_lack_independent_witness():
    message, ecdsa_key, eddsa_key, _ = _build_two_family_message()
    report = evaluate_signoff(message, _same_oncall_table(ecdsa_key, eddsa_key))

    assert report.accepted is False
    assert report.status == "rejected"
    assert [signer.signature_valid for signer in report.signers] == [True, True]
    assert all(signer.approved for signer in report.signers)
    assert [family.covered for family in report.families] == [True, True]
    assert report.covered_families == REQUIRED_FAMILIES
    assert report.uncovered_families == []
    assert report.responsible_parties == [ON_CALL_PARTY]
    assert report.required_distinct_parties == 2
    assert report.independence_satisfied is False

    codes = {issue.code for issue in report.issues}
    assert CODE_INDEPENDENT_WITNESS_MISSING in codes
    assert "duplicate_responsible_party" in codes

    explanation = report.explain_zh()
    assert "密码学验签通过" in explanation
    assert ECDSA_FAMILY in explanation
    assert EDDSA_FAMILY in explanation
    assert ON_CALL_PARTY in explanation
    assert "仍缺 1 份独立见证" in explanation

    serialized = json.dumps(report.to_dict(), ensure_ascii=False)
    assert ON_CALL_PARTY in serialized


def test_distinct_responsible_parties_accepts_without_re_signing():
    message, ecdsa_key, eddsa_key, _ = _build_two_family_message()
    table = ApprovalTable(
        [
            SignerApproval(
                kid=ecdsa_key.kid,
                algorithms=[Es256],
                families=[ECDSA_FAMILY],
                responsible_party=ON_CALL_PARTY,
                key=ecdsa_key,
            ),
            SignerApproval(
                kid=eddsa_key.kid,
                algorithms=["EDDSA"],
                families=[EDDSA_FAMILY],
                responsible_party=INDEPENDENT_WITNESS,
                role="archive_witness",
                key=eddsa_key,
            ),
        ],
        required_families=REQUIRED_FAMILIES,
    )

    report = message.verify_policy(table)

    assert report.accepted is True
    assert report.issues == []
    assert report.independence_satisfied is True
    assert set(report.responsible_parties) == {ON_CALL_PARTY, INDEPENDENT_WITNESS}
    assert all(signer.signature_valid is True for signer in report.signers)
    assert message.signers[0].verify_signature() is True
    assert message.signers[1].verify_signature() is True


def test_existing_sign1_verification_and_single_family_policy_remain_compatible():
    key = OKPKey.generate_key(crv="ED25519", optional_params={"ALG": EdDSA})
    key.kid = b"single-ed25519-key"
    message = Sign1Message(
        phdr={Algorithm: EdDSA, KID: key.kid},
        payload=PAYLOAD,
        key=key,
    )
    encoded = message.encode()
    received = Sign1Message.decode(encoded)
    received.key = key

    assert received.verify_signature() is True

    table = ApprovalTable(
        [
            SignerApproval(
                kid=key.kid,
                algorithms=["EDDSA"],
                families=["archive-final-approval"],
                responsible_party=INDEPENDENT_WITNESS,
                key=key,
            )
        ],
        required_families=["archive-final-approval"],
    )
    report = evaluate_signoff(received, table)

    assert report.accepted is True
    assert len(report.signers) == 1
    assert report.signers[0].signature_valid is True
    assert report.required_distinct_parties == 1


def test_algorithm_allowlist_rejects_valid_signature_with_unapproved_algorithm():
    message, ecdsa_key, eddsa_key, _ = _build_two_family_message()
    table = ApprovalTable(
        [
            SignerApproval(
                kid=ecdsa_key.kid,
                algorithms=["ES384"],
                families=[ECDSA_FAMILY],
                responsible_party=ON_CALL_PARTY,
                key=ecdsa_key,
            ),
            SignerApproval(
                kid=eddsa_key.kid,
                algorithms=["EDDSA"],
                families=[EDDSA_FAMILY],
                responsible_party=ON_CALL_PARTY,
                key=eddsa_key,
            ),
        ],
        required_families=REQUIRED_FAMILIES,
    )

    report = evaluate_signoff(message, table)

    assert report.signers[0].signature_valid is True
    assert report.signers[0].approved is False
    assert CODE_ALGORITHM_NOT_APPROVED in {issue.code for issue in report.signers[0].issues}
    assert report.families[0].covered is False
    assert report.accepted is False


def test_tampered_payload_is_cryptographically_invalid():
    message, ecdsa_key, eddsa_key, _ = _build_two_family_message()
    message.payload = PAYLOAD + b"tampered after signing"

    report = evaluate_signoff(message, _same_oncall_table(ecdsa_key, eddsa_key))

    assert [signer.signature_valid for signer in report.signers] == [False, False]
    assert CODE_SIGNATURE_INVALID in {issue.code for issue in report.issues}
    assert report.accepted is False


def test_missing_required_policy_family_is_explicitly_reported():
    message, ecdsa_key, eddsa_key, _ = _build_two_family_message()
    table = _same_oncall_table(
        ecdsa_key,
        eddsa_key,
        required_families=REQUIRED_FAMILIES + ["archive-independent-witness"],
    )

    report = evaluate_signoff(message, table)

    assert CODE_POLICY_FAMILY_UNCOVERED in {issue.code for issue in report.issues}
    assert report.uncovered_families == ["archive-independent-witness"]
    assert report.accepted is False


def test_unknown_kid_and_missing_key_are_typed_findings():
    message, _, _, _ = _build_two_family_message()
    table = ApprovalTable(
        [
            SignerApproval(
                kid=b"not-the-present-key",
                algorithms=["ES256"],
                families=[ECDSA_FAMILY],
                responsible_party=ON_CALL_PARTY,
            )
        ],
        required_families=[ECDSA_FAMILY],
    )

    report = evaluate_signoff(message, table)

    codes = {issue.code for issue in report.issues}
    assert CODE_SIGNER_UNKNOWN in codes
    assert "missing_verification_key" in codes
    assert report.accepted is False


def test_mapping_table_aliases_and_encoded_detached_payload():
    ecdsa_key, _ = _generate_keys()
    signer = CoseSignature(phdr={Algorithm: Es256, KID: ecdsa_key.kid}, key=ecdsa_key)
    message = SignMessage(phdr={}, signers=[signer])
    encoded = message.encode(detached_payload=PAYLOAD)

    table = ApprovalTable.from_mapping(
        {
            ecdsa_key.kid: {
                "algorithm": "ES256",
                "family": ECDSA_FAMILY,
                "owner": INDEPENDENT_WITNESS,
                "key": ecdsa_key,
            }
        },
        required_families=[ECDSA_FAMILY],
    )

    report = evaluate_signoff(encoded, table, detached_payload=PAYLOAD)

    assert report.accepted is True
    assert report.signers[0].signature_valid is True
    assert report.signers[0].responsible_party == INDEPENDENT_WITNESS
    assert json.loads(json.dumps(report.to_dict()))["accepted"] is True


def test_approval_table_rejects_ambiguous_identity_configuration():
    with pytest.raises(ValueError, match="responsible_party"):
        SignerApproval(
            kid=b"kid",
            algorithms=["ES256"],
            families=[ECDSA_FAMILY],
            responsible_party="",
        )

    approval = SignerApproval(
        kid=b"duplicate-kid",
        algorithms=["ES256"],
        families=[ECDSA_FAMILY],
        responsible_party=ON_CALL_PARTY,
    )
    with pytest.raises(ValueError, match="Duplicate approval KID"):
        ApprovalTable([approval, approval])
