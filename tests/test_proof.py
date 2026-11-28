import pytest

from pycose.algorithms import Es256, Es384, EdDSA, Ps256
from pycose.headers import Algorithm
from pycose.keys import EC2Key, OKPKey, RSAKey
from pycose.messages import Sign1Message
from pycose.messages.signer import CoseSignature
from pycose.messages.signmessage import SignMessage
from pycose.proof import (
    SIGNATURE_POLICY,
    SignatureProof,
    build_signature_proof,
    list_signature_policies,
)


PAYLOAD = b'packaging team delivery manifest'


def _sign1_round_trip(key, alg):
    msg = Sign1Message(phdr={'ALG': alg}, payload=PAYLOAD)
    msg.key = key
    encoded = msg.encode()

    decoded = Sign1Message.decode(encoded)
    decoded.key = key
    return msg, decoded, encoded


@pytest.mark.parametrize('alg, crv, key_class', [
    ('ES256', 'P_256', EC2Key),
    ('ES384', 'P_384', EC2Key),
    ('EDDSA', 'ED25519', OKPKey),
])
def test_sign1_proof_for_legal_test_signatures(alg, crv, key_class):
    key = key_class.generate_key(crv=crv, optional_params={'ALG': alg, 'KID': b'delivery-key'})

    _, decoded, _ = _sign1_round_trip(key, alg)
    proof = decoded.signature_proof()

    assert isinstance(proof, SignatureProof)
    assert proof.valid is True
    assert proof.error is None
    assert proof.algorithm == alg
    assert proof.signature == decoded.signature
    assert proof.key_id == b'delivery-key'
    assert proof.clause == SIGNATURE_POLICY[decoded.get_attr(Algorithm)].clause

    proof_dict = proof.as_dict()
    assert proof_dict['valid'] is True
    assert proof_dict['algorithm_id'] < 0
    assert proof_dict['key_type'] in {'EC2', 'OKP'}
    assert proof_dict['signature'] == decoded.signature

    # the proof is reproducible and therefore comparable
    assert decoded.signature_proof().as_dict() == proof_dict


def test_rsa_pss_proof_links_algorithm_key_and_clause():
    key = RSAKey.generate_key(2048, optional_params={'ALG': 'PS256'})

    _, decoded, _ = _sign1_round_trip(key, 'PS256')
    proof = decoded.signature_proof()

    assert proof.valid is True
    assert proof.algorithm == 'PS256'
    assert proof.algorithm_id == Ps256.identifier
    assert proof.key_type == 'RSA'
    assert '2048-bit modulus' in proof.key_description
    assert proof.clause == 'RFC 8152 Section 8.1'


def test_proof_detects_tampered_signature_without_resigning():
    key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})
    _, decoded, encoded = _sign1_round_trip(key, 'ES256')

    tampered = bytearray(decoded.signature)
    tampered[0] ^= 0x01
    decoded.signature = bytes(tampered)

    proof = decoded.signature_proof()

    assert proof.valid is False
    assert proof.error == 'Signature verification failed'
    assert proof.algorithm == 'ES256'
    assert proof.clause == 'RFC 8152 Section 8.1'
    # the untouched encoded message still verifies after a fresh decode
    fresh = Sign1Message.decode(encoded)
    fresh.key = key
    assert fresh.verify_signature() is True


def test_proof_detects_tampered_payload():
    key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})
    _, decoded, _ = _sign1_round_trip(key, 'ES256')

    decoded.payload = PAYLOAD + b' tampered'

    proof = decoded.signature_proof()

    assert proof.valid is False
    assert proof.signature  # signature itself is retained and reported


def test_detached_payload_proof():
    key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    msg = Sign1Message(phdr={'ALG': 'ES256'})
    msg.key = key
    encoded = msg.encode(detached_payload=PAYLOAD)

    decoded = Sign1Message.decode(encoded)
    decoded.key = key

    proof = decoded.signature_proof(detached_payload=PAYLOAD)
    assert proof.valid is True
    assert proof.context == 'Signature1'

    assert decoded.signature_proof(detached_payload=PAYLOAD + b'x').valid is False


def test_proof_respects_external_aad():
    key = OKPKey.generate_key(crv='ED25519', optional_params={'ALG': 'EDDSA'})

    msg = Sign1Message(phdr={'ALG': 'EDDSA'}, payload=PAYLOAD, external_aad=b'aad')
    msg.key = key
    decoded = Sign1Message.decode(msg.encode())
    decoded.key = key
    decoded.external_aad = b'aad'

    assert decoded.signature_proof().valid is True

    decoded.external_aad = b'wrong-aad'
    proof = decoded.signature_proof()
    assert proof.valid is False
    assert proof.clause == 'RFC 8152 Section 8.2'


def test_sign_message_returns_proof_manifest_for_every_signer():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})
    rsa_key = RSAKey.generate_key(2048, optional_params={'ALG': 'PS256'})

    signers = [
        CoseSignature(phdr={'ALG': 'ES256'}, key=ec2_key),
        CoseSignature(phdr={'ALG': 'PS256'}, key=rsa_key),
    ]
    msg = SignMessage(phdr={}, payload=PAYLOAD, signers=signers)
    encoded = msg.encode()

    decoded = SignMessage.decode(encoded)
    decoded.signers[0].key = ec2_key
    decoded.signers[1].key = rsa_key

    proofs = decoded.signature_proofs()

    assert len(proofs) == 2
    assert all(isinstance(proof, SignatureProof) for proof in proofs)
    assert [proof.algorithm for proof in proofs] == ['ES256', 'PS256']
    assert all(proof.valid for proof in proofs)
    assert proofs[0].key_type == 'EC2'
    assert proofs[1].key_type == 'RSA'
    assert all(proof.clause.startswith('RFC 8152 Section 8') for proof in proofs)


def test_policy_manifest_is_comparable_and_cites_clauses():
    policies = list_signature_policies()

    assert len(policies) == len(SIGNATURE_POLICY)
    entries = {entry['algorithm']: entry for entry in policies}

    assert entries['ES256']['identifier'] == Es256.identifier
    assert entries['ES384']['identifier'] == Es384.identifier
    assert entries['EDDSA']['identifier'] == EdDSA.identifier
    assert entries['ES256']['clause'] == 'RFC 8152 Section 8.1'
    assert entries['EDDSA']['clause'] == 'RFC 8152 Section 8.2'
    assert entries['PS256']['key_types'] == ['RSA']
    assert entries['EDDSA']['key_types'] == ['OKP']


def test_legacy_interfaces_keep_their_return_values():
    key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256', 'KEY_OPS': ['SIGN', 'VERIFY']})
    msg = Sign1Message(phdr={'ALG': 'ES256'}, payload=PAYLOAD)
    msg.key = key

    signature = msg.compute_signature()
    encoded = msg.encode()

    decoded = Sign1Message.decode(encoded)
    decoded.key = key

    assert isinstance(signature, bytes)
    assert isinstance(encoded, bytes)
    assert decoded.verify_signature() is True
    assert decoded.signature == signature
    # proof generation does not alter the signature or legacy bool result
    signature_before = decoded.signature
    decoded.signature_proof()
    assert decoded.signature == signature_before
    assert decoded.verify_signature() is True


def test_build_signature_proof_reports_missing_key_as_invalid():
    key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})
    msg = Sign1Message(phdr={'ALG': 'ES256'}, payload=PAYLOAD)
    msg.key = key
    encoded = msg.encode()

    decoded = Sign1Message.decode(encoded)
    proof = build_signature_proof(decoded)

    assert proof.valid is False
    assert 'Key cannot be None' in proof.error
    assert proof.algorithm == 'ES256'
    assert proof.key_type == 'NONE'
