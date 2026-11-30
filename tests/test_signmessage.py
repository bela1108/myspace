import random
from binascii import hexlify, unhexlify

import cbor2
import pytest

from pycose.algorithms import Es256
from pycose.headers import Algorithm, ContentType, KID
from pycose.keys import EC2Key
from pycose.keys.curves import P256
from pycose.keys.keyparam import KpAlg, KpKid
from pycose.messages.signmessage import SignMessage
from pycose.messages.signer import CoseSignature
from pycose.exceptions import CoseException
from tests.conftest import _setup_signers


_REGRESSION_SEED = 20261201
_REGRESSION_KIDS = (b'alpha', b'beta', b'gamma')
_REGRESSION_ORDERS = tuple(
    (order_id, order)
    for order_id, order in enumerate((
        (0, 1, 2),
        (0, 2, 1),
        (1, 0, 2),
        (1, 2, 0),
        (2, 0, 1),
        (2, 1, 0),
    ))
)
_REGRESSION_SPLITS = (1, 2)
_REGRESSION_PAYLOAD = b'archived COSE multi-sign payload'
_REGRESSION_PARENT_PHDR = {ContentType: 42}


def _regression_rng():
    return random.Random(_REGRESSION_SEED)


def _regression_private_keys():
    rng = _regression_rng()
    keys = {}
    for kid in _REGRESSION_KIDS:
        private_value = bytes(rng.getrandbits(8) for _ in range(P256.size))
        keys[kid] = EC2Key(
            crv=P256,
            d=private_value,
            optional_params={KpAlg: Es256, KpKid: kid})
    return keys


REGRESSION_PRIVATE_KEYS = _regression_private_keys()


def _regression_verification_key(kid):
    private_key = REGRESSION_PRIVATE_KEYS[kid]
    return EC2Key(
        crv=P256,
        x=private_key.x,
        y=private_key.y,
        optional_params={KpAlg: Es256, KpKid: kid})


def _regression_external_aad(kid):
    return b'aad:' + kid


def _regression_signer(kid, key):
    return CoseSignature(
        phdr={Algorithm: Es256},
        uhdr={KID: kid},
        key=key,
        external_aad=_regression_external_aad(kid))


def _signer_evidence(signer):
    return {
        'sig_structure': signer._create_sig_structure(),
        'signature': signer.signature,
        'phdr_encoded': signer.phdr_encoded,
    }


def _regression_baseline():
    baseline = {}
    for kid in _REGRESSION_KIDS:
        message = SignMessage(
            phdr=dict(_REGRESSION_PARENT_PHDR),
            payload=_REGRESSION_PAYLOAD,
            signers=[_regression_signer(kid, REGRESSION_PRIVATE_KEYS[kid])])
        signer = message.signers[0]
        baseline[kid] = {
            'parent_phdr_encoded': message.phdr_encoded,
            'sig_structure': signer._create_sig_structure(),
            'signature': signer.compute_signature(),
            'phdr_encoded': signer.phdr_encoded,
        }
    return baseline


REGRESSION_BASELINE = _regression_baseline()


def _evidence_drift(message):
    drift = []
    for signer in message.signers:
        kid = signer.uhdr[KID]
        expected = REGRESSION_BASELINE[kid]
        evidence = _signer_evidence(signer)

        if message.phdr_encoded != expected['parent_phdr_encoded']:
            drift.append("{}: parent protected header".format(kid.decode()))
        for field in ('sig_structure', 'signature', 'phdr_encoded'):
            if evidence[field] != expected[field]:
                drift.append("{}: {}".format(kid.decode(), field))
    return drift


def _use_verification_keys(message):
    for signer in message.signers:
        kid = signer.uhdr[KID]
        signer.key = _regression_verification_key(kid)
        signer.external_aad = _regression_external_aad(kid)


def _use_private_keys(message):
    for signer in message.signers:
        kid = signer.uhdr[KID]
        signer.key = REGRESSION_PRIVATE_KEYS[kid]
        signer.external_aad = _regression_external_aad(kid)


@pytest.mark.parametrize('split', _REGRESSION_SPLITS)
@pytest.mark.parametrize('order_id, order', _REGRESSION_ORDERS,
                         ids=[
                             "order-{}".format(item[0])
                             for item in _REGRESSION_ORDERS
                         ])
def test_two_stage_append_preserves_cose_multisign_evidence(
        tmp_path, order_id, order, split):
    ordered_kids = tuple(_REGRESSION_KIDS[index] for index in order)
    first_stage_kids = ordered_kids[:split]
    second_stage_kids = ordered_kids[split:]

    first_stage = SignMessage(
        phdr=dict(_REGRESSION_PARENT_PHDR),
        payload=_REGRESSION_PAYLOAD,
        signers=[
            _regression_signer(kid, REGRESSION_PRIVATE_KEYS[kid])
            for kid in first_stage_kids
        ])
    first_encoded = first_stage.encode()

    interrupted_path = tmp_path / \
        "cose-multisign-stage-{}.cbor".format(order_id)
    interrupted_path.write_bytes(first_encoded)
    recovered = SignMessage.decode(interrupted_path.read_bytes())

    assert [item.uhdr[KID] for item in recovered.signers] \
        == list(first_stage_kids)
    assert recovered.phdr_encoded == \
        REGRESSION_BASELINE[first_stage_kids[0]]['parent_phdr_encoded']
    assert recovered.payload == _REGRESSION_PAYLOAD

    _use_verification_keys(recovered)
    for signer in recovered.signers:
        assert signer.verify_signature()
    assert _evidence_drift(recovered) == []

    _use_private_keys(recovered)
    recovered.signers = recovered.signers + [
        _regression_signer(kid, REGRESSION_PRIVATE_KEYS[kid])
        for kid in second_stage_kids
    ]
    final_encoded = recovered.encode()
    final_message = SignMessage.decode(final_encoded)

    assert [item.uhdr[KID] for item in final_message.signers] \
        == list(ordered_kids)
    _use_verification_keys(final_message)

    for signer in final_message.signers:
        assert signer.verify_signature()

    drift = _evidence_drift(final_message)
    assert drift == [], "evidence drift: {}".format(", ".join(drift))


def test_sign_encoding(test_sign):
    test_input = test_sign['input']
    test_output = test_sign['output']

    signers = _setup_signers(test_input['signers'])

    msg = SignMessage(
        phdr=test_input['protected'],
        uhdr=test_input['unprotected'],
        payload=test_input['plaintext'],
        signers=signers)

    assert msg.phdr == test_input['protected']
    assert msg.uhdr == test_input['unprotected']

    for s, s_output in zip(msg.signers, test_output['signers']):
        assert hexlify(s._create_sig_structure()) == hexlify(s_output['structure'])
        if 'signature' in s_output:
            assert s.compute_signature() == s_output['signature']

    # remove signature for probabilistic behavior
    do_tag = test_sign['cbor_tag']
    msg_dec = cbor2.loads(msg.encode(tag=do_tag))
    test_dec = test_output['result']
    if 'signature' not in s_output:
        msg = msg_dec.value if do_tag else msg_dec
        for signer in msg[3]:
            signer[2] = b''

        msg = test_dec.value if do_tag else test_dec
        for signer in msg[3]:
            signer[2] = b''
    assert msg_dec == test_dec


def test_sign_decoding(test_sign):
    if not test_sign['cbor_tag']:
        pytest.skip("Missing CBOR tag")

    test_input = test_sign['input']
    test_output = test_sign['output']

    msg = SignMessage.decode(cbor2.dumps(test_output['result']))

    for s, s_input, s_output in zip(msg.signers, test_input['signers'], test_output['signers']):
        s.external_aad = unhexlify(s_input['external_aad'])
        s.key = s_input['signing_key']
        assert hexlify(s._create_sig_structure()) == hexlify(s_output['structure'])
        assert s.verify_signature()


def test_detached_payload():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    payload = "signed message".encode('utf-8')

    signer = CoseSignature(phdr={'ALG': 'ES256'})
    signer.key = ec2_key

    msg = SignMessage(phdr={}, signers=[signer])

    encoded = msg.encode(detached_payload=payload)

    msg = SignMessage.decode(encoded)
    
    assert msg.payload is None
    
    signer = msg.signers[0]
    signer.key = ec2_key

    assert signer.verify_signature(detached_payload=payload)


def test_fail_on_missing_payload_signing():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    signer = CoseSignature(phdr={'ALG': 'ES256'})
    signer.key = ec2_key

    msg = SignMessage(phdr={}, signers=[signer])

    with pytest.raises(CoseException, match="Missing payload"):
        msg.encode()


def test_fail_on_missing_payload_verification():
    ec2_key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})

    payload = "signed message".encode('utf-8')

    signer = CoseSignature(phdr={'ALG': 'ES256'})
    signer.key = ec2_key

    msg = SignMessage(phdr={}, signers=[signer])

    encoded = msg.encode(detached_payload=payload)

    msg = SignMessage.decode(encoded)

    signer = msg.signers[0]
    signer.key = ec2_key

    with pytest.raises(CoseException, match="Missing payload"):
        signer.verify_signature()
