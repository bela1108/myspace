import pytest

from pycose.algorithms import A128GCM, A128KW, A256GCM, A256KW
from pycose.exceptions import ReceiverResponsibilityError
from pycose.headers import Algorithm, IV, KID
from pycose.keys.keyops import DecryptOp, EncryptOp, UnwrapOp, WrapOp
from pycose.keys.keyparam import KpAlg, KpKeyOps, KpKid
from pycose.keys.symmetric import SymmetricKey
from pycose.messages.encmessage import EncMessage
from pycose.messages.recipient import KeyWrap
from pycose.receiver_policy import ReceiverManifest


PLAINTEXT = b'emergency material'
UNIT_A = 'duty-unit-a'
UNIT_B = 'duty-unit-b'
BACKUP = b'backup-operator'


def _wrap_key(length, kid, wrap_algorithm):
    return SymmetricKey.generate_key(length, {KpAlg: wrap_algorithm, KpKid: kid,
                                              KpKeyOps: [WrapOp, UnwrapOp]})


def _envelope(content_algorithm, wrap_algorithm, wrap_key, duplicate_backup=False):
    cek = SymmetricKey.generate_key(content_algorithm.get_key_length(),
                                    {KpAlg: content_algorithm, KpKeyOps: [EncryptOp, DecryptOp]})
    primary_kid = wrap_key.kid
    secondary_kid = b'unit-b-operator'
    secondary_key = _wrap_key(content_algorithm.get_key_length(), secondary_kid, wrap_algorithm)
    if duplicate_backup:
        recipients = [
            KeyWrap(uhdr={Algorithm: wrap_algorithm, KID: BACKUP}, key=wrap_key),
            KeyWrap(uhdr={Algorithm: wrap_algorithm, KID: BACKUP}, key=wrap_key),
        ]
    else:
        recipients = [
            KeyWrap(uhdr={Algorithm: wrap_algorithm, KID: primary_kid}, key=wrap_key),
            KeyWrap(uhdr={Algorithm: wrap_algorithm, KID: secondary_kid}, key=secondary_key),
        ]

    message = EncMessage(
        phdr={Algorithm: content_algorithm},
        uhdr={IV: b'0123456789abcdef'[:12]},
        payload=PLAINTEXT,
        key=cek,
        recipients=recipients,
    )
    encoded = message.encode()
    decoded = EncMessage.decode(encoded)
    for recipient in decoded.recipients:
        if recipient.get_attr(KID) == primary_kid:
            recipient.key = wrap_key
        else:
            recipient.key = secondary_key
    return decoded


def _manifest():
    return ReceiverManifest({
        b'unit-a-operator': UNIT_A,
        b'unit-b-operator': UNIT_B,
        BACKUP: UNIT_B,
    }, {UNIT_A, UNIT_B})


def test_manifest_deduplicates_identities_across_recipient_hierarchy():
    nested = KeyWrap(uhdr={Algorithm: A128KW, KID: BACKUP})
    outer = KeyWrap(uhdr={Algorithm: A128KW, KID: BACKUP}, recipients=[nested])
    manifest = ReceiverManifest({BACKUP: UNIT_B}, {UNIT_B})

    identities, units, unknown = manifest.authorize([outer, outer])

    assert identities == {BACKUP}
    assert units == {UNIT_B}
    assert unknown == []


def test_nested_recipient_identity_is_decoded_from_envelope():
    inner_key = _wrap_key(16, b'unit-b-operator', A128KW)
    outer_key = _wrap_key(16, b'unit-a-operator', A128KW)
    inner = KeyWrap(uhdr={Algorithm: A128KW, KID: b'unit-b-operator'}, key=inner_key)
    outer = KeyWrap(uhdr={Algorithm: A128KW, KID: b'unit-a-operator'}, key=outer_key, recipients=[inner])
    cek = SymmetricKey.generate_key(16, {KpAlg: A128GCM, KpKeyOps: [EncryptOp, DecryptOp]})
    message = EncMessage(
        phdr={Algorithm: A128GCM},
        uhdr={IV: b'0123456789ab'},
        payload=PLAINTEXT,
        key=cek,
        recipients=[outer],
    )
    inner.payload = A128KW.key_wrap(inner_key, cek.k)
    outer.payload = A128KW.key_wrap(outer_key, inner_key.k)

    decoded = EncMessage.decode(message.encode(encrypt=False))

    assert decoded.recipients[0].get_attr(KID) == b'unit-a-operator'
    assert decoded.recipients[0].recipients[0].get_attr(KID) == b'unit-b-operator'


def test_distinct_duty_units_can_release_material():
    first = _envelope(A128GCM, A128KW, _wrap_key(16, b'unit-a-operator', A128KW))
    second = _envelope(A256GCM, A256KW, _wrap_key(32, b'unit-a-operator', A256KW))
    manifest = _manifest()

    assert first.decrypt_with_local_responsibility(manifest) == PLAINTEXT
    assert second.decrypt_with_local_responsibility(manifest) == PLAINTEXT


def test_duplicate_backup_identity_contributes_only_one_receiver():
    envelope = _envelope(A128GCM, A128KW, _wrap_key(16, BACKUP, A128KW), duplicate_backup=True)

    with pytest.raises(ReceiverResponsibilityError) as exc_info:
        envelope.decrypt_with_local_responsibility(_manifest())

    assert UNIT_B in str(exc_info.value)
    assert UNIT_A in str(exc_info.value)
    assert PLAINTEXT not in str(exc_info.value).encode()
    assert envelope.key is None


def test_unknown_identity_does_not_contribute_receiving_responsibility():
    envelope = _envelope(A128GCM, A128KW, _wrap_key(16, b'unit-a-operator', A128KW))
    envelope.recipients[1].uhdr[KID] = b'unregistered-operator'
    manifest = _manifest()

    with pytest.raises(ReceiverResponsibilityError) as exc_info:
        envelope.decrypt_with_local_responsibility(manifest)

    assert b'unregistered-operator' in str(exc_info.value).encode()
    assert UNIT_B in str(exc_info.value)
    assert PLAINTEXT not in str(exc_info.value).encode()
    assert envelope.key is None


def test_algorithm_route_errors_remain_available_when_result_is_quarantined():
    envelope = _envelope(A256GCM, A256KW, _wrap_key(32, b'unit-a-operator', A256KW))
    envelope.recipients[1].key = SymmetricKey.generate_key(
        32, {KpAlg: A256KW, KpKid: BACKUP, KpKeyOps: [WrapOp, UnwrapOp]})

    with pytest.raises(ReceiverResponsibilityError) as exc_info:
        envelope.decrypt_with_local_responsibility(_manifest())

    route_errors = exc_info.value.route_errors
    assert (1, A256KW.identifier, b'unit-b-operator') in route_errors
    assert PLAINTEXT not in str(exc_info.value).encode()
