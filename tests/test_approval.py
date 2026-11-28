from datetime import datetime, timezone

import pytest

from pycose.approval import (
    Delegation,
    ReviewStatus,
    Role,
    RoleRegistry,
    resolve_approval_chain,
    review_approval,
)
from pycose.headers import Algorithm, KID
from pycose.keys import EC2Key
from pycose.messages import Sign1Message, SignMessage
from pycose.messages.signer import CoseSignature


def _at(day: int, hour: int = 0) -> datetime:
    return datetime(2026, 11, day, hour, tzinfo=timezone.utc)


def _role(name: str, credential: bool = True) -> Role:
    key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})
    key.kid = name.encode('utf-8')
    return Role(
        name=name,
        key=key,
        credential=b'credential:' + name.encode('utf-8') if credential else None,
    )


def _sign1(role: Role, payload: bytes = b'device batch', kid: bytes = None) -> bytes:
    msg = Sign1Message(
        phdr={Algorithm: 'ES256', KID: role.kid if kid is None else kid},
        payload=payload,
    )
    msg.key = role.key
    return msg.encode()


def _sign(roles, payload: bytes = b'device batch') -> bytes:
    signers = [
        CoseSignature(phdr={Algorithm: 'ES256', KID: role.kid}, key=role.key)
        for role in roles
    ]
    return SignMessage(phdr={}, payload=payload, signers=signers).encode()


def _weekend_registry() -> RoleRegistry:
    on_call = _role('on-call')
    backup_a = _role('backup-a')
    backup_b = _role('backup-b')
    return RoleRegistry(
        roles=[on_call, backup_a, backup_b],
        delegations=[
            Delegation('on-call', 'backup-a', _at(28), _at(29, 12), proof=b'delegation-a'),
            Delegation('on-call', 'backup-b', _at(28, 12), _at(30), proof=b'delegation-b'),
        ],
    )


def test_overlapping_windows_require_coordination():
    registry = _weekend_registry()

    review = review_approval(
        [_sign1(registry.role('backup-a')), _sign1(registry.role('backup-b'))],
        registry,
        _at(29, 6),
    )

    assert review.status is ReviewStatus.NEEDS_COORDINATION
    assert review.selected is None
    assert review.roles_to_coordinate == ('backup-a', 'backup-b', 'on-call')
    assert review.verified_roles == ('backup-a', 'backup-b')
    assert len(review.chains) == 2
    assert {chain.root for chain in review.chains} == {'on-call'}
    assert all(fact.verified for fact in review.signature_facts)
    assert review.missing_evidence == ()


def test_unique_active_window_is_approved():
    registry = _weekend_registry()

    review = resolve_approval_chain(
        _sign1(registry.role('backup-a')), registry, _at(28, 6)
    )

    assert review.status is ReviewStatus.APPROVED
    assert review.selected is not None
    assert review.selected.path.roles == ('on-call', 'backup-a')
    assert review.selected.complete
    assert review.roles_to_coordinate == ()


def test_both_verify_but_only_one_window_is_active():
    registry = _weekend_registry()

    review = review_approval(
        [_sign1(registry.role('backup-a')), _sign1(registry.role('backup-b'))],
        registry,
        _at(28, 6),
    )

    assert review.status is ReviewStatus.NEEDS_COORDINATION
    assert review.selected is not None
    assert review.selected.signer == 'backup-a'
    assert review.verified_roles == ('backup-a', 'backup-b')
    assert review.roles_to_coordinate == ('backup-a', 'backup-b', 'on-call')


def test_nested_handover_keeps_the_full_chain():
    on_call = _role('on-call')
    backup_a = _role('backup-a')
    backup_b = _role('backup-b')
    registry = RoleRegistry(
        roles=[on_call, backup_a, backup_b],
        delegations=[
            Delegation('on-call', 'backup-a', _at(28), _at(30), proof=b'delegation-a'),
            Delegation('backup-a', 'backup-b', _at(28, 12), _at(29), proof=b'delegation-b'),
        ],
    )

    review = review_approval(_sign1(backup_b), registry, _at(28, 18))

    assert review.approved
    assert review.selected.path.roles == ('on-call', 'backup-a', 'backup-b')
    assert review.selected.path.root == 'on-call'
    assert review.selected.path.signer == 'backup-b'
    assert len(review.selected.path.delegations) == 2


def test_two_valid_delegations_to_the_same_signer_are_ambiguous():
    on_call = _role('on-call')
    backup_a = _role('backup-a')
    registry = RoleRegistry(
        roles=[on_call, backup_a],
        delegations=[
            Delegation('on-call', 'backup-a', _at(28), _at(30), proof=b'delegation-1'),
            Delegation('on-call', 'backup-a', _at(29), _at(30), proof=b'delegation-2'),
        ],
    )

    review = review_approval(_sign1(backup_a), registry, _at(29, 6))

    assert review.status is ReviewStatus.NEEDS_COORDINATION
    assert review.selected is None
    assert len(review.chains) == 2
    assert review.roles_to_coordinate == ('backup-a', 'on-call')


def test_half_open_windows_do_not_double_count_the_boundary():
    on_call = _role('on-call')
    backup_a = _role('backup-a')
    registry = RoleRegistry(
        roles=[on_call, backup_a],
        delegations=[
            Delegation('on-call', 'backup-a', _at(28), _at(29, 12), proof=b'delegation-a'),
        ],
    )

    review = review_approval(_sign1(backup_a), registry, _at(29, 12))

    assert review.status is ReviewStatus.REJECTED
    assert review.signature_facts[0].verified
    assert review.chains == ()


def test_missing_qualification_evidence_is_retained():
    on_call = _role('on-call')
    backup_a = _role('backup-a', credential=False)
    registry = RoleRegistry(
        roles=[on_call, backup_a],
        delegations=[
            Delegation('on-call', 'backup-a', _at(28), _at(30)),
        ],
    )

    review = review_approval(_sign1(backup_a), registry, _at(29, 6))

    assert review.approved
    assert review.selected is not None
    assert not review.selected.complete
    assert {item.kind for item in review.missing_evidence} == {'credential', 'delegation_proof'}
    assert {item.role for item in review.missing_evidence} == {'backup-a'}


def test_tampered_signature_is_rejected_but_original_fact_is_kept():
    registry = _weekend_registry()
    message = Sign1Message.decode(_sign1(registry.role('backup-a')))
    original = message.signature
    message.signature = b'\x00' * len(original)

    review = review_approval(message, registry, _at(28, 6))

    assert review.status is ReviewStatus.REJECTED
    assert review.selected is None
    fact = review.signature_facts[0]
    assert not fact.verified
    assert fact.signature == b'\x00' * len(original)
    assert fact.kid == b'backup-a'
    assert 'verification returned False' in fact.error


def test_sign_message_with_two_signers_is_a_coordination_case():
    registry = _weekend_registry()

    review = review_approval(
        _sign([registry.role('backup-a'), registry.role('backup-b')]),
        registry,
        _at(29, 6),
    )

    assert review.status is ReviewStatus.NEEDS_COORDINATION
    assert len(review.signature_facts) == 2
    assert [fact.signer_index for fact in review.signature_facts] == [0, 1]
    assert review.verified_roles == ('backup-a', 'backup-b')
    assert review.roles_to_coordinate == ('backup-a', 'backup-b', 'on-call')


def test_unknown_kid_is_reported_without_losing_the_signature():
    registry = _weekend_registry()

    review = review_approval(
        _sign1(registry.role('backup-a'), kid=b'ghost'), registry, _at(28, 6)
    )

    assert review.rejected
    fact = review.signature_facts[0]
    assert fact.kid == b'ghost'
    assert fact.candidate_roles == ()
    assert fact.signature
    assert 'no registered role' in fact.error


def test_receipt_time_must_be_timezone_aware():
    registry = _weekend_registry()

    with pytest.raises(ValueError, match='timezone-aware'):
        review_approval(_sign1(registry.role('backup-a')), registry, datetime(2026, 11, 28, 6))


def test_scoped_delegation_does_not_apply_to_another_scope():
    on_call = _role('on-call')
    backup_a = _role('backup-a')
    registry = RoleRegistry(
        roles=[on_call, backup_a],
        delegations=[
            Delegation('on-call', 'backup-a', _at(28), _at(30), scope='device-batch', proof=b'proof'),
        ],
    )

    review = review_approval(_sign1(backup_a), registry, _at(29, 6), scope='firmware')

    assert review.rejected
    assert review.verified_roles == ('backup-a',)
    assert review.roles_to_coordinate == ('backup-a',)

    without_scope = review_approval(_sign1(backup_a), registry, _at(29, 6))
    assert without_scope.rejected


def test_malformed_kid_does_not_fall_back_to_trying_every_key():
    registry = _weekend_registry()
    backup_a = registry.role('backup-a')
    message = Sign1Message(
        phdr={Algorithm: 'ES256', KID: b'backup-a'},
        uhdr={KID: b'backup-b'},
        payload=b'device batch',
    )
    message.key = backup_a.key

    review = review_approval(message.encode(), registry, _at(28, 6))

    assert review.rejected
    fact = review.signature_facts[0]
    assert fact.kid is None
    assert fact.candidate_roles == ()
    assert 'header error' in fact.error


def test_failed_batch_beside_a_valid_one_still_requires_coordination():
    registry = _weekend_registry()
    tampered = Sign1Message.decode(_sign1(registry.role('backup-b')))
    tampered.signature = b'\x00' * len(tampered.signature)

    review = review_approval(
        [_sign1(registry.role('backup-a')), tampered], registry, _at(29, 6)
    )

    assert review.status is ReviewStatus.NEEDS_COORDINATION
    assert review.selected is not None
    assert review.selected.signer == 'backup-a'
    assert set(review.roles_to_coordinate) == {'on-call', 'backup-a', 'backup-b'}
    assert [fact.verified for fact in review.signature_facts] == [True, False]


def test_keyless_registered_post_is_named_for_follow_up():
    on_call = _role('on-call')
    backup_a = Role(name='backup-a', kid=b'backup-a', credential=b'credential-a')
    registry = RoleRegistry(
        roles=[on_call, backup_a],
        delegations=[
            Delegation('on-call', 'backup-a', _at(28), _at(30), proof=b'proof'),
        ],
    )

    review = review_approval(_sign1(_role('signer'), kid=b'backup-a'), registry, _at(29, 6))

    assert review.rejected
    assert review.signature_facts[0].candidate_roles == ('backup-a',)
    assert review.roles_to_coordinate == ('backup-a',)
    assert review.missing_evidence[0].kind == 'key'


def test_detached_payload_is_verified_with_the_batch():
    registry = _weekend_registry()
    backup_a = registry.role('backup-a')
    message = Sign1Message(phdr={Algorithm: 'ES256', KID: backup_a.kid})
    message.key = backup_a.key
    encoded = message.encode(detached_payload=b'device batch')

    review = review_approval(
        encoded, registry, _at(28, 6), detached_payload=b'device batch'
    )

    assert review.approved
    assert review.selected.signer == 'backup-a'
