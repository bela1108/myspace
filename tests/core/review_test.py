import json

import pytest

from detect_secrets.audit.iterator import get_secret_iterator
from detect_secrets.constants import VerifiedResult
from detect_secrets.core import baseline
from detect_secrets.core.potential_secret import PotentialSecret
from detect_secrets.core.review import APPROVE
from detect_secrets.core.review import REJECT
from detect_secrets.core.review import Review
from detect_secrets.core.review import ReviewPolicy
from detect_secrets.core.review import ReviewStatus
from detect_secrets.core.secrets_collection import SecretsCollection
from detect_secrets.settings import get_settings
from testing.factories import potential_secret_factory


def test_review_json_round_trip():
    review = Review(reviewer='code-author', decision=APPROVE, created_at='2026-01-01')
    assert Review.from_dict(review.json()) == review


def test_review_rejects_unknown_decisions():
    with pytest.raises(ValueError):
        Review(reviewer='someone', decision='maybe')


def test_policy_from_baseline():
    assert ReviewPolicy.from_baseline({}) == ReviewPolicy()
    assert ReviewPolicy.from_baseline({
        'review_policy': {'enabled': True, 'required_approvals': 2},
    }) == ReviewPolicy.dual()


def _secret(reviews=(), is_secret=None, secret='value') -> PotentialSecret:
    secret = potential_secret_factory(secret=secret, filename='example.py', is_secret=is_secret)
    for reviewer, decision in reviews:
        secret.record_review(reviewer, decision)
    return secret


def test_author_signing_twice_is_not_independent():
    secret = _secret(reviews=[('code-author', APPROVE), ('code-author', APPROVE)])

    assert secret.review_status(ReviewPolicy.dual()) == ReviewStatus.PENDING
    assert secret.is_secret is None


def test_second_independent_approver_enters_approved_set():
    secret = _secret(reviews=[('code-author', APPROVE), ('team-lead', APPROVE)])

    status = secret.apply_review_policy(ReviewPolicy.dual())
    assert status == ReviewStatus.APPROVED
    assert secret.is_secret is False


def test_single_rejection_blocks_finding():
    secret = _secret(reviews=[('team-lead', REJECT)])

    status = secret.apply_review_policy(ReviewPolicy.dual())
    assert status == ReviewStatus.BLOCKED
    assert secret.is_secret is True


def test_conflict_needs_independent_adjudicator():
    secret = _secret(reviews=[('code-author', APPROVE), ('team-lead', REJECT)])
    policy = ReviewPolicy.dual()

    status = secret.apply_review_policy(policy)
    assert status == ReviewStatus.CONFLICT
    assert secret.is_secret is None
    assert 'adjudicate' in secret.explain_review(policy)
    assert 'code-author' in secret.explain_review(policy)
    assert 'team-lead' in secret.explain_review(policy)


def test_third_independent_approver_resolves_conflict():
    secret = _secret(reviews=[
        ('code-author', APPROVE),
        ('team-lead', REJECT),
        ('security-owner', APPROVE),
    ])

    assert secret.apply_review_policy(ReviewPolicy.dual()) == ReviewStatus.APPROVED
    assert secret.is_secret is False


def test_legacy_label_is_queryable_but_not_approved():
    secret = _secret(is_secret=False)
    policy = ReviewPolicy.dual()

    assert secret.review_status(policy) == ReviewStatus.LEGACY
    assert 'Manual migration' in secret.explain_review(policy)
    assert 'legacy_review_evidence' in secret.explain_review(policy)


def test_legacy_label_is_reauditable_under_dual_policy():
    secrets = SecretsCollection()
    secrets.review_policy = ReviewPolicy.dual()
    secrets['example.py'].add(_secret(is_secret=False, secret='legacy'))

    iterator = get_secret_iterator(secrets)
    assert len(iterator.collection) == 1
    assert secrets.approved_secrets() == []


def test_verified_result_does_not_trust_unconfirmed_labels():
    policy = ReviewPolicy.dual()
    get_settings().review_policy = policy

    legacy = _secret(is_secret=False, secret='legacy')
    approved = _secret(
        reviews=[('code-author', APPROVE), ('team-lead', APPROVE)],
        secret='approved',
    )
    approved.apply_review_policy(policy)

    assert VerifiedResult.from_secret(legacy) == VerifiedResult.UNVERIFIED
    assert VerifiedResult.from_secret(approved) == VerifiedResult.VERIFIED_FALSE


def test_disabled_policy_preserves_historical_behavior():
    secret = _secret(is_secret=False)

    assert secret.review_status(ReviewPolicy()) == ReviewStatus.APPROVED


def test_approved_set_only_contains_independent_confirmations():
    secrets = SecretsCollection()
    secrets.review_policy = ReviewPolicy.dual()
    secrets['example.py'].update({
        _secret(reviews=[('code-author', APPROVE), ('code-author', APPROVE)], secret='pending'),
        _secret(reviews=[('code-author', APPROVE), ('team-lead', APPROVE)], secret='approved'),
        _secret(reviews=[('code-author', APPROVE), ('team-lead', REJECT)], secret='conflict'),
        _secret(is_secret=False, secret='legacy'),
    })

    assert [secret.secret_hash for secret in secrets.approved_secrets()] == [
        PotentialSecret.hash_secret('approved'),
    ]
    assert [secret.secret_hash for secret in secrets.pending_secrets()] == [
        PotentialSecret.hash_secret('pending'),
    ]
    assert [secret.secret_hash for secret in secrets.conflicting_secrets()] == [
        PotentialSecret.hash_secret('conflict'),
    ]
    assert [secret.secret_hash for secret in secrets.legacy_secrets()] == [
        PotentialSecret.hash_secret('legacy'),
    ]


def test_merge_preserves_evidence_without_auto_approving():
    old = SecretsCollection()
    old_secret = _secret(reviews=[('code-author', APPROVE)])
    old['example.py'].add(old_secret)

    new = SecretsCollection()
    new.review_policy = ReviewPolicy.dual()
    new['example.py'].add(
        potential_secret_factory(secret='value', filename='example.py'),
    )
    new.merge(old)

    merged = next(iter(new['example.py']))
    assert merged.review_status(ReviewPolicy.dual()) == ReviewStatus.PENDING
    assert new.approved_secrets() == []
    assert new.last_merge_summary is not None
    assert new.last_merge_summary['counts']['pending'] == 1
    assert 'other than' in new.last_merge_summary['blocked'][0]['unblock']


def test_merge_carries_completed_approval():
    old = SecretsCollection()
    old['example.py'].add(_secret(reviews=[('code-author', APPROVE), ('team-lead', APPROVE)]))

    new = SecretsCollection()
    new.review_policy = ReviewPolicy.dual()
    new['example.py'].add(
        potential_secret_factory(secret='value', filename='example.py'),
    )
    new.merge(old)

    merged = next(iter(new['example.py']))
    assert merged.review_status(ReviewPolicy.dual()) == ReviewStatus.APPROVED
    assert merged.is_secret is False
    assert new.approved_secrets()


def test_merge_keeps_legacy_evidence_bag():
    evidence = {
        'source_version': '0.14.2',
        'results': {'example.py': [{'hashed_secret': 'deadbeef'}]},
    }
    old = SecretsCollection()
    old.legacy_review_evidence = evidence

    new = SecretsCollection()
    new.merge(old)

    assert new.legacy_review_evidence == evidence


def test_review_evidence_round_trips_through_baseline():
    secrets = SecretsCollection()
    secrets.review_policy = ReviewPolicy.dual()
    secret = _secret(reviews=[('code-author', APPROVE), ('team-lead', APPROVE)])
    secret.apply_review_policy(ReviewPolicy.dual())
    secrets['example.py'].add(secret)

    output = json.loads(json.dumps(baseline.format_for_output(secrets, is_slim_mode=True)))
    reloaded = baseline.load(output)

    assert reloaded.review_policy == ReviewPolicy.dual()
    restored = next(iter(reloaded))[1]
    assert [review.reviewer for review in restored.reviews] == ['code-author', 'team-lead']
    assert restored.review_status(ReviewPolicy.dual()) == ReviewStatus.APPROVED


def test_upgrade_preserves_legacy_labels_as_evidence():
    old_baseline = {
        'version': '0.14.2',
        'plugins_used': [],
        'results': {
            'example.py': [
                {
                    'type': 'Base64 High Entropy String',
                    'filename': 'example.py',
                    'hashed_secret': 'deadbeef',
                    'is_secret': False,
                },
            ],
        },
    }

    upgraded = baseline.upgrade(old_baseline)

    evidence = upgraded['legacy_review_evidence']
    assert evidence['source_version'] == '0.14.2'
    assert evidence['results'] == old_baseline['results']
    assert 'manual migration' in evidence['note'].lower()

    # The caller's dictionary is not mutated as a side effect of upgrading.
    assert old_baseline['version'] == '0.14.2'


def test_legacy_evidence_survives_an_audit_style_rewrite():
    old_baseline = {
        'version': '0.14.2',
        'plugins_used': [],
        'results': {
            'example.py': [
                {
                    'type': 'Base64 High Entropy String',
                    'filename': 'example.py',
                    'hashed_secret': 'deadbeef',
                    'is_secret': False,
                },
            ],
        },
    }

    upgraded = baseline.upgrade(old_baseline)
    reloaded = baseline.load(upgraded)

    assert reloaded.legacy_review_evidence == upgraded['legacy_review_evidence']
    assert reloaded.legacy_secrets(ReviewPolicy.dual())
    rewritten = baseline.format_for_output(reloaded, is_slim_mode=True)
    assert rewritten['legacy_review_evidence'] == upgraded['legacy_review_evidence']
