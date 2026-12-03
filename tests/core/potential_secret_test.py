import pytest

from detect_secrets.core.potential_secret import PotentialSecret
from testing.factories import potential_secret_factory


@pytest.mark.parametrize(
    'a, b, is_equal',
    [
        (
            potential_secret_factory(line_number=1),
            potential_secret_factory(line_number=2),
            True,
        ),
        (
            potential_secret_factory(type='A'),
            potential_secret_factory(type='B'),
            False,
        ),
        (
            potential_secret_factory(secret='A'),
            potential_secret_factory(secret='B'),
            False,
        ),
    ],
)
def test_equality(a, b, is_equal):
    assert (a == b) is is_equal

    # As a sanity check that it works both ways
    assert (a != b) is not is_equal


def test_secret_storage():
    secret = potential_secret_factory(secret='secret')
    assert secret.secret_hash != 'secret'


def test_json():
    secret = potential_secret_factory(secret='blah')
    for value in secret.json().values():
        assert value != 'blah'


@pytest.mark.parametrize(
    'kwargs',
    (
        {
            'line_number': 0,
        },
        {
            'is_secret': True,
            'is_verified': False,
        },
    ),
)
def test_load_secret_from_dict(kwargs):
    secret = potential_secret_factory(**kwargs)
    new_secret = PotentialSecret.load_secret_from_dict(secret.json())

    assert secret == new_secret
    assert new_secret.secret_value is None


def test_approval_metadata_round_trip():
    secret = potential_secret_factory(
        is_secret=False,
        approved_directory='test_data/training_samples',
        approved_purpose='training test credential',
    )

    new_secret = PotentialSecret.load_secret_from_dict(secret.json())

    assert new_secret == secret
    assert new_secret.is_secret is False
    assert new_secret.approved_directory == 'test_data/training_samples'
    assert new_secret.approved_purpose == 'training test credential'


def test_legacy_manual_decision_round_trip():
    secret = potential_secret_factory(is_secret=True, is_verified=True)

    new_secret = PotentialSecret.load_secret_from_dict(secret.json())

    assert new_secret.is_secret is True
    assert new_secret.is_verified is True
    assert new_secret.approved_directory == ''
    assert new_secret.approved_purpose == ''


def test_approval_metadata_does_not_change_secret_identity():
    secret = potential_secret_factory(secret='placeholder')
    approved_secret = potential_secret_factory(
        secret='placeholder',
        is_secret=False,
        approved_directory='test_data/training_samples',
        approved_purpose='training test credential',
    )

    assert secret == approved_secret
    assert hash(secret) == hash(approved_secret)


def test_approval_is_bound_to_directory_and_fingerprint():
    approved_secret = potential_secret_factory(
        filename='test_data/training_samples/credentials.py',
        secret='placeholder',
        is_secret=False,
        approved_directory='test_data/training_samples',
        approved_purpose='training test credential',
    )
    same_value_in_application = potential_secret_factory(
        filename='test_data/application_config.py',
        secret='placeholder',
    )
    different_value_in_sample = potential_secret_factory(
        filename='test_data/training_samples/other.py',
        secret='different-placeholder',
    )
    different_type_in_sample = potential_secret_factory(
        type='different type',
        filename='test_data/training_samples/other.py',
        secret='placeholder',
    )

    assert approved_secret.is_approved_for(
        potential_secret_factory(
            filename='test_data/training_samples/copied_sample.py',
            secret='placeholder',
        ),
    )
    assert not approved_secret.is_approved_for(same_value_in_application)
    assert not approved_secret.is_approved_for(different_value_in_sample)
    assert not approved_secret.is_approved_for(different_type_in_sample)


def test_blank_approval_purpose_is_incomplete():
    approved_secret = potential_secret_factory(
        filename='test_data/training_samples/credentials.py',
        secret='placeholder',
        is_secret=False,
        approved_directory='test_data/training_samples',
        approved_purpose='   ',
    )

    assert not approved_secret.has_complete_approval()


def test_blank_approval_directory_is_incomplete():
    approved_secret = potential_secret_factory(
        filename='test_data/training_samples/credentials.py',
        secret='placeholder',
        is_secret=False,
        approved_directory='   ',
        approved_purpose='training test credential',
    )

    assert not approved_secret.has_complete_approval()


def test_approval_requires_directory_path_segment():
    approved_secret = potential_secret_factory(
        filename='test_data/training_samples/credentials.py',
        secret='placeholder',
        is_secret=False,
        approved_directory='test_data/training',
        approved_purpose='training test credential',
    )
    same_prefix_filename = 'test_data/training_samples/credentials.py'
    same_prefix_secret = potential_secret_factory(
        filename=same_prefix_filename,
        secret='placeholder',
    )

    assert not approved_secret.is_approved_for(same_prefix_secret)


def test_approval_does_not_match_unrelated_directory_with_same_prefix():
    approved_secret = potential_secret_factory(
        filename='test_data/training_samples/credentials.py',
        secret='placeholder',
        is_secret=False,
        approved_directory='test_data/training_samples',
        approved_purpose='training test credential',
    )
    unrelated_secret = potential_secret_factory(
        filename='test_data/training_samples_backup/credentials.py',
        secret='placeholder',
    )

    assert not approved_secret.is_approved_for(unrelated_secret)


def test_approval_rejects_repository_root_directory():
    approved_secret = potential_secret_factory(
        filename='test_data/training_samples/credentials.py',
        secret='placeholder',
        is_secret=False,
        approved_directory='.',
        approved_purpose='training test credential',
    )
    candidate = potential_secret_factory(
        filename='test_data/application_config.py',
        secret='placeholder',
    )

    assert not approved_secret.is_approved_for(candidate)


def test_approval_rejects_path_traversal():
    approved_secret = potential_secret_factory(
        filename='test_data/training_samples/credentials.py',
        secret='placeholder',
        is_secret=False,
        approved_directory='test_data/training_samples/../../outside',
        approved_purpose='training test credential',
    )
    candidate = potential_secret_factory(
        filename='test_data/training_samples/credentials.py',
        secret='placeholder',
    )

    assert not approved_secret.is_approved_for(candidate)


def test_stringify():
    secret = potential_secret_factory(type='secret_type', secret='blah')
    assert str(secret) == (
        'Secret Type: secret_type\n'
        'Location:    filename:1\n'
    )
