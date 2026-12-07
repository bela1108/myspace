from typing import Dict
from typing import Tuple

from detect_secrets.core.baseline_merge import merge_baselines
from detect_secrets.core.secrets_collection import SecretsCollection
from testing.factories import potential_secret_factory


def test_three_way_merge_keeps_each_branch_scope_and_legal_migration():
    placeholder = 'placeholder-value'
    base = SecretsCollection.load_from_baseline({'results': {
        'src/old.py': [
            potential_secret_factory(
                type='Token',
                filename='src/old.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
        'src/existing.py': [
            potential_secret_factory(
                type='Token',
                filename='src/existing.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})

    left = SecretsCollection.load_from_baseline({'results': {
        'src/renamed.py': [
            potential_secret_factory(
                type='Token',
                filename='src/renamed.py',
                secret=placeholder,
                line_number=3,
            ).json(),
        ],
        'src/existing.py': [
            potential_secret_factory(
                type='Token',
                filename='src/existing.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})
    right = SecretsCollection.load_from_baseline({'results': {
        'other/new.py': [
            potential_secret_factory(
                type='Token',
                filename='other/new.py',
                secret=placeholder,
            ).json(),
        ],
        'src/existing.py': [
            potential_secret_factory(
                type='Token',
                filename='src/existing.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})

    result = merge_baselines(base, left, right)

    assert _labels(result.collection) == {
        ('src/renamed.py', 'Token'): False,
        ('src/existing.py', 'Token'): False,
        ('other/new.py', 'Token'): None,
    }
    assert [decision.path for decision in result.report.approved_migrations] == [
        'src/renamed.py',
    ]
    assert [decision.path for decision in result.report.unapproved_additions] == [
        'other/new.py',
    ]
    assert result.report.requiring_resignature == []


def test_cross_directory_approval_does_not_transfer_from_other_directory():
    placeholder = 'placeholder-value'
    base = SecretsCollection.load_from_baseline({'results': {
        'src/old.py': [
            potential_secret_factory(
                type='Token',
                filename='src/old.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})
    left = SecretsCollection()
    right = SecretsCollection.load_from_baseline({'results': {
        'other/new.py': [
            potential_secret_factory(
                type='Token',
                filename='other/new.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})

    result = merge_baselines(base, left, right)

    assert _labels(result.collection) == {
        ('other/new.py', 'Token'): False,
    }
    assert result.report.approved_migrations == []
    assert result.report.unapproved_additions == []


def test_delete_and_readd_requires_resignature_even_with_same_digest():
    placeholder = 'placeholder-value'
    base = SecretsCollection.load_from_baseline({'results': {
        'src/existing.py': [
            potential_secret_factory(
                type='Token',
                filename='src/existing.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})
    left = SecretsCollection.load_from_baseline({'results': {
        'src/existing.py': [
            potential_secret_factory(
                type='Token',
                filename='src/existing.py',
                secret=placeholder,
                line_number=4,
            ).json(),
        ],
    }})
    right = SecretsCollection()

    result = merge_baselines(base, left, right)

    assert _labels(result.collection) == {
        ('src/existing.py', 'Token'): None,
    }
    assert [decision.reason for decision in result.report.requiring_resignature] == [
        'deleted-and-readded',
    ]


def test_conflicting_audit_decisions_require_resignature():
    base = SecretsCollection()
    left = SecretsCollection.load_from_baseline({'results': {
        'src/new.py': [
            potential_secret_factory(
                filename='src/new.py',
                secret='placeholder-value',
                is_secret=False,
            ).json(),
        ],
    }})
    right = SecretsCollection.load_from_baseline({'results': {
        'src/new.py': [
            potential_secret_factory(
                filename='src/new.py',
                secret='placeholder-value',
                is_secret=True,
            ).json(),
        ],
    }})

    result = merge_baselines(base, left, right)

    assert _labels(result.collection) == {
        ('src/new.py', 'type'): None,
    }
    assert [decision.reason for decision in result.report.requiring_resignature] == [
        'conflicting-decisions',
    ]


def test_same_digest_added_independently_to_same_directory_requires_resignature():
    placeholder = 'placeholder-value'
    base = SecretsCollection.load_from_baseline({'results': {
        'src/source.py': [
            potential_secret_factory(
                type='Token',
                filename='src/source.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})
    left = SecretsCollection.load_from_baseline({'results': {
        'src/left.py': [
            potential_secret_factory(
                type='Token',
                filename='src/left.py',
                secret=placeholder,
            ).json(),
        ],
        'src/source.py': [
            potential_secret_factory(
                type='Token',
                filename='src/source.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})
    right = SecretsCollection.load_from_baseline({'results': {
        'src/right.py': [
            potential_secret_factory(
                type='Token',
                filename='src/right.py',
                secret=placeholder,
            ).json(),
        ],
        'src/source.py': [
            potential_secret_factory(
                type='Token',
                filename='src/source.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})

    result = merge_baselines(base, left, right)

    assert _labels(result.collection) == {
        ('src/source.py', 'Token'): False,
        ('src/left.py', 'Token'): None,
        ('src/right.py', 'Token'): None,
    }
    assert sorted(
        decision.reason
        for decision in result.report.requiring_resignature
    ) == [
        'ambiguous-source',
        'ambiguous-source',
    ]


def test_same_source_renamed_by_both_branches_requires_resignature():
    placeholder = 'placeholder-value'
    base = SecretsCollection.load_from_baseline({'results': {
        'src/source.py': [
            potential_secret_factory(
                type='Token',
                filename='src/source.py',
                secret=placeholder,
                is_secret=False,
            ).json(),
        ],
    }})
    left = SecretsCollection.load_from_baseline({'results': {
        'src/left.py': [
            potential_secret_factory(
                type='Token',
                filename='src/left.py',
                secret=placeholder,
            ).json(),
        ],
    }})
    right = SecretsCollection.load_from_baseline({'results': {
        'src/right.py': [
            potential_secret_factory(
                type='Token',
                filename='src/right.py',
                secret=placeholder,
            ).json(),
        ],
    }})

    result = merge_baselines(base, left, right)

    assert _labels(result.collection) == {
        ('src/left.py', 'Token'): None,
        ('src/right.py', 'Token'): None,
    }
    assert sorted(
        decision.reason
        for decision in result.report.requiring_resignature
    ) == [
        'ambiguous-source',
        'ambiguous-source',
    ]


def _labels(collection: SecretsCollection) -> Dict[Tuple[str, str], object]:
    return {
        (secret.filename, secret.type): secret.is_secret
        for _, secret in collection
    }
