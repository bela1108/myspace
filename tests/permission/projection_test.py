import pytest

from detect_secrets.permission.ownership import OwnershipManifest
from detect_secrets.permission.projection import BaselineCapability
from detect_secrets.permission.projection import PermissionProjection
from detect_secrets.permission.projection import build_evidence_id
from detect_secrets.permission.stats import PermissionStatistics
from detect_secrets.permission.stats import REASON_NO_CLAIM
from detect_secrets.permission.stats import REASON_OTHER_TEAM_OWNED
from detect_secrets.permission.stats import REASON_OUTSIDE_TRANSFER_WINDOW


def test_capability_detection(three_false_positive_baseline):
    assert BaselineCapability.detect(three_false_positive_baseline) == BaselineCapability.TIMED

    legacy = {
        'results': {
            'a.py': [{'hashed_secret': 'h', 'type': 't'}],
        },
    }
    assert BaselineCapability.detect(legacy) == BaselineCapability.LEGACY


def test_evidence_id_is_stable_and_not_the_raw_hash():
    entry = {'hashed_secret': 'deadbeef', 'type': 'AWS Access Key'}
    first = build_evidence_id('svc/x.py', entry)
    second = build_evidence_id('svc/x.py', entry)
    assert first == second
    assert first.startswith('ev-')
    assert 'deadbeef' not in first


def test_projection_keeps_owned_and_in_window_history(manifest, three_false_positive_baseline):
    projection = PermissionProjection(manifest)
    view = projection.project_baseline(three_false_positive_baseline, 'payments')

    # Three pieces of evidence exist in total; payments must not see growth's.
    assert view['projection']['evidence_count'] == 2
    assert set(view['results']) == {
        'services/payments/checkout.py',
        'services/archive/handoff/billing.py',
    }
    assert 'services/growth/onboarding.py' not in view['results']


def test_transfer_window_boundaries_define_historical_interval(manifest):
    projection = PermissionProjection(manifest)
    filename = 'services/archive/handoff/billing.py'

    visible_in_window, interval_in = projection.can_see(
        'payments', filename, '2026-03-15',
    )
    assert visible_in_window is True
    assert interval_in.start == '2026-01-01'
    assert interval_in.end == '2026-06-30'
    assert interval_in.exact is True

    visible_after, interval_out = projection.can_see(
        'payments', filename, '2026-09-01',
    )
    assert visible_after is False
    assert interval_out.basis == 'outside_transfer_window'


def test_multiple_transfers_keep_their_own_windows(manifest):
    manifest = OwnershipManifest.from_dict(
        {
            'paths': [{'prefix': 'svc', 'team': 'growth'}],
            'transfers': [
                {
                    'prefix': 'svc',
                    'from_team': 'growth',
                    'to_team': 'payments',
                    'effective_from': '2026-01-01',
                    'effective_to': '2026-02-01',
                },
                {
                    'prefix': 'svc',
                    'from_team': 'growth',
                    'to_team': 'payments',
                    'effective_from': '2026-05-01',
                    'effective_to': '2026-06-01',
                },
            ],
        },
    )
    projection = PermissionProjection(manifest)
    filename = 'svc/thing.py'

    assert projection.can_see('payments', filename, '2026-01-15')[0] is True
    assert projection.can_see('payments', filename, '2026-03-15')[0] is False
    assert projection.can_see('payments', filename, '2026-05-15')[0] is True


def test_legacy_baseline_falls_back_to_minimum_confirmable_scope(
    manifest,
    three_false_positive_baseline,
):
    for entries in three_false_positive_baseline['results'].values():
        for entry in entries:
            entry.pop('observed_on')

    projection = PermissionProjection(manifest, capability=BaselineCapability.LEGACY)
    view = projection.project_baseline(three_false_positive_baseline, 'payments')

    # Without timestamps both transferred entries are confirmable by path only,
    # so the window cannot be narrowed.
    assert view['projection']['capability'] == 'legacy'
    assert 'no per-entry timestamps' in view['projection']['minimum_confirmable_scope']
    handoff = view['results']['services/archive/handoff/billing.py'][0]
    assert handoff['visibility']['exact'] is False
    assert handoff['visibility']['basis'] == 'transferred_path_legacy'


def test_projected_fields_are_limited_to_public_allowlist(
    manifest,
    three_false_positive_baseline,
):
    view = PermissionProjection(manifest).project_baseline(
        three_false_positive_baseline,
        'payments',
    )
    allowed = set(view['projection']['public_fields'])
    for entries in view['results'].values():
        for entry in entries:
            assert set(entry).issubset(allowed)
            assert 'hashed_secret' not in entry
            assert 'line_number' not in entry
            assert 'secret_value' not in entry


def test_late_correction_is_visible_without_context(manifest, three_false_positive_baseline):
    view = PermissionProjection(manifest, today='2026-05-01').project_baseline(
        three_false_positive_baseline,
        'payments',
    )
    handoff = view['results']['services/archive/handoff/billing.py'][0]
    assert handoff['status'] == 'false_positive'
    assert handoff['corrections'] == [
        {
            'status': 'false_positive',
            'reason': 'test-fixture-string',
            'recorded_on': '2026-04-10',
            'applied_at': '2026-03-15',
            'is_late': True,
        },
    ]


def test_audit_export_strips_plaintext_and_source_lines(manifest):
    audit_rows = [
        {
            'filename': 'services/payments/checkout.py',
            'types': ['AWS Access Key'],
            'secrets': 'AKIA-PLAINTEXT-VALUE',
            'lines': {12: 'aws_key = AKIA-PLAINTEXT-VALUE'},
            'category': 'VERIFIED_FALSE',
            'hashed_secret': 'hash-payments-1',
            'observed_on': '2026-03-01',
        },
        {
            'filename': 'services/growth/onboarding.py',
            'types': ['AWS Access Key'],
            'secrets': 'AKIA-OTHER-TEAM',
            'lines': {30: 'aws_key = AKIA-OTHER-TEAM'},
            'category': 'VERIFIED_FALSE',
            'hashed_secret': 'hash-growth-1',
            'observed_on': '2026-03-01',
        },
    ]
    projection = PermissionProjection(manifest)
    export = projection.project_audit_export(audit_rows, 'payments')

    assert len(export['results']) == 1
    row = export['results'][0]
    assert row['status'] == 'false_positive'
    assert row['evidence_id'].startswith('ev-')
    assert 'secrets' not in row
    assert 'lines' not in row
    assert 'hashed_secret' not in row
    assert 'AKIA-PLAINTEXT-VALUE' not in str(export)
    assert 'AKIA-OTHER-TEAM' not in str(export)


def test_statistics_count_same_evidence_under_both_permission_models(
    manifest,
    three_false_positive_baseline,
):
    stats = PermissionStatistics(manifest).calculate(
        three_false_positive_baseline,
        'payments',
    )

    # All three pieces of evidence are false positives.
    legacy = stats['legacy_permissions']['counts']
    projected = stats['projected_permissions']['counts']
    assert legacy == {
        'confirmed_secret': 0,
        'false_positive': 3,
        'unreviewed': 0,
        'total': 3,
    }
    assert projected['false_positive'] == 2
    assert stats['hidden']['total'] == 1
    assert stats['hidden']['reasons'] == {
        REASON_OTHER_TEAM_OWNED: {
            'confirmed_secret': 0,
            'false_positive': 1,
            'unreviewed': 0,
            'total': 1,
        },
    }


def test_statistics_explain_each_hidden_reason(manifest, three_false_positive_baseline):
    # Add an entry observed after the transfer window closed.
    three_false_positive_baseline['results']['services/archive/handoff/billing.py'].append(
        {
            'type': 'AWS Access Key',
            'filename': 'services/archive/handoff/billing.py',
            'hashed_secret': 'hash-handoff-after-window',
            'is_verified': False,
            'is_secret': False,
            'observed_on': '2026-09-01',
        },
    )
    three_false_positive_baseline['results']['scratch/notes.txt'] = [
        {
            'type': 'AWS Access Key',
            'filename': 'scratch/notes.txt',
            'hashed_secret': 'hash-unowned',
            'is_verified': False,
            'is_secret': True,
            'observed_on': '2026-03-01',
        },
    ]

    stats = PermissionStatistics(manifest).calculate(
        three_false_positive_baseline,
        'payments',
    )
    reasons = stats['hidden']['reasons']
    assert reasons[REASON_OTHER_TEAM_OWNED]['false_positive'] == 1
    assert reasons[REASON_OUTSIDE_TRANSFER_WINDOW]['false_positive'] == 1
    assert reasons[REASON_NO_CLAIM]['confirmed_secret'] == 1
    assert stats['hidden']['total'] == 3
    assert stats['legacy_permissions']['counts']['total'] == 5
    assert stats['projected_permissions']['counts']['total'] == 2


@pytest.mark.parametrize('team', ['payments', 'growth'])
def test_each_team_sees_only_its_own_context(manifest, three_false_positive_baseline, team):
    view = PermissionProjection(manifest).project_baseline(
        three_false_positive_baseline,
        team,
    )
    for filename in view['results']:
        owner_now = manifest.owner_of(filename)
        owner_then = manifest.owner_of(
            filename,
            date='2026-03-15',
        )
        assert team in {owner_now, owner_then}
