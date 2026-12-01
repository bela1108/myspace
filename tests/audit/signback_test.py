import copy
import json

import pytest

from detect_secrets import main as main_module
from detect_secrets.audit import signback


def _manifest(
    *,
    receipts=None,
    approvals=None,
    replacements=None,
    candidates=None,
):
    return {
        'schema_version': 1,
        'as_of': '2026-03-01T00:00:00Z',
        'releases': [
            {
                'release_id': 'REL-OLD',
                'batch_id': 'B-OLD',
                'published_at': '2026-01-01T00:00:00Z',
                'candidates': candidates or [
                    {
                        'candidate_id': 'C-OLD',
                        'filename': 'app.py',
                        'hashed_secret': 'sha256:old-secret',
                        'type': 'Secret Keyword',
                        'line_number': 7,
                    },
                ],
            },
            {
                'release_id': 'REL-NEW',
                'batch_id': 'B-NEW',
                'published_at': '2026-02-01T00:00:00Z',
                'candidates': [
                    {
                        'candidate_id': 'C-NEW',
                        'filename': 'app.py',
                        'hashed_secret': 'sha256:new-secret',
                        'type': 'Secret Keyword',
                        'line_number': 7,
                    },
                ],
            },
        ],
        'approvals': approvals or [
            {
                'approval_id': 'A-OLD',
                'candidate_id': 'C-OLD',
                'valid_from': '2026-01-01T00:00:00Z',
                'valid_until': '2026-02-10T00:00:00Z',
                'approved_at': '2026-01-01T00:00:00Z',
                'decision': True,
            },
            {
                'approval_id': 'A-NEW',
                'candidate_id': 'C-NEW',
                'valid_from': '2026-02-01T00:00:00Z',
                'valid_until': '2026-03-10T00:00:00Z',
                'approved_at': '2026-02-01T00:00:00Z',
                'decision': True,
            },
        ],
        'replacements': replacements or [],
        'receipts': receipts or [],
    }


def _receipt(receipt_id='R-OLD-7', *, batch_id='B-OLD', candidate_id='C-OLD', number='7',
             decision=True, signed_at='2026-01-15T00:00:00Z', approval_id='A-OLD', **kwargs):
    return {
        'receipt_id': receipt_id,
        'number': number,
        'batch_id': batch_id,
        'candidate_id': candidate_id,
        'decision': decision,
        'signed_at': signed_at,
        'approval_id': approval_id,
        **kwargs,
    }


def _candidate(report, candidate_id):
    return next(
        item for item in report['candidates'] if item['candidate_id'] == candidate_id
    )


def _receipt_result(report, receipt_id):
    return next(
        item for item in report['receipts'] if item['receipt_id'] == receipt_id
    )


def test_same_receipt_number_is_scoped_to_each_batch():
    manifest = _manifest(
        receipts=[
            _receipt('R-OLD-7'),
            _receipt(
                'R-NEW-7',
                batch_id='B-NEW',
                candidate_id='C-NEW',
                signed_at='2026-02-15T00:00:00Z',
                approval_id='A-NEW',
            ),
        ],
    )

    report = signback.reconcile_signbacks(manifest)

    assert report['summary']['blockers'] == 0
    assert _candidate(report, 'C-OLD')['status'] == 'confirmed'
    assert _candidate(report, 'C-NEW')['status'] == 'confirmed'
    assert _receipt_result(report, 'R-OLD-7')['status'] == 'applied'
    assert _receipt_result(report, 'R-NEW-7')['status'] == 'applied'
    assert [
        item['receipt_numbers'] for item in report['batches']
    ] == [['7'], ['7']]


def test_number_only_receipt_resolves_inside_its_batch():
    receipt = _receipt(candidate_id=None)
    manifest = _manifest(receipts=[receipt])

    report = signback.reconcile_signbacks(manifest)

    assert _receipt_result(report, 'R-OLD-7')['candidate_id'] == 'C-OLD'
    assert _candidate(report, 'C-OLD')['status'] == 'confirmed'
    assert _candidate(report, 'C-NEW')['status'] == 'unsigned'


def test_number_without_batch_is_rejected_as_ambiguous():
    receipt = _receipt(candidate_id=None, batch_id=None, approval_id=None)
    manifest = _manifest(receipts=[receipt])

    report = signback.reconcile_signbacks(manifest)

    result = _receipt_result(report, 'R-OLD-7')
    assert result['status'] == 'rejected'
    assert result['reason'] == 'missing_receipt_batch'
    assert _candidate(report, 'C-OLD')['status'] == 'unsigned'
    assert _candidate(report, 'C-NEW')['status'] == 'unsigned'


def test_old_batch_receipt_is_rejected_for_new_candidate():
    bad_receipt = _receipt(
        'R-BAD',
        batch_id='B-OLD',
        candidate_id='C-NEW',
        signed_at='2026-02-15T00:00:00Z',
        approval_id='A-NEW',
    )
    manifest = _manifest(receipts=[bad_receipt])

    report = signback.reconcile_signbacks(manifest)
    result = _receipt_result(report, 'R-BAD')
    assert result['status'] == 'rejected'
    assert result['reason'] == 'receipt_batch_mismatch'
    assert 'stale_batch_receipt' in result['reason_codes']
    assert _candidate(report, 'C-NEW')['status'] == 'unsigned'

    with pytest.raises(signback.SignbackMismatchError) as error:
        signback.record_signback(_manifest(), bad_receipt)

    assert error.value.code == 'receipt_batch_mismatch'
    assert 'stale_batch_receipt' in error.value.details['reason_codes']
    assert error.value.candidate is not None
    assert error.value.candidate.id == 'C-NEW'


def test_candidate_identity_must_match_receipt_fields():
    receipt = _receipt(
        'R-WRONG-HASH',
        batch_id='B-NEW',
        candidate_id='C-NEW',
        signed_at='2026-02-15T00:00:00Z',
        approval_id='A-NEW',
        hashed_secret='sha256:not-the-new-secret',
    )

    with pytest.raises(signback.SignbackMismatchError) as error:
        signback.record_signback(_manifest(), receipt)

    assert error.value.code == 'candidate_identity_mismatch'


def test_approval_window_bounds_signback():
    expired = _receipt('R-EXPIRED', signed_at='2026-02-11T00:00:00Z')
    boundary = _receipt('R-BOUNDARY', signed_at='2026-02-10T00:00:00Z')

    expired_report = signback.reconcile_signbacks(_manifest(receipts=[expired]))
    assert _receipt_result(expired_report, 'R-EXPIRED')['reason'] == 'approval_window_expired'
    assert _candidate(expired_report, 'C-OLD')['status'] == 'unsigned'

    boundary_report = signback.reconcile_signbacks(_manifest(receipts=[boundary]))
    assert _receipt_result(boundary_report, 'R-BOUNDARY')['status'] == 'applied'
    assert _candidate(boundary_report, 'C-OLD')['status'] == 'confirmed'


def test_replacement_does_not_carry_old_receipt_to_new_candidate():
    replacement = {
        'replacement_id': 'REPL-1',
        'old_candidate_id': 'C-OLD',
        'new_candidate_id': 'C-NEW',
        'effective_at': '2026-02-01T00:00:00Z',
    }
    late_receipt = _receipt('R-LATE', signed_at='2026-02-05T00:00:00Z')

    report = signback.reconcile_signbacks(
        _manifest(receipts=[late_receipt], replacements=[replacement]),
    )

    assert _receipt_result(report, 'R-LATE')['reason'] == 'receipt_after_replacement'
    assert _candidate(report, 'C-OLD')['status'] == 'replaced'
    assert _candidate(report, 'C-OLD')['replaced_by'] == 'C-NEW'
    assert _candidate(report, 'C-NEW')['status'] == 'unsigned'


def test_receipt_before_replacement_remains_historical():
    replacement = {
        'replacement_id': 'REPL-1',
        'old_candidate_id': 'C-OLD',
        'new_candidate_id': 'C-NEW',
        'effective_at': '2026-02-01T00:00:00Z',
    }
    early_receipt = _receipt('R-EARLY', signed_at='2026-01-15T00:00:00Z')

    report = signback.reconcile_signbacks(
        _manifest(receipts=[early_receipt], replacements=[replacement]),
    )

    old = _candidate(report, 'C-OLD')
    assert old['status'] == 'replaced'
    assert old['decision'] is True
    assert _candidate(report, 'C-NEW')['status'] == 'unsigned'
    assert any(
        finding['code'] == 'candidate_replaced'
        for finding in report['findings']
    )


def test_duplicate_submission_is_idempotent_and_preserves_history():
    ledger = signback.SignbackLedger.from_manifest(_manifest())
    receipt = _receipt()

    first = ledger.submit(receipt)
    second = ledger.submit(receipt)
    report = ledger.recompute()

    assert first['status'] == 'accepted'
    assert second['status'] == 'duplicate'
    assert len(report['history']) == 2
    assert report['summary']['duplicates'] == 1
    assert _candidate(report, 'C-OLD')['status'] == 'confirmed'
    assert report['history'][0]['receipt_id'] == 'R-OLD-7'


def test_conflicting_resubmission_does_not_rewrite_first_submission():
    ledger = signback.SignbackLedger.from_manifest(_manifest())
    first = _receipt()
    changed = _receipt(decision=False, approval_id='A-OLD')

    ledger.submit(first)
    result = ledger.submit(changed, strict=False)
    report = ledger.recompute()

    assert result['status'] == 'conflicting_resubmission'
    assert report['summary']['conflicts'] == 1
    assert len(report['history']) == 2
    assert report['history'][0]['decision'] is True
    assert report['history'][1]['decision'] is False
    assert _candidate(report, 'C-OLD')['decision'] is True


def test_recompute_is_deterministic_and_does_not_mutate_manifest():
    manifest = _manifest(receipts=[_receipt()])
    original = copy.deepcopy(manifest)

    first = signback.reconcile_signbacks(manifest)
    second = signback.reconcile_signbacks(manifest)

    assert first == second
    assert manifest == original


def test_candidates_from_redacted_baseline_use_hashed_identity():
    baseline = {
        'version': '1.5.0',
        'generated_at': '2026-01-01T00:00:00Z',
        'results': {
            'app.py': [
                {
                    'type': 'Secret Keyword',
                    'hashed_secret': 'sha256:baseline-secret',
                    'line_number': 7,
                    'is_secret': True,
                },
            ],
        },
    }

    candidates = signback.candidates_from_baseline(
        baseline,
        release_id='REL-OLD',
        batch_id='B-OLD',
    )

    assert candidates == [
        {
            'release_id': 'REL-OLD',
            'batch_id': 'B-OLD',
            'filename': 'app.py',
            'hashed_secret': 'sha256:baseline-secret',
            'type': 'Secret Keyword',
            'line_number': 7,
        },
    ]


def test_release_can_read_redacted_baseline_file(tmp_path):
    baseline = {
        'version': '1.5.0',
        'generated_at': '2026-01-01T00:00:00Z',
        'results': {
            'app.py': [
                {
                    'type': 'Secret Keyword',
                    'hashed_secret': 'sha256:baseline-secret',
                    'line_number': 7,
                },
            ],
        },
    }
    (tmp_path / 'baseline.json').write_text(json.dumps(baseline))
    manifest = {
        'releases': [
            {
                'release_id': 'REL-BASELINE',
                'batch_id': 'B-BASELINE',
                'baseline_path': 'baseline.json',
            },
        ],
        'approvals': [
            {
                'approval_id': 'A-BASELINE',
                'batch_id': 'B-BASELINE',
                'filename': 'app.py',
                'hashed_secret': 'sha256:baseline-secret',
                'type': 'Secret Keyword',
                'valid_from': '2026-01-01T00:00:00Z',
                'valid_until': '2026-02-01T00:00:00Z',
            },
        ],
        'receipts': [
            {
                'receipt_id': 'R-BASELINE',
                'number': '7',
                'batch_id': 'B-BASELINE',
                'decision': True,
                'signed_at': '2026-01-15T00:00:00Z',
                'approval_id': 'A-BASELINE',
            },
        ],
    }

    report = signback.reconcile_signbacks(manifest, base_dir=str(tmp_path))

    assert report['summary']['blockers'] == 0
    assert report['candidates'][0]['filename'] == 'app.py'
    assert report['candidates'][0]['status'] == 'confirmed'
    assert report['releases'][0]['content_digest'].startswith('sha256:')


def test_cli_verifies_manifest(tmp_path, printer):
    manifest_path = tmp_path / 'signback.json'
    manifest_path.write_text(json.dumps(_manifest(
        receipts=[
            _receipt('R-OLD-7'),
            _receipt(
                'R-NEW-7',
                batch_id='B-NEW',
                candidate_id='C-NEW',
                signed_at='2026-02-15T00:00:00Z',
                approval_id='A-NEW',
            ),
        ],
    )))

    assert main_module.main(['signback', 'verify', str(manifest_path)]) == 0
    output = json.loads(printer.message)
    assert output['summary']['blockers'] == 0
    assert output['batches'][0]['receipt_numbers'] == ['7']
