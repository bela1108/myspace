# Offline sign-back reconciliation

`detect-secrets scan` produces a redacted baseline, and reviewers may take that
baseline away to label candidates offline.  A returned receipt often uses a
short number such as the line number shown in the redacted document.  Line
numbers are not identities: the same number can name different candidates in
different batches, and an old receipt must not be replayed onto a newer one.

The sign-back reconciler binds every receipt to four independent facts before
applying it:

1. the release/batch that published the redacted document;
2. the candidate identity (`filename`, `hashed_secret`, `type`, and line);
3. the approval window in which the receipt was signed; and
4. any explicit replacement edge from an old candidate to a new one.

It never needs the plaintext secret.  A receipt number is only a lookup hint
inside its own batch.

## Quick start

```bash
detect-secrets signback verify signback.json
detect-secrets signback submit signback.json receipt.json
detect-secrets signback verify signback.json --as-of 2026-03-01T00:00:00Z
```

`verify` recomputes the view from the append-only history.  `submit` uses the
strict entry point: a receipt whose batch or candidate identity does not match
is rejected with `SignbackMismatchError` instead of being recorded.

Exit codes:

- `0`: no blockers (or no warnings when `--strict` is supplied).
- `1`: at least one blocker, or a warning with `--strict`.
- `2`: the manifest/receipt is invalid or the strict entry point rejected it.

## Manifest

The example below contains two batches that each sign a receipt numbered `7`.
Both may be valid at the same time because the number is resolved inside the
declared batch.

```json
{
  "schema_version": 1,
  "as_of": "2026-03-01T00:00:00Z",
  "releases": [
    {
      "release_id": "REL-OLD",
      "batch_id": "B-OLD",
      "published_at": "2026-01-01T00:00:00Z",
      "candidates": [
        {
          "candidate_id": "C-OLD",
          "filename": "app.py",
          "hashed_secret": "sha256:old-secret-digest",
          "type": "Secret Keyword",
          "line_number": 7
        }
      ]
    },
    {
      "release_id": "REL-NEW",
      "batch_id": "B-NEW",
      "published_at": "2026-02-01T00:00:00Z",
      "candidates": [
        {
          "candidate_id": "C-NEW",
          "filename": "app.py",
          "hashed_secret": "sha256:new-secret-digest",
          "type": "Secret Keyword",
          "line_number": 7
        }
      ]
    }
  ],
  "approvals": [
    {
      "approval_id": "A-OLD",
      "candidate_id": "C-OLD",
      "valid_from": "2026-01-01T00:00:00Z",
      "valid_until": "2026-02-10T00:00:00Z",
      "approved_at": "2026-01-01T00:00:00Z",
      "decision": true
    },
    {
      "approval_id": "A-NEW",
      "candidate_id": "C-NEW",
      "valid_from": "2026-02-01T00:00:00Z",
      "valid_until": "2026-03-10T00:00:00Z",
      "approved_at": "2026-02-01T00:00:00Z",
      "decision": true
    }
  ],
  "replacements": [],
  "receipts": [
    {
      "receipt_id": "R-OLD-7",
      "number": "7",
      "batch_id": "B-OLD",
      "candidate_id": "C-OLD",
      "decision": true,
      "signed_at": "2026-01-15T00:00:00Z",
      "approval_id": "A-OLD"
    },
    {
      "receipt_id": "R-NEW-7",
      "number": "7",
      "batch_id": "B-NEW",
      "candidate_id": "C-NEW",
      "decision": true,
      "signed_at": "2026-02-15T00:00:00Z",
      "approval_id": "A-NEW"
    }
  ]
}
```

The same manifest can be built from real redacted baselines by putting a
`baseline` object (or `baseline_path`) on a release.  Candidate identities are
derived from `results[filename]` entries containing `hashed_secret` and `type`;
plaintext `secrets` fields are ignored.

## Candidate identity

Candidate equality uses the same triple as `PotentialSecret`: filename, hashed
secret, and secret type.  The line number is kept as evidence and as a receipt
lookup hint, but it is not identity.  A receipt that supplies `filename`,
`hashed_secret`, `type`, or an explicit candidate line must agree with the
resolved candidate.

If a receipt supplies only a number, reconciliation requires a `batch_id` or
`release_id`.  Without that scope the receipt is rejected as
`missing_receipt_batch`, because the number is ambiguous across batches.

For example, a receipt carrying `"batch_id": "B-OLD"` but
`"candidate_id": "C-NEW"` is rejected with `receipt_batch_mismatch`.  The
rejection keeps the new candidate `unsigned`; it does not let the old batch's
decision leak across the boundary.

## Approval windows and replacements

An approval is applicable only when its candidate/batch/release/identity
bindings match the candidate and the receipt's `signed_at` falls inside
`[valid_from, valid_until]`.  `approved_at` must not be later than the receipt.
If the receipt and approval both carry a decision, they must agree.

A replacement edge records that `old_candidate_id` was replaced by
`new_candidate_id`.  A receipt signed before the change remains historical on
the old candidate; its decision is never copied to the new candidate.  A
receipt signed after the change targeting the old candidate is rejected as
`receipt_after_replacement`, and the new candidate stays `unsigned` until it
receives its own receipt.

## Recompute and history

`SignbackLedger` stores submissions in the order they were received.  Repeating
an identical submission is idempotent and leaves the active receipt set
unchanged.  Reusing a receipt id with different content is recorded as a
blocking conflict; the first submission stays authoritative.  `recompute()`
derives every candidate state from the history, so adding a later receipt does
not rewrite earlier submission records.

## Output

The JSON result includes `batches`, `releases`, `candidates`, `receipts`,
`replacements`, `findings`, and (by default) `history`.  A receipt has one of
these statuses:

- `applied`: bound and used for the candidate's final decision.
- `superseded`: applied historically, but a later valid receipt wins.
- `rejected`: not applied; `reason` and `reason_codes` identify the failure.

Important reason codes include `receipt_batch_mismatch` (aliases
`stale_batch_receipt`, `cross_batch_receipt`), `candidate_identity_mismatch`,
`approval_window_expired`, `receipt_after_replacement`, and
`missing_receipt_batch`.
