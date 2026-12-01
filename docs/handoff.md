# Offline Baseline Handoff

The `handoff` command transfers historical `detect-secrets` conclusions when the original
reviewer leaves and responsibility is split between employees.  It works entirely offline with
a portable JSON package.

A handoff package contains:

- The source reviewer identity and source baseline digest.
- Explicit recipient-to-plugin responsibility scopes.
- Sanitized findings: file, plugin/type, line number, SHA-1 hash, verification state, and audit
  conclusion.  Plaintext credentials and source snippets are never projected into the export.
- Transfers for each recipient scope.
- Conflict records for overlapping plugin ownership and contradictory conclusions.
- Unclaimed findings for plugins not included in any explicit assignment.
- Immutable signed receipts and an append-only event history.

## Create a handoff

Assign plugins by detector class name (for example `AWSKeyDetector`) or human-readable secret
type (for example `AWS Access Key`).  Repeat `--assign` for each recipient.

```bash
$ detect-secrets handoff export .secrets.baseline \
    --source-reviewer contractor-chen \
    --source-reviewer-name 'Contractor Chen' \
    --assign zhangsan=AWSKeyDetector,SlackDetector \
    --assign lisi=KeywordDetector,PrivateKeyDetector \
    --output baseline-handoff.json
```

The command prints a summary with finding, conflict, and unclaimed counts.  Inspect the ledger
with:

```bash
$ detect-secrets handoff list baseline-handoff.json
$ detect-secrets handoff verify baseline-handoff.json
```

Responsibility declarations can also be stored in a JSON file:

```json
{
  "source_reviewer": {"id": "contractor-chen", "name": "Contractor Chen"},
  "assignments": [
    {"recipient": "zhangsan", "name": "Zhang San", "plugins": ["AWSKeyDetector", "SlackDetector"]},
    {"recipient": "lisi", "name": "Li Si", "plugins": ["KeywordDetector", "PrivateKeyDetector"]}
  ]
}
```

```bash
$ detect-secrets handoff export .secrets.baseline \
    --assignment-file assignments.json \
    --output baseline-handoff.json
```

## Sign for a scope

Each employee signs only the transfer created for their explicit plugin scope:

```bash
$ detect-secrets handoff sign baseline-handoff.json \
    --recipient zhangsan \
    --signer zhangsan \
    --note 'Received AWS and Slack conclusions'
```

Signing creates a receipt containing a digest of the complete recipient-scoped snapshot at the
time of signature.  Later edits or revocation do not modify that receipt.

## Revoke and query history

Revoke one recipient transfer:

```bash
$ detect-secrets handoff revoke baseline-handoff.json \
    --recipient zhangsan \
    --actor baseline-manager \
    --reason 'Scope reassigned'
```

Revoke the complete handoff by omitting `--recipient` and `--transfer-id`.

Historical queries return signed receipts even when their current transfer is revoked:

```bash
$ detect-secrets handoff history baseline-handoff.json --reviewer contractor-chen
$ detect-secrets handoff history baseline-handoff.json --signer zhangsan
$ detect-secrets handoff history baseline-handoff.json --plugin AWSKeyDetector --conclusion confirmed_secret
```

Use `--active-only` to exclude receipts whose transfers have been revoked.  The default includes
revoked receipts because the signed historical record must remain recoverable.

## Return a scoped baseline

Extract the current recipient scope as a normal detect-secrets baseline:

```bash
$ detect-secrets handoff extract baseline-handoff.json \
    --recipient zhangsan \
    --output zhangsan.baseline.json
```

To extract exactly the conclusions captured when the receipt was signed, use the receipt id from
the sign output or history query:

```bash
$ detect-secrets handoff extract baseline-handoff.json \
    --receipt-id rcp_xxxxxxxxxxxx \
    --output zhangsan-signed.baseline.json
```

The extracted file can be used with `detect-secrets audit` or passed to
`detect-secrets scan --baseline`.

## Conflicts and unclaimed records

The handoff does not silently resolve ambiguous ownership or labels:

- `overlapping_responsibility` is recorded when the same plugin is explicitly assigned to more
  than one recipient.
- `conflicting_conclusions` is recorded when the same file and hashed credential has different
  audit verdicts across detector types.
- `unclaimed` lists findings whose plugin is outside every explicit assignment or whose plugin
  type cannot be mapped to a known detector.

These records remain in the package and summary so the receiving employees and baseline owner
can resolve them separately.

## Python API

The same state machine is available from `detect_secrets.handoff`:

```python
from detect_secrets.handoff import build_handoff_package, sign_transfer
from detect_secrets.handoff import query_history, revoke_handoff, save_package

package = build_handoff_package(
    baseline,
    ['zhangsan=AWSKeyDetector,SlackDetector', 'lisi=KeywordDetector'],
    {'id': 'contractor-chen', 'name': 'Contractor Chen'},
)
receipt = sign_transfer(package, 'zhangsan', signer_id='zhangsan')
revoke_handoff(package, actor='manager', reason='Reassignment')
history = query_history(package, reviewer_id='contractor-chen')
save_package('baseline-handoff.json', package)
```
