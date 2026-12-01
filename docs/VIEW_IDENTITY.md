# Replayable View Identity Receipts

`regipy` parses offline Windows registry hives and can reconstruct dirty
hives from transaction logs. In forensic custody, however, the hive a
investigator signs for after recovery is **not the same view** as the
unrecovered original a reviewer later opens. `regipy.view_identity` gives
every such view a deterministic, content-addressed identity: a
**view receipt** that binds the evidence and the exact recovery scope.

## What a receipt binds

A `ViewReceipt` records:

- **Original hive** - SHA-256, size and the REGF header sequence/bin-size
  state of the untouched hive.
- **Log sources** - one `FileFingerprint` (SHA-256 + size + provenance path
  and name) per supplied transaction log, in the requested combination.
- **Applied scope** - per log and per HvLE entry: sequence number,
  declared hive bins size, dirty-page count and byte count; aggregate pages,
  first/last applied sequence and the header state written to the view.
  HvLE chains are ordered by sequence content (argument order does not
  change the recovered bytes or the canonical identity).
- **Remaining gaps** - structured `Gap` records with stable `kind` codes:
  - `no_logs_applied` / `unrecovered_dirty_hive` - an original-only view.
  - `log_scan_stopped` - a log tail failed hash/parse/bounds validation
    (`stop_reason` carries `hash_mismatch`, `parse_error`, ...).
  - `log_chain_break` - a supplied log does not continue the applied
    sequence chain; the dropped log and missing sequence range are recorded.
  - `applied_chain_gap` - application stopped mid-chain at a sequence jump.
  - `hive_log_sequence_gap` / `applied_log_stale` - the first applied
    sequence is ahead of or behind the original hive secondary sequence.
  - `result_unreadable` - the produced view could not be opened.
- **Result view** - SHA-256 and size of the hive bytes actually produced
  (or the untouched original for a log-less receipt), plus its readable
  header state.

The receipt's `view_id` is `vr1:<sha256>` over the canonical JSON of the
**identity core**. The core is location-independent: it uses content hashes,
sizes, the canonicalized applied scope, semantic gap fields and the
result digest. Filesystem paths, human names/labels, caller argument
indexes and timestamps are kept in the receipt document as provenance but
are excluded from the hash. There are no timestamps or random values in a
receipt, so replaying the same inputs reproduces the identical `view_id`;
changing any source byte, log combination, applied scope or resulting view
bytes changes the id - even when two readable views differ by only a few
bytes.

## Python API

```python
from regipy.view_identity import (
    ViewRegistry,
    build_view_receipt,
    replay_view_receipt,
    ViewReceipt,
)

# Original-only view (no recovery).
original = build_view_receipt(r"evidence\NTUSER.DAT", view_name="original")

# One log combination -> one recovered view.
recovered = build_view_receipt(
    r"evidence\NTUSER.DAT",
    [r"evidence\NTUSER.DAT.LOG1"],
    restored_hive_path=r"work\NTUSER.recovered.dat",
    receipt_path=r"work\NTUSER.receipt.json",  # optional JSON output
)

print(recovered.view_id)
print(recovered.applied_scope.pages_applied)
for gap in recovered.gaps:
    print(gap.severity, gap.kind, gap.message)

# Several log combinations coexist as distinct named receipts.
registry = ViewRegistry()
registry.add(original, name="original")
registry.add(recovered, name="log1")
registry.add(build_view_receipt(hive, [log1, log2]), name="log1+log2")
registry.save("view_bundle/")          # index.json + receipts/<view_id>.json
reloaded = ViewRegistry.load("view_bundle/")
assert reloaded.by_name("log1").view_id == recovered.view_id

# Replay the bound recovery and verify identity + result hash.
outcome = replay_view_receipt(
    recovered,
    hive_path=r"evidence\NTUSER.DAT",
    log_paths=[r"evidence\NTUSER.DAT.LOG1"],
    restored_hive_path=r"work\replay.dat",
)
assert outcome.matched, outcome.mismatches
```

`ViewReceipt.load(path)` / `ViewReceipt.save(path)` round-trip the JSON
document; `ViewReceipt.verify_view_id()` checks the sealed id. The module
also exposes the aliases `ViewIdentity` (== `ViewReceipt`),
`ViewReceiptStore` (== `ViewRegistry`), `build_receipt`,
`create_view_receipt`, `issue_view_receipt`, `replay_receipt` and
`load_view_receipt`; `regipy.view_receipt` re-exports the whole API.

`build_view_set(hive_path, {"original": [], "log1": [log1], ...},
output_dir=..., registry_dir=...)` builds and collects a whole combination
set in one call.

## CLI

```bash
regipy-view-receipt NTUSER.DAT \
  --log NTUSER.DAT.LOG1 \
  --log NTUSER.DAT.LOG2 \
  -o recovered_NTUSER.dat \
  -r ntuser_view_receipt.json \
  --name NTUSER.log1+log2 \
  --replay
```

`--log` is repeatable; omitting it builds the receipt for the unrecovered
original. `--replay` re-runs the recovery in-process and exits non-zero if
the reproduced identity or result hash does not match.

## Relationship to the recovery pipeline

`apply_transaction_logs(...)` keeps its historical
`(restored_hive_path, recovered_dirty_pages_count)` return value and
behavior. `regipy.recovery.recover_hive_with_report(...)` is the
instrumented pipeline behind the receipts: it returns a
`RecoveryReport` with per-log scan/apply detail and chain events, while
`regipy.view_identity` turns that report into the bound receipt and gaps.
The Rust backend (`regipy-rs`) is not involved in transaction recovery or
view receipts.
