# Offline media release switch

This example demonstrates the offline repository switch mechanism in
[`tuf/offline_switch.py`](../../tuf/offline_switch.py): an edge site imports a
complete TUF release from physical media, verifies the signed sign-off
evidence, stages the tree, performs an atomic pointer switch, confirms the
live release and can roll back or recover after a process abort.

## What the mechanism guarantees

- **One consistent release for clients.** Each release is a complete,
  immutable directory (`releases/<release_id>/`) containing `metadata/` and
  `targets/`. Clients read only through the atomic `current` symlink, which is
  repointed with a single `rename(2)`.
- **Sign-off evidence gates staging.** The media bundle carries
  `receipt.json`, a signed manifest binding every file sha256 and size to the
  release id, media batch and sequence. The site verifies the signature
  against configured trusted keys, the manifest hashes and the TUF metadata
  signatures/target hashes before any switch.
- **Crash recovery.** Every transition is persisted in an atomically written
  record. `OfflineSwitchManager.recover(policy=...)` reconciles the record with
  the actual pointer after an abort at the switch point: `resume` finishes and
  confirms a valid switch; `cleanup` discards the incomplete switch and
  restores (and re-checks) the previous confirmed release. Orphan staging and
  temp-link artifacts are removed.
- **Rollback re-check.** `rollback(reason=...)` repoints to the previous
  release, re-verifies it and appends an entry to `state/signoff-log.jsonl`.

## Run the demonstration

From the repository root (use the project virtualenv if available):

```sh
python examples/offline_switch/demo_offline_switch.py
```

The script builds two legal signed TUF repositories, then uses the CLI in a
subprocess and injects `SIGKILL` at the switch point for both
`before_pointer_swap` (recovery resumes) and `after_pointer_swap` (recovery
cleanup rolls back). It finally drives the real `tuf.ngclient.Updater` against
the active pointer and asserts the expected target contents.

## Run the assertion-based proof

The full fault-injection matrix (two abort points x resume/cleanup, plus
tamper, rollback, orphan and pointer-repair cases) lives in
[`tests/test_offline_switch.py`](../../tests/test_offline_switch.py):

```sh
python -m unittest tests.test_offline_switch -v
# or, when pytest can access the workspace parent in your environment:
python -m pytest tests/test_offline_switch.py -v
```

## CLI quick reference

```sh
python -m tuf.offline_switch deploy --site SITE --media BUNDLE \
    --receipt-key receipt-keys.json
python -m tuf.offline_switch switch --site SITE --media BUNDLE \
    --receipt-key receipt-keys.json --fault-at before_pointer_swap
python -m tuf.offline_switch recover --site SITE \
    --receipt-key receipt-keys.json --policy resume
python -m tuf.offline_switch status --site SITE \
    --receipt-key receipt-keys.json
python -m tuf.offline_switch rollback --site SITE \
    --receipt-key receipt-keys.json --reason 'operator rejection'
```

`--receipt-key` is a JSON file of `{keyid: key_dict}` public keys (written by
`tuf.offline_switch.write_receipt_key_file`). A bundle directory or a tar.gz
archive created with `pack_media_bundle` is accepted as `--media`.
