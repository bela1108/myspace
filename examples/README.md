# Offline receipt reconciliation demo

`offline_receipt_demo.py` signs three ordinary attachments with a local
Ed25519 key, then demonstrates what happens when an intermediate repository
renames one attachment and adds extra copies:

* `alpha.txt` is accepted normally.
* `beta.txt` is renamed to `renamed-beta.txt` and accepted by its verified
  digest.
* the extra `nested/gamma.txt` is recorded as an equivalent same-name
  duplicate.
* `quarantine/gamma.txt` reuses an approved name with different bytes and is
  recorded as a physical mismatch.
* `stray.txt` is recorded as unknown / outside the approved delivery.

The demo also stops after the first confirmed receipt, resumes from the same
journal, and then changes the confirmed bytes to show that the receipt is kept
but marked stale because its actual bytes no longer match.

Run it from the repository root:

```bash
.venv/bin/python examples/offline_receipt_demo.py
```
