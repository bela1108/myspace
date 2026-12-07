# Offline observation-extension approval

This example accompanies `tuf/offline_approval.py`, the offline approval entry
for isolated nodes that cannot fetch new TUF metadata for months. The approval
group may extend the installation observation window for **one specific
firmware digest**; every other package keeps its existing judgment.

## Scenario image

`image_builder.py` builds a real signed TUF image under `sample_image/`:

- `metadata/` contains signed `root`, `timestamp`, `snapshot` and `targets`
  metadata built with the low-level Metadata API.
- `targets/firmware/primary/firmware-1.0.0.bin` and
  `targets/firmware/secondary/firmware-1.0.0.bin` are two test firmwares with
  the same declared version (`1.0.0`) but different bytes and therefore
  different sha256 digests.
- `approvals/extension-records.json` contains one approved extension record
  bound to the primary digest, node `isolated-node-067`, an observation
  deadline and the exact verified trust snapshot (root/snapshot/targets
  versions plus the snapshot metadata digest).

## Run the demo

```bash
python examples/offline_approval/run_demo.py
```

The canonical run evaluates current evidence at the scenario clock and prints
the two independent conclusions:

- primary digest -> `approved_extended_observation` (the granted extension,
  with the record id, deadline and binding checks);
- secondary same-version digest -> `pending_re_review` (no record binds its
  digest, so it keeps the re-review judgment).

The demo then freezes a historical bundle, adds a later record for the
secondary digest to a mutated copy of the live image, and shows that the
frozen historical read is unchanged. Replaying the bundle after the bound
deadline turns the approved digest into `extension_deadline_passed`.

## CLI

```bash
# Current evidence from a live image
python -m tuf.offline_approval evaluate \
    --image examples/offline_approval/sample_image \
    --node isolated-node-067 --json

# Historical replay of a frozen bundle
python -m tuf.offline_approval history \
    --bundle examples/offline_approval/sample_image \
    --node isolated-node-067 \
    --as-of 2026-12-08T12:00:00+08:00 --json
```

## API

```python
from datetime import datetime, UTC

from tuf.offline_approval import OfflineApprovalEntry

entry = OfflineApprovalEntry("isolated-node-067")
report = entry.evaluate_current(
    "examples/offline_approval/sample_image",
    now=datetime(2026, 12, 8, 4, 0, tzinfo=UTC),
)
for disposition in report.dispositions:
    print(disposition.digest.identifier, disposition.status.value)
```

Every evaluation first runs the library's complete
`TrustedMetadataSet` verification flow (signatures, versions, rollback,
hashes and expiry at the evaluation reference time) and checks the artifact
content hashes against the verified targets metadata. Extension records are
only consulted after that verification succeeds.

The covering tests are in `tests/test_offline_approval.py`.
