# File Evidence Binding for Approval Queues

When a scan queue obtains an approved directory list, the workspace can switch
to another commit while scan results are still being prepared. The paths and
bytes on disk at report time may therefore no longer match the approved file
objects. The evidence-binding layer in detect_secrets.core.evidence keeps the
report anchored to the approved objects while handling three drift cases:

- normal file replacement at the same path (content digest changes);
- confirmable equal-content copies (same SHA-256 at another path);
- paths that were renamed (same bytes at a new path, optionally confirmed by git).

The report is always keyed by the approved file objects. Every observation
keeps the identity of the scan run that produced it, so the report can answer
whose observation this is after an input switch.

## Concepts

- ApprovedFile: one approved file object with a stable file_id, approved POSIX
  relative path, SHA-256 digest and size (plus optional revision/metadata).
- ApprovalManifest: the approved directory list. It is JSON-serializable and
  records the team-selected binding mode and owning team.
- BindingMode (team-selectable):
  - path: bind strictly by approved path. Same-path hash drift is a replacement;
    copies and renames are reported as candidates but not rebound, so they
    require a rescan/re-approval.
  - content: bind by SHA-256 across the whole current workspace. Equal-content
    copies and renames are confirmed without rescanning.
  - rename: content binding plus git rename hints between the approved revision
    and the current HEAD (a detected R entry marks rename_confirmed).
  - auto (default): content identity with copy/rename topology classification
    and best-effort git rename confirmation.
- BindingStatus per approved object: bound, copied, renamed, replaced, missing.
- EvidenceObservation: a detect-secrets finding projected onto an approved file
  id. It stores type, hashed_secret (the SHA-1 hash used by baselines), line
  number, scan_id, stage (approval/rescan), source path and source SHA-256,
  and a carried flag. Plaintext secret values are never stored.
- EvidenceReport: the final JSON report with per-approved-file observations,
  carried/fresh counts, superseded approval findings for replaced files,
  binding locations and unapproved current files.

## Rescan rule

An approved object needs a rescan exactly when its approved bytes cannot be
confirmed in the current input under the selected policy:

- auto/content/rename: rescan is needed for replaced (approved digest gone from
  the workspace) and missing objects. Bound, copied and renamed objects reuse
  the earlier observations because SHA-256 equality proves the scanned bytes
  are the approved bytes.
- path: rescan is also needed when the approved path disappeared even if an
  equal-content location exists, because the team policy pins path identity.

When a replaced object is rescanned, the new observations are attributed to the
same approved file id with a new rescan scan_id; the approval observations are
retained in the report as superseded history.

## Command line

The feature is exposed as the detect-secrets evidence subcommand with five
stages: approve, bind, scan, report and run.

Approve a directory into a manifest (the approved directory list):

    detect-secrets evidence approve \
        --root /path/to/approved-checkout \
        --manifest /path/to/approval-manifest.json \
        --mode auto --team security-team \
        --revision <approved-commit-sha> \
        --scan-observations /path/to/approval-observations.json

After the workspace switches commit, bind the current tree and inspect the
rescan decision:

    detect-secrets evidence bind \
        --manifest /path/to/approval-manifest.json \
        --root /path/to/now-switched-workspace \
        --mode auto \
        --output /path/to/binding.json

Run the binding-aware reconcile: confirmed observations are carried forward
with their original scan attribution; only rescan-required objects are
re-read:

    detect-secrets evidence scan \
        --manifest /path/to/approval-manifest.json \
        --root /path/to/now-switched-workspace \
        --previous /path/to/approval-observations.json \
        --output /path/to/merged-observations.json

Build the approved-object-keyed report (JSON or Markdown):

    detect-secrets evidence report \
        --manifest /path/to/approval-manifest.json \
        --root /path/to/now-switched-workspace \
        --observations /path/to/merged-observations.json \
        --previous /path/to/approval-observations.json \
        --format markdown

The one-shot run command performs approve, approval scan, bind, reconcile and
report with separate approved/current roots:

    detect-secrets evidence run \
        --approved-root /path/to/approved-checkout \
        --current-root /path/to/switched-workspace \
        --manifest /path/to/manifest.json \
        --approval-observations /path/to/approval.json \
        --observations /path/to/merged.json \
        --report /path/to/report.json \
        --mode auto

All commands print machine-readable JSON on stdout; the output/report options
additionally persist the artifacts.

## Python API

The canonical API lives in detect_secrets.core.evidence and is also
re-exported from detect_secrets.evidence:

    from detect_secrets.core.evidence import EvidenceWorkflow, BindingMode

    workflow = EvidenceWorkflow(mode=BindingMode.AUTO, team='security-team')
    manifest = workflow.approve('/path/to/approved', revision=approved_sha)
    approval = workflow.scan_approval(manifest, '/path/to/approved')

    # ... the workspace switches commit; files are replaced, copied, renamed ...

    binding = workflow.bind(manifest, '/path/to/current')
    assert binding.rescan_file_ids == ['AF-0001']

    merged = workflow.reconcile(manifest, binding, '/path/to/current', approval)
    report = workflow.report(manifest, binding, merged, previous=approval)
    report.save('/path/to/report.json')

The lower-level functions ApprovalManifest.from_directory, bind_manifest,
scan_manifest_observations, reconcile_observations and build_evidence_report can
be driven stage by stage with whatever inputs the queue provides (for example
manifests produced by another system).

## Verification

- Unit/scenario tests: tests/core/evidence_binding_test.py (13 tests),
  including a real two-commit git switch with replacement, copy and rename.
- One-command acceptance scenario with harmless placeholder strings:
  bash evidence_binding_demo/run_demo.sh (14 checks; artifacts and
  verification.md are written under evidence_binding_demo/runtime/).
