# Renewal Preview (offline role renewal rehearsal)

This example adds a reviewable, read-only renewal preview for TUF roles.
It is built on the low-level Metadata API (tuf.api.metadata) and the
repository abstraction (tuf.repository), and is intended for a maintainer
who wants to rehearse a role renewal offline before anyone signs anything.

## Scenario

The on-call duty may approve a renewal span up to the organization agreement
(30 days in the demo). A longer span needs an escalated approval (the
maintainer authority is 365 days). The rehearsal uses a fixed clock
(2026-12-04T00:00:00Z) and deterministic synthetic Ed25519 fixtures (keys
derived from fixed seeds), so every run is offline and byte-identical.

The synthetic graph is a three-level parent/child chain:

    root
    +-- targets
        +-- ops (delegated targets role, current v2)
            +-- catalog (current v3, expires 2026-12-14)
            +-- infra   (current v1, expires 2026-12-12)
        +-- legacy (current v1, with a corrupted existing signature)

The three requests produce the three possible verdicts:

| Role | Requested span | Approval evidence | Verdict |
| --- | --- | --- | --- |
| catalog | 21 days | oncall ticket, within the 30d cap | READY: draft v4 signed by the fixture key and verified by parent ops |
| infra | 180 days | oncall ticket only (authority 30d) | PENDING_APPROVAL: object checks pass; maintainer approval missing |
| legacy | 14 days | oncall ticket | INVALID: existing signature does not verify and threshold 0/1 is met |

The distinction the preview is built to make:

- PENDING_APPROVAL means the metadata object is concretely valid (parent
  binding, signature coverage, version/expiry monotonicity all pass) but the
  approval chain does not cover the requested span. The action is to collect
  the missing escalated approval and replay.
- INVALID means the object or request itself has a locatable hard defect
  (for example SIGNATURE_VERIFICATION_FAILED, CURRENT_SIGNATURE_THRESHOLD_NOT_MET,
  VERSION_ROLLBACK, EXPIRY_ROLLBACK, DELEGATION_NOT_FOUND). No draft is
  produced for these roles.

## Run it

From the repository root with the project virtualenv:

    .venv/bin/python examples/renewal_preview/renewal_preview_demo.py --out renewal-preview

Options:

    --out DIR      review bundle directory (default: renewal-preview)
    --clock TEXT   fixed UTC clock as YYYY-MM-DDTHH:MM:SSZ
                   (default: 2026-12-04T00:00:00Z)

The command prints a compact text report and writes the bundle:

    renewal-preview/
      RENEWAL_PREVIEW.md                         Chinese review report
      metadata/<role>.json                       current synthetic metadata
      drafts/catalog.renewed.json                READY signed renewal draft
      drafts/infra.renewed.draft.json            PENDING unsigned proposed draft
      report/renewal-preview-report.json          full structured report
      report/renewal-preview.txt                  plain-text summary
      report/synthetic-fixtures.json             deterministic fixture keys

The generated catalog draft is a standard TUF Metadata file: it bumps
catalog v3 to v4, extends expiry to 2026-12-25T00:00:00Z and carries a
fresh fixture signature over the new signed bytes. It verifies against the
ops delegation in metadata/ops.json with the stock TUF verification path.

## Library usage

The reusable planner lives in tuf/repository/renewal_preview.py:

    from datetime import timedelta
    from tuf.repository.renewal_preview import (
        Approval, RenewalPolicy, RenewalRequest, RenewalGraph, preview_renewals,
    )

    graph = RenewalGraph.from_directory("path/to/repo/metadata")
    report = preview_renewals(
        graph,
        [RenewalRequest(
            role="my-role",
            renew_for=timedelta(days=21),
            approvals=[Approval(approver="oncall", ticket="OPS-123")],
        )],
        RenewalPolicy(oncall_max_span=timedelta(days=30)),
        clock=FIXED_CLOCK,
        actor="oncall",
        signers={"my-role": [my_fixture_signer]},
    )
    print(report.render_markdown())

A Repository implementation can be used instead of a directory:

    graph = RenewalGraph.from_repository(repository, ["root", "targets", "my-role"])

The planner never mutates the input metadata; proposed renewals are deep
copies returned as RoleRenewalPreview.draft.

## Checks performed

- Parent/child binding: top-level roles are delegated by root; delegated
  roles are found in the delegations of their direct targets parent
  (the demo covers root -> targets -> ops -> catalog/infra).
- Signature-version coverage: every existing signature is verified against
  the current canonical signed bytes, which embed the current version; the
  report records which version each valid signature covers and whether the
  parent threshold is met. Renewal always requires new signatures because
  version and expiry are inside the signed payload.
- No-rollback time constraints against the injected clock: proposed version
  must be greater than the current version; proposed expiry must be strictly
  after the current expiry and after the fixed clock.
- Policy/approval gate: the requested span is compared with the on-call
  authority cap and the attached Approval records are matched against the
  policy authority table; missing escalated approvers are listed.
- Advisory checks (for example a child expiry beyond the direct parent's
  current expiry) are warnings and never change the verdict.

## Tests

    .venv/bin/python -m pytest tests/test_renewal_preview.py -q

The test module covers all verdicts, rollback and tampering cases, the
Repository adapter, determinism, the demo bundle and the repository's
committed tests/repository_data fixture chain (root -> targets -> role1 ->
role2).
