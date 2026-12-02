# Permission Projection

Engineering groups need remediation reports that include historical evidence
they have taken over, without being able to search the secret context owned by
other groups. The `permission` command projects a detect-secrets baseline,
potential-secret list or audit export onto a single team's view. The projection
rules come entirely from an ownership manifest maintained in the repository.

## Ownership Manifest

The manifest is a YAML file with static path ownership and, optionally,
inter-team transfers:

```yaml
version: 1
teams:
  - payments
  - growth
paths:
  - prefix: services/payments
    team: payments
  - prefix: services/archive
    team: growth
transfers:
  - prefix: services/archive/handoff
    from_team: growth
    to_team: payments
    effective_from: '2026-01-01'
    effective_to: '2026-06-30'
```

Longest matching prefix wins, so nested entries can override a broad directory.
Transfers are inclusive on both bounds; omit `effective_to` for a transfer that
remains in effect indefinitely.

## Visibility Rule

For each piece of evidence, a team can see it when:

1. the team currently owns the path, or
2. the path was transferred into the team and the evidence's `observed_on`
   date falls inside the transfer window.

Evidence outside every transfer into the requesting team is removed entirely,
so no other team's secret context is searchable.

### Legacy Baselines

Older baselines have no per-entry `observed_on` timestamp. In that case the
projection is marked `legacy` and the minimum confirmable scope is reported on
every projected document: visibility can only be proven from current path
ownership or a recorded transfer of the matching path. Transfer-window
boundaries cannot be verified entry by entry, so transferred-path evidence is
kept with `visibility.exact = false` rather than silently dropped.

## Public Fields

Projected documents only contain an allowlist of fields:

- `evidence_id`: stable, non-reversible identifier (the raw `hashed_secret` and
  any plaintext value are never published)
- `type`, `filename`, `is_verified`, `is_secret`, `status`
- `observed_on` and the entry's `visibility` interval
- `corrections`, limited to status/reason/dates plus an `is_late` flag

`line_number`, `hashed_secret`, source lines and plaintext secrets are stripped
because they point directly at searchable secret context. Audit exports are
reduced to evidence ids, statuses and visibility intervals.

Late historical corrections are included when they were recorded after the
corrected event took effect (`recorded_on > applied_at`), without carrying the
underlying source line.

## Commands

```bash
# Team-scoped baseline projection
detect-secrets permission .secrets.baseline \
    --team payments --ownership ownership.yaml

# Same evidence counted under legacy vs. projected permissions, with a reason
# attached to every hidden entry
detect-secrets permission .secrets.baseline \
    --team payments --ownership ownership.yaml --stats

# Project an audit report and strip plaintext secrets/source lines
detect-secrets permission audit-report.json \
    --team payments --ownership ownership.yaml --audit-export
```

The statistics output keeps both models side by side: `legacy_permissions`
counts the unpartitioned baseline, while `projected_permissions` counts only
the team-visible evidence. Each hidden entry is bucketed as
`owned_by_another_team`, `outside_transfer_window`, or `no_ownership_claim`.
