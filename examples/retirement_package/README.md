# Fictional Sigma Retirement Acceptance Package

This package is a fully local fixture for the Sigma rule retirement planner.
It contains fictional identifiers, rules, approvals, and backend capability
profiles. The planner does not query PyPI, plugin directories, GitHub, or any
other external service.

## Scenario

| ID | Role | Planned outcome |
| --- | --- | --- |
| `11111111-1111-4111-8111-111111111111` | Retiring service-account logon rule with an approved same-ID replacement | `approved_replacement` dependency; UUID references continue to resolve |
| `22222222-2222-4222-8222-222222222222` | Expired helper rule removed from the candidate package | `expired_retirement_with_active_references`; no approved replacement |
| `33333333-3333-4333-8333-333333333333` | Event-count correlation referencing the retained UUID | **Retainable related rule** in both backend profiles |
| `44444444-4444-4444-8444-444444444444` | Temporal correlation using a former rule name and the expired helper | **Must pause related rule** with explicit migration blockers |

The paused correlation has three independent findings:

- `stale_name_reference_to_same_id_replacement`: rewrite
  `soc_fictional_service_account_logon_v1` to UUID
  `11111111-1111-4111-8111-111111111111` under approval
  `SOC-CHG-FICTION-2026-0001`.
- `reference_to_expired_rule`: reference to
  `22222222-2222-4222-8222-222222222222` has no approved successor and cannot
  be migrated automatically.
- `backend_capability_missing` for `acme-siem-legacy`: the profile declares
  only `event_count_correlation_conversion`, while the temporal correlation
  requires `temporal_correlation_conversion`.

## Run The Offline Plan

From the repository root:

```bash
.venv/bin/python -m sigma.retirement_cli \
  --ledger examples/retirement_package/retirement-ledger.yaml \
  --generated-at 2026-12-04T01:45:00+08:00 \
  --output examples/retirement_package/retirement-plan.json \
  --markdown-output examples/retirement_package/retirement-plan.md \
  --format markdown
```

The command writes the machine-readable plan to
`retirement-plan.json` and the human-readable report to
`retirement-plan.md`. Use `--backend acme-siem-modern` or
`--backend acme-siem-legacy` to evaluate one profile. Add
`--fail-on-paused` for CI-style exit code `2` when a rule is blocked.

## Run Focused Tests

```bash
HOME="$TMPDIR/fakehome" XDG_CACHE_HOME="$TMPDIR/xdg-cache" \
  .venv/bin/python -m pytest --pyargs tests.test_retirement_planner -q
```

The focused tests assert the exact acceptance IDs, backend deployment sets,
blocker codes, migration actions, JSON/Markdown serialization, CLI output, and
offline conversion of the retained correlation with pySigma's test backend.

## Interpretation

- `deployable_sets` contains output artifacts that pass reference integrity
  and the selected backend capability gate.
- `paused_sets_by_backend` contains output artifacts blocked for each offline
  backend profile.
- Referenced base rules such as the same-ID replacement are recorded as
  `referenced_dependency`; Sigma correlation conversion embeds their queries
  and does not emit them as separate correlation outputs.
- The planner never rewrites package files. It produces a plan and explicit
  migration actions so operators can apply approved changes before deployment.
