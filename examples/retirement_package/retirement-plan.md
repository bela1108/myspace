# Sigma Retirement Plan — fictional-soc-retirement-package

- Schema: `sigma-retirement-plan/v1`
- As-of: `2026-12-04`
- Generated: `2026-12-04T01:45:00+08:00`
- Package rules: `examples/retirement_package/rules`

## Acceptance Output

- Retainable related rule: `33333333-3333-4333-8333-333333333333` — Fictional Retained Correlation - Repeated Service Account Logons (`02_retained_repeated_service_account_logons.yml`)
- Must pause related rule: `44444444-4444-4444-8444-444444444444` — Fictional Paused Correlation - Legacy Name And Expired Dependency (`03_paused_legacy_name_and_expired_dependency.yml`)

## Summary

| Metric | Value |
| --- | ---: |
| `candidate_rules` | 3 |
| `correlation_rules` | 2 |
| `retirement_cases` | 2 |
| `expired_cases` | 1 |
| `same_id_replacement_cases` | 1 |
| `active_reference_occurrences` | 3 |
| `retained_related_rules` | 1 |
| `paused_rules` | 1 |
| `parse_errors` | 0 |
| `deployable_counts_by_backend` | acme-siem-modern: 1, acme-siem-legacy: 1 |
| `paused_counts_by_backend` | acme-siem-modern: 1, acme-siem-legacy: 1 |

## Retirement Cases

| Case | Classification | Active refs | Outcome |
| --- | --- | ---: | --- |
| `11111111-1111-4111-8111-111111111111`<br>Fictional Service Account Logon Anomaly | `same_id_approved_replacement` | 2 | Candidate package contains a rule with the approved same UUID.; 1 legacy name reference(s) require explicit rewrite.; 2 active reference occurrence(s) remain in the package. |
| `22222222-2222-4222-8222-222222222222`<br>Fictional Expired Privilege Use Helper | `expired_retirement_with_active_references` | 1 | No approved replacement is recorded.; 1 active reference occurrence(s) remain in the package. |

## Deployable Sets By Backend

### acme-siem-modern
- `33333333-3333-4333-8333-333333333333`

### acme-siem-legacy
- `33333333-3333-4333-8333-333333333333`


## Paused Sets By Backend

### acme-siem-modern
- `44444444-4444-4444-8444-444444444444`

### acme-siem-legacy
- `44444444-4444-4444-8444-444444444444`

## Rule Decisions

| Rule | Kind/Role | Status | Blockers |
| --- | --- | --- | ---: |
| `11111111-1111-4111-8111-111111111111`<br>Fictional Service Account Logon Anomaly - Approved Same-ID Replacement<br>`01_service_account_logon_same_id_replacement.yml` | sigma_rule/referenced_dependency | `approved_replacement` | 0 |
| `33333333-3333-4333-8333-333333333333`<br>Fictional Retained Correlation - Repeated Service Account Logons<br>`02_retained_repeated_service_account_logons.yml` | sigma_correlation_rule/correlation | `retainable` | 0 |
| `44444444-4444-4444-8444-444444444444`<br>Fictional Paused Correlation - Legacy Name And Expired Dependency<br>`03_paused_legacy_name_and_expired_dependency.yml` | sigma_correlation_rule/correlation | `paused` | 3 |

## Blockers And Migration Reasons

### `44444444-4444-4444-8444-444444444444` — Fictional Paused Correlation - Legacy Name And Expired Dependency
- **`stale_name_reference_to_same_id_replacement`**: Fictional Paused Correlation - Legacy Name And Expired Dependency uses former reference soc_fictional_service_account_logon_v1; the approved replacement preserves UUID 11111111-1111-4111-8111-111111111111, not this former name.
  - Reason: Same-ID replacement resolves stable UUID references automatically, but a legacy name reference is not migrated by ID reuse.
  - Migration (rewrite_reference_to_same_id, approved rewrite) -> `11111111-1111-4111-8111-111111111111` [approval `SOC-CHG-FICTION-2026-0001`]: Rewrite correlation.rules reference from soc_fictional_service_account_logon_v1 to 11111111-1111-4111-8111-111111111111 after approval SOC-CHG-FICTION-2026-0001.
- **`reference_to_expired_rule`**: Fictional Paused Correlation - Legacy Name And Expired Dependency has an active reference to expired rule 22222222-2222-4222-8222-222222222222 (Fictional Expired Privilege Use Helper) and no approved replacement is recorded.
  - Reason: This dependent rule cannot be migrated automatically: the retired dependency has no approved replacement or successor.
  - Migration (pause_until_approved_replacement_or_removal, manual): Add an approved replacement rule, rewrite the reference, or remove/disable the dependent correlation before deployment.
- **`backend_capability_missing`** (`acme-siem-legacy`): Fictional Paused Correlation - Legacy Name And Expired Dependency requires temporal_correlation_conversion, which is not declared by offline backend profile acme-siem-legacy.
  - Reason: The selected backend's known capability profile does not cover this correlation construct; conversion would fail or require an unsupported extension.
  - Migration (use_capable_backend_or_update_profile, approved rewrite): Route Fictional Paused Correlation - Legacy Name And Expired Dependency to a backend declaring temporal_correlation_conversion, or update the offline capability profile after verifying the backend.

