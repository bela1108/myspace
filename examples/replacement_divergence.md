# Replacement Divergence Proof

Candidate sets: `approval_a`, `approval_b`

## Task Summary

| Task | Classification | Applicable candidates |
| --- | --- | --- |
| `old_a_only` | unique | `approval_a` |
| `old_b_only` | unique | `approval_b` |
| `old_contested` | conflicted | `approval_a` |
| `old_orphan` | unmatched | - |
| `old_restricted` | unique | `approval_b` |
| `old_same` | ambiguous | `approval_a`, `approval_b` |
| `old_shared` | ambiguous | `approval_a`, `approval_b` |

## Unique Applicable Replacements

- `old_a_only` -> `approval_a`
- `old_b_only` -> `approval_b`
- `old_restricted` -> `approval_b`

## Choose Between Two Approvals

- `old_same`: `approval_a` vs `approval_b` (same logic)
- `old_shared`: `approval_a` vs `approval_b` (diverged)

## Internal Conflicts

- `old_contested` in `approval_a`: 2 divergent definitions
  - `new_contested` from `primary.yar` hash `v1_sha256_2b41514049ebf5c87c5af79b89238828e37aba4bf3fb5c006d26ed65e5835adc`
  - `new_contested` from `secondary.yar` hash `v1_sha256_43094301af2076830ca2309c0ac15a8d29f055a1cc1f40b5439ad2cc761cbe32`

## Unmatched Tasks

- `old_orphan`
