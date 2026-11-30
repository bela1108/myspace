# Audit reconciliation fixtures

Each pair is a fixed before/after observation of the same two-package target
group. The reports are intentionally small so each ledger item can be checked
by hand.

| Pair | Before -> after | Expected attribution |
| --- | ---: | --- |
| `swap-dependency` | 0 -> 2 | One new direct dependency, one new transitive dependency |
| `swap-advisory` | 0 -> 2 | Two new advisories on packages already present |
| `rename` | 1 -> 2 | One rename carried by a shared advisory ID, one new advisory |
| `missing-service` | 0 -> 1 | One coverage gap because `pypi` was missing before |
| `version-change` | 0 -> 1 | One package moved into an existing affected range `2.1 -> 2.5` |
| `backfill` | 0 -> 1 | One advisory published before the baseline was backfilled |

`swap-dependency` and `swap-advisory` have exactly the same totals and the
same delta. Their cause buckets are reversed, so an implementation that only
compares totals cannot produce the expected ledgers.
