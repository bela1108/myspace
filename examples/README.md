# Migration audit examples

`migration_facts.json` is a complete inventory with one double claim, one
unknown model, one out-of-scope switch, and one lost model.  Its generated
report is `migration_audit.json`.

`migration_swap_facts.json` keeps the per-model counts balanced but swaps the
expected owners of two assets.  `migration_count_equal_facts.json` keeps the
old/new totals equal while replacing a lost asset with an out-of-scope asset.
Both are expected to exit with status `2`.

```bash
python -m cpe.audit examples/migration_facts.json --pretty
python -m cpe.audit --replay examples/migration_audit.json
python -m cpe.audit examples/migration_swap_facts.json --pretty
python -m cpe.audit examples/migration_count_equal_facts.json --pretty
```

The count comparison for the first example is:

| view | count |
| --- | ---: |
| old | 4 |
| new.A matched | 2 |
| new.A owned | 1 |
| new.B matched | 2 |
| new.B owned | 1 |
| new unique | 3 |
| new naive (double counts claims) | 4 |
| new owned | 2 |
| double claimed | 1 |
| lost | 1 |
| unknown model | 1 |
| out of scope | 1 |
| gained | 0 |

The old total (4) equals the naive new total (4), but the unique new total is
3 and the asset sets differ.  That is the net-zero pattern the audit blocks:
one device is double-claimed while another is lost.
