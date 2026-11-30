# Lint capability migration compatibility check

This directory carries the evidence for moving retired lint capabilities out
of the old plugin rules and into the new registry (`dlint.linters.ALL`).
It answers one question for every security-signed retirement:

> Given the old diagnostic id, the approved retirement scope and the
> control-sample fixtures, does every semantic slice still produce a
> diagnostic under a registered successor rule?

One old capability may be split across several successor rules; each slice
gets its own guarantee and fixture.

## Files

- `manifest.json` — security-group-signed retirement scope. Each entry names
  the old code/linter, the approved successor rule(s) and the guarantees that
  must remain demonstrable. Each guarantee pins one successor code and one
  fixture file.
- `check_compat.py` — the runnable check. It joins three sources of truth:
  1. diagnostic identity (codes resolve to live, registered linter classes),
  2. approved retirement scope (successors and guarantee successors match),
  3. observed fixture hits (old rule and successor both fire on the sample).
- `fixtures/` — control samples, grouped by retired code, one per guarantee.
- `demo_broken_manifest.json` — demonstration manifest where every diagnostic
  code is still registered but the `DUO103-G3` fixture has been removed.
- `run_demo.sh` — runs the healthy manifest and the broken manifest back to
  back, asserting exit codes `0` then `1`.

## Running

```sh
python migration/check_compat.py
python migration/check_compat.py --manifest migration/demo_broken_manifest.json
sh migration/run_demo.sh
python -m unittest tests.test_migration_compat
```

The check exits `0` with a `RESULT: ACCEPTED` receipt when all guarantees
hold, and exits `1` with `RESULT: REJECTED` otherwise. The receipt always
names the failed guarantee, the lost or mute fixture path and the successor
rule that could not be demonstrated, so a missing safety condition cannot be
hidden behind still-present diagnostic numbers.

## Worked split example

`DUO103` (pickle/cPickle) is retired as one capability and split into three
registered successors:

| Guarantee | Fixture | Old hit | Successor hit |
| --- | --- | --- | --- |
| `DUO103-G1` stream `load` | `fixtures/duo103/g1_pickle_load.py` | `DUO103` | `DUO2031` |
| `DUO103-G2` bytes `loads` | `fixtures/duo103/g2_pickle_loads.py` | `DUO103` | `DUO2032` |
| `DUO103-G3` `Unpickler` | `fixtures/duo103/g3_pickle_unpickler.py` | `DUO103` | `DUO2033` |

The demo deletes the `G3` fixture while leaving all four codes registered.
The receipt reports `FAIL [fixture-missing]`, points at
`migration/fixtures/duo103/g3_pickle_unpickler_DELETED.py` and names
`DUO2033` as the successor whose guarantee can no longer be proven.
