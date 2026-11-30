# Forensic merge recovery sample

This sample models a merged forensic table where only display strings were
retained. Two registration cards record conflicting provenance for the same
original column:

* `CARD-FAT-17` claims that `fs.last_write` was a 32-bit FAT date and time value.
* `CARD-NTFS-42` claims that `fs.last_write` was a 64-bit FILETIME timestamp.

The recovery profile is explicit for every row. `display_resolution` states the
resolution of the migrated display value and `rounding` states whether the
migration truncated or rounded to that resolution. The display string alone is
not enough to recover the original value when its resolution is coarser than the
encoding quantum.

The display string is interpreted in the literal time scale used by
`CopyToDateTimeString()`. A time zone offset in the display is recorded but does
not change the raw value, matching the way the library keeps an external time
zone offset separate from the encoded value.

The explicit migration constraints used by the recovery tool are:

| Constraint | Value |
| --- | --- |
| Display time scale | Literal fields as emitted by `CopyToDateTimeString()` |
| Default resolution | `1s` for no fraction, otherwise `10^(9-digits)` nanoseconds |
| Rounding | `truncate` uses `[display, display + resolution)`; `round` uses the nearest interval |
| FAT date time range | `1980-01-01 00:00:00` through `2107-12-31 23:59:58` at 2-second granularity |
| FAT timestamp range | `1980-01-01 00:00:00.00` through `2107-12-31 23:59:58.99` at 10-millisecond granularity |
| FILETIME range | `1601-01-01 00:00:00.0000000` through the unsigned 64-bit maximum at 100-nanosecond granularity |
| Attribution | An original-value fingerprint is emitted only when the total candidate count is exactly one |

Regenerate the evidence list with:

```sh
python utils/recover_forensic_timestamps.py \
  --cards samples/forensic_merge/registration_cards.json \
  --evidence samples/forensic_merge/merged_display.csv \
  --output-evidence samples/forensic_merge/evidence_list.csv \
  --output-details samples/forensic_merge/evidence_list.json
```

`EV-005` is the cross-midnight sample, also available in
`cross_midnight_sample.csv`. Its one-second, nearest-second display expands to
FILETIME candidates on both `2010-08-12` and `2010-08-13`. The evidence list
therefore sets `recheck_column=fs.last_write` for that row.

An `original_fingerprint` is emitted only when exactly one raw value is
consistent with the display and migration profile. Multiple candidates and
values outside the representable range never receive a fingerprint.
