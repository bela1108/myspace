# Location-list interval differential notes

This note records a seeded comparison of the two location-list encodings
(`.debug_loc` and `.debug_loclists`) and the two dumpers that expose them
(`scripts/readelf.py` and `scripts/dwarfdump.py`).  All samples are short,
valid, in-memory location lists.  Location expressions are opaque byte
strings; no DWARF operation is evaluated.

The runnable checks live in
`test/test_dwarf_loclist_interval_diff.py`.

## Method

For each seed, a piecewise-constant table is built over a 24-address span.
`coarse` recombines adjacent atoms with the same expression; `fine` splits
the coarse runs at seeded interior addresses.  Both forms are then encoded
as:

- v4 `.debug_loc`: base-address selection entry plus relative pairs;
- v5 `.debug_loclists`: `DW_LLE_offset_pair`, `DW_LLE_start_length`, and
  `DW_LLE_start_end`.

The comparison records, for every address in the span:

- the visible testimony (the `DW_OP` bytes);
- the entry offset and interval that supplied it;
- the winner under both first-entry-wins and last-entry-wins overlap rules.

Across 200 seeds, two granularities and four encodings, the visible
testimony was identical to the atom table and every provenance entry
covered the address it claimed.  The overlap probe was also stable for
both entry orderings and both winner rules.  The interesting differences
are at the section-enumeration boundary, not in expression decoding.

## Record A: terminator-only location list at 0x27

Minimal sample: one DWARFv5 contribution with two indexed loclists.  The
first list has three entries; the second, selected by `DW_FORM_loclistx`
index 1, is a single `DW_LLE_end_of_list` at section offset `0x27`.
`unit_length` and the section size are trimmed so the contribution ends at
`0x28`.  This is a legal empty location list: it says the variable has no
visible position in that list.

Observed before the fix:

- `scripts/dwarfdump.py --debug-info` keeps the loclist record and prints
  `(indexed (0x1) loclist = 0x00000027:` followed by `)`; it has no range
  lines, which is correct for an empty list.
- `scripts/readelf.py --debug-dump=loc` raises
  `IndexError: list index out of range` at `loc_list[0]` while emitting CU
  headers for the second list.  The three valid entries before `0x27` are
  printed, then the dump aborts before the `0x27` terminator is recorded.

Minimal difference record:

```json
{
  "kind": "empty_loclist",
  "loclist_offset": "0x27",
  "provenance": {"form": "DW_FORM_loclistx", "index": 1, "terminator": "0x27"},
  "visible_positions": {
    "dwarfdump": [],
    "readelf_before_fix": "printed the first list, then aborted before 0x27"
  },
  "lost_breakpoint": "0x27",
  "diagnosis": "iter_location_lists yields [] for a terminator-only list; readelf assumed every yielded list had a first entry carrying the offset"
}
```

The breakpoint that loses its record is `0x27`: the terminator carries no
entry object, so the empty list does not expose its own offset to the
dumper.  The fix skips empty lists in the dumper so the valid entries are
not lost; the empty list itself intentionally contributes no visible
position.

Reproduction: compile a six-line function with
`clang -target x86_64-unknown-linux-gnu -O2 -gdwarf-5 -c`; in the
resulting `.debug_loclists`, overwrite the byte at section offset `0x27`
with `0x00`, and set the contribution `unit_length` to `0x24` and the
section `sh_size` to `0x28`.

```c
extern int ext(int);
int f(int n) {
    int v = n + 1;
    v += ext(v);
    v *= 3;
    v -= ext(v);
    return v;
}
```

## Record B: trailing padding after the last list

Minimal sample: a 12-byte contribution header, one list at `0x0c`
(`DW_LLE_base_address` at `0x0c`, one `DW_LLE_offset_pair` at `0x11`,
`DW_LLE_end_of_list` at `0x16`), and one padding byte at `0x17`.  The
contribution ends at `0x18`.

Observed before the fix: `iter_location_lists()` yields the list, then
raises `IndexError: list index out of range` from
`sorted_offsets[offset_index]`.  There is no next referenced offset, but
the loop is still inside the contribution and tries to skip the padding.

Minimal difference record:

```json
{
  "kind": "trailing_contribution_padding",
  "list_offset": "0x0c",
  "entry_offsets": ["0x0c", "0x11"],
  "end_of_list": "0x16",
  "padding": "0x17",
  "contribution_end": "0x18",
  "lost_breakpoint": "0x11",
  "abort_boundary": "0x18",
  "diagnosis": "enumeration aborts at the 0x18 padding boundary after the last list; callers that materialise the generator discard the 0x11 testimony entry too"
}
```

The fix seeks to `cu_end_offset` and stops the contribution when no
referenced offsets remain, so the 0x11 entry survives.
