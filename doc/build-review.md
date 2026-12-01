# Comparing ELF Builds

Linker layout changes move symbols without changing their ranges.  The build
comparison in `elftools.elf.builddiff` therefore normalizes address ranges
relative to each symbol before comparing them.  Two artifacts that only moved
are reported as unchanged.

## Evidence sources

The collector aggregates every `SHT_SYMTAB` and `SHT_DYNSYM` section by symbol
name.  This keeps exported symbols observable when a build has only a dynamic
symbol table (a partial strip).  DWARF ranges attached to named DIEs are
collected separately, as are `.debug_aranges` entries.  Symbol sizes remain a
third, independent range observation.

The comparison uses the strongest source available in *both* builds, in this
order:

1. DWARF DIE ranges (including range lists);
2. symbol-table sizes;
3. `.debug_aranges` entries whose start address matches the symbol.

If no source is available on both sides, the symbol is classified as
`insufficient` rather than changed.  A symbol found in only one build is
classified as `missing`; the report notes whether the absent side was
partially stripped.  Symbols with usable evidence on both sides still
participate in the comparison even when unrelated symbols are missing.

## Report fields

Each artifact has a compact `identity` block containing the short SHA-256,
build ID, ELF type, machine, class and endianness, and `DT_SONAME` when
present.  The top-level `summary` contains counts for `changed`, `missing`,
`insufficient` and `unchanged`.  Detailed entries are grouped by the same
status names.  A `changed` entry records the normalized ranges and the source
used to establish them.

## Usage

Run the library directly:

```sh
python -m elftools.elf.builddiff baseline.elf candidate.elf --json
```

or use the installed helper scripts:

```sh
scripts/elf_build_diff.py baseline.elf candidate.elf
scripts/elfdiff.py baseline.elf candidate.elf --json --include-unchanged
```

Library callers can use `collect_elf_evidence`, `compare_elf_evidence`, and
`compare_elf_files`.
