# DWARF line-table evidence index

The line-table evidence index in `elftools/dwarf/lineindex.py` records how
each DWARF line-table file entry was derived. It is intended for archives
where debug information from an old build environment has to be reconciled
with a new archive root, for example when two teams kept separate debug
files for the same artifact.

The index is immutable once built. It never rewrites an original path and
never applies a root substitution without an explicit `MappingApproval`.

## What is kept separate

Four concepts are deliberately distinct:

1. **Evidence**: one file-table entry in one CU and line program. Its key
   includes the CU offset, statement-list/line-program offset, file number,
   and definition generation. File number 1 in two CUs is therefore two
   evidence records, even when both CUs point at the same statement list.
2. **Original path**: the path reconstructed from `DW_AT_comp_dir`, the
   directory table, and the file name. `UNKNOWN_DIRECTORY`,
   `MISSING_COMP_DIR`, and `UNKNOWN_FILE_NUMBER` are explicit statuses; an
   unresolved component is not silently replaced with a guessed directory.
3. **Mapping approval**: an externally approved pair of a recorded root and
   an archive root, with an approval ID and optional approver/time/note.
   Approvals live in an `ApprovalStore`, not in the original path records.
4. **Archive identity**: a deterministic identity derived from the
   artifact ID and the archive-relative path, never from the display name.
   Two files that both display as `util.c` but resolve to `src/util.c` and
   `vendor/util.c` have different archive identities.

## Building an index

``` python
from elftools.dwarf.lineindex import (
    EvidenceIndexBundle,
    MappingApproval,
    build_line_table_index,
)
from elftools.elf.elffile import ELFFile

approvals = [
    MappingApproval(
        approval_id='old-build-root',
        recorded_root='/srv/old/build',
        archive_root='release',
        approved_by='archive-team',
    ),
]

with open('artifact.debug', 'rb') as stream:
    dwarf = ELFFile(stream).get_dwarf_info()
    index = build_line_table_index(
        dwarf, approvals=approvals, artifact_id='build-id:...')

EvidenceIndexBundle(index).write('out/line-evidence')
```

`build_line_table_index_from_sources` accepts synthetic `LineTableSource`
objects. This is the short-fixture entry point used by
`test/test_dwarf_lineindex.py`; it does not require constructing a full ELF
file.

## Command line

``` text
python -m elftools.dwarf.lineindex artifact.elf \
    --artifact-id build-id:... \
    --approvals mapping-approvals.json \
    --out out/line-evidence
```

If `--artifact-id` is omitted, the CLI uses the GNU build ID when one is
present. An approvals file is the same document written to
`mapping-approvals.json`; a bare JSON list of approval objects is also
accepted.

## Output documents

`EvidenceIndexBundle.write()` writes three independent JSON documents:

- `line-table-index.json`: evidence, line rows, archive identities, and
  conflicts. It contains `original_path_id` and `approval_id` references,
  but not original path strings or approval records.
- `original-paths.json`: the reconstructed paths, including compile
  directory, directory-table entry, file name, and path status.
- `mapping-approvals.json`: the external root mappings and their approval
  metadata.

`EvidenceIndexBundle.read()` restores the bundle. `LineTableIndex.remap()`
re-derives archive identities from a new approval store without re-reading
the DWARF and without changing any evidence or original path IDs.

## Reverse lookup

Every evidence record links forward and backward:

``` python
resolution = index.resolve(evidence_id)
resolution.original          # original DWARF-derived path record
resolution.archive           # archive identity, if approved and unambiguous
resolution.candidates        # all candidates when approvals conflict

index.reverse_mapping[evidence_id]
index.archive_to_evidence[archive_id]
index.evidence_for_display('util.c')
```

IDs are deterministic. `LineTableIndex.verify_integrity()` checks the IDs
and all cross-document references.

## Conflicts

Conflicts are recorded instead of merged away:

- `display_path`: one display name resolves to more than one archive
  identity, including the case where some evidence is unresolved.
- `original_path`: one reconstructed original path maps to multiple archive
  identities.
- `archive_provenance`: one archive identity is claimed by multiple
  original paths.
- `approval_candidate`: equally specific approvals disagree, so the evidence
  keeps every `ArchiveCandidate` and has no single `archive_id`.

Longer, more specific approval roots win over broader roots. Only approvals
with the same specificity can create an `approval_candidate` conflict.

## Fixture example

The test fixture builds two CUs for one artifact:

| CU | compile directory | file #1 | display |
| --- | --- | --- | --- |
| A | `/srv/team-a/work` | `src/util.c` | `util.c` |
| B | `/archive/team-b` | `src/main.c` | `main.c` |

CU A also has `vendor/util.c`; CU B has `tools/util.c`. With both compile
directories approved to `release`, the three `util.c` entries receive three
archive identities:

``` text
release/src/util.c
release/vendor/util.c
release/tools/util.c
```

The index records a `display_path` conflict for `util.c`, while file number
1 in A and B remains two evidence records with different original paths.

