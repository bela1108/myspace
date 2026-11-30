# Sealed virtual sampling sheets

`audit-a.sampling.json` and `audit-b.sampling.json` are the two sealed
sampling sheets used by the merged-evidence acceptance tests.  They describe
the same sampling rule over `../security.evtx`:

- Group A selects records 22 and 121.
- Group B selects records 22 and 122.
- Record 22 is the same original record in both sheets, so it is a reliable
  intersection.
- Records 121 and 122 are distinct record identities with identical normalized
  event content, so they are a potential duplicate rather than an intersection.

The sheets are JSON documents with a canonical SHA-256 seal:

```json
{"payload": { ... }, "seal": {"algorithm": "sha256", "digest": "..."}}
```

Regenerate them with:

```sh
python tests/data/evidence/build_sheets.py
```

The generated files are checked in so acceptance runs do not need to rebuild
them.  Editing a payload without resealing makes `load_sampling_sheet()` raise
`SheetIntegrityError`.
