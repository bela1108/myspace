# Analysis artifacts

This directory supports `REPORT.md`.

- `build_fixture.py` derives the controlled two-target pair from existing
  corpus samples and inserts the same 204-byte `CONSOLE_PROPERTIES_BLOCK`
  before each terminal block. No other bytes are changed.
- `verify_fixture.py` re-parses both fixtures and asserts the report's key
  facts: shared console block, A's network PDF target, B's OOBE
  `Microsoft.Display` target.
- `fixtures/colleague_reference.lnk` and `fixtures/display_preset.lnk` are the
  generated binary fixtures.
- `out/` contains the parser's JSON and readable output for both fixtures.
- `evidence.json` contains hashes, offsets, header fields, target fields and
  the shared console block summary.

The console block is a fixture variable, not an original property of the source
files. See `REPORT.md` for the evidence grading and limitations.
