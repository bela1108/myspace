# olereview static review demo

This demo uses two ordinary Word documents with the **same file name** but
different content and containers:

- `incoming/first/attachment.doc` - Word 97 OLE document
- `incoming/second/attachment.doc` - Word 2007+ OOXML document

Both are copied from `tests/test-data/msodde/` (`harmless-clean.doc` and
`harmless-clean.docx`).

Run it from the repository root:

```bash
python3 examples/review-demo/run_demo.py
```

The script performs two reviews, then records one independent manual decision
for each file. It writes:

- `store/` - append-only source records keyed by SHA-256 digest
- `reviews.json` - raw output of the two review operations
- `list-by-name.txt` - both files with the same name, distinguished by digest
- `ambiguous.txt` - the bare-name lookup safely refuses to choose one file
- `show-first-before-decision.txt` - the first review before any manual
  conclusion: tool observations only
- `show-first.txt`, `show-second.txt` - tool observations and confirmed
  conclusions in separate sections
- `decision-first.txt`, `decision-second.txt` - the two manual decisions
- `review-record.json` - audit export with independent source objects
- `review-record.csv` - spreadsheet projection for re-populating a table

The important distinction in `show-*.txt` is:

```text
Tool observations (unconfirmed; source records are immutable)
...
Confirmed conclusions (manual decision source)
...
```

The container block says whether VBA storage, encryption or external
relationships were observed. It does not convert those observations into a risk
word; the `verdict` and `risk` values come only from the manual decision record.
