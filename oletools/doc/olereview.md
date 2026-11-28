olereview
=========

`olereview` keeps the evidence behind an attachment risk conclusion. It is
meant for the case where a table only says, for example, `doc` and `benign`:
those two cells are a conclusion without a record of what the tools observed or
who confirmed it.

The tool stores three independent source records for every review:

- **type_inference** - what `ftguess` concludes from the file content, including
  the claimed extension and whether it agrees with the detected format.
- **container** - what `olefile` or `zipfile` observes in the container:
  streams, metadata, encryption flag, VBA storage, ZIP parts and external
  relationships.
- **manual_decision** - the reviewer's verdict, risk level, rationale and
  reference. A decision is appended as a new record and never rewrites a tool
  observation.

Tool output is deliberately not converted into a risk word. A container that
contains VBA storage is an observation, not a verdict. Only the manual decision
source carries `verdict` and `risk`.

It is part of the [python-oletools](http://www.decalage.info/python/oletools)
package.

## Why SHA-256 and not the file name

Files are keyed by the SHA-256 digest of their bytes. The original name and path
are kept as observations, but they are not the identity. Different files with
the same name therefore get different record directories and different manual
decisions. A modified file also gets a new digest, so an old decision cannot
silently carry over to new content.

## Usage

Review one or more files (this appends a review record; it does not assign a
risk):

```text
olereview review attachment.doc --reviewer analyst --reference CASE-42
```

Record the independent manual conclusion:

```text
olereview decide sha256:1bea4b63... \
    --verdict benign --risk none --reviewer reviewer \
    --rationale "Word 97 document; no VBA storage; metadata consistent" \
    --reference CASE-42
```

Show tool observations and confirmed conclusions separately:

```text
olereview show sha256:1bea4b63...
```

The output has two distinct sections:

```text
Tool observations (unconfirmed; source records are immutable)
  Review R-...
    [type_inference -> ftguess]
      format: MS Word 97 Document [Word97]
      claimed extension: .doc (matches detected format)
    [container -> olefile]
      encrypted: no
      VBA storage: no

Confirmed conclusions (manual decision source)
  D-...
    verdict: benign
    risk: none
    rationale: Word 97 document; no VBA storage; metadata consistent
```

List files, including both files when their names collide:

```text
olereview list --name attachment.doc
```

Export an audit report:

```text
olereview export --format json --output review-record.json
olereview export --format csv --output review-record.csv
```

The JSON report keeps `type_inference`, `container` and `manual_decision` as
separate objects. The CSV is a convenience projection for spreadsheets; the
canonical source records remain the separate JSON files in the store.

## Store layout

```text
<store>/schema.json
<store>/files/<sha256>/identity.json
<store>/files/<sha256>/names.jsonl
<store>/files/<sha256>/reviews/<review_id>.json
<store>/files/<sha256>/type_inference/<review_id>.json
<store>/files/<sha256>/container/<review_id>.json
<store>/files/<sha256>/manual/<decision_id>.json
```

Every review gets a new `<review_id>`. Running `review` twice on the same file
produces two review records under the same digest. Manual decisions are
append-only; `show` displays the full decision history and marks the latest one.

The default store is `.olereview` in the current directory. Override it with
`--store` or the `OLEREVIEW_STORE` environment variable.

## Python API

```python
from oletools.olereview import ReviewStore

store = ReviewStore('/path/to/store')
result = store.add_review('attachment.doc', reviewer='analyst')
digest = result['digest']

record = store.get_file(digest)
print(record['reviews'][0]['type_inference'])
print(record['reviews'][0]['container'])
print(record['decision'])  # None until a manual decision is added

store.add_decision(digest, 'benign', 'none', 'reviewer',
                   rationale='ordinary Word document')
```

`store.resolve(target)` accepts a full digest, a digest prefix, a file path, an
observed name, a review id or a decision id. An ambiguous name raises
`AmbiguousTarget` and lists the candidate digests instead of picking one.

## Demo

`examples/review-demo/run_demo.py` reviews two ordinary Word documents that
both use the name `attachment.doc` but have different content and containers.
It then records one decision for each and exports the record. See
`examples/review-demo/README.md`.

--------------------------------------------------------------------------

python-oletools documentation
-----------------------------

- [[Home]]
- [[License]]
- [[Install]]
- [[Contribute]], Suggest Improvements or Report Issues
- Tools:
	- [[mraptor]]
	- [[msodde]]
	- [[olebrowse]]
	- [[oledir]]
	- [[oleid]]
	- [[olemap]]
	- [[olemeta]]
	- [[oleobj]]
	- [[olereview]]
	- [[oletimes]]
	- [[olevba]]
	- [[pyxswf]]
	- [[rtfobj]]
