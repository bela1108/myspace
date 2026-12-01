# CMS Attachment Content-Range to Source-Block Mapping

The [CMS](../asn1crypto/cms.py) module decodes a CMS package and exposes the
attachment as merged logical bytes (the eContent OCTET STRING of an
EncapsulatedContentInfo, or the direct content of an id-data message).
That is enough for a normal export, but an investigator who only has an
offset and length inside the attachment cannot tell which bytes of the
original package file back that interval once the OCTET STRING is encoded as
several BER segments.

The [asn1crypto/contentmap.py](../asn1crypto/contentmap.py) module is the
offline parsing backend interface for that lookup.  It walks the raw
BER/DER source with absolute offsets and returns, for every logical content
interval, the verifiable source coordinates (offset, length) of the physical
blocks that encode it.

## Concepts

- Logical content: the concatenated attachment byte stream after merging all
  OCTET STRING segments.  This is the coordinate space the investigator's
  offset/length refers to.
- Source block: one physical leaf OCTET STRING segment in the original package
  file.  Each block carries its logical interval and a Coordinate(offset,
  length) for its payload span in the source buffer.
- Coordinate: a named tuple that unpacks as (offset, length) and offers end,
  slice(source) and shifted(delta).  Coordinates are absolute offsets into the
  exact source bytes passed to the API.

## Quick start

~~~python
from asn1crypto.contentmap import build_content_map, resolve_content_range

source = open('cms-attachment-chunked.der', 'rb').read()

# Index the package once; the map is reusable for any number of ranges.
content_map = build_content_map(source)
content_map.bare_content()          # the merged attachment (bare mode)
content_map.logical_length           # 72 for the shipped sample

# Investigator interval: logical [6, 14)
resolution = content_map.read(offset=6, length=8)
resolution.coordinates              # [Coordinate(63, 4), Coordinate(71, 4)]
resolution.data                      # logical content[6:14] bytes
resolution.verify(source)            # True: slices concatenate to data

# One-shot backend call:
resolution = resolve_content_range(source, offset=6, length=8)

# Bare content mode (the historical export path) is preserved:
from asn1crypto.contentmap import extract_bare_content
attachment = extract_bare_content(source)
~~~

RangeResolution.to_dict() and ContentMap.to_dict() produce JSON-safe
structures for a backend service; coordinates serialize as [offset, length]
pairs.

## Encoding cases handled

- Continuous (primitive) OCTET STRING: one block and one coordinate per read,
  exactly like an ordinary contiguous span.
- Chunked / constructed OCTET STRING: the constructed OCTET STRING (0x24
  header, definite or indefinite length) is flattened into its leaf segments.
  A read crossing a segment boundary returns one coordinate per crossed
  block, in source order.
- Empty chunks: zero-length segments such as 04 00 are recorded as empty
  blocks (with their TLV coordinates) but contribute no bytes and no range
  coordinate.
- Outer nesting: CMS navigation follows ContentInfo -> [0] ->
  SignedData/DigestedData/... -> EncapsulatedContentInfo -> [0] ->
  OCTET STRING, and also covers id-data, enveloped, encrypted and compressed
  content types.  All reported offsets stay absolute in the outermost source
  buffer.  A nested CMS value carried directly inside an explicit wrapper
  (without an extra OCTET STRING layer) is treated as one whole-TLV content
  block; map the returned bytes again to drill into the inner CMS.
- PEM input: PEM-wrapped CMS is decoded first; coordinates then refer to the
  decoded DER bytes.

## Missing tail and prefix-only confirmation

A requested interval may extend past the available logical content (an
over-long investigator length, or a package whose tail was lost).  By
default read returns the coordinates and bytes of the available prefix and
sets complete=False with missing_length; verify only checks the returned
prefix coordinates.  Pass strict=True (or the CLI --strict flag) to raise
ContentRangeError instead.

A source file that is itself truncated is indexed best-effort with
build_content_map(source, allow_truncated=True): complete prefix blocks are
returned and the final partial block is flagged partial; without the flag
truncation raises ContentMapError.

## Shipped samples and verification

The same 72-byte payload is committed as two samples built by
tests/content_samples.py (regenerate with .venv/bin/python
tests/content_samples.py):

- tests/fixtures/cms-attachment-continuous.der - signed-data CMS with a single
  primitive eContent OCTET STRING (128 bytes package).
- tests/fixtures/cms-attachment-chunked.der - the identical payload in a
  constructed eContent split into segments [0:10], empty, [10:38], [38:72]
  inside the full signed-data nesting (137 bytes package).
- tests/fixtures/cms-attachment-chunked-truncated.der - the chunked package
  with its final 5 content bytes and trailing structure cut away.

For the canonical cross-chunk read offset=6, length=8 on the chunked sample,
the backend receives two independently checkable raw coordinates:

~~~text
coordinate 1: offset=63 length=4   -> source[63:67] == content[6:10]
coordinate 2: offset=71 length=4   -> source[71:75] == content[10:14]
verification: OK
~~~

The empty chunk sits at logical offset 10 and is skipped by the coordinate
list.  On the truncated sample, read(30, 50) confirms only the prefix
[30, 67) via coordinates (91, 8) and (101, 29), reporting missing_length=13.

The acceptance scenarios are encoded in tests/test_contentmap.py (24 tests),
including exhaustive offset/length mapping and parity against the real CMS
fixtures shipped with asn1crypto (signed, digested, compressed, enveloped,
encrypted and the 57 KB indefinite-length signed sample).

## Command line interface

~~~text
python -m asn1crypto.contentmap tests/fixtures/cms-attachment-chunked.der --offset 6 --length 8

python -m asn1crypto.contentmap <package.der> --offset 6 --length 8 --json

python -m asn1crypto.contentmap <package.der> --extract attachment.bin

python -m asn1crypto.contentmap <truncated.der> --allow-truncated --offset 30 --length 50 --json
~~~

## Coordinate reference frame

Coordinates are relative to the exact buffer supplied to the API.  When the
CMS package was exported from a larger evidence image and the export record
knows the package base offset B, translate coordinates with
Coordinate.shifted(B) (or add B to offset in the backend) so they are
directly usable against the original image.
