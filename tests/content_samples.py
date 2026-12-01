# coding: utf-8
"""
Build the two canonical CMS attachment range samples used by
tests.test_contentmap and regenerate the committed fixtures.

The same logical payload (SAMPLE_CONTENT) is encoded twice inside the same
deeply nested signed-data CMS skeleton:

 * cms-attachment-continuous.der - the eContent OCTET STRING is one primitive
   DER segment (continuous source span).
 * cms-attachment-chunked.der    - the eContent OCTET STRING is BER
   constructed and split into several segments, including one zero-length
   empty chunk; the CMS layers (ContentInfo -> [0] -> SignedData ->
   EncapsulatedContentInfo -> [0] -> OCTET STRING -> segments) provide the
   outer nesting.

A third derived fixture, cms-attachment-chunked-truncated.der, is the chunked
package with its final tail cut away so range resolution can demonstrate
prefix-only confirmation when the tail is missing.

Regenerate the fixtures with::

    .venv/bin/python tests/content_samples.py
"""

from __future__ import unicode_literals, division, absolute_import, print_function

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from asn1crypto import parser  # noqa: E402
from asn1crypto.contentmap import build_content_map  # noqa: E402
from asn1crypto.core import ObjectIdentifier  # noqa: E402

FIXTURES_DIR = os.path.join(REPO_ROOT, 'tests', 'fixtures')

ID_DATA = '1.2.840.113549.1.7.1'
ID_SIGNED_DATA = '1.2.840.113549.1.7.2'
OID_SHA256 = '2.16.840.1.101.3.4.2.1'

# Fixed 72-byte payload shared by every sample.  The first line makes the
# payload recognizable; the indexed tail makes every slice reproducible.
SAMPLE_CONTENT = (
    b'CMS-RANGE-PROBE-DS20261201-051\n'
    + b'0123456789ABCDEF'
    + bytes((index * 7 + 3) & 0xFF for index in range(25))
)

# Logical chunk boundaries for the chunked sample:
#   segment 0: content[0:10]   (10 bytes)
#   segment 1: b''               (explicit empty chunk)
#   segment 2: content[10:38]    (28 bytes)
#   segment 3: content[38:]      (34 bytes)
CHUNK_BOUNDS = ((0, 10), None, (10, 38), (38, None))

CONTINUOUS_FIXTURE = 'cms-attachment-continuous.der'
CHUNKED_FIXTURE = 'cms-attachment-chunked.der'
TRUNCATED_FIXTURE = 'cms-attachment-chunked-truncated.der'

# Canonical cross-chunk probe interval: logical [6, 14) crosses the boundary
# between segment 0 (logical [0, 10)) and segment 2 (logical [10, 38); the
# empty segment sits at logical offset 10 and contributes no coordinate.
CROSS_RANGE_OFFSET = 6
CROSS_RANGE_LENGTH = 8


def chunk_plan(content=SAMPLE_CONTENT):
    """Return the list of physical chunk byte strings (may include b'')."""
    chunks = []
    for bound in CHUNK_BOUNDS:
        if bound is None:
            chunks.append(b'')
        else:
            start, end = bound
            chunks.append(content[start:len(content) if end is None else end])
    return chunks


def _tlv(class_, constructed, tag, contents):
    return parser.emit(class_, 1 if constructed else 0, tag, contents)


def _oid(oid):
    return ObjectIdentifier(oid).dump()


def _sha256_algorithm_identifier():
    return _tlv(0, True, 16, _oid(OID_SHA256) + _tlv(0, False, 5, b''))


def _octet_string_primitive(content):
    return _tlv(0, False, 4, content)


def _octet_string_chunked(chunks, indefinite=False):
    """Encode content as a constructed OCTET STRING of primitive segments."""
    segment_tlvs = b''.join(_tlv(0, False, 4, chunk) for chunk in chunks)
    if indefinite:
        # BER indefinite-length constructed OCTET STRING with EOC marker.
        return b'\x24\x80' + segment_tlvs + b'\x00\x00'
    return _tlv(0, True, 4, segment_tlvs)


def _signed_data_cms(attachment_octet_string):
    """Wrap an eContent OCTET STRING TLV in a minimal signed-data CMS."""
    encap_content_info = _tlv(
        0, True, 16,
        _oid(ID_DATA)
        + _tlv(2, True, 0, attachment_octet_string),  # eContent [0] EXPLICIT
    )
    signed_data = _tlv(
        0, True, 16,
        _tlv(0, False, 2, b'\x01')                  # version = 1
        + _tlv(0, True, 17, _sha256_algorithm_identifier())  # digestAlgorithms
        + encap_content_info                         # encapContentInfo
        + _tlv(0, True, 17, b'')                     # signerInfos (empty SET)
    )
    return _tlv(
        0, True, 16,
        _oid(ID_SIGNED_DATA)
        + _tlv(2, True, 0, signed_data),             # ContentInfo.content [0]
    )


def build_continuous_sample(content=SAMPLE_CONTENT):
    """Same payload, single primitive (continuous) OCTET STRING."""
    return _signed_data_cms(_octet_string_primitive(content))


def build_chunked_sample(content=SAMPLE_CONTENT, chunks=None, indefinite=False):
    """Same payload, chunked constructed OCTET STRING with an empty chunk."""
    if chunks is None:
        chunks = chunk_plan(content)
    return _signed_data_cms(
        _octet_string_chunked(chunks, indefinite=indefinite)
    )


def build_indefinite_chunked_sample(content=SAMPLE_CONTENT):
    """Chunked variant using indefinite length plus an EOC marker."""
    return build_chunked_sample(content, indefinite=True)


def build_truncated_sample(content=SAMPLE_CONTENT, tail_cut=5):
    """
    Return the chunked package with the final tail_cut content bytes and all
    following structural bytes removed, so the last segment is partial.
    """
    full = build_chunked_sample(content)
    content_map = build_content_map(full)
    last_block = [block for block in content_map.blocks if not block.is_empty][-1]
    cut_offset = (
        last_block.coordinate.offset
        + last_block.coordinate.length
        - tail_cut
    )
    return full[:cut_offset]


def write_fixtures(fixtures_dir=FIXTURES_DIR):
    outputs = {
        CONTINUOUS_FIXTURE: build_continuous_sample(),
        CHUNKED_FIXTURE: build_chunked_sample(),
        TRUNCATED_FIXTURE: build_truncated_sample(),
    }
    for filename, payload in outputs.items():
        path = os.path.join(fixtures_dir, filename)
        with open(path, 'wb') as handle:
            handle.write(payload)
        print('wrote %s (%d bytes)' % (path, len(payload)))
    return outputs


def _self_check():
    """Print the cross-chunk coordinate evidence for the two samples."""
    for filename, builder in (
        (CONTINUOUS_FIXTURE, build_continuous_sample),
        (CHUNKED_FIXTURE, build_chunked_sample),
    ):
        source = builder()
        content_map = build_content_map(source)
        resolution = content_map.read(CROSS_RANGE_OFFSET, CROSS_RANGE_LENGTH)
        print('%s: logical=%d encoding=%s blocks=%d' % (
            filename, content_map.logical_length, content_map.encoding,
            content_map.segment_count,
        ))
        print('  bare matches shared content: %s'
              % (content_map.bare_content() == SAMPLE_CONTENT))
        print('  cross range [%d, %d) coordinates: %s verify=%s' % (
            CROSS_RANGE_OFFSET,
            CROSS_RANGE_OFFSET + CROSS_RANGE_LENGTH,
            [tuple(coord) for coord in resolution.coordinates],
            resolution.verify(source),
        ))
    truncated = build_truncated_sample()
    truncated_map = build_content_map(truncated, allow_truncated=True)
    prefix = truncated_map.read(30, 50)
    print('%s: truncated source=%s logical prefix=%d complete=%s '
          'missing=%d coordinates=%s verify=%s' % (
        TRUNCATED_FIXTURE, truncated_map.source_truncated,
        truncated_map.logical_length, prefix.complete, prefix.missing_length,
        [tuple(coord) for coord in prefix.coordinates],
        prefix.verify(truncated),
    ))


if __name__ == '__main__':
    write_fixtures()
    _self_check()
