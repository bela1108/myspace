# coding: utf-8

"""
Map logical byte ranges of a CMS attachment back to the raw source blocks
that encode them.

A CMS ContentInfo only exposes the decoded attachment (the eContent OCTET
STRING of an EncapsulatedContentInfo, or the direct content of an id-data
message).  When a BER encoder chunks the OCTET STRING into several segments --
possibly with empty segments, indefinite lengths or several layers of outer
ASN.1 nesting -- a logical offset/length given by an investigator does not
correspond to a single contiguous span of the exported package file.

This module walks the raw BER/DER source with absolute offsets and builds a
ContentMap.  Each physical segment is recorded as a SourceBlock with a
verifiable Coordinate (offset, length) into the source buffer.
ContentMap.read(offset, length) resolves a logical interval to the one or
more source coordinates that back it; a read crossing a chunk boundary
returns one coordinate per crossed block.

The plain (bare) logical content is always available through
ContentMap.bare_content (the historical export mode), and the mapping layer
is additive on top of it.

Basic usage::

    from asn1crypto.contentmap import build_content_map, resolve_content_range
    from asn1crypto.contentmap import extract_bare_content

    source = open('cms-attachment-chunked.der', 'rb').read()
    cmap = build_content_map(source)
    cmap.bare_content()                 # full merged attachment bytes
    resolution = cmap.read(6, 8)        # logical interval [6, 14)
    resolution.coordinates              # [Coordinate(123, 4), Coordinate(140, 4)]
    resolution.verify(source)           # True: slices concatenate to the data

    # One-shot backend entry point:
    resolution = resolve_content_range(source, offset=6, length=8)
    extract_bare_content(source)        # bare content mode

Coordinates are absolute byte offsets into the exact source buffer passed in.
If the CMS package was carved out of a larger evidence image at export time,
add the package base offset to every coordinate via Coordinate.shifted.

The command line interface prints the same evidence as JSON or text::

    python -m asn1crypto.contentmap cms-attachment-chunked.der --offset 6 --length 8 --json
"""

from __future__ import unicode_literals, division, absolute_import, print_function

import argparse
import json
import sys
from collections import namedtuple

from ._types import byte_cls
from .core import ObjectIdentifier
from .pem import unarmor
from .util import int_from_bytes

__all__ = [
    'Coordinate',
    'SourceBlock',
    'RangeResolution',
    'ContentMap',
    'ContentMapError',
    'ContentRangeError',
    'build_content_map',
    'resolve_content_range',
    'extract_bare_content',
    'iter_content_candidates',
    'main',
]

# CMS content type OIDs (RFC 5652 / RFC 3274)
ID_DATA = '1.2.840.113549.1.7.1'
ID_SIGNED_DATA = '1.2.840.113549.1.7.2'
ID_ENVELOPED_DATA = '1.2.840.113549.1.7.3'
ID_SIGNED_AND_ENVELOPED_DATA = '1.2.840.113549.1.7.4'
ID_DIGESTED_DATA = '1.2.840.113549.1.7.5'
ID_ENCRYPTED_DATA = '1.2.840.113549.1.7.6'
ID_COMPRESSED_DATA = '1.2.840.113549.1.9.16.1.9'

_CMS_KIND_NAMES = {
    ID_DATA: 'cms-data',
    ID_SIGNED_DATA: 'cms-signed-data',
    ID_ENVELOPED_DATA: 'cms-enveloped-data',
    ID_SIGNED_AND_ENVELOPED_DATA: 'cms-signed-and-enveloped-data',
    ID_DIGESTED_DATA: 'cms-digested-data',
    ID_ENCRYPTED_DATA: 'cms-encrypted-data',
    ID_COMPRESSED_DATA: 'cms-compressed-data',
}


class ContentMapError(ValueError):
    """Raised when a CMS attachment cannot be located or indexed."""


class ContentRangeError(ContentMapError):
    """
    Raised by strict range reads when the requested logical interval extends
    beyond the content that is present in the source.
    """


class Coordinate(namedtuple('_Coordinate', ['offset', 'length'])):
    """
    A verifiable span of the original source buffer.

    Instances unpack as the pair (offset, length) and are therefore drop-in
    replacements for plain coordinate tuples.

    :param offset: Absolute offset of the first byte of the span in source
    :param length: Number of bytes in the span
    """

    __slots__ = ()

    @property
    def end(self):
        """The exclusive offset one past the last byte of the span."""
        return self.offset + self.length

    def slice(self, source):
        """Return the span bytes from source."""
        return source[self.offset:self.end]

    def shifted(self, delta):
        """Return a copy with the offset translated by delta."""
        return Coordinate(self.offset + delta, self.length)

    def to_dict(self):
        """A JSON-serializable representation."""
        return {'offset': self.offset, 'length': self.length, 'end': self.end}


class SourceBlock(object):
    """
    One physical source segment backing a contiguous run of logical content.

    A chunked OCTET STRING yields one SourceBlock per leaf segment (including
    zero-length empty chunks).  The coordinate attribute is the payload span
    used for range resolution; the element attribute is the full TLV span
    (tag, length header and payload) for low-level verification.
    """

    __slots__ = (
        'index', 'logical_start', 'logical_end', 'coordinate', 'element',
        'tag', 'constructed', 'indefinite', 'is_empty', 'partial', 'path',
    )

    def __init__(self, index, logical_start, logical_end, coordinate, element,
                 tag, constructed, indefinite, is_empty, partial, path):
        self.index = index
        self.logical_start = logical_start
        self.logical_end = logical_end
        self.coordinate = coordinate
        self.element = element
        self.tag = tag
        self.constructed = bool(constructed)
        self.indefinite = bool(indefinite)
        self.is_empty = bool(is_empty)
        self.partial = bool(partial)
        self.path = tuple(path)

    @property
    def length(self):
        """Number of logical content bytes backed by this block."""
        return self.coordinate.length

    def to_dict(self):
        return {
            'index': self.index,
            'logical_start': self.logical_start,
            'logical_end': self.logical_end,
            'coordinate': [self.coordinate.offset, self.coordinate.length],
            'element': [self.element.offset, self.element.length],
            'tag': self.tag,
            'constructed': self.constructed,
            'indefinite': self.indefinite,
            'empty': self.is_empty,
            'partial': self.partial,
            'path': list(self.path),
        }

    def __repr__(self):
        suffix = ''
        if self.is_empty:
            suffix = ', empty'
        elif self.partial:
            suffix = ', partial'
        return (
            'SourceBlock(index=%r, logical=[%d, %d), coordinate=(%d, %d)%s)'
            % (self.index, self.logical_start, self.logical_end,
               self.coordinate.offset, self.coordinate.length, suffix)
        )


class RangeResolution(object):
    """
    The result of resolving a logical content interval against a ContentMap.

    The coordinates attribute is the ordered list of source coordinates that
    back the (possibly prefix-only) mapped interval.  The data attribute is
    the logical byte string covered by those coordinates and can be reproduced
    by concatenating Coordinate.slice(source) over the coordinates.
    """

    __slots__ = (
        '_map', 'requested_offset', 'requested_length', 'logical_offset',
        'logical_length', 'data', 'coordinates', 'blocks', 'complete',
        'missing_length',
    )

    def __init__(self, content_map, requested_offset, requested_length,
                 logical_offset, logical_length, data, coordinates, blocks,
                 complete, missing_length):
        self._map = content_map
        self.requested_offset = requested_offset
        self.requested_length = requested_length
        self.logical_offset = logical_offset
        self.logical_length = logical_length
        self.data = data
        self.coordinates = list(coordinates)
        self.blocks = list(blocks)
        self.complete = bool(complete)
        self.missing_length = missing_length

    @property
    def truncated(self):
        """True when the requested tail is not present in the source."""
        return not self.complete

    def verify(self, source=None):
        """
        Check every coordinate against source (defaults to the mapped source).

        Returns True when the coordinates are in bounds and their sliced bytes
        concatenate to the resolved data.
        """
        if source is None:
            source = self._map.source
        joined = b''.join(coord.slice(source) for coord in self.coordinates)
        if joined != self.data:
            return False
        for coord in self.coordinates:
            if coord.offset < 0 or coord.end > len(source):
                return False
        return True

    def check(self, source=None):
        """Like verify, but raises ContentMapError on failure."""
        if not self.verify(source):
            raise ContentMapError(
                'Range resolution failed verification for logical interval '
                '[%d, %s)' % (
                    self.requested_offset,
                    self.requested_offset + (self.requested_length or 0),
                )
            )
        return True

    def to_dict(self):
        return {
            'requested_offset': self.requested_offset,
            'requested_length': self.requested_length,
            'logical_offset': self.logical_offset,
            'logical_length': self.logical_length,
            'complete': self.complete,
            'truncated': self.truncated,
            'missing_length': self.missing_length,
            'data_length': len(self.data),
            'coordinates': [[coord.offset, coord.length]
                            for coord in self.coordinates],
            'blocks': [block.to_dict() for block in self.blocks],
        }

    def __repr__(self):
        return (
            'RangeResolution(requested=[%s], coordinates=%r, complete=%r)'
            % (
                '%d+%s' % (self.requested_offset, self.requested_length),
                [tuple(coord) for coord in self.coordinates], self.complete,
            )
        )


class ContentMap(object):
    """
    Offset-aware index of the CMS attachment logical content and its source
    blocks.  Construct via build_content_map.
    """

    def __init__(self, source, kind, content_type, attachment_path, blocks,
                 logical_length, encoding, source_truncated, target):
        self._source = source
        self.kind = kind
        self.content_type = content_type
        self.attachment_path = tuple(attachment_path)
        self.blocks = list(blocks)
        self.logical_length = logical_length
        self.encoding = encoding
        self.source_truncated = source_truncated
        self.target = target
        self._bare_content = None

    @property
    def source(self):
        """The raw source buffer this map coordinates refer to."""
        return self._source

    @property
    def segment_count(self):
        """Number of physical leaf segments, including empty chunks."""
        return len(self.blocks)

    @property
    def chunked(self):
        """True when the attachment used constructed/chunked encoding."""
        return self.encoding != 'primitive'

    def bare_content(self):
        """
        Return the full merged logical attachment bytes (bare content mode).

        For a truncated source this is the confirmed available prefix only;
        source_truncated indicates that the tail may be missing.
        """
        if self._bare_content is None:
            self._bare_content = b''.join(
                block.coordinate.slice(self._source) for block in self.blocks
            )
        return self._bare_content

    def read(self, offset=0, length=None, strict=False):
        """
        Resolve the logical interval [offset, offset + length).

        :param offset: Logical start offset within the merged attachment
        :param length: Number of logical bytes to read; None reads to end
        :param strict: Raise ContentRangeError when the interval extends past
            available content.  Default False returns the coordinates and
            bytes for the available prefix and marks the result incomplete
            (missing tail, confirm prefix only).
        """
        if isinstance(offset, bool) or not isinstance(offset, int):
            raise TypeError('offset must be an integer, not %r' % type(offset))
        if offset < 0:
            raise ValueError('offset must be >= 0, not %d' % offset)
        if length is not None:
            if isinstance(length, bool) or not isinstance(length, int):
                raise TypeError(
                    'length must be an integer or None, not %r' % type(length)
                )
            if length < 0:
                raise ValueError('length must be >= 0, not %d' % length)

        total = self.logical_length
        requested_end = total if length is None else offset + length
        mapped_start = min(offset, total)
        mapped_end = min(requested_end, total)
        if mapped_end < mapped_start:
            mapped_end = mapped_start

        missing_length = 0 if length is None else max(0, requested_end - total)
        complete = missing_length == 0

        coordinates = []
        used_blocks = []
        for block in self.blocks:
            if block.is_empty or block.length == 0:
                continue
            if (block.logical_end <= mapped_start
                    or block.logical_start >= mapped_end):
                continue
            local_start = max(mapped_start, block.logical_start) - block.logical_start
            local_end = min(mapped_end, block.logical_end) - block.logical_start
            if local_end <= local_start:
                continue
            coordinates.append(Coordinate(
                block.coordinate.offset + local_start,
                local_end - local_start,
            ))
            used_blocks.append(block)

        data = b''.join(coord.slice(self._source) for coord in coordinates)

        resolution = RangeResolution(
            self, offset, length, mapped_start, mapped_end - mapped_start,
            data, coordinates, used_blocks, complete, missing_length,
        )

        if strict and not complete:
            raise ContentRangeError(
                'Logical range [%d, %d) extends %d byte(s) beyond the '
                'available %d byte(s); the confirmed prefix is [%d, %d)'
                % (offset, requested_end, missing_length, total,
                   mapped_start, mapped_end)
            )
        return resolution

    def resolve(self, offset=0, length=None):
        """Backend shorthand: ordered source Coordinate list for a range."""
        return self.read(offset, length).coordinates

    def coordinates_for_range(self, offset, length=None):
        """Alias for resolve."""
        return self.resolve(offset, length)

    def verify(self):
        """Verify that all blocks together reproduce the bare content."""
        return self.read(0, self.logical_length).verify(self._source)

    def to_dict(self):
        return {
            'kind': self.kind,
            'content_type': self.content_type,
            'attachment_path': list(self.attachment_path),
            'encoding': self.encoding,
            'chunked': self.chunked,
            'source_truncated': self.source_truncated,
            'logical_length': self.logical_length,
            'segment_count': self.segment_count,
            'blocks': [block.to_dict() for block in self.blocks],
        }

    def __repr__(self):
        return (
            'ContentMap(kind=%r, encoding=%r, logical_length=%d, segments=%d)'
            % (self.kind, self.encoding, self.logical_length, len(self.blocks))
        )


_Tlv = namedtuple(
    '_Tlv',
    ['start', 'header_end', 'content_start', 'content_end', 'end',
     'class_', 'constructed', 'tag', 'indefinite', 'truncated',
     'declared_end'],
)


def _read_tlv(data, offset, tolerant=False):
    """Read one TLV header at offset and return an absolute-span _Tlv."""
    data_len = len(data)
    start = offset

    if offset >= data_len:
        if tolerant:
            return _Tlv(start, offset, offset, data_len, data_len,
                        0, 0, 0, False, True, -1)
        raise ContentMapError('Insufficient data for ASN.1 tag at offset %d' % offset)

    first_octet = data[offset]
    offset += 1
    class_ = first_octet >> 6
    constructed = (first_octet >> 5) & 1
    tag = first_octet & 0x1F

    if tag == 0x1F:
        tag = 0
        while True:
            if offset >= data_len:
                if tolerant:
                    return _Tlv(start, offset, offset, data_len, data_len,
                                class_, constructed, tag, False, True, -1)
                raise ContentMapError(
                    'Truncated high-tag-number at offset %d' % start
                )
            tag_octet = data[offset]
            offset += 1
            if tag_octet == 0x80 and tag == 0:
                raise ContentMapError('Non-minimal tag encoding at offset %d' % start)
            tag = (tag << 7) | (tag_octet & 0x7F)
            if not (tag_octet & 0x80):
                break
        if tag < 31:
            raise ContentMapError('Non-minimal tag encoding at offset %d' % start)

    if offset >= data_len:
        if tolerant:
            return _Tlv(start, offset, offset, data_len, data_len,
                        class_, constructed, tag, False, True, -1)
        raise ContentMapError('Missing length octet at offset %d' % start)

    length_octet = data[offset]
    offset += 1

    if length_octet & 0x80 == 0:
        length = length_octet & 0x7F
        content_start = offset
        declared_end = content_start + length
        if declared_end > data_len:
            if tolerant:
                return _Tlv(start, content_start, content_start, data_len,
                            data_len, class_, constructed, tag, False, True,
                            declared_end)
            raise ContentMapError(
                'Truncated TLV at offset %d: declared content ends at %d but '
                'source is %d bytes' % (start, declared_end, data_len)
            )
        return _Tlv(start, content_start, content_start, declared_end,
                    declared_end, class_, constructed, tag, False, False,
                    declared_end)

    length_octet_count = length_octet & 0x7F
    if length_octet_count == 0:
        if not constructed:
            raise ContentMapError(
                'Indefinite-length element must be constructed at offset %d'
                % start
            )
        content_start = offset
        end, complete = _scan_indefinite_end(data, offset, tolerant)
        if complete:
            content_end = end - 2
            truncated = False
        else:
            content_end = data_len
            truncated = True
        return _Tlv(start, content_start, content_start, content_end, end,
                    class_, constructed, tag, True, truncated, -1)

    if offset + length_octet_count > data_len:
        if tolerant:
            return _Tlv(start, offset, offset, data_len, data_len,
                        class_, constructed, tag, False, True, -1)
        raise ContentMapError('Truncated long-form length at offset %d' % start)

    length_bytes = data[offset:offset + length_octet_count]
    offset += length_octet_count
    length = int_from_bytes(length_bytes, signed=False)
    content_start = offset
    declared_end = content_start + length
    if declared_end > data_len:
        if tolerant:
            return _Tlv(start, content_start, content_start, data_len,
                        data_len, class_, constructed, tag, False, True,
                        declared_end)
        raise ContentMapError(
            'Truncated TLV at offset %d: declared content ends at %d but '
            'source is %d bytes' % (start, declared_end, data_len)
        )
    return _Tlv(start, content_start, content_start, declared_end, declared_end,
                class_, constructed, tag, False, False, declared_end)


def _scan_indefinite_end(data, pos, tolerant):
    """Scan sibling TLVs until the 00 00 end-of-contents marker."""
    data_len = len(data)
    pointer = pos
    while True:
        if pointer + 2 > data_len:
            if tolerant:
                return data_len, False
            raise ContentMapError(
                'Missing end-of-contents marker at offset %d' % pos
            )
        if data[pointer] == 0 and data[pointer + 1] == 0:
            return pointer + 2, True
        child = _read_tlv(data, pointer, tolerant)
        if child.truncated:
            return data_len, False
        if child.end <= pointer:
            raise ContentMapError('Zero-progress TLV at offset %d' % pointer)
        pointer = child.end


def _iter_children(data, tlv, tolerant):
    """Yield the child TLVs of a constructed node content region."""
    pointer = tlv.content_start
    stop = tlv.content_end
    while pointer < stop:
        child = _read_tlv(data, pointer, tolerant)
        yield child
        if child.truncated:
            return
        if child.end <= pointer:
            raise ContentMapError('Zero-progress TLV at offset %d' % pointer)
        pointer = child.end


def _children(data, tlv, tolerant=False):
    return list(_iter_children(data, tlv, tolerant))


def _oid_native(data, tlv):
    try:
        return ObjectIdentifier.load(data[tlv.start:tlv.end]).native
    except Exception:
        return None


def _describe_tlv(tlv):
    if tlv.class_ == 0:
        class_name = 'UNIVERSAL'
        if tlv.tag == 4:
            tag_name = 'OCTET STRING'
        elif tlv.tag == 16:
            tag_name = 'SEQUENCE'
        elif tlv.tag == 17:
            tag_name = 'SET'
        elif tlv.tag == 6:
            tag_name = 'OID'
        elif tlv.tag == 2:
            tag_name = 'INTEGER'
        else:
            tag_name = 'TAG %d' % tlv.tag
    elif tlv.class_ == 2:
        class_name = 'CONTEXT'
        tag_name = '[%d]' % tlv.tag
    else:
        class_name = 'CLASS %d' % tlv.class_
        tag_name = 'TAG %d' % tlv.tag
    if tlv.constructed:
        tag_name = tag_name + '(constructed)'
    return '%s %s' % (class_name, tag_name)


def _locate_attachment(data, tolerant=False, content_offset=None):
    """Find the CMS attachment byte-string TLV; returns node/path/kind/oid."""
    if content_offset is not None:
        if not isinstance(content_offset, int) or content_offset < 0:
            raise TypeError('content_offset must be a non-negative integer')
        target = _read_tlv(data, content_offset, tolerant)
        return target, ('custom offset %d' % content_offset,), 'custom', None

    if not isinstance(data, byte_cls):
        raise TypeError('source must be a byte string, not %r' % type(data))
    if not data:
        raise ContentMapError('Cannot map an empty CMS source')

    root = _read_tlv(data, 0, tolerant)

    # Bare OCTET STRING source: the attachment is the whole buffer.
    if root.class_ == 0 and root.tag == 4:
        return root, ('OCTET STRING',), 'bare-octet-string', None

    if not (root.class_ == 0 and root.tag == 16 and root.constructed):
        candidates = iter_content_candidates(data)
        raise ContentMapError(
            'Source root is not a CMS ContentInfo SEQUENCE (%s at offset 0); '
            'found %d OCTET STRING candidate(s): %s'
            % (
                _describe_tlv(root), len(candidates),
                ', '.join('offset=%d' % c['offset'] for c in candidates[:5]),
            )
        )

    root_children = _children(data, root, tolerant)
    if len(root_children) < 2:
        raise ContentMapError(
            'CMS ContentInfo at offset 0 has no content field - the message '
            'may be detached'
        )

    content_type = _oid_native(data, root_children[0])
    content_wrapper = root_children[1]
    path = ['ContentInfo', 'content [0] EXPLICIT']

    if not (content_wrapper.class_ == 2 and content_wrapper.tag == 0
            and content_wrapper.constructed):
        raise ContentMapError(
            'Unexpected ContentInfo.content encoding: %s at offset %d'
            % (_describe_tlv(content_wrapper), content_wrapper.start)
        )

    wrapper_children = _children(data, content_wrapper, tolerant)
    if not wrapper_children:
        raise ContentMapError(
            'ContentInfo.content wrapper at offset %d is empty'
            % content_wrapper.start
        )
    inner = wrapper_children[0]

    kind = _CMS_KIND_NAMES.get(content_type, 'cms-unknown')

    if content_type == ID_DATA:
        path.append('OCTET STRING (attachment)')
        return inner, tuple(path), kind, content_type

    if content_type in (ID_SIGNED_DATA, ID_DIGESTED_DATA, ID_COMPRESSED_DATA):
        return _locate_encap_econtent(
            data, inner, kind, content_type, path, tolerant,
            encap_index=2, content_field_index=1,
        )

    if content_type == ID_ENVELOPED_DATA:
        return _locate_encrypted_content(
            data, inner, kind, content_type, path, tolerant,
            eci_index=2, content_field_index=2,
        )

    if content_type == ID_ENCRYPTED_DATA:
        return _locate_encrypted_content(
            data, inner, kind, content_type, path, tolerant,
            eci_index=1, content_field_index=2,
        )

    if content_type == ID_SIGNED_AND_ENVELOPED_DATA:
        return _locate_encrypted_content(
            data, inner, kind, content_type, path, tolerant,
            eci_index=3, content_field_index=2,
        )

    # Unknown CMS content type: fall back to the largest OCTET STRING node.
    candidate = _largest_octet_string(data, tolerant)
    if candidate is None:
        raise ContentMapError(
            'Unsupported CMS content type %r and no OCTET STRING found'
            % content_type
        )
    target, candidate_path = candidate
    return (
        target,
        tuple(path + list(candidate_path)),
        kind + '-auto',
        content_type,
    )


def _locate_encap_econtent(data, inner, kind, content_type, path, tolerant,
                           encap_index, content_field_index):
    path.append(_describe_tlv(inner) + ' (' + kind + ')')
    sequence_children = _children(data, inner, tolerant)
    if len(sequence_children) <= encap_index:
        raise ContentMapError(
            '%s at offset %d has no EncapsulatedContentInfo field'
            % (kind, inner.start)
        )
    encap = sequence_children[encap_index]
    path.append(_describe_tlv(encap) + ' (EncapsulatedContentInfo)')

    encap_children = _children(data, encap, tolerant)
    if len(encap_children) <= content_field_index:
        raise ContentMapError(
            'EncapsulatedContentInfo at offset %d has no eContent field - '
            'the signature may be detached' % encap.start
        )
    econtent_wrapper = encap_children[content_field_index]
    if not (econtent_wrapper.class_ == 2 and econtent_wrapper.tag == 0):
        raise ContentMapError(
            'eContent field at offset %d is not context-tagged [0]: %s'
            % (econtent_wrapper.start, _describe_tlv(econtent_wrapper))
        )
    path.append('eContent [0] EXPLICIT')

    wrapper_children = _children(data, econtent_wrapper, tolerant)
    if not wrapper_children:
        raise ContentMapError('eContent wrapper at offset %d is empty'
                             % econtent_wrapper.start)
    target = wrapper_children[0]
    path.append(_describe_tlv(target) + ' (attachment)')
    return target, tuple(path), kind, content_type


def _locate_encrypted_content(data, inner, kind, content_type, path, tolerant,
                              eci_index, content_field_index):
    path.append(_describe_tlv(inner) + ' (' + kind + ')')
    sequence_children = _children(data, inner, tolerant)
    if len(sequence_children) <= eci_index:
        raise ContentMapError(
            '%s at offset %d has no EncryptedContentInfo field'
            % (kind, inner.start)
        )
    encrypted_content_info = sequence_children[eci_index]
    path.append(
        _describe_tlv(encrypted_content_info) + ' (EncryptedContentInfo)'
    )

    eci_children = _children(data, encrypted_content_info, tolerant)
    if len(eci_children) <= content_field_index:
        raise ContentMapError(
            'EncryptedContentInfo at offset %d has no encryptedContent field'
            % encrypted_content_info.start
        )
    target = eci_children[content_field_index]
    path.append(_describe_tlv(target) + ' (encrypted attachment)')
    return target, tuple(path), kind, content_type


def _flatten_blocks(data, target, attachment_path, tolerant):
    """Flatten the target byte-string node into leaf source blocks."""
    blocks = []
    cursor = [0]

    # A byte-string carrier is either a universal OCTET STRING (tag 4) or a
    # context-tagged [0] byte string (e.g. implicit encryptedContent).  Any
    # other target is a nested structured value carried verbatim inside an
    # explicit wrapper (for example a nested CMS DigestedData); its complete
    # encoded TLV is the logical attachment byte stream and must not be split
    # into the fields of the inner structure.
    if target.tag != 4 and target.class_ != 2:
        span_length = target.end - target.start
        blocks.append(SourceBlock(
            index=0,
            logical_start=0,
            logical_end=span_length,
            coordinate=Coordinate(target.start, span_length),
            element=Coordinate(target.start, span_length),
            tag=target.tag,
            constructed=target.constructed,
            indefinite=target.indefinite,
            is_empty=(span_length == 0),
            partial=target.truncated,
            path=tuple(attachment_path) + (
                '<nested structured value: whole TLV as content>',
            ),
        ))
        return blocks, span_length

    def add_block(tlv, block_path):
        length = tlv.content_end - tlv.content_start
        coordinate = Coordinate(tlv.content_start, length)
        element = Coordinate(tlv.start, tlv.end - tlv.start)
        block = SourceBlock(
            index=len(blocks),
            logical_start=cursor[0],
            logical_end=cursor[0] + length,
            coordinate=coordinate,
            element=element,
            tag=tlv.tag,
            constructed=tlv.constructed,
            indefinite=tlv.indefinite,
            is_empty=(length == 0),
            partial=tlv.truncated,
            path=block_path,
        )
        blocks.append(block)
        cursor[0] += length

    def walk(tlv, node_path):
        if tlv.constructed:
            children = _children(data, tlv, tolerant)
            if not children:
                add_block(tlv, node_path + ('<empty constructed>',))
                return
            for position, child in enumerate(children):
                walk(
                    child,
                    node_path + ('segment[%d] %s'
                                 % (position, _describe_tlv(child)),),
                )
        else:
            add_block(tlv, node_path)

    walk(target, tuple(attachment_path))
    return blocks, cursor[0]


def _walk_all_tlvs(data, tolerant=False):
    """Yield every TLV node reachable from the root, with a path tuple."""
    root = _read_tlv(data, 0, tolerant)
    stack = [(root, ('root',))]
    while stack:
        tlv, path = stack.pop()
        yield tlv, path
        if tlv.constructed:
            children = _children(data, tlv, tolerant)
            for child in reversed(children):
                stack.append((child, path + (_describe_tlv(child),)))


def iter_content_candidates(source):
    """
    List OCTET STRING TLV candidates in source as dicts with offset, length
    (payload), element_offset, element_length, constructed and path.  Useful
    when the CMS wrapper is unknown or the caller selects the attachment.
    """
    if isinstance(source, byte_cls) and source.lstrip().startswith(b'-----BEGIN'):
        source = unarmor(source)[2]
    candidates = []
    try:
        for tlv, path in _walk_all_tlvs(source, tolerant=True):
            if tlv.class_ == 0 and tlv.tag == 4:
                candidates.append({
                    'offset': tlv.content_start,
                    'length': tlv.content_end - tlv.content_start,
                    'element_offset': tlv.start,
                    'element_length': tlv.end - tlv.start,
                    'constructed': bool(tlv.constructed),
                    'path': list(path),
                })
    except ContentMapError:
        pass
    return candidates


def _largest_octet_string(data, tolerant):
    best = None
    best_length = -1
    for tlv, path in _walk_all_tlvs(data, tolerant):
        if tlv.class_ == 0 and tlv.tag == 4 and not tlv.constructed:
            payload_len = tlv.content_end - tlv.content_start
            if payload_len > best_length:
                best_length = payload_len
                best = (tlv, path)
    return best


def _coerce_source(source):
    if not isinstance(source, byte_cls):
        raise TypeError('source must be a byte string, not %r' % type(source))
    if source.lstrip().startswith(b'-----BEGIN'):
        try:
            source = unarmor(source)[2]
        except Exception as exc:
            raise ContentMapError('Could not decode PEM source: %s' % exc)
    return source


def build_content_map(source, allow_truncated=False, content_offset=None):
    """
    Build a ContentMap for the CMS attachment in source.

    :param source: Byte string of the DER/BER CMS package; PEM is accepted
        and decoded, and coordinates then refer to the decoded DER bytes
    :param allow_truncated: Index a truncated source best-effort and return
        complete prefix blocks (last block may be partial).  Default False
        raises ContentMapError on truncation
    :param content_offset: Optional absolute offset of the attachment TLV in
        source, bypassing CMS structure navigation for unusual wrappers
    :return: A ContentMap
    """
    data = _coerce_source(source)
    target, path, kind, content_type = _locate_attachment(
        data, tolerant=allow_truncated, content_offset=content_offset,
    )
    blocks, logical_length = _flatten_blocks(data, target, path, allow_truncated)

    if target.constructed:
        encoding = (
            'constructed-indefinite' if target.indefinite else 'constructed'
        )
    else:
        encoding = 'primitive'
    source_truncated = bool(
        allow_truncated
        and (target.truncated or any(block.partial for block in blocks))
    )
    if not allow_truncated and (
        target.truncated or any(block.partial for block in blocks)
    ):
        raise ContentMapError('Source appears to be truncated')

    return ContentMap(
        data, kind, content_type, path, blocks, logical_length, encoding,
        source_truncated, target,
    )


def resolve_content_range(source, offset, length=None, allow_truncated=False,
                          content_offset=None, strict=False):
    """
    One-shot backend interface: resolve a logical attachment interval to
    source coordinates.

    :param source: The raw CMS package bytes
    :param offset: Logical start offset within the attachment (investigator)
    :param length: Logical length requested; None reads to end
    :param allow_truncated: Index a truncated package best-effort, prefix only
    :param content_offset: Optional explicit attachment TLV offset
    :param strict: Raise ContentRangeError when the tail is unavailable
    :return: A RangeResolution; call verify(source) to check the coordinates
    """
    content_map = build_content_map(
        source,
        allow_truncated=allow_truncated,
        content_offset=content_offset,
    )
    return content_map.read(offset, length, strict=strict)


def extract_bare_content(source, allow_truncated=False, content_offset=None):
    """
    Bare content mode: return the merged logical attachment bytes without
    coordinate mapping.  Handles primitive, chunked, empty-segment and nested
    encodings.
    """
    content_map = build_content_map(
        source,
        allow_truncated=allow_truncated,
        content_offset=content_offset,
    )
    return content_map.bare_content()


def _format_text_map(content_map):
    lines = [
        'CMS attachment content map',
        '  kind:            %s' % content_map.kind,
        '  content type:    %s' % content_map.content_type,
        '  encoding:        %s%s' % (
            content_map.encoding,
            ' (source truncated)' if content_map.source_truncated else '',
        ),
        '  logical length:  %d' % content_map.logical_length,
        '  segments:        %d' % content_map.segment_count,
        '  attachment path: %s' % ' -> '.join(content_map.attachment_path),
        '  blocks:',
    ]
    for block in content_map.blocks:
        flags = []
        if block.is_empty:
            flags.append('empty')
        if block.partial:
            flags.append('partial')
        flag_text = ' [%s]' % ','.join(flags) if flags else ''
        lines.append(
            '    #%-2d logical=[%d, %d) source=(offset=%d, length=%d) '
            'tlv=(%d, %d)%s'
            % (
                block.index, block.logical_start, block.logical_end,
                block.coordinate.offset, block.coordinate.length,
                block.element.offset, block.element.length, flag_text,
            )
        )
    return '\n'.join(lines)


def _format_text_resolution(resolution, source):
    lines = [
        'Range resolution: logical offset=%s length=%s'
        % (resolution.requested_offset, resolution.requested_length),
        '  mapped logical interval: [%d, %d) (%d bytes)'
        % (
            resolution.logical_offset,
            resolution.logical_offset + resolution.logical_length,
            resolution.logical_length,
        ),
        '  complete: %s%s' % (
            resolution.complete,
            '' if resolution.complete else ' (missing %d tail byte(s); '
            'prefix only)' % resolution.missing_length,
        ),
        '  source coordinates (%d):' % len(resolution.coordinates),
    ]
    for index, coord in enumerate(resolution.coordinates):
        lines.append(
            '    coordinate %d: offset=%d length=%d end=%d'
            % (index + 1, coord.offset, coord.length, coord.end)
        )
    lines.append(
        '  verification: %s'
        % ('OK' if resolution.verify(source) else 'FAILED')
    )
    return '\n'.join(lines)


def main(argv=None):
    """Command line entry point: python -m asn1crypto.contentmap."""
    parser = argparse.ArgumentParser(
        prog='python -m asn1crypto.contentmap',
        description='Map CMS attachment logical ranges to source coordinates.',
    )
    parser.add_argument('source', help='Path to the CMS DER/BER (or PEM) file')
    parser.add_argument('--offset', type=int, default=None,
                        help='Logical start offset within the attachment')
    parser.add_argument('--length', type=int, default=None,
                        help='Logical length to read (default: to end)')
    parser.add_argument('--content-offset', type=int, default=None,
                        help='Attachment TLV offset; bypasses CMS navigation')
    parser.add_argument('--allow-truncated', action='store_true',
                        help='Index a truncated package best-effort')
    parser.add_argument('--strict', action='store_true',
                        help='Fail when the range extends past available content')
    parser.add_argument('--json', action='store_true',
                        help='Emit JSON instead of text')
    parser.add_argument('--extract', metavar='PATH', default=None,
                        help='Write the bare merged attachment to PATH')
    args = parser.parse_args(argv)

    try:
        with open(args.source, 'rb') as handle:
            source = handle.read()
        content_map = build_content_map(
            source,
            allow_truncated=args.allow_truncated,
            content_offset=args.content_offset,
        )
    except (ContentMapError, IOError, OSError) as exc:
        print('contentmap: error: %s' % exc, file=sys.stderr)
        return 2

    if args.extract:
        with open(args.extract, 'wb') as handle:
            handle.write(content_map.bare_content())

    resolution = None
    if args.offset is not None:
        try:
            resolution = content_map.read(
                args.offset, args.length, strict=args.strict,
            )
        except ContentRangeError as exc:
            print('contentmap: error: %s' % exc, file=sys.stderr)
            return 2

    if args.json:
        payload = content_map.to_dict()
        if resolution is not None:
            payload['range'] = resolution.to_dict()
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(_format_text_map(content_map))
        if resolution is not None:
            print(_format_text_resolution(resolution, content_map.source))
    return 0


if __name__ == '__main__':
    sys.exit(main())
