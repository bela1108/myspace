# -*- coding: utf-8 -*-
"""Evidence-oriented view of packets parsed from captured bytes.

An ordinary ``repr`` of a packet deliberately hides the difference between
"the protocol declares no payload" and "the capture stops before the payload
starts".  Both cases leave ``packet.data == b''``.  This module keeps those
two facts separate:

* every parsed header field is tied back to the bytes it came from;
* the amount of content actually present in the record is measured, not
  inferred from a protocol length field; and
* conclusions that can only be made from a header declaration are marked as
  such (``declared_only``).

The public entry points are :func:`explain` (also available as
``Packet.testimony()``), :class:`Testimony`, and :func:`review_table`.
"""
from __future__ import absolute_import

import struct
import sys
import types

from . import dpkt
from . import ethernet
from . import ip
from . import ip6
from . import udp


class PayloadStatus(str):
    """A string-compatible payload status with display and evidence hints."""

    def __new__(cls, value, text, text_zh, declared_only=False):
        obj = str.__new__(cls, value)
        obj.value = value
        obj.name = value
        obj.code = value
        obj.text = text
        obj.text_zh = text_zh
        obj.label = text
        obj.declared_only = declared_only
        return obj

    def __repr__(self):
        return 'PayloadStatus(%r)' % self.value


PAYLOAD_ABSENT = PayloadStatus(
    'no_payload',
    'no payload (header declaration and captured record agree)',
    '确实没有载荷（头部声明与记录一致）',
    declared_only=False,
)
PAYLOAD_NOT_CAPTURED = PayloadStatus(
    'payload_not_captured',
    'original record carried payload not captured (header declaration only)',
    '原记录还带有未采得载荷（仅依据头部声明）',
    declared_only=True,
)
PAYLOAD_PARTIAL = PayloadStatus(
    'partial_payload',
    'only part of the declared payload was captured (remainder is declared only)',
    '只采得部分载荷（其余仅依据头部声明）',
    declared_only=True,
)
PAYLOAD_PRESENT = PayloadStatus(
    'payload_present',
    'payload bytes are present in the captured record',
    '记录中采得载荷',
    declared_only=False,
)
PAYLOAD_UNKNOWN = PayloadStatus(
    'unknown',
    'payload length is not declared and no payload bytes were captured',
    '载荷长度未声明且未采得载荷',
    declared_only=False,
)

# Descriptive aliases used by callers that prefer different terminology.
NO_PAYLOAD = PAYLOAD_ABSENT
PAYLOAD_ABSENT_CONFIRMED = PAYLOAD_ABSENT
PAYLOAD_MISSING = PAYLOAD_NOT_CAPTURED
TRUNCATED_PAYLOAD = PAYLOAD_NOT_CAPTURED
PAYLOAD_INCOMPLETE = PAYLOAD_PARTIAL
COMPLETE_PAYLOAD = PAYLOAD_PRESENT
PAYLOAD_EMPTY = PAYLOAD_ABSENT
PAYLOAD_TRUNCATED = PAYLOAD_NOT_CAPTURED
EMPTY_PAYLOAD = PAYLOAD_ABSENT
UNCAPTURED_PAYLOAD = PAYLOAD_NOT_CAPTURED
MISSING_PAYLOAD = PAYLOAD_NOT_CAPTURED


class Claim(object):
    """A conclusion and the evidence on which it rests."""

    def __init__(self, subject, statement, basis, declared_only=False, sources=None):
        self.subject = subject
        self.statement = statement
        self.basis = basis
        self.declared_only = declared_only
        self.sources = list(sources or [])

    def as_dict(self):
        return {
            'subject': self.subject,
            'statement': self.statement,
            'basis': self.basis,
            'declared_only': self.declared_only,
            'sources': list(self.sources),
        }

    to_dict = as_dict

    def __str__(self):
        return '[%s] %s' % (self.basis, self.statement)

    def __repr__(self):
        return 'Claim(%r, %r, %r, declared_only=%r)' % (
            self.subject, self.statement, self.basis, self.declared_only)


class FieldWitness(object):
    """Where one header field value came from in the captured record."""

    def __init__(self, layer, name, value, offset=None, size=None,
                 kind='header-field', declaration=False, note=''):
        self.layer = layer
        self.name = name
        self.value = value
        self.offset = offset
        self.size = size
        self.kind = kind
        self.declaration = declaration
        self.note = note

    @property
    def end(self):
        if self.offset is None or self.size is None:
            return None
        return self.offset + self.size

    @property
    def source(self):
        if self.offset is None or self.size is None:
            return 'parsed protocol field (no byte range available)'
        return 'captured header bytes record[%d:%d]' % (self.offset, self.end)

    @property
    def provenance(self):
        return self.source

    def as_dict(self):
        return {
            'layer': self.layer,
            'name': self.name,
            'value': self.value,
            'offset': self.offset,
            'size': self.size,
            'end': self.end,
            'kind': self.kind,
            'declaration': self.declaration,
            'source': self.source,
            'note': self.note,
        }

    to_dict = as_dict

    def __repr__(self):
        return 'FieldWitness(%r.%s, offset=%r, size=%r)' % (
            self.layer, self.name, self.offset, self.size)


class FieldCollection(list):
    """A field list that can also be indexed by field name."""

    def __getitem__(self, key):
        if isinstance(key, str):
            for field in self:
                if field.name == key:
                    return field
            raise KeyError(key)
        return list.__getitem__(self, key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def keys(self):
        return [field.name for field in self]

    def values(self):
        return list(self)

    def items(self):
        return [(field.name, field) for field in self]


class LayerWitness(object):
    """Measured and declared facts about one protocol layer."""

    def __init__(self, name, index, offset, header_len, header_captured,
                 captured_total, declared_total, captured_payload,
                 declared_payload, payload_status, declaration_name=None,
                 field_witnesses=None, notes=None):
        self.name = name
        self.index = index
        self.offset = offset
        self.header_len = header_len
        self.header_captured = header_captured
        self.captured_total = captured_total
        self.declared_total = declared_total
        self.captured_payload = captured_payload
        self.declared_payload = declared_payload
        self.payload_status = payload_status
        self.declaration_name = declaration_name
        self.field_witnesses = FieldCollection(field_witnesses or [])
        self.fields = self.field_witnesses
        self.notes = list(notes or [])
        self.claim = None

    @property
    def status(self):
        return self.payload_status

    @property
    def declared_only(self):
        return bool(self.payload_status.declared_only)

    @property
    def payload_absent(self):
        return bool(self.payload_status == PAYLOAD_ABSENT)

    @property
    def payload_not_captured(self):
        return bool(self.payload_status in (PAYLOAD_NOT_CAPTURED, PAYLOAD_PARTIAL))

    @property
    def payload_missing(self):
        return self.payload_not_captured

    @property
    def observed_bytes(self):
        return self.captured_total

    @property
    def recorded_bytes(self):
        return self.captured_total

    @property
    def declared_bytes(self):
        return self.declared_total

    @property
    def captured_payload_bytes(self):
        return self.captured_payload

    @property
    def declared_payload_bytes(self):
        return self.declared_payload

    @property
    def actual_payload_bytes(self):
        return self.captured_payload

    @property
    def payload_bytes_in_record(self):
        return self.captured_payload

    @property
    def actual_total_bytes(self):
        return self.captured_total

    @property
    def bytes_in_record(self):
        return self.captured_total

    @property
    def header_bytes(self):
        return self.header_len

    @property
    def declared_payload_length(self):
        return self.declared_payload

    @property
    def header_source(self):
        if self.header_captured >= self.header_len:
            return 'record[%d:%d]' % (self.offset, self.offset + self.header_len)
        return 'record[%d:%d] (header truncated)' % (
            self.offset, self.offset + self.header_captured)

    @property
    def field_sources(self):
        return dict((field.name, field) for field in self.field_witnesses)

    @property
    def fields_from(self):
        return self.header_source

    @property
    def source(self):
        return self.header_source

    @property
    def captured(self):
        return self.captured_total

    @property
    def declared(self):
        return self.declared_total

    def as_dict(self):
        return {
            'name': self.name,
            'index': self.index,
            'offset': self.offset,
            'header_len': self.header_len,
            'header_captured': self.header_captured,
            'captured_total': self.captured_total,
            'declared_total': self.declared_total,
            'captured_payload': self.captured_payload,
            'declared_payload': self.declared_payload,
            'payload_status': self.payload_status,
            'status': self.payload_status,
            'declared_only': self.declared_only,
            'payload_absent': self.payload_absent,
            'payload_not_captured': self.payload_not_captured,
            'declaration_name': self.declaration_name,
            'header_source': self.header_source,
            'fields': [field.as_dict() for field in self.field_witnesses],
            'notes': list(self.notes),
        }

    to_dict = as_dict

    def __str__(self):
        declared = 'unknown' if self.declared_payload is None else '%d byte(s)' % self.declared_payload
        if self.declaration_name:
            declared += ' by %s' % self.declaration_name
        return ('%s @%d: header %d/%d byte(s); content %d byte(s); '
                'payload captured %d byte(s), declared %s; fields from %s; status=%s (%s)') % (
            self.name, self.offset, self.header_captured, self.header_len,
            self.captured_total, self.captured_payload, declared,
            self.header_source, self.payload_status, self.payload_status.text_zh)

    def __repr__(self):
        return 'LayerWitness(%r, offset=%r, status=%r)' % (
            self.name, self.offset, self.payload_status)


class TableRow(dict):
    """A dict row that also supports attribute access."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


class ReviewTable(list):
    """Rows suitable for reviewing payload conclusions side by side."""

    default_headers = (
        'record', 'layer', 'offset', 'header_bytes', 'captured_bytes',
        'declared_bytes', 'captured_payload', 'declared_payload',
        'payload_status', 'status_text_zh', 'payload_absent', 'payload_not_captured',
        'declared_only', 'source',
    )

    def __init__(self, rows=None, headers=None, title=None):
        list.__init__(self, rows or [])
        self.headers = tuple(headers or self.default_headers)
        self.title = title

    def as_dicts(self):
        return [dict(row) for row in self]

    def __str__(self):
        def value(row, key):
            val = row.get(key, '')
            if isinstance(val, bool):
                return 'yes' if val else 'no'
            if val is None:
                return '-'
            return str(val)

        widths = []
        for header in self.headers:
            width = len(str(header))
            for row in self:
                width = max(width, len(value(row, header)))
            widths.append(width)

        lines = []
        if self.title:
            lines.append(self.title)
        lines.append('  '.join(str(h).ljust(widths[i])
                               for i, h in enumerate(self.headers)))
        lines.append('  '.join('-' * width for width in widths))
        for row in self:
            lines.append('  '.join(value(row, h).ljust(widths[i])
                                   for i, h in enumerate(self.headers)))
        return '\n'.join(lines)

    def __repr__(self):
        return 'ReviewTable(%r)' % list(self)


def _first_attr(obj, names):
    for name in names:
        if hasattr(obj, name):
            value = getattr(obj, name)
            if value is not None:
                return value
    return None


class RecordContext(object):
    """Capture-level metadata: what was stored and what the record claimed."""

    def __init__(self, data=None, captured_len=None, wire_len=None,
                 timestamp=None, linktype=None, source=None,
                 original_len=None, **kwargs):
        if captured_len is None:
            captured_len = kwargs.pop('caplen', None)
        if captured_len is None:
            captured_len = kwargs.pop('incl_len', None)
        if captured_len is None:
            captured_len = kwargs.pop('captured_len_bytes', None)
        if wire_len is None:
            wire_len = original_len
        if wire_len is None:
            wire_len = kwargs.pop('orig_len', None)
        if wire_len is None:
            wire_len = kwargs.pop('pkt_len', None)
        if wire_len is None:
            wire_len = kwargs.pop('len', None)

        if data is None:
            data = kwargs.pop('data', None)
        if captured_len is None and data is not None:
            captured_len = len(data)

        self.data = data
        self.captured_len = int(captured_len or 0)
        self.wire_len = None if wire_len is None else int(wire_len)
        self.timestamp = timestamp
        self.linktype = linktype
        self.source = source or 'capture record'

    @classmethod
    def from_pcap(cls, hdr, data, linktype=None):
        return cls(
            data=data,
            captured_len=_first_attr(hdr, ('caplen', 'incl_len', 'captured_len')),
            wire_len=_first_attr(hdr, ('len', 'orig_len', 'pkt_len', 'wire_len')),
            timestamp=getattr(hdr, 'timestamp', None),
            linktype=linktype,
            source='pcap packet record header',
        )

    @property
    def truncated(self):
        return self.wire_len is not None and self.wire_len > self.captured_len

    @property
    def missing_bytes(self):
        if self.wire_len is None:
            return 0
        return max(0, self.wire_len - self.captured_len)

    # Friendly aliases for common capture terminology.
    caplen = property(lambda self: self.captured_len)
    incl_len = property(lambda self: self.captured_len)
    capture_len = property(lambda self: self.captured_len)
    captured_length = property(lambda self: self.captured_len)
    orig_len = property(lambda self: self.wire_len)
    original_len = property(lambda self: self.wire_len)
    pkt_len = property(lambda self: self.wire_len)
    wirelen = property(lambda self: self.wire_len)
    wire_length = property(lambda self: self.wire_len)

    def as_dict(self):
        return {
            'captured_len': self.captured_len,
            'wire_len': self.wire_len,
            'truncated': self.truncated,
            'missing_bytes': self.missing_bytes,
            'timestamp': self.timestamp,
            'linktype': self.linktype,
            'source': self.source,
        }

    to_dict = as_dict

    def __repr__(self):
        return 'RecordContext(captured_len=%r, wire_len=%r, truncated=%r)' % (
            self.captured_len, self.wire_len, self.truncated)


def _coerce_record(record):
    if record is None:
        return None
    if isinstance(record, RecordContext):
        return record
    if isinstance(record, dict):
        return RecordContext(**record)
    if isinstance(record, (tuple, list)) and len(record) == 2:
        return RecordContext(captured_len=record[0], wire_len=record[1])
    if isinstance(record, (bytes, bytearray)):
        return RecordContext(data=bytes(record), captured_len=len(record),
                             source='raw record bytes')
    return RecordContext(
        data=getattr(record, 'data', None),
        captured_len=_first_attr(record, ('caplen', 'incl_len', 'captured_len')),
        wire_len=_first_attr(record, ('len', 'orig_len', 'pkt_len', 'wire_len')),
        timestamp=getattr(record, 'timestamp', None),
        linktype=getattr(record, 'linktype', None),
        source=getattr(record, 'source', 'capture record'),
    )


def _parse_raw_packet(buf, linktype=None):
    if linktype is None and buf and (buf[0] >> 4) in (4, 6):
        if buf[0] >> 4 == 4:
            return ip.IP(buf)
        return ip6.IP6(buf)
    if linktype in (None, 1):  # DLT_EN10MB is the usual in-memory sample.
        return ethernet.Ethernet(buf)
    if linktype in (12, 101):  # DLT_RAW / LINKTYPE_RAW
        return ip.IP(buf)
    if linktype in (0, 108):  # DLT_NULL / DLT_LOOP
        from . import loopback
        return loopback.Loopback(buf)
    if linktype == 113:
        from . import sll
        return sll.SLL(buf)
    if linktype == 276:
        from . import sll2
        return sll2.SLL2(buf)
    # A raw IPv4/IPv6 buffer is a reasonable fallback when no link layer is
    # present; otherwise treat the bytes as Ethernet.
    if buf and (buf[0] >> 4) in (4, 6):
        if buf[0] >> 4 == 4:
            return ip.IP(buf)
        return ip6.IP6(buf)
    return ethernet.Ethernet(buf)


def _observed_wire_size(packet):
    # Do not call bytes(packet) here: some packet classes (notably IP) update
    # a declared length field while packing, which would destroy the very
    # distinction this view is trying to expose.
    size = len(packet)
    if isinstance(packet, ethernet.Ethernet):
        # Ethernet.__len__() does not include VLAN/MPLS tags because they are
        # consumed before the next layer is attached.
        for tag in getattr(packet, 'vlan_tags', []) or []:
            size += getattr(tag, '__hdr_len__', 0)
        for label in getattr(packet, 'mpls_labels', []) or []:
            size += getattr(label, '__hdr_len__', 0)
    return size


def _header_len(packet):
    header_len = getattr(packet, '__hdr_len__', 0)
    opts = getattr(packet, 'opts', b'')
    try:
        header_len += len(opts)
    except TypeError:
        pass

    if isinstance(packet, ethernet.Ethernet):
        for tag in getattr(packet, 'vlan_tags', []) or []:
            header_len += getattr(tag, '__hdr_len__', 0)
        for label in getattr(packet, 'mpls_labels', []) or []:
            header_len += getattr(label, '__hdr_len__', 0)
    return header_len


def _declared_lengths(packet, header_len):
    """Return (total, payload, field name) declared by this layer."""
    if isinstance(packet, ip.IP):
        if packet.len:
            return packet.len, max(0, packet.len - header_len), 'IP.len'
    elif isinstance(packet, ip6.IP6):
        if packet.plen:
            return header_len + packet.plen, packet.plen, 'IPv6.plen'
    elif isinstance(packet, udp.UDP):
        if packet.ulen:
            return packet.ulen, max(0, packet.ulen - header_len), 'UDP.ulen'
    return None, None, None


def _is_declaration_field(packet, name):
    if isinstance(packet, ip.IP) and name == 'len':
        return True
    if isinstance(packet, ip6.IP6) and name == 'plen':
        return True
    if isinstance(packet, udp.UDP) and name == 'ulen':
        return True
    return False


def _field_witnesses(packet, layer_name, layer_offset):
    fields = []
    offset = 0
    byte_order = getattr(packet, '__byte_order__', '>')
    for name, fmt, _default in getattr(packet, '__hdr__', []):
        try:
            size = struct.calcsize(byte_order + fmt)
        except (struct.error, TypeError):
            size = None
        declaration = _is_declaration_field(packet, name)
        note = ''
        if declaration:
            note = 'declares a protocol length; it is not measured payload data'
        try:
            value = getattr(packet, name)
        except AttributeError:
            value = None
        fields.append(FieldWitness(
            layer_name, name, value,
            offset=None if size is None else layer_offset + offset,
            size=size,
            kind='length-declaration' if declaration else 'header-field',
            declaration=declaration,
            note=note,
        ))
        if size is not None:
            offset += size
    return fields


def _payload_status(declared_payload, captured_payload, record, has_declaration):
    if declared_payload is not None:
        if declared_payload == 0:
            if captured_payload == 0:
                return PAYLOAD_ABSENT
            return PAYLOAD_PRESENT
        if captured_payload == 0:
            return PAYLOAD_NOT_CAPTURED
        if captured_payload < declared_payload:
            return PAYLOAD_PARTIAL
        return PAYLOAD_PRESENT

    if captured_payload > 0:
        return PAYLOAD_PRESENT
    if record.truncated:
        return PAYLOAD_NOT_CAPTURED
    if has_declaration:
        return PAYLOAD_ABSENT
    return PAYLOAD_ABSENT if record.wire_len is not None else PAYLOAD_UNKNOWN


class Testimony(object):
    """A queryable, printable account of a packet and its capture record."""

    def __init__(self, packet, record=None, captured_len=None, wire_len=None,
                 linktype=None, timestamp=None):
        raw = None
        if isinstance(packet, (bytes, bytearray)):
            raw = bytes(packet)
            if linktype is None and record is not None:
                linktype = getattr(record, 'linktype', None)
            packet = _parse_raw_packet(raw, linktype)

        if not isinstance(packet, dpkt.Packet):
            raise TypeError('testimony requires a dpkt.Packet or packet bytes')

        self.packet = packet
        self.raw = raw

        rec = _coerce_record(record)
        if rec is None:
            rec = RecordContext(
                data=raw,
                captured_len=captured_len,
                wire_len=wire_len,
                timestamp=timestamp,
                linktype=linktype,
                source='packet bytes' if raw is not None else 'parsed packet object',
            )
        else:
            if rec.data is None and raw is not None:
                rec.data = raw
            if captured_len is not None:
                rec.captured_len = int(captured_len)
            if wire_len is not None:
                rec.wire_len = int(wire_len)
            if linktype is not None:
                rec.linktype = linktype
            if timestamp is not None:
                rec.timestamp = timestamp

        if rec.captured_len is None or rec.captured_len == 0:
            if rec.data is not None:
                rec.captured_len = len(rec.data)
            else:
                rec.captured_len = _observed_wire_size(packet)

        self.record = rec
        self.layers = []
        self._build_layers()
        self._finish_record_length()
        self.claims = self._build_claims()

    def _build_layers(self):
        packet = self.packet
        offset = 0
        index = 0
        while isinstance(packet, dpkt.Packet):
            header_len = _header_len(packet)
            available = max(0, self.record.captured_len - offset)
            observed_total = _observed_wire_size(packet)
            declared_total, declared_payload, declaration_name = _declared_lengths(
                packet, header_len)

            if declared_total is not None:
                captured_total = min(available, declared_total)
            else:
                captured_total = min(available, max(observed_total, 0))
            header_captured = min(header_len, captured_total)
            captured_payload = max(0, captured_total - header_len)

            status = _payload_status(
                declared_payload, captured_payload, self.record,
                declaration_name is not None)

            notes = []
            if status == PAYLOAD_ABSENT:
                notes.append('declared total length equals the header length')
                notes.append('captured content contains no payload bytes')
            elif status == PAYLOAD_NOT_CAPTURED:
                if declaration_name:
                    notes.append('payload presence is known only from %s' % declaration_name)
                else:
                    notes.append('payload presence is known only from capture metadata')
            elif status == PAYLOAD_PARTIAL:
                notes.append('%d of %d declared payload byte(s) are present' % (
                    captured_payload, declared_payload))

            layer = LayerWitness(
                name=packet.__class__.__name__,
                index=index,
                offset=offset,
                header_len=header_len,
                header_captured=header_captured,
                captured_total=captured_total,
                declared_total=declared_total,
                captured_payload=captured_payload,
                declared_payload=declared_payload,
                payload_status=status,
                declaration_name=declaration_name,
                field_witnesses=_field_witnesses(packet, packet.__class__.__name__, offset),
                notes=notes,
            )
            self.layers.append(layer)
            index += 1

            next_packet = getattr(packet, 'data', None)
            if not isinstance(next_packet, dpkt.Packet):
                break
            offset += header_len
            packet = next_packet

    def _finish_record_length(self):
        if self.record.wire_len is not None:
            self.wire_len_source = self.record.source
            self.wire_len_declared_only = self.record.truncated
            return

        self.wire_len_source = 'captured bytes (no original length declared)'
        self.wire_len_declared_only = False
        for layer in self.layers:
            if layer.declared_total is not None:
                self.record.wire_len = layer.offset + layer.declared_total
                self.wire_len_source = '%s header declaration' % layer.declaration_name
                self.wire_len_declared_only = self.record.wire_len > self.record.captured_len
                return
        self.record.wire_len = self.record.captured_len

    def _build_claims(self):
        claims = []
        for layer in self.layers:
            if layer.payload_status == PAYLOAD_ABSENT:
                declaration = layer.declaration_name or 'the layer length'
                statement = (
                    '%s payload is empty: %s declares %d total byte(s), equal to the '
                    '%d-byte header; the captured record contains 0 payload byte(s).' % (
                        layer.name, declaration, layer.declared_total or layer.header_len,
                        layer.header_len))
                claim = Claim(layer.name, statement,
                              'header declaration and captured record agree', False,
                              [declaration, 'captured record'])
            elif layer.payload_status == PAYLOAD_NOT_CAPTURED:
                if layer.declared_payload is not None:
                    statement = (
                        '%s original payload length is %d byte(s), known only from the '
                        '%s header declaration; 0 payload byte(s) are present in the '
                        'captured record.' % (
                            layer.name, layer.declared_payload,
                            layer.declaration_name))
                    sources = [layer.declaration_name]
                else:
                    statement = (
                        '%s payload is absent from the captured record, but the capture '
                        'record still claims %d byte(s) originally existed.' % (
                            layer.name, self.record.missing_bytes))
                    sources = ['capture record metadata']
                claim = Claim(layer.name, statement, 'header declaration only', True,
                              sources)
            elif layer.payload_status == PAYLOAD_PARTIAL:
                statement = (
                    '%s has %d captured payload byte(s) of %d declared byte(s); the '
                    'missing %d byte(s) are known only from %s.' % (
                        layer.name, layer.captured_payload, layer.declared_payload,
                        layer.declared_payload - layer.captured_payload,
                        layer.declaration_name))
                claim = Claim(layer.name, statement, 'partly declared only', True,
                              [layer.declaration_name, 'captured record'])
            elif layer.payload_status == PAYLOAD_PRESENT:
                if layer.declared_payload is not None:
                    statement = '%s has %d captured payload byte(s), satisfying its %d-byte declaration.' % (
                        layer.name, layer.captured_payload, layer.declared_payload)
                else:
                    statement = '%s has %d payload byte(s) present in the captured record.' % (
                        layer.name, layer.captured_payload)
                claim = Claim(layer.name, statement, 'captured record bytes', False,
                              ['captured record'])
            else:
                statement = '%s payload length cannot be established from the captured record.' % layer.name
                claim = Claim(layer.name, statement, 'insufficient evidence', False, [])
            layer.claim = claim
            claims.append(claim)

        if self.record.truncated:
            statement = (
                'original record length is %d byte(s) while only %d byte(s) were '
                'captured; the missing %d byte(s) are known only from the record/header '
                'declaration (%s).' % (
                    self.record.wire_len, self.record.captured_len,
                    self.record.missing_bytes, self.wire_len_source))
            claims.append(Claim(
                'record', statement,
                'header declaration only' if self.wire_len_declared_only else 'capture metadata only',
                True, [self.wire_len_source]))
        return claims

    @property
    def captured_bytes(self):
        return self.record.captured_len

    @property
    def wire_bytes(self):
        return self.record.wire_len

    @property
    def original_bytes(self):
        return self.record.wire_len

    @property
    def truncated(self):
        return self.record.truncated

    @property
    def payload_absent(self):
        return any(layer.payload_absent for layer in self.layers)

    @property
    def payload_not_captured(self):
        return any(layer.payload_not_captured for layer in self.layers)

    @property
    def payload_partial(self):
        return any(layer.payload_status == PAYLOAD_PARTIAL for layer in self.layers)

    @property
    def has_complete_payload(self):
        return not self.payload_not_captured and not self.record.truncated

    @property
    def declared_only_claims(self):
        return [claim for claim in self.claims if claim.declared_only]

    @property
    def declared_only_conclusions(self):
        return [claim.statement for claim in self.declared_only_claims]

    @property
    def primary_status(self):
        """The status of the outermost layer that has a length declaration."""
        for layer in self.layers:
            if layer.declaration_name:
                return layer.payload_status
        if self.layers:
            return self.layers[-1].payload_status
        return PAYLOAD_UNKNOWN

    @property
    def deepest_status(self):
        if self.layers:
            return self.layers[-1].payload_status
        return PAYLOAD_UNKNOWN

    @property
    def status(self):
        return self.primary_status

    @property
    def payload_status(self):
        return self.primary_status

    @property
    def verdict(self):
        return self.primary_status

    @property
    def testimonies(self):
        return self.layers

    @property
    def evidence(self):
        return self.layers

    @property
    def layers_by_name(self):
        return dict((layer.name.lower(), layer) for layer in self.layers)

    @property
    def observed_bytes(self):
        return self.captured_bytes

    @property
    def recorded_bytes(self):
        return self.captured_bytes

    @property
    def declared_bytes(self):
        return self.wire_bytes

    @property
    def actual_bytes(self):
        return self.captured_bytes

    def layer(self, name):
        name = name.lower()
        for layer in self.layers:
            if layer.name.lower() == name:
                return layer
        raise KeyError(name)

    def __getitem__(self, key):
        if isinstance(key, str):
            return self.layer(key)
        return self.layers[key]

    @property
    def summary(self):
        return {
            'captured_bytes': self.captured_bytes,
            'wire_bytes': self.wire_bytes,
            'missing_bytes': self.record.missing_bytes,
            'truncated': self.truncated,
            'payload_absent': self.payload_absent,
            'payload_not_captured': self.payload_not_captured,
            'declared_only_conclusions': self.declared_only_conclusions,
        }

    def review_table(self):
        rows = []
        for layer in self.layers:
            row = TableRow({
                'record': 0,
                'layer': layer.name,
                'offset': layer.offset,
                'header_bytes': layer.header_len,
                'header_captured': layer.header_captured,
                'captured_bytes': layer.captured_total,
                'captured_total': layer.captured_total,
                'declared_bytes': layer.declared_total,
                'declared_total': layer.declared_total,
                'captured_payload': layer.captured_payload,
                'captured_payload_bytes': layer.captured_payload,
                'declared_payload': layer.declared_payload,
                'declared_payload_bytes': layer.declared_payload,
                'payload_status': layer.payload_status,
                'status': layer.payload_status,
                'status_text': layer.payload_status.text,
                'status_text_zh': layer.payload_status.text_zh,
                'payload_absent': layer.payload_absent,
                'no_payload': layer.payload_absent,
                'payload_not_captured': layer.payload_not_captured,
                'payload_missing': layer.payload_not_captured,
                'declared_only': layer.declared_only,
                'only_header': layer.declared_only,
                'source': layer.header_source,
                'field_source': layer.header_source,
                'claim': '' if layer.claim is None else layer.claim.statement,
            })
            rows.append(row)
        return ReviewTable(rows, title='Payload review table (record 0: %d captured / %s original)' % (
            self.captured_bytes,
            'unknown' if self.wire_bytes is None else '%d' % self.wire_bytes))

    def to_dict(self):
        return {
            'record': self.record.as_dict(),
            'captured_bytes': self.captured_bytes,
            'wire_bytes': self.wire_bytes,
            'wire_len_source': self.wire_len_source,
            'truncated': self.truncated,
            'payload_absent': self.payload_absent,
            'payload_not_captured': self.payload_not_captured,
            'primary_status': self.primary_status,
            'layers': [layer.as_dict() for layer in self.layers],
            'claims': [claim.as_dict() for claim in self.claims],
            'declared_only_conclusions': self.declared_only_conclusions,
        }

    # A few natural spellings used by callers.
    table = review_table
    review = review_table
    as_table = review_table
    review_rows = review_table

    def to_text(self):
        lines = []
        lines.append('testimony: %s stack' % '/'.join(layer.name for layer in self.layers))
        if self.wire_bytes is None:
            record_line = 'record: captured %d byte(s); original length unknown' % self.captured_bytes
        else:
            record_line = 'record: captured %d byte(s); original %d byte(s) (%s); missing %d byte(s)' % (
                self.captured_bytes, self.wire_bytes, self.wire_len_source,
                self.record.missing_bytes)
        lines.append('  ' + record_line)
        for layer in self.layers:
            lines.append('  ' + str(layer))
            fields = []
            for field in layer.field_witnesses:
                marker = ' [declaration]' if field.declaration else ''
                fields.append('%s@%s%s' % (field.name, field.source, marker))
            if fields:
                lines.append('    fields: ' + '; '.join(fields))
            if layer.notes:
                lines.append('    notes: ' + '; '.join(layer.notes))
        lines.append('  conclusions:')
        for claim in self.claims:
            lines.append('    - ' + str(claim))
        if not self.claims:
            lines.append('    - no claims')
        lines.append('  ' + str(self.review_table()).replace('\n', '\n  '))
        return '\n'.join(lines)

    def __str__(self):
        return self.to_text()

    def __repr__(self):
        return 'Testimony(captured=%r, wire=%r, status=%r)' % (
            self.captured_bytes, self.wire_bytes, self.primary_status)


def explain(packet, record=None, **kwargs):
    """Return a :class:`Testimony` for a parsed packet or packet bytes."""
    return Testimony(packet, record=record, **kwargs)


def testimony(packet, record=None, **kwargs):
    return explain(packet, record=record, **kwargs)


def testimony_view(packet, record=None, **kwargs):
    return explain(packet, record=record, **kwargs)


# These are public API functions, not pytest tests, even though their names
# start with "test".
testimony.__test__ = False
testimony_view.__test__ = False


def _flatten_testimonies(items):
    flattened = []
    for item in items:
        if isinstance(item, Testimony):
            flattened.append(item)
        elif isinstance(item, (list, tuple)):
            flattened.extend(_flatten_testimonies(item))
        elif isinstance(item, dpkt.Packet) or isinstance(item, (bytes, bytearray)):
            flattened.append(explain(item))
        else:
            raise TypeError('review_table expects Testimony objects')
    return flattened


def review_table(*views, **kwargs):
    """Build one table, keeping absent and not-captured payloads distinct."""
    records = _flatten_testimonies(views)
    if len(records) == 1:
        return records[0].review_table()

    rows = []
    for index, view in enumerate(records):
        for row in view.review_table():
            row = TableRow(row)
            row['record'] = index
            rows.append(row)
    headers = ('record',) + ReviewTable.default_headers[1:]
    return ReviewTable(rows, headers=headers, title='Payload review table')


def read_testimonies(fileobj):
    """Yield testimony views for every record in a pcap or pcapng file."""
    from .pcap import UniversalReader
    return UniversalReader(fileobj).iter_testimonies()


def read_testimony(fileobj):
    """Return the testimony view for the next record in a pcap/pcapng file."""
    return next(read_testimonies(fileobj))


# Compatibility names for callers that use evidence/account terminology.
TestimonyView = Testimony
PacketTestimony = Testimony
LayerTestimony = LayerWitness
FieldTestimony = FieldWitness
LayerEvidence = LayerWitness
FieldEvidence = FieldWitness
RecordInfo = RecordContext
CaptureRecord = RecordContext
RecordEvidence = RecordContext
TestimonyTable = ReviewTable
PayloadVerdict = PayloadStatus

# pytest otherwise tries to collect these Test*-named helpers as test cases.
Testimony.__test__ = False
ReviewTable.__test__ = False


class _CallableModule(types.ModuleType):
    """Allow ``dpkt.testimony(packet)`` as well as ``dpkt.testimony.explain``."""

    def __call__(self, *args, **kwargs):
        return self.testimony(*args, **kwargs)


try:
    sys.modules[__name__].__class__ = _CallableModule
except (AttributeError, TypeError):  # pragma: no cover - old Python versions
    pass


################################################################################
#                                    TESTS                                     #
################################################################################

def _eth_ipv4(total_len, payload=b''):
    eth_hdr = struct.pack(
        '!6s6sH',
        b'\x00\x11\x22\x33\x44\x55',
        b'\x66\x77\x88\x99\xaa\xbb',
        ethernet.ETH_TYPE_IP,
    )
    ip_hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45, 0, total_len, 0x1234, 0, 64, 0, 0,
        b'\x0a\x00\x00\x01',
        b'\x0a\x00\x00\x02',
    )
    return eth_hdr + ip_hdr + payload


def test_testimony_no_payload_is_confirmed():
    frame = _eth_ipv4(20)
    packet = ethernet.Ethernet(frame)
    view = explain(packet)
    ip_layer = view.layer('IP')

    assert view.captured_bytes == len(frame) == 34
    assert view.wire_bytes == 34
    assert view.payload_absent is True
    assert view.payload_not_captured is False
    assert view.record.truncated is False
    assert ip_layer.payload_status == PAYLOAD_ABSENT
    assert ip_layer.declared_payload == 0
    assert ip_layer.captured_payload == 0
    assert ip_layer.declared_only is False
    assert ip_layer.field_sources['len'].offset == 16
    assert 'captured header bytes' in ip_layer.field_sources['len'].source
    assert '确实没有载荷' in str(view)


def test_testimony_truncated_payload_is_declared_only():
    frame = _eth_ipv4(60)
    packet = ethernet.Ethernet(frame)
    view = explain(packet)
    ip_layer = view.layer('IP')

    assert view.captured_bytes == len(frame) == 34
    assert view.wire_bytes == 74
    assert view.record.truncated is True
    assert view.payload_absent is False
    assert view.payload_not_captured is True
    assert ip_layer.payload_status == PAYLOAD_NOT_CAPTURED
    assert ip_layer.declared_payload == 40
    assert ip_layer.captured_payload == 0
    assert ip_layer.declared_only is True
    assert view.declared_only_conclusions
    assert '原记录还带有未采得载荷' in str(view)


def test_testimony_review_table_keeps_cases_in_separate_columns():
    empty = explain(_eth_ipv4(20))
    truncated = explain(_eth_ipv4(60))

    empty_ip = [row for row in empty.review_table() if row['layer'] == 'IP'][0]
    truncated_ip = [row for row in truncated.review_table() if row['layer'] == 'IP'][0]

    assert empty_ip['payload_status'] != truncated_ip['payload_status']
    assert empty_ip['payload_absent'] is True
    assert empty_ip['payload_not_captured'] is False
    assert truncated_ip['payload_absent'] is False
    assert truncated_ip['payload_not_captured'] is True

    combined = review_table(empty, truncated)
    assert 'payload_absent' in combined.headers
    assert 'payload_not_captured' in combined.headers
    combined_ip = [row for row in combined if row['layer'] == 'IP']
    assert len(combined_ip) == 2
    assert set(row['payload_status'] for row in combined_ip) == {
        PAYLOAD_ABSENT, PAYLOAD_NOT_CAPTURED}
    assert '确实没有载荷' in str(combined)
    assert '原记录还带有未采得载荷' in str(combined)


def test_testimony_accepts_capture_record_metadata():
    frame = _eth_ipv4(20)
    record = RecordContext(data=frame, captured_len=34, wire_len=74,
                           linktype=1, source='pcap packet record header')
    view = explain(record.data, record=record)
    assert view.captured_bytes == 34
    assert view.wire_bytes == 74
    assert view.record.truncated is True
    assert view.layer('IP').payload_status == PAYLOAD_ABSENT
    # The IP payload is genuinely empty even though the frame as a whole was
    # truncated (for example by padding or by a snaplen boundary outside IP).
    assert view.payload_absent is True
    assert view.has_complete_payload is False
