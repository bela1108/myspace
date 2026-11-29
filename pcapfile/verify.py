# pypcapfile.verify.py
"""
Read-only verification of claimed record snapshots against pcap evidence.

This module provides a verification entry point for the case where a
reviewer holds a snapshot of a single packet record (for example a photo
of a partial review) and needs to confirm that the snapshot really belongs
to a given capture file kept as evidence. The check is strictly read-only:
the evidence is never modified, truncated, or reordered, no matter whether
the claim turns out to be compatible or not.

The returned receipt binds the evidence identity, the record sequence
number, and the byte range of the record together, so that snapshots from
two different captures cannot be mixed up even when they sit at the very
same record offset.
"""

import hashlib
import io
import struct

from pcapfile.savefile import _load_savefile_header

SAVEFILE_HEADER_LEN = 24
RECORD_HEADER_LEN = 16


class verify_receipt(object):
    """
    Outcome of a read-only record verification.

    The receipt always carries the evidence identity (the caller-supplied
    evidence_id plus the SHA-256 digest of the exact bytes examined), the
    record sequence number, and the actual byte range of the record, so the
    three stay bound together. The caller-declared snapshot range is echoed
    in claimed_range but range_confirmed is only set when it matches the
    actual evidence. capture_len and ns_resolution keep the record length
    and the original timestamp precision readable from the receipt.
    """
    def __init__(self, evidence_id, evidence_digest, record_index):
        self.evidence_id = evidence_id
        self.evidence_digest = evidence_digest
        self.record_index = record_index
        self.found = False
        self.byte_range = None
        self.claimed_range = None
        self.range_confirmed = False
        self.bytes_confirmed = False
        self.compatible = False
        self.capture_len = None
        self.packet_len = None
        self.ns_resolution = None
        self.timestamp = None
        self.timestamp_us = None

    def __repr__(self):
        string = '%s record %d range %s: %s'
        status = 'compatible' if self.compatible else 'incompatible'
        return string % (self.evidence_id, self.record_index,
                         self.byte_range, status)


def _read_evidence_bytes(source):
    """
    Return the evidence bytes from a bytes object or a binary file-like
    object without altering the source. Stream positions are restored.
    """
    if isinstance(source, (bytes, bytearray)):
        return bytes(source)
    try:
        position = source.tell()
    except (AttributeError, OSError):
        position = None
    try:
        if position is not None:
            source.seek(0)
        return source.read()
    finally:
        if position is not None:
            source.seek(position)


def _iter_records(data, header):
    """
    Yield (index, start, end, timestamp, timestamp_us, capture_len,
    packet_len) for each record in the raw savefile bytes.
    """
    fmt = '>IIII' if header.byteorder == b'big' else '<IIII'
    offset = SAVEFILE_HEADER_LEN
    index = 0
    while offset + RECORD_HEADER_LEN <= len(data):
        (timestamp, timestamp_us, capture_len,
         packet_len) = struct.unpack(fmt, data[offset:offset +
                                               RECORD_HEADER_LEN])
        end = offset + RECORD_HEADER_LEN + capture_len
        if end > len(data):
            break
        yield (index, offset, end, timestamp, timestamp_us, capture_len,
               packet_len)
        offset = end
        index += 1


def verify_record(source, evidence_id, record_index, claimed_bytes,
                  claimed_range=None):
    """
    Read-only check of a claimed record snapshot against pcap evidence.

    source is the evidence: a bytes object or a binary file-like object
    positioned anywhere; it is only ever read, never written. evidence_id
    is the caller's label for the evidence and is bound into the receipt
    together with the digest of the evidence bytes. record_index is the
    zero-based sequence number of the record under review. claimed_bytes
    are the snapshot bytes the caller declares, and claimed_range is the
    optional (start, end) byte range the caller declares for them.

    The returned verify_receipt confirms the declared range only when it
    matches the actual record extent in the evidence, and marks the claim
    compatible only when the declared bytes (and range, if given) match the
    actual evidence. The record length and the original timestamp precision
    remain readable from the receipt either way.
    """
    data = _read_evidence_bytes(source)
    digest = hashlib.sha256(data).hexdigest()
    receipt = verify_receipt(evidence_id, digest, record_index)
    if claimed_range is not None:
        receipt.claimed_range = tuple(claimed_range)

    header = _load_savefile_header(io.BytesIO(data))
    receipt.ns_resolution = header.ns_resolution

    claimed = bytes(claimed_bytes)
    for (index, start, end, timestamp, timestamp_us, capture_len,
         packet_len) in _iter_records(data, header):
        if index != record_index:
            continue
        receipt.found = True
        receipt.byte_range = (start, end)
        receipt.capture_len = capture_len
        receipt.packet_len = packet_len
        receipt.timestamp = timestamp
        receipt.timestamp_us = timestamp_us
        receipt.bytes_confirmed = data[start:end] == claimed
        receipt.range_confirmed = (receipt.claimed_range is not None and
                                   receipt.claimed_range == (start, end))
        receipt.compatible = receipt.bytes_confirmed and (
            receipt.claimed_range is None or receipt.range_confirmed)
        break

    return receipt
