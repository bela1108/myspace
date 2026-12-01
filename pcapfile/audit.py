"""Local review helpers for libpcap savefiles."""

import ctypes
import struct

from pcapfile import InvalidHeader, UnknownMagicNumber
from pcapfile.savefile import _parse_savefile_header
from pcapfile.structs import pcap_packet


COMPLETE = 'complete'
CAPTURE_TRUNCATED = 'capture_truncated'
OFFLINE_TRUNCATED = 'offline_file_truncated'
MISSING = 'missing'
MALFORMED_METADATA = 'malformed_metadata'


class PcapByteBounds(object):
    def __init__(self, lower, lower_exact, upper=None, upper_exact=None):
        self.lower = lower
        self.upper = upper
        self.lower_exact = lower_exact
        if upper_exact is None:
            upper_exact = lower_exact
        self.upper_exact = upper_exact

    @property
    def exact(self):
        return self.lower_exact and self.upper_exact and \
            self.lower == self.upper

    def contains(self, value):
        if value < self.lower:
            return False
        return self.upper is None or value <= self.upper

    def as_dict(self):
        return {
            'lower': self.lower,
            'upper': self.upper,
            'lower_exact': self.lower_exact,
            'upper_exact': self.upper_exact,
            'exact': self.exact,
        }

    def __repr__(self):
        if self.exact:
            return 'PcapByteBounds(%d, exact)' % self.lower
        return 'PcapByteBounds(%d, %s)' % (self.lower, str(self.upper))


class PcapAuditRecord(object):
    def __init__(self, index, header, packet_header, payload,
                 payload_expected_len, source):
        self.index = index
        self.header = header
        self.global_header = header
        self.timestamp, self.timestamp_us, self.capture_len, \
            self.packet_len = packet_header
        self.payload = payload
        self.payload_expected_len = payload_expected_len
        self.saved_len = len(payload)
        self.original_len = self.packet_len
        self.source = source
        self.complete = source in (COMPLETE, CAPTURE_TRUNCATED)
        self.capture_truncated = self.capture_len < self.packet_len

        self.packet = pcap_packet(ctypes.pointer(header), self.timestamp,
                                  self.timestamp_us, self.capture_len,
                                  self.packet_len, payload)

    def raw(self):
        return self.payload


class PcapAuditFinding(object):
    def __init__(self, source, message, record_index=None, offset=None,
                 expected_len=None, observed_len=None):
        self.source = source
        self.message = message
        self.record_index = record_index
        self.offset = offset
        self.expected_len = expected_len
        self.observed_len = observed_len

    def as_dict(self):
        return {
            'source': self.source,
            'message': self.message,
            'record_index': self.record_index,
            'offset': self.offset,
            'expected_len': self.expected_len,
            'observed_len': self.observed_len,
        }


class PcapReview(object):
    def __init__(self, source, header=None, records=None, findings=None,
                 file_size=None):
        self.source = source
        self.header = header
        self.records = records or []
        self.findings = findings or []
        self.file_size = file_size

        original_lower = sum(record.original_len for record in self.records)
        saved_lower = sum(record.saved_len for record in self.records)
        saved_upper = saved_lower + sum(
            record.payload_expected_len - record.saved_len
            for record in self.records
            if record.source == OFFLINE_TRUNCATED
        )
        has_missing = self._has_source(MISSING)
        has_offline_truncation = self._has_source(OFFLINE_TRUNCATED)
        self.original_byte_bounds = PcapByteBounds(
            original_lower, True,
            None if has_missing or has_offline_truncation
            else original_lower,
            not has_missing and not has_offline_truncation
        )
        self.saved_byte_bounds = PcapByteBounds(
            saved_lower, True,
            None if has_missing else saved_upper,
            not has_missing
        )
        self.window = self._merge_window()
        self.notes = [finding.message for finding in self.findings]

    @property
    def complete(self):
        return not any(finding.source != CAPTURE_TRUNCATED
                       for finding in self.findings)

    @property
    def original_bytes(self):
        if self.original_byte_bounds.exact:
            return self.original_byte_bounds.lower
        return None

    @property
    def saved_bytes(self):
        if self.saved_byte_bounds.exact:
            return self.saved_byte_bounds.lower
        return None

    def reconcile_event_report(self, original_bytes, saved_bytes):
        return {
            'original_bytes_matches':
                self.original_byte_bounds.contains(original_bytes),
            'saved_bytes_matches':
                self.saved_byte_bounds.contains(saved_bytes),
        }

    def _has_source(self, source):
        return any(finding.source == source for finding in self.findings)

    def _merge_window(self):
        if not self.records:
            return None, None
        starts = [self._timestamp(record) for record in self.records]
        return min(starts), max(starts)

    @staticmethod
    def _timestamp(record):
        if record.header.ns_resolution:
            return record.timestamp + (record.timestamp_us / 1000000000.0)
        return record.timestamp + (record.timestamp_us / 1000000.0)


def review_savefile(input_file):
    if isinstance(input_file, (list, tuple)):
        reviews = [review_savefile(item) for item in input_file]
        return _merge_reviews(reviews)
    return _review_one_savefile(input_file)


audit_savefile = review_savefile


def _review_one_savefile(input_file):
    source = getattr(input_file, 'name', repr(input_file))
    file_size = _file_size(input_file)
    raw_header = input_file.read(24)

    if len(raw_header) != 24:
        finding = PcapAuditFinding(
            MISSING,
            'global pcap header is incomplete or missing',
            offset=0,
            expected_len=24,
            observed_len=len(raw_header)
        )
        return PcapReview(source, None, [], [finding], file_size)

    try:
        header = _parse_savefile_header(raw_header)
    except (InvalidHeader, UnknownMagicNumber):
        finding = PcapAuditFinding(
            MALFORMED_METADATA,
            'global pcap header is invalid',
            offset=0,
            expected_len=24,
            observed_len=len(raw_header)
        )
        return PcapReview(source, None, [], [finding], file_size)

    records = []
    findings = []
    index = 0
    offset = 24
    byte_order = '>' if header.byteorder == b'big' else '<'

    while True:
        raw_packet_header = input_file.read(16)
        if len(raw_packet_header) == 0:
            break

        if len(raw_packet_header) != 16:
            findings.append(PcapAuditFinding(
                MISSING,
                'record %d packet header is missing %d bytes' %
                (index + 1, 16 - len(raw_packet_header)),
                record_index=index,
                offset=offset,
                expected_len=16,
                observed_len=len(raw_packet_header)
            ))
            break

        timestamp, timestamp_us, capture_len, packet_len = struct.unpack(
            byte_order + 'IIII', raw_packet_header
        )
        payload_offset = offset + 16
        payload = input_file.read(capture_len)

        metadata_malformed = \
            capture_len > header.snaplen or packet_len < capture_len
        if metadata_malformed:
            findings.append(PcapAuditFinding(
                MALFORMED_METADATA,
                'record %d has inconsistent packet length metadata' %
                (index + 1),
                record_index=index,
                offset=offset,
                expected_len=capture_len,
                observed_len=len(payload)
            ))

        if len(payload) < capture_len:
            findings.append(PcapAuditFinding(
                OFFLINE_TRUNCATED,
                'record %d payload ends %d bytes before the saved packet ' %
                (index + 1, capture_len - len(payload)) +
                'length declared by the offline file',
                record_index=index,
                offset=payload_offset,
                expected_len=capture_len,
                observed_len=len(payload)
            ))
            source_status = OFFLINE_TRUNCATED
        elif metadata_malformed:
            source_status = MALFORMED_METADATA
        elif capture_len < packet_len:
            source_status = CAPTURE_TRUNCATED
        else:
            source_status = COMPLETE

        records.append(PcapAuditRecord(
            index, header,
            (timestamp, timestamp_us, capture_len, packet_len),
            payload, capture_len, source_status
        ))
        index += 1
        offset = payload_offset + len(payload)

        if len(payload) < capture_len:
            break

    for record in records:
        if record.source == CAPTURE_TRUNCATED:
            findings.append(PcapAuditFinding(
                CAPTURE_TRUNCATED,
                'record %d is capture-truncated: saved %d of %d original ' %
                (record.index + 1, record.capture_len, record.packet_len) +
                'bytes',
                record_index=record.index,
                expected_len=record.packet_len,
                observed_len=record.capture_len
            ))

    return PcapReview(source, header, records, findings, file_size)


def _merge_reviews(reviews):
    source = ', '.join(review.source for review in reviews)
    records = []
    findings = []
    record_offset = 0

    for review in reviews:
        for record in review.records:
            merged_record = PcapAuditRecord(
                record_offset + record.index,
                record.header,
                (record.timestamp, record.timestamp_us,
                 record.capture_len, record.packet_len),
                record.payload,
                record.payload_expected_len,
                record.source
            )
            records.append(merged_record)

        for finding in review.findings:
            record_index = finding.record_index
            if record_index is not None:
                record_index += record_offset
            findings.append(PcapAuditFinding(
                finding.source,
                '%s: %s' % (review.source, finding.message),
                record_index,
                finding.offset,
                finding.expected_len,
                finding.observed_len
            ))
        record_offset += len(review.records)

    window = _merge_windows([review.window for review in reviews
                             if review.window and review.window[0] is not None])
    header = reviews[0].header if reviews else None
    file_size = sum(review.file_size or 0 for review in reviews)
    review = PcapReview(source, header, records, findings, file_size)
    review.window = window
    return review


def _merge_windows(windows):
    if not windows:
        return None, None
    merged = []
    for start, end in sorted(windows):
        if not merged or start > merged[-1][1]:
            merged.append((start, end))
        else:
            previous_start, _ = merged[-1]
            merged[-1] = (previous_start, max(merged[-1][1], end))
    if len(merged) == 1:
        return merged[0]
    return merged


def _file_size(input_file):
    current = input_file.tell()
    try:
        input_file.seek(0, 2)
        return input_file.tell()
    except (AttributeError, IOError, OSError):
        return None
    finally:
        try:
            input_file.seek(current, 0)
        except (AttributeError, IOError, OSError, TypeError):
            pass
