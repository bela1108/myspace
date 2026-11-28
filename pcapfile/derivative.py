"""
Offline handling of derived libpcap savefiles.

A *derivative* savefile is produced from an original capture by removing
whole records at positions that have been explicitly approved.  Every
record that survives the cut keeps its original per-packet header and
frame data, so its provenance can be proven against the original file.

The accompanying manifest is a plain JSON document describing the frame
order, the approved missing positions and a SHA-256 digest of every
surviving frame.  It is intentionally self-contained so that a legal
review can be performed offline, without trusting either file name.
"""

import hashlib
import json
import struct

from pcapfile import savefile

MANIFEST_FORMAT = 1
FRAME_DIGEST_ALGORITHM = 'sha256'


def frame_digest(raw_frame):
    """Return the canonical SHA-256 digest used for a frame."""
    return hashlib.sha256(raw_frame).hexdigest()


def read_pcap_records(path):
    """
    Load a savefile and return ``(global_header, records)``.

    Each record is a dictionary containing the per-packet header fields
    and the raw frame, in capture order.
    """
    with open(path, 'rb') as file_h:
        capfile = savefile.load_savefile(file_h, layers=0)

    if capfile is None or not capfile.valid:
        raise ValueError('invalid pcap savefile: {0}'.format(path))

    records = []
    for index, packet in enumerate(capfile.packets):
        records.append({
            'source_index': index,
            'timestamp': packet.timestamp,
            'timestamp_us': packet.timestamp_us,
            'capture_len': packet.capture_len,
            'packet_len': packet.packet_len,
            'frame': packet.raw(),
            'digest': frame_digest(packet.raw()),
        })
    return capfile.header, records


def _global_header_bytes(header):
    byteorder = '<' if header.byteorder == b'little' else '>'
    return struct.pack(byteorder + 'IhhIIII', header.magic, header.major,
                       header.minor, header.tz_off, header.ts_acc,
                       header.snaplen, header.ll_type)


def _record_header_bytes(header, record):
    byteorder = '<' if header.byteorder == b'little' else '>'
    return struct.pack(byteorder + 'IIII', record['timestamp'],
                       record['timestamp_us'], record['capture_len'],
                       record['packet_len'])


def write_derivative_pcap(path, global_header, records):
    """Write the surviving records to a new libpcap savefile."""
    with open(path, 'wb') as file_h:
        file_h.write(_global_header_bytes(global_header))
        for record in records:
            file_h.write(_record_header_bytes(global_header, record))
            file_h.write(record['frame'])


def _normalise_approved_positions(approved_positions, source_count):
    positions = set()
    for position in approved_positions:
        if not isinstance(position, int) or isinstance(position, bool):
            raise ValueError('approved positions must be integers')
        if position < 0 or position >= source_count:
            raise ValueError(
                'approved position {0} is outside the original capture'
                .format(position))
        positions.add(position)
    return positions


def build_manifest(original_path, approved_missing=None,
                   strip_data_region=False):
    """
    Build a derivative capture and its provenance manifest.

    ``approved_missing`` is the list of original frame indices that the
    reviewer explicitly allowed to be cut.  Every other original frame is
    copied verbatim into the derivative and listed in the manifest.

    When ``strip_data_region`` is true the per-packet data region of each
    surviving record is removed (``capture_len`` becomes zero); the digest
    still refers to the original frame held in the source capture.
    """
    if approved_missing is None:
        approved_missing = []

    header, records = read_pcap_records(original_path)
    approved = _normalise_approved_positions(approved_missing,
                                             len(records))

    manifest_entries = []
    surviving_records = []
    derivative_index = 0
    for record in records:
        source_index = record['source_index']
        if source_index in approved:
            continue

        output_record = dict(record)
        if strip_data_region:
            output_record['capture_len'] = 0
            output_record['frame'] = b''

        surviving_records.append(output_record)
        manifest_entries.append({
            'source_index': source_index,
            'derivative_index': derivative_index,
            'timestamp': record['timestamp'],
            'timestamp_us': record['timestamp_us'],
            'capture_len': record['capture_len'],
            'packet_len': record['packet_len'],
            'frame_digest': record['digest'],
        })
        derivative_index += 1

    manifest = {
        'manifest_format': MANIFEST_FORMAT,
        'frame_digest_algorithm': FRAME_DIGEST_ALGORITHM,
        'source_pcap': original_path,
        'source_frame_count': len(records),
        'derivative_frame_count': len(manifest_entries),
        'approved_missing_positions': sorted(approved),
        'data_region_stripped': bool(strip_data_region),
        'frames': manifest_entries,
    }
    return header, surviving_records, manifest


def create_derivative(original_path, derivative_path, manifest_path,
                      approved_missing=None, strip_data_region=False):
    """Write a derivative savefile and its manifest to disk."""
    header, records, manifest = build_manifest(
        original_path, approved_missing=approved_missing,
        strip_data_region=strip_data_region)
    write_derivative_pcap(derivative_path, header, records)
    write_manifest(manifest_path, manifest)
    return manifest


def write_manifest(path, manifest):
    """Persist a manifest as pretty-printed JSON."""
    with open(path, 'w') as file_h:
        json.dump(manifest, file_h, indent=2, sort_keys=True)
        file_h.write('\n')


def load_manifest(path):
    """Load and return a manifest from a JSON document."""
    with open(path, 'r') as file_h:
        manifest = json.load(file_h)
    if not isinstance(manifest, dict):
        raise ValueError('manifest must contain a JSON object')
    return manifest
