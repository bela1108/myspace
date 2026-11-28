"""
Offline verification of derived libpcap savefiles.

The verifier proves two independent facts:

1. Every frame present in the derivative genuinely comes from the
   original capture, at the source index claimed by the manifest.
2. Every frame missing from the derivative was cut at a position that is
   explicitly listed as an approved missing position.

If a record disappears without approval the verifier reports the exact
source position that was skipped, together with the derivative position
where the skip becomes visible.
"""

from pcapfile.derivative import (
    FRAME_DIGEST_ALGORITHM,
    MANIFEST_FORMAT,
    frame_digest,
    load_manifest,
    read_pcap_records,
)


class VerificationReport(object):
    """Result of a derivative verification run."""

    def __init__(self):
        self.valid = True
        self.errors = []
        self.skipped_positions = []
        self.verified_frames = 0
        self.approved_missing_positions = []

    def fail(self, message):
        self.valid = False
        self.errors.append(message)

    def add_skip(self, source_index, derivative_index, reason):
        self.valid = False
        skip = {
            'source_index': source_index,
            'derivative_index': derivative_index,
            'reason': reason,
        }
        self.skipped_positions.append(skip)
        self.errors.append(
            'unapproved skip at source position {0} (visible at '
            'derivative position {1}): {2}'.format(
                source_index, derivative_index, reason))

    def __repr__(self):
        status = 'valid' if self.valid else 'invalid'
        return ('VerificationReport({0}, verified={1}, skips={2})'.format(
            status, self.verified_frames, len(self.skipped_positions)))


REQUIRED_MANIFEST_FIELDS = (
    'manifest_format',
    'frame_digest_algorithm',
    'source_frame_count',
    'derivative_frame_count',
    'approved_missing_positions',
    'frames',
)


def _validate_manifest_structure(manifest, report):
    for field in REQUIRED_MANIFEST_FIELDS:
        if field not in manifest:
            report.fail('manifest is missing field: {0}'.format(field))
    if report.errors:
        return

    if manifest['manifest_format'] != MANIFEST_FORMAT:
        report.fail('unsupported manifest format: {0}'.format(
            manifest['manifest_format']))
    if manifest['frame_digest_algorithm'] != FRAME_DIGEST_ALGORITHM:
        report.fail('unsupported frame digest algorithm: {0}'.format(
            manifest['frame_digest_algorithm']))
    if not isinstance(manifest['frames'], list):
        report.fail('manifest frames must be a list')
    if not isinstance(manifest['approved_missing_positions'], list):
        report.fail('approved_missing_positions must be a list')


def _frame_matches_entry(record, entry):
    for field in ('timestamp', 'timestamp_us', 'capture_len',
                  'packet_len'):
        if record[field] != entry[field]:
            return False, 'field {0} differs'.format(field)
    if record['digest'] != entry['frame_digest']:
        return False, 'frame digest mismatch'
    return True, ''


def _record_identity(record):
    """Identity used to line two captures up frame by frame."""
    return (record['timestamp'], record['timestamp_us'],
            record['capture_len'], record['packet_len'],
            record['digest'])


def verify_derivative(original_pcap, derivative_pcap,
                      manifest):
    """
    Verify a derivative capture against the original and its manifest.

    ``manifest`` is either a path to a manifest JSON file or an already
    loaded manifest dictionary.  The returned :class:`VerificationReport`
    records provenance failures and every unapproved skipped position.
    """
    if isinstance(manifest, str):
        manifest = load_manifest(manifest)

    report = VerificationReport()
    _validate_manifest_structure(manifest, report)
    if report.errors:
        return report

    _, original_records = read_pcap_records(original_pcap)
    _, derivative_records = read_pcap_records(derivative_pcap)

    entries = manifest['frames']
    approved = set(manifest['approved_missing_positions'])
    report.approved_missing_positions = sorted(approved)

    if manifest['source_frame_count'] != len(original_records):
        report.fail(
            'source frame count mismatch: manifest says {0}, file has {1}'
            .format(manifest['source_frame_count'],
                    len(original_records)))
    if manifest['derivative_frame_count'] != len(derivative_records):
        report.fail(
            'derivative frame count mismatch: manifest says {0}, file '
            'has {1}'.format(manifest['derivative_frame_count'],
                             len(derivative_records)))
    if len(entries) != len(derivative_records):
        report.fail(
            'manifest lists {0} frames but derivative contains {1}'
            .format(len(entries), len(derivative_records)))

    claimed_sources = set()
    for derivative_index, entry in enumerate(entries):
        source_index = entry.get('source_index')
        if source_index in claimed_sources:
            report.fail(
                'source position {0} is claimed more than once'.format(
                    source_index))
        if not isinstance(source_index, int) or isinstance(source_index, bool):
            report.fail('entry {0} has no valid source_index'.format(
                derivative_index))
            continue
        claimed_sources.add(source_index)

        if entry.get('derivative_index') != derivative_index:
            report.fail(
                'entry {0} declares derivative_index {1}'.format(
                    derivative_index, entry.get('derivative_index')))
        if source_index < 0 or source_index >= len(original_records):
            report.fail(
                'entry {0} points outside the original capture: {1}'
                .format(derivative_index, source_index))
            continue

        source_record = original_records[source_index]
        matches, reason = _frame_matches_entry(source_record, entry)
        if not matches:
            report.fail(
                'derivative position {0} does not match source position '
                '{1}: {2}'.format(derivative_index, source_index, reason))
            continue

        if derivative_index < len(derivative_records):
            derivative_record = derivative_records[derivative_index]
            if (frame_digest(derivative_record['frame'])
                    != source_record['digest']):
                report.fail(
                    'frame at derivative position {0} is not the frame '
                    'claimed from source position {1}'.format(
                        derivative_index, source_index))
                continue
            for field in ('timestamp', 'timestamp_us', 'capture_len',
                          'packet_len'):
                if derivative_record[field] != source_record[field]:
                    report.fail(
                        'frame header at derivative position {0} differs '
                        'from source position {1}'.format(
                            derivative_index, source_index))
                    continue

        report.verified_frames += 1

    # Walk both captures physically: any source position absent from the
    # manifest must be an approved cut, otherwise a record was silently
    # skipped.  This also catches manifests that simply re-index frames
    # without admitting the gap.
    source_index = 0
    for derivative_index, derivative_record in enumerate(
            derivative_records):
        derivative_identity = _record_identity(derivative_record)
        while (source_index < len(original_records)
               and _record_identity(original_records[source_index])
               != derivative_identity):
            if source_index in approved:
                source_index += 1
                continue
            report.add_skip(
                source_index, derivative_index,
                'record missing from derivative without approval')
            source_index += 1
        source_index += 1

    while source_index < len(original_records):
        if source_index not in approved:
            report.add_skip(
                source_index, len(derivative_records),
                'record missing after end of derivative without approval')
        source_index += 1

    return report
