# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from asn1crypto import cms, contentmap, parser
from asn1crypto import pem

from . import content_samples as samples
from ._unittest_compat import patch

patch()

FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')

CONTINUOUS_PATH = os.path.join(FIXTURES_DIR, samples.CONTINUOUS_FIXTURE)
CHUNKED_PATH = os.path.join(FIXTURES_DIR, samples.CHUNKED_FIXTURE)
TRUNCATED_PATH = os.path.join(FIXTURES_DIR, samples.TRUNCATED_FIXTURE)


def _read(path):
    with open(path, 'rb') as handle:
        return handle.read()


def _reference_attachment_bytes(data):
    """High-level asn1crypto reference for the attachment logical bytes."""
    content_info = cms.ContentInfo.load(data)
    content_type = content_info['content_type'].native
    inner = content_info['content']
    if content_type == 'data':
        return bytes(inner)
    if content_type in ('signed_data', 'digested_data', 'compressed_data'):
        encapsulated = inner['encap_content_info']['content']
        return bytes(encapsulated)
    if content_type == 'enveloped_data':
        return bytes(inner['encrypted_content_info']['encrypted_content'])
    if content_type == 'encrypted_data':
        return bytes(inner['encrypted_content_info']['encrypted_content'])
    raise AssertionError('unsupported reference content type %r' % content_type)


class ContentMapTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.continuous_der = _read(CONTINUOUS_PATH)
        cls.chunked_der = _read(CHUNKED_PATH)
        cls.truncated_der = _read(TRUNCATED_PATH)
        cls.continuous_map = contentmap.build_content_map(cls.continuous_der)
        cls.chunked_map = contentmap.build_content_map(cls.chunked_der)

    # ------------------------------------------------------------------
    # Sample artifacts: same content, continuous vs chunked
    # ------------------------------------------------------------------

    def test_committed_fixtures_match_builder(self):
        self.assertEqual(samples.build_continuous_sample(), self.continuous_der)
        self.assertEqual(samples.build_chunked_sample(), self.chunked_der)
        self.assertEqual(samples.build_truncated_sample(), self.truncated_der)

    def test_two_samples_share_identical_logical_content(self):
        self.assertEqual(
            self.continuous_map.bare_content(), samples.SAMPLE_CONTENT
        )
        self.assertEqual(
            self.chunked_map.bare_content(), samples.SAMPLE_CONTENT
        )
        # Bare content mode is available through the one-shot helper too.
        self.assertEqual(
            contentmap.extract_bare_content(self.chunked_der),
            samples.SAMPLE_CONTENT,
        )

    def test_continuous_sample_is_one_primitive_coordinate(self):
        content_map = self.continuous_map
        self.assertEqual('primitive', content_map.encoding)
        self.assertFalse(content_map.chunked)
        self.assertEqual(1, content_map.segment_count)
        block = content_map.blocks[0]
        self.assertFalse(block.is_empty)
        self.assertEqual((0, 72), (block.logical_start, block.logical_end))
        self.assertTrue(content_map.verify())

        resolution = content_map.read(samples.CROSS_RANGE_OFFSET,
                                      samples.CROSS_RANGE_LENGTH)
        self.assertTrue(resolution.complete)
        self.assertEqual(1, len(resolution.coordinates))
        coordinate = resolution.coordinates[0]
        self.assertEqual(
            self.continuous_der[coordinate.offset:coordinate.end],
            samples.SAMPLE_CONTENT[samples.CROSS_RANGE_OFFSET:
                                   samples.CROSS_RANGE_OFFSET +
                                   samples.CROSS_RANGE_LENGTH],
        )

    def test_chunked_sample_layout_with_empty_chunk(self):
        content_map = self.chunked_map
        self.assertEqual('constructed', content_map.encoding)
        self.assertTrue(content_map.chunked)
        self.assertEqual(4, content_map.segment_count)
        self.assertEqual(
            [(0, 10), (10, 10), (10, 38), (38, 72)],
            [(block.logical_start, block.logical_end)
             for block in content_map.blocks],
        )
        empty_blocks = [block for block in content_map.blocks if block.is_empty]
        self.assertEqual(1, len(empty_blocks))
        self.assertEqual(0, empty_blocks[0].coordinate.length)
        self.assertEqual((67, 2), tuple(empty_blocks[0].element))
        self.assertTrue(content_map.verify())

    def test_indefinite_chunked_variant(self):
        data = samples.build_indefinite_chunked_sample()
        content_map = contentmap.build_content_map(data)
        self.assertEqual('constructed-indefinite', content_map.encoding)
        self.assertEqual(4, content_map.segment_count)
        self.assertEqual(samples.SAMPLE_CONTENT, content_map.bare_content())
        resolution = content_map.read(6, 8)
        self.assertEqual(2, len(resolution.coordinates))
        self.assertTrue(resolution.verify(data))
        self.assertEqual(
            [(63, 4), (71, 4)],
            [tuple(coord) for coord in resolution.coordinates],
        )

    # ------------------------------------------------------------------
    # Headline acceptance: cross-chunk read -> two verifiable coordinates
    # ------------------------------------------------------------------

    def test_cross_chunk_read_returns_two_verifiable_coordinates(self):
        resolution = self.chunked_map.read(
            samples.CROSS_RANGE_OFFSET, samples.CROSS_RANGE_LENGTH,
        )
        self.assertTrue(resolution.complete)
        self.assertEqual(2, len(resolution.coordinates))

        first, second = resolution.coordinates
        # Coordinates unpack as plain (offset, length) pairs.
        self.assertEqual((first.offset, first.length), tuple(first))
        self.assertIsInstance(first, contentmap.Coordinate)
        self.assertLess(first.offset, second.offset)

        # Independent verification against the original source bytes: each
        # coordinate slices back to the exact logical fragment.
        self.assertEqual(
            self.chunked_der[first.offset:first.end],
            samples.SAMPLE_CONTENT[6:10],
        )
        self.assertEqual(
            self.chunked_der[second.offset:second.end],
            samples.SAMPLE_CONTENT[10:14],
        )
        self.assertEqual(
            resolution.data, samples.SAMPLE_CONTENT[6:14],
        )
        self.assertTrue(resolution.verify(self.chunked_der))
        self.assertTrue(resolution.check(self.chunked_der))

        # Fixed regression anchors for the two raw source coordinates.
        self.assertEqual([(63, 4), (71, 4)],
                         [tuple(coord) for coord in resolution.coordinates])

        # The two used blocks are real OCTET STRING segments: the byte right
        # before each payload is the short-form length and before that the
        # OCTET STRING tag 0x04.
        used = resolution.blocks
        self.assertEqual([0x04, 0x04],
                         [self.chunked_der[block.coordinate.offset - 2]
                          for block in used])
        self.assertEqual([block.coordinate.length for block in used],
                         [10, 28])

    def test_range_crossing_empty_chunk_yields_only_data_coordinates(self):
        # Logical [9, 31): one byte of segment 0, the empty chunk at 10,
        # then 21 bytes of segment 2.
        resolution = self.chunked_map.read(9, 22)
        self.assertEqual([(66, 1), (71, 21)],
                         [tuple(coord) for coord in resolution.coordinates])
        self.assertEqual(samples.SAMPLE_CONTENT[9:31], resolution.data)
        self.assertTrue(resolution.verify(self.chunked_der))

    def test_full_read_covers_all_non_empty_blocks(self):
        resolution = self.chunked_map.read()
        self.assertTrue(resolution.complete)
        self.assertEqual(3, len(resolution.coordinates))
        self.assertEqual(samples.SAMPLE_CONTENT, resolution.data)
        self.assertTrue(resolution.verify(self.chunked_der))

    def test_exhaustive_range_mapping_matches_logical_content(self):
        total = len(samples.SAMPLE_CONTENT)
        lengths = (0, 1, 2, 7, 10, 28, 34, 71, 72, 73, 100)
        for offset in range(0, total + 1):
            for length in lengths:
                resolution = self.chunked_map.read(offset, length)
                expected = samples.SAMPLE_CONTENT[
                    offset:offset + length
                ]
                self.assertEqual(
                    expected, resolution.data,
                    'mismatch at offset=%d length=%d' % (offset, length),
                )
                self.assertTrue(
                    resolution.verify(self.chunked_der),
                    'verify failed at offset=%d length=%d' % (offset, length),
                )
                self.assertEqual(
                    b''.join(coord.slice(self.chunked_der)
                             for coord in resolution.coordinates),
                    resolution.data,
                )
                self.assertEqual(
                    resolution.complete, offset + length <= total,
                    'completeness flag wrong at %d+%d' % (offset, length),
                )
                self.assertEqual(
                    resolution.missing_length,
                    max(0, offset + length - total),
                )

    # ------------------------------------------------------------------
    # Outer nesting, PEM and alternative entry points
    # ------------------------------------------------------------------

    def test_attachment_path_records_outer_nesting(self):
        path_text = ' -> '.join(self.chunked_map.attachment_path)
        self.assertIn('ContentInfo', path_text)
        self.assertIn('signed-data', path_text)
        self.assertIn('EncapsulatedContentInfo', path_text)
        self.assertIn('eContent [0] EXPLICIT', path_text)
        self.assertIn('OCTET STRING(constructed)', path_text)
        # Coordinates are absolute in the whole package file.
        target = self.chunked_map.target
        self.assertGreater(target.start, 15)
        for block in self.chunked_map.blocks:
            self.assertGreaterEqual(block.coordinate.offset, 0)
            self.assertLessEqual(block.coordinate.end, len(self.chunked_der))

    def test_pem_input_coordinates_reference_decoded_der(self):
        pem_bytes = pem.armor('CMS', self.chunked_der)
        pem_map = contentmap.build_content_map(pem_bytes)
        self.assertEqual(samples.SAMPLE_CONTENT, pem_map.bare_content())
        self.assertEqual(
            [tuple(coord) for coord in self.chunked_map.read(6, 8).coordinates],
            [tuple(coord) for coord in pem_map.read(6, 8).coordinates],
        )
        resolution = contentmap.resolve_content_range(pem_bytes, 6, 8)
        self.assertTrue(resolution.verify(pem.unarmor(pem_bytes)[2]))

    def test_bare_octet_string_source_mode(self):
        bare_der = parser.emit(0, 0, 4, samples.SAMPLE_CONTENT)
        content_map = contentmap.build_content_map(bare_der)
        self.assertEqual('bare-octet-string', content_map.kind)
        self.assertEqual(samples.SAMPLE_CONTENT, content_map.bare_content())
        self.assertEqual(
            [(2, 72)],
            [tuple(coord) for coord in content_map.read(0, 72).coordinates],
        )

    def test_explicit_content_offset_override(self):
        target_offset = self.chunked_map.target.start
        override_map = contentmap.build_content_map(
            self.chunked_der, content_offset=target_offset,
        )
        self.assertEqual('custom', override_map.kind)
        self.assertEqual(
            [tuple(coord) for coord in self.chunked_map.read(6, 8).coordinates],
            [tuple(coord) for coord in override_map.read(6, 8).coordinates],
        )

    # ------------------------------------------------------------------
    # Missing tail: only the confirmed prefix is returned
    # ------------------------------------------------------------------

    def test_truncated_source_requires_opt_in(self):
        with self.assertRaises(contentmap.ContentMapError):
            contentmap.build_content_map(self.truncated_der)

    def test_truncated_tail_confirms_prefix_only(self):
        content_map = contentmap.build_content_map(
            self.truncated_der, allow_truncated=True,
        )
        self.assertTrue(content_map.source_truncated)
        self.assertEqual(67, content_map.logical_length)
        self.assertEqual(samples.SAMPLE_CONTENT[:67],
                         content_map.bare_content())
        self.assertTrue(content_map.blocks[-1].partial)
        self.assertFalse(content_map.blocks[-2].partial)

        # Request [30, 80) against only 67 available bytes: the resolution
        # maps [30, 67) across two blocks and reports 13 missing tail bytes.
        resolution = content_map.read(30, 50)
        self.assertFalse(resolution.complete)
        self.assertTrue(resolution.truncated)
        self.assertEqual(13, resolution.missing_length)
        self.assertEqual(
            [(91, 8), (101, 29)],
            [tuple(coord) for coord in resolution.coordinates],
        )
        self.assertEqual(samples.SAMPLE_CONTENT[30:67], resolution.data)
        self.assertTrue(resolution.verify(self.truncated_der))

        # Each coordinate is independently checkable in the truncated file.
        self.assertEqual(self.truncated_der[91:99],
                         samples.SAMPLE_CONTENT[30:38])
        self.assertEqual(self.truncated_der[101:130],
                         samples.SAMPLE_CONTENT[38:67])

        # A range entirely inside the confirmed prefix is complete.
        prefix_resolution = content_map.read(60, 7)
        self.assertTrue(prefix_resolution.complete)
        self.assertEqual(samples.SAMPLE_CONTENT[60:67],
                         prefix_resolution.data)
        self.assertTrue(prefix_resolution.verify(self.truncated_der))

        # Strict mode turns the missing tail into an error.
        with self.assertRaises(contentmap.ContentRangeError):
            content_map.read(30, 50, strict=True)

    def test_overlong_request_on_complete_sample_is_prefix_resolution(self):
        resolution = self.chunked_map.read(0, len(samples.SAMPLE_CONTENT) + 10)
        self.assertFalse(resolution.complete)
        self.assertEqual(10, resolution.missing_length)
        self.assertEqual(samples.SAMPLE_CONTENT, resolution.data)
        self.assertTrue(resolution.verify(self.chunked_der))
        with self.assertRaises(contentmap.ContentRangeError):
            self.chunked_map.read(0, 999, strict=True)

    # ------------------------------------------------------------------
    # Real CMS fixtures cross-validation
    # ------------------------------------------------------------------

    REAL_FIXTURE_LENGTHS = {
        'cms-signed.der': 50,
        'cms-signed-digested.der': 102,
        'cms-digested.der': 49,
        'cms-compressed.der': 55,
        'cms-enveloped.der': 56,
        'cms-encrypted.der': 64,
        'pkcs7-signed.der': 49,
        'cms-signed-indefinite-length.der': 57310,
    }

    def test_real_cms_fixtures_match_asn1crypto(self):
        for filename, expected_length in self.REAL_FIXTURE_LENGTHS.items():
            data = _read(os.path.join(FIXTURES_DIR, filename))
            content_map = contentmap.build_content_map(data)
            self.assertTrue(
                content_map.verify(), 'verify failed for %s' % filename,
            )
            self.assertEqual(
                expected_length, content_map.logical_length,
                'length mismatch for %s' % filename,
            )
            reference = _reference_attachment_bytes(data)
            self.assertEqual(
                reference, content_map.bare_content(),
                'bare content mismatch for %s' % filename,
            )
            resolution = content_map.read(0, min(16, expected_length))
            self.assertTrue(resolution.verify(data),
                            'range verify failed for %s' % filename)

    def test_nested_cms_direct_sequence_variant(self):
        # pkcs7-signed-digested.der carries the inner DigestedData SEQUENCE
        # directly inside the eContent [0] wrapper (no OCTET STRING layer).
        data = _read(os.path.join(FIXTURES_DIR, 'pkcs7-signed-digested.der'))
        content_map = contentmap.build_content_map(data)
        self.assertEqual(1, content_map.segment_count)
        self.assertEqual(102, content_map.logical_length)
        bare = content_map.bare_content()
        self.assertEqual(
            cms.DigestedData.load(bare)['encap_content_info']['content_type'].native,
            'data',
        )
        resolution = content_map.read(0, 102)
        self.assertEqual([(58, 102)],
                          [tuple(coord) for coord in resolution.coordinates])
        self.assertTrue(resolution.verify(data))

    def test_detached_signature_reports_missing_econtent(self):
        data = _read(os.path.join(
            FIXTURES_DIR, 'smime-signature-generated-by-thunderbird.p7s',
        ))
        with self.assertRaises(contentmap.ContentMapError):
            contentmap.build_content_map(data)

    def test_invalid_inputs(self):
        with self.assertRaises(TypeError):
            contentmap.build_content_map('not bytes')
        with self.assertRaises(contentmap.ContentMapError):
            contentmap.build_content_map(b'')
        with self.assertRaises(ValueError):
            self.chunked_map.read(-1, 4)
        with self.assertRaises(TypeError):
            self.chunked_map.read('0', 4)

    # ------------------------------------------------------------------
    # Backend CLI / JSON interface
    # ------------------------------------------------------------------

    def test_cli_json_range_output(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = contentmap.main([
                CHUNKED_PATH, '--offset', '6', '--length', '8', '--json',
            ])
        self.assertEqual(0, exit_code)
        payload = json.loads(stdout.getvalue())
        self.assertEqual('cms-signed-data', payload['kind'])
        self.assertEqual('constructed', payload['encoding'])
        self.assertEqual(4, payload['segment_count'])
        self.assertEqual(
            [[63, 4], [71, 4]], payload['range']['coordinates'],
        )
        self.assertTrue(payload['range']['complete'])

    def test_cli_text_reports_verification(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            exit_code = contentmap.main([
                CHUNKED_PATH, '--offset', '6', '--length', '8',
            ])
        self.assertEqual(0, exit_code)
        output = stdout.getvalue()
        self.assertIn('coordinate 1: offset=63 length=4', output)
        self.assertIn('coordinate 2: offset=71 length=4', output)
        self.assertIn('verification: OK', output)

    def test_cli_extract_bare_content(self):
        descriptor, temp_path = tempfile.mkstemp(suffix='.bin')
        os.close(descriptor)
        try:
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                exit_code = contentmap.main([CHUNKED_PATH, '--extract', temp_path])
            self.assertEqual(0, exit_code)
            self.assertEqual(samples.SAMPLE_CONTENT, _read(temp_path))
        finally:
            os.remove(temp_path)

    def test_cli_missing_file_returns_error(self):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            exit_code = contentmap.main([os.path.join(FIXTURES_DIR, 'does-not-exist.der')])
        self.assertEqual(2, exit_code)
        self.assertIn('error', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
