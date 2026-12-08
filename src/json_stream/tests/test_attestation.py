import hashlib
import io
import os
from unittest import TestCase, skipUnless

import json_stream
from json_stream.attestation import (
    AttestationRecord,
    ByteRange,
    WitnessStream,
    attest_bytes,
    attest_stream,
    canonical_display,
    verify_record,
)
from json_stream.select_tokenizer import default_tokenizer

try:
    import json_stream_rs_tokenizer
    HAS_RS_TOKENIZER = hasattr(json_stream_rs_tokenizer, 'RustTokenizer')
except ImportError:
    HAS_RS_TOKENIZER = False


class _ChunkedSeekable(io.RawIOBase):
    """Seekable binary stream that always serves the same bytes in fixed reads."""

    def __init__(self, data, chunk_size):
        self._buffer = io.BytesIO(data)
        self.chunk_size = chunk_size
        self.read_sizes = []

    def readable(self):
        return True

    def seekable(self):
        return True

    def readinto(self, buf):
        n = self._buffer.readinto(buf)
        self.read_sizes.append(n)
        return n

    def seek(self, *args):
        return self._buffer.seek(*args)

    def tell(self):
        return self._buffer.tell()


@skipUnless(HAS_RS_TOKENIZER, 'Cursor-correct attestation needs the Rust tokenizer')
class TestAttestation(TestCase):
    def test_record_matches_exact_original_bytes_not_parsed_value(self):
        data = b'{"a": 1, "b": 2}'
        result = attest_bytes(data)
        record = result.records[0]
        self.assertEqual(record.byte_range, ByteRange(0, len(data)))
        self.assertEqual(record.digest, hashlib.sha256(data).hexdigest())
        self.assertTrue(verify_record(record, data))

    def test_semantically_equal_json_gets_independent_digests(self):
        # Same parsed value, different raw bytes (spacing, order, escaping).
        escaped = b'{"a": 1, "b": "x\\u0041"}'
        plain = b'{ "b": "xA", "a": 1 }'
        self.assertEqual(
            json_stream.load(io.BytesIO(escaped)).read_all(),
            json_stream.load(io.BytesIO(plain)).read_all(),
        )
        result = attest_bytes(escaped + plain)
        self.assertEqual(len(result.records), 2)
        self.assertNotEqual(result.records[0].digest, result.records[1].digest)
        self.assertEqual(result.records[0].digest, hashlib.sha256(escaped).hexdigest())
        self.assertEqual(result.records[1].digest, hashlib.sha256(plain).hexdigest())
        # The shared display value may be identical; the raw-byte witnesses are not.
        self.assertEqual(
            canonical_display(result.records[0].parsed),
            canonical_display(result.records[1].parsed),
        )

    def test_escape_variants_are_distinct_materials(self):
        joined = b'{"v": "a/b"}' + b'{"v": "a\\/b"}' + b'{"v": "a\\u002fb"}'
        variants = [b'{"v": "a/b"}', b'{"v": "a\\/b"}', b'{"v": "a\\u002fb"}']
        result = attest_bytes(joined)
        digests = [record.digest for record in result.records]
        self.assertEqual(len(set(digests)), 3)
        for record, raw in zip(result.records, variants):
            self.assertEqual(record.digest, hashlib.sha256(raw).hexdigest())
            self.assertTrue(verify_record(record, joined))

    def test_literal_case_drift_changes_digest_but_not_value(self):
        upper = b'{"Flag": true, "Missing": null}'
        lower = b'{"flag": true, "missing": null}'
        result = attest_bytes(upper + lower)
        self.assertEqual(
            canonical_display(result.records[0].parsed),
            canonical_display(result.records[1].parsed),
        )
        self.assertNotEqual(result.records[0].digest, result.records[1].digest)
        self.assertEqual(result.records[0].digest, hashlib.sha256(upper).hexdigest())
        self.assertEqual(result.records[1].digest, hashlib.sha256(lower).hexdigest())

    def test_chunking_never_changes_ranges_or_digests(self):
        docs = [b'{"a": 1}', b'{"b": [true, false]}', b'{"v": "\\u4e2d\\u6587"}']
        data = b''.join(docs)
        baseline = attest_bytes(data)
        expected = [(record.byte_range.as_dict(), record.digest) for record in baseline]
        for chunk_size in (1, 2, 3, 5, 7, 16, 64, 2048, 4096):
            stream = io.BufferedReader(_ChunkedSeekable(data, chunk_size))
            records = list(attest_stream(stream))
            actual = [(record.byte_range.as_dict(), record.digest) for record in records]
            self.assertEqual(actual, expected, msg='chunk_size=%s' % chunk_size)

    def test_repeated_reentrant_reads_do_not_double_hash(self):
        # Small documents share one tokenizer read-ahead, forcing parks and
        # re-reads over the same byte window many times.
        docs = [b'{"n": %d}' % i for i in range(20)]
        data = b''.join(docs)
        result = attest_bytes(data)
        offset = 0
        for record, raw in zip(result.records, docs):
            self.assertEqual(record.byte_range.start, offset)
            offset += len(raw)
            self.assertEqual(record.byte_range.end, offset)
            self.assertEqual(record.digest, hashlib.sha256(raw).hexdigest())
        self.assertEqual(result.stream_digest, hashlib.sha256(data).hexdigest())

    def test_records_reported_before_next_document_is_read(self):
        docs = [b'{"n": 1}', b'{"n": 2}', b'{"n": 3}']
        data = b''.join(docs)
        witness = WitnessStream(io.BytesIO(data))
        records = list(attest_stream(witness))
        self.assertEqual([r.byte_range.end for r in records], [8, 16, 24])
        self.assertEqual(witness.confirmed_mark, len(data))

    def test_retain_bytes_keeps_exact_material(self):
        first = b'{"a": 1}'
        second = b'{"b": 2}'
        result = attest_bytes(first + second, retain_bytes=True)
        self.assertEqual(result.records[0].raw_bytes, first)
        self.assertEqual(result.records[1].raw_bytes, second)
        self.assertTrue(all(verify_record(r, first + second) for r in result.records))

    def test_verify_detects_tampered_attachment(self):
        data = b'{"a": 1}'
        record = attest_bytes(data).records[0]
        self.assertFalse(verify_record(record, b'{"a": 2}'))

    def test_signer_conclusion_is_per_record(self):
        docs = [b'{"a": 1}', b'{"a": 1}']  # identical repeated materials
        seen = []

        def signer(record: AttestationRecord) -> bytes:
            seen.append(record.digest)
            return b'sig-%d' % record.index

        result = attest_bytes(b''.join(docs), signer=signer)
        self.assertEqual([r.signature for r in result.records], [b'sig-0', b'sig-1'])
        self.assertEqual(len(seen), 2)
        self.assertEqual(result.records[0].byte_range.start, 0)
        self.assertEqual(result.records[1].byte_range.start, len(docs[0]))

    def test_stream_digest_equals_one_shot_byte_signature(self):
        data = b'{"a": 1}{"b": 2}{"c": 3}'
        result = attest_bytes(data)
        self.assertEqual(result.stream_digest, hashlib.sha256(data).hexdigest())
        self.assertEqual(result.total_length, len(data))

    def test_alternative_hash_algorithm(self):
        data = b'{"a": 1}'
        result = attest_bytes(data, hash_factory=hashlib.sha512)
        record = result.records[0]
        self.assertEqual(record.digest_algorithm, 'sha512')
        self.assertEqual(record.digest, hashlib.sha512(data).hexdigest())
        self.assertTrue(verify_record(record, data))

    def test_pending_buffer_is_bounded_on_large_documents(self):
        first = b'{"blob": "' + b'x' * 100000 + b'"}'
        second = b'{"next": true}'
        data = first + second
        witness = WitnessStream(io.BytesIO(data))
        records = list(attest_stream(witness))
        # Rolling tail must stay within one read-ahead window after sealing.
        self.assertLessEqual(witness.pending_buffer_size, 4096)
        self.assertEqual(records[0].digest, hashlib.sha256(first).hexdigest())
        self.assertEqual(records[1].digest, hashlib.sha256(second).hexdigest())

    def _build_documents(self, total_bytes):
        parts = []
        written = 0
        index = 0
        while written < total_bytes:
            doc = ('{"id": %d, "payload": "' % index).encode() + b'p' * 500 + b'"}'
            parts.append(doc)
            written += len(doc)
            index += 1
        return b''.join(parts)

    def _assert_large_stream(self, size_bytes):
        data = self._build_documents(size_bytes)
        witness = WitnessStream(io.BytesIO(data))
        max_pending = 0
        previous_end = 0
        count = 0
        for record in attest_stream(witness):
            # A record is sealed at an exact, contiguous boundary and its digest
            # is already final before the iterator advances to the next record.
            self.assertEqual(record.byte_range.start, previous_end)
            previous_end = record.byte_range.end
            one_shot = hashlib.sha256(record.byte_range.slice(data)).hexdigest()
            self.assertEqual(one_shot, record.digest)
            max_pending = max(max_pending, witness.pending_buffer_size)
            count += 1
        self.assertEqual(previous_end, len(data))
        self.assertEqual(witness.stream_digest, hashlib.sha256(data).hexdigest())
        self.assertLess(max_pending, 1024 * 1024)
        self.assertGreater(count, 1)

    def test_8mib_streaming_state_under_one_mib(self):
        self._assert_large_stream(8 * 1024 * 1024)

    @skipUnless(
        os.environ.get('RUN_SLOW_ATTESTATION_TESTS') == '1',
        'set RUN_SLOW_ATTESTATION_TESTS=1 to enable the 50 MiB stream check',
    )
    def test_50mib_streaming_state_under_one_mib(self):
        self._assert_large_stream(50 * 1024 * 1024)

    def test_default_tokenizer_is_rust(self):
        self.assertTrue(HAS_RS_TOKENIZER)
        self.assertEqual(default_tokenizer.__name__, 'RustTokenizer')

    def test_non_seekable_stream_is_rejected_with_clear_error(self):
        class NonSeekable(io.RawIOBase):
            def __init__(self):
                self._buffer = io.BytesIO(b'{"a": 1}')

            def readable(self):
                return True

            def seekable(self):
                return False

            def readinto(self, buf):
                return self._buffer.readinto(buf)

        with self.assertRaises(ValueError):
            WitnessStream(io.BufferedReader(NonSeekable()))
