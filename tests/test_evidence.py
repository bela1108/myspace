# -*- coding: utf-8 -*-

from __future__ import absolute_import

import json
import os
import unittest

import filetype
from filetype import evidence
from filetype.evidence import (
    ExternalProof,
    Range,
    RESOLUTION_INHERITED,
    RESOLUTION_RESOLVED,
    STATUS_CONFIRMED,
    STATUS_TENTATIVE,
)

FIXTURES = os.path.dirname(os.path.abspath(__file__)) + '/fixtures'
JPG = FIXTURES + '/sample.jpg'
PNG = FIXTURES + '/sample.png'


class ReadEvidenceTest(unittest.TestCase):
    def test_reads_are_read_only_and_keep_range(self):
        with open(JPG, 'rb') as fp:
            record = evidence.read_evidence(
                fp, source_prefix='att-1', sequence=0
            )
            # The original file-like object must keep its cursor untouched.
            self.assertEqual(fp.tell(), 0)

        self.assertEqual(record.read_range, Range(0, 8192))
        self.assertEqual(record.mime, 'image/jpeg')
        self.assertEqual(record.extension, 'jpg')
        self.assertEqual(record.resolution, RESOLUTION_RESOLVED)
        self.assertEqual(record.status, STATUS_CONFIRMED)
        self.assertFalse(record.is_tentative)

    def test_structured_match_results_are_recorded(self):
        record = evidence.read_evidence(JPG, source_prefix='att-1')
        jpg_matches = [
            result for result in record.match_results
            if result.mime == 'image/jpeg'
        ]
        self.assertEqual(len(jpg_matches), 1)
        self.assertTrue(jpg_matches[0].matched)
        self.assertGreaterEqual(
            len(record.match_results), len(filetype.types)
        )
        indices = [result.index for result in record.match_results]
        self.assertEqual(indices, sorted(indices))

    def test_buffer_input_is_not_mutated(self):
        payload = bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08])
        original = bytearray(payload)
        record = evidence.read_evidence(payload, source_prefix='buf')
        self.assertEqual(payload, original)
        self.assertEqual(record.mime, 'image/jpeg')
        self.assertEqual(record.read_range, Range(0, 5))

    def test_external_proofs_are_folded_in(self):
        proof = ExternalProof('registry', 'doc/7', 'same original')
        record = evidence.read_evidence(
            JPG, source_prefix='att-1', external_proofs=[proof]
        )
        self.assertEqual(record.external_proofs, (proof,))

        enriched = record.add_external_proof(
            ExternalProof('chain-of-custody', 'h/9', 'seal intact')
        )
        self.assertEqual(len(record.external_proofs), 1)
        self.assertEqual(len(enriched.external_proofs), 2)


class InheritanceTest(unittest.TestCase):
    def test_inherited_conclusion_is_separately_marked(self):
        source = evidence.read_evidence(JPG, source_prefix='att-1',
                                        sequence=0)
        with open(PNG, 'rb') as fp:
            inherited = evidence.inherit_read(fp, source, sequence=1)

        self.assertEqual(inherited.mime, source.mime)
        self.assertEqual(inherited.extension, source.extension)
        self.assertEqual(inherited.resolution, RESOLUTION_INHERITED)
        self.assertEqual(inherited.status, STATUS_TENTATIVE)
        self.assertTrue(inherited.is_tentative)
        self.assertEqual(inherited.inherited_from, 0)
        self.assertEqual(inherited.match_results, ())
        self.assertEqual(inherited.read_range, Range(0, 8192))

    def test_inheritance_keeps_external_proofs(self):
        source = evidence.read_evidence(JPG, source_prefix='att-1')
        proof = ExternalProof('registry', 'doc/7', 'same original')
        inherited = evidence.inherit_read(
            JPG, source, external_proofs=[proof], sequence=1
        )
        self.assertEqual(inherited.external_proofs, (proof,))


class MergeTest(unittest.TestCase):
    def _three_handover_records(self):
        # Two type judgements derive from the same attachment prefix; the
        # second one is a direct, tentative inheritance. The third read is
        # the later, completed version that re-runs type resolution.
        first = evidence.read_evidence(
            JPG, source_prefix='att-1', sequence=0,
            external_proofs=[ExternalProof('registry', 'doc/7', 'x')]
        )
        second = evidence.inherit_read(JPG, first, sequence=1)
        third = evidence.read_evidence(
            PNG, source_prefix='att-1', sequence=2,
            external_proofs=[ExternalProof('registry', 'doc/8', 'y')]
        )
        return first, second, third

    def test_merge_keeps_every_read_and_proof(self):
        first, second, third = self._three_handover_records()
        merged = evidence.merge_evidence([first, second, third])

        self.assertEqual(len(merged), 1)
        origin = merged[0]
        self.assertEqual(origin['source_prefix'], 'att-1')
        self.assertEqual(len(origin['reads']), 3)
        self.assertEqual(origin['read_range'], {'start': 0, 'end': 8192})
        self.assertEqual(
            [read['sequence'] for read in origin['reads']], [0, 1, 2]
        )
        self.assertEqual(
            len(origin['external_proofs']), 2
        )

    def test_resolved_verdict_outranks_tentative_inheritance(self):
        first, second, third = self._three_handover_records()
        origin = evidence.merge_evidence([first, second, third])[0]

        self.assertEqual(origin['verdict']['mime'], 'image/png')
        self.assertEqual(origin['verdict']['extension'], 'png')
        self.assertEqual(origin['verdict']['resolution'],
                         RESOLUTION_RESOLVED)
        self.assertEqual(origin['verdict']['status'], STATUS_CONFIRMED)
        self.assertFalse(origin['verdict']['tentative'])
        self.assertEqual(origin['verdict']['decided_by'], 2)

    def test_tentative_judgement_survives_in_export_timeline(self):
        first, second, third = self._three_handover_records()
        origin = evidence.export_evidence([first, second, third])[0]

        self.assertEqual(len(origin['tentative_verdicts']), 1)
        tentative = origin['tentative_verdicts'][0]
        self.assertEqual(tentative['sequence'], 1)
        self.assertEqual(tentative['mime'], 'image/jpeg')
        self.assertEqual(tentative['resolution'], RESOLUTION_INHERITED)

    def test_merge_order_swap_keeps_verdict_and_shows_tentative(self):
        first, second, third = self._three_handover_records()
        forward = evidence.export_evidence([first, second, third])
        reversed_records = [third, second, first]
        # Preserve the original handover sequence inside each record.
        backward = evidence.export_evidence(reversed_records)

        self.assertEqual(forward[0]['verdict'], backward[0]['verdict'])
        self.assertEqual(
            forward[0]['tentative_verdicts'],
            backward[0]['tentative_verdicts'],
        )
        self.assertEqual(
            backward[0]['tentative_verdicts'][0]['mime'], 'image/jpeg'
        )

    def test_export_is_json_serialisable(self):
        first, second, third = self._three_handover_records()
        exported = evidence.export_evidence([first, second, third])
        json.dumps(exported)

    def test_inherited_only_origin_remains_tentative(self):
        source = evidence.read_evidence(JPG, source_prefix='att-1',
                                        sequence=0)
        inherited = evidence.inherit_read(JPG, source, sequence=1)
        origin = evidence.merge_evidence([inherited])[0]
        self.assertEqual(origin['verdict']['mime'], 'image/jpeg')
        self.assertEqual(origin['verdict']['resolution'],
                         RESOLUTION_INHERITED)
        self.assertTrue(origin['verdict']['tentative'])

    def test_distinct_prefixes_become_distinct_origins(self):
        first = evidence.read_evidence(
            JPG, source_prefix='att-1', sequence=0
        )
        other = evidence.read_evidence(
            PNG, source_prefix='att-2', sequence=0
        )
        merged = evidence.merge_evidence([first, other])
        self.assertEqual(
            [origin['source_prefix'] for origin in merged],
            ['att-1', 'att-2'],
        )


class PublicApiTest(unittest.TestCase):
    def test_symbols_are_exported(self):
        for name in (
            'read_evidence', 'inherit_read', 'merge_evidence',
            'export_evidence', 'Evidence', 'ExternalProof', 'Range',
        ):
            self.assertTrue(hasattr(filetype, name), name)


if __name__ == '__main__':
    unittest.main()
