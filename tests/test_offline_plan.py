# -*- coding: utf-8 -*-

from __future__ import absolute_import

import io
import os
import unittest

import filetype
from filetype.filetype import (
    CURRENT_PROCESSOR_CONFIG as default_current_config,
    PREVIOUS_PROCESSOR_CONFIG as default_previous_config,
    build_offline_plan,
)
from filetype.types import Type


FIXTURES = os.path.dirname(os.path.abspath(__file__)) + '/fixtures'
PNG = bytearray([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])


class OutOfRangeType(Type):
    MIME = 'application/offline-plan-review'
    EXTENSION = 'review'

    def __init__(self):
        super(OutOfRangeType, self).__init__(
            mime=OutOfRangeType.MIME,
            extension=OutOfRangeType.EXTENSION
        )

    def match(self, buf):
        return buf[8192] == 0x01


class TestOfflinePlan(unittest.TestCase):
    def test_groups_consumed_receipts_and_unchanged_artifacts(self):
        png_kind = filetype.get_type(mime='image/png')
        zip_kind = filetype.get_type(mime='application/zip')
        docx_kind = filetype.get_type(
            mime='application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        )
        with open(FIXTURES + '/sample.docx', 'rb') as sample:
            docx_payload = sample.read()
        queue = [
            {
                'artifact_id': 'docx-consumed',
                'payload': io.BytesIO(docx_payload)
            },
            ('png-unchanged', PNG),
            ('docx-open', bytearray(docx_payload)),
        ]
        receipts = {
            'docx-consumed': (
                default_previous_config.version,
                zip_kind,
            ),
            'png-unchanged': (
                default_previous_config.version,
                png_kind,
            ),
        }

        plan = build_offline_plan(queue, receipts)

        self.assertEqual(
            [item.artifact_id for item in plan.redispatch],
            ['docx-open']
        )
        self.assertEqual(
            [item.artifact_id for item in plan.consumed_to_trace],
            ['docx-consumed']
        )
        self.assertEqual(
            [item.artifact_id for item in plan.unaffected],
            ['png-unchanged']
        )

        consumed = plan.consumed_to_trace[0]
        self.assertEqual(consumed.previous_type, 'application/zip:zip')
        self.assertEqual(consumed.current_type, docx_kind.mime + ':docx')
        self.assertEqual(
            consumed.receipt_version,
            default_previous_config.version
        )
        self.assertEqual(consumed.receipt_type, 'application/zip:zip')
        self.assertFalse(consumed.review_required)
        self.assertIn('invalid', consumed.reason)
        self.assertIn(docx_kind.mime, consumed.reason)

        open_item = plan.redispatch[0]
        self.assertIn('no previous-processor receipt', open_item.reason)

    def test_dictionary_queue_and_receipt_are_supported(self):
        with open(FIXTURES + '/sample.docx', 'rb') as sample:
            payload = sample.read()
        queue = [{'id': 'docx-dict', 'buffer': bytearray(payload)}]
        receipts = {
            'docx-dict': {
                'version': default_previous_config.version,
                'mime': 'application/zip',
                'extension': 'zip',
            }
        }

        plan = build_offline_plan(queue, receipts)

        self.assertEqual(
            [item.artifact_id for item in plan.consumed_to_trace],
            ['docx-dict']
        )
        self.assertEqual(plan.redispatch, [])
        self.assertEqual(plan.unaffected, [])

    def test_receipt_from_another_processor_is_redispatched(self):
        with open(FIXTURES + '/sample.docx', 'rb') as sample:
            payload = sample.read()
        receipts = {
            'docx-foreign': {
                'processor_version': '1.0.0',
                'mime': 'application/zip',
                'extension': 'zip',
            }
        }

        plan = build_offline_plan([('docx-foreign', payload)], receipts)

        self.assertEqual(
            [item.artifact_id for item in plan.redispatch],
            ['docx-foreign']
        )
        self.assertEqual(plan.consumed_to_trace, [])
        self.assertEqual(plan.unaffected, [])

    def test_matcher_beyond_available_bytes_requires_review(self):
        review_matcher = OutOfRangeType()
        configs = (
            default_previous_config._replace(
                matchers=(review_matcher,) + default_previous_config.matchers
            ),
            default_current_config._replace(
                matchers=(review_matcher,) + default_current_config.matchers
            ),
        )

        plan = build_offline_plan(
            [('truncated', bytearray(8192))], {}, configs
        )

        self.assertEqual(len(plan.redispatch), 1)
        item = plan.redispatch[0]
        self.assertEqual(item.artifact_id, 'truncated')
        self.assertTrue(item.review_required)
        self.assertIn('required more than 8192 available bytes', item.reason)
        self.assertEqual(plan.consumed_to_trace, [])
        self.assertEqual(plan.unaffected, [])

if __name__ == '__main__':
    unittest.main()
