# -*- coding: utf-8 -*-

from __future__ import absolute_import

import os
import unittest

import filetype
from filetype.admission import (
    CHANNEL_OFFICE,
    CHANNEL_VIDEO,
    AdmissionView,
    ChannelRules,
    categorize,
)

# Absolute path to fixtures directory
FIXTURES = os.path.dirname(os.path.abspath(__file__)) + '/fixtures'


class TestAdmissionView(unittest.TestCase):
    def setUp(self):
        self.view = AdmissionView()

    def test_office_channel_admits_office_fixtures(self):
        for name in ('sample.docx', 'sample.xlsx', 'sample.pptx',
                     'sample.doc', 'sample.xls', 'sample.odt'):
            decision = self.view.evaluate(FIXTURES + '/' + name,
                                          CHANNEL_OFFICE)
            self.assertTrue(decision.admitted, name)
            self.assertEqual(decision.category, 'document')

    def test_video_channel_admits_media_fixtures(self):
        for name in ('sample.mp4', 'sample.mov', 'sample.m4a'):
            decision = self.view.evaluate(FIXTURES + '/' + name,
                                          CHANNEL_VIDEO)
            self.assertTrue(decision.admitted, name)
            self.assertIn(decision.category, ('video', 'audio'))

    def test_same_container_different_channel_conditions(self):
        path = FIXTURES + '/sample.docx'
        office = self.view.evaluate(path, CHANNEL_OFFICE)
        video = self.view.evaluate(path, CHANNEL_VIDEO)
        self.assertEqual(office.observation.container, 'zip')
        self.assertEqual(video.observation.container, 'zip')
        self.assertTrue(office.admitted)
        self.assertFalse(video.admitted)

        path = FIXTURES + '/sample.mp4'
        office = self.view.evaluate(path, CHANNEL_OFFICE)
        video = self.view.evaluate(path, CHANNEL_VIDEO)
        self.assertEqual(office.observation.container, 'isobmff')
        self.assertEqual(video.observation.container, 'isobmff')
        self.assertFalse(office.admitted)
        self.assertTrue(video.admitted)

    def test_plain_zip_container_not_admitted_as_office(self):
        decision = self.view.evaluate(FIXTURES + '/sample.zip',
                                      CHANNEL_OFFICE)
        self.assertFalse(decision.admitted)
        self.assertEqual(decision.category, 'archive')

    def test_three_layer_explanation(self):
        report = self.view.explain(FIXTURES + '/sample.docx', CHANNEL_OFFICE)
        self.assertEqual(report['channel'], CHANNEL_OFFICE)
        self.assertTrue(report['fingerprint'])

        observation = report['observation']
        self.assertTrue(observation['matched'])
        self.assertEqual(observation['matcher'], 'Docx')
        self.assertEqual(observation['container'], 'zip')

        self.assertEqual(report['category'], 'document')

        decision = report['decision']
        self.assertTrue(decision['admitted'])
        self.assertTrue(decision['reason'])
        self.assertEqual(decision['rules_version'], 1)

    def test_unrecognized_input_is_denied_everywhere(self):
        buf = bytearray([0x00, 0x01, 0x02, 0x03, 0x04])
        for channel in (CHANNEL_OFFICE, CHANNEL_VIDEO):
            decision = self.view.evaluate(buf, channel)
            self.assertFalse(decision.admitted)
            self.assertFalse(decision.observation.matched)
            self.assertEqual(decision.category, None)

    def test_unknown_channel_raises(self):
        self.assertRaises(ValueError, self.view.evaluate,
                          FIXTURES + '/sample.docx', 'unknown')

    def test_office_rule_change_keeps_media_confirmations(self):
        media = self.view.confirm(FIXTURES + '/sample.mp4', CHANNEL_VIDEO)
        office = self.view.confirm(FIXTURES + '/sample.docx', CHANNEL_OFFICE)
        self.assertTrue(self.view.verify(media))
        self.assertTrue(self.view.verify(office))

        # Change only the office channel rules
        self.view.update_rules(ChannelRules(
            CHANNEL_OFFICE,
            categories=('document',),
            containers=('zip',),
            version=2,
        ))

        # Media historical confirmation stays usable
        self.assertTrue(self.view.verify(media))
        # Office confirmation is stale and needs a new review
        self.assertFalse(self.view.verify(office))

    def test_history_is_auditable_per_channel(self):
        self.view.confirm(FIXTURES + '/sample.mp4', CHANNEL_VIDEO)
        self.view.confirm(FIXTURES + '/sample.docx', CHANNEL_OFFICE)
        self.view.confirm(FIXTURES + '/sample.xlsx', CHANNEL_OFFICE)

        self.assertEqual(len(self.view.history()), 3)
        self.assertEqual(len(self.view.history(CHANNEL_VIDEO)), 1)
        self.assertEqual(len(self.view.history(CHANNEL_OFFICE)), 2)

        record = self.view.history(CHANNEL_VIDEO)[0].as_dict()
        self.assertEqual(record['channel'], CHANNEL_VIDEO)
        self.assertEqual(record['mime'], 'video/mp4')
        self.assertTrue(record['admitted'])


class TestCategorize(unittest.TestCase):
    def test_categorize_known_types(self):
        kind = filetype.guess(FIXTURES + '/sample.docx')
        self.assertEqual(categorize(kind), 'document')
        kind = filetype.guess(FIXTURES + '/sample.mp4')
        self.assertEqual(categorize(kind), 'video')
        kind = filetype.guess(FIXTURES + '/sample.jpg')
        self.assertEqual(categorize(kind), 'image')

    def test_categorize_none(self):
        self.assertEqual(categorize(None), None)
