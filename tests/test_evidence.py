# -*- coding: utf-8 -*-

from __future__ import absolute_import

import os
import unittest

import filetype
from filetype.evidence import CONFIRMED, LIMITED, NO_MATCH

# Absolute path to fixtures directory
FIXTURES = os.path.dirname(os.path.abspath(__file__)) + '/fixtures'


def read_fixture(name):
    with open(os.path.join(FIXTURES, name), 'rb') as fp:
        return fp.read()


class TestEvidencePrefixes(unittest.TestCase):
    def test_same_file_two_prefixes_png(self):
        data = read_fixture('sample.png')

        shorter = filetype.inspect(data[:3])
        self.assertEqual(shorter.status, LIMITED)
        self.assertTrue(shorter.match is None)
        self.assertIn('image/png',
                      [kind.mime for kind in shorter.candidates])
        self.assertTrue(len(shorter.verification_points) > 0)

        longer = filetype.inspect(data[:16])
        self.assertEqual(longer.status, CONFIRMED)
        self.assertEqual(longer.match.mime, 'image/png')
        self.assertEqual(longer.match.extension, 'png')

    def test_same_file_two_prefixes_jpx(self):
        data = read_fixture('sample.jpx')

        shorter = filetype.inspect(data[:8])
        self.assertEqual(shorter.status, LIMITED)
        self.assertTrue(shorter.match is None)
        self.assertIn('image/jpx',
                      [kind.mime for kind in shorter.candidates])

        longer = filetype.inspect(data[:64])
        self.assertEqual(longer.status, CONFIRMED)
        self.assertEqual(longer.match.mime, 'image/jpx')

    def test_no_match(self):
        buf = bytes(bytearray([0xAB] * 8192))
        ev = filetype.inspect(buf)
        self.assertEqual(ev.status, NO_MATCH)
        self.assertTrue(ev.match is None)
        self.assertEqual(ev.candidates, ())
        self.assertTrue(len(ev.verification_points) > 0)


class TestEvidenceMetadata(unittest.TestCase):
    def test_source_bytes(self):
        ev = filetype.inspect(bytes(bytearray([0x89, 0x50, 0x4E, 0x47])))
        self.assertIn('bytes', ev.source)
        self.assertIn('no file access', ev.source)

    def test_source_path(self):
        path = os.path.join(FIXTURES, 'sample.png')
        ev = filetype.inspect(path)
        self.assertIn('path', ev.source)
        self.assertIn('sample.png', ev.source)
        self.assertEqual(ev.status, CONFIRMED)

    def test_source_file_like(self):
        path = os.path.join(FIXTURES, 'sample.png')
        with open(path, 'rb') as fp:
            ev = filetype.inspect(fp)
        self.assertIn('file-like', ev.source)
        self.assertEqual(ev.status, CONFIRMED)

    def test_observed_range(self):
        data = read_fixture('sample.png')
        ev = filetype.inspect(data[:3])
        self.assertEqual(ev.observed, 3)
        self.assertEqual(ev.observed_range, (0, 3))

    def test_to_dict(self):
        data = read_fixture('sample.png')
        ev = filetype.inspect(data[:3])
        report = ev.to_dict()
        self.assertEqual(report['status'], LIMITED)
        self.assertEqual(report['observed'], 3)
        self.assertEqual(report['observed_range'], [0, 3])
        self.assertTrue(report['match'] is None)
        self.assertIn('image/png',
                      [kind['mime'] for kind in report['candidates']])
        self.assertTrue(len(report['verification_points']) > 0)
        self.assertIn('source', report)

    def test_to_dict_confirmed(self):
        data = read_fixture('sample.png')
        report = filetype.inspect(data[:16]).to_dict()
        self.assertEqual(report['status'], CONFIRMED)
        self.assertEqual(report['match']['mime'], 'image/png')
        self.assertEqual(report['match']['extension'], 'png')


class TestEvidenceUnsupportedInput(unittest.TestCase):
    def test_unsupported_type(self):
        self.assertRaises(TypeError, filetype.inspect, 42)
