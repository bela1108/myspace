# -*- coding: utf-8 -*-

from __future__ import absolute_import

import os
import tempfile
import unittest

import filetype

# Absolute path to fixtures directory
FIXTURES = os.path.dirname(os.path.abspath(__file__)) + '/fixtures'


class TestFileType(unittest.TestCase):
    def test_guess_file_path(self):
        kind = filetype.guess(FIXTURES + '/sample.jpg')
        self.assertTrue(kind is not None)
        self.assertEqual(kind.mime, 'image/jpeg')
        self.assertEqual(kind.extension, 'jpg')

    def test_guess_buffer(self):
        buf = bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08])
        kind = filetype.guess(buf)
        self.assertTrue(kind is not None)
        self.assertEqual(kind.mime, 'image/jpeg')
        self.assertEqual(kind.extension, 'jpg')

    def test_guess_buffer_invalid(self):
        buf = bytearray([0xFF, 0x00, 0x00, 0x00, 0x00])
        kind = filetype.guess(buf)
        self.assertTrue(kind is None)

    def test_guess_memoryview(self):
        buf = memoryview(bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08]))
        kind = filetype.guess(buf)
        self.assertTrue(kind is not None)
        self.assertEqual(kind.mime, 'image/jpeg')
        self.assertEqual(kind.extension, 'jpg')


class TestFileTypeExtension(unittest.TestCase):
    def test_guess_extension_file_path(self):
        ext = filetype.guess_extension(FIXTURES + '/sample.jpg')
        self.assertTrue(ext is not None)
        self.assertEqual(ext, 'jpg')

    def test_guess_extension_buffer(self):
        buf = bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08])
        ext = filetype.guess_extension(buf)
        self.assertTrue(ext is not None)
        self.assertEqual(ext, 'jpg')

    def test_guess_extension_buffer_invalid(self):
        buf = bytearray([0xFF, 0x00, 0x00, 0x00, 0x00])
        ext = filetype.guess_extension(buf)
        self.assertTrue(ext is None)

    def test_guess_extension_memoryview(self):
        buf = memoryview(bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08]))
        ext = filetype.guess_extension(buf)
        self.assertTrue(ext is not None)
        self.assertEqual(ext, 'jpg')


class TestFileTypeMIME(unittest.TestCase):
    def test_guess_mime_file_path(self):
        mime = filetype.guess_mime(FIXTURES + '/sample.jpg')
        self.assertTrue(mime is not None)
        self.assertEqual(mime, 'image/jpeg')

    def test_guess_mime_buffer(self):
        buf = bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08])
        mime = filetype.guess_mime(buf)
        self.assertTrue(mime is not None)
        self.assertEqual(mime, 'image/jpeg')

    def test_guess_mime_buffer_invalid(self):
        buf = bytearray([0xFF, 0x00, 0x00, 0x00, 0x00])
        mime = filetype.guess_mime(buf)
        self.assertTrue(mime is None)

    def test_guess_mime_memoryview(self):
        buf = memoryview(bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08]))
        mime = filetype.guess_mime(buf)
        self.assertTrue(mime is not None)
        self.assertEqual(mime, 'image/jpeg')

    def test_guess_video_invalid(self):
        buf = bytearray([0x0, 0x0, 0x0, 0x0, 0x66, 0x74, 0x79, 0x70, 0xf2, 0xf2, 0xf2, 0xf2, 0xf6, 0xf2, 0xf2, 0x90])
        mime = filetype.guess_mime(buf)
        self.assertTrue(mime is None)

    def test_guess_image_invalid(self):
        buf = bytearray([0x49, 0x49, 0x2a, 0x0])
        mime = filetype.guess_mime(buf)
        self.assertTrue(mime is None)


class _UnreadableStandIn(object):
    def read(self, *args, **kwargs):
        raise IOError('read restricted')


class TestFileTypeAudit(unittest.TestCase):
    def _short_file(self, data):
        fd, path = tempfile.mkstemp()
        self.addCleanup(os.unlink, path)
        with os.fdopen(fd, 'wb') as fp:
            fp.write(data)
        return path

    def test_audit_report(self):
        jpg_path = self._short_file(bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08]))
        unknown_path = self._short_file(bytearray([0x00, 0x01, 0x02, 0x03]))

        records = [
            {'id': 'arc-1', 'claim': 'jpg', 'obj': jpg_path},
            {'id': 'arc-2', 'claim': 'png', 'obj': unknown_path},
            {'id': 'arc-3', 'claim': 'gif', 'obj': _UnreadableStandIn()},
        ]
        report = filetype.audit(records)
        entries = report['entries']

        self.assertEqual(entries[0]['status'], filetype.AUDIT_MATCHED)
        self.assertEqual(entries[0]['extension'], 'jpg')
        self.assertEqual(entries[0]['mime'], 'image/jpeg')
        self.assertTrue(entries[0]['consistent'])

        self.assertEqual(entries[1]['status'], filetype.AUDIT_MANUAL_ONLY)
        self.assertTrue(entries[1]['consistent'] is None)

        self.assertEqual(entries[2]['status'],
                         filetype.AUDIT_INSUFFICIENT_MATERIAL)
        self.assertTrue(entries[2]['error'] is not None)

        self.assertEqual(report['summary']['total'], 3)
        self.assertEqual(report['summary'][filetype.AUDIT_MATCHED], 1)
        self.assertEqual(report['summary'][filetype.AUDIT_MANUAL_ONLY], 1)
        self.assertEqual(
            report['summary'][filetype.AUDIT_INSUFFICIENT_MATERIAL], 1)
        self.assertEqual(report['recollect'], ['arc-3'])

    def test_audit_inconsistent_claim(self):
        jpg_path = self._short_file(bytearray([0xFF, 0xD8, 0xFF, 0x00, 0x08]))
        report = filetype.audit([('png', jpg_path)])
        entry = report['entries'][0]
        self.assertEqual(entry['status'], filetype.AUDIT_MATCHED)
        self.assertFalse(entry['consistent'])
