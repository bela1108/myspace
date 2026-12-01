# -*- coding: utf-8 -*-

from __future__ import absolute_import

import struct
import unittest

import filetype
from filetype.types import image
from filetype.types import audio, video


def ftyp(major_brand, compatible_brands=()):
    length = 12 + (1 + len(compatible_brands)) * 4
    return struct.pack('>I4s', length, b'ftyp') + \
        major_brand.encode('ascii') + struct.pack('>I', 0) + b''.join(
            brand.encode('ascii') for brand in compatible_brands
        )


def box(box_type, payload=b''):
    return struct.pack(
        '>I4s', 8 + len(payload), box_type.encode('ascii')
    ) + payload


def extended_box(box_type, payload=b''):
    size = 16 + len(payload)
    return struct.pack(
        '>I4sQ', 1, box_type.encode('ascii'), size
    ) + payload


class TestIsoBmff(unittest.TestCase):
    def test_mp4_accepts_approved_brand_with_normal_padding(self):
        header = box('free', b'padding') + ftyp('mp42', ['mp41'])

        kind = filetype.guess(header)

        self.assertIsNotNone(kind)
        self.assertEqual(kind.mime, 'video/mp4')
        self.assertEqual(kind.extension, 'mp4')

    def test_mp4_accepts_skippable_header_block(self):
        header = box('skip') + ftyp('mp42', ['mp41', 'isom'])

        self.assertTrue(video.Mp4().match(header))

    def test_mp4_accepts_multiple_skippable_header_blocks(self):
        header = box('free') + box('skip') + ftyp('mp42', ['mp41'])

        self.assertTrue(video.Mp4().match(header))

    def test_mp4_accepts_extended_skippable_header_block(self):
        header = extended_box('skip') + ftyp('mp42', ['mp41'])

        self.assertTrue(video.Mp4().match(header))

    def test_mp4_requires_approved_major_brand(self):
        header = ftyp('zzzz', ['isom', 'mp42'])

        self.assertFalse(video.Mp4().match(header))
        self.assertIsNone(filetype.guess(header))

    def test_mp4_does_not_treat_unknown_box_as_padding(self):
        header = box('mdat') + ftyp('mp42', ['mp41'])

        self.assertFalse(video.Mp4().match(header))

    def test_m4a_accepts_normal_padding_before_ftyp(self):
        header = box('free') + ftyp('M4A ', ['isom'])

        kind = filetype.guess(header)

        self.assertIsNotNone(kind)
        self.assertEqual(kind.mime, 'audio/mp4')
        self.assertEqual(kind.extension, 'm4a')

    def test_mov_accepts_normal_padding_before_ftyp(self):
        header = box('skip') + ftyp('qt  ', ['qt  '])

        kind = filetype.guess(header)

        self.assertIsNotNone(kind)
        self.assertEqual(kind.mime, 'video/quicktime')
        self.assertEqual(kind.extension, 'mov')

    def test_truncated_ftyp_is_rejected(self):
        ftyp_header = ftyp('mp42', ['mp41'])
        header = box('free') + ftyp_header[:-8]

        self.assertFalse(video.Mp4().match(header))

    def test_zero_sized_padding_box_runs_to_buffer_end(self):
        header = struct.pack('>I4s', 0, b'free') + ftyp('mp42', ['mp41'])

        self.assertFalse(video.Mp4().match(header))

    def test_invalid_padding_box_size_is_rejected(self):
        header = struct.pack('>I4s', 4, b'free') + ftyp('mp42', ['mp41'])

        self.assertFalse(video.Mp4().match(header))

    def test_audio_matcher_keeps_compatibility_hint_boundary(self):
        self.assertFalse(audio.M4a().match(ftyp('zzzz', ['M4A '])))

    def test_heic_accepts_explicit_image_brand_combination(self):
        kind = filetype.guess(ftyp('mif1', ['heic']))

        self.assertIsNotNone(kind)
        self.assertEqual(kind.mime, 'image/heic')
        self.assertEqual(kind.extension, 'heic')

    def test_heic_combination_is_not_promoted_to_mp4(self):
        header = ftyp('mif1', ['heic', 'isom'])

        self.assertFalse(video.Mp4().match(header))
        kind = filetype.guess(header)
        self.assertIsNotNone(kind)
        self.assertEqual(kind.extension, 'heic')

    def test_avif_accepts_explicit_image_brand_combination(self):
        kind = filetype.guess(ftyp('mif1', ['avif']))

        self.assertIsNotNone(kind)
        self.assertEqual(kind.mime, 'image/avif')
        self.assertEqual(kind.extension, 'avif')

    def test_3gp_uses_its_own_major_brand(self):
        kind = filetype.guess(ftyp('3gp ', ['isom']))

        self.assertIsNotNone(kind)
        self.assertEqual(kind.mime, 'video/3gpp')
        self.assertEqual(kind.extension, '3gp')


if __name__ == '__main__':
    unittest.main()
