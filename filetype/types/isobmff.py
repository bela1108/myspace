# -*- coding: utf-8 -*-
from __future__ import absolute_import
import codecs

from .base import Type


class IsoBmff(Type):
    """
    Implements the ISO-BMFF base type.
    """
    def __init__(self, mime, extension):
        super(IsoBmff, self).__init__(
            mime=mime,
            extension=extension
        )

    def _get_ftyp_offset(self, buf):
        offset = 0

        while offset + 8 <= len(buf):
            if buf[offset + 4:offset + 8] == b'ftyp':
                return offset

            box_type = bytes(buf[offset + 4:offset + 8])
            if box_type not in (b'free', b'skip'):
                return None

            box_size = self._read_uint32(buf, offset)
            header_size = 8

            if box_size == 1:
                if len(buf) < offset + 16:
                    return None
                box_size = self._read_uint64(buf, offset + 8)
                header_size = 16

            if box_size == 0:
                box_size = len(buf) - offset

            if box_size < header_size or box_size > len(buf) - offset:
                return None

            offset += box_size

        return None

    def _is_isobmff(self, buf):
        offset = self._get_ftyp_offset(buf)
        if offset is None or len(buf) < offset + 16:
            return False

        ftyp_len = self._read_uint32(buf, offset)
        if ftyp_len < 16 or len(buf) < offset + ftyp_len:
            return False
        return True

    def _get_ftyp(self, buf):
        offset = self._get_ftyp_offset(buf)
        ftyp_len = self._read_uint32(buf, offset)
        major_brand = buf[offset + 8:offset + 12].decode(errors='ignore')
        minor_version = int(codecs.encode(
            buf[offset + 12:offset + 16], 'hex'
        ), 16)
        compatible_brands = []
        for i in range(offset + 16, offset + ftyp_len, 4):
            brand = buf[i:i + 4]
            if len(brand) == 4:
                compatible_brands.append(brand.decode(errors='ignore'))

        return major_brand, minor_version, compatible_brands

    def _read_uint32(self, buf, offset):
        return int(codecs.encode(buf[offset:offset + 4], 'hex'), 16)

    def _read_uint64(self, buf, offset):
        return int(codecs.encode(buf[offset:offset + 8], 'hex'), 16)
