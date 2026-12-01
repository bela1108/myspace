from struct import unpack

from LnkParse3.text_processor import TextProcessor


"""
------------------------------------------------------------------
|     0-7b     |     8-15b     |     16-23b     |     24-31b     |
------------------------------------------------------------------
|              <u_int32> BlockSize == 0x00000314                 |
------------------------------------------------------------------
"""


class LnkExtraBase:
    def __init__(self, indata=None, cp=None, encoding_evidence=None):
        self._raw = indata
        self.cp = cp
        self._field_prefix = None
        self.text_processor = TextProcessor(cp=cp, encoding_evidence=encoding_evidence)

    @property
    def field_prefix(self):
        return self._field_prefix or f"extra.{self.name()}"

    def set_field_prefix(self, prefix):
        self._field_prefix = prefix

    def size(self):
        start, end = 0, 4
        size = unpack("<I", self._raw[start:end])[0]
        return size

    def as_dict(self):
        return {
            "size": self.size(),
        }
