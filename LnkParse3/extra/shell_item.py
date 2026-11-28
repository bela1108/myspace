import warnings
from struct import unpack

from LnkParse3.extra.lnk_extra_base import LnkExtraBase
from LnkParse3.lnk_targets import TargetFactory
from LnkParse3.target.unknown import Unknown


"""
------------------------------------------------------------------
|     0-7b     |     8-15b     |     16-23b     |     24-31b     |
------------------------------------------------------------------
|              <u_int32> BlockSize >= 0x0000000A                 |
------------------------------------------------------------------
|            <u_int32> BlockSignature == 0xA000000C              |
------------------------------------------------------------------
|                       <IDList> IDList                          |
------------------------------------------------------------------
"""


class ShellItem(LnkExtraBase):
    def name(self):
        return "SHELL_ITEM_IDENTIFIER_BLOCK"

    def _id_list(self):
        """ItemIDList (variable):
        An array of zero or more ItemID structures (section 2.2.2), which
        contains the item ID list. An IDList structure conforms to the
        following ABNF [RFC5234]:

            IDLIST = *ITEMID TERMINALID

        ------------------------------------------------------------------
        |     0-7b     |     8-15b     |     16-23b     |     24-31b     |
        ------------------------------------------------------------------
        |                       ItemIDList (variable)                    |
        ------------------------------------------------------------------
        |                             ...                                |
        |-----------------------------------------------------------------
        |         TerminalID           |
        --------------------------------
        """
        rest = self._raw[8 : self.size()]
        index = 0
        while rest:
            if len(rest) < 2:
                break

            item_size = unpack("<H", rest[:2])[0]
            if item_size == 0:
                break
            if item_size < 2:
                item_size = 2
            elif item_size > len(rest):
                item_size = len(rest)

            entry_raw = rest[:item_size]
            try:
                factory = TargetFactory(indata=entry_raw)
                target_class = factory.target_class()
                target = target_class(indata=entry_raw, cp=self.cp)
            except Exception:
                target = Unknown(indata=entry_raw, cp=self.cp)

            target.item_index = index
            target.node_index = index
            target.raw = entry_raw
            target.item_size = item_size

            rest = rest[item_size:]
            index += 1
            yield target

    def id_list(self):
        res = []
        for target in self._id_list():
            try:
                res.append(target.as_item())
            except Exception as e:
                # Keep the item in place; skipping it would shift indexes.
                msg = f"Error while parsing extra TargetID `{getattr(target, 'name', 'Unknown')}` ({e})"
                warnings.warn(msg)
                res.append(
                    {
                        "class": getattr(target, "name", "Unknown"),
                        "size": getattr(target, "item_size", 0),
                    }
                )
        return res

    def as_dict(self):
        tmp = super().as_dict()
        tmp["id_list"] = self.id_list()
        return tmp
