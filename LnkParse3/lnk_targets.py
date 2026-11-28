import warnings
from struct import unpack

from LnkParse3.target.unknown import Unknown
from LnkParse3.target_factory import TargetFactory


"""
LINKTARGET_IDLIST:
An optional LinkTargetIDList structure (section 2.2), which specifies the
target of the link. The presence of this structure is specified by the
HasLinkTargetIDList bit (LinkFlags section 2.1.1) in the ShellLinkHeader.

------------------------------------------------------------------
|     0-7b     |     8-15b     |     16-23b     |     24-31b     |
------------------------------------------------------------------
|         IDListSize           |         IDList (variable)       |
|-------------------------------                                 |
|                             ...                                |
------------------------------------------------------------------
"""


class LnkTargets:
    SIZE_OF_ID_LIST_SIZE = 2

    def __init__(self, indata=None, cp=None, base_offset=0):
        self._targets = {}
        self.cp = cp
        self._raw = indata
        # Offset of the IDListSize field in the enclosing LNK file.  This lets
        # callers map a parsed ItemID back to its exact source bytes.
        self.base_offset = base_offset or 0

        start = self.SIZE_OF_ID_LIST_SIZE
        end = self.size()
        self._raw_targets = self._raw[start:end]

    def __iter__(self):
        return self._id_lists()

    def size(self):
        """
        Including IDListSize section itself
        """
        return self.id_list_size() + self.SIZE_OF_ID_LIST_SIZE

    def id_list_size(self):
        """IDListSize (2 bytes):
        The size, in bytes, of the IDList field.
        """
        start, end = 0, self.SIZE_OF_ID_LIST_SIZE
        size = unpack("<H", self._raw[start:end])[0]
        return size

    def _id_lists(self):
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
        rest = self._raw_targets
        index = 0
        relative_offset = self.SIZE_OF_ID_LIST_SIZE
        while rest:
            if len(rest) < self.SIZE_OF_ID_LIST_SIZE:
                break

            item_size = unpack("<H", rest[: self.SIZE_OF_ID_LIST_SIZE])[0]
            if item_size == 0:
                # TerminalID.
                break

            truncated = False
            if item_size < self.SIZE_OF_ID_LIST_SIZE:
                # A malformed size must not make the parser loop forever.
                item_size = self.SIZE_OF_ID_LIST_SIZE
                truncated = True
            elif item_size > len(rest):
                item_size = len(rest)
                truncated = True

            entry_raw = rest[:item_size]
            target = self._parse_entry(entry_raw)
            target.item_index = index
            target.node_index = index
            target.offset = self.base_offset + relative_offset
            target.raw = entry_raw
            target.item_size = item_size
            target.type_indicator = entry_raw[2] if len(entry_raw) >= 3 else 0
            target.truncated = truncated

            rest = rest[item_size:]
            relative_offset += item_size
            index += 1
            yield target

    def _parse_entry(self, entry_raw):
        """Parse one ItemID, falling back to a placeholder on any error."""
        if len(entry_raw) < 3:
            target = Unknown(indata=entry_raw, cp=self.cp)
            target.error = ValueError("ItemID is too short to contain a class type")
            return target

        try:
            factory = TargetFactory(indata=entry_raw)
            target_class = factory.target_class()
        except Exception as exc:
            target = Unknown(indata=entry_raw, cp=self.cp)
            target.error = exc
            return target

        if not target_class:
            target = Unknown(indata=entry_raw, cp=self.cp)
            target.error = ValueError("No target class for this ItemID")
            return target

        try:
            return target_class(indata=entry_raw, cp=self.cp)
        except Exception as exc:
            target = Unknown(indata=entry_raw, cp=self.cp)
            target.error = exc
            return target

    def iter_entries(self):
        """Yield ``(item_index, target, offset, raw_bytes)`` for every ItemID."""
        for target in self:
            yield (
                target.item_index,
                target,
                target.offset,
                target.raw,
            )

    def _fallback_item(self, target):
        item_type = getattr(target, "type_indicator", None)
        if item_type is None:
            detector = getattr(target, "item_type", None)
            item_type = detector() if callable(detector) else detector
        item = {
            "class": getattr(target, "name", "Unknown"),
            "size": getattr(target, "item_size", 0),
            "item_type": item_type or 0,
        }
        return item

    def as_list(self):
        res = []
        for target in self:
            try:
                res.append(target.as_item())
            except Exception as e:
                # Never drop an ItemID: that would shift all later node
                # indexes and make report references ambiguous.
                msg = f"Error while parsing TargetID `{getattr(target, 'name', 'Unknown')}` ({e})"
                warnings.warn(msg)
                res.append(self._fallback_item(target))
        return res

    def as_indexed_list(self):
        """Return target items with their stable index and source location."""
        res = []
        for target in self:
            try:
                item = dict(target.as_item())
            except Exception as e:
                msg = f"Error while parsing TargetID `{getattr(target, 'name', 'Unknown')}` ({e})"
                warnings.warn(msg)
                item = self._fallback_item(target)
            item["index"] = target.item_index
            item["node_index"] = target.node_index
            item["item_type"] = getattr(target, "type_indicator", None)
            if item["item_type"] is None:
                detector = getattr(target, "item_type", None)
                item["item_type"] = detector() if callable(detector) else detector or 0
            item["offset"] = target.offset
            item["raw_size"] = len(target.raw)
            res.append(item)
        return res

    @property
    def target_tree(self):
        from LnkParse3.target_tree import TargetTree

        return TargetTree.from_targets(self)

    tree = target_tree

    def export_tree(self, **kwargs):
        return self.target_tree.as_list(**kwargs)


from LnkParse3.target_tree import TargetNode  # noqa: E402
from LnkParse3.target_tree import TargetTree  # noqa: E402


__all__ = ["LnkTargets", "TargetFactory", "TargetNode", "TargetTree"]
