"""Stable target-tree export for LNK Shell Item ID lists.

The parser historically returned target items as a flat list.  Some items are
only partially understood (and some class types are completely unknown), so a
consumer needs a stable way to point back at the *original* ItemID even when a
newer parser cannot interpret every field.  The objects in this module keep
both views available:

* a stable ``index``/``node_index`` for every ItemID, including placeholders
  for unknown class types;
* the byte offset, byte size and SHA-256 digest of the original ItemID; and
* an optional nested view for shell items that really contain child items.

Nothing in here mutates the normal parser output.  ``TargetTree`` is an export
format, not a replacement for ``as_item()``.
"""

import hashlib
from datetime import datetime
from struct import pack
from struct import unpack

from LnkParse3.target.users_files_folder import UsersFilesFolder
from LnkParse3.target_factory import TargetFactory


__all__ = ["TargetNode", "TargetTree", "build_target_tree", "export_target_tree"]


UNKNOWN_CLASS_NAME = "Unknown"


def _peek_item_type(raw):
    if len(raw) < 3:
        return 0
    return unpack("<B", raw[2:3])[0]


def _as_int(value, default=0):
    if value is None:
        return default
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def _jsonable(value):
    if isinstance(value, datetime):
        return value.replace(microsecond=0).isoformat()
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


class _NodeSection(dict):
    """Mapping with read-only aliases for tree export consumers."""

    def __missing__(self, key):
        if key in {"tree", "items", "nodes"}:
            return self.get("nodes", [])
        raise KeyError(key)

    def __contains__(self, key):
        return key in {"tree", "items", "nodes"} or super().__contains__(key)


class TargetNode:
    """One ItemID in a target tree.

    ``index`` is the stable, pre-order node index of the whole export.  It is
    deliberately independent from ``children`` so that an unknown item still
    has an address even though no class-specific interpretation exists.
    """

    def __init__(
        self,
        index=0,
        item_index=0,
        item_type=0,
        class_name=UNKNOWN_CLASS_NAME,
        size=0,
        offset=0,
        raw=b"",
        data=None,
        level=0,
        path=None,
        parent_index=None,
        target=None,
        truncated=False,
    ):
        self.index = _as_int(index)
        self.item_index = _as_int(item_index)
        self.item_type = _as_int(item_type)
        self.class_name = class_name or UNKNOWN_CLASS_NAME
        self.size = _as_int(size)
        self.offset = _as_int(offset)
        self.raw = bytes(raw)
        self.data = dict(data or {})
        self.level = _as_int(level)
        self.path = list(path) if path is not None else [self.item_index]
        self.parent_index = parent_index
        self.target = target
        self.truncated = bool(truncated)
        self.error = None
        self.children = []

    def __getitem__(self, key):
        return self.to_dict()[key]

    def get(self, key, default=None):
        return self.to_dict().get(key, default)

    def keys(self):
        return self.to_dict().keys()

    def items(self):
        return self.to_dict().items()

    def values(self):
        return self.to_dict().values()

    @property
    def node_index(self):
        return self.index

    @property
    def node_id(self):
        return self.index

    @property
    def entry_index(self):
        return self.item_index

    @property
    def original_index(self):
        return self.item_index

    @property
    def type(self):
        return self.item_type

    @property
    def type_hex(self):
        return f"0x{self.item_type:02X}"

    @property
    def item_type_hex(self):
        return self.type_hex

    @property
    def known(self):
        return self.class_name != UNKNOWN_CLASS_NAME

    @property
    def placeholder(self):
        return not self.known

    @property
    def unknown(self):
        return not self.known

    @property
    def partial(self):
        if not self.known:
            return True
        # A class with only its name and size has no class-specific fields.
        return not bool(set(self.data) - {"class", "size", "item_type"})

    @property
    def raw_size(self):
        return len(self.raw)

    @property
    def raw_sha256(self):
        return _sha256(self.raw)

    @property
    def sha256(self):
        return self.raw_sha256

    @property
    def source_offset(self):
        return self.offset

    @property
    def source_size(self):
        return self.size

    @property
    def original(self):
        return self.raw

    def original_entry(self):
        """Return the original parsed target object, when one is available."""
        if self.target is not None:
            return self.target
        return self.raw

    def original_bytes(self):
        return self.raw

    def add_child(self, child):
        child.level = self.level + 1
        child.path = [*self.path, child.item_index]
        child.parent_index = self.index
        self.children.append(child)
        return child

    def to_dict(
        self, include_data=True, include_children=True, include_aliases=True, include_raw=True
    ):
        item = {
            "index": self.index,
            "item_index": self.item_index,
            "level": self.level,
            "path": list(self.path),
            "parent_index": self.parent_index,
            "item_type": self.item_type,
            "class": self.class_name,
            "known": self.known,
            "placeholder": self.placeholder,
            "unknown": self.unknown,
            "partial": self.partial,
            "size": self.size,
            "offset": self.offset,
            "raw_sha256": self.raw_sha256,
        }
        if include_aliases:
            item["node_index"] = self.index
            item["entry_index"] = self.item_index
            item["original_index"] = self.item_index
            item["type"] = self.item_type
            item["item_type_hex"] = self.type_hex
            item["raw_offset"] = self.offset
            item["raw_size"] = self.raw_size
            item["source_offset"] = self.offset
            item["source_size"] = self.size
        if include_data:
            item["data"] = _jsonable(dict(self.data))
        if include_children:
            item["children"] = [
                child.to_dict(
                    include_data=include_data,
                    include_children=include_children,
                    include_aliases=include_aliases,
                    include_raw=include_raw,
                )
                for child in self.children
            ]
        if include_raw:
            item["raw_hex"] = self.raw.hex()
        return item

    @classmethod
    def from_dict(cls, item, position=0, with_children=True):
        data = dict(item or {})
        metadata = {
            "index",
            "node_index",
            "original_index",
            "item_index",
            "entry_index",
            "level",
            "path",
            "parent_index",
            "item_type",
            "item_type_hex",
            "type",
            "class",
            "class_name",
            "name",
            "known",
            "placeholder",
            "unknown",
            "partial",
            "size",
            "offset",
            "raw_offset",
            "raw_size",
            "source_offset",
            "source_size",
            "raw_sha256",
            "raw_hex",
            "children",
            "truncated",
        }
        data_value = data.get("data", data.get("item"))
        if data_value is None:
            # Preserve class-specific fields from older report formats that
            # stored every item field at the top level.
            data_value = {key: value for key, value in data.items() if key not in metadata}
        class_name = data.get("class", data.get("class_name", data.get("name")))
        if isinstance(data_value, dict) and data_value.get("class"):
            class_name = class_name or data_value["class"]
        if not isinstance(data_value, dict):
            data_value = {}
        raw = b""
        if data.get("raw_hex"):
            try:
                raw = bytes.fromhex(data["raw_hex"])
            except ValueError:
                raw = b""
        node = cls(
            index=data.get("index", data.get("node_index", data.get("original_index", position))),
            item_index=data.get(
                "item_index",
                data.get("entry_index", data.get("index", data.get("node_index", position))),
            ),
            item_type=data.get("item_type", data.get("type", 0)),
            class_name=class_name or data_value.get("class") or UNKNOWN_CLASS_NAME,
            size=data.get("size", data.get("source_size", data.get("raw_size", len(raw)))),
            offset=data.get("offset", data.get("source_offset", data.get("raw_offset", 0))),
            raw=raw,
            data=data_value,
            level=data.get("level", 0),
            path=data.get("path"),
            parent_index=data.get("parent_index"),
            truncated=bool(data.get("truncated", False)),
        )
        if with_children:
            node.children = [
                cls.from_dict(child, position=index)
                for index, child in enumerate(data.get("children", []))
            ]
        return node


class TargetTree:
    """A stable, exportable view of a target ID list.

    ``nodes`` contains the top-level ItemIDs.  Iterating over the tree yields
    every node in pre-order, including nested items and unknown placeholders.
    """

    def __init__(self, nodes=None, base_offset=0):
        self.base_offset = int(base_offset)
        if isinstance(nodes, dict):
            built = TargetTree.from_dict(nodes, base_offset=base_offset)
            self.nodes = built.nodes
            self.base_offset = built.base_offset
            return
        if isinstance(nodes, (bytes, bytearray)):
            built = TargetTree.from_id_list(nodes, base_offset=base_offset)
            self.nodes = built.nodes
            self.base_offset = built.base_offset
            return
        if nodes is not None and hasattr(nodes, "targets") and not isinstance(nodes, (list, tuple)):
            nodes = TargetTree.from_lnk(nodes).nodes
        self.nodes = list(nodes or [])
        if self.nodes and all(isinstance(node, dict) for node in self.nodes):
            built = TargetTree.from_dict(self.nodes, base_offset=base_offset)
            self.nodes = built.nodes
            self.base_offset = built.base_offset
        elif self.nodes and not all(isinstance(node, TargetNode) for node in self.nodes):
            built = TargetTree.from_targets(self.nodes, base_offset=base_offset)
            self.nodes = built.nodes
            self.base_offset = built.base_offset

    def __call__(self):
        # Makes ``lnk.target_tree`` and ``lnk.target_tree()`` equally usable.
        return self

    def __iter__(self):
        return iter(self.nodes)

    def __len__(self):
        return len(self.nodes)

    def __getitem__(self, item):
        if isinstance(item, int):
            return self.nodes[item]
        return self.get_node(item)

    @property
    def roots(self):
        return self.nodes

    @property
    def flat_nodes(self):
        result = []

        def visit(node):
            result.append(node)
            for child in node.children:
                visit(child)

        for node in self.nodes:
            visit(node)
        return result

    def get_node(self, index):
        """Return a node by global node index or by a path such as ``"0.1"``."""
        if isinstance(index, (list, tuple)):
            path = [int(part) for part in index]
            for node in self.flat_nodes:
                if node.path == path:
                    return node
            return None
        try:
            numeric = int(index)
        except (TypeError, ValueError):
            return None
        for node in self.flat_nodes:
            if node.index == numeric:
                return node
        return None

    find = get_node
    lookup = get_node
    resolve = get_node
    by_index = get_node

    def original_entry(self, index):
        node = self.get_node(index)
        if node is None:
            return None
        return node.original_entry()

    def original_bytes(self, index):
        node = self.get_node(index)
        if node is None:
            return None
        return node.original_bytes()

    get_original = original_entry
    get_entry = original_entry
    entry_bytes = original_bytes

    def trace(self, index):
        node = self.get_node(index)
        if node is None:
            return None
        return {
            "index": node.index,
            "item_index": node.item_index,
            "path": list(node.path),
            "offset": node.offset,
            "size": node.size,
            "raw_sha256": node.raw_sha256,
            "raw_hex": node.raw.hex(),
        }

    def as_list(self, flat=True, **kwargs):
        nodes = self.flat_nodes if flat else self.nodes
        return [node.to_dict(**kwargs) for node in nodes]

    to_list = as_list

    def as_dict(self, **kwargs):
        return _NodeSection({"nodes": self.as_list(flat=False, **kwargs)})

    to_dict = as_dict

    def export(self, path=None, **kwargs):
        data = self.as_list(flat=False, **kwargs)
        if path is not None:
            import json

            with open(path, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2)
        return data

    def to_json(self, **kwargs):
        import json

        kwargs.setdefault("indent", 2)
        return json.dumps(self.as_list(flat=False), **kwargs)

    @classmethod
    def from_json(cls, text):
        import json

        return cls.from_dict(json.loads(text))

    @classmethod
    def from_dict(cls, data, base_offset=0):
        if isinstance(data, TargetTree):
            return data
        if isinstance(data, dict):
            for key in ("nodes", "tree", "items", "target_tree"):
                if key in data:
                    data = data[key]
                    break
            else:
                target = data.get("target")
                if isinstance(target, dict):
                    return cls.from_dict(target, base_offset=base_offset)
        if data is None:
            data = []
        data = list(data)
        # An exported flat list repeats nested children as top-level entries.
        # In that case, reconnect by parent/path instead of nesting them twice.
        flat_nodes = [
            TargetNode.from_dict(item, position=index, with_children=False)
            for index, item in enumerate(data)
        ]
        top_indexes = {node.index for node in flat_nodes}
        child_indexes = set()
        for item in data:
            for child in item.get("children", []) if isinstance(item, dict) else []:
                if isinstance(child, dict):
                    child_index = child.get("index", child.get("node_index"))
                    if child_index is not None:
                        child_indexes.add(child_index)

        if child_indexes & top_indexes:
            by_index = {node.index: node for node in flat_nodes}
            by_path = {tuple(node.path): node for node in flat_nodes}
            roots = []
            for node in flat_nodes:
                parent = by_index.get(node.parent_index)
                if parent is None and len(node.path) > 1:
                    parent = by_path.get(tuple(node.path[:-1]))
                if parent is not None and parent is not node:
                    parent.add_child(node)
                else:
                    roots.append(node)
            nodes = roots
        else:
            nodes = [TargetNode.from_dict(item, position=index) for index, item in enumerate(data)]

        tree = cls(nodes=nodes, base_offset=base_offset)
        tree._renumber_if_needed()
        return tree

    def _renumber_if_needed(self):
        used = [node.index for node in self.flat_nodes]
        if len(used) == len(set(used)):
            return
        for index, node in enumerate(self.flat_nodes):
            node.index = index
        # Repair parent links after renumbering.
        stack = [(node, None) for node in self.nodes]
        while stack:
            node, parent = stack.pop(0)
            node.parent_index = parent.index if parent is not None else None
            stack.extend((child, node) for child in node.children)

    @classmethod
    def from_targets(cls, targets, base_offset=None):
        """Build a tree from ``LnkTargets`` or another iterable of targets."""
        if targets is None:
            return cls(base_offset=base_offset or 0)

        if hasattr(targets, "iter_entries"):
            entries = list(targets.iter_entries())
            if base_offset is None:
                base_offset = getattr(targets, "base_offset", 0)
        else:
            entries = []
            offset = base_offset or 0
            for item_index, target in enumerate(targets):
                raw = getattr(target, "raw", None)
                if raw is None:
                    raw = getattr(target, "_raw", b"")
                try:
                    size = target.size()
                except Exception:
                    size = len(raw)
                entries.append((item_index, target, offset, raw[:size]))
                offset += size
            base_offset = base_offset or 0

        tree = cls(base_offset=base_offset or 0)

        def make_node(entry, item_index, index, path, parent=None):
            _, target, offset, raw = entry
            data = None
            error = None
            try:
                data = target.as_item()
            except Exception as exc:  # Preserve a placeholder if a target is only partly parsed.
                error = exc
                data = {"class": getattr(target, "name", UNKNOWN_CLASS_NAME)}
            data = dict(data or {})
            class_name = data.get("class", getattr(target, "name", UNKNOWN_CLASS_NAME))
            level = parent.level + 1 if parent is not None else len(path) - 1
            node_path = [*parent.path, item_index] if parent is not None else path
            node = TargetNode(
                index=index,
                item_index=item_index,
                item_type=_peek_item_type(raw),
                class_name=class_name,
                size=getattr(target, "item_size", None) or len(raw),
                offset=offset,
                raw=raw,
                data=data,
                level=level,
                path=node_path,
                target=target,
                truncated=bool(getattr(target, "truncated", False)),
            )
            node.error = error
            if parent is None:
                tree.nodes.append(node)
            else:
                parent.add_child(node)
            return node

        top_nodes = []
        for item_index, entry in enumerate(entries):
            # Top-level indexes always match the original IDList position.
            top_nodes.append(make_node(entry, item_index, item_index, [item_index]))

        next_index = len(top_nodes)

        def add_children(entry, parent):
            nonlocal next_index
            _, target, offset, raw = entry
            for child_entry, child_item_index in _nested_entries(target, raw, offset):
                child = make_node(child_entry, child_item_index, next_index, [], parent=parent)
                next_index += 1
                add_children(child_entry, child)

        for index, entry in enumerate(entries):
            add_children(entry, top_nodes[index])
        return tree

    @classmethod
    def from_lnk_targets(cls, targets, base_offset=None):
        return cls.from_targets(targets, base_offset=base_offset)

    @classmethod
    def from_lnk(cls, lnk, base_offset=None):
        return cls.from_targets(getattr(lnk, "targets", None), base_offset=base_offset)

    from_lnk_file = from_lnk

    @classmethod
    def from_id_list(cls, raw, cp=None, base_offset=0, has_size=None):
        """Build a tree from an IDList byte string.

        ``has_size=None`` accepts both a complete IDList (starting with the
        two-byte IDListSize) and a bare sequence of ItemIDs.  ``base_offset``
        is the offset of the IDListSize field in the source LNK when a size is
        present, otherwise the offset of the first ItemID.
        """
        from LnkParse3.lnk_targets import LnkTargets

        raw = bytes(raw or b"")
        if has_size is None:
            has_size = False
            if len(raw) >= 2:
                declared = unpack("<H", raw[:2])[0]
                has_size = declared + 2 == len(raw)
        if has_size:
            full = raw
        else:
            if len(raw) > 0xFFFF:
                raise ValueError("IDList is too large for a 16-bit IDListSize")
            full = pack("<H", len(raw)) + raw
            base_offset = base_offset - 2
        targets = LnkTargets(indata=full, cp=cp, base_offset=base_offset)
        return cls.from_targets(targets, base_offset=base_offset)

    @classmethod
    def from_shell_item_block(cls, block, cp=None):
        """Convenience for a ``SHELL_ITEM_IDENTIFIER_BLOCK`` extra-data object."""
        raw = block._raw  # noqa: SLF001 - block exposes no public raw accessor
        return cls.from_id_list(raw[8 : block.size()], cp=cp, base_offset=8)


def _nested_entries(target, raw, offset):
    """Yield real child ItemIDs that are embedded in a parent ItemID.

    Only shell items whose layout is understood can expose children.  Unknown
    or unimplemented items simply do not yield children; they still remain in
    the tree at their original level.
    """
    if isinstance(target, UsersFilesFolder):
        try:
            child_size = target.file_entry_size()
            child_raw = raw[2 + 8 :]
            if 0 < child_size <= len(child_raw):
                child_raw = child_raw[:child_size]
                child_class = TargetFactory(child_raw).target_class()
                if child_class:
                    child = child_class(indata=child_raw, cp=getattr(target, "cp", None))
                    child.item_size = child_size
                    child.offset = offset + 2 + 8
                    child.raw = child_raw
                    yield (0, child, child.offset, child_raw), 0
        except Exception:
            yield from ()


def export_target_tree(targets, base_offset=None, cp=None, has_size=None):
    """Module-level convenience wrapper used by small integrations."""
    if hasattr(targets, "targets"):
        return TargetTree.from_lnk(targets)
    if hasattr(targets, "iter_entries"):
        return TargetTree.from_targets(targets, base_offset=base_offset)
    if isinstance(targets, (bytes, bytearray)):
        return TargetTree.from_id_list(
            targets, cp=cp, base_offset=base_offset or 0, has_size=has_size
        )
    return TargetTree.from_targets(targets, base_offset=base_offset)


build_target_tree = export_target_tree
