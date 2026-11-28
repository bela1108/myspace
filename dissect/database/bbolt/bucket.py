from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from dissect.database.bbolt.bbolt import InodeBranch, InodeLeaf, Page
from dissect.database.bbolt.c_bbolt import BucketLeafFlag, PageFlag

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from typing_extensions import Self

    from dissect.database.bbolt.bbolt import Bbolt, Inode


class DiffError(ValueError):
    """Raised when a bucket subtree cannot be read unambiguously."""


class BucketPath(tuple[str, ...]):  # noqa: SLOT001 - tuple subclasses cannot have non-empty slots
    """A tuple of bucket names that also compares equal to its rendered string."""

    def __new__(cls, parts: Iterable[str] = (), sep: str = " ") -> Self:
        obj = super().__new__(cls, tuple(parts))
        obj.sep = sep
        return obj

    def __str__(self) -> str:
        return self.sep.join(self)

    def __repr__(self) -> str:
        return f"BucketPath({tuple(self)!r}, sep={self.sep!r})"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return str(self) == other
        return super().__eq__(other)

    __hash__ = tuple.__hash__

    @property
    def parts(self) -> tuple[str, ...]:
        return tuple(self)


@dataclass(slots=True)
class PageRef:
    """A verifiable reference to one page on disk.

    ``pxid`` is the bbolt page identifier (``pgid``). Inline buckets live inside
    a parent leaf value, so their page identifier is zero and ``offset`` points at
    the inline page header.
    """

    pgid: int
    offset: int
    flags: int
    count: int
    overflow: int = 0
    inline: bool = False
    parent_pgid: int | None = None
    container_pgid: int | None = None
    container_offset: int | None = None
    raw_size: int = 0
    used_size: int = 0
    digest: str = ""
    raw_digest: str = ""
    structure_digest: str = ""

    @property
    def page_id(self) -> int:
        return self.pgid

    @property
    def ref(self) -> str:
        return f"{'inline@' if self.inline else 'pgid='}{self.pgid}@0x{self.offset:x}"

    @property
    def kind(self) -> str:
        if self.inline:
            return "inline"
        if self.flags == PageFlag.Branch:
            return "branch"
        if self.flags == PageFlag.Leaf:
            return "leaf"
        return f"page-{self.flags}"

    def verify(self, db: Bbolt) -> bool:
        return verify_page_ref(db, self)

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]

    def as_dict(self) -> dict[str, Any]:
        return {
            "pgid": self.pgid,
            "page_id": self.pgid,
            "offset": self.offset,
            "flags": self.flags,
            "count": self.count,
            "overflow": self.overflow,
            "inline": self.inline,
            "parent_pgid": self.parent_pgid,
            "container_pgid": self.container_pgid,
            "container_offset": self.container_offset,
            "raw_size": self.raw_size,
            "used_size": self.used_size,
            "digest": self.digest,
            "raw_digest": self.raw_digest,
            "structure_digest": self.structure_digest,
            "kind": self.kind,
        }


@dataclass(slots=True)
class BucketEntry:
    """One direct entry in a bucket page."""

    key: bytes
    value: bytes | None
    is_bucket: bool
    flags: int
    page_ref: PageRef
    inode_offset: int
    key_offset: int
    value_offset: int
    child: BucketInfo | None = None

    @property
    def key_name(self) -> str:
        return self.key.decode("utf-8", "surrogateescape")

    @property
    def key_length(self) -> int:
        return len(self.key)

    @property
    def value_length(self) -> int:
        return len(self.value or b"")


@dataclass(slots=True)
class BucketInfo:
    """A bucket subtree read from one snapshot."""

    path: BucketPath
    root_pgid: int
    root_offset: int
    inline: bool = False
    sequence: int = 0
    container_pgid: int | None = None
    container_offset: int | None = None
    root: PageRef | None = None
    entries: list[BucketEntry] = field(default_factory=list)
    children: list[BucketInfo] = field(default_factory=list)
    pages: list[PageRef] = field(default_factory=list)
    content_hash: str = ""
    graph_hash: str = ""
    readable: bool = True
    error: str | None = None
    sep: str = " "

    @property
    def name(self) -> str:
        return self.path[-1] if self.path else ""

    @property
    def pgid(self) -> int:
        return self.root_pgid

    @property
    def bucket(self) -> str:
        return str(self.path)

    @property
    def path_str(self) -> str:
        return str(self.path)

    @property
    def keys(self) -> list[str]:
        return [entry.key_name for entry in self.entries]

    key_names = keys

    @property
    def value_keys(self) -> list[str]:
        return [entry.key_name for entry in self.entries if not entry.is_bucket]

    @property
    def bucket_keys(self) -> list[str]:
        return [entry.key_name for entry in self.entries if entry.is_bucket]

    @property
    def key_count(self) -> int:
        return len(self.value_keys)

    @property
    def entry_count(self) -> int:
        return len(self.entries)

    @property
    def page_count(self) -> int:
        return len(self.pages)

    @property
    def subtree_pages(self) -> list[PageRef]:
        pages = list(self.pages)
        for child in self.children:
            pages.extend(child.subtree_pages)
        return pages

    @property
    def page_ids(self) -> list[int]:
        return [ref.pgid for ref in self.pages]

    @property
    def page_refs(self) -> list[str]:
        return [ref.ref for ref in self.pages]

    @property
    def page_references(self) -> list[str]:
        return self.page_refs

    @property
    def refs(self) -> tuple[PageRef, ...]:
        return tuple(self.pages)

    def get(self, key: str) -> BucketEntry | None:
        for entry in self.entries:
            if entry.key_name == key:
                return entry
        return None

    def get_value(self, key: str, *, decode: bool = False) -> bytes | str | None:
        entry = self.get(key)
        if entry is None or entry.is_bucket or entry.value is None:
            return None
        return entry.value.decode("utf-8", "surrogateescape") if decode else entry.value

    def verify_pages(self, db: Bbolt) -> bool:
        return all(ref.verify(db) for ref in self.pages)

    def __getitem__(self, key: str) -> Any:
        if key == "items":
            return self.as_dict(include_values=True)["items"]
        return self.as_dict()[key]

    def as_dict(self, *, include_values: bool = False) -> dict[str, Any]:
        result: dict[str, Any] = {
            "path": str(self.path),
            "path_parts": list(self.path),
            "name": self.name,
            "root_pgid": self.root_pgid,
            "root_offset": self.root_offset,
            "inline": self.inline,
            "sequence": self.sequence,
            "container_pgid": self.container_pgid,
            "container_offset": self.container_offset,
            "readable": self.readable,
            "error": self.error,
            "content_hash": self.content_hash,
            "graph_hash": self.graph_hash,
            "entries": len(self.entries),
            "keys": len(self.value_keys),
            "buckets": len(self.children),
            "pages": [ref.as_dict() for ref in self.pages],
        }
        if include_values:
            result["items"] = [
                {
                    "key": entry.key_name,
                    "bucket": entry.is_bucket,
                    "value": entry.value.hex() if entry.value is not None and not entry.is_bucket else None,
                    "page_pgid": entry.page_ref.pgid,
                    "inode_offset": entry.inode_offset,
                    "key_offset": entry.key_offset,
                    "value_offset": entry.value_offset,
                }
                for entry in self.entries
            ]
        return result


class BucketCollection(list[BucketInfo]):
    """A list of buckets with lookup by path."""

    def __init__(self, iterable: Iterable[BucketInfo] = (), *, sep: str = " ") -> None:
        super().__init__(iterable)
        self.sep = sep

    @staticmethod
    def _wanted(path: str | bytes | Iterable[str | bytes], sep: str) -> tuple[str, ...]:
        if isinstance(path, bytes):
            return (path.decode("utf-8", "surrogateescape"),)
        if isinstance(path, str):
            return tuple(path.split(sep)) if path else ()
        return tuple(part.decode("utf-8", "surrogateescape") if isinstance(part, bytes) else part for part in path)

    def get(self, path: str | bytes | Iterable[str | bytes], default: Any = None) -> BucketInfo | Any:
        wanted = self._wanted(path, self.sep)
        for bucket in self:
            if tuple(bucket.path) == wanted:
                return bucket
        return default

    def __getitem__(self, item: int | slice | str | bytes | tuple[str, ...]) -> BucketInfo | Any:
        if isinstance(item, (str, bytes, tuple)):
            bucket = self.get(item)
            if bucket is None:
                raise KeyError(item)
            return bucket
        return super().__getitem__(item)

    @property
    def paths(self) -> list[str]:
        return [str(bucket.path) for bucket in self]

    def keys(self) -> list[str]:
        return self.paths

    def values(self) -> list[BucketInfo]:
        return list(self)

    def items(self) -> list[tuple[str, BucketInfo]]:
        return [(str(bucket.path), bucket) for bucket in self]


@dataclass(slots=True, frozen=True)
class SnapshotInfo:
    """Identity of one bbolt snapshot file."""

    path: str | None
    txid: int
    pgid: int
    root_pgid: int
    page_size: int
    page_count: int
    version: int
    meta_index: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "txid": self.txid,
            "pgid": self.pgid,
            "root_pgid": self.root_pgid,
            "page_size": self.page_size,
            "page_count": self.page_count,
            "version": self.version,
            "meta_index": self.meta_index,
        }


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _read_bytes(db: Bbolt, offset: int, size: int) -> bytes:
    db.fh.seek(offset)
    return db.fh.read(size)


def _page_raw_size(page: Page) -> int:
    return (1 + page.overflow) * page.db.page_size


def _page_used_size(page: Page, inodes: list[Inode]) -> int:
    size = page.page.size + page.count * 16
    for inode in inodes:
        size += inode.element.ksize
        if isinstance(inode, InodeLeaf):
            size += inode.element.vsize
    return size


def _raw_digest(raw: bytes) -> str:
    # Page identifiers move when bbolt rewrites a tree. They are reported
    # separately, but are not part of the content digest.
    if len(raw) >= 8:
        raw = b"\x00" * 8 + raw[8:]
    return _sha256(raw)


@dataclass(slots=True)
class _PageNode:
    page: Page
    ref: PageRef
    inodes: list[Inode]
    children: list[_PageNode] = field(default_factory=list)


def _walk_page(
    db: Bbolt,
    page: Page,
    seen: set[tuple[str, int]],
    *,
    parent_pgid: int | None = None,
    inline: bool = False,
    container_pgid: int | None = None,
    container_offset: int | None = None,
) -> _PageNode:
    identity = ("inline", page.offset) if inline else ("pgid", page.pgid)
    if identity in seen:
        raise DiffError(f"page {identity[1]} is referenced more than once in the same bucket subtree")
    seen.add(identity)

    if page.flags == PageFlag.Leaf:
        inodes: list[Inode] = [page.inode(index) for index in range(page.count)]
    elif page.flags == PageFlag.Branch:
        inodes = [page.inode(index) for index in range(page.count)]
    elif page.flags == 0 and page.count == 0:
        inodes = []
    else:
        raise DiffError(f"unexpected page flags {page.flags} at pgid {page.pgid}")

    used_size = _page_used_size(page, inodes)
    raw_size = used_size if inline else _page_raw_size(page)
    raw = _read_bytes(db, page.offset, raw_size)
    if len(raw) != raw_size:
        raise DiffError(f"page at offset 0x{page.offset:x} is truncated")

    ref = PageRef(
        pgid=page.pgid,
        offset=page.offset,
        flags=int(page.flags),
        count=page.count,
        overflow=page.overflow,
        inline=inline,
        parent_pgid=parent_pgid,
        container_pgid=container_pgid,
        container_offset=container_offset,
        raw_size=raw_size,
        used_size=used_size,
        digest=_raw_digest(raw),
        raw_digest=_sha256(raw),
    )
    node = _PageNode(page=page, ref=ref, inodes=inodes)

    if page.flags == PageFlag.Branch:
        for branch in inodes:
            if not isinstance(branch, InodeBranch):
                raise DiffError(f"branch page {page.pgid} yielded a non-branch inode")
            child_page = Page(db, branch.pgid)
            node.children.append(_walk_page(db, child_page, seen, parent_pgid=page.pgid))

    ref.structure_digest = _structure_digest(node)
    return node


def _structure_digest(node: _PageNode) -> str:
    entries: list[Any] = []
    if node.ref.flags == PageFlag.Branch:
        for index, branch in enumerate(node.inodes):
            entries.append([branch.key_bytes.hex(), _structure_digest(node.children[index])])
    else:
        for inode in node.inodes:
            if not isinstance(inode, InodeLeaf):
                raise DiffError("leaf page yielded a non-leaf inode")
            if inode.flags & BucketLeafFlag:
                entries.append([inode.key_bytes.hex(), "bucket"])
            else:
                entries.append([inode.key_bytes.hex(), "value", inode.value.hex()])
    return _sha256(
        _canonical(
            {
                "inline": node.ref.inline,
                "flags": node.ref.flags,
                "count": node.ref.count,
                "overflow": node.ref.overflow,
                "entries": entries,
            }
        )
    )


def _page_graph(node: _PageNode) -> dict[str, Any]:
    entries: list[Any] = []
    if node.ref.flags == PageFlag.Branch:
        for index, branch in enumerate(node.inodes):
            entries.append([branch.key_bytes.hex(), _page_graph(node.children[index])])
    else:
        for inode in node.inodes:
            if not isinstance(inode, InodeLeaf):
                raise DiffError("leaf page yielded a non-leaf inode")
            if inode.flags & BucketLeafFlag:
                entries.append([inode.key_bytes.hex(), "bucket"])
            else:
                entries.append([inode.key_bytes.hex(), "value", inode.value.hex()])
    return {
        "inline": node.ref.inline,
        "flags": node.ref.flags,
        "count": node.ref.count,
        "overflow": node.ref.overflow,
        "entries": entries,
    }


def _leaf_nodes(node: _PageNode) -> Iterator[_PageNode]:
    if node.ref.flags == PageFlag.Leaf:
        yield node
    for child in node.children:
        yield from _leaf_nodes(child)


def _content_hash(bucket: BucketInfo, entries: list[BucketEntry]) -> str:
    payload: list[Any] = []
    for entry in sorted(entries, key=lambda item: (item.key, item.is_bucket)):
        if entry.is_bucket:
            payload.append(["bucket", entry.key.hex(), entry.child.content_hash if entry.child else ""])
        else:
            payload.append(["value", entry.key.hex(), (entry.value or b"").hex()])
    return _sha256(_canonical(payload))


def _graph_hash(bucket: BucketInfo, page_nodes: list[_PageNode]) -> str:
    return _sha256(
        _canonical(
            {
                "inline": bucket.inline,
                "pages": [_page_graph(node) for node in page_nodes],
                "children": [[entry.key.hex(), entry.child.graph_hash] for entry in bucket.entries if entry.is_bucket],
            }
        )
    )


def _u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _inline_page(value: bytes) -> tuple[int, bool]:
    """Return ``(page_offset_from_value, inline)`` for a bucket leaf value."""
    if len(value) >= 32 and value.startswith(16 * b"\x00") and _u16(value, 16 + 8) in (PageFlag.Leaf, PageFlag.Branch):
        # Some producers keep a zeroed bucket header before the inline page.
        return 16, True
    if len(value) >= 18 and _u64(value, 0) == 0 and _u16(value, 8) in (PageFlag.Leaf, PageFlag.Branch):
        # Native bbolt inline page: page id zero, then the page header.
        return 0, True
    return 0, False


def _read_child_bucket(
    db: Bbolt,
    inode: InodeLeaf,
    path: BucketPath,
    path_bytes: tuple[bytes, ...],
    seen: set[tuple[str, int]],
) -> BucketInfo:
    value = inode.value
    offset, inline = _inline_page(value)
    root = _u64(value, 0) if len(value) >= 8 else 0
    sequence = _u64(value, 8) if len(value) >= 16 and (not inline or offset == 16) else 0

    if inline:
        page_offset = inode._value_offset + offset
        page = Page(db, 0, page_offset)
        return _build_bucket(
            db,
            page,
            path,
            path_bytes,
            root_pgid=0,
            root_offset=page_offset,
            sequence=sequence,
            inline=True,
            container_pgid=inode.page.pgid,
            container_offset=inode._value_offset,
            seen=seen,
        )

    if root:
        page = Page(db, root)
        return _build_bucket(
            db,
            page,
            path,
            path_bytes,
            root_pgid=root,
            root_offset=root * db.page_size,
            sequence=sequence,
            inline=False,
            container_pgid=inode.page.pgid,
            container_offset=inode._value_offset,
            seen=seen,
        )

    return BucketInfo(
        path=path,
        root_pgid=0,
        root_offset=0,
        inline=False,
        sequence=sequence,
        container_pgid=inode.page.pgid,
        container_offset=inode._value_offset,
        sep=path.sep,
    )


def _build_bucket(
    db: Bbolt,
    page: Page | None,
    path: BucketPath,
    path_bytes: tuple[bytes, ...],
    *,
    root_pgid: int,
    root_offset: int,
    sequence: int = 0,
    inline: bool = False,
    container_pgid: int | None = None,
    container_offset: int | None = None,
    seen: set[tuple[str, int]] | None = None,
) -> BucketInfo:
    bucket = BucketInfo(
        path=path,
        root_pgid=root_pgid,
        root_offset=root_offset,
        inline=inline,
        sequence=sequence,
        container_pgid=container_pgid,
        container_offset=container_offset,
        sep=path.sep,
    )
    if page is None:
        bucket.content_hash = _content_hash(bucket, [])
        bucket.graph_hash = _sha256(_canonical({"inline": inline, "pages": [], "children": []}))
        return bucket

    seen = seen if seen is not None else set()
    try:
        root_node = _walk_page(
            db,
            page,
            seen,
            inline=inline,
            container_pgid=container_pgid,
            container_offset=container_offset,
        )
    except Exception as exc:
        bucket.readable = False
        bucket.error = f"{type(exc).__name__}: {exc}"
        bucket.content_hash = ""
        bucket.graph_hash = ""
        return bucket

    bucket.root = root_node.ref
    page_nodes: list[_PageNode] = []

    def collect(node: _PageNode) -> None:
        page_nodes.append(node)
        bucket.pages.append(node.ref)
        for child in node.children:
            collect(child)

    collect(root_node)

    for leaf_node in _leaf_nodes(root_node):
        for inode in leaf_node.inodes:
            if not isinstance(inode, InodeLeaf):
                continue
            key_bytes = inode.key_bytes
            key_name = key_bytes.decode("utf-8", "surrogateescape")
            key_offset = inode.offset + inode.element.pos
            entry = BucketEntry(
                key=key_bytes,
                value=None if inode.flags & BucketLeafFlag else inode.value,
                is_bucket=bool(inode.flags & BucketLeafFlag),
                flags=inode.flags,
                page_ref=leaf_node.ref,
                inode_offset=inode.offset,
                key_offset=key_offset,
                value_offset=inode._value_offset,
            )
            if entry.is_bucket:
                child_path = BucketPath((*path, key_name), sep=path.sep)
                try:
                    child = _read_child_bucket(db, inode, child_path, (*path_bytes, key_bytes), seen)
                except Exception as exc:
                    child = BucketInfo(
                        path=child_path,
                        root_pgid=0,
                        root_offset=0,
                        readable=False,
                        error=f"{type(exc).__name__}: {exc}",
                        sep=path.sep,
                    )
                entry.child = child
                bucket.children.append(child)
            bucket.entries.append(entry)

    if any(not child.readable for child in bucket.children):
        bucket.readable = False
        bucket.error = "one or more child buckets could not be read completely"

    bucket.content_hash = _content_hash(bucket, bucket.entries)
    bucket.graph_hash = _graph_hash(bucket, page_nodes)
    return bucket


def snapshot_info(db: Bbolt, meta_index: int = 0) -> SnapshotInfo:
    size = db.fh.seek(0, 2)
    page_count = (size + db.page_size - 1) // db.page_size
    return SnapshotInfo(
        path=str(db.path) if db.path else None,
        txid=int(db.meta.txid),
        pgid=int(db.meta.pgid),
        root_pgid=int(db.meta.root.root),
        page_size=db.page_size,
        page_count=page_count,
        version=db.version,
        meta_index=meta_index,
    )


def build_bucket_tree(db: Bbolt, *, sep: str = " ") -> BucketInfo:
    """Read the complete bucket tree of a snapshot."""
    root_pgid = int(db.meta.root.root)
    root_page = Page(db, root_pgid)
    return _build_bucket(
        db,
        root_page,
        BucketPath((), sep=sep),
        (),
        root_pgid=root_pgid,
        root_offset=root_pgid * db.page_size,
        sequence=int(db.meta.root.sequence),
    )


def flatten_buckets(root: BucketInfo, *, include_root: bool = False) -> Iterator[BucketInfo]:
    if include_root:
        yield root
    for child in root.children:
        yield child
        yield from flatten_buckets(child)


def verify_page_ref(db: Bbolt, ref: PageRef) -> bool:
    """Re-read a page and check its content digest against the reference."""
    size = ref.used_size if ref.inline else ref.raw_size
    if size <= 0:
        size = ref.used_size or ref.raw_size
    if size <= 0 or ref.offset + size > db.fh.seek(0, 2):
        return False
    raw = _read_bytes(db, ref.offset, size)
    return (
        len(raw) == size and _raw_digest(raw) == ref.digest and (not ref.raw_digest or _sha256(raw) == ref.raw_digest)
    )
