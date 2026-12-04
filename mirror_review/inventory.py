"""Read a bbolt export into a bucket-path / record-identity inventory.

Everything here goes through :mod:`dissect.database.bbolt`
(:class:`~dissect.database.bbolt.bbolt.Bbolt`, :class:`~dissect.database.bbolt.bbolt.Page`
and the ``c_bbolt`` structures). The inventory keeps two independent locators
for every fact:

- the logical bucket path (e.g. ``platform/audit/events``) and record key;
- physical page evidence (pgid, page offset, leaf element index/offset,
  key/value offsets and sizes) so any correspondence can be chased back to the
  exact bytes in the export.

Record identity is a length-framed SHA-256 over ``(key, value)`` so that key
name alone can never cause a false merge.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from dissect.database.bbolt import Bbolt
from dissect.database.bbolt.bbolt import Page
from dissect.database.bbolt.c_bbolt import BucketLeafFlag, PageFlag, c_bbolt

RECORD_IDENTITY_DOMAIN = b"mirror-review/bbolt-record-v1"
BUCKET_FINGERPRINT_DOMAIN = b"mirror-review/bbolt-bucket-v1"
VALUE_PREVIEW_LIMIT = 160


def record_identity(key: bytes, value: bytes) -> str:
    """Stable content identity of a single ``(key, value)`` record."""
    digest = hashlib.sha256()
    digest.update(RECORD_IDENTITY_DOMAIN)
    digest.update(len(key).to_bytes(8, "little"))
    digest.update(key)
    digest.update(len(value).to_bytes(8, "little"))
    digest.update(value)
    return digest.hexdigest()


def bucket_fingerprint(record_identities: list[str]) -> str:
    """Order-independent fingerprint of a bucket's direct record set."""
    digest = hashlib.sha256()
    digest.update(BUCKET_FINGERPRINT_DOMAIN)
    for identity in sorted(record_identities):
        digest.update(identity.encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_display(key: bytes) -> str | None:
    try:
        return key.decode("utf-8")
    except UnicodeDecodeError:
        return None


def value_preview(value: bytes) -> str | None:
    try:
        text = value.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) > VALUE_PREVIEW_LIMIT:
        return text[:VALUE_PREVIEW_LIMIT] + "..."
    return text


@dataclass
class RecordInfo:
    key: bytes
    value: bytes
    identity: str
    evidence: dict

    def to_dict(self) -> dict:
        return {
            "key": key_display(self.key) or self.key.hex(),
            "key_encoding": "utf-8" if key_display(self.key) is not None else "hex",
            "key_hex": self.key.hex(),
            "key_size": len(self.key),
            "value_size": len(self.value),
            "value_sha256": sha256_bytes(self.value),
            "value_preview": value_preview(self.value),
            "identity": self.identity,
            "evidence": dict(self.evidence),
        }


@dataclass
class BucketInfo:
    role: str
    path: tuple[str, ...]
    root_pgid: int
    root_offset: int
    root_flags: int
    fingerprint: str
    records: list[RecordInfo] = field(default_factory=list)
    declaration: dict | None = None
    root_page_evidence: dict = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.path[-1] if self.path else "<root>"

    @property
    def path_text(self) -> str:
        return "/".join(self.path) if self.path else "/"

    def records_by_key(self) -> dict[bytes, RecordInfo]:
        return {record.key: record for record in self.records}

    def to_dict(self, *, include_records: bool = True) -> dict:
        result = {
            "role": self.role,
            "path": list(self.path),
            "path_text": self.path_text,
            "name": self.name,
            "record_count": len(self.records),
            "fingerprint": self.fingerprint,
            "root_pgid": self.root_pgid,
            "root_offset": self.root_offset,
            "root_flags": self.root_flags,
            "root_page": dict(self.root_page_evidence),
            "declaration": dict(self.declaration) if self.declaration else None,
        }
        if include_records:
            result["records"] = [record.to_dict() for record in self.records]
        return result


@dataclass
class Inventory:
    role: str
    source_path: str
    file_size: int
    file_sha256: str
    meta: dict
    pages: list[dict]
    buckets: list[BucketInfo]

    def bucket_by_path(self, path: tuple[str, ...] | list[str]) -> BucketInfo | None:
        target = tuple(path)
        for bucket in self.buckets:
            if bucket.path == target:
                return bucket
        return None

    def to_dict(self) -> dict:
        return {
            "role": self.role,
            "source_path": self.source_path,
            "file_size": self.file_size,
            "file_sha256": self.file_sha256,
            "meta": dict(self.meta),
            "pages": list(self.pages),
            "buckets": [bucket.to_dict() for bucket in self.buckets],
        }


def _inode_evidence(leaf_page: Page, index: int, inode) -> dict:
    return {
        "page_pgid": leaf_page.pgid,
        "page_offset": leaf_page.offset,
        "page_flags": int(leaf_page.flags),
        "element_index": index,
        "element_offset": inode.offset,
        "element_flags": int(inode.flags or 0),
        "element_pos": int(inode.element.pos),
        "key_offset": inode.offset + int(inode.element.pos),
        "key_size": int(inode.element.ksize),
        "value_offset": int(inode._value_offset),
        "value_size": int(inode.element.vsize),
    }


def _iter_leaf_inodes(page: Page):
    """Yield ``(actual_leaf_page, index, InodeLeaf)`` for a bucket root tree."""
    if page.flags == PageFlag.Leaf:
        for index in range(page.count):
            yield page, index, page.inode(index)
    elif page.flags == PageFlag.Branch:
        for index in range(page.count):
            branch = page.inode(index)
            child_page = Page(page.db, branch.pgid)
            yield from _iter_leaf_inodes(child_page)
    else:
        raise NotImplementedError(f"unsupported bbolt page flags {page.flags!r} at pgid {page.pgid}")


def _read_key_bytes(db: Bbolt, evidence: dict) -> bytes:
    db.fh.seek(evidence["key_offset"])
    return db.fh.read(evidence["key_size"])


def _scan_pages(db: Bbolt, file_size: int) -> list[dict]:
    pages: list[dict] = []
    pgid = 0
    while pgid * db.page_size < file_size:
        offset = pgid * db.page_size
        db.fh.seek(offset)
        header = c_bbolt.Page(db.fh)
        try:
            flags_name = PageFlag(header.flags).name
        except ValueError:
            flags_name = f"UNKNOWN_{int(header.flags)}"
        pages.append(
            {
                "pgid": pgid,
                "offset": offset,
                "header_id": int(header.id),
                "flags": int(header.flags),
                "flags_name": flags_name,
                "count": int(header.count),
                "overflow": int(header.overflow),
            }
        )
        pgid += 1 + int(header.overflow)
    return pages


def _collect_bucket(
    db: Bbolt,
    role: str,
    path: tuple[str, ...],
    root_page: Page,
    declaration: dict | None,
    buckets: list[BucketInfo],
) -> None:
    records: list[RecordInfo] = []
    child_buckets: list[tuple[str, bytes, dict, int, int, bool]] = []

    for leaf_page, index, inode in _iter_leaf_inodes(root_page):
        evidence = _inode_evidence(leaf_page, index, inode)
        key_bytes = _read_key_bytes(db, evidence)
        if int(inode.flags or 0) & BucketLeafFlag:
            child_name = key_display(key_bytes) or key_bytes.hex()
            is_inline = inode.value.startswith(16 * b"\x00") and len(inode.value) > 16
            if is_inline:
                child_pgid = 0
                child_offset = int(inode._value_offset) + 0x10
            else:
                child_pgid = int(c_bbolt.InBucket(inode.value).root)
                child_offset = child_pgid * db.page_size
            child_buckets.append((child_name, key_bytes, evidence, child_pgid, child_offset, is_inline))
        else:
            records.append(
                RecordInfo(
                    key=key_bytes,
                    value=bytes(inode.value),
                    identity=record_identity(key_bytes, bytes(inode.value)),
                    evidence=evidence,
                )
            )

    records.sort(key=lambda record: record.key)
    fingerprint = bucket_fingerprint([record.identity for record in records])
    buckets.append(
        BucketInfo(
            role=role,
            path=path,
            root_pgid=root_page.pgid,
            root_offset=root_page.offset,
            root_flags=int(root_page.flags),
            fingerprint=fingerprint,
            records=records,
            declaration=declaration,
            root_page_evidence={
                "pgid": root_page.pgid,
                "offset": root_page.offset,
                "flags": int(root_page.flags),
                "count": root_page.count,
            },
        )
    )

    for child_name, _key_bytes, evidence, child_pgid, child_offset, is_inline in child_buckets:
        if is_inline:
            child_root = Page(db, 0, child_offset)
        else:
            child_root = Page(db, child_pgid)
        _collect_bucket(
            db,
            role,
            path + (child_name,),
            child_root,
            dict(evidence),
            buckets,
        )


def build_inventory(source: str | Path, *, role: str) -> Inventory:
    """Open a bbolt export with the dissect reader and build its inventory."""
    source_path = Path(source)
    file_bytes = source_path.read_bytes()
    file_size = len(file_bytes)
    file_digest = sha256_bytes(file_bytes)

    with source_path.open("rb") as fh:
        db = Bbolt(fh)
        meta = {
            "magic": f"0x{db.meta.magic:08x}",
            "version": int(db.version),
            "page_size": int(db.page_size),
            "txid": int(db.meta.txid),
            "root_root_pgid": int(db.meta.root.root),
            "root_sequence": int(db.meta.root.sequence),
            "freelist_pgid": int(db.meta.freelist),
            "next_pgid": int(db.meta.pgid),
            "checksum": int(db.meta.checksum),
        }
        pages = _scan_pages(db, file_size)

        buckets: list[BucketInfo] = []
        root_declaration = {
            "kind": "meta-root",
            "meta_page_pgid": 0,
            "meta_page_offset": 0,
            "root_pgid": int(db.meta.root.root),
        }
        _collect_bucket(db, role, (), db.root, root_declaration, buckets)

    return Inventory(
        role=role,
        source_path=str(source_path),
        file_size=file_size,
        file_sha256=file_digest,
        meta=meta,
        pages=pages,
        buckets=buckets,
    )
