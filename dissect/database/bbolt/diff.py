from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, Literal

from dissect.database.bbolt.bbolt import Bbolt
from dissect.database.bbolt.bucket import (
    build_bucket_tree,
    flatten_buckets,
    snapshot_info,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from typing_extensions import Self

    from dissect.database.bbolt.bucket import BucketInfo, BucketPath, PageRef, SnapshotInfo


class DiffStatus(str, Enum):
    """Result of matching one bucket across two snapshots."""

    STRONG_EQUAL = "strong_equal"
    EQUAL = "equal"
    CHANGED = "changed"
    PENDING = "pending"
    MOVED = "moved"
    ONLY_LEFT = "only_left"
    ONLY_RIGHT = "only_right"
    UNVERIFIED = "unverified"

    def __str__(self) -> str:
        return self.value

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return other.lower() in (self.value, self.name.lower())
        return super().__eq__(other)

    __hash__ = str.__hash__


@dataclass(slots=True)
class ComparisonBasis:
    """What was compared, and the hashes observed on each side."""

    left_hash: str | None
    right_hash: str | None = None
    left_structure_hash: str | None = None
    right_structure_hash: str | None = None
    algorithm: str = "sha256"
    kind: str = "canonical-bucket-content"
    left_entries: int = 0
    right_entries: int = 0
    left_keys: tuple[str, ...] = ()
    right_keys: tuple[str, ...] = ()
    left_pages: int = 0
    right_pages: int = 0
    candidate_hashes: tuple[tuple[str, str], ...] = ()

    @property
    def method(self) -> str:
        return self.kind

    @property
    def left_content_hash(self) -> str | None:
        return self.left_hash

    @property
    def right_content_hash(self) -> str | None:
        return self.right_hash

    @property
    def content_equal(self) -> bool:
        return bool(self.left_hash) and bool(self.right_hash) and self.left_hash == self.right_hash

    @property
    def structure_equal(self) -> bool:
        return (
            bool(self.left_structure_hash)
            and bool(self.right_structure_hash)
            and self.left_structure_hash == self.right_structure_hash
        )

    @property
    def equal(self) -> bool:
        return self.content_equal

    @property
    def matches(self) -> bool:
        return self.content_equal

    @property
    def strong(self) -> bool:
        return self.content_equal and self.structure_equal

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "algorithm": self.algorithm,
            "left_hash": self.left_hash,
            "right_hash": self.right_hash,
            "left_structure_hash": self.left_structure_hash,
            "right_structure_hash": self.right_structure_hash,
            "content_equal": self.content_equal,
            "structure_equal": self.structure_equal,
            "left_entries": self.left_entries,
            "right_entries": self.right_entries,
            "left_keys": list(self.left_keys),
            "right_keys": list(self.right_keys),
            "left_pages": self.left_pages,
            "right_pages": self.right_pages,
            "candidate_hashes": [list(item) for item in self.candidate_hashes],
        }

    to_dict = as_dict

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]


@dataclass(slots=True)
class Candidate:
    """One bucket that could correspond to the anchor bucket."""

    bucket: BucketInfo
    score: int
    reason: str
    basis: ComparisonBasis
    side: Literal["left", "right"] = "right"

    @property
    def path(self) -> BucketPath:
        return self.bucket.path

    @property
    def path_str(self) -> str:
        return str(self.bucket.path)

    @property
    def pgid(self) -> int:
        return self.bucket.root_pgid

    @property
    def refs(self) -> tuple[PageRef, ...]:
        return self.bucket.refs

    @property
    def page_refs(self) -> list[str]:
        return self.bucket.page_refs

    @property
    def page_references(self) -> list[str]:
        return self.page_refs

    @property
    def content_hash(self) -> str:
        return self.bucket.content_hash

    def as_dict(self) -> dict[str, Any]:
        return {
            "side": self.side,
            "path": str(self.bucket.path),
            "score": self.score,
            "reason": self.reason,
            "pgid": self.bucket.root_pgid,
            "inline": self.bucket.inline,
            "content_hash": self.bucket.content_hash,
            "graph_hash": self.bucket.graph_hash,
            "pages": [ref.as_dict() for ref in self.bucket.pages],
            "basis": self.basis.as_dict(),
        }


@dataclass(slots=True)
class GraphEdge:
    """A paired hop in a bucket graph."""

    left: PageRef | None
    right: PageRef | None
    relation: str

    @property
    def left_pgid(self) -> int | None:
        return self.left.pgid if self.left else None

    @property
    def right_pgid(self) -> int | None:
        return self.right.pgid if self.right else None

    def as_dict(self) -> dict[str, Any]:
        return {
            "left": self.left.as_dict() if self.left else None,
            "right": self.right.as_dict() if self.right else None,
            "relation": self.relation,
        }


@dataclass(slots=True)
class GraphPath:
    """A verifiable left/right page graph for a strongly equal bucket."""

    left: tuple[PageRef, ...]
    right: tuple[PageRef, ...]
    edges: tuple[GraphEdge, ...]
    verified: bool
    left_graph_hash: str
    right_graph_hash: str

    def __iter__(self) -> Iterator[GraphEdge]:
        return iter(self.edges)

    def __len__(self) -> int:
        return len(self.edges)

    @property
    def pages(self) -> tuple[PageRef, ...]:
        return self.left + self.right

    @property
    def page_refs(self) -> list[str]:
        return [ref.ref for ref in self.pages]

    def verify(self, left_db: Bbolt | None = None, right_db: Bbolt | None = None) -> bool:
        if left_db is None or right_db is None:
            return self.verified
        left_ok = all(ref.verify(left_db) for ref in self.left)
        right_ok = all(ref.verify(right_db) for ref in self.right)
        paired_ok = all(
            edge.left is not None
            and edge.right is not None
            and edge.left.structure_digest == edge.right.structure_digest
            for edge in self.edges
        )
        return left_ok and right_ok and paired_ok and self.verified

    def as_text(self) -> str:
        lines = []
        for index, edge in enumerate(self.edges):
            left = f"{edge.left.kind} {edge.left.ref} count={edge.left.count}" if edge.left else "missing"
            right = f"{edge.right.kind} {edge.right.ref} count={edge.right.count}" if edge.right else "missing"
            lines.append(f"{index:02d} {edge.relation}: left[{left}] -> right[{right}]")
        return "\n".join(lines)

    def as_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "left_graph_hash": self.left_graph_hash,
            "right_graph_hash": self.right_graph_hash,
            "left_pages": [ref.as_dict() for ref in self.left],
            "right_pages": [ref.as_dict() for ref in self.right],
            "edges": [edge.as_dict() for edge in self.edges],
        }

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]


@dataclass(slots=True)
class BucketDiff:
    """One bucket-level diff record."""

    path: BucketPath
    status: DiffStatus
    basis: ComparisonBasis
    left: BucketInfo | None = None
    right: BucketInfo | None = None
    candidates: tuple[Candidate, ...] = ()
    graph: GraphPath | None = None
    note: str = ""
    sep: str = " "

    @property
    def path_str(self) -> str:
        return str(self.path)

    @property
    def path_parts(self) -> tuple[str, ...]:
        return tuple(self.path)

    @property
    def state(self) -> DiffStatus:
        return self.status

    @property
    def verdict(self) -> DiffStatus:
        return self.status

    @property
    def comparison(self) -> ComparisonBasis:
        return self.basis

    @property
    def comparison_basis(self) -> ComparisonBasis:
        return self.basis

    @property
    def reason(self) -> str:
        return self.note

    @property
    def pending(self) -> bool:
        return self.status == DiffStatus.PENDING

    @property
    def strong_equal(self) -> bool:
        return self.status == DiffStatus.STRONG_EQUAL

    @property
    def equal(self) -> bool:
        return self.status in (DiffStatus.STRONG_EQUAL, DiffStatus.EQUAL)

    @property
    def changed(self) -> bool:
        return self.status == DiffStatus.CHANGED

    @property
    def moved(self) -> bool:
        return self.status == DiffStatus.MOVED

    @property
    def only_left(self) -> bool:
        return self.status == DiffStatus.ONLY_LEFT

    @property
    def only_right(self) -> bool:
        return self.status == DiffStatus.ONLY_RIGHT

    @property
    def unverified(self) -> bool:
        return self.status == DiffStatus.UNVERIFIED

    @property
    def left_pages(self) -> tuple[PageRef, ...]:
        return tuple(self.left.subtree_pages) if self.left else ()

    @property
    def right_pages(self) -> tuple[PageRef, ...]:
        return tuple(self.right.subtree_pages) if self.right else ()

    @property
    def left_pgid(self) -> int | None:
        return self.left.root_pgid if self.left else None

    @property
    def right_pgid(self) -> int | None:
        return self.right.root_pgid if self.right else None

    @property
    def graph_path(self) -> GraphPath | None:
        return self.graph

    def verify(self, left_db: Bbolt | None = None, right_db: Bbolt | None = None) -> bool:
        return self.graph.verify(left_db, right_db) if self.graph is not None else False

    @property
    def left_ref(self) -> PageRef | None:
        return self.left.root if self.left else None

    @property
    def right_ref(self) -> PageRef | None:
        return self.right.root if self.right else None

    @property
    def left_page_references(self) -> list[str]:
        return [ref.ref for ref in self.left_pages]

    @property
    def right_page_references(self) -> list[str]:
        return [ref.ref for ref in self.right_pages]

    @property
    def left_page_refs(self) -> list[str]:
        return self.left_page_references

    @property
    def right_page_refs(self) -> list[str]:
        return self.right_page_references

    @property
    def left_bucket(self) -> BucketInfo | None:
        return self.left

    @property
    def right_bucket(self) -> BucketInfo | None:
        return self.right

    @property
    def candidate(self) -> Candidate | None:
        return self.candidates[0] if len(self.candidates) == 1 else None

    @property
    def old(self) -> BucketInfo | None:
        return self.left

    @property
    def new(self) -> BucketInfo | None:
        return self.right

    def as_dict(self, *, include_values: bool = False, include_pages: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "path": str(self.path),
            "path_parts": list(self.path),
            "status": self.status.value,
            "pending": self.pending,
            "note": self.note,
            "basis": self.basis.as_dict(),
            "left": self.left.as_dict(include_values=include_values) if self.left else None,
            "right": self.right.as_dict(include_values=include_values) if self.right else None,
            "candidates": [candidate.as_dict() for candidate in self.candidates],
        }
        if self.graph is not None:
            result["graph"] = self.graph.as_dict()
        if not include_pages:
            result.pop("graph", None)
            if result["left"]:
                result["left"].pop("pages", None)
            if result["right"]:
                result["right"].pop("pages", None)
        return result

    to_dict = as_dict

    def __getitem__(self, key: str) -> Any:
        return self.as_dict()[key]


class DiffCollection(list[BucketDiff]):
    """A list of bucket diffs with lookup by path."""

    def __init__(self, iterable: Iterable[BucketDiff] = (), *, sep: str = " ") -> None:
        super().__init__(iterable)
        self.sep = sep

    @staticmethod
    def _wanted(path: str | bytes | Iterable[str | bytes], sep: str) -> tuple[str, ...]:
        if isinstance(path, bytes):
            return (path.decode("utf-8", "surrogateescape"),)
        if isinstance(path, str):
            return tuple(path.split(sep)) if path else ()
        return tuple(part.decode("utf-8", "surrogateescape") if isinstance(part, bytes) else part for part in path)

    def get(self, path: str | bytes | Iterable[str | bytes], default: Any = None) -> BucketDiff | Any:
        wanted = self._wanted(path, self.sep)
        for diff in self:
            if tuple(diff.path) == wanted:
                return diff
        return default

    def __getitem__(self, item: int | slice | str | bytes | tuple[str, ...]) -> BucketDiff | Any:
        if isinstance(item, (str, bytes, tuple)):
            diff = self.get(item)
            if diff is None:
                raise KeyError(item)
            return diff
        return super().__getitem__(item)

    @property
    def paths(self) -> list[str]:
        return [str(diff.path) for diff in self]

    def keys(self) -> list[str]:
        return self.paths

    def values(self) -> list[BucketDiff]:
        return list(self)

    def items(self) -> list[tuple[str, BucketDiff]]:
        return [(str(diff.path), diff) for diff in self]


def _key_set(bucket: BucketInfo) -> tuple[bytes, ...]:
    return tuple(sorted(entry.key for entry in bucket.entries))


def _basis(left: BucketInfo | None, right: BucketInfo | None, **kwargs: Any) -> ComparisonBasis:
    return ComparisonBasis(
        left_hash=left.content_hash if left else None,
        right_hash=right.content_hash if right else None,
        left_structure_hash=left.graph_hash if left else None,
        right_structure_hash=right.graph_hash if right else None,
        left_entries=left.entry_count if left else 0,
        right_entries=right.entry_count if right else 0,
        left_keys=tuple(left.keys) if left else (),
        right_keys=tuple(right.keys) if right else (),
        left_pages=left.page_count if left else 0,
        right_pages=right.page_count if right else 0,
        **kwargs,
    )


def _make_graph(left: BucketInfo, right: BucketInfo) -> GraphPath:
    left_refs = tuple(left.subtree_pages)
    right_refs = tuple(right.subtree_pages)
    edges: list[GraphEdge] = []
    for index, (left_ref, right_ref) in enumerate(zip(left_refs, right_refs, strict=False)):
        relation = "inline" if left_ref.inline or right_ref.inline else "root" if index == 0 else "page"
        edges.append(GraphEdge(left=left_ref, right=right_ref, relation=relation))
    verified = (
        left.graph_hash == right.graph_hash
        and len(left_refs) == len(right_refs)
        and all(
            left_ref.structure_digest == right_ref.structure_digest
            for left_ref, right_ref in zip(left_refs, right_refs, strict=False)
        )
    )
    return GraphPath(
        left=left_refs,
        right=right_refs,
        edges=tuple(edges),
        verified=verified,
        left_graph_hash=left.graph_hash,
        right_graph_hash=right.graph_hash,
    )


def _paired_diff(left: BucketInfo, right: BucketInfo) -> BucketDiff:
    basis = _basis(left, right)
    if not left.readable or not right.readable:
        return BucketDiff(
            path=left.path,
            status=DiffStatus.UNVERIFIED,
            basis=basis,
            left=left,
            right=right,
            note="one side contains an unreadable bucket subtree",
            sep=left.path.sep,
        )
    if basis.content_equal and basis.structure_equal:
        return BucketDiff(
            path=left.path,
            status=DiffStatus.STRONG_EQUAL,
            basis=basis,
            left=left,
            right=right,
            graph=_make_graph(left, right),
            note="same canonical content and same page graph",
            sep=left.path.sep,
        )
    if basis.content_equal:
        return BucketDiff(
            path=left.path,
            status=DiffStatus.EQUAL,
            basis=basis,
            left=left,
            right=right,
            note="same canonical content, different page graph (bucket reorganization)",
            sep=left.path.sep,
        )
    if _key_set(left) == _key_set(right):
        return BucketDiff(
            path=left.path,
            status=DiffStatus.CHANGED,
            basis=basis,
            left=left,
            right=right,
            note="same key set, different values",
            sep=left.path.sep,
        )
    return BucketDiff(
        path=left.path,
        status=DiffStatus.CHANGED,
        basis=basis,
        left=left,
        right=right,
        note="bucket content changed",
        sep=left.path.sep,
    )


def _pending_diff(left: BucketInfo, candidates: list[Candidate]) -> BucketDiff:
    hashes = tuple((str(candidate.bucket.path), candidate.bucket.content_hash) for candidate in candidates)
    basis = _basis(left, None, candidate_hashes=hashes)
    return BucketDiff(
        path=left.path,
        status=DiffStatus.PENDING,
        basis=basis,
        left=left,
        right=None,
        candidates=tuple(candidates),
        note=f"{len(candidates)} equally credible candidates; no right bucket selected",
        sep=left.path.sep,
    )


def _only_diff(bucket: BucketInfo, status: DiffStatus) -> BucketDiff:
    side = "left" if status == DiffStatus.ONLY_LEFT else "right"
    return BucketDiff(
        path=bucket.path,
        status=status,
        basis=_basis(bucket if side == "left" else None, bucket if side == "right" else None),
        left=bucket if side == "left" else None,
        right=bucket if side == "right" else None,
        note=f"bucket exists only on the {side} snapshot",
        sep=bucket.path.sep,
    )


def _score(left: BucketInfo, right: BucketInfo) -> tuple[int, str]:
    if left.content_hash and right.content_hash and left.content_hash == right.content_hash:
        if left.graph_hash and right.graph_hash and left.graph_hash == right.graph_hash:
            score, reason = 120, "canonical content and page graph match"
        else:
            score, reason = 100, "canonical content hash match"
    elif _key_set(left) == _key_set(right):
        score, reason = 70, "same key set"
    elif left.name and left.name == right.name:
        score, reason = 50, "same bucket name"
    else:
        return 0, "no credible match"
    if tuple(left.path[:-1]) == tuple(right.path[:-1]):
        score += 10
        reason += " and same parent path"
    return score, reason


def _as_bbolt(source: Bbolt | Path | str | BinaryIO) -> tuple[Bbolt, bool]:
    if isinstance(source, Bbolt):
        return source, False
    if isinstance(source, str):
        return Bbolt(Path(source)), True
    return Bbolt(source), True


@dataclass(slots=True)
class SnapshotDiff:
    """Bucket-level diff between two consecutive bbolt snapshots."""

    left: SnapshotInfo
    right: SnapshotInfo
    buckets: DiffCollection
    sep: str = " "
    _left_db: Bbolt | None = field(default=None, repr=False)
    _right_db: Bbolt | None = field(default=None, repr=False)
    _owned: tuple[Bbolt, ...] = field(default=(), repr=False)

    def __iter__(self) -> Iterator[BucketDiff]:
        return iter(self.buckets)

    def __len__(self) -> int:
        return len(self.buckets)

    def __getitem__(self, item: int | slice | str | bytes | tuple[str, ...]) -> BucketDiff | Any:
        if isinstance(item, str) and item not in self.buckets.paths:
            data = self.as_dict(include_values=False, include_pages=False)
            if item in data:
                return data[item]
        return self.buckets[item]

    def get(self, path: str | bytes | Iterable[str | bytes], default: Any = None) -> BucketDiff | Any:
        if isinstance(path, str) and path not in self.buckets.paths:
            data = self.as_dict(include_values=False, include_pages=False)
            if path in data:
                return data[path]
        return self.buckets.get(path, default)

    def keys(self) -> list[str]:
        return self.buckets.paths

    @property
    def diffs(self) -> DiffCollection:
        return self.buckets

    @property
    def pending_buckets(self) -> DiffCollection:
        return self.pending

    @property
    def strong_equal_buckets(self) -> DiffCollection:
        return self.strong_equal

    @property
    def has_pending(self) -> bool:
        return bool(self.pending)

    @property
    def has_unverified(self) -> bool:
        return bool(self.unverified)

    def values(self) -> list[BucketDiff]:
        return list(self.buckets)

    def items(self) -> list[tuple[str, BucketDiff]]:
        return self.buckets.items()

    @property
    def pending(self) -> DiffCollection:
        return DiffCollection((diff for diff in self if diff.pending), sep=self.sep)

    @property
    def strong_equal(self) -> DiffCollection:
        return DiffCollection((diff for diff in self if diff.strong_equal), sep=self.sep)

    @property
    def equal(self) -> DiffCollection:
        return DiffCollection((diff for diff in self if diff.equal), sep=self.sep)

    @property
    def content_equal(self) -> DiffCollection:
        return self.equal

    @property
    def reorganized(self) -> DiffCollection:
        return DiffCollection((diff for diff in self if diff.status == DiffStatus.EQUAL), sep=self.sep)

    @property
    def changed(self) -> DiffCollection:
        return DiffCollection((diff for diff in self if diff.changed), sep=self.sep)

    @property
    def only_left(self) -> DiffCollection:
        return DiffCollection((diff for diff in self if diff.only_left), sep=self.sep)

    @property
    def only_right(self) -> DiffCollection:
        return DiffCollection((diff for diff in self if diff.only_right), sep=self.sep)

    @property
    def unverified(self) -> DiffCollection:
        return DiffCollection((diff for diff in self if diff.unverified), sep=self.sep)

    @property
    def summary(self) -> dict[str, int]:
        return {
            "buckets": len(self.buckets),
            "strong_equal": len(self.strong_equal),
            "equal": len(self.equal),
            "content_equal": len(self.content_equal),
            "reorganized": len(self.reorganized),
            "changed": len(self.changed),
            "pending": len(self.pending),
            "only_left": len(self.only_left),
            "only_right": len(self.only_right),
            "unverified": len(self.unverified),
        }

    def verify(self) -> bool:
        """Re-read every strongly equal graph and verify both page references."""
        if self._left_db is None or self._right_db is None:
            return False
        return all(
            diff.graph is not None and diff.graph.verify(self._left_db, self._right_db) for diff in self.strong_equal
        )

    def close(self) -> None:
        for db in self._owned:
            db.fh.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def as_dict(self, *, include_values: bool = False, include_pages: bool = True) -> dict[str, Any]:
        return {
            "left": self.left.as_dict(),
            "right": self.right.as_dict(),
            "summary": self.summary,
            "buckets": [
                diff.as_dict(include_values=include_values, include_pages=include_pages) for diff in self.buckets
            ],
        }

    to_dict = as_dict


def diff_snapshots(
    left: Bbolt | Path | str | BinaryIO,
    right: Bbolt | Path | str | BinaryIO,
    *,
    sep: str = " ",
    include_root: bool = False,
) -> SnapshotDiff:
    """Compare two consecutive bbolt snapshots bucket by bucket.

    Bucket identity is anchored on the bucket path. Unanchored buckets are matched
    by canonical content hash, key set and parent path. If more than one right
    bucket has the same top score, the result is ``PENDING`` and no right bucket is
    selected.
    """
    left_db, left_owned = _as_bbolt(left)
    right_db, right_owned = _as_bbolt(right)
    owned = tuple(db for db, is_owned in ((left_db, left_owned), (right_db, right_owned)) if is_owned)

    left_root = build_bucket_tree(left_db, sep=sep)
    right_root = build_bucket_tree(right_db, sep=sep)
    left_buckets = list(flatten_buckets(left_root, include_root=include_root))
    right_buckets = list(flatten_buckets(right_root, include_root=include_root))

    right_by_path = {tuple(bucket.path): bucket for bucket in right_buckets}
    used: set[int] = set()
    anchored_left: set[int] = set()
    pending_right: set[int] = set()
    diffs: list[BucketDiff] = []

    for left_bucket in left_buckets:
        if (right_bucket := right_by_path.get(tuple(left_bucket.path))) is not None:
            used.add(id(right_bucket))
            anchored_left.add(id(left_bucket))
            diffs.append(_paired_diff(left_bucket, right_bucket))

    plans: list[tuple[BucketInfo, BucketInfo, Candidate]] = []
    for left_bucket in left_buckets:
        if id(left_bucket) in anchored_left:
            continue
        scored: list[tuple[int, str, BucketInfo]] = []
        for right_bucket in right_buckets:
            if id(right_bucket) in used or not right_bucket.readable or not left_bucket.readable:
                continue
            score, reason = _score(left_bucket, right_bucket)
            if score:
                scored.append((score, reason, right_bucket))
        if not scored:
            diffs.append(_only_diff(left_bucket, DiffStatus.ONLY_LEFT))
            continue
        top_score = max(item[0] for item in scored)
        top = [item for item in scored if item[0] == top_score]
        if len(top) > 1:
            candidates = [
                Candidate(bucket=bucket, score=score, reason=reason, basis=_basis(left_bucket, bucket))
                for score, reason, bucket in top
            ]
            pending_right.update(id(candidate.bucket) for candidate in candidates)
            diffs.append(_pending_diff(left_bucket, candidates))
            continue
        score, reason, right_bucket = top[0]
        candidate = Candidate(bucket=right_bucket, score=score, reason=reason, basis=_basis(left_bucket, right_bucket))
        plans.append((left_bucket, right_bucket, candidate))

    chosen: dict[int, list[tuple[BucketInfo, BucketInfo, Candidate]]] = {}
    for left_bucket, right_bucket, candidate in plans:
        chosen.setdefault(id(right_bucket), []).append((left_bucket, right_bucket, candidate))

    for right_id, plan in chosen.items():
        if len(plan) > 1:
            pending_right.add(right_id)
            for left_bucket, right_bucket, candidate in plan:
                other_claimants = [
                    Candidate(
                        bucket=other_left,
                        score=candidate.score,
                        reason="another left bucket claims the same right bucket",
                        basis=_basis(left_bucket, other_left),
                        side="left",
                    )
                    for other_left, _, _ in plan
                    if other_left is not left_bucket
                ]
                diffs.append(_pending_diff(left_bucket, [candidate, *other_claimants]))
            continue
        left_bucket, right_bucket, _ = plan[0]
        used.add(right_id)
        basis = _basis(left_bucket, right_bucket)
        if basis.content_equal:
            status = DiffStatus.MOVED
            note = "same canonical content found under a different bucket path"
        else:
            status = DiffStatus.CHANGED
            note = "bucket moved and its content changed"
        diffs.append(
            BucketDiff(
                path=left_bucket.path,
                status=status,
                basis=basis,
                left=left_bucket,
                right=right_bucket,
                note=note,
                sep=sep,
            )
        )

    diffs.extend(
        _only_diff(right_bucket, DiffStatus.ONLY_RIGHT)
        for right_bucket in right_buckets
        if id(right_bucket) not in used and id(right_bucket) not in pending_right
    )

    diffs.sort(key=lambda diff: tuple(diff.path))

    return SnapshotDiff(
        left=snapshot_info(left_db),
        right=snapshot_info(right_db),
        buckets=DiffCollection(diffs, sep=sep),
        sep=sep,
        _left_db=left_db,
        _right_db=right_db,
        _owned=owned,
    )


diff = diff_snapshots
compare = diff_snapshots
bucket_diff = diff_snapshots
snapshot_diff = diff_snapshots
bucket_diff_snapshots = diff_snapshots

__all__ = [
    "BucketDiff",
    "Candidate",
    "ComparisonBasis",
    "DiffCollection",
    "DiffStatus",
    "GraphEdge",
    "GraphPath",
    "SnapshotDiff",
    "bucket_diff",
    "bucket_diff_snapshots",
    "compare",
    "diff",
    "diff_snapshots",
    "snapshot_diff",
]
