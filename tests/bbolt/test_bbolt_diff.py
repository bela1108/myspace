from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from dissect.database.bbolt import Bbolt, DiffStatus, compare, diff_snapshots

if TYPE_CHECKING:
    from pathlib import Path


PAGE_SIZE = 4096
MAGIC = 0xED0CDAED
PAGE_BRANCH = 0x01
PAGE_LEAF = 0x02
PAGE_META = 0x04
BUCKET_LEAF = 0x01


def _leaf_page(pgid: int, entries: list[tuple[bytes, bytes, int]]) -> bytes:
    count = len(entries)
    header = struct.pack("<QHHI", pgid, PAGE_LEAF, count, 0)
    elements: list[bytes] = []
    data = b""
    data_start = 16 + count * 16
    for index, (key, value, flags) in enumerate(entries):
        element_offset = 16 + index * 16
        position = data_start + len(data) - element_offset
        elements.append(struct.pack("<IIII", flags, position, len(key), len(value)))
        data += key + value
    return (header + b"".join(elements) + data).ljust(PAGE_SIZE, b"\x00")


def _branch_page(pgid: int, entries: list[tuple[bytes, int]]) -> bytes:
    count = len(entries)
    header = struct.pack("<QHHI", pgid, PAGE_BRANCH, count, 0)
    elements: list[bytes] = []
    data = b""
    data_start = 16 + count * 16
    for index, (key, child_pgid) in enumerate(entries):
        element_offset = 16 + index * 16
        position = data_start + len(data) - element_offset
        elements.append(struct.pack("<IIQ", position, len(key), child_pgid))
        data += key
    return (header + b"".join(elements) + data).ljust(PAGE_SIZE, b"\x00")


def _bucket_value(root_pgid: int) -> bytes:
    return struct.pack("<QQ", root_pgid, 0)


def _inline_bucket(entries: list[tuple[bytes, bytes, int]]) -> bytes:
    # A zeroed bucket header followed by the inline page, as read by the parser.
    return b"\x00" * 16 + _leaf_page(0, entries).rstrip(b"\x00")


def _meta_page(pgid: int, root_pgid: int, txid: int, high_water: int) -> bytes:
    return (
        struct.pack("<QHHI", pgid, PAGE_META, 0, 0)
        + struct.pack("<IIII", MAGIC, 2, PAGE_SIZE, 0)
        + struct.pack("<QQ", root_pgid, 0)
        + struct.pack("<QQQQ", 0, high_water, txid, 0)
    ).ljust(PAGE_SIZE, b"\x00")


def _write_db(path: Path, txid: int, pages: list[bytes | None]) -> None:
    """Write a db whose page ids are 0, 1, 2, ... in ``pages`` order."""
    body = b"".join(page if page is not None else b"\x00" * PAGE_SIZE for page in pages)
    high_water = 2 + len(pages)
    path.write_bytes(_meta_page(0, 2, txid, high_water) + _meta_page(1, 2, txid + 1, high_water) + body)


def _build_pair(tmp_path: Path) -> tuple[Path, Path]:
    left_path = tmp_path / "left.db"
    right_path = tmp_path / "right.db"

    stable_inline = _inline_bucket([(b"alpha", b"A", 0), (b"beta", b"B", 0)])

    # Left: root(2), delta leaf(3), ambiguous leaf(4).
    left_root = _leaf_page(
        2,
        [
            (b"ambiguous", _bucket_value(4), BUCKET_LEAF),
            (b"delta", _bucket_value(3), BUCKET_LEAF),
            (b"stable", stable_inline, BUCKET_LEAF),
        ],
    )
    left_delta = _leaf_page(3, [(b"epsilon", b"E", 0), (b"zeta", b"Z", 0)])
    left_ambiguous = _leaf_page(4, [(b"eta", b"H", 0), (b"iota", b"I", 0)])
    _write_db(left_path, 100, [left_root, left_delta, left_ambiguous])

    # Right: root(2), unused(3,4), delta branch(5) -> leaves(6,7), dup_a(8), dup_b(9).
    right_root = _leaf_page(
        2,
        [
            (b"delta", _bucket_value(5), BUCKET_LEAF),
            (b"dup_a", _bucket_value(8), BUCKET_LEAF),
            (b"dup_b", _bucket_value(9), BUCKET_LEAF),
            (b"stable", stable_inline, BUCKET_LEAF),
        ],
    )
    right_delta_branch = _branch_page(5, [(b"epsilon", 6), (b"zeta", 7)])
    right_delta_epsilon = _leaf_page(6, [(b"epsilon", b"E", 0)])
    right_delta_zeta = _leaf_page(7, [(b"zeta", b"Z", 0)])
    right_dup_a = _leaf_page(8, [(b"eta", b"H", 0), (b"iota", b"I", 0)])
    right_dup_b = _leaf_page(9, [(b"eta", b"H", 0), (b"iota", b"I", 0)])
    _write_db(
        right_path,
        102,
        [
            right_root,
            None,
            None,
            right_delta_branch,
            right_delta_epsilon,
            right_delta_zeta,
            right_dup_a,
            right_dup_b,
        ],
    )
    return left_path, right_path


def test_three_small_buckets_replay(tmp_path: Path) -> None:
    left_path, right_path = _build_pair(tmp_path)
    left = Bbolt(left_path)
    right = Bbolt(right_path)
    result = diff_snapshots(left, right)

    assert result.summary == {
        "buckets": 3,
        "strong_equal": 1,
        "equal": 2,
        "content_equal": 2,
        "reorganized": 1,
        "changed": 0,
        "pending": 1,
        "only_left": 0,
        "only_right": 0,
        "unverified": 0,
    }

    stable = result["stable"]
    assert stable.status == "strong_equal"
    assert stable.status is DiffStatus.STRONG_EQUAL
    assert stable.basis.content_equal is True
    assert stable.basis.structure_equal is True
    assert stable.left_pages[0].inline is True
    assert stable.left_pages[0].pgid == 0
    assert stable.right_pages[0].inline is True
    assert stable.graph is not None
    assert stable.graph.verified is True
    assert stable.graph.verify(left, right) is True
    assert stable.graph.verify() is True
    assert "inline" in stable.graph.as_text()
    assert stable.path == "stable"
    assert all(ref.verify(left) for ref in stable.left_pages)
    assert all(ref.verify(right) for ref in stable.right_pages)

    delta = result["delta"]
    assert delta.status == "equal"
    assert delta.basis.content_equal is True
    assert delta.basis.structure_equal is False
    assert delta.basis.left_hash == delta.basis.right_hash
    assert delta.basis.left_structure_hash != delta.basis.right_structure_hash
    assert delta.left is not None
    assert delta.right is not None
    assert delta.left.keys == delta.right.keys == ["epsilon", "zeta"]
    assert delta.left.root_pgid == 3
    assert delta.right.root_pgid == 5
    assert len(delta.left_pages) == 1
    assert len(delta.right_pages) == 3
    assert delta.right_pages[0].kind == "branch"

    ambiguous = result["ambiguous"]
    assert ambiguous.status == "pending"
    assert ambiguous.pending is True
    assert ambiguous.right is None
    assert len(ambiguous.candidates) == 2
    assert [str(candidate.path) for candidate in ambiguous.candidates] == ["dup_a", "dup_b"]
    assert {candidate.score for candidate in ambiguous.candidates} == {130}
    assert all(candidate.basis.content_equal for candidate in ambiguous.candidates)
    assert ambiguous.basis.left_hash == ambiguous.candidates[0].bucket.content_hash
    assert len(ambiguous.basis.candidate_hashes) == 2
    assert ambiguous.left_pgid == 4
    assert {candidate.pgid for candidate in ambiguous.candidates} == {8, 9}
    assert all(ref.verify(right) for candidate in ambiguous.candidates for ref in candidate.bucket.refs)

    report = ambiguous.as_dict()
    assert report["status"] == "pending"
    assert len(report["candidates"]) == 2
    assert report["basis"]["candidate_hashes"]


def test_diff_aliases_and_bucket_reads(tmp_path: Path) -> None:
    left_path, right_path = _build_pair(tmp_path)
    left = Bbolt(left_path)
    right = Bbolt(right_path)

    assert [str(bucket.path) for bucket in left.buckets()] == ["ambiguous", "delta", "stable"]
    assert left.bucket("delta").keys == ["epsilon", "zeta"]
    assert left.buckets(recursive=True).get("stable").inline is True

    via_method = left.diff(right)
    via_alias = left.diff_snapshots(right)
    via_compare = compare(left, right)
    assert via_method.summary["pending"] == 1
    assert via_alias.summary["pending"] == 1
    assert via_compare.summary["strong_equal"] == 1
    assert via_method.to_dict()["buckets"][0]["status"] == "pending"
    assert "candidate_hashes" in via_method.to_dict()["buckets"][0]["basis"]
