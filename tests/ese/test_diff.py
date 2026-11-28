from __future__ import annotations

from types import SimpleNamespace

from dissect.database.ese.diff import KeyStatus, diff_indexes, snapshot, snapshot_from_entries


class FakeDB:
    def __init__(self, pages: dict[int, FakePage]):
        self.pages = pages

    def page(self, num: int) -> FakePage:
        if num not in self.pages:
            raise IndexError(f"page number exceeds file size: {num}")
        return self.pages[num]


class FakePage:
    def __init__(
        self,
        num: int,
        *,
        keys: list[bytes] | None = None,
        children: list[int] | None = None,
        separators: list[bytes] | None = None,
        deleted: set[bytes] | None = None,
        root: bool = False,
    ):
        self.num = num
        self.is_leaf = children is None
        self.is_branch = children is not None
        self.is_empty = False
        self.is_root = root

        if self.is_leaf:
            deleted = deleted or set()
            self._nodes = [
                SimpleNamespace(key=key, tag=SimpleNamespace(page=self, flags=0x02 if key in deleted else 0))
                for key in keys or []
            ]
        else:
            self._nodes = [
                SimpleNamespace(key=separator, child=child, tag=SimpleNamespace(page=self))
                for separator, child in zip(separators or [], children, strict=True)
            ]

    def nodes(self) -> list[SimpleNamespace]:
        return self._nodes


def make_tree(pages: dict[int, FakePage], *, leaf_pages: dict[int, list[bytes]], root_page: int = 10) -> FakeDB:
    root_children = list(leaf_pages)
    separators = [leaf_pages[page][0] for page in root_children[1:]]
    separators.append(b"\xff")
    pages[root_page] = FakePage(root_page, children=root_children, separators=separators, root=True)
    db = FakeDB(pages)
    db.root = pages[root_page]
    return db


def test_synthetic_key_comparison_separates_deleted_moved_and_unknown() -> None:
    first_pages = {
        20: [b"key-000", b"key-025"],
        21: [b"key-050", b"key-075"],
    }
    second_pages = {
        # key-000 stays, key-025 is gone while the page range is still readable
        20: [b"key-000"],
        # key-050 and key-075 moved to another leaf page
        30: [b"key-050", b"key-075"],
    }

    first = make_tree({20: FakePage(20, keys=first_pages[20]), 21: FakePage(21, keys=first_pages[21])},
                      leaf_pages=first_pages)
    second = make_tree({20: FakePage(20, keys=second_pages[20]), 30: FakePage(30, keys=second_pages[30])},
                       leaf_pages={20: second_pages[20], 30: second_pages[30]})

    result = diff_indexes(first, second)

    assert result.by_key(b"key-000").status == KeyStatus.UNCHANGED
    assert result.by_key(b"key-025").status == KeyStatus.DELETED
    assert result.by_key(b"key-050").status == KeyStatus.MOVED
    assert result.by_key(b"key-075").status == KeyStatus.MOVED
    assert [entry.key for entry in result.deleted] == [b"key-025"]
    assert [entry.key for entry in result.moved] == [b"key-050", b"key-075"]
    assert result.unknown == []


def test_missing_leaf_page_only_makes_its_covered_range_unknown() -> None:
    first_pages = {
        20: [b"key-000", b"key-025"],
        21: [b"key-050", b"key-075"],
    }
    # Page 21 is referenced by the second image's branch page, but is not present in the image.
    second_pages = {20: [b"key-000"]}

    first = make_tree({20: FakePage(20, keys=first_pages[20]), 21: FakePage(21, keys=first_pages[21])},
                      leaf_pages=first_pages)
    second = FakeDB({20: FakePage(20, keys=second_pages[20])})
    second.root = FakePage(10, children=[20, 21], separators=[b"key-050", b"\xff"], root=True)

    result = diff_indexes(first, second)

    assert result.by_key(b"key-025").status == KeyStatus.DELETED
    assert result.by_key(b"key-050").status == KeyStatus.UNKNOWN
    assert result.by_key(b"key-075").status == KeyStatus.UNKNOWN
    assert [entry.key for entry in result.unknown] == [b"key-050", b"key-075"]


def test_moving_one_leaf_only_changes_the_keys_it_covers() -> None:
    first = snapshot_from_entries([(b"key-000", 20), (b"key-025", 20), (b"key-050", 21), (b"key-075", 21)])
    moved = snapshot_from_entries([(b"key-000", 20), (b"key-025", 20), (b"key-050", 30), (b"key-075", 30)])

    result = diff_indexes(first, moved)

    assert [entry.key for entry in result.unchanged] == [b"key-000", b"key-025"]
    assert [entry.key for entry in result.moved] == [b"key-050", b"key-075"]


def test_deleted_tag_is_a_confirmed_deletion() -> None:
    first = snapshot_from_entries([(b"key-000", 20), (b"key-025", 20)])
    # key-025 is still physically present, but carries the ESE deleted tag.
    second = snapshot(
        make_tree(
            {20: FakePage(20, keys=[b"key-000", b"key-025"], deleted={b"key-025"})},
            leaf_pages={20: [b"key-000", b"key-025"]},
        )
    )

    result = diff_indexes(first, second)

    entry = result.by_key(b"key-025")
    assert entry.status == KeyStatus.DELETED
    assert entry.second_deleted is True
