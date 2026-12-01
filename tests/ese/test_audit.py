from __future__ import annotations

from types import SimpleNamespace

from dissect.database.ese.audit import AuditConclusion, MergeStrategy, audit_index_order, build_index_evidence
from dissect.database.ese.c_ese import IDBFLAG


class FakeNode:
    def __init__(self, num: int, key: bytes, values: dict[str, object], child: int | None = None):
        self.num = num
        self.key = key
        self.values = values
        self.child = child
        self.data = b""
        self.tag = SimpleNamespace(page=None)


class FakePage:
    def __init__(
        self,
        num: int,
        nodes: list[FakeNode],
        *,
        leaf: bool = True,
        previous: int = 0,
        next_page: int = 0,
    ):
        self.num = num
        self.nodes_data = nodes
        self.is_leaf = leaf
        self.is_branch = not leaf
        self.previous_page = previous
        self.next_page = next_page
        for node in nodes:
            node.tag.page = self

    @property
    def node_count(self) -> int:
        return len(self.nodes_data)

    def nodes(self):
        yield from self.nodes_data

    def node(self, num: int) -> FakeNode:
        return self.nodes_data[num]


class FakeRecord:
    def __init__(self, table, node: FakeNode):
        self.node = node
        self.values = node.values

    def get(self, name: str) -> object:
        return self.values[name]


class FakeColumn:
    def __init__(self, name: str, multivalue: bool = False):
        self.name = name
        self.is_multivalue = multivalue


class FakeTable:
    def __init__(self, pages: dict[int, FakePage], columns: list[FakeColumn]):
        self.pages = pages
        self.columns = columns
        self.db = self

    def page(self, num: int) -> FakePage:
        return self.pages[num]


class FakeIndex:
    def __init__(
        self,
        table: FakeTable,
        root: int,
        *,
        flags: int = 0,
        key_most: int = 255,
        var_seg_mac: int = 255,
    ):
        self.table = table
        self.db = table
        self.record = SimpleNamespace(Name="IxTest")
        self.root = table.pages[root]
        self.columns = table.columns
        self.idb_flags = IDBFLAG(flags)
        self._key_most = key_most
        self._var_seg_mac = var_seg_mac

    def page(self, num: int) -> FakePage:
        return self.table.pages[num]


def make_index(
    pages: dict[int, FakePage],
    root: int = 1,
    columns: list[FakeColumn] | None = None,
    flags: int = 0,
) -> FakeIndex:
    table = FakeTable(pages, columns or [FakeColumn("Id")])
    return FakeIndex(table, root, flags=flags)


def make_leaf_page(num: int, identities: list[int], *, previous: int = 0, next_page: int = 0) -> FakePage:
    nodes = [FakeNode(index, bytes([identity]), {"Id": identity}) for index, identity in enumerate(identities)]
    return FakePage(num, nodes, previous=previous, next_page=next_page)


def test_adjacency_flip_with_stable_identities_is_rule_switch() -> None:
    old_pages = {
        1: make_leaf_page(1, [1, 2], next_page=2),
        2: make_leaf_page(2, [3, 4], previous=1),
    }
    new_pages = {
        1: make_leaf_page(1, [1, 2], next_page=3),
        3: make_leaf_page(3, [3, 4], previous=1),
    }

    result = audit_index_order(make_index(old_pages), make_index(new_pages), record_factory=FakeRecord)

    assert result.conclusion is AuditConclusion.RULE_SWITCH
    assert result.identities_match is True
    assert result.order_matches is True
    assert result.adjacency_flipped is True
    assert result.observed.chain_leaf_pages == (1, 3)
    assert result.observed.adjacency[0].flipped is False
    assert result.observed.adjacency[0].expected_next_page == 3


def test_missing_tree_page_is_separately_evidence() -> None:
    old_pages = {
        1: make_leaf_page(1, [1], next_page=2),
        2: make_leaf_page(2, [2], previous=1, next_page=3),
        3: make_leaf_page(3, [3], previous=2),
    }
    new_pages = {
        1: make_leaf_page(1, [1], next_page=3),
        3: make_leaf_page(3, [3], previous=1),
    }

    evidence = build_index_evidence(make_index(new_pages), record_factory=FakeRecord)

    assert evidence.tree_leaf_pages == (1, 3)
    assert evidence.chain_leaf_pages == (1, 3)
    assert evidence.missing_pages == ()

    result = audit_index_order(make_index(old_pages), make_index(new_pages), record_factory=FakeRecord)

    assert result.conclusion is AuditConclusion.MISSING_PAGES
    assert [(item.expected_page, item.previous_page, item.next_page) for item in result.missing_pages] == [
        (2, 1, 3)
    ]


def test_changed_identities_without_page_differences_is_record_migration() -> None:
    old_pages = {1: make_leaf_page(1, [1, 2])}
    new_pages = {1: make_leaf_page(1, [1, 3])}

    result = audit_index_order(make_index(old_pages), make_index(new_pages), record_factory=FakeRecord)

    assert result.conclusion is AuditConclusion.RECORD_MIGRATION
    assert result.identities_match is False
    assert result.missing_pages == ()
    assert result.adjacency_flipped is False


def test_multivalue_entries_are_compared_by_identity() -> None:
    columns = [FakeColumn("Id"), FakeColumn("Tag", multivalue=True)]
    old_pages = {
        1: FakePage(
            1,
            [
                FakeNode(0, b"a", {"Id": 1, "Tag": ["x", "y"]}),
                FakeNode(1, b"b", {"Id": 2, "Tag": ["z"]}),
            ],
        )
    }
    new_pages = {
        1: FakePage(
            1,
            [
                FakeNode(0, b"b", {"Id": 2, "Tag": ["z"]}),
                FakeNode(1, b"a", {"Id": 1, "Tag": ["y", "x"]}),
            ],
        )
    }

    result = audit_index_order(
        make_index(old_pages, columns=columns),
        make_index(new_pages, columns=columns),
        record_factory=FakeRecord,
    )

    assert result.conclusion is AuditConclusion.RULE_SWITCH
    assert result.identities_match is True
    assert result.order_matches is False
    assert result.multi_value_mismatches[0].identity == 1
    assert result.multi_value_mismatches[0].expected == ("x", "y")
    assert result.multi_value_mismatches[0].observed == ("y", "x")


def test_merge_rule_evidence_records_nested_multivalue_index() -> None:
    pages = {1: make_leaf_page(1, [1])}
    index = make_index(pages, flags=IDBFLAG.Multivalued | IDBFLAG.NestedTable)

    evidence = build_index_evidence(index, record_factory=FakeRecord)

    assert evidence.merge_rule.strategy is MergeStrategy.NESTED_TABLE
    assert evidence.merge_rule.multivalued is True
    assert evidence.merge_rule.nested_table is True
    assert evidence.merge_rule.columns == ("Id",)
