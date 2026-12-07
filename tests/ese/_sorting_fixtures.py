from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from dissect.database.ese.lcmapstring import MapFlags
from dissect.database.ese.sorting import SortRule, SortRuleSet

if TYPE_CHECKING:
    from dissect.database.ese.index import Index

#: LCMapString flags used by the synthetic name index (sort key, case and width insensitive).
LCMAP_FLAGS = MapFlags.LCMAP_SORTKEY | MapFlags.NORM_IGNORECASE | MapFlags.NORM_IGNOREWIDTH

#: Two names whose relative order is reversed between the two sorting rules.
SWAPPED_NAMES = ("Able", "Baker")

#: A record with a fully determined, rule-independent record number.
DETERMINED_RECORD_NUMBER = 4242

# UTF-16 code points used to build the two weight tables.
_CP_A = ord("A")
_CP_B = ord("B")
_CP_C = ord("C")
_LATIN_SCRIPT = 14
_BASE_WEIGHT_A = 0x0E
_BASE_WEIGHT_B = 0x0F


def _weight(alphabetic: int) -> int:
    # script=LATIN (0x0E in the high byte), neutral diacritic/case weights, matching the real table layout.
    return (_LATIN_SCRIPT << 16) | (alphabetic << 8) | 0x0202


def _weight_table(weight_a: int, weight_b: int) -> tuple[int, ...]:
    table = [0] * (max(_CP_A, _CP_B, _CP_C) + 1)
    table[_CP_A] = _weight(weight_a)
    table[_CP_B] = _weight(weight_b)
    # C has the same positive weight under both rules and is never inserted in the fixture indexes.
    table[_CP_C] = _weight(0x11)
    return tuple(table)


#: Older rule: "Able" sorts before "Baker".
RULE_LEGACY = SortRule("legacy", _weight_table(_BASE_WEIGHT_A, _BASE_WEIGHT_B))

#: Newer rule: the alphabetic weights of A and B are reversed, so "Baker" sorts before "Able".
RULE_MODERN = SortRule("modern", _weight_table(_BASE_WEIGHT_B, _BASE_WEIGHT_A))

KNOWN_RULES = SortRuleSet((RULE_LEGACY, RULE_MODERN))


@dataclass
class FakeTag:
    """Minimal stand-in for :class:`~dissect.database.ese.page.Tag`."""

    page: FakePage
    num: int
    key: bytes
    data: bytes


@dataclass
class FakeNode:
    """Minimal stand-in for :class:`~dissect.database.ese.page.LeafNode`.

    ``record_number`` is a synthetic, fully determined identity and is intentionally absent on real ESE leaf nodes.
    """

    tag: FakeTag
    key: bytes
    data: bytes
    num: int
    record_number: int | None = None
    name: str | None = None

    @property
    def location(self) -> tuple[int, int]:
        return self.tag.page.num, self.num


@dataclass(frozen=True)
class FakeRecord:
    """Lightweight exact-match result exposing the rule-independent record identity."""

    name: str
    record_number: int
    index_location: tuple[int, int]


class FakePage:
    """A single-leaf in-memory B+Tree page implementing the interface used by :class:`RawCursor`."""

    def __init__(self, num: int, entries: list[tuple[bytes, bytes, int | None]]):
        self.num = num
        self.is_branch = False
        self.is_leaf = True
        self.node_count = len(entries)
        self.next_page = 0
        self.key_prefix = None
        self.previous_page = 0
        self._nodes = []

        for node_num, (key, data, record_number) in enumerate(entries):
            tag = FakeTag(self, node_num + 1, key, memoryview(data))
            self._nodes.append(FakeNode(tag, key, memoryview(data), node_num, record_number))

    def node(self, num: int) -> FakeNode:
        return self._nodes[num]


class FakeDB:
    """Page lookup stub for :class:`RawCursor`."""

    def __init__(self, pages: dict[int, FakePage]):
        self._pages = pages

    def page(self, num: int) -> FakePage:
        return self._pages[num]


class FakeColumn:
    """Minimal stand-in for :class:`~dissect.database.ese.table.Column`."""

    def __init__(self, name: str):
        self.name = name
        # Unicode text is the only column type exercised by these fixtures.
        from dissect.database.ese.c_ese import CODEPAGE, JET_coltyp

        self.type = JET_coltyp.LongText
        self.encoding = CODEPAGE.UNICODE
        self.is_text = True
        self.is_binary = False
        self.is_fixed = False


class FakeIndexRecord:
    """Catalog record stub exposing the fields read by :class:`Index` and text key encoding."""

    def __init__(self, root_page: int):
        self._root_page = root_page

    def get(self, name: str) -> Any:
        from dissect.database.ese.c_ese import IDBFLAG

        values = {
            "Name": "IxName",
            # Primary index: leaf nodes are the records themselves, each carrying a rule-independent record number.
            "Flags": IDBFLAG.Primary,
            "KeyMost": 255,
            "VarSegMac": 255,
            "ColtypOrPgnoFDP": self._root_page,
            "LCMapFlags": LCMAP_FLAGS,
            "LocaleName": None,
            # One (field id, column id) pair; column id 130 is a tagged Unicode text column.
            "KeyFldIDs": (0).to_bytes(2, "little") + (130).to_bytes(2, "little"),
        }
        return values[name]


class FakeTable:
    """Table stub exposing just enough metadata for :class:`Index`."""

    def __init__(self, db: FakeDB, root_page: int):
        self.db = db
        self.root = db.page(root_page)
        name_column = FakeColumn("Name")
        self._column_id_map = {130: name_column}
        self.columns = [name_column]
        self.column_names = ["Name"]


def build_index(entries: list[tuple[bytes, bytes, int | None]], root_page: int = 7) -> tuple[FakeDB, FakeTable, Index]:
    """Build a fake ESE database, table and index around an ordered set of leaf entries."""
    from dissect.database.ese.index import Index

    index_entries = [(key, data, record_number) for (key, data, record_number) in entries]
    index_page = FakePage(root_page, index_entries)
    for node, (_key, data, _record_number) in zip(index_page._nodes, index_entries, strict=False):
        node.name = data.decode("utf-16-le")
    db = FakeDB({root_page: index_page})
    table = FakeTable(db, root_page)
    index = Index(table, FakeIndexRecord(root_page))
    index.sort_rules = KNOWN_RULES
    return db, table, index
