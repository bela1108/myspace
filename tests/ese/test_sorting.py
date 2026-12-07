from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from dissect.database.ese.cursor import RawCursor
from dissect.database.ese.exception import KeyNotFoundError
from dissect.database.ese.lcmapstring import MapFlags, map_string
from dissect.database.ese.sorting import RuleMatch, SortRuleSet
from tests.ese._sorting_fixtures import (
    DETERMINED_RECORD_NUMBER,
    RULE_LEGACY,
    RULE_MODERN,
    SWAPPED_NAMES,
    FakeRecord,
    build_index,
)

if TYPE_CHECKING:
    from dissect.database.ese.index import Index
    from dissect.database.ese.sorting import SortRule
    from tests.ese._sorting_fixtures import FakeNode

LEGACY_PAGE = 11
MODERN_PAGE = 22

LEGACY_ORDER = (SWAPPED_NAMES[0], SWAPPED_NAMES[1])
MODERN_ORDER = (SWAPPED_NAMES[1], SWAPPED_NAMES[0])


def _name_entries(order: tuple[str, str], rule: SortRule, root_page: int) -> list[tuple[bytes, bytes, int | None]]:
    """Build ordered leaf entries ``(key, data, record number)`` using the real LCMapString encoding."""
    _, _, helper_index = build_index([], root_page=root_page)

    # Record numbers are bound to the name, not to the on-page position. They therefore stay attached to the same
    # evidence even when two names swap positions under another sorting rule.
    record_numbers = {
        SWAPPED_NAMES[0]: DETERMINED_RECORD_NUMBER,
        SWAPPED_NAMES[1]: DETERMINED_RECORD_NUMBER + 1,
    }

    entries = []
    for name in order:
        key = helper_index.make_key({"Name": name}, rule)
        entries.append((key, name.encode("utf-16-le"), record_numbers[name]))
    return entries


def _attach_leaf_provider(index: Index) -> None:
    """Let the cursor recover indexed column values without parsing synthetic ESE record payloads."""

    def provider(node: FakeNode, column_names: list[str]) -> dict[str, str]:
        return {column_names[0]: node.name}

    index.leaf_value_provider = provider

    def record_factory(node: FakeNode) -> FakeRecord:
        return FakeRecord(node.name, node.record_number, node.location)

    index.record_factory = record_factory
    index.record_number_provider = lambda node: node.record_number


@pytest.fixture
def legacy_index() -> Index:
    """An index whose stored keys are ordered by the legacy sorting rule."""
    _, _, index = build_index(_name_entries(LEGACY_ORDER, RULE_LEGACY, LEGACY_PAGE), root_page=LEGACY_PAGE)
    _attach_leaf_provider(index)
    return index


@pytest.fixture
def modern_index() -> Index:
    """An index whose stored keys are ordered by the modern sorting rule."""
    _, _, index = build_index(_name_entries(MODERN_ORDER, RULE_MODERN, MODERN_PAGE), root_page=MODERN_PAGE)
    _attach_leaf_provider(index)
    return index


def test_known_rule_returns_exact_record(legacy_index: Index) -> None:
    result = legacy_index.search_rules(Name=SWAPPED_NAMES[0])

    assert result.match is RuleMatch.EXACT
    assert result.rule_version == RULE_LEGACY.version
    assert result.is_ambiguous is False
    assert result.candidates == ()
    assert result.record is not None
    assert result.record.record_number == DETERMINED_RECORD_NUMBER
    assert result.record.name == SWAPPED_NAMES[0]
    assert result.record.index_location == (LEGACY_PAGE, 0)


def test_other_known_rule_is_also_read(modern_index: Index) -> None:
    result = modern_index.search_rules(Name=SWAPPED_NAMES[1])

    assert result.match is RuleMatch.EXACT
    assert result.rule_version == RULE_MODERN.version
    assert result.record.name == SWAPPED_NAMES[1]
    assert result.record.record_number == DETERMINED_RECORD_NUMBER + 1


def test_unknown_version_falls_back_to_candidates_and_identities(modern_index: Index) -> None:
    legacy_only = SortRuleSet((RULE_LEGACY,))
    result = modern_index.search_rules(Name=SWAPPED_NAMES[0], rules=legacy_only)

    assert result.match is RuleMatch.AMBIGUOUS
    assert result.rule_version is None
    assert result.record is None
    assert result.is_ambiguous is True

    # An unknown ordering yields the candidate range, never an empty "no result" answer.
    assert len(result.candidates) == 2
    for candidate in result.candidates:
        assert candidate.identity.index_location.page == MODERN_PAGE
        assert candidate.record_number in (DETERMINED_RECORD_NUMBER, DETERMINED_RECORD_NUMBER + 1)
        assert candidate.identity.record_number == candidate.record_number


def test_ambiguous_result_keeps_both_original_page_positions(legacy_index: Index, modern_index: Index) -> None:
    ambiguous_legacy = legacy_index.search_rules(Name=SWAPPED_NAMES[0], rules=SortRuleSet((RULE_MODERN,)))
    ambiguous_modern = modern_index.search_rules(Name=SWAPPED_NAMES[0], rules=SortRuleSet((RULE_LEGACY,)))

    assert ambiguous_legacy.match is RuleMatch.AMBIGUOUS
    assert ambiguous_modern.match is RuleMatch.AMBIGUOUS

    legacy_positions = [candidate.index_location for candidate in ambiguous_legacy.candidates]
    modern_positions = [candidate.index_location for candidate in ambiguous_modern.candidates]

    # Each ambiguous answer keeps both original leaf positions on the page the evidence actually lives on.
    assert legacy_positions == [(LEGACY_PAGE, 0), (LEGACY_PAGE, 1)]
    assert modern_positions == [(MODERN_PAGE, 0), (MODERN_PAGE, 1)]
    assert {position.node for position in legacy_positions} == {0, 1}
    assert {position.node for position in modern_positions} == {0, 1}


def test_names_occupy_swapped_positions_under_the_two_rules(legacy_index: Index, modern_index: Index) -> None:
    legacy_entries = list(legacy_index.cursor()._primary.walk())
    modern_entries = list(modern_index.cursor()._primary.walk())

    assert [node.record_number for node in legacy_entries] == [
        DETERMINED_RECORD_NUMBER,
        DETERMINED_RECORD_NUMBER + 1,
    ]
    assert [node.record_number for node in modern_entries] == [
        DETERMINED_RECORD_NUMBER + 1,
        DETERMINED_RECORD_NUMBER,
    ]

    # The same fully determined record number resolves to the same identity regardless of ordering.
    assert legacy_entries[0].record_number == DETERMINED_RECORD_NUMBER
    assert modern_entries[1].record_number == DETERMINED_RECORD_NUMBER


def test_contains_key_does_not_raise_and_restores_state(legacy_index: Index) -> None:
    cursor = RawCursor(legacy_index.db, legacy_index.root)
    existing = legacy_index.make_key({"Name": SWAPPED_NAMES[0]}, RULE_LEGACY)
    missing = b"\x7fdefinitely-not-a-stored-key"

    assert cursor.contains_key(existing) is True
    assert cursor.contains_key(missing) is False

    # A missing key must never look like an empty index; both entries are still present.
    assert len(list(cursor.walk())) == 2

    with pytest.raises(KeyNotFoundError):
        cursor.search(missing, exact=True)


def test_exact_conclusion_needs_consistent_evidence(legacy_index: Index, modern_index: Index) -> None:
    # A rule only wins when its predicted identity ordering equals the stored ordering. The legacy rule explains the
    # legacy index but must not claim the modern index, even though both indexes contain the same two record keys.
    legacy_only = SortRuleSet((RULE_LEGACY,))

    assert legacy_index.search_rules(Name=SWAPPED_NAMES[0], rules=legacy_only).match is RuleMatch.EXACT
    assert modern_index.search_rules(Name=SWAPPED_NAMES[0], rules=legacy_only).match is RuleMatch.AMBIGUOUS


def test_ambiguous_search_never_looks_like_no_results() -> None:
    # An index without a matching rule still reports every stored entry; an empty index yields zero candidates rather
    # than raising KeyNotFoundError, keeping "ordering unknown" separate from "no search result".
    _, _, empty_index = build_index([], root_page=33)
    _attach_leaf_provider(empty_index)

    result = empty_index.search_rules(Name=SWAPPED_NAMES[0], rules=SortRuleSet((RULE_MODERN,)))

    assert result.match is RuleMatch.AMBIGUOUS
    assert result.rule_version is None
    assert result.candidates == ()


def test_default_rule_set_keeps_local_key_encoding() -> None:
    # An index without an explicit source set must encode exactly like the original hardcoded local rule, so the
    # new rule-source-set machinery does not change existing single-rule behaviour.
    _, _, index = build_index([], root_page=44)
    index.sort_rules = SortRuleSet()

    expected = b"\x7f" + map_string(
        SWAPPED_NAMES[0], MapFlags.LCMAP_SORTKEY | MapFlags.NORM_IGNORECASE | MapFlags.NORM_IGNOREWIDTH, ""
    )

    assert index.sort_rules.versions == ("windows-10",)
    assert index.make_key({"Name": SWAPPED_NAMES[0]}) == expected
