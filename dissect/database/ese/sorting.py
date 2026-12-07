from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from functools import cached_property
from typing import TYPE_CHECKING, NamedTuple

from dissect.database.ese.sorting_table import table as DEFAULT_SORTING_TABLE

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.database.ese.page import Node

#: The sorting table shipped with the analysis machine (Windows 10 weight table).
DEFAULT_RULE_VERSION = "windows-10"


class RuleMatch(Enum):
    """Describes how a :class:`SortRuleSet` relates to the rules of an index on disk."""

    #: The on-disk ordering matches exactly one known sorting rule.
    EXACT = "exact"
    #: The on-disk ordering cannot be attributed to a single rule.
    AMBIGUOUS = "ambiguous"


class PageLocation(NamedTuple):
    """The physical location of an index entry inside the B+Tree.

    Args:
        page: The logical page number the entry is stored on.
        node: The node (tag) number of the entry on that page.
    """

    page: int
    node: int


class RecordIdentity(NamedTuple):
    """Stable identifiers of a record that are independent of any sorting rule.

    For secondary indexes an entry first points at another B+Tree entry, hence both the index entry location and the
    resolved data record location are recorded.

    Args:
        record_number: The (application level) record number, if fully determined.
        index_location: The location of the entry in the index B+Tree.
        record_location: The location of the resolved record in the table B+Tree, if available.
    """

    record_number: int | None
    index_location: PageLocation
    record_location: PageLocation | None


class SearchCandidate(NamedTuple):
    """A single candidate returned while searching with an ambiguous sorting rule.

    Args:
        identity: The rule-independent identity of the candidate record.
        index_location: The original page location of the candidate inside the index.
        record_number: The fully determined record number, or ``None`` if not available.
    """

    identity: RecordIdentity
    index_location: PageLocation
    record_number: int | None


class SortResult(NamedTuple):
    """The result of searching an index with a :class:`SortRuleSet`.

    Args:
        match: Whether the index ordering matched a single known rule or remained ambiguous.
        rule_version: The matched sorting rule version, or ``None`` if the version is unknown.
        record: The exact record, only present when several consistent probes identify a single rule.
        candidates: The candidate range with their original page locations for ambiguous results.
    """

    match: RuleMatch
    rule_version: str | None
    record: object | None
    candidates: tuple[SearchCandidate, ...]

    @property
    def is_ambiguous(self) -> bool:
        """Return whether the sorting rule version could not be determined."""
        return self.match is RuleMatch.AMBIGUOUS


@dataclass(frozen=True)
class SortRule:
    """A named LCMapString sorting rule version.

    A rule is fully described by its Unicode weight table. The table maps a UTF-16 code point to its 32-bit
    LCMapString weight, exactly like the tables published by Microsoft.

    Args:
        version: The name of the sorting rule version.
        weights: The code point to LCMapString weight mapping.
    """

    version: str
    weights: tuple[int, ...] = field(default_factory=lambda: tuple(DEFAULT_SORTING_TABLE))

    def weight(self, code_point: int) -> int:
        """Return the LCMapString weight of a UTF-16 code point.

        Unsortedable code points (outside of the table or with an explicit zero weight) return ``0``.

        Args:
            code_point: The UTF-16 code point to look up.
        """
        if 0 <= code_point < len(self.weights):
            return self.weights[code_point]
        return 0


class SortRuleSet:
    """A collection of sorting rules that may have produced the ordering of an index.

    The analysis machine ships with a single hardcoded weight table. Evidence is however frequently collected with
    a different operating system version, meaning its index entries are ordered by a different LCMapString rule.
    Blindly applying the local rule can therefore attribute an entry to the wrong record.

    A rule source set keeps every rule that is known to apply and lets the index ordering decide which one actually
    generated the stored keys. When the ordering does not single out one rule, the caller is given the full candidate
    range together with rule-independent record identities instead of a (potentially wrong) single answer.

    Args:
        rules: The sorting rules that may apply, in priority order. Defaults to the locally known rule only.
    """

    def __init__(self, rules: list[SortRule] | tuple[SortRule, ...] | None = None):
        rules = tuple(rules) if rules is not None else (SortRule(DEFAULT_RULE_VERSION),)
        if not rules:
            raise ValueError("A sort rule source set must contain at least one rule")

        versions = [rule.version for rule in rules]
        if len(set(versions)) != len(versions):
            raise ValueError(f"Duplicate sorting rule versions in source set: {versions}")

        self._rules = rules
        self._by_version = {rule.version: rule for rule in rules}

    def __repr__(self) -> str:
        return f"<SortRuleSet versions={self.versions!r}>"

    def __iter__(self) -> Iterator[SortRule]:
        return iter(self._rules)

    def __len__(self) -> int:
        return len(self._rules)

    @property
    def versions(self) -> tuple[str, ...]:
        """Return the versions of all rules in this source set, in priority order."""
        return tuple(rule.version for rule in self._rules)

    @cached_property
    def default(self) -> SortRule:
        """Return the preferred (first) sorting rule."""
        return self._rules[0]

    def get(self, version: str) -> SortRule:
        """Return the rule with the given ``version``.

        Args:
            version: The sorting rule version to retrieve.

        Raises:
            KeyError: If no rule with this version is part of the source set.
        """
        try:
            return self._by_version[version]
        except KeyError:
            raise KeyError(f"Sorting rule not present in source set: {version}")

    def identify(
        self, probes: dict[str, list[RecordIdentity]], stored_identities: list[RecordIdentity]
    ) -> tuple[RuleMatch, str | None, tuple[SortRule, ...]]:
        """Identify which rule generated the on-disk ordering.

        Each probe maps a rule version to the *ordered* list of record identities that rule predicts for the leaf
        entries. ``stored_identities`` is the same identity set in the order it actually appears on disk. A rule only
        matches when the identity ordering it predicts equals the stored identity ordering. Comparing identities
        rather than raw keys is essential when two rules contain the same keys in reversed positions.

        Only when the evidence consistently points at a single rule is that rule considered a known match.
        Otherwise the result stays ambiguous and the full source set is returned as the candidate range.

        Args:
            probes: A mapping of rule version to the ordered identities predicted under that rule.
            stored_identities: The ordered record identities stored in the index B+Tree.

        Returns:
            A tuple of the match status, the matched version (or ``None``) and the matching rules.
        """
        # An empty evidence set cannot distinguish rules and must never be treated as a confirmed exact match.
        if not stored_identities:
            return RuleMatch.AMBIGUOUS, None, self._rules

        matching = tuple(rule for rule in self._rules if probes.get(rule.version) == stored_identities)

        if len(matching) == 1:
            return RuleMatch.EXACT, matching[0].version, matching

        # No rule matched, or multiple rules explain the ordering equally well. The surviving range is the full set
        # of known rules so that an unknown ordering is never mistaken for an empty search result.
        return RuleMatch.AMBIGUOUS, None, self._rules


def node_location(node: Node) -> PageLocation:
    """Return the physical :class:`PageLocation` of a B+Tree node."""
    return PageLocation(node.tag.page.num, node.num)
