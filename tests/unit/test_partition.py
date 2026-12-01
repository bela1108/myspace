from cpe.partition import (
    ConstraintConflictError,
    advisory_coverage,
    coverage_consensus,
    cpe_match_evidence,
    feasible_partitions,
)
from cpe.cpeset2_3 import CPESet2_3


CHAIN_A = (
    'wfn:[part="h", vendor="acme", product="router", version="1\\.0", '
    'target_hw="rev_a"]')
CHAIN_B = (
    'wfn:[part="h", vendor="acme", product="router", version="1\\.0", '
    'target_hw=ANY]')
CHAIN_C = (
    'wfn:[part="h", vendor="acme", product="router", version="1\\.0", '
    'target_hw="rev_c"]')


def test_cpe_evidence_is_not_a_transitive_merge():
    records = {"A": CHAIN_A, "B": CHAIN_B, "C": CHAIN_C}

    assert cpe_match_evidence(CHAIN_A, CHAIN_B)
    assert cpe_match_evidence(CHAIN_B, CHAIN_C)
    assert not cpe_match_evidence(CHAIN_A, CHAIN_C)

    partitions = feasible_partitions(
        records, cannot_merge=[("A", "C")], maximal=True)

    assert partitions == [
        [frozenset(["A"]), frozenset(["B", "C"])],
        [frozenset(["A", "B"]), frozenset(["C"])],
    ]
    assert all(not ({"A", "C"} <= block) for block in partitions for block in block)


def test_question_mark_wildcards_have_exact_width():
    assert (CPESet2_3._compare_strings("?a", "ba") ==
            CPESet2_3.LOGICAL_VALUE_SUPERSET)
    assert (CPESet2_3._compare_strings("?a", "a") ==
            CPESet2_3.LOGICAL_VALUE_DISJOINT)
    assert (CPESet2_3._compare_strings("a?", "aa") ==
            CPESet2_3.LOGICAL_VALUE_SUPERSET)
    assert (CPESet2_3._compare_strings("a?", "a") ==
            CPESet2_3.LOGICAL_VALUE_DISJOINT)
    assert (CPESet2_3._compare_strings("?", "a") ==
            CPESet2_3.LOGICAL_VALUE_SUPERSET)
    assert (CPESet2_3._compare_strings("?", "ab") ==
            CPESet2_3.LOGICAL_VALUE_DISJOINT)


def test_must_link_and_cannot_link_conflict_has_no_partition():
    records = {"A": CHAIN_A, "B": CHAIN_B}

    try:
        feasible_partitions(
            records, must_merge=[("A", "B")], cannot_merge=[("A", "B")])
    except ConstraintConflictError:
        pass
    else:
        raise AssertionError("expected a constraint conflict")


def test_common_and_disputed_advisory_coverage_per_partition():
    records = {"A": CHAIN_A, "B": CHAIN_B, "C": CHAIN_C}
    partitions = feasible_partitions(records, cannot_merge=[("A", "C")])
    advisories = {
        "all": {"A", "B", "C"},
        "a-and-b": {"A", "B"},
        "b-and-c": {"B", "C"},
    }

    results = advisory_coverage(partitions, advisories, records)
    by_partition = dict(
        (tuple(tuple(block) for block in result["partition"]), result)
        for result in results)

    split_c = by_partition[(("A", "B"), ("C",))]
    assert split_c["common"] == ["a-and-b", "all"]
    assert split_c["disputed"] == ["b-and-c"]
    assert split_c["blocks"][0] == {
        "records": ["A", "B"],
        "common": ["a-and-b", "all"],
        "disputed": ["b-and-c"],
        "covered": ["a-and-b", "all", "b-and-c"],
    }

    split_a = by_partition[(("A",), ("B", "C"))]
    assert split_a["common"] == ["all", "b-and-c"]
    assert split_a["disputed"] == ["a-and-b"]
    assert split_a["blocks"][1] == {
        "records": ["B", "C"],
        "common": ["all", "b-and-c"],
        "disputed": ["a-and-b"],
        "covered": ["a-and-b", "all", "b-and-c"],
    }

    assert coverage_consensus(results) == {
        "common": ["all"],
        "disputed": ["a-and-b", "b-and-c"],
    }
