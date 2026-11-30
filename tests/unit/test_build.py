from __future__ import absolute_import, unicode_literals

from cpe import CPE
from cpe.build import (
    BuildConstraint,
    BuildConstraintChecker,
    BuildConstraintSet,
    STATUS_COMPATIBLE,
    STATUS_CONTRADICTION,
    STATUS_POSSIBLE,
    can_describe_same_artifact,
    execute_conflict_query,
)


FIRMWARE_ARM = "cpe:2.3:o:acme:firmware:1.0:*:*:*:*:*:arm:*"
FIRMWARE_X86 = "cpe:2.3:o:acme:firmware:1.0:*:*:*:*:*:x86:*"
FIRMWARE_ANY = "cpe:2.3:o:acme:firmware:1.0:*:*:*:*:*:*:*"
FIRMWARE_NA = "cpe:2.3:o:acme:firmware:1.0:*:*:*:*:*:-:*"
HOST_LINUX = "cpe:2.3:o:acme:host-os:2.0:*:*:*:*:linux:*:*"
HOST_WINDOWS = "cpe:2.3:o:acme:host-os:2.0:*:*:*:*:windows:*:*"
TARGET_A = "cpe:2.3:h:acme:target-board:a:*:*:*:*:*:*:*"
TARGET_B = "cpe:2.3:h:acme:target-board:b:*:*:*:*:*:*:*"
TARGET_ANY = "cpe:2.3:h:acme:target-board:*:*:*:*:*:*:*:*"


def declaration(firmware=FIRMWARE_ARM, host=HOST_LINUX,
                target_hardware=TARGET_A):
    return {
        "firmware": firmware,
        "host": host,
        "target_hardware": target_hardware,
    }


def test_explicit_cross_role_constraint_detects_contradiction():
    first = declaration()
    second = declaration(host=HOST_LINUX, target_hardware=TARGET_B)
    constraint = {
        "name": "windows_host_requires_target_b",
        "operator": "forbidden",
        "predicates": [
            {"role": "host", "attribute": "target_sw",
             "value": "linux", "record": "first"},
            {"role": "target_hardware", "attribute": "version",
             "value": "b", "record": "second"},
        ],
    }

    result = BuildConstraintChecker([constraint]).check(first, second)

    assert result.status == STATUS_CONTRADICTION
    assert not result.can_describe_same_artifact
    assert result.minimal_conflict_query == {
        "source": "constraint",
        "constraint": "windows_host_requires_target_b",
        "predicates": constraint["predicates"],
    }


def test_wildcard_is_reported_as_unsupported_branch_not_contradiction():
    first = declaration(firmware=FIRMWARE_ANY)
    second = declaration(firmware=FIRMWARE_X86)
    constraint = {
        "operator": "forbidden",
        "predicates": [
            {"role": "firmware", "attribute": "target_hw",
             "value": "arm", "record": "first"},
            {"role": "firmware", "attribute": "target_hw",
             "value": "x86", "record": "second"},
        ],
    }

    result = BuildConstraintChecker([constraint]).check(first, second)

    assert result.status == STATUS_POSSIBLE
    assert result.can_describe_same_artifact
    assert result.conflicts == []
    assert result.minimal_conflict_query is None
    assert result.unsupported_branches == [{
        "source": "constraint",
        "constraint": 0,
        "operator": "forbidden",
        "state": "unsupported",
        "predicates": constraint["predicates"],
        "branches": [
            {
                "source": "constraint",
                "predicate": constraint["predicates"][0],
                "state": "unsupported",
            },
            {
                "source": "constraint",
                "predicate": constraint["predicates"][1],
                "state": "true",
            },
        ],
    }]


def test_not_applicable_is_explicit_evidence_not_an_unsupported_branch():
    first = declaration(firmware=FIRMWARE_NA)
    second = declaration(firmware=FIRMWARE_X86)
    constraint = {
        "operator": "forbidden",
        "predicates": [
            {"role": "firmware", "attribute": "target_hw",
             "value": "NA", "record": "first"},
            {"role": "firmware", "attribute": "target_hw",
             "value": "x86", "record": "second"},
        ],
    }

    result = BuildConstraintChecker([constraint]).check(first, second)

    assert result.status == STATUS_CONTRADICTION
    assert result.unsupported_branches == []
    assert len(result.minimal_conflict_query["predicates"]) == 2


def test_not_applicable_and_any_have_no_direct_conflict():
    first = declaration(firmware=FIRMWARE_NA)
    second = declaration(firmware=FIRMWARE_ANY)

    result = can_describe_same_artifact(first, second)

    assert result.status == STATUS_COMPATIBLE
    assert result.minimal_conflict_query is None


def test_missing_role_is_an_unsupported_branch_not_a_contradiction():
    first = {"firmware": FIRMWARE_ARM}
    second = {"firmware": FIRMWARE_ARM}
    constraint = {
        "operator": "forbidden",
        "predicates": [
            {"role": "firmware", "attribute": "target_hw",
             "value": "arm", "record": "first"},
            {"role": "host", "attribute": "target_sw",
             "value": "linux", "record": "second"},
        ],
    }

    result = BuildConstraintChecker([constraint]).check(first, second)

    assert result.status == STATUS_POSSIBLE
    assert result.minimal_conflict_query is None
    assert result.unsupported_branches[0]["state"] == "unsupported"
    assert result.unsupported_branches[0]["branches"][1]["reason"] == \
        "missing_role"


def test_direct_role_disjoint_values_produce_minimal_query():
    first = declaration(firmware=FIRMWARE_ARM)
    second = declaration(firmware=FIRMWARE_X86)

    result = can_describe_same_artifact(first, second)
    query = result.minimal_conflict_query

    assert result.status == STATUS_CONTRADICTION
    assert query == {
        "source": "cpe_disjoint",
        "role": "firmware",
        "attribute": "target_hw",
        "predicates": [
            {"record": "first", "role": "firmware",
             "attribute": "target_hw", "value": "arm"},
            {"record": "second", "role": "firmware",
             "attribute": "target_hw", "value": "x86"},
        ],
    }
    assert execute_conflict_query(query, first, second) is True

    changed_irrelevant_field = declaration(
        firmware=FIRMWARE_ARM,
        host=HOST_WINDOWS,
        target_hardware=TARGET_B,
    )
    assert execute_conflict_query(
        query, changed_irrelevant_field, second) is True


def test_nested_any_returns_only_the_triggering_forbidden_branch():
    first = declaration(target_hardware=TARGET_ANY)
    second = declaration(host=HOST_LINUX, target_hardware=TARGET_B)
    constraint = {
        "operator": "any",
        "expressions": [
            {
                "operator": "forbidden",
                "predicates": [
                    {"role": "host", "attribute": "target_sw",
                     "value": "windows", "record": "first"},
                ],
            },
            {
                "operator": "forbidden",
                "predicates": [
                    {"role": "host", "attribute": "target_sw",
                     "value": "linux", "record": "first"},
                    {"role": "target_hardware", "attribute": "version",
                     "value": "b", "record": "second"},
                ],
            },
        ],
    }

    result = BuildConstraintChecker([constraint]).check(first, second)

    assert result.status == STATUS_CONTRADICTION
    assert len(result.conflicts) == 1
    assert len(result.minimal_conflict_query["predicates"]) == 2


def test_any_does_not_report_unknown_branch_after_a_true_branch():
    first = declaration()
    second = declaration(host=HOST_LINUX, target_hardware=TARGET_A)
    constraint = {
        "operator": "any",
        "expressions": [
            {
                "operator": "forbidden",
                "predicates": [
                    {"role": "host", "attribute": "target_sw",
                     "value": "linux", "record": "first"},
                ],
            },
            {
                "operator": "forbidden",
                "predicates": [
                    {"role": "target_hardware", "attribute": "version",
                     "value": "b", "record": "second"},
                    {"role": "host", "attribute": "target_sw",
                     "value": "windows", "record": "second"},
                ],
            },
        ],
    }

    result = BuildConstraintChecker([constraint]).check(first, second)

    assert result.status == STATUS_CONTRADICTION
    assert result.unsupported_branches == []


def test_minimal_query_ignores_fields_not_included_in_query():
    first = declaration()
    second = declaration(host=HOST_LINUX, target_hardware=TARGET_B)
    constraint = {
        "operator": "forbidden",
        "predicates": [
            {"role": "host", "attribute": "target_sw",
             "value": "linux", "record": "first"},
            {"role": "target_hardware", "attribute": "version",
             "value": "b", "record": "second"},
        ],
    }
    query = BuildConstraintChecker([constraint]).check(
        first, second).minimal_conflict_query

    changed = declaration(
        firmware=FIRMWARE_X86,
        host=HOST_LINUX,
        target_hardware=TARGET_B,
    )
    assert execute_conflict_query(query, changed, second) is True


def test_declarations_without_triggering_branch_are_compatible():
    first = declaration()
    second = declaration(host=HOST_LINUX, target_hardware=TARGET_A)
    constraint = {
        "operator": "forbidden",
        "predicates": [
            {"role": "host", "attribute": "target_sw",
             "value": "linux", "record": "first"},
            {"role": "target_hardware", "attribute": "version",
             "value": "b", "record": "second"},
        ],
    }

    result = BuildConstraintChecker([constraint]).check(first, second)

    assert result.status == STATUS_COMPATIBLE
    assert result.unsupported_branches == []


def test_constraints_can_be_loaded_from_json():
    constraints = BuildConstraintSet.from_json('''
        {
          "constraints": [
            {
              "operator": "forbidden",
              "predicates": [
                {"role": "firmware", "attribute": "target_hw",
                 "value": "arm", "record": "first"},
                {"role": "firmware", "attribute": "target_hw",
                 "value": "x86", "record": "second"}
              ]
            }
          ]
        }
    ''')
    first = declaration()
    second = declaration(firmware=FIRMWARE_X86)

    result = BuildConstraintChecker(constraints).check(first, second)

    assert result.status == STATUS_CONTRADICTION
    assert len(result.minimal_conflict_query["predicates"]) == 2


def test_json_constraint_wrapper_without_constraints_is_empty():
    constraints = BuildConstraintSet.from_json('{"constraints": []}')

    assert len(constraints) == 0


def test_constraint_object_and_single_predicate_expression_are_supported():
    constraint = BuildConstraint({
        "role": "host",
        "attribute": "target_sw",
        "value": "linux",
        "record": "first",
    }, name="linux_host_forbidden")
    constraints = BuildConstraintSet([constraint])

    result = BuildConstraintChecker(constraints).check(
        declaration(), declaration(host=HOST_LINUX))

    assert result.status == STATUS_CONTRADICTION
    assert result.minimal_conflict_query == {
        "source": "constraint",
        "constraint": "linux_host_forbidden",
        "predicates": [{
            "role": "host",
            "attribute": "target_sw",
            "value": "linux",
            "record": "first",
        }],
    }


def test_minimal_query_removes_duplicate_constraint_predicates():
    redundant_constraint = {
        "operator": "forbidden",
        "predicates": [
            {"role": "host", "attribute": "target_sw",
             "value": "linux", "record": "first"},
            {"role": "host", "attribute": "target_sw",
             "value": "linux", "record": "first"},
        ],
    }
    result = BuildConstraintChecker([redundant_constraint]).check(
        declaration(), declaration(host=HOST_LINUX))

    assert result.status == STATUS_CONTRADICTION
    assert result.minimal_conflict_query["predicates"] == [
        {"role": "host", "attribute": "target_sw",
         "value": "linux", "record": "first"},
    ]


def test_cpe_objects_are_accepted():
    first = declaration(
        firmware=CPE(FIRMWARE_ARM, CPE.VERSION_2_3),
        host=CPE(HOST_LINUX, CPE.VERSION_2_3),
        target_hardware=CPE(TARGET_A, CPE.VERSION_2_3),
    )
    second = declaration(
        firmware=CPE(FIRMWARE_X86, CPE.VERSION_2_3),
        host=CPE(HOST_LINUX, CPE.VERSION_2_3),
        target_hardware=CPE(TARGET_A, CPE.VERSION_2_3),
    )

    result = BuildConstraintChecker().check(first, second)

    assert result.status == STATUS_CONTRADICTION


def test_invalid_query_is_rejected():
    first = declaration()
    second = declaration(firmware=FIRMWARE_X86)
    query = {
        "source": "constraint",
        "predicates": [
            {"role": "unknown", "attribute": "target_hw", "value": "arm"},
        ],
    }

    try:
        execute_conflict_query(query, first, second)
    except ValueError:
        pass
    else:
        raise AssertionError("Invalid query was accepted")

    unknown_source = {"source": "unknown", "predicates": []}
    try:
        execute_conflict_query(unknown_source, first, second)
    except ValueError:
        pass
    else:
        raise AssertionError("Unknown query source was accepted")
