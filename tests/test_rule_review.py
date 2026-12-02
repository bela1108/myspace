from uuid import UUID

from sigma.collection import SigmaCollection
from sigma.review import (
    CONDITION_TARGET,
    LEGACY_REVIEW_WARNING,
    ReviewApproval,
    ReviewChangeType,
    ReviewState,
)


RULE_IDS = [
    UUID("11111111-1111-1111-1111-111111111111"),
    UUID("22222222-2222-2222-2222-222222222222"),
    UUID("33333333-3333-3333-3333-333333333333"),
]

OLD_RULES = f"""
title: Value change
id: {RULE_IDS[0]}
logsource:
  product: test
detection:
  selection:
    Image:
      - /bin/old
      - /bin/shared
  filter:
    User: approved
  condition: selection and not filter
---
title: Selector change
id: {RULE_IDS[1]}
logsource:
  product: test
detection:
  selection_a:
    Image: a
  selection_b:
    Image: b
  condition: 1 of selection_*
---
title: Rename only
id: {RULE_IDS[2]}
logsource:
  product: test
detection:
  old_name:
    Image: /bin/stable
  condition: old_name
"""

NEW_RULES = f"""
title: Value change
id: {RULE_IDS[0]}
logsource:
  product: test
detection:
  selection:
    Image:
      - /bin/new
      - /bin/shared
  filter:
    User: approved
  condition: selection and not filter
---
title: Selector change
id: {RULE_IDS[1]}
logsource:
  product: test
detection:
  selection_a:
    Image: a
  selection_b:
    Image: b
  condition: all of selection_*
---
title: Rename only
id: {RULE_IDS[2]}
logsource:
  product: test
detection:
  new_name:
    Image: /bin/stable
  condition: new_name
"""


def test_collection_reopens_only_changed_detections():
    old_collection = SigmaCollection.from_yaml(OLD_RULES)
    new_collection = SigmaCollection.from_yaml(NEW_RULES)
    review_state = ReviewState.from_legacy_fields(
        RULE_IDS,
        ["Image", "User"],
    )

    reopened = old_collection.reopened_reviews(new_collection, review_state)

    assert [item.rule_id for item in reopened] == [RULE_IDS[0], RULE_IDS[1]]
    value_diff = reopened[0]
    value_evidence = [
        item
        for item in value_diff.evidence
        if item.change_type == ReviewChangeType.DETECTION_CHANGED
    ]
    assert len(value_evidence) == 1
    assert value_evidence[0].target == "selection"
    assert value_evidence[0].path == ("Image", 0)
    assert value_evidence[0].old_value == "/bin/old"
    assert value_evidence[0].new_value == "/bin/new"
    assert value_diff.detection_reviews["filter"].approved is True
    assert value_diff.detection_reviews["filter"].legacy_approval is True
    assert value_diff.detection_reviews["filter"].warning == LEGACY_REVIEW_WARNING

    selector_diff = reopened[1]
    selector_evidence = [
        item
        for item in selector_diff.evidence
        if item.change_type == ReviewChangeType.SELECTOR_QUANTIFIER_CHANGED
    ]
    assert len(selector_evidence) == 1
    assert selector_evidence[0].target == CONDITION_TARGET
    assert selector_evidence[0].detection_names == ("selection_a", "selection_b")
    assert selector_evidence[0].new_value == "all"
    assert selector_diff.reopened_detection_names == ["selection_a", "selection_b"]

    rename_diff = next(
        item
        for item in old_collection.review_diffs(new_collection, review_state)
        if item.rule_id == RULE_IDS[2]
    )
    assert rename_diff.reopened is False
    assert [item.change_type for item in rename_diff.evidence] == [
        ReviewChangeType.DETECTION_REFERENCE_CHANGED,
        ReviewChangeType.CONDITION_REFERENCE_CHANGED,
    ]
    assert all(item.blocking is False for item in rename_diff.evidence)
    assert rename_diff.detection_reviews["new_name"].approved is True

    unapproved_rename = next(
        item
        for item in old_collection.review_diffs(new_collection)
        if item.rule_id == RULE_IDS[2]
    )
    assert unapproved_rename.blocking_evidence == []
    assert unapproved_rename.detection_reviews["new_name"].reopened is True


def test_correlation_threshold_change_is_reopened_with_evidence():
    rule_id = UUID("44444444-4444-4444-4444-444444444444")
    base_rule = f"""
title: Base rule
id: {rule_id}
name: Base rule
logsource:
  product: test
detection:
  selection:
    Image: /bin/test
  condition: selection
"""
    old_correlation = f"""
title: Correlation
id: 55555555-5555-5555-5555-555555555555
correlation:
  type: event_count
  rules:
    - Base rule
  group-by:
    - User
  timespan: 5m
  condition:
    gte: 3
"""
    new_correlation = f"""
title: Correlation
id: 55555555-5555-5555-5555-555555555555
correlation:
  type: event_count
  rules:
    - Base rule
  group-by:
    - User
  timespan: 5m
  condition:
    gte: 5
"""
    old_collection = SigmaCollection.from_yaml(base_rule + "---" + old_correlation)
    new_collection = SigmaCollection.from_yaml(base_rule + "---" + new_correlation)

    diff = next(
        item
        for item in old_collection.review_diffs(new_collection)
        if item.rule_id == UUID("55555555-5555-5555-5555-555555555555")
    )

    assert diff.reopened is True
    assert len(diff.evidence) == 1
    assert diff.evidence[0].change_type == ReviewChangeType.CORRELATION_THRESHOLD_CHANGED
    assert diff.evidence[0].old_value == {"gte": 3}
    assert diff.evidence[0].new_value == {"gte": 5}
    assert diff.evidence[0].detection_names == ("Base rule",)


def test_granular_approval_is_scoped_to_changed_detection():
    old_collection = SigmaCollection.from_yaml(OLD_RULES)
    new_collection = SigmaCollection.from_yaml(NEW_RULES)
    review_state = ReviewState(
        approvals=[
            ReviewApproval.detection(RULE_IDS[0], "selection"),
            ReviewApproval.detection(RULE_IDS[0], "filter"),
        ]
    )

    diff = next(
        item
        for item in old_collection.review_diffs(new_collection, review_state)
        if item.rule_id == RULE_IDS[0]
    )

    assert diff.detection_reviews["selection"].reopened is True
    assert diff.detection_reviews["filter"].reopened is False
    assert diff.detection_reviews["filter"].legacy_approval is False


def test_selection_value_order_does_not_reopen_approval():
    old_rule = """
title: Value order
id: 77777777-7777-7777-7777-777777777777
logsource:
  product: test
detection:
  selection:
    Image:
      - a
      - b
  condition: selection
"""
    new_rule = """
title: Value order
id: 77777777-7777-7777-7777-777777777777
logsource:
  product: test
detection:
  selection:
    Image:
      - b
      - a
  condition: selection
"""
    review_state = ReviewState(
        approvals=[
            ReviewApproval.detection(
                UUID("77777777-7777-7777-7777-777777777777"),
                "selection",
            )
        ]
    )

    diff = SigmaCollection.from_yaml(old_rule).review_diffs(
        SigmaCollection.from_yaml(new_rule), review_state
    )[0]

    assert diff.evidence == []
    assert diff.reopened is False


def test_selector_pattern_and_quantifier_are_separate_reasons():
    old_rule = f"""
title: Selector split
id: 66666666-6666-6666-6666-666666666666
logsource:
  product: test
detection:
  selection_a:
    Image: a
  selection_b:
    Image: b
  condition: 1 of selection_*
"""
    new_rule = f"""
title: Selector split
id: 66666666-6666-6666-6666-666666666666
logsource:
  product: test
detection:
  selection_a:
    Image: a
  selection_b:
    Image: b
  filter:
    User: service
  condition: all of them
"""

    diff = SigmaCollection.from_yaml(old_rule).review_diffs(
        SigmaCollection.from_yaml(new_rule)
    )[0]
    change_types = {item.change_type for item in diff.evidence}

    assert ReviewChangeType.SELECTOR_PATTERN_CHANGED in change_types
    assert ReviewChangeType.SELECTOR_QUANTIFIER_CHANGED in change_types
    assert ReviewChangeType.CONDITION_COMPOSITION_CHANGED in change_types
