from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from uuid import UUID

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionSelector,
    ConditionValueExpression,
    SigmaCondition,
    condition_detection_names,
    condition_selectors,
    selector_detection_names,
)
from sigma.correlations import (
    SigmaCorrelationCondition,
    SigmaCorrelationRule,
    SigmaExtendedCorrelationCondition,
)
from sigma.rule import SigmaDetection, SigmaRule


LEGACY_REVIEW_WARNING = (
    "legacy approval only contains reviewed fields and cannot prove which named detections "
    "were approved"
)
CONDITION_TARGET = "condition"


class ReviewChangeType(str, Enum):
    DETECTION_ADDED = "detection_added"
    DETECTION_REMOVED = "detection_removed"
    DETECTION_CHANGED = "detection_changed"
    DETECTION_REFERENCE_CHANGED = "detection_reference_changed"
    CONDITION_COMPOSITION_CHANGED = "condition_composition_changed"
    CONDITION_REFERENCE_CHANGED = "condition_reference_changed"
    SELECTOR_QUANTIFIER_CHANGED = "selector_quantifier_changed"
    SELECTOR_PATTERN_CHANGED = "selector_pattern_changed"
    CORRELATION_THRESHOLD_CHANGED = "correlation_threshold_changed"


@dataclass(frozen=True)
class ReviewEvidence:
    change_type: ReviewChangeType
    target: str
    detection_names: tuple[str, ...] = ()
    old_value: Any = None
    new_value: Any = None
    path: tuple[str | int, ...] = ()
    blocking: bool = True

    @property
    def reason(self) -> str:
        return self.change_type.value


@dataclass(frozen=True)
class ReviewApproval:
    rule_id: UUID
    target: str
    legacy_fields: frozenset[str] = frozenset()
    granular: bool = True
    warning: str | None = None

    @classmethod
    def detection(cls, rule_id: UUID, detection_name: str) -> ReviewApproval:
        return cls(rule_id=rule_id, target=detection_name)

    @classmethod
    def legacy(cls, rule_id: UUID, reviewed_fields: set[str] | frozenset[str]) -> ReviewApproval:
        return cls(
            rule_id=rule_id,
            target="*",
            legacy_fields=frozenset(reviewed_fields),
            granular=False,
            warning=LEGACY_REVIEW_WARNING,
        )


@dataclass
class ReviewState:
    approvals: list[ReviewApproval] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def from_legacy_fields(
        cls,
        rule_ids: list[UUID] | set[UUID] | tuple[UUID, ...],
        reviewed_fields: list[str] | set[str],
    ) -> ReviewState:
        fields = frozenset(reviewed_fields)
        state = cls(
            approvals=[ReviewApproval.legacy(rule_id, fields) for rule_id in rule_ids],
            warnings=[LEGACY_REVIEW_WARNING],
        )
        return state

    def for_rule(self, rule_id: UUID) -> list[ReviewApproval]:
        return [approval for approval in self.approvals if approval.rule_id == rule_id]


@dataclass
class DetectionReviewResult:
    name: str
    approved: bool
    evidence: list[ReviewEvidence] = field(default_factory=list)
    legacy_approval: bool = False
    warning: str | None = None

    @property
    def reopened(self) -> bool:
        return not self.approved


@dataclass
class RuleReviewDiff:
    rule_id: UUID | None
    title: str
    evidence: list[ReviewEvidence] = field(default_factory=list)
    detection_reviews: dict[str, DetectionReviewResult] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    @property
    def blocking_evidence(self) -> list[ReviewEvidence]:
        return [item for item in self.evidence if item.blocking]

    @property
    def reopened_detection_names(self) -> list[str]:
        return [name for name, result in self.detection_reviews.items() if result.reopened]

    @property
    def reopened(self) -> bool:
        return bool(self.blocking_evidence) or bool(self.reopened_detection_names)


def _stable(value: Any) -> Any:
    if isinstance(value, dict):
        return (
            "dict",
            tuple(
                (key, _stable(item))
                for key, item in sorted(
                    value.items(), key=lambda item: repr(item[0])
                )
            ),
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return ("list", tuple(sorted((_stable(item) for item in value), key=repr)))
    return (type(value).__name__, value)


def _unstablize(value: Any) -> Any:
    if isinstance(value, tuple) and len(value) == 2 and value[0] in {"dict", "list"}:
        kind, items = value
        if kind == "dict":
            return {key: _unstablize(item) for key, item in items}
        return [_unstablize(item) for item in items]
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], str):
        return value[1]
    return value


def _value_differences(
    old_value: Any, new_value: Any, path: tuple[str | int, ...] = ()
) -> list[tuple[tuple[str | int, ...], Any, Any]]:
    if _stable(old_value) == _stable(new_value):
        return []
    if isinstance(old_value, dict) and isinstance(new_value, dict):
        differences = []
        for key in sorted(set(old_value) | set(new_value), key=str):
            next_path = (*path, str(key))
            if key not in old_value:
                differences.append((next_path, None, new_value[key]))
            elif key not in new_value:
                differences.append((next_path, old_value[key], None))
            else:
                differences.extend(_value_differences(old_value[key], new_value[key], next_path))
        return differences
    if isinstance(old_value, list) and isinstance(new_value, list):
        old_counter = Counter(_stable(item) for item in old_value)
        new_counter = Counter(_stable(item) for item in new_value)
        removed = [_unstablize(item) for item in (old_counter - new_counter).elements()]
        added = [_unstablize(item) for item in (new_counter - old_counter).elements()]
        return [
            (
                (*path, index),
                removed[index] if index < len(removed) else None,
                added[index] if index < len(added) else None,
            )
            for index in range(max(len(removed), len(added)))
        ]
    return [(path, old_value, new_value)]


def _detection_fingerprint(detection: SigmaDetection) -> Any:
    return _stable(detection.to_plain())


def _matching_detection(
    name: str,
    target_fingerprint: Any,
    detections: dict[str, SigmaDetection],
    used: set[str],
) -> tuple[str | None, SigmaDetection | None]:
    if name in detections and name not in used:
        used.add(name)
        return name, detections[name]
    for candidate_name, candidate in detections.items():
        if candidate_name in used:
            continue
        candidate_fingerprint = _detection_fingerprint(candidate)
        if candidate_fingerprint == target_fingerprint:
            used.add(candidate_name)
            return candidate_name, candidate
    return None, None


def _detection_evidence(
    old_detections: dict[str, SigmaDetection], new_detections: dict[str, SigmaDetection]
) -> tuple[list[ReviewEvidence], dict[str, str], dict[str, str]]:
    evidence = []
    old_to_new = {}
    new_to_old = {}
    used_new = set()
    used_old = set()

    for old_name, old_detection in old_detections.items():
        old_fingerprint = _detection_fingerprint(old_detection)
        new_name, new_detection = _matching_detection(
            old_name, old_fingerprint, new_detections, used_new
        )
        if new_name is None:
            evidence.append(
                ReviewEvidence(
                    ReviewChangeType.DETECTION_REMOVED,
                    old_name,
                    (old_name,),
                    old_detection.to_plain(),
                    None,
                )
            )
            continue
        used_old.add(old_name)
        old_to_new[old_name] = new_name
        new_to_old[new_name] = old_name
        if old_name != new_name:
            evidence.append(
                ReviewEvidence(
                    ReviewChangeType.DETECTION_REFERENCE_CHANGED,
                    new_name,
                    (old_name, new_name),
                    old_name,
                    new_name,
                    blocking=False,
                )
            )
        old_plain = old_detection.to_plain()
        new_plain = new_detection.to_plain()
        for path, old_value, new_value in _value_differences(old_plain, new_plain):
            evidence.append(
                ReviewEvidence(
                    ReviewChangeType.DETECTION_CHANGED,
                    new_name,
                    (new_name,),
                    old_value,
                    new_value,
                    path,
                )
            )

    for new_name, new_detection in new_detections.items():
        if new_name in used_new:
            continue
        evidence.append(
            ReviewEvidence(
                ReviewChangeType.DETECTION_ADDED,
                new_name,
                (new_name,),
                None,
                new_detection.to_plain(),
            )
        )
        for old_name, old_detection in old_detections.items():
            if old_name not in used_old and _detection_fingerprint(
                old_detection
            ) == _detection_fingerprint(new_detection):
                old_to_new[old_name] = new_name
                new_to_old[new_name] = old_name
                break

    return evidence, old_to_new, new_to_old


def _condition_node_fingerprint(node: Any) -> Any:
    if isinstance(node, ConditionAND):
        return (
            "and",
            tuple(
                sorted(
                    (_condition_node_fingerprint(arg) for arg in node.args),
                    key=repr,
                )
            ),
        )
    if isinstance(node, ConditionOR):
        return (
            "or",
            tuple(
                sorted(
                    (_condition_node_fingerprint(arg) for arg in node.args),
                    key=repr,
                )
            ),
        )
    if isinstance(node, ConditionNOT):
        return ("not", tuple(_condition_node_fingerprint(arg) for arg in node.args))
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return ("field", node.field, _stable(node.value.to_plain()))
    if isinstance(node, ConditionValueExpression):
        return ("value", _stable(node.value.to_plain()))
    return _stable(node)


def _condition_fingerprint(rule: SigmaRule, condition_text: str) -> Any:
    parsed = SigmaCondition(condition_text, rule.detection).parsed
    return _condition_node_fingerprint(parsed)


def _condition_texts(rule: SigmaRule) -> list[str]:
    return rule.detection.condition.copy()


def _mapped_name(name: str, mapping: dict[str, str]) -> str:
    return mapping.get(name, name)


def _selector_spec(selector: ConditionSelector, rule: SigmaRule) -> tuple[str, tuple[str, ...]]:
    return (
        selector.args[0],
        tuple(selector_detection_names(selector, rule.detection)),
    )


def _condition_evidence(
    old_rule: SigmaRule,
    new_rule: SigmaRule,
    old_to_new: dict[str, str],
) -> list[ReviewEvidence]:
    evidence = []
    old_texts = _condition_texts(old_rule)
    new_texts = _condition_texts(new_rule)
    old_fingerprint_texts = [
        (_condition_fingerprint(old_rule, text), text) for text in old_texts
    ]
    new_fingerprint_texts = [
        (_condition_fingerprint(new_rule, text), text) for text in new_texts
    ]
    old_fingerprints = Counter(fingerprint for fingerprint, _text in old_fingerprint_texts)
    new_fingerprints = Counter(fingerprint for fingerprint, _text in new_fingerprint_texts)

    for fingerprint in (old_fingerprints - new_fingerprints).elements():
        text = next(text for item, text in old_fingerprint_texts if item == fingerprint)
        evidence.append(
            ReviewEvidence(
                ReviewChangeType.CONDITION_COMPOSITION_CHANGED,
                CONDITION_TARGET,
                tuple(
                    condition_detection_names(
                        _parse_unpostprocessed(old_rule, text), old_rule.detection
                    )
                ),
                text,
                None,
            )
        )
    for fingerprint in (new_fingerprints - old_fingerprints).elements():
        text = next(text for item, text in new_fingerprint_texts if item == fingerprint)
        parsed = _parse_unpostprocessed(new_rule, text)
        evidence.append(
            ReviewEvidence(
                ReviewChangeType.CONDITION_COMPOSITION_CHANGED,
                CONDITION_TARGET,
                tuple(condition_detection_names(parsed, new_rule.detection)),
                None,
                text,
            )
        )

    old_selectors = [
        (text, selector)
        for text in old_texts
        for selector in condition_selectors(_parse_unpostprocessed(old_rule, text))
    ]
    new_selectors = [
        (text, selector)
        for text in new_texts
        for selector in condition_selectors(_parse_unpostprocessed(new_rule, text))
    ]
    old_patterns = Counter(
        _stable(
            tuple(
                _mapped_name(name, old_to_new)
                for name in _selector_spec(selector, old_rule)[1]
            )
        )
        for _text, selector in old_selectors
    )
    new_patterns = Counter(
        _stable(_selector_spec(selector, new_rule)[1]) for _text, selector in new_selectors
    )

    for stable_names in list(old_patterns - new_patterns):
        names = _unstablize(stable_names)
        evidence.append(
            ReviewEvidence(
                ReviewChangeType.SELECTOR_PATTERN_CHANGED,
                CONDITION_TARGET,
                tuple(names),
                names,
                None,
            )
        )
    for stable_names in list(new_patterns - old_patterns):
        names = _unstablize(stable_names)
        evidence.append(
            ReviewEvidence(
                ReviewChangeType.SELECTOR_PATTERN_CHANGED,
                CONDITION_TARGET,
                tuple(names),
                None,
                names,
            )
        )

    old_quantifiers = Counter(
        _stable(
            (
                tuple(
                    _mapped_name(name, old_to_new)
                    for name in _selector_spec(selector, old_rule)[1]
                ),
                selector.args[0],
            )
        )
        for _text, selector in old_selectors
    )
    new_quantifiers = Counter(
        _stable((_selector_spec(selector, new_rule)[1], selector.args[0]))
        for _text, selector in new_selectors
    )
    for stable_spec in list(new_quantifiers - old_quantifiers):
        names, quantifier = _unstablize(stable_spec)
        evidence.append(
            ReviewEvidence(
                ReviewChangeType.SELECTOR_QUANTIFIER_CHANGED,
                CONDITION_TARGET,
                tuple(names),
                None,
                quantifier,
            )
        )
    for stable_spec in list(old_quantifiers - new_quantifiers):
        names, quantifier = _unstablize(stable_spec)
        same_pattern_quantifier = any(
            _unstablize(spec)[0] == names for spec in new_quantifiers - old_quantifiers
        )
        pattern_changed = any(
            item.change_type == ReviewChangeType.SELECTOR_PATTERN_CHANGED
            and set(item.detection_names) == set(names)
            for item in evidence
        )
        new_quantifier = next(
            (
                new_selector.args[0]
                for _text, new_selector in new_selectors
                if set(_selector_spec(new_selector, new_rule)[1]) == set(names)
            ),
            None,
        )
        if (
            pattern_changed
            and not same_pattern_quantifier
            and new_quantifier is not None
            and new_quantifier != quantifier
        ):
            evidence.append(
                ReviewEvidence(
                    ReviewChangeType.SELECTOR_QUANTIFIER_CHANGED,
                    CONDITION_TARGET,
                    tuple(names),
                    None,
                    new_quantifier,
                )
            )
        elif not pattern_changed and not same_pattern_quantifier:
            evidence.append(
                ReviewEvidence(
                    ReviewChangeType.SELECTOR_QUANTIFIER_CHANGED,
                    CONDITION_TARGET,
                    tuple(names),
                    quantifier,
                    None,
                )
            )

    condition_blocking = any(
        item.blocking
        and item.change_type
        in {
            ReviewChangeType.CONDITION_COMPOSITION_CHANGED,
            ReviewChangeType.SELECTOR_QUANTIFIER_CHANGED,
            ReviewChangeType.SELECTOR_PATTERN_CHANGED,
        }
        for item in evidence
    )
    old_refs = Counter(
        _stable(tuple(condition_detection_names(parsed, old_rule.detection)))
        for text in old_texts
        for parsed in [_parse_unpostprocessed(old_rule, text)]
    )
    new_refs = Counter(
        _stable(tuple(condition_detection_names(parsed, new_rule.detection)))
        for text in new_texts
        for parsed in [_parse_unpostprocessed(new_rule, text)]
    )
    if not condition_blocking and old_refs != new_refs:
        evidence.append(
            ReviewEvidence(
                ReviewChangeType.CONDITION_REFERENCE_CHANGED,
                CONDITION_TARGET,
                tuple(new_rule.detection.detections.keys()),
                [text for text in old_texts],
                [text for text in new_texts],
                blocking=False,
            )
        )

    return evidence


def _parse_unpostprocessed(rule: SigmaRule, condition_text: str) -> ConditionItem:
    parsed = SigmaCondition(condition_text, rule.detection).parse(False)
    if not isinstance(parsed, ConditionItem):
        raise TypeError("Parsed Sigma condition must be a condition item")
    return parsed


def _threshold_value(rule: SigmaCorrelationRule) -> Any:
    condition = rule.condition
    if isinstance(condition, SigmaCorrelationCondition):
        return condition.to_dict()
    if isinstance(condition, SigmaExtendedCorrelationCondition):
        return condition.to_dict()
    return str(condition)


def _threshold_evidence(
    old_rule: SigmaCorrelationRule, new_rule: SigmaCorrelationRule
) -> list[ReviewEvidence]:
    old_value = _threshold_value(old_rule)
    new_value = _threshold_value(new_rule)
    if _stable(old_value) == _stable(new_value):
        return []
    names = tuple(
        reference.reference
        for reference in (new_rule.referenced_rules or new_rule.rules or [])
    )
    return [
        ReviewEvidence(
            ReviewChangeType.CORRELATION_THRESHOLD_CHANGED,
            CONDITION_TARGET,
            names,
            old_value,
            new_value,
            ("correlation", "condition"),
        )
    ]


def _evidence_for_target(evidence: list[ReviewEvidence], target: str) -> list[ReviewEvidence]:
    return [
        item
        for item in evidence
        if item.target == target or target in item.detection_names
    ]


def _approval_for_target(
    approvals: list[ReviewApproval], target: str
) -> ReviewApproval | None:
    for approval in approvals:
        if approval.target == target:
            return approval
    return next((approval for approval in approvals if approval.target == "*"), None)


def _build_detection_reviews(
    rule: SigmaRule,
    evidence: list[ReviewEvidence],
    approvals: list[ReviewApproval],
) -> dict[str, DetectionReviewResult]:
    reviews = {}
    for detection_name in rule.detection.detections:
        target_evidence = _evidence_for_target(evidence, detection_name)
        blocking = [
            item
            for item in target_evidence
            if item.blocking and item.target != CONDITION_TARGET
        ]
        if not blocking:
            blocking = [
                item
                for item in target_evidence
                if item.blocking
                and item.change_type
                in {
                    ReviewChangeType.SELECTOR_QUANTIFIER_CHANGED,
                    ReviewChangeType.SELECTOR_PATTERN_CHANGED,
                }
            ]
        approval = _approval_for_target(approvals, detection_name)
        legacy = approval is not None and not approval.granular
        approved = approval is not None and not blocking
        reviews[detection_name] = DetectionReviewResult(
            name=detection_name,
            approved=approved,
            evidence=target_evidence,
            legacy_approval=legacy,
            warning=approval.warning if legacy else None,
        )
    return reviews


def diff_rule_reviews(
    old_rule: SigmaRule | SigmaCorrelationRule,
    new_rule: SigmaRule | SigmaCorrelationRule,
    review_state: ReviewState | None = None,
) -> RuleReviewDiff:
    """Compare two revisions and determine which detections require renewed review."""
    if old_rule.id is not None and new_rule.id is not None and old_rule.id != new_rule.id:
        raise ValueError("Rule review diff requires matching rule identifiers")

    evidence = []
    warnings = []
    approvals = (
        review_state.for_rule(new_rule.id)
        if review_state is not None and new_rule.id is not None
        else []
    )

    if isinstance(old_rule, SigmaCorrelationRule) and isinstance(new_rule, SigmaCorrelationRule):
        evidence.extend(_threshold_evidence(old_rule, new_rule))
    elif isinstance(old_rule, SigmaRule) and isinstance(new_rule, SigmaRule):
        detection_evidence, old_to_new, _new_to_old = _detection_evidence(
            old_rule.detection.detections,
            new_rule.detection.detections,
        )
        evidence.extend(detection_evidence)
        evidence.extend(_condition_evidence(old_rule, new_rule, old_to_new))

    detection_reviews = (
        _build_detection_reviews(new_rule, evidence, approvals)
        if isinstance(new_rule, SigmaRule)
        else {}
    )
    legacy_warnings = {approval.warning for approval in approvals if approval.warning is not None}
    warnings.extend(legacy_warnings)
    if (
        any(approval.granular is False for approval in approvals)
        and isinstance(new_rule, SigmaRule)
    ):
        for review in detection_reviews.values():
            if review.legacy_approval and not review.warning:
                review.warning = LEGACY_REVIEW_WARNING

    return RuleReviewDiff(
        rule_id=new_rule.id,
        title=new_rule.title,
        evidence=evidence,
        detection_reviews=detection_reviews,
        warnings=warnings,
    )
