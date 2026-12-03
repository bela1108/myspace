"""Offline planning for retiring referenced Sigma rules.

The planner is local: it reads a rule package and a retirement ledger, builds
the reference graph from parsed Sigma documents, and evaluates reference
integrity and offline backend capability profiles. It never performs plugin
discovery, package installation, or external searches.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import UUID

import yaml

from sigma.collection import SigmaCollection
from sigma.correlations import (
    SigmaCorrelationRule,
    SigmaCorrelationType,
    SigmaExtendedCorrelationCondition,
)
from sigma.filters import SigmaFilter
from sigma.plugins import SigmaPluginCapability
from sigma.rule import SigmaRule, SigmaRuleBase

PLAN_SCHEMA_VERSION = "sigma-retirement-plan/v1"


class RetirementPlanError(ValueError):
    """Raised when the offline retirement ledger or package is invalid."""


class PlanStatus(str, Enum):
    DEPLOYABLE = "deployable"
    RETAINABLE = "retainable"
    PAUSED = "paused"
    APPROVED_REPLACEMENT = "approved_replacement"
    RETIRED = "retired"
    INVALID = "invalid"


class RetirementMode(str, Enum):
    EXPIRED = "expired"
    SAME_ID_APPROVED_REPLACEMENT = "same_id_approved_replacement"
    ACTIVE_REFERENCE_HOLD = "active_reference_hold"


class BlockerCode:
    PACKAGE_PARSE_ERROR = "package_parse_error"
    MISSING_REFERENCE = "missing_referenced_rule"
    REFERENCE_TO_EXPIRED_RULE = "reference_to_expired_rule"
    REFERENCE_TO_RETIRED_RULE = "reference_to_retired_rule_present"
    STALE_NAME_REFERENCE = "stale_name_reference_to_same_id_replacement"
    REPLACEMENT_REWRITE_REQUIRED = "replacement_reference_rewrite_required"
    APPROVED_REPLACEMENT_MISSING = "approved_same_id_replacement_missing"
    BACKEND_CAPABILITY_MISSING = "backend_capability_missing"


@dataclass(frozen=True)
class ReplacementApproval:
    rule_id: UUID
    approval_id: str
    approved_by: str
    approved_at: date | None
    same_id: bool


@dataclass(frozen=True)
class RetirementCase:
    rule_id: UUID
    title: str
    mode: RetirementMode
    retired_at: date | None
    former_references: tuple[str, ...]
    replacement: ReplacementApproval | None


@dataclass(frozen=True)
class BackendProfile:
    id: str
    name: str
    capabilities: frozenset[str]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BackendProfile":
        capabilities = data.get("capabilities", [])
        if not isinstance(capabilities, list):
            raise RetirementPlanError(
                f"Backend {data.get('id', '<unknown>')!r} capabilities must be a list"
            )
        return cls(
            id=str(data["id"]),
            name=str(data.get("name", data["id"])),
            capabilities=frozenset(str(capability).lower() for capability in capabilities),
        )


@dataclass(frozen=True)
class RetirementLedger:
    path: Path
    package_name: str
    rules_dir: Path
    as_of: date
    cases: tuple[RetirementCase, ...]
    backends: tuple[BackendProfile, ...]


@dataclass
class ReferenceOccurrence:
    source_rule_id: str | None
    source_title: str
    source_path: str
    reference: str
    context: str
    correlation_type: str | None


@dataclass
class MigrationAction:
    action: str
    description: str
    reference: str | None = None
    target_reference: str | None = None
    approval_id: str | None = None
    manual: bool = True


@dataclass
class PlanBlocker:
    code: str
    message: str
    reason: str
    reference: str | None = None
    backend_id: str | None = None
    migration: MigrationAction | None = None


@dataclass
class BackendDeployment:
    backend_id: str
    backend_name: str
    status: str
    required_capabilities: list[str]
    missing_capabilities: list[str]
    blockers: list[PlanBlocker] = field(default_factory=list)


@dataclass
class RuleDecision:
    rule_id: str | None
    title: str
    path: str
    rule_kind: str
    artifact_role: str
    status: str
    deployable: bool
    references: list[ReferenceOccurrence] = field(default_factory=list)
    resolved_references: list[str] = field(default_factory=list)
    reference_blockers: list[PlanBlocker] = field(default_factory=list)
    backend_deployments: list[BackendDeployment] = field(default_factory=list)
    migration_actions: list[MigrationAction] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class RetirementFinding:
    case_id: str
    title: str
    primary_classification: str
    retired_at: str | None
    current_rule_id: str | None
    current_title: str | None
    approval_id: str | None
    active_reference_count: int
    referencing_rule_ids: list[str]
    signals: list[str]


@dataclass
class RetirementPlan:
    schema_version: str
    generated_at: str
    as_of: str
    package_name: str
    package_path: str
    ledger_path: str
    backends: list[BackendProfile]
    findings: list[RetirementFinding]
    decisions: list[RuleDecision]
    deployable_sets: dict[str, list[str]]
    paused_sets_by_backend: dict[str, list[str]]
    retained_related_rule_ids: list[str]
    paused_rule_ids: list[str]
    acceptance_examples: dict[str, dict[str, str]]
    parse_errors: list[str]
    summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return _jsonable(asdict(self))


def _jsonable(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(item) for item in value]
    if hasattr(value, "__dataclass_fields__"):
        return _jsonable(asdict(value))
    return value


def _as_date(value: Any) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value))


def _parse_uuid(value: str) -> UUID | None:
    try:
        return UUID(value)
    except (ValueError, AttributeError, TypeError):
        return None


def _normalize_mode(value: Any) -> RetirementMode:
    normalized = str(value).strip().lower().replace("-", "_")
    aliases = {
        "expired": RetirementMode.EXPIRED,
        "expiry_retirement": RetirementMode.EXPIRED,
        "expired_retirement": RetirementMode.EXPIRED,
        "same_id_approved_replacement": RetirementMode.SAME_ID_APPROVED_REPLACEMENT,
        "approved_same_id_replacement": RetirementMode.SAME_ID_APPROVED_REPLACEMENT,
        "same_id_replacement": RetirementMode.SAME_ID_APPROVED_REPLACEMENT,
        "active_reference_hold": RetirementMode.ACTIVE_REFERENCE_HOLD,
        "active_references": RetirementMode.ACTIVE_REFERENCE_HOLD,
    }
    try:
        return aliases[normalized]
    except KeyError as exc:
        raise RetirementPlanError(f"Unknown retirement disposition {value!r}") from exc


def load_ledger(
    ledger_path: str | Path,
    *,
    as_of_override: date | None = None,
    backend_ids: list[str] | None = None,
) -> RetirementLedger:
    path = Path(ledger_path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except FileNotFoundError as exc:
        raise RetirementPlanError(f"Retirement ledger not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise RetirementPlanError(f"Invalid retirement ledger YAML: {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise RetirementPlanError("Retirement ledger must contain a YAML mapping")

    package_data = data.get("package", {}) or {}
    if not isinstance(package_data, dict):
        raise RetirementPlanError("Ledger package section must be a mapping")

    rules_value = package_data.get("rules_dir", "rules")
    rules_dir = Path(str(rules_value))
    if not rules_dir.is_absolute():
        rules_dir = path.parent / rules_dir

    as_of = as_of_override or _as_date(data.get("as_of")) or date.today()

    cases: list[RetirementCase] = []
    for index, case_data in enumerate(data.get("retirement_cases", []) or []):
        if not isinstance(case_data, dict):
            raise RetirementPlanError(f"Retirement case {index + 1} must be a mapping")
        try:
            rule_id = UUID(str(case_data["rule_id"]))
        except (KeyError, ValueError) as exc:
            raise RetirementPlanError(
                f"Retirement case {index + 1} has an invalid rule_id"
            ) from exc

        replacement_data = case_data.get("replacement")
        replacement: ReplacementApproval | None = None
        if replacement_data is not None:
            if not isinstance(replacement_data, dict):
                raise RetirementPlanError(f"Replacement for case {rule_id} must be a mapping")
            try:
                replacement_id = UUID(str(replacement_data["rule_id"]))
                approval_id = str(replacement_data["approval_id"])
                approved_by = str(replacement_data["approved_by"])
            except KeyError as exc:
                raise RetirementPlanError(
                    f"Replacement for case {rule_id} is missing {exc.args[0]}"
                ) from exc
            replacement = ReplacementApproval(
                rule_id=replacement_id,
                approval_id=approval_id,
                approved_by=approved_by,
                approved_at=_as_date(replacement_data.get("approved_at")),
                same_id=bool(replacement_data.get("same_id", replacement_id == rule_id)),
            )

        former_references = tuple(
            str(reference) for reference in case_data.get("former_references", []) or []
        )
        mode_value = case_data.get("mode", case_data.get("disposition"))
        if mode_value is None:
            if replacement is not None and replacement.same_id:
                mode = RetirementMode.SAME_ID_APPROVED_REPLACEMENT
            else:
                mode = RetirementMode.EXPIRED
        else:
            mode = _normalize_mode(mode_value)

        cases.append(
            RetirementCase(
                rule_id=rule_id,
                title=str(case_data.get("title", rule_id)),
                mode=mode,
                retired_at=_as_date(case_data.get("retired_at")),
                former_references=former_references,
                replacement=replacement,
            )
        )

    backends = tuple(
        BackendProfile.from_dict(backend_data) for backend_data in data.get("backends", []) or []
    )
    if backend_ids:
        requested = set(backend_ids)
        selected = tuple(backend for backend in backends if backend.id in requested)
        missing = requested - {backend.id for backend in selected}
        if missing:
            raise RetirementPlanError(f"Unknown backend profile(s): {', '.join(sorted(missing))}")
        backends = selected

    return RetirementLedger(
        path=path,
        package_name=str(package_data.get("name", path.parent.name)),
        rules_dir=rules_dir,
        as_of=as_of,
        cases=tuple(cases),
        backends=backends,
    )


def _display_path(source: Any, rules_dir: Path) -> str:
    if source is None or source.path is None:
        return "<unknown>"
    try:
        return str(source.path.relative_to(rules_dir))
    except ValueError:
        return str(source.path)


def _required_capabilities(rule: SigmaCorrelationRule) -> list[str]:
    capability_by_type = {
        SigmaCorrelationType.EVENT_COUNT: [
            str(SigmaPluginCapability.EVENT_COUNT_CORRELATION_CONVERSION)
        ],
        SigmaCorrelationType.VALUE_COUNT: [
            str(SigmaPluginCapability.VALUE_COUNT_CORRELATION_CONVERSION)
        ],
        SigmaCorrelationType.TEMPORAL: [str(SigmaPluginCapability.TEMPORAL_CORRELATION_CONVERSION)],
        SigmaCorrelationType.TEMPORAL_ORDERED: [
            str(SigmaPluginCapability.ORDERED_TEMPORAL_CORRELATION_CONVERSION)
        ],
        SigmaCorrelationType.VALUE_SUM: ["value_sum_correlation_conversion"],
        SigmaCorrelationType.VALUE_AVG: ["value_avg_correlation_conversion"],
        SigmaCorrelationType.VALUE_PERCENTILE: ["value_percentile_correlation_conversion"],
        SigmaCorrelationType.VALUE_MEDIAN: ["value_median_correlation_conversion"],
    }
    capabilities = list(capability_by_type.get(rule.type, []))
    if isinstance(rule.condition, SigmaExtendedCorrelationCondition):
        capabilities.append("extended_temporal_condition_support")
    return sorted(set(capabilities))


def _reference_target(
    reference: str,
    rules_by_id: dict[UUID, SigmaRuleBase],
    rules_by_name: dict[str, SigmaRuleBase],
) -> SigmaRuleBase | None:
    rule_id = _parse_uuid(reference)
    if rule_id is not None:
        return rules_by_id.get(rule_id)
    return rules_by_name.get(reference)


def _case_for_reference(
    reference: str,
    cases_by_id: dict[UUID, RetirementCase],
    cases_by_alias: dict[str, RetirementCase],
) -> RetirementCase | None:
    rule_id = _parse_uuid(reference)
    if rule_id is not None and rule_id in cases_by_id:
        return cases_by_id[rule_id]
    return cases_by_alias.get(reference)


def _occurrence_matches_case(
    occurrence: ReferenceOccurrence,
    *,
    rules_by_id: dict[UUID, SigmaRuleBase],
    rules_by_name: dict[str, SigmaRuleBase],
    cases_by_id: dict[UUID, RetirementCase],
    cases_by_alias: dict[str, RetirementCase],
) -> bool:
    if _case_for_reference(occurrence.reference, cases_by_id, cases_by_alias) is not None:
        return True
    target = _reference_target(occurrence.reference, rules_by_id, rules_by_name)
    return target is not None and target.id in cases_by_id


def _assess_reference(
    occurrence: ReferenceOccurrence,
    *,
    rules_by_id: dict[UUID, SigmaRuleBase],
    rules_by_name: dict[str, SigmaRuleBase],
    cases_by_id: dict[UUID, RetirementCase],
    cases_by_alias: dict[str, RetirementCase],
) -> tuple[SigmaRuleBase | None, list[PlanBlocker]]:
    target = _reference_target(occurrence.reference, rules_by_id, rules_by_name)
    if target is not None:
        case = cases_by_id.get(target.id) if target.id is not None else None
        if case is not None and case.mode == RetirementMode.EXPIRED:
            blocker = PlanBlocker(
                code=BlockerCode.REFERENCE_TO_RETIRED_RULE,
                message=(
                    f"{occurrence.source_title} references {occurrence.reference}, which is "
                    f"recorded as expired retirement case {case.rule_id} but still present."
                ),
                reason="The changed package must remove or replace the retired rule before deployment.",
                reference=occurrence.reference,
                migration=MigrationAction(
                    action="remove_or_replace_retired_dependency",
                    description=f"Remove {case.rule_id} or complete its approved replacement.",
                    reference=occurrence.reference,
                    target_reference=(
                        str(case.replacement.rule_id) if case.replacement is not None else None
                    ),
                    approval_id=case.replacement.approval_id if case.replacement else None,
                ),
            )
            return target, [blocker]
        return target, []

    case = _case_for_reference(occurrence.reference, cases_by_id, cases_by_alias)
    if case is None:
        return None, [
            PlanBlocker(
                code=BlockerCode.MISSING_REFERENCE,
                message=(
                    f"{occurrence.source_title} references missing rule {occurrence.reference} "
                    f"from {occurrence.context}."
                ),
                reason="No rule with that UUID or name exists in the offline candidate package.",
                reference=occurrence.reference,
                migration=MigrationAction(
                    action="fix_rule_reference",
                    description="Correct the reference to an existing Sigma rule ID or name.",
                    reference=occurrence.reference,
                    manual=True,
                ),
            )
        ]

    if case.mode == RetirementMode.SAME_ID_APPROVED_REPLACEMENT and case.replacement is not None:
        blocker = PlanBlocker(
            code=BlockerCode.STALE_NAME_REFERENCE,
            message=(
                f"{occurrence.source_title} uses former reference {occurrence.reference}; the "
                f"approved replacement preserves UUID {case.rule_id}, not this former name."
            ),
            reason=(
                "Same-ID replacement resolves stable UUID references automatically, but a "
                "legacy name reference is not migrated by ID reuse."
            ),
            reference=occurrence.reference,
            migration=MigrationAction(
                action="rewrite_reference_to_same_id",
                description=(
                    f"Rewrite {occurrence.context} reference from {occurrence.reference} to "
                    f"{case.rule_id} after approval {case.replacement.approval_id}."
                ),
                reference=occurrence.reference,
                target_reference=str(case.rule_id),
                approval_id=case.replacement.approval_id,
                manual=False,
            ),
        )
        return None, [blocker]

    if case.replacement is not None:
        blocker = PlanBlocker(
            code=BlockerCode.REPLACEMENT_REWRITE_REQUIRED,
            message=(
                f"{occurrence.source_title} still references retired {case.rule_id}; approved "
                f"replacement is {case.replacement.rule_id}."
            ),
            reason="The candidate package has not rewritten this active reference to the approved replacement.",
            reference=occurrence.reference,
            migration=MigrationAction(
                action="rewrite_reference_to_approved_replacement",
                description=(
                    f"Rewrite {occurrence.context} reference from {occurrence.reference} to "
                    f"{case.replacement.rule_id} under approval {case.replacement.approval_id}."
                ),
                reference=occurrence.reference,
                target_reference=str(case.replacement.rule_id),
                approval_id=case.replacement.approval_id,
                manual=False,
            ),
        )
        return None, [blocker]

    blocker = PlanBlocker(
        code=BlockerCode.REFERENCE_TO_EXPIRED_RULE,
        message=(
            f"{occurrence.source_title} has an active reference to expired rule {case.rule_id} "
            f"({case.title}) and no approved replacement is recorded."
        ),
        reason="This dependent rule cannot be migrated automatically: the retired dependency has no approved replacement or successor.",
        reference=occurrence.reference,
        migration=MigrationAction(
            action="pause_until_approved_replacement_or_removal",
            description=(
                "Add an approved replacement rule, rewrite the reference, or remove/disable "
                "the dependent correlation before deployment."
            ),
            reference=occurrence.reference,
            manual=True,
        ),
    )
    return None, [blocker]


def build_plan(ledger: RetirementLedger, *, generated_at: datetime | None = None) -> RetirementPlan:
    if not ledger.rules_dir.exists():
        raise RetirementPlanError(f"Rule package directory does not exist: {ledger.rules_dir}")

    collection = SigmaCollection.load_ruleset(
        [ledger.rules_dir],
        collect_errors=True,
        resolve_references=False,
    )
    parse_errors = [str(error) for error in collection.errors]

    rules_by_id: dict[UUID, SigmaRuleBase] = {}
    rules_by_name: dict[str, SigmaRuleBase] = {}
    all_sources: list[SigmaRuleBase] = list(collection.rules) + list(collection.filters)
    for rule in collection.rules:
        if rule.id is not None:
            rules_by_id[rule.id] = rule
        if rule.name is not None:
            rules_by_name[rule.name] = rule

    cases_by_id = {case.rule_id: case for case in ledger.cases}
    cases_by_alias: dict[str, RetirementCase] = {}
    for case in ledger.cases:
        for alias in case.former_references:
            cases_by_alias[alias] = case

    occurrences: list[ReferenceOccurrence] = []
    occurrences_by_source: dict[int, list[ReferenceOccurrence]] = {}

    def add_occurrence(
        source: SigmaRuleBase,
        reference: str,
        context: str,
        correlation_type: str | None = None,
    ) -> None:
        normalized_reference = str(reference).strip()
        if not normalized_reference:
            return
        occurrence = ReferenceOccurrence(
            source_rule_id=str(source.id) if source.id is not None else source.name,
            source_title=source.title or "",
            source_path=_display_path(source.source, ledger.rules_dir),
            reference=normalized_reference,
            context=context,
            correlation_type=correlation_type,
        )
        occurrences.append(occurrence)
        occurrences_by_source.setdefault(id(source), []).append(occurrence)

    for rule in collection.rules:
        if not isinstance(rule, SigmaCorrelationRule):
            continue
        correlation_type = rule.type.value if rule.type is not None else None
        for rule_reference in rule.rules or []:
            add_occurrence(rule, rule_reference.reference, "correlation.rules", correlation_type)
        if isinstance(rule.condition, SigmaExtendedCorrelationCondition):
            for reference in rule.condition.get_referenced_rules():
                add_occurrence(rule, reference, "correlation.condition", correlation_type)
        for alias in rule.aliases:
            for rule_reference in alias.mapping:
                add_occurrence(
                    rule,
                    rule_reference.reference,
                    "correlation.aliases",
                    correlation_type,
                )

    for filter_rule in collection.filters:
        filter_references = filter_rule.filter.rules
        if isinstance(filter_references, list):
            for rule_reference in filter_references:
                add_occurrence(filter_rule, rule_reference.reference, "filter.rules")

    dependency_object_ids: set[int] = set()
    for source in collection.rules:
        if not isinstance(source, SigmaCorrelationRule) or source.generate:
            continue
        for occurrence in occurrences_by_source.get(id(source), []):
            target = _reference_target(occurrence.reference, rules_by_id, rules_by_name)
            if target is not None:
                dependency_object_ids.add(id(target))

    decisions: list[RuleDecision] = []
    for source in all_sources:
        source_occurrences = occurrences_by_source.get(id(source), [])
        reference_blockers: list[PlanBlocker] = []
        resolved_references: list[str] = []
        for occurrence in source_occurrences:
            target, blockers = _assess_reference(
                occurrence,
                rules_by_id=rules_by_id,
                rules_by_name=rules_by_name,
                cases_by_id=cases_by_id,
                cases_by_alias=cases_by_alias,
            )
            reference_blockers.extend(blockers)
            if target is not None:
                resolved_references.append(
                    str(target.id) if target.id is not None else occurrence.reference
                )

        if isinstance(source, SigmaCorrelationRule):
            rule_kind = "sigma_correlation_rule"
        elif isinstance(source, SigmaFilter):
            rule_kind = "sigma_filter"
        else:
            rule_kind = "sigma_rule"

        if rule_kind == "sigma_correlation_rule":
            artifact_role = "correlation"
        elif rule_kind == "sigma_filter":
            artifact_role = "filter"
        elif id(source) in dependency_object_ids:
            artifact_role = "referenced_dependency"
        else:
            artifact_role = "standalone_rule"

        backend_deployments: list[BackendDeployment] = []
        for backend in ledger.backends:
            required = (
                _required_capabilities(source) if isinstance(source, SigmaCorrelationRule) else []
            )
            missing = [
                capability for capability in required if capability not in backend.capabilities
            ]
            backend_blockers: list[PlanBlocker] = []
            for capability in missing:
                backend_blockers.append(
                    PlanBlocker(
                        code=BlockerCode.BACKEND_CAPABILITY_MISSING,
                        message=(
                            f"{source.title} requires {capability}, which is not declared by "
                            f"offline backend profile {backend.id}."
                        ),
                        reason=(
                            "The selected backend's known capability profile does not cover this "
                            "correlation construct; conversion would fail or require an unsupported extension."
                        ),
                        backend_id=backend.id,
                        migration=MigrationAction(
                            action="use_capable_backend_or_update_profile",
                            description=(
                                f"Route {source.title} to a backend declaring {capability}, "
                                "or update the offline capability profile after verifying the backend."
                            ),
                            manual=False,
                        ),
                    )
                )
            backend_status = (
                PlanStatus.PAUSED.value
                if reference_blockers or missing
                else PlanStatus.DEPLOYABLE.value
            )
            backend_deployments.append(
                BackendDeployment(
                    backend_id=backend.id,
                    backend_name=backend.name,
                    status=backend_status,
                    required_capabilities=required,
                    missing_capabilities=missing,
                    blockers=backend_blockers,
                )
            )

        migration_actions = [
            blocker.migration
            for blocker in reference_blockers
            + [blocker for deployment in backend_deployments for blocker in deployment.blockers]
            if blocker.migration is not None
        ]

        references_retirement_case = any(
            _occurrence_matches_case(
                occurrence,
                rules_by_id=rules_by_id,
                rules_by_name=rules_by_name,
                cases_by_id=cases_by_id,
                cases_by_alias=cases_by_alias,
            )
            for occurrence in source_occurrences
        )

        if reference_blockers:
            status = PlanStatus.PAUSED.value
            deployable = False
        elif backend_deployments and all(
            deployment.status == PlanStatus.PAUSED.value for deployment in backend_deployments
        ):
            status = PlanStatus.PAUSED.value
            deployable = False
        elif references_retirement_case and rule_kind == "sigma_correlation_rule":
            status = PlanStatus.RETAINABLE.value
            deployable = True
        else:
            status = PlanStatus.DEPLOYABLE.value
            deployable = True

        notes: list[str] = []
        if isinstance(source, SigmaRule) and source.id is not None:
            case = cases_by_id.get(source.id)
            if case is not None and case.mode == RetirementMode.SAME_ID_APPROVED_REPLACEMENT:
                if case.replacement is not None and case.replacement.rule_id == source.id:
                    status = PlanStatus.APPROVED_REPLACEMENT.value
                    deployable = True
                    notes.append(
                        f"Approved same-ID replacement {case.replacement.approval_id} is present."
                    )
                else:
                    status = PlanStatus.PAUSED.value
                    deployable = False
                    reference_blockers.append(
                        PlanBlocker(
                            code=BlockerCode.APPROVED_REPLACEMENT_MISSING,
                            message=(
                                f"Case {case.rule_id} declares an approval but the candidate "
                                "rule is not the same-ID replacement."
                            ),
                            reason="The approved replacement identity does not match the package rule.",
                        )
                    )
            elif case is not None and case.mode == RetirementMode.EXPIRED:
                status = PlanStatus.RETIRED.value
                deployable = False
                retired_text = case.retired_at.isoformat() if case.retired_at else "unknown date"
                notes.append(f"Expired on {retired_text}.")

        decisions.append(
            RuleDecision(
                rule_id=str(source.id) if source.id is not None else source.name,
                title=source.title or "",
                path=_display_path(source.source, ledger.rules_dir),
                rule_kind=rule_kind,
                artifact_role=artifact_role,
                status=status,
                deployable=deployable,
                references=source_occurrences,
                resolved_references=resolved_references,
                reference_blockers=reference_blockers,
                backend_deployments=backend_deployments,
                migration_actions=migration_actions,
                notes=notes,
            )
        )

    decisions.sort(key=lambda decision: (decision.path, decision.rule_id or ""))

    findings: list[RetirementFinding] = []
    for case in ledger.cases:
        case_occurrences: list[ReferenceOccurrence] = []
        for occurrence in occurrences:
            target = _reference_target(occurrence.reference, rules_by_id, rules_by_name)
            matches_case = (
                (target is not None and target.id == case.rule_id)
                or _parse_uuid(occurrence.reference) == case.rule_id
                or occurrence.reference in case.former_references
            )
            if matches_case:
                case_occurrences.append(occurrence)

        referencing_ids = sorted(
            {
                occurrence.source_rule_id
                for occurrence in case_occurrences
                if occurrence.source_rule_id is not None
            }
        )
        current_rule = rules_by_id.get(case.rule_id)
        signals: list[str] = []
        if case.mode == RetirementMode.SAME_ID_APPROVED_REPLACEMENT:
            classification = RetirementMode.SAME_ID_APPROVED_REPLACEMENT.value
            if current_rule is not None:
                signals.append("Candidate package contains a rule with the approved same UUID.")
            else:
                signals.append("Approved same-ID replacement is absent from the candidate package.")
            stale_count = sum(
                occurrence.reference in case.former_references for occurrence in case_occurrences
            )
            if stale_count:
                signals.append(f"{stale_count} legacy name reference(s) require explicit rewrite.")
        elif case.replacement is not None:
            classification = "approved_replacement_pending_rewrite"
            signals.append(
                f"Approved replacement {case.replacement.rule_id} is recorded for reference migration."
            )
        else:
            classification = RetirementMode.EXPIRED.value
            signals.append("No approved replacement is recorded.")

        active_count = len(case_occurrences)
        if active_count:
            signals.append(f"{active_count} active reference occurrence(s) remain in the package.")
        if classification == RetirementMode.EXPIRED.value and active_count:
            classification = "expired_retirement_with_active_references"

        findings.append(
            RetirementFinding(
                case_id=str(case.rule_id),
                title=case.title,
                primary_classification=classification,
                retired_at=case.retired_at.isoformat() if case.retired_at else None,
                current_rule_id=(
                    str(current_rule.id)
                    if current_rule is not None and current_rule.id is not None
                    else None
                ),
                current_title=current_rule.title if current_rule is not None else None,
                approval_id=case.replacement.approval_id if case.replacement else None,
                active_reference_count=active_count,
                referencing_rule_ids=referencing_ids,
                signals=signals,
            )
        )

    deployable_sets: dict[str, list[str]] = {}
    paused_sets_by_backend: dict[str, list[str]] = {}
    for backend in ledger.backends:
        deployed_ids: list[str] = []
        paused_backend_ids: list[str] = []
        for decision in decisions:
            deployment = next(
                (item for item in decision.backend_deployments if item.backend_id == backend.id),
                None,
            )
            if (
                deployment is not None
                and deployment.status == PlanStatus.DEPLOYABLE.value
                and decision.artifact_role in {"correlation", "standalone_rule", "filter"}
                and decision.status
                not in {
                    PlanStatus.RETIRED.value,
                    PlanStatus.PAUSED.value,
                    PlanStatus.INVALID.value,
                }
            ):
                deployed_ids.append(decision.rule_id or decision.path)
            if (
                deployment is not None
                and deployment.status == PlanStatus.PAUSED.value
                and decision.artifact_role in {"correlation", "standalone_rule", "filter"}
            ):
                paused_backend_ids.append(decision.rule_id or decision.path)
        deployable_sets[backend.id] = sorted(set(deployed_ids))
        paused_sets_by_backend[backend.id] = sorted(set(paused_backend_ids))

    retained_ids = [
        decision.rule_id or decision.path
        for decision in decisions
        if decision.status == PlanStatus.RETAINABLE.value
    ]
    paused_ids = [
        decision.rule_id or decision.path
        for decision in decisions
        if decision.status == PlanStatus.PAUSED.value
    ]

    retained_example = next(
        (decision for decision in decisions if decision.status == PlanStatus.RETAINABLE.value),
        None,
    )
    paused_example = next(
        (decision for decision in decisions if decision.status == PlanStatus.PAUSED.value),
        None,
    )
    acceptance_examples: dict[str, dict[str, str]] = {}
    if retained_example is not None:
        acceptance_examples["retainable_related_rule"] = {
            "rule_id": retained_example.rule_id or "",
            "title": retained_example.title,
            "path": retained_example.path,
        }
    if paused_example is not None:
        acceptance_examples["paused_related_rule"] = {
            "rule_id": paused_example.rule_id or "",
            "title": paused_example.title,
            "path": paused_example.path,
        }

    generated = generated_at or datetime.now(timezone.utc)
    summary = {
        "candidate_rules": len(decisions),
        "correlation_rules": sum(
            decision.rule_kind == "sigma_correlation_rule" for decision in decisions
        ),
        "retirement_cases": len(ledger.cases),
        "expired_cases": sum(case.mode == RetirementMode.EXPIRED for case in ledger.cases),
        "same_id_replacement_cases": sum(
            case.mode == RetirementMode.SAME_ID_APPROVED_REPLACEMENT for case in ledger.cases
        ),
        "active_reference_occurrences": len(occurrences),
        "retained_related_rules": len(retained_ids),
        "paused_rules": len(paused_ids),
        "parse_errors": len(parse_errors),
        "deployable_counts_by_backend": {
            backend_id: len(rule_ids) for backend_id, rule_ids in deployable_sets.items()
        },
        "paused_counts_by_backend": {
            backend_id: len(rule_ids) for backend_id, rule_ids in paused_sets_by_backend.items()
        },
    }

    return RetirementPlan(
        schema_version=PLAN_SCHEMA_VERSION,
        generated_at=generated.isoformat(),
        as_of=ledger.as_of.isoformat(),
        package_name=ledger.package_name,
        package_path=str(ledger.rules_dir),
        ledger_path=str(ledger.path),
        backends=list(ledger.backends),
        findings=findings,
        decisions=decisions,
        deployable_sets=deployable_sets,
        paused_sets_by_backend=paused_sets_by_backend,
        retained_related_rule_ids=retained_ids,
        paused_rule_ids=paused_ids,
        acceptance_examples=acceptance_examples,
        parse_errors=parse_errors,
        summary=summary,
    )
