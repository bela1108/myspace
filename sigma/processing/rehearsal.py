"""
Offline change rehearsal for layered Sigma processing pipelines.

This module implements the construction-stage *change rehearsal* used when a shared
processing pipeline is introduced into a substation workspace. Configuration layers are
loaded in order (shared/base first, regional/local last) and merged under an explicit
override policy. Every same-named element keeps a provenance record so the report can name
the layer and pointer that actually takes effect.

The rehearsal runs the effective pipeline against a valid Sigma rule on a deep copy, so the
caller's rule is never mutated. It records:

* the lookup tables (``mapping`` tables of field and string transformations) that were
  actually referenced by the rule, together with the referenced entries and their
  effective source;
* the named condition mappings used by condition expressions (condition name -> condition
  type/definition and whether the expression references the name);
* invalid configuration (parse, build, unknown type and audited-vocabulary violations).

The report uses one unified taxonomy for the three kinds of changes discussed with
maintainers:

* ``field_replacement`` (字段替换) - field name mappings;
* ``value_replacement`` (值替换) - string/value lookup and replacement transformations;
* ``backend_difference`` (后端差异) - differing ``allowed_backends`` scopes across layers.

The :class:`ChangeReport.short_report` output is intentionally short and ends with the
:attr:`ChangeReport.approval_entry` source pointer that locates the entry causing the
approved change.
"""

from __future__ import annotations

import argparse
import copy
import dataclasses
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import yaml

from sigma.exceptions import SigmaConfigurationError, SigmaError, SigmaPipelineParsingError
from sigma.processing.condition_expressions import (
    ConditionExpression,
    ConditionIdentifier,
)
from sigma.processing.conditions import (
    detection_item_conditions as detection_condition_types,
    field_name_conditions as field_name_condition_types,
    rule_conditions as rule_condition_types,
)
from sigma.processing.finalization import Finalizer, NestedFinalizer, finalizers
from sigma.processing.pipeline import (
    ProcessingItem,
    ProcessingPipeline,
    QueryPostprocessingItem,
)
from sigma.processing.templates import TemplateBase
from sigma.processing.transformations import transformations as transformation_types
from sigma.processing.transformations.base import StringValueTransformation
from sigma.processing.transformations.fields import FieldMappingTransformation
from sigma.processing.transformations.values import (
    MapStringTransformation,
)
from sigma.rule import SigmaRule
from sigma.rule.base import check_alias_expansion

__all__ = [
    "ChangeCategory",
    "CATEGORY_LABELS_ZH",
    "SourceRef",
    "ConfigLayer",
    "AuditedVocabulary",
    "InvalidConfig",
    "NameResolution",
    "LayerInfo",
    "TableEntryUse",
    "LookupTableReport",
    "ConditionNameBinding",
    "ConditionNameMappingReport",
    "ReplacementRecord",
    "ValueReplacementRecord",
    "BackendDifference",
    "ChangeReport",
    "RehearsalReport",
    "LayerMergeResult",
    "LayerMerger",
    "merge_config_layers",
    "merge_layers",
    "build_pipeline_collecting",
    "collect_condition_name_mappings",
    "ChangeRehearsal",
    "PipelineRehearsal",
    "OfflineChangeRehearsal",
    "rehearse_layers",
    "rehearse_config_layers",
    "rehearse_configs",
    "preview_changes",
    "rehearse_files",
    "rehearse_from_files",
    "rehearse_pipeline",
    "audit_layers",
    "main",
]


class ChangeCategory:
    """Canonical change categories shared by the rehearsal report and its renderers."""

    FIELD_REPLACEMENT = "field_replacement"
    VALUE_REPLACEMENT = "value_replacement"
    BACKEND_DIFFERENCE = "backend_difference"
    CONDITION_NAME_MAPPING = "condition_name_mapping"
    INVALID_CONFIG = "invalid_config"


CATEGORY_LABELS_ZH: dict[str, str] = {
    ChangeCategory.FIELD_REPLACEMENT: "字段替换",
    ChangeCategory.VALUE_REPLACEMENT: "值替换",
    ChangeCategory.BACKEND_DIFFERENCE: "后端差异",
    ChangeCategory.CONDITION_NAME_MAPPING: "条件名称映射",
    ChangeCategory.INVALID_CONFIG: "无效配置",
}

_ITEM_LIST_KEYS = ("transformations", "postprocessing", "finalizers")
_CONDITION_GROUPS = (
    ("rule_conditions", "rule_condition_expression", "rule"),
    (
        "detection_item_conditions",
        "detection_item_condition_expression",
        "detection_item",
    ),
    (
        "field_name_conditions",
        "field_name_condition_expression",
        "field_name",
    ),
)
_VOCABULARY_KEYS = ("audited_vocabulary", "vocabulary")
_MISSING = object()

_TRANSFORMATION_TYPE_NAMES: dict[type[Any], str] = {
    cls: name for name, cls in transformation_types.items()
}
_CONDITION_REGISTRIES: tuple[tuple[str, Mapping[str, type[Any]]], ...] = (
    ("rule", rule_condition_types),
    ("detection_item", detection_condition_types),
    ("field_name", field_name_condition_types),
)


def _transformation_type_name(transformation: Any) -> str:
    """Return the registered YAML type name of a transformation instance."""
    transformation_class = type(transformation)
    if transformation_class in _TRANSFORMATION_TYPE_NAMES:
        return _TRANSFORMATION_TYPE_NAMES[transformation_class]
    for registered_class, type_name in _TRANSFORMATION_TYPE_NAMES.items():
        if isinstance(transformation, registered_class):
            return type_name
    return transformation_class.__name__


def _condition_type_name(condition: Any) -> str:
    """Return the registered YAML condition type name of a condition instance."""
    for _group, registry in _CONDITION_REGISTRIES:
        for type_name, condition_class in registry.items():
            if isinstance(condition, condition_class):
                return type_name
    return type(condition).__name__


def _item_identifier(item: ProcessingItem) -> str:
    """Return the processing item identifier, which is always populated after construction."""
    return item.identifier if item.identifier is not None else f"processing-item-{id(item)}"


def _key_suffix(key: Any) -> str:
    """Render a mapping key as a YAML/pointer-like suffix, e.g. ``[\"Hostname\"]``."""
    return f"[{json.dumps(str(key), ensure_ascii=False)}]"


def _walk_expression_identifiers(expression: ConditionExpression) -> set[str]:
    """Collect all condition identifier names referenced by a parsed expression tree."""
    names: set[str] = set()
    if isinstance(expression, ConditionIdentifier):
        names.add(expression.identifier)
    for child in getattr(expression, "__dataclass_fields__", {}):
        value = getattr(expression, child, None)
        if isinstance(value, ConditionExpression):
            names.update(_walk_expression_identifiers(value))
        elif isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, ConditionExpression):
                    names.update(_walk_expression_identifiers(item))
    return names


@dataclass(frozen=True)
class SourceRef:
    """Locates an effective configuration element in a specific configuration layer."""

    source: str
    path: str | None = None
    layer: int = 0
    pointer: str = ""
    entry_id: str | None = None

    def label(self) -> str:
        """Return a compact human-readable locator used in the short report."""
        location = f"{self.source}#{self.pointer}" if self.pointer else self.source
        if self.entry_id is not None:
            location = f"{location} (id={self.entry_id})"
        return location

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class ConfigLayer:
    """One local pipeline configuration file or parsed mapping in layer order."""

    config: dict[str, Any]
    source: str
    path: str | None = None
    order: int = 0
    scope: str = "layer"

    @classmethod
    def from_yaml(
        cls,
        text: str,
        *,
        source: str = "<yaml-layer>",
        path: str | None = None,
        order: int = 0,
        scope: str = "layer",
    ) -> "ConfigLayer":
        """Parse a YAML pipeline configuration document into a layer."""
        try:
            parsed = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise SigmaPipelineParsingError(
                f"Error parsing pipeline configuration {source}: {exc}"
            ) from exc
        if parsed is None:
            parsed = {}
        if not isinstance(parsed, dict):
            raise SigmaConfigurationError(
                f"Pipeline configuration {source} must contain a YAML mapping at its root."
            )
        return cls(config=parsed, source=source, path=path, order=order, scope=scope)

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        order: int = 0,
        scope: str = "layer",
    ) -> "ConfigLayer":
        """Load a pipeline configuration layer from a local YAML file."""
        file_path = Path(path)
        text = file_path.read_text(encoding="utf-8")
        return cls.from_yaml(
            text,
            source=file_path.name,
            path=str(file_path.resolve()),
            order=order,
            scope=scope,
        )


@dataclass(frozen=True)
class AuditedVocabulary:
    """Approved regional vocabulary that override keys are allowed to use."

    An empty ``fields``/``values`` set means that no allow-list is defined for that
    dimension and keys are not restricted.
    """

    name: str = "audited-regional-vocabulary"
    fields: frozenset[str] = field(default_factory=frozenset)
    values: frozenset[str] = field(default_factory=frozenset)
    enforce_fields: bool = True
    enforce_values: bool = True

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> "AuditedVocabulary":
        if data is None:
            return cls()
        return cls(
            name=str(data.get("name", "audited-regional-vocabulary")),
            fields=frozenset(str(item) for item in data.get("fields", []) or []),
            values=frozenset(str(item) for item in data.get("values", []) or []),
            enforce_fields=bool(data.get("enforce_fields", True)),
            enforce_values=bool(data.get("enforce_values", True)),
        )

    def allows_field(self, key: str) -> bool:
        return not self.enforce_fields or not self.fields or key in self.fields

    def allows_value(self, key: str) -> bool:
        return not self.enforce_values or not self.values or key in self.values


@dataclass
class InvalidConfig:
    """A configuration problem recorded by the rehearsal instead of aborting the audit."""

    code: str
    message: str
    source: str = ""
    path: str | None = None
    pointer: str = ""
    entry_id: str | None = None
    severity: str = "error"
    category: str = ChangeCategory.INVALID_CONFIG

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class NameResolution:
    """Effective source for a name that appears in multiple configuration layers."""

    kind: str
    name: str
    candidates: list[SourceRef]
    effective: SourceRef
    note: str = ""

    @property
    def overridden(self) -> bool:
        return len(self.candidates) > 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "note": self.note,
            "overridden": self.overridden,
            "candidates": [ref.to_dict() for ref in self.candidates],
            "effective": self.effective.to_dict(),
        }


@dataclass
class LayerInfo:
    """Summary of one participating configuration layer."""

    order: int
    source: str
    path: str | None
    scope: str
    pipeline_name: str | None
    priority: Any
    allowed_backends: list[str]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class TableEntryUse:
    """One lookup-table entry that was referenced while rehearsing a rule."""

    key: str | None
    targets: list[str]
    hit_count: int = 1
    source: SourceRef | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "targets": self.targets,
            "hit_count": self.hit_count,
            "source": self.source.to_dict() if self.source is not None else None,
        }


@dataclass
class LookupTableReport:
    """A lookup table (mapping dictionary) that was actually referenced by the rule."""

    table_id: str
    transformation_type: str
    category: str
    source: SourceRef
    entries: list[TableEntryUse] = field(default_factory=list)
    declared_keys: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "table_id": self.table_id,
            "transformation_type": self.transformation_type,
            "category": self.category,
            "source": self.source.to_dict(),
            "entries": [entry.to_dict() for entry in self.entries],
            "declared_keys": self.declared_keys,
        }


@dataclass
class ConditionNameBinding:
    """One named condition in a condition expression mapping."""

    name: str
    condition_type: str
    referenced: bool
    source: SourceRef | None = None
    definition: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "condition_type": self.condition_type,
            "referenced": self.referenced,
            "source": self.source.to_dict() if self.source is not None else None,
            "definition": self.definition,
        }


@dataclass
class ConditionNameMappingReport:
    """Condition name mapping of one processing item and condition group."""

    item_id: str
    group: str
    expression: str | None
    bindings: list[ConditionNameBinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "group": self.group,
            "expression": self.expression,
            "bindings": [binding.to_dict() for binding in self.bindings],
        }


@dataclass
class ReplacementRecord:
    """One actually applied field replacement (字段替换)."""

    item_id: str | None
    transformation_type: str
    field: str | None
    targets: list[str]
    applied: bool = True
    hit_count: int = 1
    source: SourceRef | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class ValueReplacementRecord:
    """One actually applied value replacement (值替换)."""

    item_id: str | None
    transformation_type: str
    field: str | None
    input: str
    outputs: list[str]
    lookup_key: str | None = None
    changed: bool = True
    hit_count: int = 1
    source: SourceRef | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class BackendDifference:
    """A backend scope difference (后端差异) between configuration layers."""

    backend: str
    status: str
    declared_in: list[SourceRef] = field(default_factory=list)
    effective_source: SourceRef | None = None
    effective: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "status": self.status,
            "effective": self.effective,
            "declared_in": [ref.to_dict() for ref in self.declared_in],
            "effective_source": (
                self.effective_source.to_dict() if self.effective_source is not None else None
            ),
        }


@dataclass
class ChangeReport:
    """Result of an offline change rehearsal with a short manager-facing report."""

    layers: list[LayerInfo] = field(default_factory=list)
    rule_title: str | None = None
    rule_id: str | None = None
    vocabulary_name: str | None = None
    lookup_tables: list[LookupTableReport] = field(default_factory=list)
    field_replacements: list[ReplacementRecord] = field(default_factory=list)
    value_replacements: list[ValueReplacementRecord] = field(default_factory=list)
    condition_name_mappings: list[ConditionNameMappingReport] = field(default_factory=list)
    backend_differences: list[BackendDifference] = field(default_factory=list)
    name_resolutions: list[NameResolution] = field(default_factory=list)
    invalid_configs: list[InvalidConfig] = field(default_factory=list)
    approval_entry: SourceRef | None = None

    @property
    def ok(self) -> bool:
        """True if no error-severity invalid configuration was recorded."""
        return all(issue.severity != "error" for issue in self.invalid_configs)

    @property
    def entry(self) -> SourceRef | None:
        """Short alias for :attr:`approval_entry`, the entry causing the approved change."""
        return self.approval_entry

    @property
    def entry_point(self) -> SourceRef | None:
        """Short alias for :attr:`approval_entry`."""
        return self.approval_entry

    def summary(self) -> dict[str, Any]:
        """Return compact counts suitable for logs or a manager dashboard."""
        overridden = [resolution for resolution in self.name_resolutions if resolution.overridden]
        return {
            "layers": len(self.layers),
            "referenced_lookup_tables": len(self.lookup_tables),
            "field_replacements": len(self.field_replacements),
            "value_replacements": len(self.value_replacements),
            "condition_name_mappings": len(self.condition_name_mappings),
            "backend_differences": len(self.backend_differences),
            "same_name_resolutions": len(self.name_resolutions),
            "effective_overrides": len(overridden),
            "invalid_configs": len(self.invalid_configs),
            "ok": self.ok,
            "approval_entry": self.approval_entry.label() if self.approval_entry else None,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_title": self.rule_title,
            "rule_id": self.rule_id,
            "vocabulary_name": self.vocabulary_name,
            "ok": self.ok,
            "approval_entry": self.approval_entry.to_dict() if self.approval_entry else None,
            "summary": self.summary(),
            "layers": [layer.to_dict() for layer in self.layers],
            "lookup_tables": [table.to_dict() for table in self.lookup_tables],
            "field_replacements": [record.to_dict() for record in self.field_replacements],
            "value_replacements": [record.to_dict() for record in self.value_replacements],
            "condition_name_mappings": [
                mapping.to_dict() for mapping in self.condition_name_mappings
            ],
            "backend_differences": [
                difference.to_dict() for difference in self.backend_differences
            ],
            "name_resolutions": [resolution.to_dict() for resolution in self.name_resolutions],
            "invalid_configs": [issue.to_dict() for issue in self.invalid_configs],
        }

    def to_json(self, *, indent: int | None = 2, ensure_ascii: bool = False) -> str:
        """Serialize the full report as JSON."""
        return json.dumps(
            self.to_dict(),
            indent=indent,
            ensure_ascii=ensure_ascii,
            default=str,
        )

    def render(self) -> str:
        """Render the full human-readable rehearsal report."""
        lines = [self.short_report(), "", "== 查找表（真正引用） =="]
        for table in self.lookup_tables:
            lines.append(
                f"- [{CATEGORY_LABELS_ZH.get(table.category, table.category)}] "
                f"{table.transformation_type} id={table.table_id} @ {table.source.label()}"
            )
            for entry in table.entries:
                source = f" <- {entry.source.label()}" if entry.source is not None else ""
                lines.append(f"    {entry.key!r} -> {', '.join(entry.targets)}{source}")
        if self.condition_name_mappings:
            lines.extend(["", "== 条件名称映射 =="])
            for mapping in self.condition_name_mappings:
                lines.append(
                    f"- item={mapping.item_id} group={mapping.group} expr={mapping.expression!r}"
                )
                for binding in mapping.bindings:
                    source = f" @ {binding.source.label()}" if binding.source is not None else ""
                    lines.append(
                        f"    {binding.name} -> {binding.condition_type}"
                        f"（{'表达式引用' if binding.referenced else '未被表达式引用'}）{source}"
                    )
        if self.backend_differences:
            lines.extend(["", "== 后端差异 =="])
            for difference in self.backend_differences:
                sources = ", ".join(ref.source for ref in difference.declared_in)
                effective = (
                    difference.effective_source.label()
                    if difference.effective_source is not None
                    else "<none>"
                )
                lines.append(
                    f"- {difference.backend}: {difference.status}; 声明层=[{sources}]; 生效来源={effective}"
                )
        if self.name_resolutions:
            lines.extend(["", "== 同名条目生效来源 =="])
            for resolution in self.name_resolutions:
                candidates = " -> ".join(ref.label() for ref in resolution.candidates)
                lines.append(
                    f"- [{resolution.kind}] {resolution.name}: {candidates} "
                    f"=> 生效 {resolution.effective.label()}"
                )
        if self.invalid_configs:
            lines.extend(["", "== 无效配置 =="])
            for issue in self.invalid_configs:
                location = issue.pointer or issue.source
                lines.append(f"- [{issue.code}] {issue.source}#{location}: {issue.message}")
        return "\n".join(lines)

    def short_report(self) -> str:
        """Return the very short manager report that points at the approving entry."""
        rule_part = f" · 规则《{self.rule_title}》" if self.rule_title else ""
        lines = [f"离线变更预演：{len(self.layers)} 个配置层{rule_part}"]
        backend_note = ""
        dropped = [d for d in self.backend_differences if not d.effective]
        if self.backend_differences:
            backend_note = f" · 后端差异 {len(self.backend_differences)}（收窄 {len(dropped)}）"
        lines.append(
            f"字段替换 {len(self.field_replacements)} 条/查找表 {len(self.lookup_tables)}"
            f" · 值替换 {len(self.value_replacements)} 条"
            f" · 条件名称映射 {len(self.condition_name_mappings)} 组{backend_note}"
            f" · 无效配置 {len(self.invalid_configs)} 条"
        )
        overridden = [r for r in self.name_resolutions if r.overridden]
        if overridden:
            sample = overridden[0]
            lines.append(
                f"同名生效：{len(overridden)} 项；例：[{sample.kind}] {sample.name} "
                f"=> {sample.effective.source}"
            )
        if self.approval_entry is not None:
            lines.append(f"批准改变入口：{self.approval_entry.label()}")
        if self.invalid_configs:
            shown = self.invalid_configs[:3]
            details = "；".join(
                f"{issue.source}{('#' + issue.pointer) if issue.pointer else ''}: {issue.message}"
                for issue in shown
            )
            if len(self.invalid_configs) > len(shown):
                details += f"；等 {len(self.invalid_configs)} 条"
            lines.append(f"无效配置：{details}")
        return "\n".join(lines)


RehearsalReport = ChangeReport


@dataclass
class LayerMergeResult:
    """Merged effective configuration plus all provenance and audit records."""

    config: dict[str, Any]
    layers: list[ConfigLayer]
    vocabulary: AuditedVocabulary | None
    issues: list[InvalidConfig]
    resolutions: list[NameResolution]
    item_sources: dict[str, SourceRef]
    position_sources: dict[str, list[SourceRef]]
    mapping_sources: dict[tuple[str, str], SourceRef]
    condition_sources: dict[tuple[str, str, str], SourceRef]
    condition_defs: dict[tuple[str, str, str], dict[str, Any]]
    backend_declarations: list[tuple[SourceRef, list[str]]]
    pipeline_name_sources: list[SourceRef]


class LayerMerger:
    """Merge ordered configuration layers while recording effective sources."""

    def __init__(self, layers: Sequence[ConfigLayer], vocabulary: AuditedVocabulary | None):
        self.layers = list(layers)
        self.vocabulary = vocabulary
        self.issues: list[InvalidConfig] = []
        self.resolutions: list[NameResolution] = []
        self.item_sources: dict[str, SourceRef] = {}
        self.position_sources: dict[str, list[SourceRef]] = {key: [] for key in _ITEM_LIST_KEYS}
        self.mapping_sources: dict[tuple[str, str], SourceRef] = {}
        self.condition_sources: dict[tuple[str, str, str], SourceRef] = {}
        self.condition_defs: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.backend_declarations: list[tuple[SourceRef, list[str]]] = []
        self.pipeline_name_sources: list[SourceRef] = []
        self._item_indexes: dict[str, dict[str, int]] = {key: {} for key in _ITEM_LIST_KEYS}
        self._item_candidates: dict[str, list[SourceRef]] = {}
        self._mapping_candidates: dict[tuple[str, str], list[SourceRef]] = {}
        self._condition_candidates: dict[tuple[str, str, str], list[SourceRef]] = {}

    def merge(self) -> LayerMergeResult:
        merged: dict[str, Any] = {}
        for layer in self.layers:
            for top_key, incoming in layer.config.items():
                if top_key in _VOCABULARY_KEYS:
                    continue
                if top_key in _ITEM_LIST_KEYS:
                    self._merge_item_section(merged, layer, top_key, incoming)
                elif top_key == "vars" and isinstance(incoming, Mapping):
                    self._merge_vars(merged, layer, dict(incoming))
                elif top_key == "allowed_backends":
                    backends = [str(item) for item in (incoming or [])]
                    merged[top_key] = backends
                    ref = self._ref(layer, pointer="allowed_backends")
                    self.backend_declarations.append((ref, backends))
                elif top_key == "name":
                    merged[top_key] = incoming
                    self.pipeline_name_sources.append(
                        self._ref(
                            layer, pointer="name", entry_id=str(incoming) if incoming else None
                        )
                    )
                elif top_key == "priority":
                    merged[top_key] = incoming
                else:
                    merged[top_key] = _deep_merge(merged.get(top_key), copy.deepcopy(incoming))
        if len(self.pipeline_name_sources) > 1:
            self.resolutions.append(
                NameResolution(
                    kind="pipeline_name",
                    name=str(merged.get("name", "")),
                    candidates=self.pipeline_name_sources,
                    effective=self.pipeline_name_sources[-1],
                    note="Pipeline name declared by multiple layers; last layer wins.",
                )
            )
        return LayerMergeResult(
            config=merged,
            layers=self.layers,
            vocabulary=self.vocabulary,
            issues=self.issues,
            resolutions=self.resolutions,
            item_sources=self.item_sources,
            position_sources=self.position_sources,
            mapping_sources=self.mapping_sources,
            condition_sources=self.condition_sources,
            condition_defs=self.condition_defs,
            backend_declarations=self.backend_declarations,
            pipeline_name_sources=self.pipeline_name_sources,
        )

    def _ref(
        self,
        layer: ConfigLayer,
        *,
        pointer: str,
        entry_id: str | None = None,
    ) -> SourceRef:
        return SourceRef(
            source=layer.source,
            path=layer.path,
            layer=layer.order,
            pointer=pointer,
            entry_id=entry_id,
        )

    def _issue(
        self,
        code: str,
        message: str,
        ref: SourceRef,
        *,
        severity: str = "error",
    ) -> None:
        self.issues.append(
            InvalidConfig(
                code=code,
                message=message,
                source=ref.source,
                path=ref.path,
                pointer=ref.pointer,
                entry_id=ref.entry_id,
                severity=severity,
            )
        )

    def _merge_vars(
        self, merged: dict[str, Any], layer: ConfigLayer, incoming: dict[str, Any]
    ) -> None:
        variables = merged.setdefault("vars", {})
        for name, value in incoming.items():
            ref = self._ref(layer, pointer=f"vars{_key_suffix(name)}")
            if name in variables:
                candidates = self._mapping_candidates.setdefault(("vars", name), [])
                if not candidates:
                    previous = self.item_sources.get(f"var:{name}")
                    if previous is not None:
                        candidates.append(previous)
                candidates.append(ref)
                if len(candidates) > 1:
                    self.resolutions.append(
                        NameResolution(
                            kind="variable",
                            name=str(name),
                            candidates=list(candidates),
                            effective=ref,
                        )
                    )
            else:
                self._mapping_candidates[("vars", name)] = [ref]
            variables[name] = copy.deepcopy(value)
            self.item_sources[f"var:{name}"] = ref

    def _merge_item_section(
        self,
        merged: dict[str, Any],
        layer: ConfigLayer,
        section: str,
        incoming_items: Any,
    ) -> None:
        if not isinstance(incoming_items, list):
            ref = self._ref(layer, pointer=section)
            self._issue(
                "invalid_section",
                f"Configuration section '{section}' must be a list of items.",
                ref,
            )
            return
        bucket = merged.setdefault(section, [])
        assert isinstance(bucket, list)
        indexes = self._item_indexes[section]
        position_refs = self.position_sources[section]
        for raw_index, raw_item in enumerate(incoming_items):
            if not isinstance(raw_item, dict):
                ref = self._ref(layer, pointer=f"{section}[{raw_index}]")
                self._issue("invalid_item", f"{section}[{raw_index}] must be a mapping.", ref)
                continue
            item_id = raw_item.get("id")
            item_id_str = str(item_id) if item_id is not None else None
            item_ref = self._ref(
                layer,
                pointer=f"{section}[{raw_index}]",
                entry_id=item_id_str,
            )
            if item_id_str is not None and item_id_str in indexes:
                position = indexes[item_id_str]
                existing = bucket[position]
                self._merge_item_dict(
                    existing,
                    raw_item,
                    layer=layer,
                    section=section,
                    raw_index=raw_index,
                    item_id=item_id_str,
                )
                bucket[position] = existing
                position_refs[position] = item_ref
                candidates = self._item_candidates.setdefault(item_id_str, [])
                candidates.append(item_ref)
                if len(candidates) > 1:
                    self.resolutions.append(
                        NameResolution(
                            kind="item_id",
                            name=item_id_str,
                            candidates=list(candidates),
                            effective=item_ref,
                            note=f"Same item id in {len(candidates)} layers; later layer wins.",
                        )
                    )
            else:
                new_item = copy.deepcopy(raw_item)
                bucket.append(new_item)
                position = len(bucket) - 1
                if item_id_str is not None:
                    indexes[item_id_str] = position
                    self.item_sources[item_id_str] = item_ref
                    self._item_candidates[item_id_str] = [item_ref]
                position_refs.append(item_ref)
                self._index_item_parts(
                    new_item,
                    layer=layer,
                    section=section,
                    raw_index=raw_index,
                    item_id=item_id_str,
                )

    def _merge_item_dict(
        self,
        existing: dict[str, Any],
        incoming: dict[str, Any],
        *,
        layer: ConfigLayer,
        section: str,
        raw_index: int,
        item_id: str,
    ) -> None:
        for key, value in incoming.items():
            if key == "mapping" and isinstance(value, Mapping):
                existing_mapping = existing.setdefault("mapping", {})
                if not isinstance(existing_mapping, dict):
                    existing_mapping = {}
                    existing["mapping"] = existing_mapping
                self._merge_mapping_table(
                    existing_mapping,
                    dict(value),
                    layer=layer,
                    section=section,
                    raw_index=raw_index,
                    item_id=item_id,
                    transformation_type=str(incoming.get("type", existing.get("type", ""))),
                )
            elif key in {group[0] for group in _CONDITION_GROUPS} and isinstance(value, Mapping):
                existing_conditions = existing.setdefault(key, {})
                if not isinstance(existing_conditions, dict):
                    existing_conditions = {}
                    existing[key] = existing_conditions
                group_name = next(group[2] for group in _CONDITION_GROUPS if group[0] == key)
                self._merge_condition_mapping(
                    existing_conditions,
                    dict(value),
                    group=key,
                    group_name=group_name,
                    layer=layer,
                    section=section,
                    raw_index=raw_index,
                    item_id=item_id,
                )
            elif key in {group[0] for group in _CONDITION_GROUPS} and isinstance(value, list):
                existing_conditions = existing.setdefault(key, [])
                if isinstance(existing_conditions, list):
                    existing_conditions.extend(copy.deepcopy(value))
                else:
                    existing[key] = copy.deepcopy(value)
            else:
                existing[key] = copy.deepcopy(value)
        self.item_sources[item_id] = self._ref(
            layer, pointer=f"{section}[{raw_index}]", entry_id=item_id
        )

    def _index_item_parts(
        self,
        item: dict[str, Any],
        *,
        layer: ConfigLayer,
        section: str,
        raw_index: int,
        item_id: str | None,
    ) -> None:
        mapping = item.get("mapping")
        if isinstance(mapping, dict) and item_id is not None:
            transformation_type = str(item.get("type", ""))
            for key in mapping:
                key_str = str(key)
                ref = self._ref(
                    layer,
                    pointer=f"{section}[{raw_index}].mapping{_key_suffix(key)}",
                    entry_id=item_id,
                )
                self.mapping_sources[(item_id, key_str)] = ref
                self._mapping_candidates.setdefault((item_id, key_str), [ref])
                self._check_vocabulary(
                    key_str,
                    ref,
                    category=(
                        ChangeCategory.VALUE_REPLACEMENT
                        if transformation_type == "map_string"
                        else ChangeCategory.FIELD_REPLACEMENT
                    ),
                )
        for group_key, _expr_key, group_name in _CONDITION_GROUPS:
            conditions = item.get(group_key)
            if isinstance(conditions, dict) and item_id is not None:
                for condition_name, definition in conditions.items():
                    name_str = str(condition_name)
                    ref = self._ref(
                        layer,
                        pointer=f"{section}[{raw_index}].{group_key}{_key_suffix(condition_name)}",
                        entry_id=item_id,
                    )
                    self.condition_sources[(item_id, group_name, name_str)] = ref
                    self.condition_defs[(item_id, group_name, name_str)] = copy.deepcopy(
                        definition if isinstance(definition, dict) else {"value": definition}
                    )
                    self._condition_candidates.setdefault((item_id, group_name, name_str), [ref])

    def _merge_mapping_table(
        self,
        existing_mapping: dict[str, Any],
        incoming_mapping: dict[str, Any],
        *,
        layer: ConfigLayer,
        section: str,
        raw_index: int,
        item_id: str,
        transformation_type: str,
    ) -> None:
        is_value_table = transformation_type == "map_string"
        for raw_key, raw_value in incoming_mapping.items():
            key_str = str(raw_key)
            ref = self._ref(
                layer,
                pointer=f"{section}[{raw_index}].mapping{_key_suffix(raw_key)}",
                entry_id=item_id,
            )
            if not self._check_vocabulary(
                key_str,
                ref,
                category=(
                    ChangeCategory.VALUE_REPLACEMENT
                    if is_value_table
                    else ChangeCategory.FIELD_REPLACEMENT
                ),
            ):
                continue
            candidates_key = (item_id, key_str)
            candidates = self._mapping_candidates.setdefault(candidates_key, [])
            if key_str in {str(existing_key) for existing_key in existing_mapping}:
                candidates.append(ref)
                if len(candidates) > 1:
                    self.resolutions.append(
                        NameResolution(
                            kind="mapping_key",
                            name=key_str,
                            candidates=list(candidates),
                            effective=ref,
                            note="Same lookup-table key in multiple layers; later value wins.",
                        )
                    )
            else:
                candidates.append(ref)
            existing_mapping[raw_key] = copy.deepcopy(raw_value)
            self.mapping_sources[candidates_key] = ref

    def _merge_condition_mapping(
        self,
        existing_conditions: dict[str, Any],
        incoming_conditions: dict[str, Any],
        *,
        group: str,
        group_name: str,
        layer: ConfigLayer,
        section: str,
        raw_index: int,
        item_id: str,
    ) -> None:
        for condition_name, definition in incoming_conditions.items():
            name_str = str(condition_name)
            ref = self._ref(
                layer,
                pointer=f"{section}[{raw_index}].{group}{_key_suffix(condition_name)}",
                entry_id=item_id,
            )
            candidates_key = (item_id, group_name, name_str)
            candidates = self._condition_candidates.setdefault(candidates_key, [])
            if condition_name in existing_conditions:
                candidates.append(ref)
                if len(candidates) > 1:
                    self.resolutions.append(
                        NameResolution(
                            kind="condition_name",
                            name=name_str,
                            candidates=list(candidates),
                            effective=ref,
                            note="Same condition name in multiple layers; later definition wins.",
                        )
                    )
            else:
                candidates.append(ref)
            existing_conditions[condition_name] = copy.deepcopy(definition)
            self.condition_sources[candidates_key] = ref
            self.condition_defs[candidates_key] = copy.deepcopy(
                definition if isinstance(definition, dict) else {"value": definition}
            )

    def _check_vocabulary(self, key: str, ref: SourceRef, *, category: str) -> bool:
        if self.vocabulary is None:
            return True
        allowed = (
            self.vocabulary.allows_value(key)
            if category == ChangeCategory.VALUE_REPLACEMENT
            else self.vocabulary.allows_field(key)
        )
        if not allowed:
            dimension = "value" if category == ChangeCategory.VALUE_REPLACEMENT else "field"
            self._issue(
                "vocabulary_violation",
                f"Override key {key!r} is outside the audited vocabulary "
                f"{self.vocabulary.name!r} ({dimension} vocabulary); override rejected.",
                ref,
            )
            return False
        return True


def _deep_merge(base: Any, incoming: Any) -> Any:
    """Recursively merge mappings; other values are replaced by ``incoming``."""
    if isinstance(base, dict) and isinstance(incoming, Mapping):
        merged = dict(base)
        for key, value in incoming.items():
            merged[key] = _deep_merge(merged.get(key), value)
        return merged
    return copy.deepcopy(incoming)


def _vocabulary_from_layers(
    layers: Sequence[ConfigLayer], provided: AuditedVocabulary | None
) -> AuditedVocabulary | None:
    if provided is not None:
        return provided
    blocks: list[dict[str, Any]] = []
    for layer in layers:
        for key in _VOCABULARY_KEYS:
            block = layer.config.get(key)
            if isinstance(block, Mapping):
                blocks.append(dict(block))
    if not blocks:
        return None
    merged_block: dict[str, Any] = {}
    for block in blocks:
        for key, value in block.items():
            if key in ("fields", "values") and isinstance(value, list):
                merged_block.setdefault(key, [])
                merged_block[key].extend(value)
            else:
                merged_block[key] = value
    return AuditedVocabulary.from_dict(merged_block)


def merge_config_layers(
    layers: Iterable[ConfigLayer | Mapping[str, Any] | str | Path],
    vocabulary: AuditedVocabulary | Mapping[str, Any] | None = None,
) -> LayerMergeResult:
    """Merge ordered configuration layers and return the effective config with provenance."""
    layer_list = [coerce_layer(layer, order=index) for index, layer in enumerate(layers)]
    if isinstance(vocabulary, Mapping):
        vocabulary = AuditedVocabulary.from_dict(vocabulary)
    vocabulary = _vocabulary_from_layers(layer_list, vocabulary)
    return LayerMerger(layer_list, vocabulary).merge()


merge_layers = merge_config_layers


def coerce_layer(
    spec: ConfigLayer | Mapping[str, Any] | str | Path, *, order: int = 0
) -> ConfigLayer:
    """Normalize a layer specification (``ConfigLayer``, mapping, YAML text or file path)."""
    if isinstance(spec, ConfigLayer):
        spec.order = order
        return spec
    if isinstance(spec, Mapping):
        return ConfigLayer(config=dict(spec), source=f"<inline-layer-{order}>", order=order)
    if isinstance(spec, (str, Path)):
        text = str(spec)
        path = Path(text)
        if path.is_file():
            return ConfigLayer.from_file(path, order=order)
        return ConfigLayer.from_yaml(text, source=f"<yaml-layer-{order}>", order=order)
    raise SigmaConfigurationError(f"Unsupported configuration layer specification: {type(spec)!r}")


def build_pipeline_collecting(
    config: Mapping[str, Any],
    *,
    policy: Any = None,
    position_sources: Mapping[str, Sequence[SourceRef]] | None = None,
) -> tuple[ProcessingPipeline | None, list[InvalidConfig]]:
    """Build a :class:`ProcessingPipeline` recording per-item configuration failures.

    Unlike :meth:`ProcessingPipeline.from_dict`, one invalid item does not discard the
    valid items; failures are returned as :class:`InvalidConfig` records with source
    pointers when ``position_sources`` is supplied by the layer merger.
    """
    issues: list[InvalidConfig] = []
    config_dict = dict(config)
    try:
        check_alias_expansion(config_dict, SigmaConfigurationError)
    except SigmaConfigurationError as exc:
        issues.append(InvalidConfig(code="alias_expansion", message=str(exc), pointer="$"))

    known_keys = {
        "vars",
        "transformations",
        "postprocessing",
        "finalizers",
        "priority",
        "name",
        "allowed_backends",
    }
    for key in config_dict:
        if key not in known_keys and key not in _VOCABULARY_KEYS:
            issues.append(
                InvalidConfig(
                    code="unknown_config_key",
                    message=f"Unknown pipeline configuration key '{key}'",
                    pointer=key,
                )
            )

    def source_for(section: str, position: int) -> SourceRef | None:
        if position_sources is None:
            return None
        refs = position_sources.get(section)
        if refs is None or position >= len(refs):
            return None
        return refs[position]

    def build_items(
        section: str,
        builder: type[ProcessingItem] | type[QueryPostprocessingItem],
    ) -> list[Any]:
        built: list[Any] = []
        for position, item_def in enumerate(config_dict.get(section, []) or []):
            ref = source_for(section, position)
            try:
                if not isinstance(item_def, dict):
                    raise SigmaConfigurationError(f"Item {position + 1} must be a mapping")
                built.append(builder.from_dict(item_def, policy=policy))
            except (SigmaError, TypeError, ValueError, KeyError) as exc:
                issues.append(
                    InvalidConfig(
                        code="processing_item_build_error",
                        message=str(exc),
                        source=ref.source if ref is not None else "",
                        path=ref.path if ref is not None else None,
                        pointer=ref.pointer if ref is not None else f"{section}[{position}]",
                        entry_id=(
                            ref.entry_id
                            if ref is not None
                            else item_def.get("id") if isinstance(item_def, dict) else None
                        ),
                    )
                )
        return built

    items = build_items("transformations", ProcessingItem)
    postprocessing_items = build_items("postprocessing", QueryPostprocessingItem)

    built_finalizers: list[Finalizer] = []
    for position, finalizer_def in enumerate(config_dict.get("finalizers", []) or []):
        ref = source_for("finalizers", position)
        try:
            if not isinstance(finalizer_def, dict):
                raise SigmaConfigurationError("Finalizer definition must be a mapping")
            fd = finalizer_def.copy()
            fd.pop("allow_template_vars", None)
            fd.pop("vars_allowed_paths", None)
            fd.pop("allow_external_sources", None)
            fd.pop("restrict_template_path", None)
            fd.pop("policy", None)
            finalizer_type = fd.pop("type")
            finalizer_class = finalizers[finalizer_type]
            if issubclass(finalizer_class, TemplateBase):
                fd["policy"] = policy
                fd["restrict_template_path"] = True
                finalizers_built = finalizer_class.from_dict(fd)
            elif finalizer_class is NestedFinalizer:
                finalizers_built = NestedFinalizer.from_dict(fd, policy=policy)
            else:
                finalizers_built = finalizer_class.from_dict(fd)
            built_finalizers.append(finalizers_built)
        except (SigmaError, TypeError, ValueError, KeyError) as exc:
            issues.append(
                InvalidConfig(
                    code="finalizer_build_error",
                    message=str(exc),
                    source=ref.source if ref is not None else "",
                    path=ref.path if ref is not None else None,
                    pointer=ref.pointer if ref is not None else f"finalizers[{position}]",
                )
            )

    try:
        pipeline = ProcessingPipeline(
            items=items,
            postprocessing_items=postprocessing_items,
            finalizers=built_finalizers,
            vars=dict(config_dict.get("vars", {}) or {}),
            priority=config_dict.get("priority", 0) or 0,
            name=config_dict.get("name"),
            allowed_backends=frozenset(config_dict.get("allowed_backends", []) or []),
            policy=policy,
        )
    except (SigmaError, TypeError, ValueError) as exc:
        issues.append(
            InvalidConfig(code="pipeline_construction_error", message=str(exc), pointer="$")
        )
        return None, issues
    return pipeline, issues


def collect_condition_name_mappings(
    pipeline: ProcessingPipeline,
    merge: LayerMergeResult | None = None,
) -> list[ConditionNameMappingReport]:
    """Extract condition name -> condition type mappings from a built pipeline."""
    reports: list[ConditionNameMappingReport] = []
    for item in pipeline.items:
        groups = (
            (item.rule_conditions, item.rule_condition_expression, "rule"),
            (
                item.detection_item_conditions,
                item.detection_item_condition_expression,
                "detection_item",
            ),
            (
                item.field_name_conditions,
                item.field_name_condition_expression,
                "field_name",
            ),
        )
        for conditions, expression, group_name in groups:
            if not isinstance(conditions, dict):
                continue
            item_id = _item_identifier(item)
            expression_str = expression.expression if expression is not None else None
            referenced: set[str] = set()
            if expression is not None:
                try:
                    referenced = _walk_expression_identifiers(expression)
                except Exception:  # defensive: malformed trees should not break reporting
                    referenced = set(conditions.keys())
            bindings: list[ConditionNameBinding] = []
            for name, condition in conditions.items():
                source_ref: SourceRef | None = None
                definition: dict[str, Any] = {}
                if merge is not None:
                    source_ref = merge.condition_sources.get((item_id, group_name, name))
                    definition = merge.condition_defs.get((item_id, group_name, name), {})
                bindings.append(
                    ConditionNameBinding(
                        name=name,
                        condition_type=_condition_type_name(condition),
                        referenced=name in referenced if expression is not None else True,
                        source=source_ref,
                        definition=definition,
                    )
                )
            reports.append(
                ConditionNameMappingReport(
                    item_id=item_id,
                    group=group_name,
                    expression=expression_str,
                    bindings=bindings,
                )
            )
    return reports


def _build_backend_differences(
    merge: LayerMergeResult,
    merged_config: Mapping[str, Any],
) -> list[BackendDifference]:
    """Compare ``allowed_backends`` declarations across layers with the effective scope."""
    if not merge.backend_declarations:
        return []
    effective_backends = {str(item) for item in (merged_config.get("allowed_backends") or [])}
    ordered_backends: list[str] = []
    for _ref, backends in merge.backend_declarations:
        for backend in backends:
            if backend not in ordered_backends:
                ordered_backends.append(backend)
    winning_ref = merge.backend_declarations[-1][0]
    differences: list[BackendDifference] = []
    for backend in ordered_backends:
        declared_in = [ref for ref, backends in merge.backend_declarations if backend in backends]
        if backend in effective_backends:
            effective_source = SourceRef(
                source=declared_in[-1].source,
                path=declared_in[-1].path,
                layer=declared_in[-1].layer,
                pointer="allowed_backends",
            )
            differences.append(
                BackendDifference(
                    backend=backend,
                    status="retained_in_effective_scope",
                    declared_in=declared_in,
                    effective_source=effective_source,
                    effective=True,
                )
            )
        else:
            differences.append(
                BackendDifference(
                    backend=backend,
                    status="dropped_by_later_layer",
                    declared_in=declared_in,
                    effective_source=winning_ref,
                    effective=False,
                )
            )
    return differences


class ChangeRehearsal:
    """Instrument a pipeline dry run and collect referenced tables and replacements."""

    def __init__(
        self,
        pipeline: ProcessingPipeline,
        *,
        merge: LayerMergeResult | None = None,
        vocabulary: AuditedVocabulary | None = None,
    ) -> None:
        self.pipeline = pipeline
        self.merge = merge
        self.vocabulary = vocabulary or (merge.vocabulary if merge is not None else None)
        self._field_events: list[dict[str, Any]] = []
        self._value_events: list[dict[str, Any]] = []
        self._restored: list[tuple[Any, str]] = []

    def run(
        self,
        rule: SigmaRule | Any,
        report: ChangeReport | None = None,
    ) -> ChangeReport:
        """Run the pipeline on a deep copy of *rule* and fill the rehearsal report."""
        if report is None:
            report = ChangeReport()
        if isinstance(rule, SigmaRule):
            report.rule_title = rule.title
            rule_id = getattr(rule, "id", None)
            report.rule_id = str(rule_id) if rule_id is not None else None
        rehearsed_rule = copy.deepcopy(rule)
        self._install_probes()
        try:
            self.pipeline.apply(rehearsed_rule)
        finally:
            self._restore_probes()
        self._collect_field_replacements(report)
        self._collect_value_replacements(report)
        self._collect_lookup_tables(report)
        if not report.condition_name_mappings:
            report.condition_name_mappings = collect_condition_name_mappings(
                self.pipeline, self.merge
            )
        self._finalize_approval_entry(report)
        return report

    def _item_applied(self, item_id: str) -> bool:
        applied_by_id = {
            _item_identifier(item): applied
            for item, applied in zip(self.pipeline.items, self.pipeline.applied)
        }
        return bool(applied_by_id.get(item_id, False))

    def _item_source(self, item_id: str) -> SourceRef:
        if self.merge is not None and item_id in self.merge.item_sources:
            return self.merge.item_sources[item_id]
        name = self.pipeline.name or "processing-pipeline"
        return SourceRef(source=name, pointer=f"transformations[id={item_id}]", entry_id=item_id)

    def _install_probes(self) -> None:
        for item in self.pipeline.items:
            transformation = item.transformation
            if isinstance(transformation, FieldMappingTransformation):
                self._probe_field_mapping(item, transformation)
            if isinstance(transformation, StringValueTransformation):
                self._probe_string_value(item, transformation)

    def _probe_field_mapping(
        self, item: ProcessingItem, transformation: FieldMappingTransformation
    ) -> None:
        original = transformation.apply_field_name
        transformation_type = _transformation_type_name(transformation)
        item_id = _item_identifier(item)

        def probe(field: str | None, *_args: Any) -> Any:
            result = original(field)
            if result is not None:
                key = self._matched_table_key(transformation, field)
                targets = [result] if isinstance(result, str) else list(result)
                self._field_events.append(
                    {
                        "item_id": item_id,
                        "type": transformation_type,
                        "field": field,
                        "key": key,
                        "targets": [str(target) for target in targets],
                    }
                )
            return result

        setattr(transformation, "apply_field_name", probe)
        self._restored.append((transformation, "apply_field_name"))

    def _probe_string_value(
        self, item: ProcessingItem, transformation: StringValueTransformation
    ) -> None:
        original = transformation.apply_string_value
        transformation_type = _transformation_type_name(transformation)
        item_id = _item_identifier(item)
        map_transformation = (
            transformation if isinstance(transformation, MapStringTransformation) else None
        )
        is_map = map_transformation is not None

        def probe(field: str | None, value: Any, *_args: Any) -> Any:
            result = original(field, value)
            plain = value.to_plain() if hasattr(value, "to_plain") else str(value)
            outputs: list[str] = []
            if result is not None:
                result_list = result if isinstance(result, list) else [result]
                outputs = [
                    item_value.to_plain() if hasattr(item_value, "to_plain") else str(item_value)
                    for item_value in result_list
                ]
            lookup_key: str | None = None
            if map_transformation is not None and isinstance(map_transformation.mapping, dict):
                candidate = str(value)
                if candidate in map_transformation.mapping:
                    lookup_key = candidate
            changed = plain not in outputs or (len(outputs) == 1 and outputs[0] != plain)
            if result is not None and (is_map or changed):
                self._value_events.append(
                    {
                        "item_id": item_id,
                        "type": transformation_type,
                        "field": field,
                        "input": plain,
                        "outputs": outputs,
                        "lookup_key": lookup_key,
                        "changed": changed,
                    }
                )
            return result

        setattr(transformation, "apply_string_value", probe)
        self._restored.append((transformation, "apply_string_value"))

    def _restore_probes(self) -> None:
        for obj, attr_name in reversed(self._restored):
            try:
                if attr_name in getattr(obj, "__dict__", {}):
                    delattr(obj, attr_name)
            except AttributeError:
                pass
        self._restored.clear()

    @staticmethod
    def _matched_table_key(
        transformation: FieldMappingTransformation,
        field: str | None,
    ) -> str | None:
        mapping = getattr(transformation, "mapping", None)
        if not isinstance(mapping, dict):
            return None
        if field in mapping:
            return str(field)
        prefix_class = None
        for registered_class in transformation_types.values():
            if registered_class.__name__ == "FieldPrefixMappingTransformation":
                prefix_class = registered_class
                break
        if (
            prefix_class is not None
            and isinstance(transformation, prefix_class)
            and field is not None
        ):
            for source_key in mapping:
                if (
                    source_key is not None
                    and isinstance(source_key, str)
                    and field.startswith(source_key)
                ):
                    return str(source_key)
        return None

    def _source_for_mapping_key(self, item_id: str, key: str | None) -> SourceRef | None:
        if self.merge is None or key is None:
            return None
        return self.merge.mapping_sources.get((item_id, key))

    def _aggregate(
        self,
        events: list[dict[str, Any]],
        key_func: Any,
    ) -> list[dict[str, Any]]:
        aggregated: dict[Any, dict[str, Any]] = {}
        order: list[Any] = []
        for event in events:
            key = key_func(event)
            if key not in aggregated:
                aggregated[key] = {**event, "hit_count": 1}
                order.append(key)
            else:
                aggregated[key]["hit_count"] += 1
        return [aggregated[key] for key in order]

    def _collect_field_replacements(self, report: ChangeReport) -> None:
        for event in self._aggregate(
            self._field_events,
            lambda e: (e["item_id"], e["field"], tuple(e["targets"])),
        ):
            source = self._source_for_mapping_key(event["item_id"], event["key"])
            if source is None and event["key"] is None:
                source = self._item_source(event["item_id"])
            report.field_replacements.append(
                ReplacementRecord(
                    item_id=event["item_id"],
                    transformation_type=event["type"],
                    field=event["field"],
                    targets=event["targets"],
                    applied=self._item_applied(event["item_id"]),
                    hit_count=event["hit_count"],
                    source=source,
                )
            )

    def _collect_value_replacements(self, report: ChangeReport) -> None:
        for event in self._aggregate(
            self._value_events,
            lambda e: (e["item_id"], e["field"], e["input"], tuple(e["outputs"])),
        ):
            source = self._source_for_mapping_key(event["item_id"], event["lookup_key"])
            if source is None:
                source = self._item_source(event["item_id"])
            report.value_replacements.append(
                ValueReplacementRecord(
                    item_id=event["item_id"],
                    transformation_type=event["type"],
                    field=event["field"],
                    input=event["input"],
                    outputs=event["outputs"],
                    lookup_key=event["lookup_key"],
                    changed=event["changed"],
                    hit_count=event["hit_count"],
                    source=source,
                )
            )

    def _collect_lookup_tables(self, report: ChangeReport) -> None:
        for item in self.pipeline.items:
            transformation = item.transformation
            if isinstance(transformation, FieldMappingTransformation) and isinstance(
                getattr(transformation, "mapping", None), dict
            ):
                self._collect_field_table(report, item, transformation)
            elif isinstance(transformation, MapStringTransformation) and isinstance(
                getattr(transformation, "mapping", None), dict
            ):
                self._collect_value_table(report, item, transformation)

    def _collect_field_table(
        self,
        report: ChangeReport,
        item: ProcessingItem,
        transformation: FieldMappingTransformation,
    ) -> None:
        mapping = transformation.mapping
        item_id = _item_identifier(item)
        referenced_keys: list[str] = []
        for event in self._field_events:
            if event["item_id"] != item_id or event["key"] is None:
                continue
            key = str(event["key"])
            if key not in referenced_keys:
                referenced_keys.append(key)
        if not referenced_keys:
            return
        entries: list[TableEntryUse] = []
        for key in referenced_keys:
            key_events = [
                event
                for event in self._field_events
                if event["item_id"] == item_id and str(event["key"]) == key
            ]
            targets: list[str] = []
            for event in key_events:
                for target in event["targets"]:
                    if target not in targets:
                        targets.append(target)
            entries.append(
                TableEntryUse(
                    key=None if key == "None" else key,
                    targets=targets,
                    hit_count=len(key_events),
                    source=self._source_for_mapping_key(item_id, key),
                )
            )
        report.lookup_tables.append(
            LookupTableReport(
                table_id=item_id,
                transformation_type=_transformation_type_name(transformation),
                category=ChangeCategory.FIELD_REPLACEMENT,
                source=self._item_source(item_id),
                entries=entries,
                declared_keys=[str(key) for key in mapping.keys()],
            )
        )

    def _collect_value_table(
        self,
        report: ChangeReport,
        item: ProcessingItem,
        transformation: MapStringTransformation,
    ) -> None:
        mapping = transformation.mapping
        item_id = _item_identifier(item)
        referenced_keys: list[str] = []
        for event in self._value_events:
            if event["item_id"] != item_id or event["lookup_key"] is None:
                continue
            key = str(event["lookup_key"])
            if key not in referenced_keys:
                referenced_keys.append(key)
        if not referenced_keys:
            return
        entries: list[TableEntryUse] = []
        for key in referenced_keys:
            key_events = [
                event
                for event in self._value_events
                if event["item_id"] == item_id and event["lookup_key"] == key
            ]
            targets: list[str] = []
            for event in key_events:
                for output in event["outputs"]:
                    if output not in targets:
                        targets.append(output)
            mapped = mapping.get(key)
            if mapped is not None:
                expected = [mapped] if isinstance(mapped, str) else [str(item) for item in mapped]
                for target in expected:
                    if target not in targets:
                        targets.append(target)
            entries.append(
                TableEntryUse(
                    key=key,
                    targets=targets,
                    hit_count=len(key_events),
                    source=self._source_for_mapping_key(item_id, key),
                )
            )
        report.lookup_tables.append(
            LookupTableReport(
                table_id=item_id,
                transformation_type=_transformation_type_name(transformation),
                category=ChangeCategory.VALUE_REPLACEMENT,
                source=self._item_source(item_id),
                entries=entries,
                declared_keys=[str(key) for key in mapping.keys()],
            )
        )

    def _finalize_approval_entry(self, report: ChangeReport) -> None:
        """Pick the effective source of the first referenced same-name override."""
        overridden_refs: set[tuple[str, str, str]] = set()
        for resolution in report.name_resolutions:
            if resolution.overridden:
                effective = resolution.effective
                overridden_refs.add((effective.source, effective.path or "", effective.pointer))
        for record in report.field_replacements:
            if record.source is not None:
                identity = (record.source.source, record.source.path or "", record.source.pointer)
                if identity in overridden_refs:
                    report.approval_entry = record.source
                    return
        for value_record in report.value_replacements:
            if value_record.source is not None:
                identity = (
                    value_record.source.source,
                    value_record.source.path or "",
                    value_record.source.pointer,
                )
                if identity in overridden_refs:
                    report.approval_entry = value_record.source
                    return
        for resolution in report.name_resolutions:
            if resolution.overridden:
                report.approval_entry = resolution.effective
                return


PipelineRehearsal = ChangeRehearsal
OfflineChangeRehearsal = ChangeRehearsal


def rehearse_layers(
    layers: Iterable[ConfigLayer | Mapping[str, Any] | str | Path],
    rule: SigmaRule | Any | None = None,
    *,
    vocabulary: AuditedVocabulary | Mapping[str, Any] | None = None,
    policy: Any = None,
    strict: bool = False,
) -> ChangeReport:
    """Load and merge ordered layers, build the pipeline and rehearse it against *rule*."""
    layer_list = [coerce_layer(layer, order=index) for index, layer in enumerate(layers)]
    if isinstance(vocabulary, Mapping):
        vocabulary = AuditedVocabulary.from_dict(vocabulary)
    merge = merge_config_layers(layer_list, vocabulary)
    pipeline, build_issues = build_pipeline_collecting(
        merge.config,
        policy=policy,
        position_sources=merge.position_sources,
    )
    report = ChangeReport(
        layers=[
            LayerInfo(
                order=layer.order,
                source=layer.source,
                path=layer.path,
                scope=layer.scope,
                pipeline_name=(
                    layer.config.get("name") if isinstance(layer.config.get("name"), str) else None
                ),
                priority=layer.config.get("priority"),
                allowed_backends=[
                    str(item) for item in (layer.config.get("allowed_backends") or [])
                ],
            )
            for layer in layer_list
        ],
        vocabulary_name=merge.vocabulary.name if merge.vocabulary is not None else None,
        invalid_configs=[*merge.issues, *build_issues],
        name_resolutions=merge.resolutions,
        backend_differences=_build_backend_differences(merge, merge.config),
    )
    if pipeline is not None:
        report.condition_name_mappings = collect_condition_name_mappings(pipeline, merge)
        if rule is not None:
            ChangeRehearsal(pipeline, merge=merge, vocabulary=merge.vocabulary).run(rule, report)
    if strict and report.invalid_configs:
        raise SigmaConfigurationError(
            "Offline rehearsal recorded invalid configuration: "
            + "; ".join(f"[{issue.code}] {issue.message}" for issue in report.invalid_configs)
        )
    return report


rehearse_config_layers = rehearse_layers
rehearse_configs = rehearse_layers
preview_changes = rehearse_layers


def audit_layers(
    layers: Iterable[ConfigLayer | Mapping[str, Any] | str | Path],
    *,
    vocabulary: AuditedVocabulary | Mapping[str, Any] | None = None,
    policy: Any = None,
) -> ChangeReport:
    """Run the configuration-only audit without a rule (no referenced-entry runtime data)."""
    return rehearse_layers(layers, rule=None, vocabulary=vocabulary, policy=policy)


def rehearse_files(
    config_paths: Sequence[str | Path],
    rule_path: str | Path | None = None,
    *,
    vocabulary_path: str | Path | None = None,
    vocabulary: AuditedVocabulary | Mapping[str, Any] | None = None,
    policy: Any = None,
    strict: bool = False,
) -> ChangeReport:
    """Load two or more local config files and one valid rule file and rehearse them."""
    layers = [ConfigLayer.from_file(path, order=index) for index, path in enumerate(config_paths)]
    if vocabulary is None and vocabulary_path is not None:
        vocabulary_data = yaml.safe_load(Path(vocabulary_path).read_text(encoding="utf-8"))
        if isinstance(vocabulary_data, Mapping):
            vocabulary = AuditedVocabulary.from_dict(vocabulary_data)
        elif isinstance(vocabulary_data, list):
            vocabulary = AuditedVocabulary(fields=frozenset(str(item) for item in vocabulary_data))
    rule: SigmaRule | None = None
    if rule_path is not None:
        rule_text = Path(rule_path).read_text(encoding="utf-8")
        rule = SigmaRule.from_yaml(rule_text)
    return rehearse_layers(
        layers,
        rule,
        vocabulary=vocabulary,
        policy=policy,
        strict=strict,
    )


rehearse_from_files = rehearse_files


def rehearse_pipeline(
    pipeline: ProcessingPipeline,
    rule: SigmaRule,
    *,
    vocabulary: AuditedVocabulary | None = None,
) -> ChangeReport:
    """Rehearse an already constructed pipeline against a rule without mutating it."""
    return ChangeRehearsal(pipeline, vocabulary=vocabulary).run(rule)


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point: ``python -m sigma.processing.rehearsal ...``."""
    parser = argparse.ArgumentParser(
        description="Offline change rehearsal for layered Sigma processing pipelines."
    )
    parser.add_argument(
        "configs",
        nargs="+",
        help="Pipeline YAML configs in layer order (shared first, local last).",
    )
    parser.add_argument(
        "--rule", help="Valid Sigma rule YAML used to determine referenced entries."
    )
    parser.add_argument("--vocabulary", help="Optional audited vocabulary YAML file.")
    parser.add_argument(
        "--json", action="store_true", dest="as_json", help="Print the full report as JSON."
    )
    parser.add_argument(
        "--full", action="store_true", help="Print the full report instead of the short report."
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with status 1 when invalid configs are recorded.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = rehearse_files(
        args.configs,
        args.rule,
        vocabulary_path=args.vocabulary,
    )
    if args.as_json:
        print(report.to_json())
    elif args.full:
        print(report.render())
    else:
        print(report.short_report())
    if args.strict and not report.ok:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
