"""Queryable cross-field constraint graph for the payment order domain.

A payment order is modeled as a graph:

* FieldNode instances are the addressable fields (payment_method,
  contact.phone, internal_note ...), each tagged with its group and access
  level (ordinary contact vs. reviewer-only internal remark).
* ConstraintRule instances are the cross-field relationships.  Each rule
  declares its trigger, the fields it reads, the single field that owns the
  error (responsible_field) and the execution path that may enforce it.
* GraphEdge instances are the directed relationships between field nodes.

The graph is the single source of truth used by the Marshmallow schemas and
by the two service paths.  ConstraintGraph.project returns the sub graph a
role is allowed to execute; projecting to the public role never contains a
restricted node or a rule that reads a restricted field.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any


class Role(str, Enum):
    """Execution roles for payment revisions and internal review."""

    PUBLIC = "public"
    """Ordinary operator / low-privilege revision path."""

    REVIEWER = "reviewer"
    """Review-and-sign post (shenqian gang) with internal-remark access."""

    @property
    def allows_restricted(self) -> bool:
        return self is Role.REVIEWER


class FieldGroup(str, Enum):
    ORDER = "order"
    DISCRIMINATOR = "discriminator"
    CONTACT = "contact"
    INTERNAL = "internal"


class Access(str, Enum):
    PUBLIC = "public"
    RESTRICTED = "restricted"


class GraphBoundaryError(RuntimeError):
    """Raised when a role projection would expose a restricted field."""


@dataclass(frozen=True)
class FieldNode:
    """A queryable field address in the constraint graph."""

    path: str
    label: str
    group: FieldGroup
    access: Access
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "label": self.label,
            "group": self.group.value,
            "access": self.access.value,
            "description": self.description,
        }


@dataclass(frozen=True)
class GraphEdge:
    """A directed constraint relationship between two field nodes."""

    source: str
    target: str
    relation: str
    rule_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "from": self.source,
            "to": self.target,
            "relation": self.relation,
        }


@dataclass(frozen=True)
class Violation:
    """A constraint violation localized to its responsible field."""

    rule_id: str
    responsible_field: str
    message: str
    rule_label: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_label": self.rule_label,
            "responsible_field": self.responsible_field,
            "message": self.message,
        }


#: when(data) decides whether a rule is active for a document.
RuleWhen = Callable[[Mapping[str, Any]], bool]
#: validate(data) returns None when satisfied or a human message.
RuleCheck = Callable[[Mapping[str, Any]], str | None]


@dataclass(frozen=True)
class ConstraintRule:
    """One cross-field constraint with full provenance.

    responsible_field is the exact dotted field path that must receive the
    Marshmallow error when the rule fails, so an authorized submission can
    always be traced to the owning field.
    """

    rule_id: str
    label: str
    description: str
    trigger: str
    when: RuleWhen
    validate: RuleCheck
    responsible_field: str
    access: Access
    edges: tuple[GraphEdge, ...] = ()
    trigger_fields: tuple[str, ...] = ()
    source_fields: tuple[str, ...] = ()

    def evaluate(self, data: Mapping[str, Any]) -> Violation | None:
        """Return a Violation if the rule is active and fails."""
        if not self.when(data):
            return None
        message = self.validate(data)
        if message is None:
            return None
        return Violation(
            rule_id=self.rule_id,
            responsible_field=self.responsible_field,
            message=message,
            rule_label=self.label,
        )

    def touches(self, field_path: str) -> bool:
        return (
            field_path in self.source_fields
            or field_path == self.responsible_field
            or any(field_path in (edge.source, edge.target) for edge in self.edges)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "label": self.label,
            "description": self.description,
            "trigger": self.trigger,
            "trigger_fields": list(self.trigger_fields),
            "source_fields": list(self.source_fields),
            "responsible_field": self.responsible_field,
            "access": self.access.value,
            "edges": [edge.to_dict() for edge in self.edges],
        }


def violations_to_error_tree(violations: list[Violation]) -> dict[str, Any]:
    """Build a Marshmallow-style nested error mapping from violations.

    Dotted responsible paths such as contact.phone become nested mappings
    such as {"contact": {"phone": [message]}} so Nested schemas report the
    error at the precise sub-field.
    """
    tree: dict[str, Any] = {}
    for violation in violations:
        parts = violation.responsible_field.split(".")
        current = tree
        for part in parts[:-1]:
            child = current.setdefault(part, {})
            if not isinstance(child, dict):
                msg = f"error path conflict at {part!r}"
                raise GraphBoundaryError(msg)
            current = child
        current.setdefault(parts[-1], []).append(violation.message)
    return tree


class ConstraintGraph:
    """A queryable directed graph of payment field constraints."""

    def __init__(self, name: str = "payment-order-constraint-graph") -> None:
        self.name = name
        self._nodes: dict[str, FieldNode] = {}
        self._rules: list[ConstraintRule] = []
        self._edges: list[GraphEdge] = []

    # -- construction -------------------------------------------------------

    def add_node(self, node: FieldNode) -> ConstraintGraph:
        existing = self._nodes.get(node.path)
        if existing is not None and existing != node:
            msg = f"conflicting node definition for {node.path!r}"
            raise ValueError(msg)
        self._nodes[node.path] = node
        return self

    def add_rule(self, rule: ConstraintRule) -> ConstraintGraph:
        if any(existing.rule_id == rule.rule_id for existing in self._rules):
            msg = f"duplicate rule id {rule.rule_id!r}"
            raise ValueError(msg)
        referenced: set[str] = set(rule.source_fields) | {rule.responsible_field}
        for edge in rule.edges:
            referenced.add(edge.source)
            referenced.add(edge.target)
        missing = referenced - set(self._nodes)
        if missing:
            msg = f"rule {rule.rule_id!r} references undeclared fields: {sorted(missing)!r}"
            raise ValueError(msg)
        self._rules.append(rule)
        self._edges.extend(rule.edges)
        return self

    # -- basic queries ------------------------------------------------------

    @property
    def nodes(self) -> tuple[FieldNode, ...]:
        return tuple(self._nodes.values())

    @property
    def rules(self) -> tuple[ConstraintRule, ...]:
        return tuple(self._rules)

    @property
    def edges(self) -> tuple[GraphEdge, ...]:
        return tuple(self._edges)

    def node(self, path: str) -> FieldNode:
        return self._nodes[path]

    def has_node(self, path: str) -> bool:
        return path in self._nodes

    def rule(self, rule_id: str) -> ConstraintRule:
        for rule in self._rules:
            if rule.rule_id == rule_id:
                return rule
        msg = f"unknown constraint rule {rule_id!r}"
        raise KeyError(msg)

    def rules_for_field(self, field_path: str) -> tuple[ConstraintRule, ...]:
        """All rules that read, write or own field_path."""
        return tuple(rule for rule in self._rules if rule.touches(field_path))

    def rules_for_group(self, group: FieldGroup) -> tuple[ConstraintRule, ...]:
        paths = {node.path for node in self._nodes if node.group is group}
        return tuple(
            rule
            for rule in self._rules
            if rule.responsible_field in paths
            or any(field in paths for field in rule.source_fields)
        )

    def rules_for_method(self, payment_method: str) -> tuple[ConstraintRule, ...]:
        """Rules activated by selecting a payment method/offline category."""
        probe = {"payment_method": payment_method}
        return tuple(rule for rule in self._rules if rule.when(probe))

    def active_rules(self, data: Mapping[str, Any]) -> tuple[ConstraintRule, ...]:
        return tuple(rule for rule in self._rules if rule.when(data))

    def neighbors(self, field_path: str) -> tuple[tuple[str, str], ...]:
        """Return (neighbor_path, relation) pairs connected to a field."""
        connected: list[tuple[str, str]] = []
        for edge in self._edges:
            if edge.source == field_path:
                connected.append((edge.target, edge.relation))
            elif edge.target == field_path:
                connected.append((edge.source, edge.relation))
        return tuple(connected)

    def adjacency(self) -> dict[str, list[dict[str, str]]]:
        adjacency: dict[str, list[dict[str, str]]] = defaultdict(list)
        for edge in self._edges:
            adjacency[edge.source].append(
                {"to": edge.target, "relation": edge.relation, "rule_id": edge.rule_id}
            )
            adjacency[edge.target].append(
                {"to": edge.source, "relation": edge.relation, "rule_id": edge.rule_id}
            )
        return dict(adjacency)

    def responsible_field_for(self, rule_id: str) -> str:
        return self.rule(rule_id).responsible_field

    # -- role projection and evaluation ------------------------------------

    def project(self, role: Role) -> ConstraintGraph:
        """Return the sub graph executable by role.

        The public projection only contains public nodes and public rules.
        It also verifies that no retained rule touches a restricted field,
        turning the confidentiality boundary into a graph invariant.
        """
        allowed_access = {Access.PUBLIC}
        if role.allows_restricted:
            allowed_access.add(Access.RESTRICTED)
        projected = ConstraintGraph(name=f"{self.name}:{role.value}")
        for node in self._nodes.values():
            if node.access in allowed_access:
                projected.add_node(node)
        visible_paths = set(projected._nodes)
        for rule in self._rules:
            if rule.access not in allowed_access:
                continue
            touched = set(rule.source_fields) | {rule.responsible_field}
            for edge in rule.edges:
                touched.add(edge.source)
                touched.add(edge.target)
            hidden = touched - visible_paths
            if hidden:
                msg = (
                    f"role {role.value!r} projection of rule {rule.rule_id!r} "
                    f"would expose restricted fields {sorted(hidden)!r}"
                )
                raise GraphBoundaryError(msg)
            projected.add_rule(rule)
        return projected

    def evaluate(
        self,
        data: Mapping[str, Any],
        *,
        role: Role | None = None,
    ) -> list[Violation]:
        """Evaluate the graph, optionally projected for a role."""
        graph = self.project(role) if role is not None else self
        violations: list[Violation] = []
        for rule in graph.rules:
            violation = rule.evaluate(data)
            if violation is not None:
                violations.append(violation)
        return violations

    def error_tree(
        self,
        data: Mapping[str, Any],
        *,
        role: Role | None = None,
    ) -> dict[str, Any]:
        return violations_to_error_tree(self.evaluate(data, role=role))

    # -- serialization / queryable catalog ---------------------------------

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "nodes": [node.to_dict() for node in self._nodes.values()],
            "rules": [rule.to_dict() for rule in self._rules],
            "edges": [edge.to_dict() for edge in self._edges],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    def to_mermaid(self) -> str:
        lines = ["graph LR"]
        for node in self._nodes.values():
            style = ":::restricted" if node.access is Access.RESTRICTED else ":::public"
            label = f"{node.path}<br/>{node.label}"
            lines.append(f'    {self._mermaid_id(node.path)}["{label}"]{style}')
        for edge in self._edges:
            relation = edge.relation.replace('"', "'")
            lines.append(
                f"    {self._mermaid_id(edge.source)} -->|{relation}| "
                f"{self._mermaid_id(edge.target)}"
            )
        lines.append("    classDef public fill:#e8f1ff,stroke:#3563c9,color:#10243f;")
        lines.append(
            "    classDef restricted fill:#fff1e0,stroke:#c96a1f,color:#3f2410;"
        )
        return "\n".join(lines)

    @staticmethod
    def _mermaid_id(path: str) -> str:
        return "n_" + "_".join(part.replace(".", "_") for part in path.split("."))

    def to_markdown(self) -> str:
        bt = "`"
        fence = bt * 3
        lines = [
            f"# {self.name}",
            "",
            "付款单跨字段约束图。蓝色节点为普通联系人/单据字段（低权限路径可见），"
            "橙色节点为仅审签岗可用的内部备注。",
            "",
            "## 约束图",
            "",
            f"{fence}mermaid",
            self.to_mermaid(),
            fence,
            "",
            "## 字段节点",
            "",
            "| 字段路径 | 中文名 | 分组 | 访问级别 | 说明 |",
            "| --- | --- | --- | --- | --- |",
        ]
        lines.extend(
            f"| {bt}{node.path}{bt} | {node.label} | {node.group.value} | "
            f"{node.access.value} | {node.description} |"
            for node in self._nodes.values()
        )
        lines.extend(
            [
                "",
                "## 约束规则（可按规则 ID 查负责字段）",
                "",
                "| 规则 ID | 关系 | 触发条件 | 涉及字段 | 负责字段 | 执行路径 |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for rule in self._rules:
            fields = ", ".join(f"{bt}{field}{bt}" for field in rule.source_fields)
            path = (
                "审签岗授权路径"
                if rule.access is Access.RESTRICTED
                else "公共修订路径（两条路径均执行）"
            )
            lines.append(
                f"| {bt}{rule.rule_id}{bt} | {rule.label} | {bt}{rule.trigger}{bt} | "
                f"{fields} | {bt}{rule.responsible_field}{bt} | {path} |"
            )
        lines.extend(
            [
                "",
                "## 边（字段间关系）",
                "",
                "| 规则 | 从 | 到 | 关系 |",
                "| --- | --- | --- | --- |",
            ]
        )
        lines.extend(
            f"| {bt}{edge.rule_id}{bt} | {bt}{edge.source}{bt} | "
            f"{bt}{edge.target}{bt} | {edge.relation} |"
            for edge in self._edges
        )
        lines.append("")
        return "\n".join(lines)
