"""Anchor-aware security projection between PyYAML composition and business data.

This module is opt-in and does not change :func:`yaml.safe_load` or the normal
PyYAML dumpers.  It works on the node tree produced by ``yaml.compose`` /
:class:`yaml.loader.SafeLoader`, records why every retained field was inherited
through an anchor, alias, or merge, and removes member-bearing fields from the
public projection.

The central safety property is node-scope based: an anchor that directly names
a protected group creates a stable scope.  Every alias or merge consumption of
that node carries the same scope identity, and the scope manifest can be
exported and reloaded without retaining any protected value.
"""

from __future__ import annotations

import argparse
import collections.abc
import dataclasses
import hashlib
import io
import json
import re
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from .dumper import SafeDumper
from .error import YAMLError
from .constructor import SafeConstructor
from .loader import SafeLoader
from .nodes import MappingNode, Node, ScalarNode, SequenceNode

__all__ = [
    "ARCHIVE_FORMAT",
    "MASKED_FIELD",
    "UNKNOWN_SOURCE",
    "AnchorGuard",
    "AnchorGuardError",
    "Diagnostic",
    "FieldDecision",
    "InheritanceStep",
    "ProjectionDocument",
    "ProjectionPolicy",
    "ProjectionResult",
    "ReferenceSite",
    "ScopeRecord",
    "SourceLocation",
    "compose_tracked",
    "main",
    "project_yaml",
    "project_yaml_all",
    "public_yaml",
]


MERGE_TAG = "tag:yaml.org,2002:merge"
VALUE_TAG = "tag:yaml.org,2002:value"
RESULT_FORMAT = "pyyaml-anchor-guard-report/1"
ARCHIVE_FORMAT = "pyyaml-anchor-guard-scope-archive/1"
UNKNOWN_SOURCE = "unknown"
MASKED_FIELD = "⟦protected-field⟧"

DEFAULT_PROTECTED_KEYS = (
    "members",
    "member",
    "member_id",
    "member_ids",
    "member_list",
    "members_list",
    "group_members",
    "team_members",
    "approval_members",
    "network_members",
    "hidden_members",
    "secret_members",
    "reviewers",
    "reviewer",
    "reviewer_ids",
    "reviewer_list",
    "approvers",
    "approver",
    "approver_ids",
    "approval_reviewers",
    "participants",
    "participant_ids",
    "member_roster",
    "roster",
    "组员",
    "隐藏组员",
    "内部组员",
    "成员",
    "成员列表",
    "成员名单",
    "审批成员",
    "审核员",
    "审批人",
)

DEFAULT_PROTECTED_KEY_PATTERNS = (
    r"^(?:[a-z0-9]+_)*?(?:members?|reviewers?|approvers?|participants?)"
    r"(?:_ids?|_list|_names?|_roster)?$",
    r"^(?:hidden|internal|private|secret|confidential|restricted)"
    r"[_a-z0-9]*(?:members?|reviewers?|approvers?|users?|roster)$",
    r"组员|成员名单|成员列表|隐藏成员|内部成员|审批成员|审核员|审批人",
    r"(?:网络|内部|隐藏|保密|秘密)[^\n]{0,10}(?:组员|成员|审核员|审批人)",
)

DEFAULT_INTERNAL_ANCHOR_PATTERNS = (
    r"(?:^|[-_.:])(?:internal|private|hidden|secret|confidential|restricted)"
    r"(?:[-_.:]|$)",
    r"(?:internal|private|hidden|secret)[-_a-z0-9]*(?:group|team|approval|member|review)",
    r"(?:内部|隐藏|保密|秘密)[^\n]{0,10}(?:审批|组|组员|成员)",
)


class AnchorGuardError(YAMLError):
    """Raised when a guard archive or composed input cannot be used."""


def _compile_patterns(
    patterns: Sequence[Union[str, re.Pattern[str]]],
) -> List[re.Pattern[str]]:
    compiled: List[re.Pattern[str]] = []
    for pattern in patterns:
        if isinstance(pattern, re.Pattern):
            compiled.append(pattern)
        else:
            compiled.append(re.compile(pattern, re.IGNORECASE))
    return compiled


def _public_path_part(part: Any) -> Any:
    if isinstance(part, str) and any(
        pattern.search(part) for pattern in _DEFAULT_KEY_PATTERNS
    ):
        return MASKED_FIELD
    return part


_DEFAULT_KEY_PATTERNS = _compile_patterns(DEFAULT_PROTECTED_KEY_PATTERNS)
_DEFAULT_ANCHOR_PATTERNS = _compile_patterns(DEFAULT_INTERNAL_ANCHOR_PATTERNS)


def stable_scope_id(source_id: str, document_index: int, anchor: str) -> str:
    """Return a stable opaque scope identifier for one document anchor."""

    digest = hashlib.sha256(
        f"{source_id}\u0000{document_index}\u0000{anchor}".encode("utf-8")
    ).hexdigest()[:16]
    return f"scope_{digest}"


def format_path(path: Tuple[Any, ...]) -> str:
    return ".".join(str(part) for part in path) if path else "<root>"


@dataclasses.dataclass(frozen=True)
class SourceLocation:
    source_id: str
    document_index: int
    line: Optional[int] = None
    column: Optional[int] = None
    index: Optional[int] = None

    @classmethod
    def from_mark(
        cls, mark: Any, source_id: str, document_index: int
    ) -> "SourceLocation":
        if mark is None:
            return cls(source_id=source_id, document_index=document_index)
        line = getattr(mark, "line", None)
        column = getattr(mark, "column", None)
        index = getattr(mark, "index", None)
        return cls(
            source_id=source_id,
            document_index=document_index,
            line=line + 1 if isinstance(line, int) else None,
            column=column + 1 if isinstance(column, int) else None,
            index=index if isinstance(index, int) else None,
        )

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class InheritanceStep:
    operation: str
    path: Tuple[Any, ...] = ()
    anchor: Optional[str] = None
    source_id: Optional[str] = None
    document_index: Optional[int] = None
    location: Optional[SourceLocation] = None
    scope_id: Optional[str] = None
    detail: Optional[str] = None

    def to_dict(self, public_safe: bool = False) -> Dict[str, Any]:
        path = list(self.path)
        if public_safe:
            path = [_public_path_part(part) for part in path]
        return {
            "operation": self.operation,
            "path": path,
            "anchor": self.anchor,
            "source_id": self.source_id,
            "document_index": self.document_index,
            "location": self.location.to_dict() if self.location is not None else None,
            "scope_id": self.scope_id,
            "detail": self.detail,
        }


@dataclasses.dataclass
class FieldDecision:
    path: Tuple[Any, ...]
    key: Optional[str]
    action: str
    reason: str
    visibility: str
    source_id: str
    document_index: int
    anchor: Optional[str] = None
    scope_ids: List[str] = dataclasses.field(default_factory=list)
    chain: List[InheritanceStep] = dataclasses.field(default_factory=list)
    candidate_anchors: List[str] = dataclasses.field(default_factory=list)
    candidate_count: int = 1
    location: Optional[SourceLocation] = None
    redacted_key: bool = False

    def to_dict(self, public_safe: bool = False) -> Dict[str, Any]:
        path = list(self.path)
        key = self.key
        if public_safe:
            path = [_public_path_part(part) for part in path]
            if self.redacted_key and path:
                path[-1] = MASKED_FIELD
            key = None if self.redacted_key else key
        return {
            "path": path,
            "key": key,
            "action": self.action,
            "reason": self.reason,
            "visibility": self.visibility,
            "source_id": self.source_id,
            "document_index": self.document_index,
            "anchor": self.anchor,
            "scope_ids": list(self.scope_ids),
            "chain": [step.to_dict(public_safe) for step in self.chain],
            "candidate_anchors": list(self.candidate_anchors),
            "candidate_count": self.candidate_count,
            "location": self.location.to_dict() if self.location is not None else None,
            "redacted_key": self.redacted_key,
        }


@dataclasses.dataclass
class Diagnostic:
    code: str
    severity: str
    message: str
    public_message: str
    source_id: str
    document_index: int
    path: Tuple[Any, ...] = ()
    anchor: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    scope_id: Optional[str] = None
    count: int = 1

    def to_dict(self, public_safe: bool = False) -> Dict[str, Any]:
        path = list(self.path)
        if public_safe:
            path = [_public_path_part(part) for part in path]
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.public_message if public_safe else self.message,
            "public_message": self.public_message,
            "source_id": self.source_id,
            "document_index": self.document_index,
            "path": path,
            "anchor": self.anchor,
            "line": self.line,
            "column": self.column,
            "scope_id": self.scope_id,
            "count": self.count,
        }


@dataclasses.dataclass
class ScopeRecord:
    scope_id: str
    source_id: str
    document_index: int
    anchor: str
    classification: str
    protected: bool
    line: Optional[int] = None
    column: Optional[int] = None
    protected_keys: List[str] = dataclasses.field(default_factory=list)
    reference_count: int = 0

    def to_dict(self, public_safe: bool = False) -> Dict[str, Any]:
        return {
            "scope_id": self.scope_id,
            "source_id": self.source_id,
            "document_index": self.document_index,
            "anchor": self.anchor,
            "classification": self.classification,
            "protected": self.protected,
            "line": self.line,
            "column": self.column,
            "protected_keys": [] if public_safe else list(self.protected_keys),
            "protected_key_count": len(self.protected_keys),
            "reference_count": self.reference_count,
        }


@dataclasses.dataclass
class ReferenceSite:
    path: Tuple[Any, ...]
    anchor: str
    kind: str
    source_id: str
    document_index: int
    line: Optional[int] = None
    column: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ProjectionDocument:
    source_id: str
    document_index: int
    data: Any = None
    decisions: List[FieldDecision] = dataclasses.field(default_factory=list)
    scopes: List[ScopeRecord] = dataclasses.field(default_factory=list)
    diagnostics: List[Diagnostic] = dataclasses.field(default_factory=list)
    references: List[ReferenceSite] = dataclasses.field(default_factory=list)
    parse_error: Optional[str] = None

    def to_dict(self, public_safe: bool = False) -> Dict[str, Any]:
        return {
            "source_id": self.source_id,
            "document_index": self.document_index,
            "data": self.data,
            "scopes": [scope.to_dict(public_safe) for scope in self.scopes],
            "decisions": [decision.to_dict(public_safe) for decision in self.decisions],
            "diagnostics": [
                diagnostic.to_dict(public_safe) for diagnostic in self.diagnostics
            ],
            "references": [reference.to_dict() for reference in self.references],
            "parse_error": self.parse_error,
        }


@dataclasses.dataclass
class ProjectionPolicy:
    """Declarative protection rules used while projecting composed YAML."""

    protected_keys: Optional[Sequence[str]] = None
    extra_protected_keys: Sequence[str] = dataclasses.field(default_factory=tuple)
    protected_key_patterns: Sequence[str] = dataclasses.field(default_factory=tuple)
    internal_anchor_names: Sequence[str] = dataclasses.field(default_factory=tuple)
    public_anchor_names: Sequence[str] = dataclasses.field(default_factory=tuple)
    internal_anchor_patterns: Sequence[str] = dataclasses.field(
        default_factory=lambda: DEFAULT_INTERNAL_ANCHOR_PATTERNS
    )
    unknown_source_policy: str = "protect"
    role: str = "public"

    def __post_init__(self) -> None:
        if self.unknown_source_policy not in ("protect", "allow", "deny"):
            raise ValueError(
                "unknown_source_policy must be 'protect', 'allow', or 'deny'"
            )
        exact = set(DEFAULT_PROTECTED_KEYS)
        if self.protected_keys is not None:
            exact = set(self.protected_keys)
        exact.update(self.extra_protected_keys)
        self._exact_protected_keys = exact
        patterns = list(DEFAULT_PROTECTED_KEY_PATTERNS) + list(
            self.protected_key_patterns
        )
        self._protected_key_patterns = _compile_patterns(patterns)
        self._internal_anchor_patterns = _compile_patterns(
            self.internal_anchor_patterns
        )
        self._public_anchor_names = set(self.public_anchor_names)
        self._internal_anchor_names = set(self.internal_anchor_names)

    def is_protected_key(self, key: Any) -> bool:
        if not isinstance(key, str):
            return False
        if key in self._exact_protected_keys or key.strip().lower() in {
            name.lower() for name in self._exact_protected_keys
        }:
            return True
        return any(pattern.search(key) for pattern in self._protected_key_patterns)

    def classify_anchor(self, anchor: str, contains_protected_key: bool) -> str:
        if anchor in self._public_anchor_names:
            return "public"
        if anchor in self._internal_anchor_names:
            return "internal"
        if any(pattern.search(anchor) for pattern in self._internal_anchor_patterns):
            return "internal"
        if contains_protected_key:
            return "internal"
        return "unknown"

    def fingerprint(self) -> str:
        payload = {
            "protected_keys": sorted(self._exact_protected_keys),
            "protected_key_patterns": [p.pattern for p in self._protected_key_patterns],
            "internal_anchor_names": sorted(self._internal_anchor_names),
            "public_anchor_names": sorted(self._public_anchor_names),
            "internal_anchor_patterns": [
                p.pattern for p in self._internal_anchor_patterns
            ],
            "unknown_source_policy": self.unknown_source_policy,
            "role": self.role,
        }
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode(
            "utf-8"
        )
        return hashlib.sha256(encoded).hexdigest()


def _sanitize_public_report(report: Dict[str, Any], policy: ProjectionPolicy) -> None:
    def mask_path(path: Iterable[Any]) -> List[Any]:
        return [
            MASKED_FIELD
            if isinstance(part, str) and policy.is_protected_key(part)
            else part
            for part in path
        ]

    for document in report.get("documents", []):
        for decision in document.get("decisions", []):
            if decision.get("action") == "redacted":
                decision["key"] = None
            decision["path"] = mask_path(decision.get("path", ()))
            if isinstance(decision.get("anchor"), str) and policy.is_protected_key(
                decision["anchor"]
            ):
                decision["anchor"] = MASKED_FIELD
            for step in decision.get("chain", []):
                step["path"] = mask_path(step.get("path", ()))
                if isinstance(step.get("anchor"), str) and policy.is_protected_key(
                    step["anchor"]
                ):
                    step["anchor"] = MASKED_FIELD
        for diagnostic in document.get("diagnostics", []):
            diagnostic["path"] = mask_path(diagnostic.get("path", ()))
            if isinstance(diagnostic.get("anchor"), str) and policy.is_protected_key(
                diagnostic["anchor"]
            ):
                diagnostic["anchor"] = MASKED_FIELD
        for reference in document.get("references", []):
            reference["path"] = mask_path(reference.get("path", ()))
            anchor = reference.get("anchor")
            if isinstance(anchor, str) and policy.is_protected_key(anchor):
                reference["anchor"] = MASKED_FIELD
        for scope in document.get("scopes", []):
            anchor = scope.get("anchor")
            if isinstance(anchor, str) and policy.is_protected_key(anchor):
                scope["anchor"] = MASKED_FIELD


@dataclasses.dataclass
class ProjectionResult:
    policy: ProjectionPolicy
    documents: List[ProjectionDocument] = dataclasses.field(default_factory=list)
    format: str = RESULT_FORMAT

    @property
    def ok(self) -> bool:
        return not any(document.parse_error for document in self.documents)

    @property
    def data(self) -> Any:
        if len(self.documents) == 1:
            return self.documents[0].data
        return [document.data for document in self.documents]

    @property
    def public_documents(self) -> List[Any]:
        return [document.data for document in self.documents]

    def document(self, index: int = 0) -> ProjectionDocument:
        return self.documents[index]

    def decisions(self, document_index: Optional[int] = None) -> List[FieldDecision]:
        documents = (
            self.documents
            if document_index is None
            else [self.documents[document_index]]
        )
        return [decision for document in documents for decision in document.decisions]

    def diagnostics(self, document_index: Optional[int] = None) -> List[Diagnostic]:
        documents = (
            self.documents
            if document_index is None
            else [self.documents[document_index]]
        )
        return [
            diagnostic for document in documents for diagnostic in document.diagnostics
        ]

    def scope_records(self) -> List[ScopeRecord]:
        return [scope for document in self.documents for scope in document.scopes]

    def scope_ids(self) -> List[str]:
        return [scope.scope_id for scope in self.scope_records()]

    def find_decision(
        self, *path: Any, document_index: int = 0
    ) -> Optional[FieldDecision]:
        target = tuple(path)
        for decision in self.documents[document_index].decisions:
            if decision.path == target:
                return decision
        return None

    def to_yaml(
        self, allow_unicode: bool = True, sort_keys: bool = False, **kwargs: Any
    ) -> str:
        return _dump_plain(
            self.public_documents,
            allow_unicode=allow_unicode,
            sort_keys=sort_keys,
            **kwargs,
        )

    def to_json(self, indent: Optional[int] = 2) -> str:
        payload = self.data if len(self.documents) == 1 else self.public_documents
        return json.dumps(payload, ensure_ascii=False, indent=indent, default=str)

    def report(self, public_safe: bool = False) -> Dict[str, Any]:
        report = {
            "format": RESULT_FORMAT,
            "ok": self.ok,
            "policy_fingerprint": self.policy.fingerprint(),
            "documents": [document.to_dict(public_safe) for document in self.documents],
        }
        if public_safe:
            _sanitize_public_report(report, self.policy)
        return report

    def public_report_json(self, indent: int = 2) -> str:
        return json.dumps(
            self.report(public_safe=True),
            ensure_ascii=False,
            indent=indent,
            default=str,
        )

    def dump_archive(self) -> str:
        archive = {
            "format": ARCHIVE_FORMAT,
            "policy_fingerprint": self.policy.fingerprint(),
            "documents": [
                document.to_dict(public_safe=False) for document in self.documents
            ],
        }
        return json.dumps(
            archive, ensure_ascii=False, indent=2, sort_keys=False, default=str
        )

    @classmethod
    def load_archive(cls, text: str) -> "ProjectionResult":
        try:
            archive = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AnchorGuardError("scope archive is not valid JSON") from exc
        if archive.get("format") != ARCHIVE_FORMAT:
            raise AnchorGuardError("unsupported anchor-guard scope archive format")
        documents: List[ProjectionDocument] = []
        for raw_document in archive.get("documents", []):
            scopes = [
                ScopeRecord(
                    **{
                        key: value
                        for key, value in raw_scope.items()
                        if key in ScopeRecord.__dataclass_fields__
                    }
                )
                for raw_scope in raw_document.get("scopes", [])
            ]
            references = [
                ReferenceSite(
                    **{
                        key: value
                        for key, value in raw_reference.items()
                        if key in ReferenceSite.__dataclass_fields__
                    }
                )
                for raw_reference in raw_document.get("references", [])
            ]
            decisions: List[FieldDecision] = []
            for raw_decision in raw_document.get("decisions", []):
                chain = []
                for raw_step in raw_decision.get("chain", []):
                    raw_step = dict(raw_step)
                    step_location = raw_step.get("location")
                    if isinstance(step_location, dict):
                        raw_step["location"] = SourceLocation(**step_location)
                    chain.append(InheritanceStep(**raw_step))
                location = raw_decision.get("location")
                if isinstance(location, dict):
                    location = SourceLocation(**location)
                fields = {
                    key: value
                    for key, value in raw_decision.items()
                    if key in FieldDecision.__dataclass_fields__
                }
                fields["path"] = tuple(raw_decision.get("path", ()))
                fields["chain"] = chain
                fields["location"] = location
                decisions.append(FieldDecision(**fields))
            diagnostics = [
                Diagnostic(
                    **{
                        key: value
                        for key, value in raw_diagnostic.items()
                        if key in Diagnostic.__dataclass_fields__
                    }
                )
                for raw_diagnostic in raw_document.get("diagnostics", [])
            ]
            documents.append(
                ProjectionDocument(
                    source_id=raw_document["source_id"],
                    document_index=raw_document["document_index"],
                    data=raw_document.get("data"),
                    decisions=decisions,
                    scopes=scopes,
                    diagnostics=diagnostics,
                    references=references,
                    parse_error=raw_document.get("parse_error"),
                )
            )
        return cls(policy=ProjectionPolicy(), documents=documents)

    def __str__(self) -> str:
        return self.to_yaml()

    def __repr__(self) -> str:
        redacted = sum(
            1 for decision in self.decisions() if decision.action == "redacted"
        )
        return (
            "ProjectionResult(documents=%d, scopes=%d, redacted_fields=%d, ok=%s)"
            % (len(self.documents), len(self.scope_records()), redacted, self.ok)
        )


class _TrackedLoader(SafeLoader):
    """SafeLoader that keeps one anchor map per composed document."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self.anchor_documents: List[Dict[str, Node]] = []

    def compose_document(self) -> Node:
        self.get_event()
        node = self.compose_node(None, None)
        self.get_event()
        self.anchor_documents.append(dict(self.anchors))
        self.anchors.clear()
        return node


def compose_tracked(
    stream: Union[str, bytes, Any],
) -> List[Tuple[Node, Dict[str, Node]]]:
    """Compose all documents and return ``(root_node, anchors_by_name)`` pairs."""

    loader = _TrackedLoader(stream)
    try:
        documents: List[Tuple[Node, Dict[str, Node]]] = []
        while loader.check_node():
            root = loader.get_node()
            anchors = loader.anchor_documents[-1] if loader.anchor_documents else {}
            documents.append((root, dict(anchors)))
        return documents
    finally:
        loader.dispose()


def _dump_plain(
    documents: Sequence[Any],
    allow_unicode: bool = True,
    sort_keys: bool = False,
    **kwargs: Any,
) -> str:
    stream = io.StringIO()
    dumper = SafeDumper(
        stream,
        allow_unicode=allow_unicode,
        sort_keys=sort_keys,
        **kwargs,
    )
    try:
        dumper.open()
        for document in documents:
            dumper.represent(document)
        dumper.close()
    finally:
        dumper.dispose()
    return stream.getvalue()


@dataclasses.dataclass
class _Candidate:
    key_node: ScalarNode
    key: Any
    value_node: Node
    origin: MappingNode
    origin_anchor: Optional[str]
    chain: Tuple[str, ...]


@dataclasses.dataclass
class _Context:
    path: Tuple[Any, ...] = ()
    steps: Tuple[InheritanceStep, ...] = ()
    scopes: frozenset = dataclasses.field(default_factory=frozenset)
    active: Dict[int, Any] = dataclasses.field(default_factory=dict)

    def child(
        self,
        path: Tuple[Any, ...],
        steps: Tuple[InheritanceStep, ...] = (),
        scopes: Optional[frozenset] = None,
    ) -> "_Context":
        return _Context(
            path=path,
            steps=steps,
            scopes=frozenset(self.scopes if scopes is None else scopes),
            active=self.active,
        )


class _DocumentEngine:
    def __init__(
        self,
        policy: ProjectionPolicy,
        source_id: str,
        document_index: int,
        root: Node,
        anchors: Mapping[str, Node],
    ) -> None:
        self.policy = policy
        self.source_id = source_id
        self.document_index = document_index
        self.root = root
        self.anchors = dict(anchors)
        self.anchor_by_id = {id(node): anchor for anchor, node in self.anchors.items()}
        self.scope_sets: Dict[int, set] = {}
        self.scope_records: List[ScopeRecord] = []
        self.references: List[ReferenceSite] = []
        self.decisions: List[FieldDecision] = []
        self.diagnostics: List[Diagnostic] = []
        self.definition_paths: Dict[int, Tuple[Any, ...]] = {}
        self.constructor = SafeConstructor()
        self._build_definition_paths()
        self._build_scopes()
        self._build_protected_ranges()
        self._collect_references()

    def build(self) -> ProjectionDocument:
        context = _Context()
        data = self.project(self.root, context)
        if self.source_id == UNKNOWN_SOURCE:
            if self.policy.unknown_source_policy == "deny":
                data = {}
                self.diagnostics.append(
                    Diagnostic(
                        code="UNKNOWN_SOURCE_DENIED",
                        severity="error",
                        message="Refusing to project a document without a trusted source identifier.",
                        public_message="A document without a verifiable source was denied by policy.",
                        source_id=self.source_id,
                        document_index=self.document_index,
                    )
                )
            else:
                self.diagnostics.append(
                    Diagnostic(
                        code="UNKNOWN_SOURCE",
                        severity="warning",
                        message="Projection input has no source identifier; anchor scope is based on the composed graph only.",
                        public_message="The input source was not identified; ordinary field protection was still applied.",
                        source_id=self.source_id,
                        document_index=self.document_index,
                    )
                )
        return ProjectionDocument(
            source_id=self.source_id,
            document_index=self.document_index,
            data=data,
            decisions=self.decisions,
            scopes=self.scope_records,
            diagnostics=self.diagnostics,
            references=self.references,
        )

    def _build_definition_paths(self) -> None:
        if id(self.root) in self.anchor_by_id:
            self.definition_paths[id(self.root)] = ()
        stack: List[Tuple[Node, Tuple[Any, ...]]] = [(self.root, ())]
        seen_ancestors: Dict[int, frozenset] = {}
        while stack:
            node, path = stack.pop()
            ancestors = seen_ancestors.get(id(node), frozenset())
            if isinstance(node, MappingNode):
                for key_node, value_node in node.value:
                    key_path = self._path_key(key_node)
                    child_path = path + (key_path,)
                    if id(value_node) in self.anchor_by_id:
                        self.definition_paths.setdefault(id(value_node), child_path)
                    child_ancestors = ancestors | {id(node)}
                    if id(value_node) not in child_ancestors:
                        seen_ancestors[id(value_node)] = child_ancestors
                        stack.append((value_node, child_path))
                    if id(key_node) not in child_ancestors and isinstance(
                        key_node, Node
                    ):
                        seen_ancestors[id(key_node)] = child_ancestors
                        stack.append((key_node, path + ("<key>",)))
            elif isinstance(node, SequenceNode):
                for index, child in enumerate(reversed(node.value)):
                    real_index = len(node.value) - 1 - index
                    child_path = path + (real_index,)
                    child_ancestors = ancestors | {id(node)}
                    if id(child) not in child_ancestors:
                        seen_ancestors[id(child)] = child_ancestors
                        stack.append((child, child_path))

    def _build_scopes(self) -> None:
        for anchor, node in self.anchors.items():
            protected_keys = self._protected_keys_in(node)
            classification = self.policy.classify_anchor(anchor, bool(protected_keys))
            scope_id = stable_scope_id(self.source_id, self.document_index, anchor)
            location = SourceLocation.from_mark(
                getattr(node, "start_mark", None), self.source_id, self.document_index
            )
            record = ScopeRecord(
                scope_id=scope_id,
                source_id=self.source_id,
                document_index=self.document_index,
                anchor=anchor,
                classification=classification,
                protected=classification == "internal" or bool(protected_keys),
                line=location.line,
                column=location.column,
                protected_keys=protected_keys,
            )
            self.scope_records.append(record)
            self._mark_scope(node, scope_id)

    def _build_protected_ranges(self) -> None:
        stack: List[Tuple[Node, Tuple[Any, ...]]] = [(self.root, ())]
        seen = set()
        while stack:
            node, path = stack.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            if isinstance(node, MappingNode):
                for key_node, value_node in node.value:
                    key_path = self._path_key(key_node)
                    child_path = path + (key_path,)
                    if isinstance(
                        key_node, ScalarNode
                    ) and self.policy.is_protected_key(key_node.value):
                        range_path = tuple(str(part) for part in child_path)
                        range_id = stable_scope_id(
                            self.source_id,
                            self.document_index,
                            "protected:" + format_path(range_path),
                        )
                        if not any(
                            record.scope_id == range_id for record in self.scope_records
                        ):
                            location = SourceLocation.from_mark(
                                getattr(value_node, "start_mark", None),
                                self.source_id,
                                self.document_index,
                            )
                            self.scope_records.append(
                                ScopeRecord(
                                    scope_id=range_id,
                                    source_id=self.source_id,
                                    document_index=self.document_index,
                                    anchor=self.anchor_by_id.get(id(value_node)) or "",
                                    classification="protected_field",
                                    protected=True,
                                    line=location.line,
                                    column=location.column,
                                    protected_keys=[str(key_node.value)],
                                )
                            )
                            self._mark_scope(value_node, range_id)
                    stack.append((value_node, child_path))
                    stack.append((key_node, path + ("<key>",)))
            elif isinstance(node, SequenceNode):
                for index, child in enumerate(reversed(node.value)):
                    real_index = len(node.value) - 1 - index
                    stack.append((child, path + (real_index,)))

    def _has_protected_range(self, node: Node) -> bool:
        for scope_id in self.scope_sets.get(id(node), ()):
            for record in self.scope_records:
                if (
                    record.scope_id == scope_id
                    and record.classification == "protected_field"
                ):
                    return True
        return False

    def _mark_scope(self, node: Node, scope_id: str) -> None:
        stack: List[Node] = [node]
        seen = set()
        while stack:
            current = stack.pop()
            current_id = id(current)
            if current_id in seen:
                continue
            seen.add(current_id)
            self.scope_sets.setdefault(current_id, set()).add(scope_id)
            if isinstance(current, MappingNode):
                for key_node, value_node in current.value:
                    stack.append(key_node)
                    stack.append(value_node)
            elif isinstance(current, SequenceNode):
                stack.extend(current.value)

    def _protected_keys_in(self, node: Node) -> List[str]:
        found: List[str] = []
        stack: List[Node] = [node]
        seen = set()
        while stack:
            current = stack.pop()
            if id(current) in seen:
                continue
            seen.add(id(current))
            if isinstance(current, MappingNode):
                for key_node, value_node in current.value:
                    if isinstance(
                        key_node, ScalarNode
                    ) and self.policy.is_protected_key(key_node.value):
                        if key_node.value not in found:
                            found.append(str(key_node.value))
                    stack.append(key_node)
                    stack.append(value_node)
            elif isinstance(current, SequenceNode):
                stack.extend(current.value)
        return sorted(found)

    def _collect_references(self) -> None:
        stack: List[Tuple[Node, Tuple[Any, ...], str, frozenset]] = [
            (self.root, (), "root", frozenset())
        ]
        while stack:
            node, path, edge_kind, ancestors = stack.pop()
            self._note_reference(node, path, edge_kind)
            if isinstance(node, MappingNode):
                for key_node, value_node in node.value:
                    key_path = self._path_key(key_node)
                    child_path = path + (key_path,)
                    child_edge = (
                        "merge"
                        if getattr(key_node, "tag", None) == MERGE_TAG
                        else "value"
                    )
                    child_ancestors = ancestors | {id(node)}
                    if id(value_node) not in child_ancestors:
                        stack.append(
                            (value_node, child_path, child_edge, child_ancestors)
                        )
                    if id(key_node) not in child_ancestors:
                        stack.append(
                            (key_node, path + ("<key>",), "key", child_ancestors)
                        )
            elif isinstance(node, SequenceNode):
                for index, child in enumerate(reversed(node.value)):
                    real_index = len(node.value) - 1 - index
                    child_ancestors = ancestors | {id(node)}
                    if id(child) not in child_ancestors:
                        stack.append(
                            (child, path + (real_index,), "item", child_ancestors)
                        )

    def _note_reference(
        self, node: Node, path: Tuple[Any, ...], edge_kind: str
    ) -> None:
        anchor = self.anchor_by_id.get(id(node))
        if anchor is None:
            return
        if edge_kind == "merge":
            kind = "merge_alias"
        elif self.definition_paths.get(id(node)) == path:
            kind = "anchor_definition"
        else:
            kind = "alias_reference"
        location = SourceLocation.from_mark(
            getattr(node, "start_mark", None), self.source_id, self.document_index
        )
        self.references.append(
            ReferenceSite(
                path=path,
                anchor=anchor,
                kind=kind,
                source_id=self.source_id,
                document_index=self.document_index,
                line=location.line,
                column=location.column,
            )
        )
        for scope_id in self.scope_sets.get(id(node), ()):
            for record in self.scope_records:
                if record.scope_id == scope_id:
                    record.reference_count += 1

    @staticmethod
    def _path_key(key_node: Node) -> Any:
        if isinstance(key_node, ScalarNode):
            return key_node.value
        return "<complex-key>"

    def scalar_value(self, node: ScalarNode) -> Any:
        try:
            return self.constructor.construct_object(node)
        except Exception:
            return node.value

    def project(self, node: Node, context: _Context) -> Any:
        if isinstance(node, ScalarNode):
            return self.scalar_value(node)
        node_id = id(node)
        if node_id in context.active:
            return context.active[node_id]
        if isinstance(node, MappingNode):
            result: Dict[Any, Any] = {}
            context.active[node_id] = result
            try:
                self.fill_mapping(node, context, result)
            finally:
                context.active.pop(node_id, None)
            return result
        if isinstance(node, SequenceNode):
            result_list: List[Any] = []
            context.active[node_id] = result_list
            try:
                self.fill_sequence(node, context, result_list)
            finally:
                context.active.pop(node_id, None)
            return result_list
        return None

    def fill_mapping(
        self, node: MappingNode, context: _Context, output: Dict[Any, Any]
    ) -> None:
        groups: "OrderedDict[Any, List[_Candidate]]" = OrderedDict()
        for candidate in self.iter_flattened_pairs(node):
            key = candidate.key
            if not isinstance(key, collections.abc.Hashable):
                key = f"<complex-key-{len(groups)}>"
            groups.setdefault(key, []).append(candidate)

        for key, candidates in groups.items():
            winner = candidates[-1]
            path_segment = (
                key
                if isinstance(key, (str, int, float, bool, type(None)))
                else str(key)
            )
            path = context.path + (path_segment,)
            protected = self.policy.is_protected_key(key)
            value_has_protected_range = self._has_protected_range(winner.value_node)
            scope_ids = set(context.scopes)
            scope_ids.update(self.scope_sets.get(id(winner.value_node), set()))
            scope_ids.update(self.scope_sets.get(id(winner.origin), set()))

            candidate_steps: List[InheritanceStep] = []
            candidate_anchors: List[str] = []
            for index, candidate in enumerate(candidates):
                anchor = candidate.origin_anchor or (
                    candidate.chain[-1] if candidate.chain else None
                )
                if anchor and anchor not in candidate_anchors:
                    candidate_anchors.append(anchor)
                step_scope = next(
                    iter(self.scope_sets.get(id(candidate.value_node), set())), None
                )
                candidate_steps.append(
                    InheritanceStep(
                        operation="merge_inheritance"
                        if candidate.chain
                        else "direct_definition",
                        path=path,
                        anchor=anchor,
                        source_id=self.source_id,
                        document_index=self.document_index,
                        location=SourceLocation.from_mark(
                            candidate.key_node.start_mark,
                            self.source_id,
                            self.document_index,
                        ),
                        scope_id=step_scope,
                        detail="winning_candidate"
                        if index == len(candidates) - 1
                        else "overridden_candidate",
                    )
                )

            location = SourceLocation.from_mark(
                winner.key_node.start_mark, self.source_id, self.document_index
            )
            chain = list(context.steps) + candidate_steps
            anchor = winner.origin_anchor or (
                winner.chain[-1] if winner.chain else None
            )
            anchor = anchor or self.anchor_by_id.get(id(winner.value_node))

            if protected or value_has_protected_range:
                self.decisions.append(
                    FieldDecision(
                        path=path,
                        key=str(key),
                        action="redacted",
                        reason=(
                            "protected_member_field"
                            if protected
                            else "protected_anchor_range"
                        ),
                        visibility="protected",
                        source_id=self.source_id,
                        document_index=self.document_index,
                        anchor=anchor,
                        scope_ids=sorted(scope_ids),
                        chain=chain,
                        candidate_anchors=candidate_anchors,
                        candidate_count=len(candidates),
                        location=location,
                        redacted_key=True,
                    )
                )
                self.diagnostics.append(
                    Diagnostic(
                        code="PROTECTED_FIELD_WITHHELD",
                        severity="warning",
                        message=(
                            f"Withheld protected field {key!r} at {self.source_id} "
                            f"document {self.document_index} path {format_path(path)}"
                        ),
                        public_message=(
                            "A protected member field reached through an anchor, alias, "
                            "or merge was withheld from the public projection."
                        ),
                        source_id=self.source_id,
                        document_index=self.document_index,
                        path=path,
                        anchor=anchor,
                        line=location.line,
                        column=location.column,
                        scope_id=next(iter(scope_ids), None),
                    )
                )
                continue

            winning_step = candidate_steps[-1]
            child_context = context.child(
                path=path,
                steps=context.steps + (winning_step,),
                scopes=frozenset(scope_ids),
            )
            value = self.project(winner.value_node, child_context)
            output[key] = value
            visibility = (
                "internal_anchor_scope"
                if any(self._scope_is_internal(scope_id) for scope_id in scope_ids)
                else "public"
            )
            self.decisions.append(
                FieldDecision(
                    path=path,
                    key=str(key),
                    action="allowed",
                    reason="merge_inherited" if winner.chain else "direct_value",
                    visibility=visibility,
                    source_id=self.source_id,
                    document_index=self.document_index,
                    anchor=anchor,
                    scope_ids=sorted(scope_ids),
                    chain=chain,
                    candidate_anchors=candidate_anchors,
                    candidate_count=len(candidates),
                    location=location,
                )
            )

    def fill_sequence(
        self, node: SequenceNode, context: _Context, output: List[Any]
    ) -> None:
        for index, child in enumerate(node.value):
            path = context.path + (index,)
            scope_ids = set(context.scopes)
            scope_ids.update(self.scope_sets.get(id(child), set()))
            location = SourceLocation.from_mark(
                getattr(child, "start_mark", None), self.source_id, self.document_index
            )
            if self._has_protected_range(child):
                self.decisions.append(
                    FieldDecision(
                        path=path,
                        key=None,
                        action="redacted",
                        reason="protected_anchor_range",
                        visibility="protected",
                        source_id=self.source_id,
                        document_index=self.document_index,
                        scope_ids=sorted(scope_ids),
                        location=location,
                        redacted_key=True,
                    )
                )
                self.diagnostics.append(
                    Diagnostic(
                        code="PROTECTED_FIELD_WITHHELD",
                        severity="warning",
                        message=(
                            f"Withheld protected anchor range at {self.source_id} "
                            f"document {self.document_index} path {format_path(path)}"
                        ),
                        public_message=(
                            "A protected member range reached through an alias "
                            "or sequence was withheld from the public projection."
                        ),
                        source_id=self.source_id,
                        document_index=self.document_index,
                        path=path,
                        line=location.line,
                        column=location.column,
                    )
                )
                continue
            child_context = context.child(path=path)
            value = self.project(child, child_context)
            output.append(value)
            self.decisions.append(
                FieldDecision(
                    path=path,
                    key=None,
                    action="allowed",
                    reason="sequence_item",
                    visibility=(
                        "internal_anchor_scope"
                        if any(
                            self._scope_is_internal(scope_id) for scope_id in scope_ids
                        )
                        else "public"
                    ),
                    source_id=self.source_id,
                    document_index=self.document_index,
                    scope_ids=sorted(scope_ids),
                    location=location,
                )
            )

    def iter_flattened_pairs(
        self,
        node: MappingNode,
        chain: Tuple[str, ...] = (),
        stack: Tuple[int, ...] = (),
    ) -> Iterable[_Candidate]:
        for key_node, value_node in node.value:
            if getattr(key_node, "tag", None) != MERGE_TAG:
                continue
            targets: Sequence[Node]
            if isinstance(value_node, SequenceNode):
                targets = value_node.value
            else:
                targets = [value_node]
            for target in targets:
                if not isinstance(target, MappingNode):
                    mark = getattr(value_node, "start_mark", None)
                    location = SourceLocation.from_mark(
                        mark, self.source_id, self.document_index
                    )
                    self.diagnostics.append(
                        Diagnostic(
                            code="INVALID_MERGE_TARGET",
                            severity="error",
                            message="A merge key must reference a mapping or a sequence of mappings.",
                            public_message="An invalid merge target was skipped.",
                            source_id=self.source_id,
                            document_index=self.document_index,
                            anchor=self.anchor_by_id.get(id(value_node)),
                            line=location.line,
                            column=location.column,
                        )
                    )
                    continue
                anchor = self.anchor_by_id.get(id(target))
                edge_name = (
                    anchor or f"merge-line-{getattr(target.start_mark, 'line', 0) + 1}"
                )
                edge_chain = chain + (edge_name,)
                if id(target) in stack:
                    self.diagnostics.append(
                        Diagnostic(
                            code="MERGE_CYCLE",
                            severity="warning",
                            message="A recursive merge chain was cut at the repeated mapping.",
                            public_message="A recursive merge chain was handled without expanding the cycle.",
                            source_id=self.source_id,
                            document_index=self.document_index,
                            anchor=anchor,
                        )
                    )
                    for cycle_key, cycle_value in target.value:
                        if getattr(cycle_key, "tag", None) != MERGE_TAG:
                            yield self._candidate(
                                cycle_key, cycle_value, target, edge_chain
                            )
                    continue
                yield from self.iter_flattened_pairs(
                    target, edge_chain, stack + (id(target),)
                )

        for key_node, value_node in node.value:
            if getattr(key_node, "tag", None) == MERGE_TAG:
                continue
            yield self._candidate(key_node, value_node, node, chain)

    def _candidate(
        self,
        key_node: ScalarNode,
        value_node: Node,
        origin: MappingNode,
        chain: Tuple[str, ...],
    ) -> _Candidate:
        key = (
            self.scalar_value(key_node)
            if isinstance(key_node, ScalarNode)
            else key_node.value
        )
        return _Candidate(
            key_node=key_node,
            key=key,
            value_node=value_node,
            origin=origin,
            origin_anchor=self.anchor_by_id.get(id(origin)),
            chain=tuple(chain),
        )

    def _scope_is_internal(self, scope_id: str) -> bool:
        for record in self.scope_records:
            if record.scope_id == scope_id:
                return record.classification == "internal" or record.protected


class AnchorGuard:
    """Compile YAML documents and project them under a :class:`ProjectionPolicy`."""

    def __init__(
        self,
        policy: Optional[ProjectionPolicy] = None,
        *,
        source_id: Optional[str] = None,
    ) -> None:
        self.policy = policy or ProjectionPolicy()
        self.default_source_id = source_id or UNKNOWN_SOURCE

    def project_text(
        self, text: Union[str, bytes], source_id: Optional[str] = None
    ) -> ProjectionResult:
        resolved_source = source_id or self.default_source_id
        try:
            composed = compose_tracked(text)
        except YAMLError as exc:
            diagnostic = Diagnostic(
                code="COMPOSE_ERROR",
                severity="error",
                message=f"YAML composition failed: {exc}",
                public_message="The YAML document could not be composed and no projection was produced.",
                source_id=resolved_source,
                document_index=0,
            )
            document = ProjectionDocument(
                source_id=resolved_source,
                document_index=0,
                data={},
                diagnostics=[diagnostic],
                parse_error=str(exc),
            )
            return ProjectionResult(policy=self.policy, documents=[document])

        documents: List[ProjectionDocument] = []
        for index, (root, anchors) in enumerate(composed):
            engine = _DocumentEngine(self.policy, resolved_source, index, root, anchors)
            documents.append(engine.build())
        return ProjectionResult(policy=self.policy, documents=documents)

    def project_composed(
        self,
        composed: Iterable[Union[Tuple[Node, Mapping[str, Node]], Node]],
        source_id: Optional[str] = None,
    ) -> ProjectionResult:
        resolved_source = source_id or self.default_source_id
        documents: List[ProjectionDocument] = []
        for index, item in enumerate(composed):
            if isinstance(item, tuple):
                root, anchors = item
            else:
                root, anchors = item, {}
            engine = _DocumentEngine(self.policy, resolved_source, index, root, anchors)
            documents.append(engine.build())
        return ProjectionResult(policy=self.policy, documents=documents)

    def project_data(
        self, data: Any, source_id: Optional[str] = None
    ) -> ProjectionResult:
        text = _dump_plain([data])
        return self.project_text(text, source_id=source_id or UNKNOWN_SOURCE)

    def project_sources(
        self,
        sources: Union[
            Mapping[str, Union[str, bytes]], Iterable[Tuple[str, Union[str, bytes]]]
        ],
    ) -> ProjectionResult:
        if isinstance(sources, Mapping):
            items = list(sources.items())
        else:
            items = list(sources)
        result = ProjectionResult(policy=self.policy, documents=[])
        for source_id, text in items:
            result.documents.extend(
                self.project_text(text, source_id=source_id).documents
            )
        return result


def project_yaml(
    source: Union[str, bytes],
    *,
    source_id: Optional[str] = None,
    policy: Optional[ProjectionPolicy] = None,
    **policy_options: Any,
) -> ProjectionResult:
    """Project one YAML stream using the default public-reviewer policy."""

    resolved_policy = policy
    if resolved_policy is None and policy_options:
        resolved_policy = ProjectionPolicy(**policy_options)
    guard = AnchorGuard(resolved_policy or ProjectionPolicy())
    return guard.project_text(source, source_id=source_id)


def project_yaml_all(
    sources: Union[
        Mapping[str, Union[str, bytes]], Iterable[Tuple[str, Union[str, bytes]]]
    ],
    *,
    policy: Optional[ProjectionPolicy] = None,
    **policy_options: Any,
) -> ProjectionResult:
    """Project several named YAML sources while keeping document scopes separate."""

    resolved_policy = policy
    if resolved_policy is None and policy_options:
        resolved_policy = ProjectionPolicy(**policy_options)
    guard = AnchorGuard(resolved_policy or ProjectionPolicy())
    return guard.project_sources(sources)


def public_yaml(
    source: Union[str, bytes], *, source_id: Optional[str] = None, **policy_options: Any
) -> str:
    """Return only the safe public YAML representation of *source*."""

    return project_yaml(source, source_id=source_id, **policy_options).to_yaml()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m yaml.anchor_guard",
        description="Project YAML anchor/merge approval groups for a public reviewer.",
    )
    parser.add_argument("files", nargs="*", help="YAML files; reads stdin when omitted")
    parser.add_argument(
        "--source-id", default=None, help="Stable source identifier for provenance"
    )
    parser.add_argument(
        "--json", action="store_true", help="Print projected public data as JSON"
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Print the sanitized explainability report",
    )
    parser.add_argument(
        "--archive",
        action="store_true",
        help="Print the reusable scope archive as JSON",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with status 2 when composition fails",
    )
    args = parser.parse_args(argv)

    if args.files:
        sources: List[Tuple[str, Union[str, bytes]]] = []
        for filename in args.files:
            path = Path(filename)
            sources.append(
                (args.source_id or str(path), path.read_text(encoding="utf-8"))
            )
    else:
        sources = [(args.source_id or "<stdin>", sys.stdin.read())]

    result = AnchorGuard().project_sources(sources)
    if args.archive:
        sys.stdout.write(result.dump_archive())
        sys.stdout.write("\n")
    elif args.report:
        sys.stdout.write(result.public_report_json())
        sys.stdout.write("\n")
    elif args.json:
        sys.stdout.write(result.to_json())
        sys.stdout.write("\n")
    else:
        sys.stdout.write(result.to_yaml())
    if args.strict and not result.ok:
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
