"""Static, execution-free audit for approval-annotation templates.

The module parses a small Java source set with javalang, attributes simple
annotation names to their real declarations, resolves annotation argument
defaults, traces meta-annotation template composition, and applies
package-level approval thresholds. Java code is never executed.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import javalang
from javalang import tree


Position = Optional[Tuple[int, int]]


DEFAULT_APPROVAL_NAMES = {
    "approval",
    "approve",
    "approved",
    "approver",
    "approvedby",
    "approveby",
    "fieldapproval",
    "formapproval",
    "partyapproval",
}

DEFAULT_PACKAGE_THRESHOLD_NAMES = {
    "approvalthreshold",
    "approvalgate",
    "approvalpolicy",
    "packageapproval",
    "packageapprovalpolicy",
    "quorum",
    "approvalquorum",
}

DEFAULT_PARTY_KEYS = (
    "party",
    "parties",
    "approver",
    "approvers",
    "approvername",
    "approvalparty",
    "role",
    "roles",
    "owner",
    "owners",
    "assignee",
    "candidate",
)

DEFAULT_THRESHOLD_KEYS = (
    "threshold",
    "required",
    "requiredcount",
    "minapprovals",
    "approvalcount",
    "approvalscount",
    "quorum",
    "count",
    "level",
)

DEFAULT_PACKAGE_THRESHOLD_KEYS = DEFAULT_THRESHOLD_KEYS + ("value",)

KNOWN_JAVA_ANNOTATIONS = {
    "Override",
    "Deprecated",
    "FunctionalInterface",
    "Retention",
    "Target",
    "Documented",
    "Inherited",
    "Native",
    "Repeatable",
    "SafeVarargs",
    "SuppressWarnings",
}

EXCLUDED_PROJECT_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "target",
    "build",
    "dist",
    "out",
    "node_modules",
}


def diagnostic(
    code: str,
    severity: str,
    message: str,
    file: Optional[str] = None,
    line: Optional[int] = None,
    column: Optional[int] = None,
    **extra: Any,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "code": code,
        "severity": severity,
        "message": message,
    }
    if file is not None:
        result["file"] = file
    if line is not None:
        result["line"] = line
    if column is not None:
        result["column"] = column
    result.update(extra)
    return result


def position_of(node: Any) -> Position:
    position = getattr(node, "position", None)
    if position is None:
        return None
    return int(position[0]), int(position[1])


def normalize_name(name: Optional[str]) -> str:
    return (name or "").strip().lstrip(".").lower()


def element_key(name: Optional[str]) -> str:
    return re.sub(r"[^0-9a-z]+", "", (name or "").lower())


def canonical_name(package: str, enclosing: Iterable[str], simple_name: str) -> str:
    parts = [part for part in (package, *enclosing, simple_name) if part]
    return ".".join(parts)


def type_text(type_node: Optional[tree.Node]) -> str:
    if type_node is None:
        return ""
    if isinstance(type_node, tree.BasicType):
        base = str(type_node.name)
    elif isinstance(type_node, tree.ReferenceType):
        parts = []
        current = type_node
        while isinstance(current, tree.ReferenceType):
            parts.append(str(current.name))
            current = current.sub_type
        base = ".".join(parts)
    else:
        return type(type_node).__name__
    dimensions = getattr(type_node, "dimensions", None) or []
    return base + "[]" * len(dimensions)


def decode_java_literal(raw: Any) -> Any:
    if not isinstance(raw, str):
        return raw

    text = raw.strip()
    if len(text) >= 6 and text.startswith('"""') and text.endswith('"""'):
        return text[3:-3]

    if len(text) >= 2 and text[0] in ("'", '"') and text[-1] == text[0]:
        try:
            if text[0] == '"':
                return json.loads(text)
            return ast.literal_eval(text)
        except (ValueError, SyntaxError):
            return text[1:-1]

    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered == "null":
        return None

    digits = text.replace("_", "")
    try:
        if digits.lower().startswith("0x"):
            return int(digits[2:].rstrip("lL"), 16)
        if digits.lower().startswith("0b"):
            return int(digits[2:].rstrip("lL"), 2)
        if re.fullmatch(r"0[0-7]+[lL]?", digits):
            return int(digits.rstrip("lL"), 8)
        if "." in digits or digits.lower().endswith(("f", "d")) or "e" in digits.lower():
            return float(re.sub(r"[fdlFD]$", "", digits))
        return int(digits.rstrip("lL"))
    except ValueError:
        return text


def normalize_java_value(node: Any) -> Any:
    if node is None:
        return None
    if isinstance(node, tree.Literal):
        return decode_java_literal(node.value)
    if isinstance(node, tree.ElementArrayValue):
        return [normalize_java_value(value) for value in node.values]
    if isinstance(node, tree.Annotation):
        return {
            "$annotation": node.name,
            "element": normalize_annotation_element(node.element),
        }
    if isinstance(node, list):
        return [normalize_java_value(value) for value in node]
    return {"$expression": type(node).__name__}


def normalize_annotation_element(element: Any) -> Any:
    if element is None:
        return None
    if isinstance(element, list) and all(
        isinstance(pair, tree.ElementValuePair) for pair in element
    ):
        return {pair.name: normalize_java_value(pair.value) for pair in element}
    return normalize_java_value(element)


def flatten_values(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def dedupe(values: Iterable[Any]) -> List[Any]:
    result = []
    seen = set()
    for value in values:
        marker = (
            json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
            if isinstance(value, (dict, list))
            else value
        )
        if marker not in seen:
            seen.add(marker)
            result.append(value)
    return result


def looks_like_approval_name(simple_name: str) -> bool:
    lowered = simple_name.lower()
    excluded = (
        "threshold",
        "policy",
        "gate",
        "quorum",
        "config",
        "configuration",
        "rule",
        "registry",
    )
    if any(word in lowered for word in excluded):
        return False
    return bool(re.search(r"approval|approver|approved|approve|authoriz|permission|consent", lowered))


def party_from_annotation_name(simple_name: str) -> str:
    for suffix in ("ApprovedBy", "Approval", "Approver", "Approve", "Approved"):
        if simple_name.endswith(suffix) and len(simple_name) > len(suffix):
            prefix = simple_name[: -len(suffix)]
            tokens = re.findall(r"[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+|[0-9]+", prefix)
            return "-".join(token.lower() for token in tokens if token)
    return simple_name.lower()

def is_integer_text(value: str) -> bool:
    text = value.strip()
    if text.startswith("-"):
        text = text[1:]
    return bool(text) and text.isdigit()


@dataclass(frozen=True)
class ApprovalPolicy:
    """Naming and element conventions used to recognize approval grants."""

    approval_names: FrozenSet[str] = field(
        default_factory=lambda: frozenset(DEFAULT_APPROVAL_NAMES)
    )
    package_threshold_names: FrozenSet[str] = field(
        default_factory=lambda: frozenset(DEFAULT_PACKAGE_THRESHOLD_NAMES)
    )
    party_keys: Tuple[str, ...] = DEFAULT_PARTY_KEYS
    threshold_keys: Tuple[str, ...] = DEFAULT_THRESHOLD_KEYS
    package_threshold_keys: Tuple[str, ...] = DEFAULT_PACKAGE_THRESHOLD_KEYS
    derive_party_from_name: bool = True

    @classmethod
    def default(cls) -> "ApprovalPolicy":
        return cls()

    @classmethod
    def with_options(
        cls,
        approval_names: Optional[Iterable[str]] = None,
        package_threshold_names: Optional[Iterable[str]] = None,
        party_keys: Optional[Iterable[str]] = None,
        threshold_keys: Optional[Iterable[str]] = None,
    ) -> "ApprovalPolicy":
        return cls(
            approval_names=frozenset(
                set(DEFAULT_APPROVAL_NAMES)
                | {normalize_name(name) for name in approval_names or []}
            ),
            package_threshold_names=frozenset(
                set(DEFAULT_PACKAGE_THRESHOLD_NAMES)
                | {normalize_name(name) for name in package_threshold_names or []}
            ),
            party_keys=tuple(dict.fromkeys(DEFAULT_PARTY_KEYS + tuple(party_keys or []))),
            threshold_keys=tuple(dict.fromkeys(DEFAULT_THRESHOLD_KEYS + tuple(threshold_keys or []))),
            package_threshold_keys=tuple(
                dict.fromkeys(DEFAULT_PACKAGE_THRESHOLD_KEYS + tuple(threshold_keys or []))
            ),
        )

    def party_key_norms(self) -> FrozenSet[str]:
        return frozenset({element_key(key) for key in self.party_keys})

    def threshold_key_norms(self, package: bool = False) -> FrozenSet[str]:
        keys = self.package_threshold_keys if package else self.threshold_keys
        return frozenset({element_key(key) for key in keys})

    def is_party_argument(self, record: "AnnotationRecord", argument: "Argument") -> bool:
        if element_key(argument.name) in self.party_key_norms():
            return True
        if argument.name == "value":
            member = record.members.get("value") if record else None
            if member is not None and (
                "String" in member.type_text or "char" in member.type_text
            ):
                return True
        return False

    def is_threshold_argument(
        self, record: Optional["AnnotationRecord"], argument: "Argument", package: bool = False
    ) -> bool:
        if element_key(argument.name) in self.threshold_key_norms(package):
            return True
        if argument.name == "value" and record is not None:
            member = record.members.get("value")
            numeric_types = ("int", "long", "short", "byte", "Integer", "Long", "Short", "Byte")
            if member is not None and any(
                token in member.type_text.split("[]")[0].split(".")[-1]
                for token in numeric_types
            ):
                return True
        return False

    def is_approval_type(
        self, record: "AnnotationRecord", occurrence: Optional["Occurrence"] = None
    ) -> bool:
        if normalize_name(record.canonical_name) in self.approval_names:
            return True
        if normalize_name(record.simple_name) in self.approval_names:
            return True
        if any(
            element_key(member.name) in self.party_key_norms()
            for member in record.members.values()
        ):
            return True
        if self.derive_party_from_name and looks_like_approval_name(record.simple_name):
            return True
        if occurrence is not None:
            for argument in occurrence.arguments.values():
                if self.is_party_argument(record, argument) and any(
                    isinstance(value, str) and value.strip()
                    for value in flatten_values(argument.value)
                ):
                    return True
        return False

    def extract_parties(self, record: "AnnotationRecord", occurrence: "Occurrence") -> List[str]:
        parties: List[str] = []
        for argument in occurrence.arguments.values():
            if not self.is_party_argument(record, argument):
                continue
            for value in flatten_values(argument.value):
                if isinstance(value, str) and value.strip():
                    parties.append(value.strip())
        if not parties and self.derive_party_from_name and looks_like_approval_name(record.simple_name):
            derived = party_from_annotation_name(record.simple_name)
            if derived:
                parties.append(derived)
        return dedupe(parties)

    def extract_threshold(
        self,
        occurrence: "Occurrence",
        record: Optional["AnnotationRecord"] = None,
        package: bool = False,
    ) -> Optional[Tuple[int, str, str]]:
        for argument in occurrence.arguments.values():
            if not self.is_threshold_argument(record, argument, package):
                continue
            value = argument.value
            if isinstance(value, bool):
                continue
            if isinstance(value, int):
                return value, argument.name, argument.source
            if isinstance(value, str) and is_integer_text(value):
                return int(value.strip()), argument.name, argument.source
        return None

    def describe(self) -> Dict[str, Any]:
        return {
            "approval_names": sorted(self.approval_names),
            "package_threshold_names": sorted(self.package_threshold_names),
            "party_keys": list(self.party_keys),
            "threshold_keys": list(self.threshold_keys),
            "package_threshold_keys": list(self.package_threshold_keys),
            "derive_party_from_name": self.derive_party_from_name,
        }


@dataclass
class SourceFile:
    path: str
    text: str
    unit: tree.CompilationUnit

    @property
    def package_name(self) -> str:
        return self.unit.package.name if self.unit.package is not None else ""


@dataclass
class AnnotationMember:
    name: str
    type_text: str
    default_value: Any
    has_default: bool
    position: Position


@dataclass
class AnnotationRecord:
    uid: str
    canonical_name: str
    simple_name: str
    package: str
    path: str
    position: Position
    members: Dict[str, AnnotationMember]
    node: tree.AnnotationDeclaration = field(repr=False)


@dataclass
class Argument:
    name: str
    value: Any
    explicit: bool
    source: str
    position: Position


@dataclass
class Occurrence:
    seq: int
    raw_name: str
    node: tree.Annotation
    path: str
    position: Position
    context: str
    owner: str
    scope: Tuple[str, ...]
    owner_uid: Optional[str] = None
    resolution: str = "pending"
    target_uid: Optional[str] = None
    candidate_uids: List[str] = field(default_factory=list)
    reason: str = ""
    arguments: Dict[str, Argument] = field(default_factory=dict)


@dataclass
class Resolution:
    status: str
    target: Optional[AnnotationRecord] = None
    candidates: List[AnnotationRecord] = field(default_factory=list)
    message: str = ""
    code: str = ""


@dataclass
class ApprovalGrant:
    party: Optional[str]
    parties: List[str]
    threshold: Optional[int]
    threshold_name: Optional[str]
    direct_annotation: str
    path: List[str]
    arguments: Dict[str, Any]
    argument_sources: Dict[str, str]
    explicit: bool
    file: str
    line: Optional[int]
    provenance: str
    occurrence_seq: int


def iter_type_declarations(
    type_declarations: Iterable[tree.TypeDeclaration],
    enclosing: Tuple[str, ...] = (),
) -> Iterable[Tuple[tree.TypeDeclaration, Tuple[str, ...]]]:
    for declaration in type_declarations or []:
        if not isinstance(declaration, tree.TypeDeclaration):
            continue
        yield declaration, enclosing

        body = getattr(declaration, "body", None)
        if isinstance(body, tree.EnumBody):
            members = body.declarations or []
        elif isinstance(body, list):
            members = body
        else:
            members = []

        nested = [member for member in members if isinstance(member, tree.TypeDeclaration)]
        yield from iter_type_declarations(nested, enclosing + (declaration.name,))


class ApprovalAuditor:
    def __init__(self, policy: Optional[ApprovalPolicy] = None):
        self.policy = policy or ApprovalPolicy.default()
        self.sources: List[SourceFile] = []
        self.source_by_path: Dict[str, SourceFile] = {}
        self.record_list: List[AnnotationRecord] = []
        self.records_by_canonical: Dict[str, List[AnnotationRecord]] = defaultdict(list)
        self.record_by_uid: Dict[str, AnnotationRecord] = {}
        self.record_by_decl_node: Dict[int, AnnotationRecord] = {}
        self.occurrences: List[Occurrence] = []
        self.occurrence_by_node: Dict[int, Occurrence] = {}
        self.diagnostics: List[Dict[str, Any]] = []
        self.meta_uses: Dict[str, List[Occurrence]] = defaultdict(list)
        self._resolved = False
        self.source_count = 0

    def add_source(self, path: str, text: str) -> Optional[SourceFile]:
        self.source_count += 1
        try:
            unit = javalang.parse.parse(text)
        except Exception as exc:
            at = getattr(exc, "at", None)
            token_position = getattr(at, "position", None)
            line = int(token_position[0]) if token_position is not None else None
            column = int(token_position[1]) if token_position is not None else None
            message = getattr(exc, "description", None) or str(exc) or "Java source could not be parsed"
            self.diagnostics.append(
                diagnostic("PARSE_ERROR", "error", message, path, line, column)
            )
            return None

        source = SourceFile(path=path, text=text, unit=unit)
        self.sources.append(source)
        self.source_by_path[path] = source
        self._index_declarations(source)
        self._index_occurrences(source)
        return source

    def _index_declarations(self, source: SourceFile) -> None:
        for declaration, enclosing in iter_type_declarations(source.unit.types):
            if not isinstance(declaration, tree.AnnotationDeclaration):
                continue

            canonical = canonical_name(source.package_name, enclosing, declaration.name)
            uid = f"{source.path}::{canonical}"
            members: Dict[str, AnnotationMember] = {}
            for member in declaration.body or []:
                if not isinstance(member, tree.AnnotationMethod):
                    continue
                default_value = (
                    normalize_java_value(member.default) if member.default is not None else None
                )
                members[member.name] = AnnotationMember(
                    name=member.name,
                    type_text=type_text(member.return_type),
                    default_value=default_value,
                    has_default=member.default is not None,
                    position=position_of(member),
                )

            record = AnnotationRecord(
                uid=uid,
                canonical_name=canonical,
                simple_name=declaration.name,
                package=source.package_name,
                path=source.path,
                position=position_of(declaration),
                members=members,
                node=declaration,
            )
            self.record_list.append(record)
            self.records_by_canonical[canonical].append(record)
            self.record_by_uid[uid] = record
            self.record_by_decl_node[id(declaration)] = record

    def _index_occurrences(self, source: SourceFile) -> None:
        def add_occurrence(
            node: tree.Annotation,
            context: str,
            owner: str,
            scope: Tuple[str, ...] = (),
            owner_uid: Optional[str] = None,
        ) -> Occurrence:
            existing = self.occurrence_by_node.get(id(node))
            if existing is not None:
                return existing
            occurrence = Occurrence(
                seq=len(self.occurrences),
                raw_name=node.name,
                node=node,
                path=source.path,
                position=position_of(node),
                context=context,
                owner=owner,
                scope=tuple(scope),
                owner_uid=owner_uid,
            )
            self.occurrences.append(occurrence)
            self.occurrence_by_node[id(node)] = occurrence
            return occurrence

        package = source.unit.package
        if package is not None:
            for annotation in package.annotations or []:
                add_occurrence(annotation, "package", package.name or "<default-package>")

        for declaration, enclosing in iter_type_declarations(source.unit.types):
            scope_parts = [source.package_name] if source.package_name else []
            scope: List[str] = []
            for part in enclosing + (declaration.name,):
                scope_parts.append(part)
                scope.append(".".join(part for part in scope_parts if part))
            canonical = scope[-1] if scope else declaration.name
            record = self.record_by_decl_node.get(id(declaration))

            for annotation in declaration.annotations or []:
                add_occurrence(
                    annotation,
                    "meta" if record is not None else "type",
                    canonical,
                    tuple(scope),
                    record.uid if record is not None else None,
                )

            for field_declaration in declaration.fields:
                field_names = [
                    declarator.name for declarator in field_declaration.declarators
                ]
                owner = f"{canonical}#{','.join(field_names)}"
                for annotation in field_declaration.annotations or []:
                    add_occurrence(annotation, "field", owner, tuple(scope))

        for _, annotation in source.unit.filter(tree.Annotation):
            add_occurrence(annotation, "annotation_value", "")

    def resolve_all(self) -> None:
        if self._resolved:
            return
        self._resolved = True

        for occurrence in self.occurrences:
            resolution = self.resolve_occurrence(occurrence)
            occurrence.resolution = resolution.status
            occurrence.target_uid = resolution.target.uid if resolution.target else None
            occurrence.candidate_uids = [record.uid for record in resolution.candidates]
            occurrence.reason = resolution.message

            if resolution.status in ("unresolved", "ambiguous"):
                line, column = occurrence.position or (None, None)
                self.diagnostics.append(
                    diagnostic(
                        resolution.code or "UNRESOLVED_ANNOTATION",
                        "error",
                        resolution.message,
                        occurrence.path,
                        line,
                        column,
                        raw_name=occurrence.raw_name,
                    )
                )

        for occurrence in self.occurrences:
            if occurrence.target_uid is None:
                continue
            record = self.record_by_uid[occurrence.target_uid]
            occurrence.arguments = self.build_arguments(occurrence, record)

    def resolve_occurrence(self, occurrence: Occurrence) -> Resolution:
        source = self.source_by_path[occurrence.path]
        raw = occurrence.raw_name
        if self.is_external_name(raw):
            return Resolution("external", message=f"External/JDK annotation {raw!r}")
        if "." not in raw:
            return self.resolve_simple_name(source, occurrence, raw)
        return self.resolve_qualified_name(source, occurrence, raw)

    @staticmethod
    def is_external_name(raw: str) -> bool:
        if raw in KNOWN_JAVA_ANNOTATIONS:
            return True
        return raw.startswith(("java.", "javax.", "jakarta."))

    def select_candidates(self, tiered: List[Tuple[int, AnnotationRecord, str]]) -> Resolution:
        if not tiered:
            return Resolution(
                "unresolved",
                message="No declaration in the scanned Java sources matches this annotation reference",
                code="UNRESOLVED_ANNOTATION",
            )
        minimum_tier = min(tier for tier, _, _ in tiered)
        chosen: Dict[str, AnnotationRecord] = {}
        reasons: List[str] = []
        for tier, record, reason in tiered:
            if tier == minimum_tier:
                chosen[record.uid] = record
                reasons.append(reason)
        candidates = list(chosen.values())
        if len(candidates) == 1:
            return Resolution(
                "resolved", target=candidates[0], candidates=candidates, message=reasons[0]
            )
        names = ", ".join(record.canonical_name for record in candidates)
        return Resolution(
            "ambiguous",
            candidates=candidates,
            message=f"Annotation reference matches multiple real declarations: {names}",
            code="AMBIGUOUS_ANNOTATION",
        )

    def resolve_simple_name(
        self, source: SourceFile, occurrence: Occurrence, raw: str
    ) -> Resolution:
        tiered: List[Tuple[int, AnnotationRecord, str]] = []

        for record in self.record_list:
            if record.path == source.path and record.simple_name == raw:
                tiered.append((0, record, "declared in same source file"))

        for owner in occurrence.scope:
            for record in self.records_by_canonical.get(f"{owner}.{raw}", []):
                tiered.append((0, record, "lexically enclosing type"))

        for import_declaration in source.unit.imports or []:
            if import_declaration.wildcard:
                continue
            if import_declaration.path.split(".")[-1] == raw:
                for record in self.records_by_canonical.get(import_declaration.path, []):
                    tiered.append((1, record, "single-type or static import"))

        if source.package_name:
            for record in self.records_by_canonical.get(
                f"{source.package_name}.{raw}", []
            ):
                tiered.append((2, record, "same package"))

        for import_declaration in source.unit.imports or []:
            if not import_declaration.wildcard:
                continue
            base = (
                import_declaration.path[:-2]
                if import_declaration.path.endswith(".*")
                else import_declaration.path
            )
            for record in self.records_by_canonical.get(f"{base}.{raw}", []):
                tiered.append((3, record, "wildcard import"))

        return self.select_candidates(tiered)

    def resolve_qualified_name(
        self, source: SourceFile, occurrence: Occurrence, raw: str
    ) -> Resolution:
        candidate_ids: List[str] = [raw]
        if source.package_name:
            candidate_ids.append(f"{source.package_name}.{raw}")

        first_part = raw.split(".", 1)[0]
        remainder = ".".join(raw.split(".")[1:])
        for import_declaration in source.unit.imports or []:
            if import_declaration.wildcard:
                base = (
                    import_declaration.path[:-2]
                    if import_declaration.path.endswith(".*")
                    else import_declaration.path
                )
                candidate_ids.append(f"{base}.{raw}")
            elif import_declaration.path.split(".")[-1] == first_part:
                candidate_ids.append(f"{import_declaration.path}.{remainder}")

        for owner in occurrence.scope:
            if first_part == owner.split(".")[-1]:
                candidate_ids.append(f"{owner}.{remainder}")

        tiered: List[Tuple[int, AnnotationRecord, str]] = []
        for candidate_id in dict.fromkeys(candidate_ids):
            tier = 0 if candidate_id == raw else 2
            for record in self.records_by_canonical.get(candidate_id, []):
                tiered.append((tier, record, f"qualified name {candidate_id}"))
        return self.select_candidates(tiered)

    def build_arguments(
        self, occurrence: Occurrence, record: AnnotationRecord
    ) -> Dict[str, Argument]:
        arguments: Dict[str, Argument] = {}
        for member in record.members.values():
            arguments[member.name] = Argument(
                name=member.name,
                value=member.default_value,
                explicit=False,
                source="default" if member.has_default else "missing-default",
                position=member.position,
            )

        element = occurrence.node.element
        explicit_pairs: List[Tuple[str, Any, Position]] = []
        if isinstance(element, list):
            for pair in element:
                if isinstance(pair, tree.ElementValuePair):
                    explicit_pairs.append((pair.name, pair.value, position_of(pair)))
        elif element is not None:
            explicit_pairs.append(("value", element, None))

        for name, value_node, pair_position in explicit_pairs:
            arguments[name] = Argument(
                name=name,
                value=normalize_java_value(value_node),
                explicit=True,
                source="explicit",
                position=pair_position or occurrence.position,
            )
            if name not in record.members:
                line, column = pair_position or occurrence.position or (None, None)
                self.diagnostics.append(
                    diagnostic(
                        "UNKNOWN_ANNOTATION_ELEMENT",
                        "warning",
                        f"Annotation {record.canonical_name!r} has no element {name!r}",
                        occurrence.path,
                        line,
                        column,
                    )
                )
        return arguments

    def detect_cycles(self) -> Dict[str, Any]:
        self.meta_uses = defaultdict(list)
        for occurrence in self.occurrences:
            if occurrence.context == "meta" and occurrence.target_uid:
                self.meta_uses[occurrence.owner_uid or ""].append(occurrence)

        adjacency: Dict[str, List[str]] = {uid: [] for uid in self.record_by_uid}
        for source_uid, uses in self.meta_uses.items():
            adjacency[source_uid] = [
                use.target_uid or "" for use in uses if use.target_uid
            ]

        index: Dict[str, int] = {}
        low: Dict[str, int] = {}
        stack: List[str] = []
        on_stack: Set[str] = set()
        components: List[List[str]] = []
        counter = 0

        def strong_connect(uid: str) -> None:
            nonlocal counter
            index[uid] = counter
            low[uid] = counter
            counter += 1
            stack.append(uid)
            on_stack.add(uid)

            for target_uid in adjacency.get(uid, []):
                if target_uid not in index:
                    strong_connect(target_uid)
                    low[uid] = min(low[uid], low[target_uid])
                elif target_uid in on_stack:
                    low[uid] = min(low[uid], index[target_uid])

            if low[uid] == index[uid]:
                component: List[str] = []
                while True:
                    member = stack.pop()
                    on_stack.remove(member)
                    component.append(member)
                    if member == uid:
                        break
                components.append(component)

        for uid in self.record_by_uid:
            if uid not in index:
                strong_connect(uid)

        cyclic_uids = set()
        cycle_reports: List[Dict[str, Any]] = []
        for component in components:
            has_self_edge = any(uid in adjacency.get(uid, []) for uid in component)
            if len(component) < 2 and not has_self_edge:
                continue

            cyclic_uids.update(component)
            edges = []
            for source_uid in component:
                source_record = self.record_by_uid[source_uid]
                for use in self.meta_uses.get(source_uid, []):
                    if use.target_uid in component:
                        target_record = self.record_by_uid[use.target_uid]
                        line, column = use.position or (None, None)
                        edges.append(
                            {
                                "from": source_record.canonical_name,
                                "to": target_record.canonical_name,
                                "file": use.path,
                                "line": line,
                                "column": column,
                            }
                        )
            node_names = [self.record_by_uid[uid].canonical_name for uid in component]
            cycle_reports.append(
                {
                    "nodes": node_names,
                    "edges": edges,
                    "representative_paths": [],
                }
            )
            first_line = edges[0]["line"] if edges else None
            first_file = edges[0]["file"] if edges else None
            self.diagnostics.append(
                diagnostic(
                    "ANNOTATION_CYCLE",
                    "warning",
                    "Annotation composition cycle: " + " -> ".join(node_names),
                    first_file,
                    first_line,
                    cyclic_nodes=node_names,
                )
            )

        cycle_paths = self.find_cycle_paths(cyclic_uids)
        for report in cycle_reports:
            node_set = set(report["nodes"])
            report["representative_paths"] = [
                path for path in cycle_paths if set(path[:-1]) <= node_set
            ][:10]

        return {
            "cyclic_uids": cyclic_uids,
            "cycles": cycle_reports,
            "cycle_paths": cycle_paths,
        }

    def find_cycle_paths(self, cyclic_uids: Set[str]) -> List[List[str]]:
        ordered = sorted(cyclic_uids)
        rank = {uid: position for position, uid in enumerate(ordered)}
        paths: List[List[str]] = []

        for start in ordered:
            path = [start]
            seen = {start}

            def walk(current: str) -> None:
                for use in self.meta_uses.get(current, []):
                    next_uid = use.target_uid
                    if next_uid not in cyclic_uids:
                        continue
                    if next_uid == start:
                        paths.append([*path, start])
                    elif next_uid not in seen and rank[next_uid] >= rank[start]:
                        seen.add(next_uid)
                        path.append(next_uid)
                        walk(next_uid)
                        path.pop()
                        seen.remove(next_uid)

            walk(start)
            if len(paths) >= 100:
                break

        return [
            [self.record_by_uid[uid].canonical_name for uid in path]
            for path in paths[:100]
        ]

    def build_package_gates(self) -> Dict[str, Dict[str, Any]]:
        gates: Dict[str, Dict[str, Any]] = {}
        for source in self.sources:
            package = source.package_name
            for occurrence in self.occurrences:
                if occurrence.path != source.path or occurrence.context != "package":
                    continue
                record = (
                    self.record_by_uid.get(occurrence.target_uid)
                    if occurrence.target_uid
                    else None
                )
                threshold = self.policy.extract_threshold(
                    occurrence, record, package=True
                )
                is_threshold_type = False
                if record is not None:
                    is_threshold_type = (
                        normalize_name(record.canonical_name)
                        in self.policy.package_threshold_names
                        or normalize_name(record.simple_name)
                        in self.policy.package_threshold_names
                    )

                if threshold is not None:
                    value, key, source_kind = threshold
                    gate = {
                        "package": package,
                        "threshold": value,
                        "threshold_element": key,
                        "argument_source": source_kind,
                        "annotation": occurrence.raw_name,
                        "resolved_annotation": record.canonical_name if record else None,
                        "file": occurrence.path,
                        "line": occurrence.position[0] if occurrence.position else None,
                        "column": occurrence.position[1] if occurrence.position else None,
                    }
                    gates.setdefault(package, gate)
                elif is_threshold_type:
                    line, column = occurrence.position or (None, None)
                    self.diagnostics.append(
                        diagnostic(
                            "PACKAGE_THRESHOLD_MISSING",
                            "warning",
                            "Package threshold annotation on "
                            f"{package!r} does not provide an integer threshold",
                            occurrence.path,
                            line,
                            column,
                        )
                    )
        return gates

    def expand_field_occurrence(
        self, occurrence: Occurrence
    ) -> Tuple[List[ApprovalGrant], List[Dict[str, Any]]]:
        start = self.record_by_uid[occurrence.target_uid or ""]
        grants: List[ApprovalGrant] = []
        notes: List[Dict[str, Any]] = []
        expanded: Set[str] = set()
        active = {start.uid}
        seen_edges: Set[Tuple[str, str, int]] = set()

        if self.policy.is_approval_type(start, occurrence):
            grants.append(
                self.make_grant(occurrence, start, [start.canonical_name], True)
            )

        def traverse(
            record: AnnotationRecord, path: List[str], active_nodes: Set[str]
        ) -> None:
            if record.uid in expanded:
                return
            expanded.add(record.uid)

            for meta_use in self.meta_uses.get(record.uid, []):
                target_uid = meta_use.target_uid
                if target_uid is None:
                    continue
                target = self.record_by_uid[target_uid]
                edge_key = (record.uid, target_uid, meta_use.seq)

                if target_uid in active_nodes:
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        line, column = meta_use.position or (None, None)
                        notes.append(
                            {
                                "code": "ANNOTATION_CYCLE_BLOCKED",
                                "message": (
                                    f"Cyclic edge {record.canonical_name} -> "
                                    f"{target.canonical_name} cannot delegate approval qualification"
                                ),
                                "file": meta_use.path,
                                "line": line,
                                "column": column,
                                "from": record.canonical_name,
                                "to": target.canonical_name,
                            }
                        )
                    continue

                if self.policy.is_approval_type(target, meta_use):
                    grants.append(
                        self.make_grant(
                            meta_use,
                            target,
                            [*path, target.canonical_name],
                            False,
                        )
                    )
                traverse(
                    target,
                    [*path, target.canonical_name],
                    active_nodes | {target.uid},
                )

        traverse(start, [start.canonical_name], active)
        return grants, notes

    def make_grant(
        self,
        occurrence: Occurrence,
        record: AnnotationRecord,
        path: List[str],
        explicit: bool,
    ) -> ApprovalGrant:
        parties = self.policy.extract_parties(record, occurrence)
        threshold = self.policy.extract_threshold(occurrence, record)
        arguments = {
            name: argument.value for name, argument in occurrence.arguments.items()
        }
        argument_sources = {
            name: argument.source for name, argument in occurrence.arguments.items()
        }
        provenance = " -> ".join(path)
        if parties:
            provenance += " [" + ", ".join(parties) + "]"
        return ApprovalGrant(
            party=parties[0] if parties else None,
            parties=parties,
            threshold=threshold[0] if threshold else None,
            threshold_name=threshold[1] if threshold else None,
            direct_annotation=record.canonical_name,
            path=path,
            arguments=arguments,
            argument_sources=argument_sources,
            explicit=explicit,
            file=occurrence.path,
            line=occurrence.position[0] if occurrence.position else None,
            provenance=provenance,
            occurrence_seq=occurrence.seq,
        )

    def build_fields(
        self, package_gates: Mapping[str, Dict[str, Any]], cycle_data: Mapping[str, Any]
    ) -> List[Dict[str, Any]]:
        field_targets: List[
            Tuple[SourceFile, str, str, tree.FieldDeclaration, List[Occurrence]]
        ] = []
        for source in self.sources:
            for declaration, enclosing in iter_type_declarations(source.unit.types):
                canonical = canonical_name(source.package_name, enclosing, declaration.name)
                for field_declaration in declaration.fields:
                    occurrences = [
                        self.occurrence_by_node[id(annotation)]
                        for annotation in field_declaration.annotations or []
                        if id(annotation) in self.occurrence_by_node
                    ]
                    for declarator in field_declaration.declarators:
                        field_targets.append(
                            (
                                source,
                                canonical,
                                declarator.name,
                                field_declaration,
                                occurrences,
                            )
                        )

        fields: List[Dict[str, Any]] = []
        for source, class_name, field_name, field_declaration, occurrences in field_targets:
            field_uid = f"{source.path}::{class_name}::{field_name}"
            grants: List[ApprovalGrant] = []
            cycle_notes: List[Dict[str, Any]] = []
            annotation_refs: List[Dict[str, Any]] = []

            for occurrence in occurrences:
                annotation_refs.append(self.occurrence_summary(occurrence))
                if occurrence.resolution != "resolved" or occurrence.target_uid is None:
                    continue
                field_grants, notes = self.expand_field_occurrence(occurrence)
                grants.extend(field_grants)
                cycle_notes.extend(notes)

            unique_grants: List[ApprovalGrant] = []
            seen_grant_keys = set()
            for grant in grants:
                key = json.dumps(
                    {
                        "direct": grant.direct_annotation,
                        "parties": grant.parties,
                        "threshold": grant.threshold,
                        "path": grant.path,
                        "arguments": grant.arguments,
                    },
                    sort_keys=True,
                    default=str,
                    ensure_ascii=False,
                )
                if key in seen_grant_keys:
                    continue
                seen_grant_keys.add(key)
                unique_grants.append(grant)

            grant_dicts = [self.grant_summary(grant) for grant in unique_grants]
            parties = dedupe(party for grant in unique_grants for party in grant.parties)
            gate = package_gates.get(source.package_name)
            actual = len(parties) if parties else len(grant_dicts)
            if gate is None:
                gate_satisfied: Optional[bool] = None
                gate_status = "not_configured"
            elif gate["threshold"] is None:
                gate_satisfied = None
                gate_status = "threshold_unresolved"
            else:
                gate_satisfied = actual >= int(gate["threshold"])
                gate_status = "satisfied" if gate_satisfied else "below_threshold"

            field_diagnostics: List[Dict[str, Any]] = []
            line = field_declaration.position[0] if field_declaration.position else None
            seen_note_keys = set()
            for note in cycle_notes:
                note_key = (note["from"], note["to"], note["line"], note.get("column"))
                if note_key in seen_note_keys:
                    continue
                seen_note_keys.add(note_key)
                field_diagnostics.append(note)
                self.diagnostics.append(
                    diagnostic(
                        note["code"],
                        "warning",
                        f"{class_name}#{field_name}: {note['message']}",
                        note.get("file", source.path),
                        note.get("line"),
                        note.get("column"),
                        field=field_uid,
                    )
                )

            has_source = bool(grant_dicts)
            if not has_source and occurrences:
                blocked_by_cycle = bool(cycle_notes)
                code = (
                    "CYCLE_ONLY_NO_DIRECT_APPROVAL"
                    if blocked_by_cycle
                    else "NO_DIRECT_APPROVAL_SOURCE"
                )
                message = (
                    f"{class_name}#{field_name} has cyclic template references "
                    "but no direct approval source"
                    if blocked_by_cycle
                    else f"{class_name}#{field_name} has no resolvable direct approval source"
                )
                field_diagnostic = diagnostic(
                    code, "warning", message, source.path, line, field=field_uid
                )
                field_diagnostics.append(field_diagnostic)
                self.diagnostics.append(field_diagnostic)

            if gate is not None and gate_satisfied is False:
                message = (
                    f"{class_name}#{field_name} has {actual} approval party/source(s), "
                    f"but package {source.package_name!r} requires {gate['threshold']}"
                )
                field_diagnostic = diagnostic(
                    "PACKAGE_THRESHOLD_NOT_MET",
                    "warning",
                    message,
                    gate.get("file", source.path),
                    gate.get("line"),
                    field=field_uid,
                    required=gate["threshold"],
                    actual=actual,
                )
                field_diagnostics.append(field_diagnostic)
                self.diagnostics.append(field_diagnostic)

            if has_source and gate_satisfied is not False:
                status = "authorization_resolved"
            elif has_source:
                status = "below_package_threshold"
            elif cycle_notes:
                status = "cyclic_without_direct_approval"
            elif occurrences:
                status = "no_direct_approval"
            else:
                status = "no_annotations"

            fields.append(
                {
                    "id": field_uid,
                    "file": source.path,
                    "package": source.package_name,
                    "class_name": class_name,
                    "field_name": field_name,
                    "line": line,
                    "status": status,
                    "gate_status": gate_status,
                    "annotations": annotation_refs,
                    "allowed_parties": parties,
                    "approval_grants": grant_dicts,
                    "grant_count": len(grant_dicts),
                    "package_gate": gate,
                    "gate_actual": actual,
                    "gate_satisfied": gate_satisfied,
                    "diagnostics": field_diagnostics,
                }
            )
        return fields

    @staticmethod
    def grant_summary(grant: ApprovalGrant) -> Dict[str, Any]:
        return {
            "party": grant.party,
            "parties": grant.parties,
            "threshold": grant.threshold,
            "threshold_element": grant.threshold_name,
            "direct_annotation": grant.direct_annotation,
            "path": grant.path,
            "arguments": grant.arguments,
            "argument_sources": grant.argument_sources,
            "explicit_on_field": grant.explicit,
            "file": grant.file,
            "line": grant.line,
            "provenance": grant.provenance,
        }

    def occurrence_summary(self, occurrence: Occurrence) -> Dict[str, Any]:
        target = self.record_by_uid.get(occurrence.target_uid or "")
        line, column = occurrence.position or (None, None)
        return {
            "seq": occurrence.seq,
            "raw_name": occurrence.raw_name,
            "resolved_name": target.canonical_name if target else None,
            "resolution": occurrence.resolution,
            "context": occurrence.context,
            "owner": occurrence.owner,
            "scope": list(occurrence.scope),
            "file": occurrence.path,
            "line": line,
            "column": column,
            "reason": occurrence.reason,
            "candidate_uids": occurrence.candidate_uids,
            "arguments": {
                name: {
                    "value": argument.value,
                    "explicit": argument.explicit,
                    "source": argument.source,
                    "line": argument.position[0] if argument.position else None,
                    "column": argument.position[1] if argument.position else None,
                }
                for name, argument in occurrence.arguments.items()
            },
        }

    def record_summary(
        self, record: AnnotationRecord, references: List[Occurrence]
    ) -> Dict[str, Any]:
        return {
            "id": record.canonical_name,
            "uid": record.uid,
            "simple_name": record.simple_name,
            "package": record.package,
            "file": record.path,
            "line": record.position[0] if record.position else None,
            "members": [
                {
                    "name": member.name,
                    "type": member.type_text,
                    "default": member.default_value,
                    "has_default": member.has_default,
                    "line": member.position[0] if member.position else None,
                }
                for member in record.members.values()
            ],
            "default_arguments": {
                name: member.default_value
                for name, member in record.members.items()
                if member.has_default
            },
            "registered_references": [
                self.occurrence_summary(occurrence) for occurrence in references
            ],
            "reference_count": len(references),
        }

    def build_report(self, root: str = "<sources>") -> Dict[str, Any]:
        self.resolve_all()
        cycle_data = self.detect_cycles()
        package_gates = self.build_package_gates()
        fields = self.build_fields(package_gates, cycle_data)

        references_by_target: Dict[str, List[Occurrence]] = defaultdict(list)
        for occurrence in self.occurrences:
            if occurrence.target_uid:
                references_by_target[occurrence.target_uid].append(occurrence)

        annotations = [
            self.record_summary(record, references_by_target.get(record.uid, []))
            for record in self.record_list
        ]
        independent_annotations = [
            {
                "id": record.canonical_name,
                "uid": record.uid,
                "simple_name": record.simple_name,
                "file": record.path,
                "line": record.position[0] if record.position else None,
            }
            for record in self.record_list
            if record.uid not in cycle_data["cyclic_uids"]
        ]
        references = [self.occurrence_summary(occurrence) for occurrence in self.occurrences]
        cyclic_fields = sum(
            1 for field in fields if field["status"] == "cyclic_without_direct_approval"
        )
        resolved_references = sum(
            1 for occurrence in self.occurrences if occurrence.resolution == "resolved"
        )

        return {
            "tool": "javalang-approval-audit",
            "root": root,
            "policy": self.policy.describe(),
            "summary": {
                "source_files": self.source_count,
                "parsed_source_files": len(self.sources),
                "parse_errors": sum(
                    item["code"] == "PARSE_ERROR" for item in self.diagnostics
                ),
                "annotation_declarations": len(self.record_list),
                "annotation_references": len(self.occurrences),
                "resolved_references": resolved_references,
                "unresolved_references": sum(
                    occurrence.resolution in ("unresolved", "ambiguous")
                    for occurrence in self.occurrences
                ),
                "external_references": sum(
                    occurrence.resolution == "external"
                    for occurrence in self.occurrences
                ),
                "cycles": len(cycle_data["cycles"]),
                "cyclic_annotations": len(cycle_data["cyclic_uids"]),
                "independent_annotations": len(independent_annotations),
                "package_gates": len(package_gates),
                "fields": len(fields),
                "fields_with_approval": sum(
                    bool(field["approval_grants"]) for field in fields
                ),
                "fields_blocked_by_cycle": cyclic_fields,
                "diagnostics": len(self.diagnostics),
            },
            "package_gates": list(package_gates.values()),
            "cycles": cycle_data["cycles"],
            "cycle_paths": cycle_data["cycle_paths"],
            "independent_annotations": independent_annotations,
            "annotations": annotations,
            "references": references,
            "fields": fields,
            "diagnostics": self.diagnostics,
        }

def audit_sources(
    sources: Mapping[str, str] | Iterable[Tuple[str, str]],
    policy: Optional[ApprovalPolicy] = None,
    root: str = "<sources>",
) -> Dict[str, Any]:
    """Audit in-memory path-to-source mappings or (path, source) pairs."""
    auditor = ApprovalAuditor(policy)
    if isinstance(sources, Mapping):
        items = sources.items()
    else:
        items = sources
    for path, text in items:
        auditor.add_source(str(path), text)
    return auditor.build_report(root=root)


def read_java_text(path: Path, encoding: str = "utf-8") -> str:
    encodings = [encoding, "utf-8-sig", "utf-8", "latin-1"]
    last_error: Optional[UnicodeDecodeError] = None
    for candidate in dict.fromkeys(encodings):
        try:
            return path.read_text(encoding=candidate)
        except UnicodeDecodeError as exc:
            last_error = exc
    if last_error is not None:
        raise last_error
    return path.read_text(encoding="utf-8", errors="replace")


def check_project(
    root: str | Path,
    policy: Optional[ApprovalPolicy] = None,
    encoding: str = "utf-8",
) -> Dict[str, Any]:
    """Scan a directory tree of Java files without executing Java."""
    root_path = Path(root)
    if not root_path.exists():
        raise FileNotFoundError(f"Java project path does not exist: {root_path}")

    if root_path.is_file():
        if root_path.suffix != ".java":
            raise ValueError(f"Expected a .java file or directory: {root_path}")
        return audit_sources(
            {root_path.name: read_java_text(root_path, encoding)},
            policy=policy,
            root=str(root_path),
        )

    auditor = ApprovalAuditor(policy)
    java_files = sorted(
        path
        for path in root_path.rglob("*.java")
        if not any(part in EXCLUDED_PROJECT_DIRS for part in path.relative_to(root_path).parts)
    )
    for java_path in java_files:
        relative_path = str(java_path.relative_to(root_path))
        try:
            text = read_java_text(java_path, encoding)
        except OSError as exc:
            auditor.diagnostics.append(
                diagnostic("SOURCE_READ_ERROR", "error", str(exc), relative_path)
            )
            continue
        auditor.add_source(relative_path, text)
    return auditor.build_report(root=str(root_path))


def print_human_report(report: Mapping[str, Any]) -> None:
    summary = report["summary"]
    print(f"Approval annotation audit: {report['root']}")
    print(
        "Files={source_files} declarations={annotation_declarations} "
        "references={annotation_references} cycles={cycles} fields={fields}".format(
            **summary
        )
    )
    print(
        "Resolved={resolved_references} unresolved={unresolved_references} "
        "fields_with_approval={fields_with_approval} "
        "cycle_blocked={fields_blocked_by_cycle} diagnostics={diagnostics}".format(
            **summary
        )
    )

    for gate in report.get("package_gates", []):
        print(
            f"Package gate {gate['package']}: threshold={gate['threshold']} "
            f"via {gate.get('resolved_annotation') or gate.get('annotation')} "
            f"({gate['file']}:{gate.get('line')})"
        )

    print("Fields:")
    for field_report in report["fields"]:
        parties = ", ".join(field_report["allowed_parties"]) or "-"
        print(
            f"- {field_report['class_name']}#{field_report['field_name']} "
            f"[{field_report['status']}] parties={parties} "
            f"gate={field_report['gate_satisfied']} "
            f"({field_report['file']}:{field_report.get('line')})"
        )
        for grant in field_report["approval_grants"]:
            print(f"    source: {grant['provenance']}")
        for item in field_report.get("diagnostics", []):
            print(f"    ! {item.get('code')}: {item.get('message')}")

    if report.get("cycles"):
        print("Cycles:")
        for cycle in report["cycles"]:
            print("  - " + " <-> ".join(cycle["nodes"]))

    if report.get("diagnostics"):
        print("Diagnostics:")
        for item in report["diagnostics"]:
            location = ""
            if item.get("file"):
                location = f" ({item['file']}"
                if item.get("line") is not None:
                    location += f":{item['line']}"
                location += ")"
            print(
                f"  [{item['severity']}] {item['code']}: {item['message']}{location}"
            )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m javalang.approval_audit",
        description=(
            "Trace Java approval-annotation templates with javalang; "
            "Java sources are parsed only and never executed."
        ),
    )
    parser.add_argument(
        "root", nargs="?", default=".", help="Java source file or project directory"
    )
    parser.add_argument("--json", action="store_true", help="Print the full report as JSON")
    parser.add_argument("--output", help="Write the JSON report to this file")
    parser.add_argument("--encoding", default="utf-8", help="Source encoding (default: utf-8)")
    parser.add_argument(
        "--approval-name",
        action="append",
        default=[],
        help="Additional approval annotation simple or fully-qualified name (repeatable)",
    )
    parser.add_argument(
        "--threshold-name",
        action="append",
        default=[],
        help="Additional package threshold annotation name (repeatable)",
    )
    parser.add_argument(
        "--party-element",
        action="append",
        default=[],
        help="Additional approval party element name (repeatable)",
    )
    parser.add_argument(
        "--threshold-element",
        action="append",
        default=[],
        help="Additional threshold element name (repeatable)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return exit code 1 when the report contains error-severity diagnostics",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    policy = ApprovalPolicy.with_options(
        approval_names=args.approval_name,
        package_threshold_names=args.threshold_name,
        party_keys=args.party_element or None,
        threshold_keys=args.threshold_element or None,
    )
    try:
        report = check_project(args.root, policy=policy, encoding=args.encoding)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report_json = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report_json + chr(10), encoding="utf-8")
        if not args.json:
            print(f"Wrote approval audit report to {output_path}")
    elif args.json:
        print(report_json)
    else:
        print_human_report(report)

    if args.strict and any(
        item.get("severity") == "error" for item in report["diagnostics"]
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
