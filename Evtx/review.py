from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Sequence

from .Nodes import BXmlTypeNode, NullTypeNode, TemplateNode
from .Views import evtx_template_readable_view


ID_KEY_TOKENS = (
    "id",
    "identifier",
    "record_id",
    "recordid",
    "record_number",
    "recordnumber",
    "template_id",
    "templateid",
    "event_id",
    "eventid",
    "旧id",
    "新id",
    "记录id",
    "记录编号",
    "模板id",
    "事件id",
)

REVIEW_REQUIRED = "review_required"
ID_REMAPPED = "id_remapped"
IDENTICAL = "identical"


class _TemplateRoot:
    def __init__(self, template: TemplateNode):
        self._template = template

    def template(self) -> TemplateNode:
        return self._template


@dataclass(frozen=True)
class ReviewRecord:
    record_id: Any
    template_id: Any
    template: str
    substitutions: tuple[Any, ...]
    declarations: tuple[tuple[str, Any], ...] = ()

    @classmethod
    def from_evtx_record(cls, record, declarations: Optional[Mapping[str, Any]] = None) -> "ReviewRecord":
        root = record.root()
        instance = root.template_instance()
        return cls(
            record_id=record.record_num(),
            template_id=instance.template_id(),
            template=canonical_template(root),
            substitutions=tuple(canonical_substitution(value) for value in root.substitutions()),
            declarations=canonical_declarations(declarations or {}),
        )


@dataclass(frozen=True)
class FieldDifference:
    field: str
    kind: str
    old: Any
    new: Any
    details: tuple[Any, ...] = ()


@dataclass(frozen=True)
class ReviewResult:
    old_record_id: Any
    new_record_id: Any
    status: str
    differences: tuple[FieldDifference, ...] = field(default_factory=tuple)

    @property
    def requires_review(self) -> bool:
        return self.status == REVIEW_REQUIRED

    @property
    def transferable_record_id(self) -> Optional[Any]:
        if self.requires_review:
            return None
        return self.new_record_id


def canonical_template(root: Any) -> str:
    if isinstance(root, TemplateNode):
        return evtx_template_readable_view(_TemplateRoot(root))
    return evtx_template_readable_view(root)


def canonical_substitution(value: Any) -> Any:
    if isinstance(value, NullTypeNode):
        return (value.__class__.__name__, value.string())
    if isinstance(value, BXmlTypeNode):
        root = value.root()
        return (
            value.__class__.__name__,
            canonical_template(root.template()),
            tuple(canonical_substitution(child) for child in root.substitutions()),
        )
    return (value.__class__.__name__, value.string())


def canonical_declarations(declarations: Mapping[str, Any]) -> tuple[tuple[str, Any], ...]:
    return tuple(
        (str(key), _canonical_scalar(value)) for key, value in sorted(declarations.items(), key=_declaration_key)
    )


def review_pair(old: ReviewRecord, new: ReviewRecord) -> ReviewResult:
    differences: list[FieldDifference] = []

    if old.template != new.template:
        differences.append(FieldDifference("template", "semantic", old.template, new.template))
    elif old.template_id != new.template_id:
        differences.append(FieldDifference("template_id", "id_only", old.template_id, new.template_id))

    differences.extend(_compare_sequences("substitution", old.substitutions, new.substitutions))
    differences.extend(
        _compare_declaration_value(
            "declaration",
            _declarations_to_dict(old.declarations),
            _declarations_to_dict(new.declarations),
        )
    )

    if any(difference.kind == "semantic" for difference in differences):
        status = REVIEW_REQUIRED
    elif differences:
        status = ID_REMAPPED
    else:
        status = IDENTICAL

    return ReviewResult(old.record_id, new.record_id, status, tuple(differences))


def review_pairs(pairs: Iterable[tuple[ReviewRecord, ReviewRecord]]) -> tuple[ReviewResult, ...]:
    return tuple(review_pair(old, new) for old, new in pairs)


def route_approval_receipt(
    source: ReviewRecord,
    candidates: Sequence[ReviewRecord],
) -> Optional[Any]:
    matches = [
        candidate.record_id for candidate in candidates if not review_pair(source, candidate).requires_review
    ]
    if len(matches) != 1:
        return None
    return matches[0]


def _compare_sequences(field_name: str, old: Sequence[Any], new: Sequence[Any]) -> list[FieldDifference]:
    if old == new:
        return []
    if len(old) != len(new):
        return [FieldDifference(field_name, "semantic", old, new, ("length", len(old), len(new)))]
    return [
        FieldDifference(f"{field_name}[{index}]", "semantic", old_value, new_value)
        for index, (old_value, new_value) in enumerate(zip(old, new))
        if old_value != new_value
    ]


def _declarations_to_dict(declarations: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    return dict(declarations)


def _compare_declaration_value(
    field_name: str,
    old: Any,
    new: Any,
    identifier: bool = False,
) -> list[FieldDifference]:
    if old == new:
        return []

    if isinstance(old, Mapping) and isinstance(new, Mapping):
        differences: list[FieldDifference] = []
        for key in sorted(set(old).union(new), key=_declaration_key):
            child_name = f"{field_name}.{key}"
            if key not in old or key not in new:
                differences.append(FieldDifference(child_name, "semantic", old.get(key), new.get(key)))
            else:
                differences.extend(
                    _compare_declaration_value(
                        child_name,
                        old[key],
                        new[key],
                        identifier or _is_identifier_key(str(key)),
                    )
                )
        return differences

    if _is_sequence(old) and _is_sequence(new):
        if len(old) != len(new):
            return [FieldDifference(field_name, "semantic", old, new, ("length", len(old), len(new)))]
        differences = []
        for index, (old_value, new_value) in enumerate(zip(old, new)):
            differences.extend(
                _compare_declaration_value(f"{field_name}[{index}]", old_value, new_value, identifier)
            )
        return differences

    kind = "id_only" if identifier else "semantic"
    return [FieldDifference(field_name, kind, old, new)]


def _is_sequence(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _is_identifier_key(key: str) -> bool:
    normalized = "".join(
        character if character.isalnum() else "_" for character in key.strip().lower()
    ).strip("_")
    tokens = set(normalized.split("_"))
    return normalized in ID_KEY_TOKENS or bool(tokens.intersection({"id", "identifier", "guid", "uid", "uuid"}))


def _declaration_key(item: Any) -> str:
    key = item[0] if isinstance(item, tuple) else item
    return str(key)


def _canonical_scalar(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(key): _canonical_scalar(nested)
            for key, nested in sorted(value.items(), key=_declaration_key)
        }
    if isinstance(value, (list, tuple)):
        return tuple(_canonical_scalar(item) for item in value)
    return value
