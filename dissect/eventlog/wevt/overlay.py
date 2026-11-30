from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping


@dataclass(frozen=True, slots=True)
class EventRecord:
    """The original event facts without any localization metadata."""

    source: str
    event_id: int
    version: int
    fields: Mapping[str, Any]

    def __post_init__(self) -> None:
        if not self.source:
            raise ValueError("Event source must not be empty")
        object.__setattr__(self, "fields", MappingProxyType(dict(self.fields)))


@dataclass(frozen=True, slots=True)
class LocalizationTemplate:
    """A localized declaration for a bounded set of event versions."""

    name: str
    source: str
    event_id: int
    min_version: int
    max_version: int
    meanings: Mapping[str, str]
    declaration_id: str

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("Template name must not be empty")
        if not self.source:
            raise ValueError("Template source must not be empty")
        if not self.declaration_id:
            raise ValueError("Declaration ID must not be empty")
        if self.min_version > self.max_version:
            raise ValueError("Minimum version cannot be greater than maximum version")
        if not self.meanings:
            raise ValueError("Template must contain at least one meaning")
        object.__setattr__(self, "meanings", MappingProxyType(dict(self.meanings)))

    def applies_to(self, record: EventRecord) -> bool:
        """Return whether this declaration covers the supplied event record."""
        return (
            self.source == record.source
            and self.event_id == record.event_id
            and self.min_version <= record.version <= self.max_version
        )


@dataclass(frozen=True, slots=True)
class TemplateRegistration:
    """An append-only registration fact."""

    template: LocalizationTemplate


@dataclass(frozen=True, slots=True)
class TemplateWithdrawal:
    """An append-only withdrawal fact."""

    declaration_id: str


@dataclass(frozen=True, slots=True)
class FieldReview:
    """A field value with the explanation currently contributed by the layer."""

    name: str
    value: Any
    meaning: str | None
    declaration_id: str | None
    template_name: str | None
    source: str | None

    @property
    def explained(self) -> bool:
        """Return whether an active declaration explains this field."""
        return self.meaning is not None


@dataclass(frozen=True, slots=True)
class RecordReview:
    """An immutable review composed from original facts and active declarations."""

    record: EventRecord
    fields: Mapping[str, FieldReview]

    def __post_init__(self) -> None:
        object.__setattr__(self, "fields", MappingProxyType(dict(self.fields)))


@dataclass(slots=True)
class LocalizationOverlay:
    """Append-only localization metadata that never rewrites source records."""

    _entries: list[TemplateRegistration | TemplateWithdrawal] = field(default_factory=list)
    _withdrawn_declarations: set[str] = field(default_factory=set)

    @property
    def entries(self) -> tuple[TemplateRegistration | TemplateWithdrawal, ...]:
        """Return the immutable history of registration and withdrawal facts."""
        return tuple(self._entries)

    def register(self, template: LocalizationTemplate) -> LocalizationTemplate:
        """Register a localization declaration without changing existing records."""
        existing = self._registration_by_declaration_id().get(template.declaration_id)
        if existing is not None:
            if existing == template:
                return template
            raise ValueError(f"Declaration ID {template.declaration_id!r} is already registered")
        if template.declaration_id in self._withdrawn_declarations:
            raise ValueError(f"Declaration ID {template.declaration_id!r} has been withdrawn")

        self._entries.append(TemplateRegistration(template))
        return template

    def withdraw(self, declaration_id: str) -> None:
        """Withdraw exactly one declaration and retain the withdrawal fact."""
        if not declaration_id:
            raise ValueError("Declaration ID must not be empty")
        if declaration_id not in self._registration_by_declaration_id():
            raise KeyError(declaration_id)
        if declaration_id in self._withdrawn_declarations:
            raise ValueError(f"Declaration ID {declaration_id!r} has already been withdrawn")

        self._withdrawn_declarations.add(declaration_id)
        self._entries.append(TemplateWithdrawal(declaration_id))

    def review(self, record: EventRecord) -> RecordReview:
        """Create a review containing original values and currently active meanings."""
        reviews = {
            field_name: FieldReview(
                name=field_name,
                value=value,
                meaning=None,
                declaration_id=None,
                template_name=None,
                source=None,
            )
            for field_name, value in record.fields.items()
        }

        for template in self.active_templates():
            if not template.applies_to(record):
                continue
            for field_name, meaning in template.meanings.items():
                if field_name in record.fields:
                    reviews[field_name] = FieldReview(
                        name=field_name,
                        value=record.fields[field_name],
                        meaning=meaning,
                        declaration_id=template.declaration_id,
                        template_name=template.name,
                        source=template.source,
                    )

        return RecordReview(record=record, fields=reviews)

    def active_templates(self) -> tuple[LocalizationTemplate, ...]:
        """Return registered declarations that have not been withdrawn."""
        return tuple(
            entry.template
            for entry in self._entries
            if isinstance(entry, TemplateRegistration)
            and entry.template.declaration_id not in self._withdrawn_declarations
        )

    def _registration_by_declaration_id(self) -> Mapping[str, LocalizationTemplate]:
        return {
            entry.template.declaration_id: entry.template
            for entry in self._entries
            if isinstance(entry, TemplateRegistration)
        }
