from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, IO


@dataclass(frozen=True)
class RegistryEntry:
    archive_path: str
    member_name: str
    member_occurrence: int
    role: str
    allowed_references: frozenset[str]
    source_identity: str | None

    def permits(self, reference_name: str) -> bool:
        return reference_name in self.allowed_references


@dataclass(frozen=True)
class Registry:
    entries: frozenset[RegistryEntry]

    def get(
        self,
        archive_path: str,
        member_name: str,
        member_occurrence: int,
    ) -> RegistryEntry | None:
        archive_name = Path(archive_path).name
        for entry in self.entries:
            if (Path(entry.archive_path).name == archive_name and
                    entry.member_name == member_name and
                    entry.member_occurrence == member_occurrence):
                return entry
        return None


def _require_string(record: dict[str, Any], field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value:
        raise ValueError(f"registry field {field!r} must be a non-empty string")
    return value


def _parse_entry(record: dict[str, Any]) -> RegistryEntry:
    occurrence = record.get("member_occurrence", 0)
    if isinstance(occurrence, bool) or not isinstance(
            occurrence, int) or occurrence < 0:
        raise ValueError(
            "registry field 'member_occurrence' must be a non-negative integer")

    allowed = record.get("allowed_references", ())
    if not isinstance(allowed, list) or not all(
            isinstance(item, str) and item for item in allowed):
        raise ValueError("registry field 'allowed_references' must be strings")

    identity = record.get("source_identity")
    if identity is not None and (not isinstance(identity, str) or not identity):
        raise ValueError("registry field 'source_identity' must be a string")

    role = _require_string(record, "role")
    if role not in ("original", "replacement"):
        raise ValueError("registry field 'role' must be original or replacement")
    if role == "replacement":
        if not allowed:
            raise ValueError(
                "replacement registry entry must list allowed_references")
        if identity is None:
            raise ValueError(
                "replacement registry entry must list source_identity")

    return RegistryEntry(
        archive_path=_require_string(record, "archive_path"),
        member_name=_require_string(record, "member_name"),
        member_occurrence=occurrence,
        role=role,
        allowed_references=frozenset(allowed),
        source_identity=identity,
    )


def registry_from_mapping(payload: Any) -> Registry:
    if not isinstance(payload, dict):
        raise ValueError("registry root must be an object")
    records = payload.get("debug_artifacts")
    if not isinstance(records, list) or not records:
        raise ValueError("registry must contain debug_artifacts")

    entries = [_parse_entry(record) for record in records]
    keys = [
        (entry.archive_path, entry.member_name, entry.member_occurrence)
        for entry in entries
    ]
    if len(keys) != len(set(keys)):
        raise ValueError("registry contains duplicate debug artifact entries")
    return Registry(entries=frozenset(entries))


def load_registry(source: str | Path | IO[bytes] | IO[str]) -> Registry:
    if isinstance(source, (str, Path)):
        with Path(source).open("r", encoding="utf-8") as stream:
            payload = json.load(stream)
    else:
        payload = json.load(source)
    return registry_from_mapping(payload)
