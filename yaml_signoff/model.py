"""Data models for the sign-off round-trip audit."""

from __future__ import annotations

import dataclasses
import enum
from typing import Any


class Severity(str, enum.Enum):
    BLOCKER = "blocker"
    WARNING = "warning"
    INFO = "info"


class FindingKind(str, enum.Enum):
    TYPE_CHANGE = "type-change"
    VALUE_MISMATCH = "value-mismatch"
    KEY_TYPE_CHANGE = "key-type-change"
    MISSING_KEY = "missing-key"
    EXTRA_KEY = "extra-key"
    LENGTH_CHANGE = "length-change"
    COMPOSITE_KEY = "composite-key"
    DUMP_ERROR = "dump-error"
    LOAD_ERROR = "load-error"


class AuditStatus(str, enum.Enum):
    APPROVED = "approved"
    REJECTED = "rejected"
    ERROR = "error"


@dataclasses.dataclass
class Finding:
    """One preserved difference between the pre-dump object and read-back."""

    kind: str
    severity: str
    stage: str
    path: str
    path_steps: list[dict[str, Any]]
    message: str
    code: str = ""
    location: str = "value"
    expected_type: str | None = None
    actual_type: str | None = None
    expected_repr: str | None = None
    actual_repr: str | None = None
    expected_tag: str | None = None
    actual_tag: str | None = None
    expected_style: str | None = None
    actual_style: str | None = None
    rule_id: str | None = None
    rule_title: str | None = None
    rule_guidance: str | None = None
    anchors: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    trace: dict[str, Any] | None = None
    error: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class AuditResult:
    """Outcome of one selectable dump/load comparison."""

    name: str
    mode: str
    loader_profile: str
    dump_options: dict[str, Any]
    status: str
    dumper_profile: str | None = None
    input_text: str | None = None
    emitted_yaml: str | None = None
    readback_repr: str | None = None
    findings: list[Finding] = dataclasses.field(default_factory=list)
    emitter_trace: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    node_inventory: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    scalar_table: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    error: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        data["findings"] = [f.to_dict() if isinstance(f, Finding) else f
                            for f in self.findings]
        return data

    @property
    def blockers(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.BLOCKER.value]

    def ticket_lines(self) -> list[str]:
        lines: list[str] = []
        for finding in self.findings:
            if finding.kind in {FindingKind.DUMP_ERROR.value,
                                FindingKind.LOAD_ERROR.value}:
                reason = (finding.error or {}).get("type", "error")
                lines.append(f"{finding.path}  <unroundtrippable: {reason}>"
                             f"  [{finding.rule_id or 'DR-05'}]")
            else:
                pair = f"{finding.expected_type or '?'}→{finding.actual_type or '?'}"
                lines.append(f"{finding.path}  {pair}"
                             f"  [{finding.rule_id or 'no-rule'}]")
        return lines


@dataclasses.dataclass
class SignoffReport:
    """Full ticket-facing sign-off bundle produced by the ticket scenario."""

    ticket_id: str
    title: str
    selected_loader: str
    selected_dumper: str
    runs: list[AuditResult]
    scalar_table: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    ticket_lines: list[str] = dataclasses.field(default_factory=list)
    commands: list[str] = dataclasses.field(default_factory=list)
    notes: list[str] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "title": self.title,
            "selected_loader": self.selected_loader,
            "selected_dumper": self.selected_dumper,
            "ticket_lines": self.ticket_lines,
            "commands": self.commands,
            "notes": self.notes,
            "scalar_table": self.scalar_table,
            "runs": [r.to_dict() for r in self.runs],
        }
