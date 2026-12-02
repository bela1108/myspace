"""Domain objects for the offline fleet planning scenario.

The model is intentionally independent from the TUF metadata classes: TUF
``TargetFile`` objects are attached to :class:`TargetRecord` so that the
planning decisions stay explicit and easy to serialize into reports.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from tuf.api.metadata import TargetFile

ApprovalStatus = Literal["approved", "pending", "rejected"]

DecisionStatus = Literal[
    "approvable",
    "blocked_missing_role",
    "blocked_approval",
    "blocked_scope",
    "no_target",
]

PhaseKey = Literal["before_handover", "after_reconfirmation"]


def as_jsonable(value: Any) -> Any:
    """Convert domain dataclasses and datetimes into JSON-ready values."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: as_jsonable(getattr(value, field.name))
            for field in dataclasses.fields(value)
        }
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return as_jsonable(to_dict())
    if isinstance(value, dict):
        return {str(key): as_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [as_jsonable(item) for item in value]
    return value


@dataclasses.dataclass(frozen=True)
class Device:
    """A vehicle device identified by model and management batch."""

    device_id: str
    model: str
    batch: str
    site: str = ""


@dataclasses.dataclass(frozen=True)
class FleetScope:
    """Applicability scope declared in a target's ``custom.fleet_scope``."""

    models: tuple[str, ...] = ()
    batches: tuple[str, ...] = ()

    def matches_device(self, device: Device) -> bool:
        """Return whether the device model and batch are both in scope."""
        return device.model in self.models and device.batch in self.batches

    def model_covered(self, model: str) -> bool:
        return model in self.models


@dataclasses.dataclass(frozen=True)
class ApprovalInfo:
    """Business approval attribute carried by a target's ``custom.approval``."""

    status: str
    approval_id: str | None = None
    approved_by: str | None = None
    approved_at: str | None = None
    required_role: str | None = None

    @classmethod
    def from_custom(cls, custom: Any) -> ApprovalInfo | None:
        """Build approval info from TUF ``TargetFile.custom`` data."""
        if not isinstance(custom, dict) or "approval" not in custom:
            return None
        raw = custom["approval"]
        if not isinstance(raw, dict):
            return None
        return cls(
            status=str(raw.get("status", "unknown")),
            approval_id=raw.get("approval_id"),
            approved_by=raw.get("approved_by"),
            approved_at=raw.get("approved_at"),
            required_role=raw.get("required_role"),
        )


@dataclasses.dataclass
class TargetRecord:
    """A target discovered in a verified delegated TUF role."""

    path: str
    role: str
    role_version: int
    target: TargetFile
    scope: FleetScope
    approval: ApprovalInfo | None

    @property
    def sha256(self) -> str:
        return self.target.hashes.get("sha256", "")

    @property
    def approval_status(self) -> str:
        return self.approval.status if self.approval is not None else "missing"


@dataclasses.dataclass
class RoleInfo:
    """A delegated role as declared by verified ``targets`` metadata."""

    name: str
    delegator: str
    paths: list[str]
    keyids: list[str]
    threshold: int
    cached: bool
    verified: bool
    version: int | None = None
    sha256: str | None = None
    note: str = ""


@dataclasses.dataclass
class TargetQueryOutcome:
    """Result of one real ``Updater.get_targetinfo`` offline query."""

    path: str
    role: str | None = None
    returned: bool = False
    approval_status: str | None = None
    sha256: str | None = None
    error_type: str | None = None
    error_message: str | None = None


@dataclasses.dataclass
class DeviceDecision:
    """The three-gate evaluation result for one device."""

    device: Device
    status: DecisionStatus
    matched: TargetRecord | None = None
    candidates: list[str] = dataclasses.field(default_factory=list)
    checks: dict[str, bool] = dataclasses.field(default_factory=dict)
    reasons: list[str] = dataclasses.field(default_factory=list)
    affected_role: str | None = None

    @property
    def device_id(self) -> str:
        return self.device.device_id


@dataclasses.dataclass(frozen=True)
class PlanEntry:
    """One approved device-to-target commitment inside a plan."""

    device_id: str
    target_path: str
    role: str
    approval_id: str
    target_sha256: str
    decided_at: datetime


@dataclasses.dataclass
class ReplayOutcome:
    """Result of replaying a stored plan at a logical time.

    The stored ``valid_until`` is never mutated: replay only evaluates the
    original deadline against the replay clock.
    """

    plan_id: str
    replayed_at: datetime
    created_at: datetime
    valid_until: datetime
    accepted: bool
    expired: bool
    entry_count: int
    reason: str


@dataclasses.dataclass
class UpdatePlan:
    """The single offline plan produced by operations before handover."""

    plan_id: str
    created_at: datetime
    valid_until: datetime
    entries: list[PlanEntry]

    def is_valid_at(self, moment: datetime) -> bool:
        """Return whether ``moment`` is within the fixed validity window."""
        return self.created_at <= moment <= self.valid_until

    def replay(self, moment: datetime) -> ReplayOutcome:
        """Re-evaluate this plan at ``moment`` without extending its deadline."""
        expired = moment > self.valid_until
        if moment < self.created_at:
            reason = "重放时刻早于计划创建时间"
            accepted = False
        elif expired:
            reason = (
                f"计划已于 {self.valid_until.isoformat()} 到期；"
                "重放只读取原有效期，不延长截止时间"
            )
            accepted = False
        else:
            reason = (
                f"重放时刻 {moment.isoformat()} 仍在固定有效期内"
                f"（截止 {self.valid_until.isoformat()}）"
            )
            accepted = True
        return ReplayOutcome(
            plan_id=self.plan_id,
            replayed_at=moment,
            created_at=self.created_at,
            valid_until=self.valid_until,
            accepted=accepted,
            expired=expired,
            entry_count=len(self.entries),
            reason=reason,
        )


@dataclasses.dataclass
class ReconfirmationSummary:
    """Next-day reconfirmation of the stored plan against a fresh cache view."""

    confirmed_at: datetime
    confirmed_device_ids: list[str]
    unchanged_device_ids: list[str]
    entry_mismatches: list[str]
    plan_window_accepted: bool


@dataclasses.dataclass
class PhaseReport:
    """One shift report (before handover or after reconfirmation)."""

    phase_key: PhaseKey
    title: str
    generated_at: datetime
    logical_now: datetime
    cache_dir: str
    workdir: str
    clock_notes: dict[str, str]
    cache_files: list[dict[str, Any]]
    roles: list[RoleInfo]
    queries: list[TargetQueryOutcome]
    decisions: list[DeviceDecision]
    plan: UpdatePlan | None
    replays: list[ReplayOutcome]
    reconfirmation: ReconfirmationSummary | None
    summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return as_jsonable(self)
