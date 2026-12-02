"""Offline vehicle-fleet update planning over a verified TUF cache.

The package implements the two-shift scenario described by the fleet
operations workflow:

* devices are addressed by vehicle model and management batch;
* the planner uses only TUF metadata that was previously verified and cached;
* planning (before handover) and reconfirmation (next day) both check device
  applicability, the target's approval attribute and the plan validity window;
* a missing required delegated role identifies the affected devices while the
  still-approvable devices keep receiving a plan;
* replaying a plan never moves its fixed validity deadline.

The scenario data and temporary cache are built by
:mod:`fleet_offline.scenario`, the planning logic lives in
:mod:`fleet_offline.planner` and the two human-readable reports are rendered
by :mod:`fleet_offline.reporting`.
"""

from fleet_offline.model import (
    ApprovalInfo,
    Device,
    DeviceDecision,
    FleetScope,
    PhaseReport,
    PlanEntry,
    ReplayOutcome,
    RoleInfo,
    TargetQueryOutcome,
    TargetRecord,
    UpdatePlan,
    as_jsonable,
)

__all__ = [
    "ApprovalInfo",
    "Device",
    "DeviceDecision",
    "FleetScope",
    "PhaseReport",
    "PlanEntry",
    "ReplayOutcome",
    "RoleInfo",
    "TargetQueryOutcome",
    "TargetRecord",
    "UpdatePlan",
    "as_jsonable",
]

__version__ = "1.0.0"
