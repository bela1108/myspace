"""Offline planning and next-day reconfirmation against the TUF cache.

The planner uses two complementary views of the verified cache:

1. :class:`tuf.ngclient._internal.trusted_metadata_set.TrustedMetadataSet`
   loads ``root -> timestamp -> snapshot -> targets`` and every cached
   delegated role, verifying signatures, snapshot hashes/versions and
   expiry at an injectable *logical* reference time.
2. A real :class:`tuf.ngclient.updater.Updater` driven by a cache-only
   :class:`~tuf.ngclient.fetcher.FetcherInterface` performs the standard
   ``get_targetinfo`` delegation walk. A missing delegated role surfaces as
   a TUF repository error exactly as it would for an offline field client.

Device decisions apply the three required gates: applicability scope from
the target's verified ``custom.fleet_scope``, the target's own approval
attribute (bound to its delegating TUF role), and the plan validity window.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlparse

from fleet_offline.model import (
    ApprovalInfo,
    Device,
    DeviceDecision,
    FleetScope,
    PlanEntry,
    ReconfirmationSummary,
    ReplayOutcome,
    RoleInfo,
    TargetQueryOutcome,
    TargetRecord,
    UpdatePlan,
)
from fleet_offline.scenario import ScenarioBundle, scope_from_path
from tuf.api import exceptions as tuf_exceptions
from tuf.api.metadata import Targets
from tuf.ngclient._internal.trusted_metadata_set import TrustedMetadataSet
from tuf.ngclient.config import EnvelopeType
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.updater import Updater


class OfflineCacheError(RuntimeError):
    """Raised when a required top-level cache file cannot be read."""


class CacheMirrorFetcher(FetcherInterface):
    """Serve metadata bytes exclusively from the temporary verified cache.

    Any cache miss is reported as an HTTP 404-style
    :class:`DownloadHTTPError`, matching the offline behavior of an updater
    that has no network access.
    """

    def __init__(self, cache_dir: Path) -> None:
        self._cache_dir = cache_dir

    def _fetch(self, url: str) -> Iterator[bytes]:
        name = unquote(urlparse(url).path.rstrip("/").rsplit("/", 1)[-1])
        candidate = self._cache_dir / name
        if not candidate.is_file() and name.endswith(".root.json"):
            candidate = self._cache_dir / "root_history" / name
        if not candidate.is_file():
            raise tuf_exceptions.DownloadHTTPError(
                f"offline cache miss for metadata {name!r}", 404
            )
        yield candidate.read_bytes()


@dataclass
class ReconfirmationResult:
    """Outcome of re-running the three gates for a stored plan."""

    at: datetime
    decisions: list[DeviceDecision]
    replay: ReplayOutcome
    summary: ReconfirmationSummary
    planner: OfflinePlanner


class OfflinePlanner:
    """Verify the cached TUF metadata at a logical time and plan devices."""

    def __init__(
        self,
        bundle: ScenarioBundle,
        now: datetime,
        *,
        run_updater_queries: bool = True,
    ) -> None:
        self.bundle = bundle
        self.now = now
        self.cache_dir = bundle.cache_dir
        self.tms = TrustedMetadataSet(bundle.root_bytes, EnvelopeType.METADATA)
        # Logical clock: all TUF expiry checks use this injected time.
        self.tms.reference_time = now
        self.role_infos: dict[str, RoleInfo] = {}
        self.records: list[TargetRecord] = []
        self.query_outcomes: list[TargetQueryOutcome] = []
        self.updater: Updater | None = None
        self._load_verified_chain()
        self._index_delegations()
        if run_updater_queries:
            self._run_updater_queries()

    # --- cache loading ----------------------------------------------------

    def _read_cache(self, filename: str) -> bytes | None:
        path = self.cache_dir / filename
        return path.read_bytes() if path.is_file() else None

    def _require_cache(self, filename: str) -> bytes:
        data = self._read_cache(filename)
        if data is None:
            raise OfflineCacheError(
                f"required cached metadata is missing: {filename}"
            )
        return data

    def _load_verified_chain(self) -> None:
        """Load top-level metadata in TUF order with logical-time checks."""
        self.tms.update_timestamp(self._require_cache("timestamp.json"))
        self.tms.update_snapshot(self._require_cache("snapshot.json"))
        self.tms.update_targets(self._require_cache("targets.json"))

    def _index_delegations(self) -> None:
        """Verify cached delegated roles and index their target records."""
        delegations = self.tms.targets.delegations
        if delegations is None or delegations.roles is None:
            return

        for role_name, delegated_role in delegations.roles.items():
            cache_filename = f"{role_name}.json"
            blob = self._read_cache(cache_filename)
            info = RoleInfo(
                name=role_name,
                delegator=Targets.type,
                paths=list(delegated_role.paths or []),
                keyids=list(delegated_role.keyids),
                threshold=delegated_role.threshold,
                cached=blob is not None,
                verified=False,
            )
            if blob is None:
                info.note = "必要委派角色元数据缺失：临时缓存中没有该角色文件"
                self.role_infos[role_name] = info
                continue

            delegate = self.tms.update_delegated_targets(
                blob, role_name, Targets.type
            )
            info.verified = True
            info.version = (
                delegate.version if delegate.version is not None else 1
            )
            info.sha256 = hashlib.sha256(blob).hexdigest()
            info.note = "已通过快照哈希/版本、委派密钥签名与逻辑时间有效期校验"
            self.role_infos[role_name] = info

            for target_path, target_file in delegate.targets.items():
                custom = target_file.custom
                custom_dict = custom if isinstance(custom, dict) else {}
                scope_raw = custom_dict.get("fleet_scope", {})
                scope = FleetScope(
                    tuple(scope_raw.get("models", ())),
                    tuple(scope_raw.get("batches", ())),
                )
                approval = ApprovalInfo.from_custom(custom_dict)
                self.records.append(
                    TargetRecord(
                        path=target_path,
                        role=role_name,
                        role_version=info.version,
                        target=target_file,
                        scope=scope,
                        approval=approval,
                    )
                )

    def _run_updater_queries(self) -> None:
        """Cross-check every candidate path with the real ngclient Updater."""
        fetcher = CacheMirrorFetcher(self.cache_dir)
        updater = Updater(
            str(self.cache_dir),
            "https://fleet-offline.invalid/metadata/",
            str(self.cache_dir),
            "https://fleet-offline.invalid/targets/",
            fetcher,
            bootstrap=self.bundle.root_bytes,
        )
        updater._trusted_set.reference_time = self.now  # noqa: SLF001
        self.updater = updater

        paths = [record.path for record in self.records]
        for info in self.role_infos.values():
            if not info.cached:
                paths.extend(path for path in info.paths if "*" not in path)

        for target_path in dict.fromkeys(paths):
            outcome = TargetQueryOutcome(
                path=target_path,
                role=self._role_for_path(target_path),
            )
            try:
                target_info = updater.get_targetinfo(target_path)
            except (
                tuf_exceptions.RepositoryError,
                tuf_exceptions.DownloadError,
            ) as error:
                outcome.error_type = type(error).__name__
                outcome.error_message = str(error)
            else:
                if target_info is None:
                    outcome.error_message = "Updater 委派遍历未找到目标"
                else:
                    outcome.returned = True
                    outcome.sha256 = target_info.hashes.get("sha256")
                    custom = target_info.custom
                    if isinstance(custom, dict):
                        approval = custom.get("approval")
                        if isinstance(approval, dict):
                            outcome.approval_status = approval.get("status")
            self.query_outcomes.append(outcome)

    def _role_for_path(self, target_path: str) -> str | None:
        for record in self.records:
            if record.path == target_path:
                return record.role
        for info in self.role_infos.values():
            if target_path in info.paths:
                return info.name
        return None

    # --- decision logic ---------------------------------------------------

    def evaluate(self, devices: Sequence[Device]) -> list[DeviceDecision]:
        """Evaluate all devices against verified targets and delegations."""
        return [self._evaluate_device(device) for device in devices]

    def _evaluate_device(self, device: Device) -> DeviceDecision:
        checks: dict[str, bool] = {
            "cache_chain_verified": True,
            "device_scope": False,
            "target_approval": False,
            "approval_role_bound": False,
            "required_role_available": False,
        }
        reasons: list[str] = []

        scope_matches = [
            record
            for record in self.records
            if record.scope.matches_device(device)
        ]
        if scope_matches:
            checks["device_scope"] = True

        approved: list[TargetRecord] = []
        for record in scope_matches:
            approval = record.approval
            if approval is None:
                reasons.append(f"{record.path}: 目标缺少批准属性")
                continue
            role_bound = approval.required_role == record.role
            if role_bound:
                checks["approval_role_bound"] = True
            if (
                approval.status == "approved"
                and approval.approval_id
                and role_bound
            ):
                approved.append(record)
            else:
                reasons.append(
                    f"{record.path}: 批准状态={approval.status}"
                    f"，批准角色={approval.required_role}"
                    f"，签名角色={record.role}"
                    f"，角色绑定={'一致' if role_bound else '不一致'}"
                )

        if approved:
            chosen = sorted(
                approved,
                key=lambda record: (
                    record.approval.approved_at or "",
                    record.path,
                ),
            )[0]
            checks["target_approval"] = True
            checks["required_role_available"] = self.role_infos[
                chosen.role
            ].verified
            return DeviceDecision(
                device=device,
                status="approvable",
                matched=chosen,
                candidates=[record.path for record in scope_matches],
                checks=checks,
                reasons=[
                    "设备型号与管理批次均命中目标 custom.fleet_scope",
                    f"目标批准属性 approved（单号 {chosen.approval.approval_id}）",
                    f"批准属性绑定的 TUF 角色 {chosen.role} 已验签缓存",
                ],
            )

        if scope_matches:
            return DeviceDecision(
                device=device,
                status="blocked_approval",
                candidates=[record.path for record in scope_matches],
                checks=checks,
                reasons=reasons or ["适用目标均未通过批准属性核对"],
            )

        # No verified target matches the scope: check missing delegations.
        for info in self.role_infos.values():
            if info.verified:
                continue
            for declared_path in info.paths:
                hint_scope = scope_from_path(declared_path)
                if hint_scope.matches_device(device) or (
                    device.model in hint_scope.models and not hint_scope.batches
                ):
                    checks["required_role_available"] = False
                    return DeviceDecision(
                        device=device,
                        status="blocked_missing_role",
                        candidates=list(info.paths),
                        checks=checks,
                        reasons=[
                            f"必要角色 {info.name} 的元数据不在已验缓存中",
                            f"该角色委派路径 {declared_path} 覆盖此设备段",
                            "无法通过 updater 目标查询验证目标批准属性，"
                            "因此该设备不进入可批准清单",
                        ],
                        affected_role=info.name,
                    )

        if any(
            record.scope.model_covered(device.model) for record in self.records
        ):
            return DeviceDecision(
                device=device,
                status="blocked_scope",
                checks=checks,
                reasons=[
                    f"型号 {device.model} 存在已验目标，"
                    f"但批次 {device.batch} 不在任何目标适用范围内",
                ],
            )

        return DeviceDecision(
            device=device,
            status="no_target",
            checks=checks,
            reasons=[
                f"已验缓存的委派图中没有适用于 {device.model}/{device.batch}"
                " 的目标或缺失角色路径"
            ],
        )

    # --- plan construction and replay ------------------------------------

    def build_plan(
        self,
        plan_id: str,
        created_at: datetime,
        valid_until: datetime,
        decisions: Sequence[DeviceDecision],
    ) -> UpdatePlan:
        """Create the single plan containing only approvable devices."""
        entries: list[PlanEntry] = []
        for decision in decisions:
            if decision.status != "approvable" or decision.matched is None:
                continue
            record = decision.matched
            approval = record.approval
            entries.append(
                PlanEntry(
                    device_id=decision.device_id,
                    target_path=record.path,
                    role=record.role,
                    approval_id=approval.approval_id if approval else "",
                    target_sha256=record.sha256,
                    decided_at=created_at,
                )
            )
        return UpdatePlan(
            plan_id=plan_id,
            created_at=created_at,
            valid_until=valid_until,
            entries=entries,
        )


def replay_plan(plan: UpdatePlan, moment: datetime) -> ReplayOutcome:
    """Replay a stored plan at ``moment`` without extending its deadline."""
    return plan.replay(moment)


def reconfirm_plan(
    bundle: ScenarioBundle,
    plan: UpdatePlan,
    now: datetime,
    devices: Sequence[Device],
) -> ReconfirmationResult:
    """Next-day reconfirmation: fresh verified cache view + same plan.

    The planner is rebuilt at the confirmation logical time so that all
    three gates are re-evaluated from the cached TUF metadata rather than
    trusting the previous report.
    """
    planner = OfflinePlanner(bundle, now)
    decisions = planner.evaluate(devices)
    replay = replay_plan(plan, now)

    decision_by_device = {
        decision.device_id: decision for decision in decisions
    }
    confirmed: list[str] = []
    unchanged: list[str] = []
    mismatches: list[str] = []

    for entry in plan.entries:
        decision = decision_by_device.get(entry.device_id)
        if decision is None:
            mismatches.append(f"{entry.device_id}: 再确认时缺少设备评估")
            continue
        if decision.status != "approvable" or decision.matched is None:
            mismatches.append(
                f"{entry.device_id}: 再确认状态变为 {decision.status}"
            )
            continue
        if decision.matched.path != entry.target_path:
            mismatches.append(
                f"{entry.device_id}: 目标由 {entry.target_path} "
                f"变为 {decision.matched.path}"
            )
            continue
        confirmed.append(entry.device_id)

    planned_ids = {entry.device_id for entry in plan.entries}
    for decision in decisions:
        if decision.device_id not in planned_ids:
            unchanged.append(f"{decision.device_id}={decision.status}")

    summary = ReconfirmationSummary(
        confirmed_at=now,
        confirmed_device_ids=confirmed,
        unchanged_device_ids=unchanged,
        entry_mismatches=mismatches,
        plan_window_accepted=replay.accepted,
    )
    return ReconfirmationResult(
        at=now,
        decisions=decisions,
        replay=replay,
        summary=summary,
        planner=planner,
    )
