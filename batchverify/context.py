"""Explicit verification context for signed trade-batch approvals.

A single context bundles everything a verifier is allowed to trust:
trusted keys (each with its own validity window), role grants with
duty windows, the current plan, per-item business deadlines, and a
clock. Every approval is checked independently on four axes:

* trusted_signature -- the signature verifies under a key that is
  trusted at the claimed signing time, and that time is not in the
  future according to the context clock.
* role_scope -- the authenticated signer holds the supervisor role and
  the planned publish time falls inside one of their duty windows.
* plan_version -- the approval targets the current plan version and
  the exact planned publish time of the named item.
* business_deadline -- the planned publish time does not pass the
  per-item business deadline.

All four checks are evaluated and reported even when some fail, so a
receipt can show every reason an approval was rejected.
"""

import datetime as dt
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from signedjson.sign import SignatureVerifyException, verify_signed_json

from batchverify.model import (
    ROLE_SUPERVISOR,
    BatchPlan,
    RoleGrant,
    TrustedKeyWindow,
    format_instant,
    parse_instant,
)

CHECK_TRUSTED_SIGNATURE = "trusted_signature"
CHECK_ROLE_SCOPE = "role_scope"
CHECK_PLAN_VERSION = "plan_version"
CHECK_BUSINESS_DEADLINE = "business_deadline"

ALL_CHECKS = (
    CHECK_TRUSTED_SIGNATURE,
    CHECK_ROLE_SCOPE,
    CHECK_PLAN_VERSION,
    CHECK_BUSINESS_DEADLINE,
)


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class VerificationReport:
    """Outcome of verifying one signed approval document."""

    batch_id: Optional[str]
    item_id: Optional[str]
    decision: Optional[str]
    checks: List[CheckResult]
    verified_at: dt.datetime
    authenticated_entity: Optional[str] = None
    authenticated_key_id: Optional[str] = None

    @property
    def ok(self):
        # type: () -> bool
        return all(check.passed for check in self.checks)

    def check(self, name):
        # type: (str) -> CheckResult
        for check in self.checks:
            if check.name == name:
                return check
        raise KeyError(name)


class VerificationContext:
    """Trust anchor and rule set used to verify batch approvals."""

    def __init__(
        self,
        plan,  # type: BatchPlan
        trusted_keys,  # type: Tuple[TrustedKeyWindow, ...]
        role_grants,  # type: Tuple[RoleGrant, ...]
        clock,  # type: Callable[[], dt.datetime]
        local_tz,  # type: dt.tzinfo
    ):
        self.plan = plan
        self.trusted_keys = trusted_keys
        self.role_grants = role_grants
        self.clock = clock
        self.local_tz = local_tz

    def verify_approval(self, approval):
        # type: (dict) -> VerificationReport
        """Run every check against a signed approval document."""
        now = self.clock()
        batch_id = approval.get("batch_id")
        item_id = approval.get("item_id")
        decision = approval.get("decision")

        signed_at = self._parse_field(approval, "signed_at")
        planned_at = self._parse_field(approval, "planned_publish_at")

        entity, key_id, sig_check = self._check_trusted_signature(
            approval, signed_at, now
        )
        checks = [
            sig_check,
            self._check_role_scope(entity, planned_at),
            self._check_plan_version(approval, item_id, planned_at),
            self._check_business_deadline(item_id, planned_at),
        ]
        return VerificationReport(
            batch_id=batch_id,
            item_id=item_id,
            decision=decision,
            checks=checks,
            verified_at=now,
            authenticated_entity=entity,
            authenticated_key_id=key_id,
        )

    def _parse_field(self, approval, field_name):
        # type: (dict, str) -> Optional[dt.datetime]
        try:
            return parse_instant(approval.get(field_name), self.local_tz)
        except ValueError:
            return None

    def _check_trusted_signature(self, approval, signed_at, now):
        # type: (dict, Optional[dt.datetime], dt.datetime) -> Tuple[Optional[str], Optional[str], CheckResult]
        if signed_at is None:
            return None, None, CheckResult(
                CHECK_TRUSTED_SIGNATURE, False, "missing or invalid signed_at"
            )
        if signed_at > now:
            return None, None, CheckResult(
                CHECK_TRUSTED_SIGNATURE,
                False,
                "signed_at %s is in the future" % (format_instant(signed_at),),
            )
        for window in self.trusted_keys:
            if not window.covers(signed_at):
                continue
            try:
                verify_signed_json(approval, window.entity, window.verify_key)
            except SignatureVerifyException:
                continue
            return (
                window.entity,
                window.key_id,
                CheckResult(
                    CHECK_TRUSTED_SIGNATURE,
                    True,
                    "verified with %s" % (window.key_id,),
                ),
            )
        return None, None, CheckResult(
            CHECK_TRUSTED_SIGNATURE,
            False,
            "no trusted key validated the signature at %s"
            % (format_instant(signed_at),),
        )

    def _check_role_scope(self, entity, planned_at):
        # type: (Optional[str], Optional[dt.datetime]) -> CheckResult
        if entity is None:
            return CheckResult(CHECK_ROLE_SCOPE, False, "no authenticated identity")
        if planned_at is None:
            return CheckResult(
                CHECK_ROLE_SCOPE, False, "missing or invalid planned_publish_at"
            )
        grants = [
            grant
            for grant in self.role_grants
            if grant.entity == entity and grant.role == ROLE_SUPERVISOR
        ]
        if not grants:
            return CheckResult(
                CHECK_ROLE_SCOPE,
                False,
                "entity does not hold the supervisor role",
            )
        for grant in grants:
            for window in grant.duty_windows:
                if window.contains(planned_at):
                    return CheckResult(
                        CHECK_ROLE_SCOPE,
                        True,
                        "planned publish time is inside a duty window",
                    )
        return CheckResult(
            CHECK_ROLE_SCOPE,
            False,
            "planned publish time %s is outside every duty window"
            % (format_instant(planned_at),),
        )

    def _check_plan_version(self, approval, item_id, planned_at):
        # type: (dict, Optional[str], Optional[dt.datetime]) -> CheckResult
        if approval.get("batch_id") != self.plan.batch_id:
            return CheckResult(CHECK_PLAN_VERSION, False, "unknown batch_id")
        if approval.get("plan_version") != self.plan.plan_version:
            return CheckResult(
                CHECK_PLAN_VERSION,
                False,
                "expected plan_version %d" % (self.plan.plan_version,),
            )
        plan_item = self.plan.item(item_id) if item_id is not None else None
        if plan_item is None:
            return CheckResult(
                CHECK_PLAN_VERSION, False, "item is not part of the plan"
            )
        if planned_at != plan_item.planned_publish_at:
            return CheckResult(
                CHECK_PLAN_VERSION,
                False,
                "planned publish time does not match the current plan",
            )
        return CheckResult(CHECK_PLAN_VERSION, True, "matches current plan")

    def _check_business_deadline(self, item_id, planned_at):
        # type: (Optional[str], Optional[dt.datetime]) -> CheckResult
        plan_item = self.plan.item(item_id) if item_id is not None else None
        if plan_item is None:
            return CheckResult(
                CHECK_BUSINESS_DEADLINE, False, "item is not part of the plan"
            )
        if planned_at is None:
            return CheckResult(
                CHECK_BUSINESS_DEADLINE,
                False,
                "missing or invalid planned_publish_at",
            )
        if planned_at > plan_item.business_deadline:
            return CheckResult(
                CHECK_BUSINESS_DEADLINE,
                False,
                "planned publish time passes the business deadline %s"
                % (format_instant(plan_item.business_deadline),),
            )
        return CheckResult(CHECK_BUSINESS_DEADLINE, True, "within business deadline")
