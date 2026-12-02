"""Tests for the optional capability-approval constraint.

Covers the registration / HookCaller / execution-wrapper integration,
projection-based adjudication, consistent dispatch snapshots, dynamic
registration, deregistration, recursive hooks, and the three-plugin
six-order audit scenario.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

import pytest

import pluggy
from pluggy import CapabilityPolicy
from pluggy import CapabilityRecursionError
from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager


_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from audit_review.lifecycle import run_lifecycle_demos  # noqa: E402
from audit_review.service import all_order_permutations  # noqa: E402
from audit_review.service import EXPECTED_REVIEW_CALLS  # noqa: E402
from audit_review.service import run_all_orders  # noqa: E402
from audit_review.service import run_order  # noqa: E402


def test_public_api_exported() -> None:
    assert pluggy.CapabilityPolicy is CapabilityPolicy
    assert pluggy.CapabilityGrant is not None
    assert pluggy.CapabilityDecision is not None
    assert pluggy.CapabilityAuditEntry is not None
    assert pluggy.ApprovalSnapshot is not None
    assert issubclass(CapabilityRecursionError, RuntimeError)


def test_manager_without_policy_keeps_legacy_behavior() -> None:
    pm = PluginManager("cap_default")
    assert pm.capability_policy is None

    spec = HookspecMarker("cap_default")
    impl = HookimplMarker("cap_default")

    class Hooks:
        @spec
        def ping(self) -> int:
            raise NotImplementedError

    class Plugin:
        @impl
        def ping(self) -> int:
            return 7

    pm.add_hookspecs(Hooks)
    pm.register(Plugin())
    assert pm.hook.ping() == [7]
    assert pm.hook.ping._capability_policy is None


def _build_projection_manager() -> tuple[PluginManager, CapabilityPolicy, list[str]]:
    spec = HookspecMarker("cap_proj")
    impl = HookimplMarker("cap_proj")
    calls: list[str] = []

    class Hooks:
        @spec
        def process(
            self,
            name: str,
            secret: str | None = None,
            token: str | None = None,
            public: str = "pub",
        ) -> dict[str, Any]:
            raise NotImplementedError

        @spec
        def ping(self, name: str) -> str:
            raise NotImplementedError

    policy = CapabilityPolicy(
        param_capabilities={"secret": "cap.secret", "token": "cap.token"}
    )
    policy.approve("approved_narrow", "process", "cap.secret", impl_name="process")
    policy.approve(
        "approved_wide",
        "process",
        "cap.secret",
        "cap.token",
        impl_name="process",
    )

    class ApprovedNarrow:
        @impl
        def process(self, name: str, secret: str) -> dict[str, Any]:
            calls.append("approved_narrow")
            return {"who": "approved_narrow", "secret_len": len(secret)}

    class ApprovedWide:
        @impl
        def process(self, name: str, secret: str, token: str) -> dict[str, Any]:
            calls.append("approved_wide")
            return {"who": "approved_wide"}

    class Rogue:
        @impl
        def process(self, name: str, secret: str, token: str) -> dict[str, Any]:
            calls.append("rogue")
            return {"who": "rogue"}

    class PublicOnly:
        @impl
        def process(self, name: str, public: str = "pub") -> dict[str, Any]:
            calls.append("public_only")
            return {"who": "public_only", "public": public}

    class Ping:
        @impl
        def ping(self, name: str) -> str:
            calls.append("ping")
            return f"pong-{name}"

    pm = PluginManager("cap_proj", capability_policy=policy)
    pm.add_hookspecs(Hooks)
    pm.register(ApprovedNarrow(), name="approved_narrow")
    pm.register(ApprovedWide(), name="approved_wide")
    pm.register(Rogue(), name="rogue")
    pm.register(PublicOnly(), name="public_only")
    pm.register(Ping(), name="ping")
    return pm, policy, calls


def test_projection_adjudication_and_explanation() -> None:
    pm, policy, calls = _build_projection_manager()
    results = pm.hook.process(
        name="report", secret="s3cret", token="t0ken", public="hello"
    )

    # The chain is iterated in reverse registration order after filtering.
    assert calls == ["public_only", "approved_wide", "approved_narrow"]
    assert {result["who"] for result in results} == {
        "approved_narrow",
        "approved_wide",
        "public_only",
    }
    assert "rogue" not in calls

    decisions = [
        entry.details
        for entry in policy.audit_log.entries
        if entry.kind == "decision" and entry.details is not None
    ]
    rogue = next(d for d in decisions if d["plugin_name"] == "rogue")
    assert rogue["allowed"] is False
    assert rogue["rule"] == "missing-registration-approval"
    assert rogue["required"] == ["cap.secret", "cap.token"]
    assert rogue["missing"] == ["cap.secret", "cap.token"]
    assert "secret" in rogue["projected_names"]
    assert "token" in rogue["projected_names"]
    # Audit details carry parameter names/capabilities, never the values.
    assert all("s3cret" not in json.dumps(d) for d in decisions)

    narrow = next(
        d
        for d in decisions
        if d["plugin_name"] == "approved_narrow" and d["impl_name"] == "process"
    )
    assert narrow["allowed"] is True
    assert narrow["required"] == ["cap.secret"]
    assert narrow["granted"] == ["cap.secret"]

    public = next(d for d in decisions if d["plugin_name"] == "public_only")
    assert public["allowed"] is True
    assert public["rule"] == "no-sensitive-projection"
    assert public["required"] == []

    assert pm.hook.ping(name="x") == ["pong-x"]
    assert isinstance(json.dumps(policy.audit_log.as_dicts(), ensure_ascii=False), str)


def test_legacy_narrow_signature_keeps_old_signature() -> None:
    spec = HookspecMarker("cap_legacy")
    impl = HookimplMarker("cap_legacy")
    policy = CapabilityPolicy(param_capabilities={"ledger": "finance.ledger"})
    pm = PluginManager("cap_legacy", capability_policy=policy)

    class Hooks:
        @spec
        def review(
            self,
            report_id: str,
            title: str,
            ledger: list[dict[str, Any]] | None = None,
        ) -> dict[str, Any]:
            raise NotImplementedError

    class LegacyPlugin:
        seen: dict[str, Any] = {}

        @impl
        def review(self, report_id: str, title: str) -> dict[str, Any]:
            # The old signature does not declare ledger, so pluggy never
            # projects it and no approval is required for this callback.
            self.seen = {"report_id": report_id, "title": title}
            return {"legacy": True}

    plugin = LegacyPlugin()
    pm.add_hookspecs(Hooks)
    pm.register(plugin, name="legacy")
    results = pm.hook.review(
        report_id="R1", title="old signature", ledger=[{"amount": 1}]
    )
    assert results == [{"legacy": True}]
    assert plugin.seen == {"report_id": "R1", "title": "old signature"}
    decision = next(
        entry.details
        for entry in policy.audit_log.entries
        if entry.kind == "decision" and entry.plugin_name == "legacy"
    )
    assert decision is not None
    assert decision["rule"] == "no-sensitive-projection"
    assert "ledger" not in decision["projected_names"]


def test_wrapper_position_is_gated_and_traced() -> None:
    spec = HookspecMarker("cap_wrap")
    impl = HookimplMarker("cap_wrap")
    policy = CapabilityPolicy(param_capabilities={"secret": "cap.secret"})
    policy.approve("approved_wrapper", "wrap", "cap.secret", impl_name="wrap")
    pm = PluginManager("cap_wrap", capability_policy=policy)

    class Hooks:
        @spec
        def wrap(self, a: int, secret: str | None = None) -> list[Any]:
            raise NotImplementedError

    wrapper_ran: list[str] = []
    denied_wrapper_ran: list[str] = []

    class ApprovedWrapper:
        @impl(wrapper=True)
        def wrap(self, a: int, secret: str) -> Any:
            wrapper_ran.append("enter")
            outcome = yield
            wrapper_ran.append("exit")
            return outcome

    class DeniedWrapper:
        @impl(wrapper=True)
        def wrap(self, a: int, secret: str) -> Any:
            denied_wrapper_ran.append("enter")
            yield

    class PlainNarrow:
        @impl
        def wrap(self, a: int) -> int:
            return a + 1

    pm.add_hookspecs(Hooks)
    pm.register(ApprovedWrapper(), name="approved_wrapper")
    pm.register(DeniedWrapper(), name="denied_wrapper")
    pm.register(PlainNarrow(), name="plain_narrow")

    result = pm.hook.wrap(a=1, secret="shh")
    assert result == [2]
    assert wrapper_ran == ["enter", "exit"]
    assert denied_wrapper_ran == []

    rows = [row for row in policy.review_checklist() if row["hook"] == "wrap"]
    assert [(row["plugin"], row["wrapper_kind"]) for row in rows] == [
        ("approved_wrapper", "wrapper"),
        ("plain_narrow", "impl"),
    ]
    denied_decision = next(
        entry
        for entry in policy.audit_log.entries
        if entry.kind == "decision" and entry.plugin_name == "denied_wrapper"
    )
    assert denied_decision.allowed is False
    assert denied_decision.rule == "missing-registration-approval"


def test_attach_policy_after_spec_creation_and_subset_delegation() -> None:
    spec = HookspecMarker("cap_attach")
    impl = HookimplMarker("cap_attach")
    pm = PluginManager("cap_attach")

    class Hooks:
        @spec
        def process(self, name: str, secret: str | None = None) -> str:
            raise NotImplementedError

    pm.add_hookspecs(Hooks)
    assert pm.hook.process._capability_policy is None

    policy = CapabilityPolicy(param_capabilities={"secret": "cap.secret"})
    policy.approve("approved", "process", "cap.secret")
    pm.attach_capability_policy(policy)
    assert pm.hook.process._capability_policy is policy

    class Approved:
        @impl
        def process(self, name: str, secret: str) -> str:
            return f"ok-{name}"

    class Rogue:
        @impl
        def process(self, name: str, secret: str) -> str:
            return "rogue"

    rogue = Rogue()
    pm.register(Approved(), name="approved")
    pm.register(rogue, name="rogue")

    subset = pm.subset_hook_caller("process", remove_plugins=[pm.get_plugin("rogue")])
    assert subset._capability_policy is policy
    assert subset(name="n", secret="s") == ["ok-n"]


@pytest.mark.parametrize(
    "order", all_order_permutations(), ids=lambda order: ">".join(order)
)
def test_three_plugins_every_order_checklist_matches_calls(
    order: tuple[str, ...],
) -> None:
    run = run_order(order)
    assert run.consistent, run.mismatches
    checklist_triples = [
        (row["plugin"], row["implementation"], row["wrapper_kind"])
        for row in run.checklist_rows
    ]
    assert checklist_triples == run.book.names_for_hook("audit_review")
    assert set(checklist_triples) == EXPECTED_REVIEW_CALLS
    assert all(row["plugin"] != "shadow_custom" for row in run.checklist_rows)
    assert isinstance(
        json.dumps(run.policy.audit_log.as_dicts(), ensure_ascii=False), str
    )


def test_run_all_orders_six_permutations_all_consistent() -> None:
    runs = run_all_orders()
    assert len(runs) == 6
    assert {run.order for run in runs} == set(all_order_permutations())
    assert all(run.consistent for run in runs)


def test_lifecycle_demos_dynamic_unregister_recursion() -> None:
    report = run_lifecycle_demos()
    assert report["all_consistent"] is True
    assert report["dynamic_registration"]["consistent"] is True
    assert report["deregistration"]["consistent"] is True
    assert report["recursive_hooks"]["consistent"] is True


def test_recursive_same_hook_shares_snapshot_and_depth() -> None:
    spec = HookspecMarker("cap_rec")
    impl = HookimplMarker("cap_rec")
    policy = CapabilityPolicy()
    pm = PluginManager("cap_rec", capability_policy=policy)

    class Hooks:
        @spec
        def loop(self, depth: int = 0) -> int:
            raise NotImplementedError

    class BoundedRecursive:
        def __init__(self) -> None:
            self.calls = 0

        @impl
        def loop(self, depth: int = 0) -> Any:
            self.calls += 1
            if depth < 2:
                return pm.hook.loop(depth=depth + 1)
            return depth

    plugin = BoundedRecursive()
    pm.add_hookspecs(Hooks)
    pm.register(plugin)

    assert pm.hook.loop(depth=0) == [[[2]]]
    assert plugin.calls == 3

    invocations = [
        entry
        for entry in policy.audit_log.entries
        if entry.kind == "invocation" and entry.hook_name == "loop"
    ]
    assert len(invocations) == 3
    assert len({entry.dispatch_id for entry in invocations}) == 1
    assert [entry.depth for entry in invocations] == [0, 1, 2]
    versions = {
        entry.details["snapshot_version"]
        for entry in invocations
        if entry.details is not None
    }
    assert len(versions) == 1


def test_recursion_limit_raises_explainable_error() -> None:
    spec = HookspecMarker("cap_rec_limit")
    impl = HookimplMarker("cap_rec_limit")
    policy = CapabilityPolicy(recursion_limit=1)
    pm = PluginManager("cap_rec_limit", capability_policy=policy)

    class Hooks:
        @spec
        def loop(self, depth: int = 0) -> int:
            raise NotImplementedError

    class InfiniteRecursive:
        @impl
        def loop(self, depth: int = 0) -> Any:
            return pm.hook.loop(depth=depth + 1)

    pm.add_hookspecs(Hooks)
    pm.register(InfiniteRecursive())

    with pytest.raises(CapabilityRecursionError, match="recursion limit"):
        pm.hook.loop(depth=0)
