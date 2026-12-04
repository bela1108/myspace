"""Tests for the optional parameter-commitment tracing interface."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

from pluggy import CommittedParameters
from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import ParameterCommitment
from pluggy import ParameterCommitmentAuditor
from pluggy import PluginManager
from pluggy import TransformDeclaration
from pluggy import TransformDeclarationSet
from pluggy import TransformKind
from pluggy._execution import _multicall


PROJECT = "commitment_test"
spec_marker = HookspecMarker(PROJECT)
impl_marker = HookimplMarker(PROJECT)

FOUR_PARAMETERS: tuple[str, ...] = (
    "supplier_id",
    "approval_limit",
    "risk_grade",
    "approved_by",
)


def four_parameter_dict() -> dict[str, Any]:
    return {
        "supplier_id": " sup-7741 ",
        "approval_limit": 500000,
        "risk_grade": "b",
        "approved_by": "wang.review",
    }


def compliant_declaration() -> TransformDeclarationSet:
    return TransformDeclarationSet(
        [
            TransformDeclaration(
                "supplier_id", frozenset({TransformKind.NORMALIZE}), "canonical id"
            ),
            TransformDeclaration(
                "approval_limit", frozenset({TransformKind.SET}), "risk haircut"
            ),
            TransformDeclaration(
                "risk_grade", frozenset({TransformKind.NORMALIZE}), "upper grade"
            ),
            TransformDeclaration(
                "approved_by", frozenset({TransformKind.SET}), "add token"
            ),
        ]
    )


class SupplierReview:
    """Minimal business object implementing the optional commitment protocol."""

    def __init__(
        self,
        parameters: dict[str, Any] | None = None,
        declaration: TransformDeclarationSet | None = None,
    ) -> None:
        self.parameters = parameters or four_parameter_dict()
        self.declaration = declaration or compliant_declaration()

    def commitment_parameters(self) -> dict[str, Any]:
        return self.parameters

    def commitment_parameter_names(self) -> tuple[str, ...]:
        return FOUR_PARAMETERS

    def commitment_allowed_transforms(self) -> TransformDeclarationSet:
        return self.declaration


class AuditSpec:
    @spec_marker
    def audit_supplier(self, review: SupplierReview) -> list[Any]:
        raise NotImplementedError

    @spec_marker
    def audit_params(self, approval_params: dict[str, Any]) -> None:
        raise NotImplementedError

    @spec_marker
    def unrelated(self, value: int) -> int:
        raise NotImplementedError


class NormalizerPlugin:
    @impl_marker(tryfirst=True)
    def audit_supplier(self, review: SupplierReview) -> str:
        params = review.parameters
        params["supplier_id"] = str(params["supplier_id"]).strip().upper()
        params["risk_grade"] = str(params["risk_grade"]).strip().upper()
        return "normalized"


class AdjusterPlugin:
    @impl_marker
    def audit_supplier(self, review: SupplierReview) -> str:
        params = review.parameters
        params["approval_limit"] = int(params["approval_limit"] * 0.9)
        params["approved_by"] = f"{params['approved_by']}#A1024"
        return "adjusted"


def make_manager(
    *,
    audit: bool = True,
    parameters: tuple[str, ...] | None = FOUR_PARAMETERS,
) -> tuple[PluginManager, ParameterCommitmentAuditor | None]:
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    auditor: ParameterCommitmentAuditor | None = None
    if audit:
        auditor = ParameterCommitmentAuditor(parameters=parameters)
        auditor.attach(manager)
    return manager, auditor


def test_public_api_exports() -> None:
    import pluggy
    from pluggy import commitment as commitment_module

    for name in (
        "ParameterCommitmentAuditor",
        "CommitmentReport",
        "ParameterView",
        "TransformDeclaration",
        "TransformDeclarationSet",
        "CommittedParameters",
        "ParameterCommitment",
    ):
        assert hasattr(pluggy, name)
        assert hasattr(commitment_module, name)


def test_plain_dict_works_without_auditor() -> None:
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    assert manager._inner_hookexec is _multicall

    class PlainOne:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["risk_grade"] = "B"

    class PlainTwo:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["approval_limit"] = 1

    manager.register(PlainOne(), name="plain-one")
    manager.register(PlainTwo(), name="plain-two")
    params = {"risk_grade": "b", "approval_limit": 500000}
    results = manager.hook.audit_params(approval_params=params)

    assert params == {"risk_grade": "B", "approval_limit": 1}
    assert results == []


def test_pre_and_post_views_are_independent_snapshots() -> None:
    manager, auditor = make_manager(parameters=("risk_grade",))

    class Mutator:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["risk_grade"] = "A"

    manager.register(Mutator(), name="mutator")
    params = {"risk_grade": "b"}
    manager.hook.audit_params(approval_params=params)

    assert auditor is not None and auditor.last_report is not None
    report = auditor.last_report
    assert report.pre_call.values["risk_grade"] == "b"
    assert report.post_call.values["risk_grade"] == "A"
    params["risk_grade"] = "C"
    assert report.pre_call.values["risk_grade"] == "b"
    assert report.post_call.values["risk_grade"] == "A"
    assert report.error is None


def test_two_impls_share_dict_and_trace_each_parameter_stage() -> None:
    manager, auditor = make_manager()
    manager.register(NormalizerPlugin(), name="supplier-normalizer")
    manager.register(AdjusterPlugin(), name="supplier-limit-adjuster")
    review = SupplierReview()

    results = manager.hook.audit_supplier(review=review)

    assert results == ["normalized", "adjusted"] or results == [
        "adjusted",
        "normalized",
    ]
    assert review.parameters == {
        "supplier_id": "SUP-7741",
        "approval_limit": 450000,
        "risk_grade": "B",
        "approved_by": "wang.review#A1024",
    }
    assert auditor is not None and auditor.last_report is not None
    report = auditor.last_report
    assert report.parameters == FOUR_PARAMETERS

    expected_stages = {
        "supplier_id": "impl:supplier-normalizer:audit_supplier",
        "risk_grade": "impl:supplier-normalizer:audit_supplier",
        "approval_limit": "impl:supplier-limit-adjuster:audit_supplier",
        "approved_by": "impl:supplier-limit-adjuster:audit_supplier",
    }
    for key, stage in expected_stages.items():
        trace = report.traces[key]
        assert trace.changed
        assert trace.stages() == (stage,)
        event = trace.events[0]
        assert event.stage == stage
        assert event.verdict == "allowed"
        assert event.allowed is True

    impl_stage_order = [stage.stage for stage in report.stages if stage.phase == "impl"]
    assert impl_stage_order.index(
        "impl:supplier-normalizer:audit_supplier"
    ) < impl_stage_order.index("impl:supplier-limit-adjuster:audit_supplier")

    serialized = json.dumps(report.to_dict(), ensure_ascii=False)
    assert "supplier-normalizer" in serialized
    assert json.loads(serialized)["parameters"] == list(FOUR_PARAMETERS)


def test_declaration_flags_denied_and_undeclared_changes() -> None:
    declaration = TransformDeclarationSet(
        [TransformDeclaration("risk_grade", frozenset({TransformKind.NORMALIZE}))]
    )
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    auditor = ParameterCommitmentAuditor(
        parameters=("risk_grade", "unlisted"),
        allowed_transforms=declaration,
    )
    auditor.attach(manager)

    class Rogue:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["risk_grade"] = "A"
            approval_params["unlisted"] = "new-value"

    manager.register(Rogue(), name="rogue")
    manager.hook.audit_params(approval_params={"risk_grade": "B", "unlisted": "old"})
    report = auditor.last_report
    assert report is not None
    verdicts = {event.key: event.verdict for event in report.all_changes()}
    assert verdicts["risk_grade"] == "denied"
    assert verdicts["unlisted"] == "undeclared"
    violations = report.violations()
    assert len(violations) == 1
    assert violations[0].key == "risk_grade"
    assert violations[0].reason


def test_protocol_object_supplies_target_and_declaration() -> None:
    review = SupplierReview()
    assert isinstance(review, ParameterCommitment)
    manager, auditor = make_manager(parameters=None)
    manager.register(NormalizerPlugin(), name="supplier-normalizer")
    manager.register(AdjusterPlugin(), name="supplier-limit-adjuster")

    manager.hook.audit_supplier(review=review)

    report = auditor.last_report if auditor is not None else None
    assert report is not None
    assert report.parameters == FOUR_PARAMETERS
    assert report.declaration is not None
    assert not report.violations()


def test_committed_parameters_dict_is_still_a_plain_mapping() -> None:
    declaration = TransformDeclarationSet(
        [TransformDeclaration("grade", frozenset({TransformKind.NORMALIZE}))]
    )
    bag = CommittedParameters(
        {"grade": "b"}, names=("grade",), allowed_transforms=declaration
    )
    assert isinstance(bag, dict)

    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    auditor = ParameterCommitmentAuditor()
    auditor.attach(manager)

    class GradeSetter:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            assert approval_params is bag
            approval_params["grade"] = "B"

    manager.register(GradeSetter(), name="grade-setter")
    manager.hook.audit_params(approval_params=bag)

    report = auditor.last_report
    assert report is not None
    assert report.parameters == ("grade",)
    assert report.traces["grade"].final == "B"
    assert report.traces["grade"].events[0].verdict == "allowed"


def test_new_style_wrapper_stages_are_traced_in_order() -> None:
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    auditor = ParameterCommitmentAuditor(parameters=("grade",))
    auditor.attach(manager)

    class Wrapper:
        @impl_marker(wrapper=True)
        def audit_params(self, approval_params: dict[str, Any]) -> Any:
            approval_params["grade"] = "wrapper-before"
            outcome = yield
            approval_params["grade"] = "wrapper-after"
            return outcome

    class Impl:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["grade"] = "impl"

    manager.register(Wrapper(), name="wrap-plugin")
    manager.register(Impl(), name="impl-plugin")
    manager.hook.audit_params(approval_params={"grade": "start"})

    report = auditor.last_report
    assert report is not None
    events = report.traces["grade"].events
    assert [event.phase for event in events] == [
        "wrapper_setup",
        "impl",
        "wrapper_teardown",
    ]
    assert events[0].stage.startswith("wrapper-setup:wrap-plugin:")
    assert events[2].stage.startswith("wrapper-teardown:wrap-plugin:")
    assert report.post_call.values["grade"] == "wrapper-after"


def test_old_style_hookwrapper_stages_are_traced() -> None:
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    auditor = ParameterCommitmentAuditor(parameters=("grade", "note"))
    auditor.attach(manager)

    class OldWrapper:
        @impl_marker(hookwrapper=True)
        def audit_params(self, approval_params: dict[str, Any]) -> Any:
            outcome = yield
            outcome.get_result()
            approval_params["note"] = "old-wrapper-teardown"

    class Impl:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["grade"] = "done"

    manager.register(OldWrapper(), name="old-wrap")
    manager.register(Impl(), name="impl")
    result = manager.hook.audit_params(approval_params={"grade": "start", "note": ""})
    assert result == []

    report = auditor.last_report
    assert report is not None
    note_events = report.traces["note"].events
    assert len(note_events) == 1
    assert note_events[0].phase == "wrapper_teardown"
    assert note_events[0].new_value == "old-wrapper-teardown"
    assert report.traces["grade"].final == "done"


def test_ordering_matches_pluggy_execution_order() -> None:
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    auditor = ParameterCommitmentAuditor(parameters=("order",))
    auditor.attach(manager)

    class First:
        @impl_marker(tryfirst=True)
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["order"] += "F"

    class Middle:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["order"] += "M"

    class Last:
        @impl_marker(trylast=True)
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["order"] += "L"

    manager.register(Last(), name="trylast-plugin")
    manager.register(Middle(), name="normal-plugin")
    manager.register(First(), name="tryfirst-plugin")

    params = {"order": ""}
    manager.hook.audit_params(approval_params=params)
    assert params["order"] == "FML"

    expected = [
        impl.plugin_name
        for impl in reversed(manager.hook.audit_params.get_hookimpls())
        if not (impl.wrapper or impl.hookwrapper)
    ]
    report = auditor.last_report
    assert report is not None
    observed = [
        stage.stage.split(":")[1] for stage in report.stages if stage.phase == "impl"
    ]
    assert observed == expected


def test_impl_exception_is_recorded_and_propagates() -> None:
    manager, auditor = make_manager(parameters=("risk_grade",))

    class FailingMutator:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["risk_grade"] = "Z"
            raise RuntimeError("audit boom")

    manager.register(FailingMutator(), name="failing")
    with pytest.raises(RuntimeError, match="audit boom"):
        manager.hook.audit_params(approval_params={"risk_grade": "B"})

    assert auditor is not None and auditor.last_report is not None
    report = auditor.last_report
    assert report.error is not None and "RuntimeError" in report.error
    event = report.traces["risk_grade"].events[0]
    assert event.old_value == "B" and event.new_value == "Z"


def test_attach_undo_restores_default_execution() -> None:
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    auditor = ParameterCommitmentAuditor(parameters=("risk_grade",))
    undo = auditor.attach(manager)

    class Mutator:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["risk_grade"] = "A"

    manager.register(Mutator(), name="mutator")
    manager.hook.audit_params(approval_params={"risk_grade": "b"})
    assert len(auditor.reports) == 1

    undo()
    assert manager._inner_hookexec is _multicall
    manager.hook.audit_params(approval_params={"risk_grade": "b"})
    assert len(auditor.reports) == 1


def test_unrelated_hook_call_is_passed_through_without_report() -> None:
    manager, auditor = make_manager(parameters=FOUR_PARAMETERS)

    class UnrelatedPlugin:
        @impl_marker
        def unrelated(self, value: int) -> int:
            return value + 1

    manager.register(UnrelatedPlugin(), name="plain")
    assert manager.hook.unrelated(value=41) == [42]
    assert auditor is not None
    assert auditor.reports == []


def test_report_render_text_and_declaration_coercion() -> None:
    declaration_set = TransformDeclarationSet(
        {"risk_grade": "normalize", "limit": {"set", "round"}}
    )
    allowed, _ = declaration_set.evaluate("risk_grade", "b", "B", "normalize")
    denied, _ = declaration_set.evaluate("limit", 100, 99, "normalize")
    assert allowed is True
    assert denied is False

    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    report_declaration = TransformDeclarationSet(
        [TransformDeclaration("risk_grade", frozenset({TransformKind.NORMALIZE}))]
    )
    auditor = ParameterCommitmentAuditor(
        parameters=("risk_grade",), allowed_transforms=report_declaration
    )
    auditor.attach(manager)

    class GradeNormalizer:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["risk_grade"] = "B"

    manager.register(GradeNormalizer(), name="grade-normalizer")
    manager.hook.audit_params(approval_params={"risk_grade": "b"})
    report = auditor.last_report
    assert report is not None
    text = report.render_text()
    assert "Parameter commitment report" in text
    assert "risk_grade" in text
    assert "Conclusion" in text


def test_auditor_coexists_with_hookcall_monitoring() -> None:
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(AuditSpec)
    auditor = ParameterCommitmentAuditor(parameters=("risk_grade",))
    auditor.attach(manager)
    monitor_events: list[tuple[str, bool | None]] = []

    def before(hook_name: str, hook_impls: list[Any], kwargs: dict[str, Any]) -> None:
        monitor_events.append(("before", None))

    def after(
        outcome: Any, hook_name: str, hook_impls: list[Any], kwargs: dict[str, Any]
    ) -> None:
        monitor_events.append(("after", outcome.exception is None))

    manager.add_hookcall_monitoring(before, after)

    class Mutator:
        @impl_marker
        def audit_params(self, approval_params: dict[str, Any]) -> None:
            approval_params["risk_grade"] = "B"

    manager.register(Mutator(), name="mutator")
    manager.hook.audit_params(approval_params={"risk_grade": "b"})

    assert monitor_events == [("before", None), ("after", True)]
    assert auditor.last_report is not None
    assert auditor.last_report.traces["risk_grade"].final == "B"


SCRIPT_PATH = (
    Path(__file__).resolve().parents[1] / "scripts" / ("supplier_commitment_audit.py")
)


def test_acceptance_script_json_report() -> None:
    completed = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--json"],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert len(payload) == 3
    compliant = payload[0]["report"]
    assert compliant["parameters"] == list(FOUR_PARAMETERS)
    stage_by_key = {key: trace["stages"] for key, trace in compliant["traces"].items()}
    assert stage_by_key["supplier_id"] == ["impl:supplier-normalizer:audit_supplier"]
    assert stage_by_key["approval_limit"] == [
        "impl:supplier-limit-adjuster:audit_supplier"
    ]
    assert compliant["violations"] == []
    violation = payload[1]["report"]
    assert len(violation["violations"]) == 1
    assert violation["violations"][0]["key"] == "risk_grade"


def test_acceptance_script_strict_mode_flags_violation() -> None:
    completed = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--strict"],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert completed.returncode == 1
    assert "越界" in completed.stdout
    assert "四项批准参数逐项追溯" in completed.stdout
