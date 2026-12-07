import pytest

from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager
from pluggy import Signoff
from pluggy import SignoffDecision
from pluggy import SignoffRejected
from pluggy import SignoffResult


hookspec = HookspecMarker("example")
hookimpl = HookimplMarker("example")


def make_pm() -> PluginManager:
    class Api:
        @hookspec(dual_signoff=True)
        def release_review(self) -> None:
            pass

    pm = PluginManager("example")
    pm.add_hookspecs(Api)
    return pm


def test_dual_signoff_requires_two_independent_departments() -> None:
    calls = []
    pm = make_pm()

    class SameDepartmentPluginA:
        @hookimpl
        def release_review(self):
            calls.append("a")
            return Signoff.approve("security")

    class SameDepartmentPluginB:
        @hookimpl
        def release_review(self):
            calls.append("b")
            return Signoff.approve("security")

    class AbstainingDepartmentPlugin:
        @hookimpl
        def release_review(self):
            calls.append("c")
            return Signoff.abstain("legal")

    pm.register(SameDepartmentPluginA())
    pm.register(SameDepartmentPluginB())
    pm.register(AbstainingDepartmentPlugin())

    result = pm.hook.release_review()

    assert calls == ["c", "b", "a"]
    assert isinstance(result, SignoffResult)
    assert not result.approved
    assert result.departments == ("legal", "security")
    assert [signoff.decision for signoff in result.signoffs] == [
        SignoffDecision.ABSTAINED,
        SignoffDecision.APPROVED,
    ]


def test_dual_signoff_accepts_two_qualified_approvals() -> None:
    pm = make_pm()

    class SecurityPlugin:
        @hookimpl
        def release_review(self):
            return Signoff.approve("security")

    class LegalPlugin:
        @hookimpl
        def release_review(self):
            return Signoff.approve("legal")

    pm.register(SecurityPlugin())
    pm.register(LegalPlugin())

    result = pm.hook.release_review()

    assert isinstance(result, SignoffResult)
    assert result.approved
    assert result.departments == ("legal", "security")


def test_dual_signoff_wrapper_receives_aggregated_result() -> None:
    pm = make_pm()
    observed = []

    class WrapperPlugin:
        @hookimpl(wrapper=True)
        def release_review(self):
            outcome = yield
            observed.append(outcome)
            return outcome

    class SecurityPlugin:
        @hookimpl
        def release_review(self):
            return Signoff.approve("security")

    class LegalPlugin:
        @hookimpl
        def release_review(self):
            return Signoff.approve("legal")

    pm.register(WrapperPlugin())
    pm.register(SecurityPlugin())
    pm.register(LegalPlugin())

    result = pm.hook.release_review()

    assert observed == [result]
    assert isinstance(result, SignoffResult)
    assert result.approved


def test_dual_signoff_hookwrapper_receives_aggregated_result() -> None:
    pm = make_pm()
    observed = []

    class WrapperPlugin:
        @hookimpl(hookwrapper=True)
        def release_review(self):
            outcome = yield
            observed.append(outcome.get_result())

    class SecurityPlugin:
        @hookimpl
        def release_review(self):
            return Signoff.approve("security")

    class LegalPlugin:
        @hookimpl
        def release_review(self):
            return Signoff.approve("legal")

    pm.register(WrapperPlugin())
    pm.register(SecurityPlugin())
    pm.register(LegalPlugin())

    result = pm.hook.release_review()

    assert observed == [result]
    assert isinstance(result, SignoffResult)
    assert result.approved


def test_dual_signoff_call_extra_uses_aggregation() -> None:
    pm = make_pm()

    class SecurityPlugin:
        @hookimpl
        def release_review(self):
            return Signoff.approve("security")

    def legal_approval() -> Signoff:
        return Signoff.approve("legal")

    pm.register(SecurityPlugin())

    result = pm.hook.release_review.call_extra([legal_approval], {})

    assert isinstance(result, SignoffResult)
    assert result.approved
    assert result.departments == ("legal", "security")


def test_dual_signoff_keeps_first_decision_from_department() -> None:
    pm = make_pm()

    class FirstApproval:
        @hookimpl(tryfirst=True)
        def release_review(self):
            return Signoff.approve("security")

    class LaterRejection:
        @hookimpl
        def release_review(self):
            return Signoff.reject("security", "later rejection")

    class LegalApproval:
        @hookimpl
        def release_review(self):
            return Signoff.approve("legal")

    pm.register(FirstApproval())
    pm.register(LaterRejection())
    pm.register(LegalApproval())

    result = pm.hook.release_review()

    assert result.approved
    assert result.departments == ("security", "legal")
    assert result.signoffs[0].is_approved


def test_dual_signoff_keeps_explicit_abstention_from_department() -> None:
    pm = make_pm()

    class FirstAbstention:
        @hookimpl(tryfirst=True)
        def release_review(self):
            return Signoff.abstain("security")

    class LaterApproval:
        @hookimpl
        def release_review(self):
            return Signoff.approve("security")

    class LegalApproval:
        @hookimpl
        def release_review(self):
            return Signoff.approve("legal")

    pm.register(FirstAbstention())
    pm.register(LaterApproval())
    pm.register(LegalApproval())

    result = pm.hook.release_review()

    assert not result.approved
    assert result.signoffs[0].is_abstention


def test_dual_signoff_rejection_blocks_release() -> None:
    calls = []
    pm = make_pm()

    class SecurityApproval:
        @hookimpl
        def release_review(self):
            calls.append("security")
            return Signoff.approve("security")

    class LegalRejection:
        @hookimpl
        def release_review(self):
            calls.append("legal")
            return Signoff.reject("legal", "missing license")

    class OperationsApproval:
        @hookimpl
        def release_review(self):
            calls.append("operations")
            return Signoff.approve("operations")

    pm.register(SecurityApproval())
    pm.register(LegalRejection())
    pm.register(OperationsApproval())

    result = pm.hook.release_review()

    assert calls == ["operations", "legal", "security"]
    assert not result.approved
    assert result.signoffs[1].reason == "missing license"


def test_dual_signoff_exception_rejection_does_not_stop_collection() -> None:
    calls = []
    pm = make_pm()

    class SecurityApproval:
        @hookimpl
        def release_review(self):
            calls.append("security")
            return Signoff.approve("security")

    class LegalExceptionRejection:
        @hookimpl
        def release_review(self):
            calls.append("legal")
            raise SignoffRejected(Signoff.reject("legal", "exception rejection"))

    class OperationsApproval:
        @hookimpl
        def release_review(self):
            calls.append("operations")
            return Signoff.approve("operations")

    pm.register(SecurityApproval())
    pm.register(LegalExceptionRejection())
    pm.register(OperationsApproval())

    result = pm.hook.release_review()

    assert calls == ["operations", "legal", "security"]
    assert not result.approved
    assert result.signoffs[1].is_rejection


def test_dual_signoff_none_is_abstention() -> None:
    pm = make_pm()

    class SecurityApproval:
        @hookimpl
        def release_review(self):
            return Signoff.approve("security")

    class LegalAbstention:
        @hookimpl
        def release_review(self):
            return None

    pm.register(SecurityApproval())
    pm.register(LegalAbstention())

    result = pm.hook.release_review()

    assert not result.approved
    assert result.departments == ("security",)


def test_dual_signoff_rejects_invalid_result_type() -> None:
    pm = make_pm()

    class InvalidPlugin:
        @hookimpl
        def release_review(self):
            return "approved"

    pm.register(InvalidPlugin())

    with pytest.raises(TypeError, match="Signoff instance"):
        pm.hook.release_review()


def test_dual_signoff_is_incompatible_with_firstresult_and_historic() -> None:
    with pytest.raises(ValueError, match="firstresult"):
        hookspec(dual_signoff=True, firstresult=True)(lambda: None)

    with pytest.raises(ValueError, match="historic"):
        hookspec(dual_signoff=True, historic=True)(lambda: None)


def test_legacy_custom_hookexec_keeps_four_argument_signature() -> None:
    pm = PluginManager("example")
    calls = []

    def legacy_hookexec(hook_name, hook_impls, caller_kwargs, firstresult):
        calls.append((hook_name, firstresult))
        return []

    pm._inner_hookexec = legacy_hookexec

    class Api:
        @hookspec
        def hello(self) -> None:
            pass

    class Plugin:
        @hookimpl
        def hello(self):
            return None

    pm.add_hookspecs(Api)
    pm.register(Plugin())

    assert pm.hook.hello() == []
    assert calls == [("hello", False)]


def test_legacy_custom_hookexec_cannot_aggregate_dual_signoff() -> None:
    pm = make_pm()

    def legacy_hookexec(hook_name, hook_impls, caller_kwargs, firstresult):
        return []

    pm._inner_hookexec = legacy_hookexec

    class Plugin:
        @hookimpl
        def release_review(self):
            return Signoff.approve("security")

    pm.register(Plugin())

    with pytest.raises(TypeError, match="positional argument"):
        pm.hook.release_review()
