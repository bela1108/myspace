from collections.abc import Generator
from collections.abc import Mapping
from collections.abc import Sequence

import pytest

from pluggy import HookCallError
from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager
from pluggy import PluginValidationError
from pluggy import Result
from pluggy._hooks import HookImpl


hookspec = HookspecMarker("example")
hookimpl = HookimplMarker("example")


class ExternalContractPlugin:
    def __init__(self, calls: list[dict[str, object]]) -> None:
        self.calls = calls

    @hookimpl
    def review_contract(self, contract_type: str) -> str:
        self.calls.append({"contract_type": contract_type})
        return "external-reviewed"


class ExternalFailingPlugin:
    def __init__(self, calls: list[dict[str, object]]) -> None:
        self.calls = calls

    @hookimpl
    def review_contract(self, contract_type: str) -> None:
        self.calls.append({"contract_type": contract_type})
        raise RuntimeError("external failure")


class InternalReviewPlugin:
    def __init__(self, calls: list[dict[str, object]]) -> None:
        self.calls = calls

    @hookimpl
    def review_contract(
        self, contract_type: str, participants: list[str], review_notes: str
    ) -> dict[str, object]:
        received = {
            "contract_type": contract_type,
            "participants": participants,
            "review_notes": review_notes,
        }
        self.calls.append(received)
        return received


class ExternalParticipantsPlugin:
    @hookimpl
    def review_contract(self, contract_type: str, participants: list[str]) -> None:
        pass


class ExternalWrapperPlugin:
    def __init__(self, calls: list[dict[str, object]]) -> None:
        self.calls = calls

    @hookimpl(wrapper=True)
    def review_contract(self, contract_type: str) -> Generator[None, object, object]:
        self.calls.append({"contract_type": contract_type})
        return (yield)


class ExternalLegacyWrapperPlugin:
    def __init__(self, calls: list[dict[str, object]]) -> None:
        self.calls = calls

    @hookimpl(hookwrapper=True)
    def review_contract(self, contract_type: str) -> Generator[None, object, None]:
        self.calls.append({"contract_type": contract_type})
        outcome = yield
        outcome.get_result()


class InternalWrapperPlugin:
    def __init__(self, calls: list[dict[str, object]]) -> None:
        self.calls = calls

    @hookimpl(wrapper=True)
    def review_contract(
        self, contract_type: str, participants: list[str], review_notes: str
    ) -> Generator[None, object, object]:
        self.calls.append(
            {
                "contract_type": contract_type,
                "participants": participants,
                "review_notes": review_notes,
            }
        )
        return (yield)


class ContractHooks:
    @hookspec(public_args={"contract_type"})
    def review_contract(
        self, contract_type: str, participants: list[str], review_notes: str
    ) -> object:
        pass


class HistoricContractHooks:
    @hookspec(historic=True, public_args={"contract_type"})
    def review_contract(
        self, contract_type: str, participants: list[str], review_notes: str
    ) -> object:
        pass


def make_manager(*, historic: bool = False) -> PluginManager:
    pm = PluginManager("example")
    pm.add_hookspecs(HistoricContractHooks if historic else ContractHooks)
    return pm


def test_external_plugins_only_receive_public_arguments() -> None:
    pm = make_manager()
    external_calls: list[dict[str, object]] = []
    internal_calls: list[dict[str, object]] = []
    pm.register(ExternalContractPlugin(external_calls))
    pm.register(InternalReviewPlugin(internal_calls), internal=True)

    kwargs = {
        "contract_type": "purchase",
        "participants": ["buyer", "seller"],
        "review_notes": "awaiting classification review",
    }
    result = pm.hook.review_contract(**kwargs)

    assert external_calls == [{"contract_type": "purchase"}]
    assert internal_calls == [kwargs]
    assert result == [kwargs, "external-reviewed"]


def test_external_plugin_cannot_declare_internal_arguments() -> None:
    pm = make_manager()

    with pytest.raises(PluginValidationError, match="participants"):
        pm.register(ExternalParticipantsPlugin())


def test_wrappers_receive_only_declared_visible_arguments() -> None:
    pm = make_manager()
    external_calls: list[dict[str, object]] = []
    internal_calls: list[dict[str, object]] = []
    pm.register(ExternalWrapperPlugin(external_calls))
    pm.register(InternalWrapperPlugin(internal_calls), internal=True)
    pm.register(ExternalContractPlugin(external_calls))

    kwargs = {
        "contract_type": "purchase",
        "participants": ["buyer", "seller"],
        "review_notes": "awaiting classification review",
    }
    assert pm.hook.review_contract(**kwargs) == ["external-reviewed"]

    assert external_calls == [
        {"contract_type": "purchase"},
        {"contract_type": "purchase"},
    ]
    assert internal_calls == [kwargs]


def test_legacy_wrappers_receive_only_declared_visible_arguments() -> None:
    pm = make_manager()
    external_calls: list[dict[str, object]] = []
    pm.register(ExternalLegacyWrapperPlugin(external_calls))
    pm.register(ExternalContractPlugin(external_calls))

    assert pm.hook.review_contract(
        contract_type="purchase",
        participants=["buyer", "seller"],
        review_notes="awaiting classification review",
    ) == ["external-reviewed"]
    assert external_calls == [
        {"contract_type": "purchase"},
        {"contract_type": "purchase"},
    ]


def test_historic_replay_applies_argument_visibility_and_records_exception() -> None:
    pm = make_manager(historic=True)
    external_calls: list[dict[str, object]] = []
    internal_calls: list[dict[str, object]] = []
    pm.register(ExternalFailingPlugin(external_calls))
    pm.register(ExternalContractPlugin(external_calls))

    kwargs = {
        "contract_type": "purchase",
        "participants": ["buyer", "seller"],
        "review_notes": "awaiting classification review",
    }
    with pytest.raises(RuntimeError, match="external failure"):
        pm.hook.review_contract.call_historic(kwargs=kwargs)

    pm.register(InternalReviewPlugin(internal_calls), internal=True)

    assert external_calls == [
        {"contract_type": "purchase"},
        {"contract_type": "purchase"},
    ]
    assert internal_calls == [kwargs]


def test_historic_replay_filters_each_recorded_call() -> None:
    pm = make_manager(historic=True)
    external_calls: list[dict[str, object]] = []
    internal_calls: list[dict[str, object]] = []
    pm.register(ExternalContractPlugin(external_calls))

    first_kwargs = {
        "contract_type": "purchase",
        "participants": ["buyer", "seller"],
        "review_notes": "first review",
    }
    second_kwargs = {
        "contract_type": "lease",
        "participants": ["landlord", "tenant"],
        "review_notes": "second review",
    }
    pm.hook.review_contract.call_historic(kwargs=first_kwargs)
    pm.hook.review_contract.call_historic(kwargs=second_kwargs)
    pm.register(InternalReviewPlugin(internal_calls), internal=True)

    assert external_calls == [
        {"contract_type": "purchase"},
        {"contract_type": "lease"},
    ]
    assert internal_calls == [first_kwargs, second_kwargs]


def test_invalid_public_argument_is_rejected() -> None:
    class InvalidHooks:
        @hookspec(public_args={"contract_type", "unknown"})
        def review_contract(self, contract_type: str) -> None:
            pass

    pm = PluginManager("example")
    with pytest.raises(ValueError, match="unknown"):
        pm.add_hookspecs(InvalidHooks)


def test_empty_public_arguments_deny_every_implementation_argument() -> None:
    class NoPublicHooks:
        @hookspec(public_args=set())
        def review_contract(self, contract_type: str) -> None:
            pass

    class ExternalPlugin:
        @hookimpl
        def review_contract(self, contract_type: str) -> None:
            pass

    pm = PluginManager("example")
    pm.add_hookspecs(NoPublicHooks)

    with pytest.raises(PluginValidationError, match="contract_type"):
        pm.register(ExternalPlugin())


def test_hookimpl_marker_can_mark_internal_implementation() -> None:
    class MarkedInternalPlugin:
        @hookimpl(internal=True)
        def review_contract(
            self, contract_type: str, participants: list[str]
        ) -> list[str]:
            return participants

    pm = make_manager()
    pm.register(MarkedInternalPlugin())

    result = pm.hook.review_contract(
        contract_type="purchase",
        participants=["buyer", "seller"],
        review_notes="awaiting classification review",
    )

    assert result == [["buyer", "seller"]]


def test_external_exception_does_not_expose_internal_arguments() -> None:
    pm = make_manager()
    external_calls: list[dict[str, object]] = []
    pm.register(ExternalFailingPlugin(external_calls))

    with pytest.raises(RuntimeError) as excinfo:
        pm.hook.review_contract(
            contract_type="purchase",
            participants=["buyer", "seller"],
            review_notes="awaiting classification review",
        )

    assert str(excinfo.value) == "external failure"
    assert "participants" not in repr(excinfo.value)
    assert "review_notes" not in repr(excinfo.value)
    assert external_calls == [{"contract_type": "purchase"}]


def test_tracing_retains_host_kwargs_but_execution_remains_filtered() -> None:
    pm = make_manager()
    external_calls: list[dict[str, object]] = []
    traced_kwargs: list[Mapping[str, object]] = []

    def before(
        hook_name: str,
        hook_impls: Sequence[HookImpl],
        kwargs: Mapping[str, object],
    ) -> None:
        traced_kwargs.append(kwargs)

    def after(
        outcome: Result[object],
        hook_name: str,
        hook_impls: Sequence[HookImpl],
        kwargs: Mapping[str, object],
    ) -> None:
        outcome.get_result()

    pm.add_hookcall_monitoring(before, after)
    pm.register(ExternalContractPlugin(external_calls))
    kwargs = {
        "contract_type": "purchase",
        "participants": ["buyer", "seller"],
        "review_notes": "awaiting classification review",
    }

    pm.hook.review_contract(**kwargs)

    assert traced_kwargs == [kwargs]
    assert external_calls == [{"contract_type": "purchase"}]


def test_public_arguments_allow_signature_trimmed_implementation(
    pm: PluginManager,
) -> None:
    class Hooks:
        @hookspec(public_args={"contract_type"})
        def review_contract(self, contract_type: str, participants: list[str]) -> None:
            pass

    class TrimmedPlugin:
        @hookimpl
        def review_contract(self, contract_type: str) -> str:
            return contract_type

    pm.add_hookspecs(Hooks)
    pm.register(TrimmedPlugin())

    assert pm.hook.review_contract(
        contract_type="lease", participants=["landlord", "tenant"]
    ) == ["lease"]


def test_call_extra_enforces_public_arguments_for_temporary_external_impl() -> None:
    pm = make_manager()

    def temporary_impl(contract_type: str, participants: list[str]) -> None:
        pass

    with pytest.raises(HookCallError, match="participants"):
        pm.hook.review_contract.call_extra(
            [temporary_impl],
            {
                "contract_type": "purchase",
                "participants": ["buyer", "seller"],
                "review_notes": "awaiting classification review",
            },
        )
