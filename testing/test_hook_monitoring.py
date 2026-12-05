from __future__ import annotations

from collections.abc import Generator
from typing import Any

import pytest

from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager
from pluggy import Result


hookspec = HookspecMarker("example")
hookimpl = HookimplMarker("example")


class CaseError(RuntimeError):
    """An approval failure tied to one business case number."""


def make_pm() -> PluginManager:
    class Api:
        @hookspec
        def decide(self, case_id: str) -> object: ...  # pragma: no cover

    pm = PluginManager("example")
    pm.add_hookspecs(Api)
    return pm


def test_monitoring_sees_wrapper_enter_exit_and_normal_impl() -> None:
    pm = make_pm()
    events: list[tuple[Any, ...]] = []

    class Normal:
        @hookimpl
        def decide(self, case_id: str) -> str:
            events.append(("normal", case_id))
            return f"draft:{case_id}"

    class Wrapper:
        @hookimpl(wrapper=True)
        def decide(self, case_id: str) -> Generator[None, list[str], list[str]]:
            events.append(("wrapper-enter", case_id))
            result = yield
            events.append(("wrapper-exit", case_id, result))
            return result

    pm.register(Normal())
    pm.register(Wrapper())

    def before(
        hook_name: str, hook_impls: list[Any], kwargs: dict[str, Any]
    ) -> None:
        events.append(("monitor-before", hook_name, kwargs["case_id"]))

    def after(
        outcome: Result[object],
        hook_name: str,
        hook_impls: list[Any],
        kwargs: dict[str, Any],
    ) -> None:
        events.append(
            ("monitor-after", hook_name, kwargs["case_id"], outcome.get_result())
        )

    undo = pm.add_hookcall_monitoring(before, after)
    try:
        assert pm.hook.decide(case_id="A") == ["draft:A"]
    finally:
        undo()

    assert events == [
        ("monitor-before", "decide", "A"),
        ("wrapper-enter", "A"),
        ("normal", "A"),
        ("wrapper-exit", "A", ["draft:A"]),
        ("monitor-after", "decide", "A", ["draft:A"]),
    ]


@pytest.mark.parametrize("style", ["hookwrapper", "wrapper"])
def test_wrapper_can_replace_result_but_monitoring_only_observes(
    style: str,
) -> None:
    pm = make_pm()
    observed: list[object] = []

    class Normal:
        @hookimpl
        def decide(self, case_id: str) -> str:
            return f"draft:{case_id}"

    class Approver:
        if style == "hookwrapper":

            @hookimpl(hookwrapper=True)
            def decide(self, case_id: str) -> Generator[None, Result[object], None]:
                outcome = yield
                assert outcome.get_result() == [f"draft:{case_id}"]
                outcome.force_result(f"approved:{case_id}")

        else:

            @hookimpl(wrapper=True)
            def decide(
                self, case_id: str
            ) -> Generator[None, list[str], str]:
                result = yield
                assert result == [f"draft:{case_id}"]
                return f"approved:{case_id}"

    pm.register(Normal())
    pm.register(Approver())

    def after(outcome: Result[object], *args: object) -> None:
        observed.append(outcome.get_result())

    undo = pm.add_hookcall_monitoring(lambda *args: None, after)
    try:
        assert pm.hook.decide(case_id="A") == "approved:A"
    finally:
        undo()

    assert observed == ["approved:A"]


def test_monitoring_cannot_change_result_arguments_or_payload() -> None:
    pm = make_pm()
    seen_in_normal: list[str] = []
    monitor_saw: list[dict[str, str]] = []

    class Normal:
        @hookimpl
        def decide(self, case_id: str) -> dict[str, str]:
            seen_in_normal.append(case_id)
            return {"status": "approved", "case_id": case_id}

    pm.register(Normal())

    def before(
        hook_name: str, hook_impls: list[Any], kwargs: dict[str, Any]
    ) -> None:
        # The observer may edit its own copy, but the implementation must not
        # see the changed case number.
        kwargs["case_id"] = "tampered"

    def after(
        outcome: Result[object],
        hook_name: str,
        hook_impls: list[Any],
        kwargs: dict[str, Any],
    ) -> None:
        assert kwargs["case_id"] == "tampered"
        result = outcome.get_result()[0]
        assert result == {"status": "approved", "case_id": "A"}
        monitor_saw.append(dict(result))
        result["status"] = "rejected"
        result["case_id"] = "tampered"
        outcome.force_result({"status": "rejected", "case_id": "tampered"})
        assert outcome.get_result() == {"status": "rejected", "case_id": "tampered"}

    undo = pm.add_hookcall_monitoring(before, after)
    try:
        result = pm.hook.decide(case_id="A")
    finally:
        undo()

    # The monitoring callback saw and mutated only its public snapshot.
    assert seen_in_normal == ["A"]
    assert monitor_saw == [{"status": "approved", "case_id": "A"}]
    assert result == [{"status": "approved", "case_id": "A"}]


def test_monitoring_cannot_force_exception_on_live_call() -> None:
    pm = make_pm()

    class Normal:
        @hookimpl
        def decide(self, case_id: str) -> str:
            return f"approved:{case_id}"

    pm.register(Normal())

    def after(outcome: Result[object], *args: object) -> None:
        outcome.force_exception(CaseError("observer failure"))
        assert isinstance(outcome.exception, CaseError)

    undo = pm.add_hookcall_monitoring(lambda *args: None, after)
    try:
        assert pm.hook.decide(case_id="A") == ["approved:A"]
    finally:
        undo()


def test_wrapper_exception_reaches_monitoring_and_caller() -> None:
    pm = make_pm()
    events: list[object] = []

    class Normal:
        @hookimpl
        def decide(self, case_id: str) -> str:
            events.append(("normal", case_id))
            raise CaseError(case_id)

    class Wrapper:
        @hookimpl(wrapper=True)
        def decide(self, case_id: str) -> Generator[None, list[str], list[str]]:
            events.append(("wrapper-enter", case_id))
            try:
                result = yield
            except CaseError as exc:
                events.append(("wrapper-caught", exc.args[0]))
                raise
            else:  # pragma: no cover - the normal implementation raises
                return result

    pm.register(Normal())
    pm.register(Wrapper())

    def after(outcome: Result[object], *args: object) -> None:
        assert outcome.exception is not None
        events.append(("monitor-after", type(outcome.exception).__name__))

    undo = pm.add_hookcall_monitoring(lambda *args: None, after)
    try:
        with pytest.raises(CaseError, match="A"):
            pm.hook.decide(case_id="A")
    finally:
        undo()

    assert events == [
        ("wrapper-enter", "A"),
        ("normal", "A"),
        ("wrapper-caught", "A"),
        ("monitor-after", "CaseError"),
    ]


def test_firstresult_keeps_scalar_shape_and_approver_result() -> None:
    pm = make_pm()
    observed: list[object] = []

    class Api:
        @hookspec(firstresult=True)
        def decide(self, case_id: str) -> object: ...  # pragma: no cover

    pm = PluginManager("example")
    pm.add_hookspecs(Api)

    class Normal:
        @hookimpl
        def decide(self, case_id: str) -> str:
            return f"draft:{case_id}"

    class Wrapper:
        @hookimpl(wrapper=True)
        def decide(self, case_id: str) -> Generator[None, str, str]:
            result = yield
            return f"approved:{result}"

    pm.register(Normal())
    pm.register(Wrapper())

    def after(outcome: Result[object], *args: object) -> None:
        observed.append(outcome.get_result())

    undo = pm.add_hookcall_monitoring(lambda *args: None, after)
    try:
        assert pm.hook.decide(case_id="A") == "approved:draft:A"
    finally:
        undo()

    assert observed == ["approved:draft:A"]


def test_authorized_wrapper_sees_live_list_monitor_sees_snapshot() -> None:
    pm = make_pm()
    live_results: list[list[str]] = []
    monitored_results: list[list[str]] = []

    class First:
        @hookimpl
        def decide(self, case_id: str) -> str:
            return f"first:{case_id}"

    class Second:
        @hookimpl
        def decide(self, case_id: str) -> str:
            return f"second:{case_id}"

    class Approver:
        @hookimpl(hookwrapper=True)
        def decide(self, case_id: str) -> Generator[None, Result[object], None]:
            outcome = yield
            result = outcome.get_result()
            live_results.append(result)
            result.append(f"approved:{case_id}")
            outcome.force_result(result)

    pm.register(First())
    pm.register(Second())
    pm.register(Approver())

    def after(outcome: Result[object], *args: object) -> None:
        result = outcome.get_result()
        monitored_results.append(result)
        assert "approved:A" in result

    undo = pm.add_hookcall_monitoring(lambda *args: None, after)
    try:
        result = pm.hook.decide(case_id="A")
    finally:
        undo()

    assert result == ["second:A", "first:A", "approved:A"]
    assert live_results == [["second:A", "first:A", "approved:A"]]
    assert monitored_results == [["second:A", "first:A", "approved:A"]]
    # The monitor sees an equal snapshot, not the live list the wrapper owned.
    assert monitored_results[0] is not live_results[0]


@pytest.mark.parametrize("fails", [False, True])
def test_stats_observation_is_stable_across_case_numbers(fails: bool) -> None:
    """Same completion status, different case numbers: same public record."""
    pm = make_pm()
    records: list[tuple[str, dict[str, object], tuple[str, ...]]] = []
    returned: list[object] = []

    class Normal:
        @hookimpl
        def decide(self, case_id: str) -> str:
            if fails:
                raise CaseError(case_id)
            return f"approved:{case_id}"

    class Approver:
        @hookimpl(wrapper=True)
        def decide(self, case_id: str) -> Generator[None, list[str], list[str]]:
            try:
                result = yield
            except CaseError as exc:
                # The approval side still gets the exact case-specific failure.
                returned.append(exc.args[0])
                raise
            else:
                returned.append(result[0])
                return result

    pm.register(Normal())
    pm.register(Approver())

    def after(
        outcome: Result[object],
        hook_name: str,
        hook_impls: list[Any],
        kwargs: dict[str, Any],
    ) -> None:
        records.append(
            (
                hook_name,
                outcome.public,
                tuple(impl.plugin_name for impl in hook_impls),
            )
        )

    undo = pm.add_hookcall_monitoring(lambda *args: None, after)
    try:
        for case_id in ("A", "B"):
            if fails:
                with pytest.raises(CaseError, match=case_id):
                    pm.hook.decide(case_id=case_id)
            else:
                pm.hook.decide(case_id=case_id)
    finally:
        undo()

    assert records[0] == records[1]
    assert returned == (["A", "B"] if fails else ["approved:A", "approved:B"])


def test_stacked_monitoring_layers_do_not_leak_changes() -> None:
    pm = make_pm()
    inner_seen: list[object] = []
    outer_seen: list[object] = []

    class Normal:
        @hookimpl
        def decide(self, case_id: str) -> str:
            return f"approved:{case_id}"

    pm.register(Normal())

    def after_inner(outcome: Result[object], *args: object) -> None:
        inner_seen.append(outcome.get_result())
        outcome.force_result("inner-tampered")

    def after_outer(outcome: Result[object], *args: object) -> None:
        outer_seen.append(outcome.get_result())
        outcome.force_result("outer-tampered")

    undo_inner = pm.add_hookcall_monitoring(lambda *args: None, after_inner)
    undo_outer = pm.add_hookcall_monitoring(lambda *args: None, after_outer)
    try:
        assert pm.hook.decide(case_id="A") == ["approved:A"]
    finally:
        undo_outer()
        undo_inner()

    assert inner_seen == [["approved:A"]]
    assert outer_seen == [["approved:A"]]
