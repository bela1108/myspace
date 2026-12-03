"""Tests for the on-demand plugin inventory and audit history."""

from __future__ import annotations

import pytest

from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager
from pluggy import PluginState


hookspec = HookspecMarker("example")
hookimpl = HookimplMarker("example")


class Hooks:
    @hookspec
    def alpha(self, arg: int) -> int: ...

    @hookspec
    def beta(self, arg: int) -> int: ...


def test_inventory_only_marks_really_callable_plugins(pm: PluginManager) -> None:
    pm.add_hookspecs(Hooks)

    class CallablePlugin:
        @hookimpl
        def alpha(self, arg: int) -> int:
            return arg + 1

    class MissingSpecPlugin:
        @hookimpl
        def missing(self, arg: int) -> int:
            return arg + 2

    class EmptyPlugin:
        pass

    callable_plugin = CallablePlugin()
    missing_plugin = MissingSpecPlugin()
    empty_plugin = EmptyPlugin()
    pm.register(callable_plugin, "callable")
    pm.register(missing_plugin, "missing")
    pm.register(empty_plugin, "empty")

    inventory = pm.plugin_inventory()

    assert inventory["callable"].state is PluginState.CALLABLE
    assert inventory["callable"].callable
    assert inventory["callable"].hook_names == ("alpha",)
    assert inventory["callable"].callable_hooks == ("alpha",)
    assert inventory["callable"].missing_hookspecs == ()

    assert inventory["missing"].state is PluginState.MISSING_HOOKSPEC
    assert inventory["missing"].reason == "missing_hookspec"
    assert inventory["missing"].missing_hookspecs == ("missing",)
    assert not inventory["missing"].callable

    assert inventory["empty"].state is PluginState.NO_HOOKS
    assert not inventory["empty"].callable

    # Non-callable registrations stay visible, but only truly callable plugins
    # are reported by the callable-only views.
    assert inventory.callable_names == {"callable"}
    assert inventory.callable_plugins == {callable_plugin}
    assert pm.get_callable_plugins() == {callable_plugin}
    assert pm.list_callable_plugins() == [callable_plugin]

    # The inventory methods also expose the states in dedicated views.
    assert inventory.missing_hookspec()[0].name == "missing"
    assert len(inventory.callable()) == 1


def test_inventory_distinguishes_blocked_and_explicitly_unregistered(
    pm: PluginManager,
) -> None:
    pm.add_hookspecs(Hooks)

    class Plugin:
        @hookimpl
        def alpha(self, arg: int) -> int:
            return arg + 1

    plugin = Plugin()
    pm.register(plugin, "withdrawn")
    assert pm.unregister(name="withdrawn") is plugin

    explanation = pm.explain_plugin("withdrawn")
    assert explanation.state is PluginState.UNREGISTERED
    assert explanation.reason == "unregistered"
    assert not explanation.callable
    assert pm.why_plugin_unavailable("withdrawn") == "unregistered"

    pm.set_blocked("blocked")
    assert pm.register(Plugin(), "blocked") is None
    blocked = pm.explain_plugin("blocked")
    assert blocked.state is PluginState.BLOCKED
    assert blocked.reason == "blocked"
    assert not blocked.callable
    assert pm.why_unavailable("blocked") == "blocked"
    assert [event.kind for event in blocked.history] == [
        "blocked",
        "register_blocked",
    ]

    # Blocking an already registered plugin removes it and ties the block to
    # that registration's stable id.
    pm.register(plugin, "blocked-active")
    old_explanation = pm.explain_plugin("blocked-active")
    old_id = old_explanation.registration_id
    assert old_id is not None
    pm.set_blocked("blocked-active")
    active_blocked = pm.explain_plugin("blocked-active")
    assert active_blocked.state is PluginState.BLOCKED
    assert active_blocked.current is not None
    assert active_blocked.current.plugin is plugin
    assert active_blocked.current.ended_reason == "blocked"
    assert [event.kind for event in active_blocked.history] == [
        "registered",
        "blocked",
    ]
    assert "unregistered" not in {
        event.kind for event in active_blocked.history
    }
    assert active_blocked.history[-1].registration_id == old_id

    assert pm.unblock("blocked-active")
    after_unblock = pm.explain_plugin("blocked-active")
    assert after_unblock.state is PluginState.UNREGISTERED
    assert after_unblock.history[-1].kind == "unblocked"


def test_missing_hookspec_is_explained_and_resolved_later(
    pm: PluginManager,
) -> None:
    class Plugin:
        @hookimpl
        def beta(self, arg: int) -> int:
            return arg * 2

    plugin = Plugin()
    pm.register(plugin, "late-spec")
    before = pm.explain_plugin("late-spec")
    assert before.state is PluginState.MISSING_HOOKSPEC
    assert before.missing_hookspecs == ("beta",)
    assert before.callable_hooks == ()
    assert before.current is not None
    registration_id = before.registration_id
    assert registration_id is not None

    pm.add_hookspecs(Hooks)
    after = pm.explain_plugin("late-spec")
    assert after.state is PluginState.CALLABLE
    assert after.callable
    assert after.callable_hooks == ("beta",)
    assert after.last_unavailable_reason == "missing_hookspec"

    spec_events = [
        event for event in after.history if event.kind == "hookspec_registered"
    ]
    assert len(spec_events) == 1
    assert spec_events[0].hook_name == "beta"
    assert spec_events[0].registration_id == registration_id
    assert pm.hook.beta(arg=3) == [6]


def test_name_reuse_links_records_and_explains_last_reason(
    pm: PluginManager,
) -> None:
    pm.add_hookspecs(Hooks)

    class FirstPlugin:
        @hookimpl
        def alpha(self, arg: int) -> int:
            return arg + 10

    class SecondPlugin:
        @hookimpl
        def alpha(self, arg: int) -> int:
            return arg + 20

    first = FirstPlugin()
    second = SecondPlugin()
    pm.register(first, "reused")
    first_id = pm.explain_plugin("reused").registration_id
    assert first_id is not None

    pm.unregister(name="reused")
    withdrawn = pm.plugin_inventory()["reused"]
    assert withdrawn.state is PluginState.UNREGISTERED
    assert withdrawn.registration_id == first_id

    pm.register(second, "reused")
    inventory = pm.plugin_inventory()
    current = inventory["reused"]
    second_id = current.registration_id
    assert second_id is not None and second_id != first_id

    assert current.state is PluginState.CALLABLE
    assert current.plugin is second
    assert current.replaces == first_id
    assert current.token == f"reused#{second_id}"
    assert pm.hook.alpha(arg=1) == [21]

    historical = [record for record in inventory.entries if record.name == "reused"]
    assert len(historical) == 2
    replaced = historical[0]
    assert replaced.state is PluginState.REPLACED
    assert replaced.plugin is first
    assert replaced.registration_id == first_id
    assert replaced.replaced_by == second_id
    assert inventory.replaced()[0].registration_id == first_id

    explanation = inventory.explain("reused")
    assert explanation.callable
    assert explanation.registration_id == second_id
    assert explanation.current is current
    assert [event.kind for event in explanation.history] == [
        "registered",
        "unregistered",
        "replaced",
        "registered",
    ]
    assert [event.registration_id for event in explanation.history] == [
        first_id,
        first_id,
        first_id,
        second_id,
    ]
    assert explanation.history[-1].previous_registration_id == first_id
    assert explanation.last_unavailable_reason == "unregistered"
    assert pm.last_unavailable_reason("reused") == "unregistered"


def test_blocked_name_reuse_is_linked_across_the_block(
    pm: PluginManager,
) -> None:
    pm.add_hookspecs(Hooks)

    class Plugin:
        @hookimpl
        def alpha(self, arg: int) -> int:
            return arg

    first = Plugin()
    second = Plugin()
    pm.register(first, "p")
    first_id = pm.explain_plugin("p").registration_id
    pm.set_blocked("p")
    pm.unblock("p")
    pm.register(second, "p")

    inventory = pm.plugin_inventory()
    assert inventory["p"].callable
    assert inventory["p"].replaces == first_id
    assert inventory.replaced()[0].replaced_by == inventory["p"].registration_id
    assert [event.kind for event in pm.plugin_history("p")] == [
        "registered",
        "blocked",
        "unblocked",
        "replaced",
        "registered",
    ]
    assert pm.explain_plugin("p").last_unavailable_reason == "blocked"


def test_regular_hook_calls_do_not_build_the_inventory(
    pm: PluginManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    pm.add_hookspecs(Hooks)

    class Plugin:
        @hookimpl
        def alpha(self, arg: int) -> int:
            return arg + 1

    plugin = Plugin()
    pm.register(plugin, "p")

    def fail() -> None:
        raise AssertionError("regular hook calls must not build an inventory")

    monkeypatch.setattr(pm, "_build_plugin_inventory", fail)
    assert pm.hook.alpha(arg=1) == [2]
    assert pm.hook.alpha(arg=2) == [3]
    pm.register(Plugin(), "other")
    pm.unregister(name="other")


def test_inventory_aliases_and_unknown_name(pm: PluginManager) -> None:
    pm.add_hookspecs(Hooks)

    class Plugin:
        @hookimpl
        def alpha(self, arg: int) -> int:
            return arg

    plugin = Plugin()
    pm.register(plugin, "p")

    assert pm.get_plugin_inventory()["p"].plugin is plugin
    assert pm.plugin_audit()["p"].state is PluginState.CALLABLE
    assert pm.list_plugin_inventory()[0].name == "p"
    assert pm.get_plugin_state("p") is PluginState.CALLABLE
    assert pm.get_plugin_record("p") is not None
    assert pm.list_callable_plugin_records()[0].plugin is plugin
    assert pm.get_plugin_explanation("p").callable
    assert pm.explain("p").callable

    unknown = pm.explain_plugin("never-seen")
    assert unknown.state is PluginState.UNKNOWN
    assert unknown.reason == "unknown"
    assert not unknown.callable
    assert unknown.current is None
    assert unknown.history == ()
    assert pm.get_plugin_record("never-seen") is None


def test_registration_failure_does_not_leave_history(pm: PluginManager) -> None:
    pm.add_hookspecs(Hooks)

    class InvalidPlugin:
        @hookimpl
        def alpha(self, unknown_argument: int) -> int:
            return unknown_argument

    with pytest.raises(Exception):
        pm.register(InvalidPlugin(), "invalid")
    assert pm.plugin_inventory().events == ()
    assert pm.plugin_inventory().names() == []
