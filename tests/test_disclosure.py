from __future__ import annotations

import asyncio
from contextlib import aclosing

import pytest
from jinja2 import DictLoader
from jinja2.sandbox import DisclosureDenied
from jinja2.sandbox import DisclosureScope
from jinja2.sandbox import SandboxedEnvironment

REPORT_TEMPLATE = """\
REPORT:{{ report_id }}
{% block approved %}[BLOCK_SECRET:{{ report_id }}]{% endblock %}
{% include "internal_report.html" with context %}
{% macro approved_macro(label) %}[MACRO_SECRET:{{ label }}]{% endmacro %}
{{ approved_macro("macro-value") }}
{{ gate() }}
END_REPORT:{{ report_id }}
"""

INTERNAL_TEMPLATE = "[INCLUDE_SECRET:{{ report_id }}]"


def make_environment(*, enable_async: bool = False) -> SandboxedEnvironment:
    return SandboxedEnvironment(
        loader=DictLoader(
            {
                "report.html": REPORT_TEMPLATE,
                "internal_report.html": INTERNAL_TEMPLATE,
            }
        ),
        enable_async=enable_async,
    )


def approved_grants(approved: bool) -> dict[str, object]:
    def condition(context: object, resource: str) -> bool:
        return approved

    return {
        "block:approved": condition,
        "include:internal_report.html": condition,
        "macro:approved_macro": condition,
    }


def test_disclosure_scope_allows_each_managed_construct() -> None:
    env = make_environment()
    template = env.get_template("report.html")

    with env.disclosure_scope(approved_grants(True), name="approved") as scope:
        text = template.render(report_id="r1", gate=lambda: "GATE")

    assert "REPORT:r1" in text
    assert "[BLOCK_SECRET:r1]" in text
    assert "[INCLUDE_SECRET:r1]" in text
    assert "[MACRO_SECRET:macro-value]" in text
    assert "GATE" in text
    assert scope.released is True
    assert scope.release_count == 1
    assert env.current_disclosure_scope() is None


def test_without_scope_preserves_sandbox_behavior() -> None:
    env = make_environment()
    text = env.get_template("report.html").render(report_id="r0", gate=lambda: "GATE")

    assert "[BLOCK_SECRET:r0]" in text
    assert "[INCLUDE_SECRET:r0]" in text
    assert "[MACRO_SECRET:macro-value]" in text


def test_bare_selector_and_released_scope_are_safe() -> None:
    scope = DisclosureScope({"approved": True}, name="bare-selector")
    assert scope.permits("block:approved") is True

    scope.release()
    assert scope.released is True
    assert scope.permits("block:approved") is False

    with pytest.raises(RuntimeError, match="has been released"):
        scope.__enter__()


@pytest.mark.parametrize(
    ("resource", "grant"),
    [
        ("block:approved", {"block:approved": False}),
        (
            "include:internal_report.html",
            {
                "block:approved": True,
                "include:internal_report.html": False,
            },
        ),
        (
            "macro:approved_macro",
            {
                "block:approved": True,
                "include:internal_report.html": True,
                "macro:approved_macro": False,
            },
        ),
    ],
)
def test_disclosure_scope_denies_construct(resource: str, grant: dict) -> None:
    env = make_environment()
    template = env.get_template("report.html")

    with env.disclosure_scope(grant, name="denied"):
        with pytest.raises(DisclosureDenied) as exc_info:
            template.render(report_id="r2", gate=lambda: "GATE")

    assert exc_info.value.resource == resource
    assert env.current_disclosure_scope() is None


def test_wildcard_policy_can_deny_macro_only() -> None:
    env = make_environment()
    template = env.get_template("report.html")

    def policy(context: object, resource: str) -> bool:
        return resource != "macro:approved_macro"

    with DisclosureScope(policy=policy, name="macro-only"):
        with pytest.raises(DisclosureDenied, match="macro:approved_macro"):
            template.render(report_id="r3", gate=lambda: "GATE")


async def _render_stream(
    env: SandboxedEnvironment,
    report_id: str,
    approved: bool,
    gate: object,
    sink: dict[str, object],
    release_event: asyncio.Event,
) -> str:
    scope = env.disclosure_scope(
        approved_grants(approved),
        name=f"report-{report_id}",
        on_release=lambda released_scope: release_event.set(),
    )
    sink["scope"] = scope
    chunks: list[str] = []
    sink["chunks"] = chunks

    try:
        async with (
            scope,
            aclosing(
                env.get_template("report.html").generate_async(
                    report_id=report_id,
                    gate=gate,
                )
            ) as stream,
        ):
            sink["active_scope"] = env.current_disclosure_scope()
            async for chunk in stream:
                chunks.append(chunk)
        text = "".join(chunks)
        sink["text"] = text
        return text
    except asyncio.CancelledError:
        sink["partial"] = "".join(chunks)
        raise


class _Gate:
    def __init__(self, name: str) -> None:
        self.name = name
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.calls = 0

    async def __call__(self) -> str:
        self.calls += 1
        self.started.set()
        await self.release.wait()
        return f"GATE:{self.name}"


def test_parallel_async_renders_cancel_and_release() -> None:
    async def scenario() -> None:
        env = make_environment(enable_async=True)
        template = env.get_template("report.html")
        assert template.environment is env

        completed_gate = _Gate("completed")
        canceled_gate = _Gate("canceled")
        completed_release = asyncio.Event()
        canceled_release = asyncio.Event()
        completed_sink: dict[str, object] = {}
        canceled_sink: dict[str, object] = {}

        completed_task = asyncio.create_task(
            _render_stream(
                env,
                "completed",
                True,
                completed_gate,
                completed_sink,
                completed_release,
            )
        )
        canceled_task = asyncio.create_task(
            _render_stream(
                env,
                "canceled",
                True,
                canceled_gate,
                canceled_sink,
                canceled_release,
            )
        )

        await asyncio.wait_for(canceled_gate.started.wait(), timeout=2)
        await asyncio.wait_for(completed_gate.started.wait(), timeout=2)

        canceled_task.cancel()
        canceled_result = await asyncio.gather(canceled_task, return_exceptions=True)
        assert isinstance(canceled_result[0], asyncio.CancelledError)

        canceled_scope = canceled_sink["scope"]
        assert isinstance(canceled_scope, DisclosureScope)
        assert canceled_scope.released is True
        assert canceled_scope.release_count == 1
        assert canceled_scope.check_count == 3
        assert canceled_scope.deny_count == 0
        assert canceled_sink["active_scope"] is canceled_scope
        assert canceled_release.is_set()
        assert env.current_disclosure_scope() is None

        completed_gate.release.set()
        completed_text = await asyncio.wait_for(completed_task, timeout=2)

        completed_scope = completed_sink["scope"]
        assert isinstance(completed_scope, DisclosureScope)
        assert completed_scope.released is True
        assert completed_scope.release_count == 1
        assert completed_scope.check_count == 3
        assert completed_scope.deny_count == 0
        assert completed_sink["active_scope"] is completed_scope
        assert completed_release.is_set()
        assert env.current_disclosure_scope() is None

        assert "REPORT:completed" in completed_text
        assert "[BLOCK_SECRET:completed]" in completed_text
        assert "[INCLUDE_SECRET:completed]" in completed_text
        assert "[MACRO_SECRET:macro-value]" in completed_text
        assert "GATE:completed" in completed_text
        assert "END_REPORT:completed" in completed_text

        canceled_partial = canceled_sink["partial"]
        assert isinstance(canceled_partial, str)
        assert "REPORT:canceled" in canceled_partial
        assert canceled_gate.calls == 1

        # The canceled authorization is gone.  A later report on the same
        # reused environment starts with a fresh, non-approved scope.
        next_gate = _Gate("next")
        next_release = asyncio.Event()
        next_sink: dict[str, object] = {}
        next_gate.release.set()
        with pytest.raises(DisclosureDenied) as exc_info:
            await _render_stream(
                env,
                "next",
                False,
                next_gate,
                next_sink,
                next_release,
            )
        assert exc_info.value.resource == "block:approved"
        next_scope = next_sink["scope"]
        assert isinstance(next_scope, DisclosureScope)
        assert next_scope.released is True
        assert next_scope.check_count == 1
        assert next_scope.deny_count == 1
        assert next_release.is_set()
        assert env.current_disclosure_scope() is None

    asyncio.run(scenario())
