from types import MappingProxyType

import pytest
from jinja2 import DisclosureLimitExceeded
from jinja2 import DisclosureMeter
from jinja2 import Environment
from jinja2 import Sensitive


def test_default_environment_is_unchanged():
    template = "{{ a }} {{ b }}"
    env = Environment()
    assert env.from_string(template).render(a=1, b=2) == "1 2"

    # A plain environment still renders values marked for another environment.
    marked = Sensitive("secret", source="one")
    assert env.from_string("{{ value }}").render(value=marked) == "secret"


def test_repeated_source_and_distinct_sources_are_counted_separately():
    meter = DisclosureMeter(limit=2, after_limit="continue", boundary="<limit>")
    env = Environment(disclosure=meter)
    template = env.from_string("{{ a }},{{ a }},{{ b }},{{ c }},{{ plain }}")
    rv = template.render(
        a=Sensitive("A", source="a"),
        b=Sensitive("B", source="b"),
        c=Sensitive("C", source="c"),
        plain="P",
    )

    # A repeated display of ``a`` does not consume a second slot.  ``c`` is a
    # new source, so it is replaced by the boundary while ordinary text remains.
    assert rv == "A,A,B,<limit>,P"


def test_truncate_returns_delivered_prefix():
    meter = DisclosureMeter(limit=2, after_limit="truncate", boundary="<limit>")
    env = Environment(disclosure=meter)
    template = env.from_string("A {{ a }} B {{ b }} C {{ c }} D")
    rv = template.render(
        a=Sensitive("one", source="a"),
        b=Sensitive("two", source="b"),
        c=Sensitive("three", source="c"),
    )

    assert rv == "A one B two C <limit>"


def test_generate_matches_render_prefix():
    meter = DisclosureMeter(limit=2, after_limit="truncate", boundary="<limit>")
    env = Environment(disclosure=meter)
    template = env.from_string("A {{ a }} B {{ b }} C {{ c }} D")
    values = {
        "a": Sensitive("one", source="a"),
        "b": Sensitive("two", source="b"),
        "c": Sensitive("three", source="c"),
    }

    chunks = list(template.generate(**values))
    assert "".join(chunks) == template.render(**values)


def test_macro_loop_fragments_and_repeated_source():
    meter = DisclosureMeter(limit=1, after_limit="truncate", boundary="<limit>")
    env = Environment(disclosure=meter)
    template = env.from_string(
        "{% macro row(v) %}<{{ v }}|{{ v }}>{% endmacro %}"
        "{% for x in xs %}{{ row(x) }}{% endfor %}"
    )
    xs = [Sensitive("one", source="one"), Sensitive("two", source="two")]

    # Both fragments in the first macro invocation belong to one source.
    # The second item is a new source and stops at the boundary.
    assert template.render(xs=xs) == "<one|one><<limit>"
    chunks = list(template.generate(xs=xs))
    assert chunks == ["<one|one>", "<<limit>"]


def test_declared_sensitive_fields_and_readonly_input():
    meter = DisclosureMeter(
        limit=1,
        after_limit="truncate",
        boundary="<limit>",
        sensitive_fields={"ssn", "phone"},
    )
    env = Environment(disclosure=meter)
    template = env.from_string(
        "{{ user.ssn }} / {{ user.ssn }} / {{ user.phone }} / {{ name }}"
    )
    user = MappingProxyType({"ssn": "123", "phone": "555"})

    assert template.render(user=user, name="N") == "123 / 123 / <limit>"


def test_after_limit_continue_keeps_ordinary_text():
    meter = DisclosureMeter(
        limit=1,
        after_limit="continue",
        boundary="<limit>",
        sensitive_fields={"ssn", "phone"},
    )
    env = Environment(disclosure=meter)
    template = env.from_string(
        "{{ user.ssn }} / {{ user.ssn }} / {{ user.phone }} / {{ name }}"
    )

    assert template.render(user={"ssn": "123", "phone": "555"}, name="N") == (
        "123 / 123 / <limit> / N"
    )


def test_attribute_alias_keeps_source_identity():
    meter = DisclosureMeter(
        limit=1,
        after_limit="truncate",
        boundary="<limit>",
        sensitive_fields={"ssn"},
    )
    env = Environment(disclosure=meter)
    template = env.from_string(
        "{{ user.ssn }} / {% set alias = user.ssn %}{{ alias }} / {{ other.ssn }}"
    )

    # The alias is the same source.  A different object's ``ssn`` is a new
    # source even though the field name is identical.
    assert template.render(user={"ssn": "A"}, other={"ssn": "B"}) == ("A / A / <limit>")


def test_after_limit_raise_reports_without_value():
    meter = DisclosureMeter(limit=1, after_limit="raise")
    env = Environment(disclosure=meter)

    with pytest.raises(DisclosureLimitExceeded) as exc_info:
        env.from_string("{{ a }}{{ b }}").render(
            a=Sensitive("first", source="a"),
            b=Sensitive("second", source="b"),
        )

    message = str(exc_info.value)
    assert "disclosure limit of 1" in message
    assert "first" not in message
    assert "second" not in message


def test_renders_do_not_share_state():
    meter = DisclosureMeter(limit=1, after_limit="truncate", boundary="<limit>")
    env = Environment(disclosure=meter)
    template = env.from_string("{{ a }}{{ b }}")

    first = template.render(a=Sensitive("A", source="a"), b=Sensitive("B", source="b"))
    second = template.render(a=Sensitive("C", source="a"), b=Sensitive("D", source="b"))

    assert first == "A<limit>"
    assert second == "C<limit>"


def test_autoescape_keeps_boundary_and_escape_behavior():
    meter = DisclosureMeter(limit=1, after_limit="truncate", boundary="[limit]")
    env = Environment(disclosure=meter, autoescape=True)
    template = env.from_string("{{ a }}{{ b }}")

    assert (
        template.render(
            a=Sensitive("<first>", source="a"), b=Sensitive("<second>", source="b")
        )
        == "&lt;first&gt;[limit]"
    )


def test_sync_and_async_rendering_agree(run_async_fn):
    meter = DisclosureMeter(limit=1, after_limit="truncate", boundary="<limit>")
    env = Environment(disclosure=meter, enable_async=True)
    template = env.from_string(
        "{% macro row(v) %}<{{ v }}|{{ v }}>{% endmacro %}"
        "{% for x in xs %}{{ row(x) }}{% endfor %}"
    )
    xs = [Sensitive("one", source="one"), Sensitive("two", source="two")]

    async def main() -> tuple[str, list[str]]:
        rendered = await template.render_async(xs=xs)
        chunks = [chunk async for chunk in template.generate_async(xs=xs)]
        return rendered, chunks

    rendered, chunks = run_async_fn(main)

    # Compare with a fresh synchronous render (and its own fresh session).
    assert rendered == "<one|one><<limit>"
    assert chunks == ["<one|one>", "<<limit>"]


def test_async_generate_after_limit_continue():
    meter = DisclosureMeter(
        limit=1,
        after_limit="continue",
        boundary="<limit>",
        sensitive_fields={"ssn", "phone"},
    )
    env = Environment(disclosure=meter, enable_async=True)
    template = env.from_string("{{ ssn }} / {{ phone }} / {{ name }}")

    async def main() -> str:
        return "".join(
            [
                chunk
                async for chunk in template.generate_async(
                    ssn="123", phone="555", name="N"
                )
            ]
        )

    assert asyncio_run(main) == "123 / <limit> / N"


def asyncio_run(main):
    import asyncio

    return asyncio.run(main())
