import pytest
from jinja2 import BlockAccessDenied
from jinja2 import DictLoader
from jinja2 import Environment
from jinja2.bccache import BytecodeCache

REPORT = (
    "REPORT\n"
    '{% block executive_summary requires "internal" %}'
    "INTERNAL EXECUTIVE SUMMARY{% endblock %}\n"
    "{% block customer_content %}BASE CONTENT{% endblock %}\n"
)

PUBLIC_REPORT = """{% extends "base.html" %}
{% block executive_summary %}Customer-safe summary{% endblock %}
{% block customer_content %}Public custom block{% endblock %}
"""

INTERNAL_REPORT = """{% extends "base.html" %}
{% block customer_content %}Internal custom block{% endblock %}
"""

SUPER_REPORT = """{% extends "base.html" %}
{% block executive_summary %}{{ super() }}{% endblock %}
"""


def test_public_and_internal_inheritance_chains():
    loader = DictLoader(
        {
            "base.html": REPORT,
            "public/report.html": PUBLIC_REPORT,
            "internal/report.html": INTERNAL_REPORT,
        }
    )
    public_env = Environment(loader=loader)
    internal_env = Environment(
        loader=loader,
        capabilities={"internal"},
    )

    assert public_env.get_template("public/report.html").render() == (
        "REPORT\nCustomer-safe summary\nPublic custom block"
    )
    assert internal_env.get_template("internal/report.html").render() == (
        "REPORT\nINTERNAL EXECUTIVE SUMMARY\nInternal custom block"
    )

    # Rendering the base without an override must not expose the summary.
    with pytest.raises(BlockAccessDenied, match="executive_summary"):
        public_env.get_template("base.html").render()


def test_super_cannot_reach_restricted_parent_content():
    loader = DictLoader({"base.html": REPORT, "public/report.html": SUPER_REPORT})
    public_env = Environment(loader=loader)

    with pytest.raises(BlockAccessDenied, match="executive_summary"):
        public_env.get_template("public/report.html").render()

    internal_env = Environment(loader=loader, capabilities={"internal"})
    assert "INTERNAL EXECUTIVE SUMMARY" in internal_env.get_template(
        "public/report.html"
    ).render()


def test_loader_declares_block_capabilities():
    loader = DictLoader(
        {"base.html": "{% block summary %}SECRET{% endblock %}"},
        block_capabilities={"base.html": {"summary": "internal"}},
    )
    env = Environment(loader=loader)
    template = env.get_template("base.html")

    assert template.block_capabilities == {"summary": frozenset({"internal"})}

    with pytest.raises(BlockAccessDenied, match="summary"):
        template.render()

    assert (
        Environment(loader=loader, capabilities={"internal"})
        .get_template("base.html")
        .render()
        == "SECRET"
    )


def test_source_and_loader_requirements_are_combined():
    loader = DictLoader(
        {"base.html": '{% block summary requires "audit" %}SECRET{% endblock %}'},
        block_capabilities={"base.html": {"summary": "internal"}},
    )
    template = Environment(loader=loader).get_template("base.html")
    assert template.block_capabilities == {
        "summary": frozenset({"audit", "internal"})
    }


@pytest.mark.parametrize("with_context", [True, False])
def test_include_propagates_render_capabilities(with_context):
    include = 'Before {% include "fragment.html" %}'

    if not with_context:
        include = 'Before {% include "fragment.html" without context %}'

    loader = DictLoader(
        {
            "fragment.html": (
                "{% block fragment_secret requires 'internal' %}"
                "FRAGMENT SECRET{% endblock %}"
            ),
            "report.html": include,
        }
    )

    with pytest.raises(BlockAccessDenied, match="fragment_secret"):
        Environment(loader=loader).get_template("report.html").render()

    assert (
        Environment(loader=loader, capabilities={"internal"})
        .get_template("report.html")
        .render()
        == "Before FRAGMENT SECRET"
    )


def test_imported_macros_see_the_current_render_capabilities():
    loader = DictLoader(
        {
            "macros.html": (
                "{% macro reveal() %}{% include 'fragment.html' %}{% endmacro %}"
            ),
            "fragment.html": (
                "{% block fragment_secret requires 'internal' %}"
                "FRAGMENT SECRET{% endblock %}"
            ),
            "report.html": '{% from "macros.html" import reveal %}{{ reveal() }}',
        }
    )

    with pytest.raises(BlockAccessDenied, match="fragment_secret"):
        Environment(loader=loader).get_template("report.html").render()

    assert (
        Environment(loader=loader, capabilities={"internal"})
        .get_template("report.html")
        .render()
        == "FRAGMENT SECRET"
    )


def test_cached_template_is_not_a_capability_grant():
    loader = DictLoader({"base.html": "{% block summary %}SECRET{% endblock %}"})
    env = Environment(loader=loader, cache_size=-1)
    assert env.get_template("base.html").render() == "SECRET"

    with pytest.raises(BlockAccessDenied, match="summary"):
        loader.block_capabilities = {"base.html": {"summary": "internal"}}
        env.get_template("base.html").render()

    internal = env.overlay(capabilities={"internal"})
    assert internal.get_template("base.html").render() == "SECRET"


def test_environment_overlay_does_not_bypass_or_leak_capabilities():
    loader = DictLoader({"base.html": REPORT})
    public_env = Environment(loader=loader)
    public_template = public_env.get_template("base.html")

    with pytest.raises(BlockAccessDenied, match="executive_summary"):
        public_template.render()

    still_public = public_env.overlay()
    with pytest.raises(BlockAccessDenied, match="executive_summary"):
        still_public.get_template("base.html").render()

    internal = public_env.overlay(capabilities={"internal"})
    assert "INTERNAL EXECUTIVE SUMMARY" in internal.get_template(
        "base.html"
    ).render()

    with pytest.raises(BlockAccessDenied, match="executive_summary"):
        public_env.get_template("base.html").render()


class MemoryBytecodeCache(BytecodeCache):
    def __init__(self):
        self.mapping = {}

    def load_bytecode(self, bucket):
        value = self.mapping.get(bucket.key)

        if value is not None:
            bucket.bytecode_from_string(value)

    def dump_bytecode(self, bucket):
        self.mapping[bucket.key] = bucket.bytecode_to_string()


def test_bytecode_cache_checksum_includes_capabilities():
    loader = DictLoader({"base.html": "{% block summary %}SECRET{% endblock %}"})
    cache = MemoryBytecodeCache()
    env = Environment(
        loader=loader,
        cache_size=0,
        bytecode_cache=cache,
    )

    assert env.get_template("base.html").render() == "SECRET"

    loader.block_capabilities = {"base.html": {"summary": "internal"}}

    with pytest.raises(BlockAccessDenied, match="summary"):
        env.get_template("base.html").render()

    assert len(cache.mapping) == 1
