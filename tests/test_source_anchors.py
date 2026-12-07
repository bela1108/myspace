"""Tests for source-labeled fragment composition and anchor namespaces.

These tests exercise the ticket scenario from the task description: three
in-memory comment segments (customer reply, employee reply, system footer)
that share anchor names. The required guarantees are:

* customer links stay inside the customer namespace/area;
* employee links can reference explicitly public system targets;
* repeated processing never adds a second renaming layer;
* source provenance survives node deletion and filter merging/dropping;
* the output is stable and can be processed again.
"""

import pytest

import bleach
from bleach import (
    AnchorRegistry,
    SourceBundle,
    SourceFragment,
    clean_sources,
    linkify_sources,
)
from bleach.html5lib_shim import Filter
from bleach.linkifier import Linker
from bleach.sanitizer import ALLOWED_TAGS, Cleaner
from bleach.source import source_anchor_filter_factory


# Three in-memory comment segments with overlapping anchor names.
CUSTOMER_COMMENT = (
    "<p>My order <strong>#123</strong> has a question about the "
    '<a id="faq" href="#faq">FAQ section</a>. I also saved a note at '
    '<a id="footer" href="#footer">my own footer</a>.</p>'
)

EMPLOYEE_COMMENT = (
    "<p>Thanks for reaching out. See the "
    '<a href="#footer">ticket footer</a> for contact details and the '
    '<a href="#faq">FAQ</a> for the answer.</p>'
)

SYSTEM_FOOTER = (
    '<footer id="page-footer">'
    '<a id="footer" href="#top">Footer</a> &middot; '
    '<a id="top" href="#top">Back to top</a>'
    "</footer>"
)

SCENARIO_TAGS = ALLOWED_TAGS | {"p", "footer", "section", "div"}
SYSTEM_PUBLIC_ANCHORS = {"footer", "top"}

CUSTOMER_FAQ_ID = "bleach-ns-customer--faq"
CUSTOMER_FOOTER_ID = "bleach-ns-customer--footer"
EMPLOYEE_FAQ_ID = "bleach-ns-employee--faq"
SYSTEM_PAGE_FOOTER_ID = "bleach-ns-system--page-footer"


def make_fragments():
    return [
        SourceFragment("customer", CUSTOMER_COMMENT),
        SourceFragment("employee", EMPLOYEE_COMMENT),
        SourceFragment(
            "system",
            SYSTEM_FOOTER,
            public_anchors=SYSTEM_PUBLIC_ANCHORS,
        ),
    ]


def test_three_segments_same_name_anchors_are_namespaced_by_source():
    result = SourceBundle(make_fragments()).clean(tags=SCENARIO_TAGS)
    html = result.html

    # Customer anchors (including the name colliding with the public system
    # footer target) are moved into the customer namespace.
    assert f'id="{CUSTOMER_FAQ_ID}"' in html
    assert f'href="#{CUSTOMER_FAQ_ID}"' in html
    assert f'id="{CUSTOMER_FOOTER_ID}"' in html
    assert f'href="#{CUSTOMER_FOOTER_ID}"' in html

    # The customer's same-name footer link follows the customer anchor, not
    # the system footer's public target.
    assert html.count(f'href="#{CUSTOMER_FOOTER_ID}"') == 1
    assert 'id="faq"' not in html
    assert 'id="footer"' in html  # the single remaining bare footer is system's

    # Explicitly public system targets keep their canonical names and the
    # system's internal links keep working.
    assert 'id="footer"' in html
    assert 'id="top"' in html
    assert html.count('href="#top"') == 2
    assert f'id="{SYSTEM_PAGE_FOOTER_ID}"' in html

    # The employee link to the explicitly public system footer is rewritten to
    # the canonical public target and stays on the employee segment's link.
    assert '<a href="#footer">ticket footer</a>' in html
    assert html.count('href="#footer"') == 1

    # The employee's FAQ reference has no public target and is isolated into
    # the employee namespace instead of landing on the customer's FAQ anchor.
    assert f'href="#{EMPLOYEE_FAQ_ID}"' in html


def test_provenance_map_and_reports_track_every_source():
    result = clean_sources(make_fragments(), tags=SCENARIO_TAGS)

    assert result.provenance[CUSTOMER_FAQ_ID] == "customer"
    assert result.provenance[CUSTOMER_FOOTER_ID] == "customer"
    assert result.provenance[SYSTEM_PAGE_FOOTER_ID] == "system"
    assert result.provenance["footer"] == "system"
    assert result.provenance["top"] == "system"

    assert result.anchor_source("footer") == "system"
    assert result.anchor_source(CUSTOMER_FAQ_ID) == "customer"

    customer = result.source_report("customer")
    assert {record.name for record in customer.anchors} == {"faq", "footer"}
    assert all(not record.public for record in customer.anchors)
    assert all(record.survived for record in customer.anchors)
    assert {
        (record.raw_target, record.target, record.resolution)
        for record in customer.references
    } == {
        ("faq", CUSTOMER_FAQ_ID, "local"),
        ("footer", CUSTOMER_FOOTER_ID, "local"),
    }

    employee = result.source_report("employee")
    assert employee.anchors == []
    assert {
        (record.raw_target, record.resolution) for record in employee.references
    } == {("footer", "public"), ("faq", "isolated")}
    public_employee_ref = next(
        record for record in employee.references if record.raw_target == "footer"
    )
    assert public_employee_ref.target == "footer"
    assert public_employee_ref.survived is True

    system = result.source_report("system")
    assert {record.name for record in system.public_anchors} == {"footer", "top"}
    assert {record.name for record in system.namespaced_anchors} == {"page-footer"}
    assert result.registry.conflicts == []


def test_repeated_processing_is_stable_and_has_no_second_rename_layer():
    fragments = make_fragments()

    first = clean_sources(fragments, tags=SCENARIO_TAGS)
    second = clean_sources(fragments, tags=SCENARIO_TAGS)
    assert first.html == second.html

    # Feed the emitted combined HTML back through the namespace-aware layer.
    again = clean_sources(first.html, tags=SCENARIO_TAGS)

    # Already-minted ids must be recognized and never prefixed a second time.
    assert "bleach-ns-customer--bleach-ns-" not in again.html
    assert "bleach-ns-employee--bleach-ns-" not in again.html
    assert "bleach-ns-system--bleach-ns-" not in again.html

    # The customer anchors and their references survive the extra pass intact.
    assert f'id="{CUSTOMER_FAQ_ID}"' in again.html
    assert f'href="#{CUSTOMER_FAQ_ID}"' in again.html
    assert f'id="{CUSTOMER_FOOTER_ID}"' in again.html
    assert f'href="#{CUSTOMER_FOOTER_ID}"' in again.html
    assert again.html.count(CUSTOMER_FAQ_ID) == first.html.count(CUSTOMER_FAQ_ID)
    assert again.html.count(CUSTOMER_FOOTER_ID) == first.html.count(CUSTOMER_FOOTER_ID)


def test_filter_chain_rewrite_is_idempotent_with_shared_registry():
    registry = AnchorRegistry()
    filter_class = source_anchor_filter_factory(registry, "customer")
    cleaner = Cleaner(
        tags={"a", "p"},
        attributes={"a": ["href", "id", "name"]},
        filters=[filter_class],
    )

    source = '<p><a id="faq" href="#faq">FAQ</a></p>'
    once = cleaner.clean(source)
    assert once == (
        '<p><a id="bleach-ns-customer--faq" href="#bleach-ns-customer--faq">FAQ</a></p>'
    )
    # Running the same Cleaner over its own output is stable.
    assert cleaner.clean(once) == once


def test_linker_supports_source_anchor_filter_and_is_idempotent():
    registry = AnchorRegistry()
    filter_class = source_anchor_filter_factory(registry, "customer")
    linker = Linker(callbacks=[], filters=[filter_class])

    source = '<a id="faq" href="#faq">FAQ</a>'
    once = linker.linkify(source)
    assert (
        once
        == '<a id="bleach-ns-customer--faq" href="#bleach-ns-customer--faq">FAQ</a>'
    )
    assert linker.linkify(once) == once


def test_linkify_sources_namespaces_existing_anchors_and_linkifies_text():
    result = linkify_sources(
        [SourceFragment("customer", '<a id="faq" href="#faq">faq</a> example.com')],
        callbacks=[],
    )
    assert f'id="{CUSTOMER_FAQ_ID}"' in result.html
    assert f'href="#{CUSTOMER_FAQ_ID}"' in result.html
    assert '<a href="http://example.com">example.com</a>' in result.html


def test_provenance_survives_sanitizer_removing_the_node():
    fragments = [
        SourceFragment(
            "customer", '<a id="lost" href="#lost">lost anchor</a><p>keep</p>'
        ),
        SourceFragment(
            "system",
            '<a id="pub" href="#pub">public system</a>',
            public_anchors={"pub"},
        ),
    ]
    # Only <p> is allowed, so the <a> nodes are neutralized at parse time.
    result = clean_sources(fragments, tags={"p"}, attributes=[])

    assert 'id="bleach-ns-customer--lost"' not in result.html

    lost = result.registry.get_anchor("bleach-ns-customer--lost")
    assert lost is not None
    assert lost.source == "customer"
    assert lost.name == "lost"
    assert lost.survived is False

    customer_report = result.source_report("customer")
    assert customer_report.anchors[0].canonical == "bleach-ns-customer--lost"
    assert customer_report.anchors[0].survived is False

    public_record = result.registry.get_anchor("pub")
    assert public_record is not None
    assert public_record.source == "system"
    assert public_record.public is True
    assert public_record.survived is False


class DropTargetAnchorFilter(Filter):
    """Test filter that drops the whole anchor carrying a fixed id."""

    def __init__(self, source):
        super().__init__(source)
        self._skip_depth = 0

    def __iter__(self):
        for token in super().__iter__():
            token_type = token["type"]

            if self._skip_depth:
                if token_type == "StartTag" and token.get("name") == "a":
                    self._skip_depth += 1
                elif token_type == "EndTag" and token.get("name") == "a":
                    self._skip_depth -= 1
                continue

            if token_type in ("StartTag", "EmptyTag") and token.get("data"):
                if token["data"].get((None, "id")) == "merged":
                    if token_type == "EmptyTag":
                        continue
                    self._skip_depth = 1
                    continue

            yield token


def test_provenance_survives_filter_dropping_a_node():
    fragments = [
        SourceFragment(
            "customer",
            '<p>before <a id="merged" href="#merged">merge me</a> after</p>',
        ),
    ]
    result = clean_sources(
        fragments,
        tags=SCENARIO_TAGS,
        filters=[DropTargetAnchorFilter],
    )

    assert 'id="merged"' not in result.html
    assert "merge me" not in result.html

    record = result.registry.get_anchor("bleach-ns-customer--merged")
    assert record is not None
    assert record.source == "customer"
    assert record.survived is False
    assert result.source_report("customer").anchors[0].name == "merged"


def test_public_resolution_is_independent_of_fragment_order():
    fragments = [
        SourceFragment("system", SYSTEM_FOOTER, public_anchors=SYSTEM_PUBLIC_ANCHORS),
        SourceFragment("employee", EMPLOYEE_COMMENT),
        SourceFragment("customer", CUSTOMER_COMMENT),
    ]
    result = clean_sources(fragments, tags=SCENARIO_TAGS)

    assert '<a href="#footer">ticket footer</a>' in result.html
    assert 'id="footer"' in result.html
    assert result.provenance["footer"] == "system"


def test_fragment_coercion_accepts_tuples_dicts_and_strings():
    result = clean_sources(
        [
            ("customer", '<a id="a" href="#a">a</a>'),
            {
                "label": "system",
                "html": '<a id="s" href="#s">s</a>',
                "public_anchors": ["s"],
            },
            '<a id="plain" href="#plain">plain</a>',
        ],
        tags={"a"},
    )
    assert 'id="bleach-ns-customer--a"' in result.html
    assert 'href="#bleach-ns-customer--a"' in result.html
    assert 'id="s"' in result.html
    assert 'href="#s"' in result.html
    assert 'id="bleach-ns-default--plain"' in result.html


def test_invalid_fragment_arguments_raise():
    with pytest.raises(ValueError):
        SourceFragment("   ", "<p>x</p>")
    with pytest.raises(TypeError):
        SourceFragment("customer", object())
    with pytest.raises(ValueError):
        SourceBundle([])
    with pytest.raises(TypeError):
        SourceBundle([12345])


def test_namespace_encoding_is_injective_and_self_describing():
    from bleach.source import decode_managed_anchor, is_managed_anchor, mint_anchor_id

    assert mint_anchor_id("customer", "faq") == "bleach-ns-customer--faq"
    assert is_managed_anchor("bleach-ns-customer--faq")
    assert decode_managed_anchor("bleach-ns-customer--a--b") == ("customer", "a--b")
    # Distinct (source, name) pairs never collapse to the same canonical id.
    assert mint_anchor_id("customer-x", "faq") != mint_anchor_id("customer", "x--faq")
    # Minting an already-managed id is a no-op (no second layer).
    managed = "bleach-ns-customer--faq"
    assert mint_anchor_id("whatever", managed) == managed


def test_default_bleach_behavior_is_unchanged():
    # The source namespace layer is opt-in; plain bleach.clean keeps the
    # conservative default attribute allowlist (id is stripped).
    assert bleach.clean('<a id="faq" href="#faq">x</a>') == '<a href="#faq">x</a>'
    assert bleach.linkify('<a name="anchor">x</a>') == '<a name="anchor">x</a>'


def test_result_is_plain_html_string_when_rendered():
    result = clean_sources(make_fragments(), tags=SCENARIO_TAGS)
    assert str(result) == result.html
    assert "bleach-ns-customer--faq" in str(result)
