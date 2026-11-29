"""Fixed-seed regression for re-cleaning already-sanitized editor content.

The policy table is intentionally maintained separately from Bleach's
``Cleaner`` configuration. It is the oracle for what an approved node may keep
after the same editor fragment is cleaned once or twice.
"""

from __future__ import annotations

from dataclasses import dataclass
import random
import re
import shlex

import pytest

from bleach._vendor.html5lib import parseFragment
from bleach.sanitizer import Cleaner


SEED = 20261130

APPROVED_TAGS = frozenset(
    {
        "a",
        "b",
        "br",
        "caption",
        "div",
        "em",
        "i",
        "p",
        "s",
        "span",
        "strong",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "tr",
        "u",
    }
)

APPROVED_ATTRIBUTES = {
    "*": ["class"],
    "a": ["href", "title"],
    "caption": ["align"],
    "div": ["align"],
    "p": ["align"],
    "table": ["align", "border", "cellpadding", "cellspacing", "width"],
    "tbody": ["align", "valign"],
    "td": ["align", "colspan", "rowspan", "valign", "width"],
    "tfoot": ["align", "valign"],
    "th": ["align", "colspan", "rowspan", "scope", "valign", "width"],
    "thead": ["align", "valign"],
    "tr": ["align", "valign"],
}

POLICY = {
    "*": frozenset({"class"}),
    "a": frozenset({"class", "href", "title"}),
    "b": frozenset({"class"}),
    "br": frozenset({"class"}),
    "caption": frozenset({"class", "align"}),
    "div": frozenset({"class", "align"}),
    "em": frozenset({"class"}),
    "i": frozenset({"class"}),
    "p": frozenset({"class", "align"}),
    "s": frozenset({"class"}),
    "span": frozenset({"class"}),
    "strong": frozenset({"class"}),
    "table": frozenset(
        {"class", "align", "border", "cellpadding", "cellspacing", "width"}
    ),
    "tbody": frozenset({"class", "align", "valign"}),
    "td": frozenset({"class", "align", "colspan", "rowspan", "valign", "width"}),
    "tfoot": frozenset({"class", "align", "valign"}),
    "th": frozenset(
        {"class", "align", "colspan", "rowspan", "scope", "valign", "width"}
    ),
    "thead": frozenset({"class", "align", "valign"}),
    "tr": frozenset({"class", "align", "valign"}),
    "u": frozenset({"class"}),
}

_ATTRIBUTE_VALUES = {
    "align": "left",
    "bgcolor": "#ffffff",
    "border": "1",
    "cellpadding": "4",
    "cellspacing": "0",
    "class": "c{i}",
    "colspan": "2",
    "data-archive": "editor-{i}",
    "height": "24",
    "href": "/docs/{i}",
    "id": "old-{i}",
    "name": "field-{i}",
    "rowspan": "2",
    "scope": "col",
    "target": "_blank",
    "title": "note-{i}",
    "valign": "top",
    "width": "40",
}

_ATTRIBUTE_ORDER = tuple(_ATTRIBUTE_VALUES)

_WORDS = (
    "alpha",
    "bravo",
    "charlie",
    "delta",
    "echo",
    "foxtrot",
    "golf",
    "hotel",
)


@dataclass(frozen=True)
class Sample:
    id: str
    kind: str
    html: str


@dataclass(frozen=True)
class Node:
    path: str
    tag: str
    attrs: dict[str, str]
    text: str


class PolicyViolation(AssertionError):
    """Raised when a cleaned node carries attributes the policy forbids."""


class AttributeResupplyingCleaner:
    """Test double for an archive stage that writes stripped attributes back."""

    def __init__(self, cleaner, attributes=None):
        self.cleaner = cleaner
        self.attributes = attributes or {
            "data-archive": "resupplied",
            "id": "archive-resupplied",
        }

    def clean(self, text):
        cleaned = self.cleaner.clean(text)
        pairs = "".join(f' {name}="{value}"' for name, value in self.attributes.items())
        return _START_TAG_RE.sub(lambda match: f"<{match.group(1)}{pairs}", cleaned)


@dataclass(frozen=True)
class ArchivePipeline:
    cleaner: Cleaner
    second_pass: object | None = None

    def run(self, html):
        first = self.cleaner.clean(html)
        second_stage = (
            self.second_pass if self.second_pass is not None else self.cleaner
        )
        return first, second_stage.clean(first)


_START_TAG_RE = re.compile(r"<([A-Za-z][A-Za-z0-9:-]*)(?=[\s/>])")


def _attrs(rng, index, *, include=()):
    selected = {name for name in _ATTRIBUTE_ORDER if rng.random() < 0.28}
    selected.update(include)
    selected.add("class")
    ordered = [name for name in _ATTRIBUTE_ORDER if name in selected]
    return " ".join(
        f'{name}="{_ATTRIBUTE_VALUES[name].format(i=index)}"' for name in ordered
    )


def _tag(name, attrs, body=None):
    opening = f"<{name} {attrs}>" if attrs else f"<{name}>"
    if body is None:
        return opening
    return f"{opening}{body}</{name}>"


def _word(rng):
    return rng.choice(_WORDS)


def _paragraph_html(rng, index):
    paragraphs = []
    for paragraph_index in range(rng.randint(1, 2)):
        inline = []
        for _ in range(rng.randint(1, 3)):
            tag = rng.choice(("a", "b", "em", "i", "s", "span", "strong", "u"))
            include = ("href",) if tag == "a" else ()
            inline.append(
                _tag(
                    tag,
                    _attrs(rng, index + paragraph_index, include=include),
                    _word(rng),
                )
            )

        first = _word(rng)
        tail = _word(rng)
        attrs = _attrs(rng, index + paragraph_index, include=("id", "data-archive"))
        if rng.random() < 0.5:
            paragraphs.append(
                _tag(
                    "p",
                    attrs,
                    f"{first} {' '.join(inline)} &amp; {tail}",
                )
            )
        else:
            paragraphs.append(
                _tag(
                    "p",
                    attrs,
                    f"{first}<br>{' '.join(inline)} {tail}",
                )
            )
    return "".join(paragraphs)


def _table_fragment(rng, index, *, rows=None, cols=None, force_merged=True):
    rows = rows if rows is not None else rng.randint(2, 4)
    cols = cols if cols is not None else rng.randint(2, 4)
    merged = force_merged

    parts = [_tag("table", _attrs(rng, index, include=("id", "data-archive")))]
    if rng.random() < 0.7:
        parts.append(_tag("caption", _attrs(rng, index), f"Table {index}"))

    if rng.random() < 0.8:
        header_cells = []
        for column in range(cols):
            include = ("scope",) if column == 0 else ()
            header_cells.append(
                _tag(
                    "th",
                    _attrs(rng, index + column, include=include),
                    f"H{column + 1}",
                )
            )
        parts.append(
            _tag(
                "thead",
                _attrs(rng, index),
                _tag("tr", _attrs(rng, index), "".join(header_cells)),
            )
        )

    body_rows = []
    for row in range(rows):
        cells = []
        for column in range(cols):
            include = ()
            if row == 0 and column == 0:
                include = ("id", "data-archive")
                if merged:
                    include += ("colspan", "rowspan")
            cells.append(
                _tag(
                    "td",
                    _attrs(rng, index + row + column, include=include),
                    f"R{row + 1}C{column + 1}",
                )
            )
        body_rows.append(_tag("tr", _attrs(rng, index + row), "".join(cells)))
    parts.append(_tag("tbody", _attrs(rng, index), "".join(body_rows)))
    parts.append("</table>")
    return "".join(parts), merged


def _table_html(rng, index):
    return _table_fragment(rng, index, force_merged=index % 2 == 0)


def _nesting_html(rng, index):
    inline_tags = rng.sample(("b", "em", "i", "s", "u"), 3)
    chain = _word(rng)
    for depth, tag in enumerate(inline_tags):
        chain = _tag(tag, _attrs(rng, index + depth), chain)

    paragraph = _tag(
        "p",
        _attrs(rng, index, include=("id",)),
        f"lead {chain} tail",
    )
    table, merged = _table_fragment(
        rng, index, rows=2, cols=2, force_merged=index % 2 == 0
    )
    outer = _tag(
        "div",
        _attrs(rng, index, include=("id", "data-archive")),
        paragraph + table,
    )
    return outer, merged


def generate_samples(seed=SEED):
    """Build the same paragraph, table, and nesting samples for a given seed."""
    rng = random.Random(seed)
    samples = []
    for index in range(4):
        samples.append(
            Sample(f"paragraph_{index:02d}", "paragraph", _paragraph_html(rng, index))
        )
    for index in range(4):
        html, _ = _table_html(rng, index)
        samples.append(Sample(f"table_{index:02d}", "table", html))
    for index in range(4):
        html, _ = _nesting_html(rng, index)
        samples.append(Sample(f"nesting_{index:02d}", "nesting", html))
    return tuple(samples)


def _local_name(name):
    if not isinstance(name, str):
        return ""
    return name.rsplit("}", 1)[-1].lower()


def iter_nodes(html):
    """Yield parsed elements with stable tag-indexed paths."""
    root = parseFragment(html, treebuilder="etree", namespaceHTMLElements=False)
    yield from _walk_nodes(root, "")


def _walk_nodes(parent, prefix):
    counts = {}
    for child in list(parent):
        tag = _local_name(child.tag)
        if not tag:
            continue
        position = counts.get(tag, 0)
        counts[tag] = position + 1
        path = f"{prefix}/{tag}[{position}]" if prefix else f"{tag}[{position}]"
        attrs = {_local_name(name): str(value) for name, value in child.attrib.items()}
        text = (child.text or "").strip().replace("\n", " ")
        yield Node(path, tag, attrs, text[:40])
        yield from _walk_nodes(child, path)


def policy_for(tag):
    if tag in POLICY:
        return POLICY[tag]
    return POLICY.get("*", frozenset())


def is_merged_cell(node):
    if node.tag not in ("td", "th"):
        return False
    for name in ("rowspan", "colspan"):
        try:
            value = int(node.attrs.get(name, "1"))
        except ValueError:
            continue
        if value > 1 or (name == "rowspan" and value == 0):
            return True
    return False


def describe_node(node):
    span = []
    if node.tag in ("td", "th"):
        for name in ("rowspan", "colspan"):
            value = node.attrs.get(name)
            if value and value != "1":
                span.append(f"{name}={value}")
    suffix = f" {{{','.join(span)}}}" if span else ""
    return f"{node.path}<{node.tag}>{suffix}"


def find_node(html, path):
    for node in iter_nodes(html):
        if node.path == path:
            return node
    raise LookupError(f"no node at {path}")


def expected_attributes(html):
    expected = {}
    for node in iter_nodes(html):
        allowed = policy_for(node.tag)
        expected[node.path] = (
            node.tag,
            {name: value for name, value in node.attrs.items() if name in allowed},
        )
    return expected


def _compare_with_policy(expected, html):
    actual = {node.path: node for node in iter_nodes(html)}
    issues = []

    for path, (tag, attrs) in expected.items():
        node = actual.get(path)
        if node is None:
            issues.append(f"missing node {path}<{tag}>")
            continue
        if node.tag != tag:
            issues.append(f"expected {path}<{tag}>, got {describe_node(node)}")
            continue
        for name, value in sorted(attrs.items()):
            if node.attrs.get(name) != value:
                issues.append(
                    f"{describe_node(node)} lost {name}={value!r}; "
                    f"got {node.attrs.get(name)!r}"
                )
        for name, value in sorted(node.attrs.items()):
            if name not in attrs:
                issues.append(
                    f"{describe_node(node)} has {name}={value!r}; "
                    f"POLICY[{tag!r}]={sorted(policy_for(tag))}"
                )

    for path, node in actual.items():
        if path not in expected:
            issues.append(f"unexpected node {describe_node(node)}")

    return issues


def _node_signature(nodes):
    return [(node.path, node.tag, tuple(sorted(node.attrs.items()))) for node in nodes]


def repro_command(request):
    nodeid = getattr(getattr(request, "node", None), "nodeid", "tests")
    return f"pytest -q {shlex.quote(nodeid)}"


def _policy_failure(sample, pass_name, issues, request):
    marker = f"ARCHIVE-POLICY[{SEED}/{sample.id}/{pass_name}]"
    lines = [marker, f"REPRO: {repro_command(request)}"]
    lines.extend(f"  {issue}" for issue in issues[:12])
    if len(issues) > 12:
        lines.append(f"  ... {len(issues) - 12} more")
    return "\n".join(lines)


def assert_archive_policy(pipeline, sample, request):
    expected = expected_attributes(sample.html)
    first, second = pipeline.run(sample.html)
    first_nodes = list(iter_nodes(first))
    second_nodes = list(iter_nodes(second))

    for pass_name, html in (("pass-1", first), ("pass-2", second)):
        issues = _compare_with_policy(expected, html)
        if issues:
            raise PolicyViolation(_policy_failure(sample, pass_name, issues, request))

    if _node_signature(first_nodes) != _node_signature(second_nodes):
        first_by_path = {node.path: node for node in first_nodes}
        second_by_path = {node.path: node for node in second_nodes}
        issues = []
        for path in sorted(first_by_path.keys() | second_by_path.keys()):
            before = first_by_path.get(path)
            after = second_by_path.get(path)
            if before != after:
                issues.append(f"pass-1={before!r}; pass-2={after!r}")
        raise PolicyViolation(
            _policy_failure(sample, "pass-1-vs-pass-2", issues, request)
        )

    return first, second


CLEANER = Cleaner(tags=APPROVED_TAGS, attributes=APPROVED_ATTRIBUTES, strip=True)
PIPELINE = ArchivePipeline(CLEANER)
SAMPLES = generate_samples()


def test_generator_is_fixed_and_deterministic():
    assert generate_samples() == SAMPLES
    assert {sample.kind for sample in SAMPLES} == {"paragraph", "table", "nesting"}
    assert all(sample.html for sample in SAMPLES)
    assert len({sample.id for sample in SAMPLES}) == len(SAMPLES)


def test_policy_table_covers_approved_tags_without_derivation():
    assert set(POLICY) - {"*"} == set(APPROVED_TAGS)
    wildcard = set(APPROVED_ATTRIBUTES["*"])
    for tag in APPROVED_TAGS:
        allowed = wildcard | set(APPROVED_ATTRIBUTES.get(tag, ()))
        assert policy_for(tag) <= allowed, tag


def test_samples_include_attributes_that_must_be_removed():
    removed = {"id", "data-archive", "name", "bgcolor", "height", "target"}
    for sample in SAMPLES:
        input_attrs = {name for node in iter_nodes(sample.html) for name in node.attrs}
        assert input_attrs & removed, sample.id


@pytest.mark.parametrize("sample", SAMPLES, ids=[sample.id for sample in SAMPLES])
def test_clean_once_and_twice_obey_policy(sample, request):
    first, second = assert_archive_policy(PIPELINE, sample, request)

    for html in (first, second):
        for node in iter_nodes(html):
            outside = set(node.attrs) - policy_for(node.tag)
            if outside:
                raise PolicyViolation(
                    _policy_failure(
                        sample,
                        "final-policy",
                        [f"{describe_node(node)} has {sorted(outside)}"],
                        request,
                    )
                )


def test_merged_cells_are_locatable_across_passes(request):
    checked = 0
    for sample in SAMPLES:
        merged_before = [
            node for node in iter_nodes(sample.html) if is_merged_cell(node)
        ]
        if not merged_before:
            continue
        checked += 1
        first, second = assert_archive_policy(PIPELINE, sample, request)
        merged_first = [node for node in iter_nodes(first) if is_merged_cell(node)]
        merged_second = [node for node in iter_nodes(second) if is_merged_cell(node)]
        assert merged_first
        assert [describe_node(node) for node in merged_first] == [
            describe_node(node) for node in merged_second
        ]
        for node in merged_first:
            located = find_node(second, node.path)
            assert located.tag == node.tag
            assert located.attrs == node.attrs
            assert "colspan=" in describe_node(node) or "rowspan=" in describe_node(
                node
            )
    assert checked >= 4


def test_resupplying_stage_is_caught_with_runnable_marker(request):
    sample = next(
        sample
        for sample in SAMPLES
        if any(is_merged_cell(node) for node in iter_nodes(sample.html))
    )
    pipeline = ArchivePipeline(
        CLEANER, second_pass=AttributeResupplyingCleaner(CLEANER)
    )

    violation = None
    try:
        assert_archive_policy(pipeline, sample, request)
    except PolicyViolation as exc:
        violation = exc

    if violation is None:
        pytest.fail(
            f"ARCHIVE-POLICY[{SEED}/{sample.id}/pass-2] resupplier escaped\n"
            f"REPRO: {repro_command(request)}"
        )

    message = str(violation)
    assert f"ARCHIVE-POLICY[{SEED}/{sample.id}/pass-2]" in message
    assert "data-archive=" in message
    assert "REPRO: pytest -q " in message

    command = message.split("REPRO: ", 1)[1].splitlines()[0]
    assert shlex.split(command) == ["pytest", "-q", request.node.nodeid]
