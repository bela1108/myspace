"""Deterministic text-fidelity audit for multilingual HTML editorial cuts.

The audit drives Bleach's existing token and serializer components.  It does
not parse HTML with a second implementation and does not use a browser.
"""

from __future__ import annotations

import argparse
import dataclasses
import difflib
import json
import unicodedata
from pathlib import Path
from typing import Sequence

from bleach import html5lib_shim
from bleach.sanitizer import BleachSanitizerFilter


FORMAT_TAGS = frozenset(("em", "strong"))
DISCARD_RANGE_TAGS = frozenset(("script", "style"))

_CHARACTERS_TOKEN = "Characters"
_SPACE_CHARACTERS_TOKEN = "SpaceCharacters"
_ENTITY_TOKEN = "Entity"
_COMMENT_TOKEN = "Comment"
_START_TAG_TOKEN = "StartTag"
_END_TAG_TOKEN = "EndTag"
_EMPTY_TAG_TOKEN = "EmptyTag"
_TAG_TOKEN_TYPES = frozenset({_START_TAG_TOKEN, _END_TAG_TOKEN, _EMPTY_TAG_TOKEN})


@dataclasses.dataclass(frozen=True)
class DiscardedRange:
    kind: str
    name: str
    text: str


@dataclasses.dataclass(frozen=True)
class DiffSpan:
    operation: str
    expected_start: int
    expected_end: int
    actual_start: int
    actual_end: int
    expected_text: str
    actual_text: str


@dataclasses.dataclass(frozen=True)
class TextComparison:
    exact: bool
    nfc_equivalent: bool
    verdict: str
    spans: tuple[DiffSpan, ...]


@dataclasses.dataclass(frozen=True)
class TextFidelityCase:
    case_id: str
    title: str
    category: str
    html: str
    expected_text: str
    equivalence_group: str | None = None
    discard_tags: frozenset[str] = dataclasses.field(
        default_factory=lambda: DISCARD_RANGE_TAGS
    )


@dataclasses.dataclass(frozen=True)
class PipelineResult:
    html: str
    visible_text: str
    tokens: tuple[dict, ...]
    discarded_ranges: tuple[DiscardedRange, ...]
    serializer_errors: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class CaseResult:
    case: TextFidelityCase
    reviewed: PipelineResult
    native_strip: PipelineResult
    comparison: TextComparison
    verdict: str


@dataclasses.dataclass(frozen=True)
class EquivalenceGroupReport:
    group_id: str
    case_ids: tuple[str, ...]
    nfc_equivalent: bool
    nfc_text: str


@dataclasses.dataclass(frozen=True)
class AuditReport:
    results: tuple[CaseResult, ...]
    equivalence_groups: tuple[EquivalenceGroupReport, ...]

    @property
    def ok(self) -> bool:
        return all(result.verdict != "mismatch" for result in self.results)

    @property
    def counts(self) -> dict[str, int]:
        counts = {"exact": 0, "nfc-equivalent": 0, "mismatch": 0}
        for result in self.results:
            counts[result.verdict] += 1
        return counts

    def to_dict(self) -> dict:
        data = dataclasses.asdict(self)
        data["ok"] = self.ok
        data["counts"] = self.counts
        return data


class EditorialRangeFilter(html5lib_shim.Filter):
    """Record comments and suppress explicitly non-visible element ranges."""

    def __init__(self, source, discard_tags: frozenset[str]):
        super().__init__(source)
        self.discard_tags = frozenset(tag.lower() for tag in discard_tags)
        self.ranges: list[DiscardedRange] = []
        self._depth = 0
        self._active_range: dict[str, list[str]] | None = None

    def __iter__(self):
        for token in self.source:
            token_type = token["type"]

            if token_type == _COMMENT_TOKEN:
                self.ranges.append(
                    DiscardedRange("comment", "comment", token.get("data", ""))
                )
                yield token
                continue

            if token_type in _TAG_TOKEN_TYPES:
                tag_name = str(token.get("name", "")).lower()

                if token_type == _START_TAG_TOKEN:
                    if tag_name in self.discard_tags:
                        self._depth += 1
                        if self._depth == 1:
                            self._active_range = {"name": tag_name, "text": []}
                        continue
                    if self._depth:
                        continue

                elif token_type == _END_TAG_TOKEN:
                    if self._depth:
                        self._depth -= 1
                        if self._depth == 0 and self._active_range is not None:
                            self.ranges.append(
                                DiscardedRange(
                                    "element",
                                    self._active_range["name"],
                                    "".join(self._active_range["text"]),
                                )
                            )
                            self._active_range = None
                        continue

                elif token_type == _EMPTY_TAG_TOKEN and tag_name in self.discard_tags:
                    self.ranges.append(DiscardedRange("element", tag_name, ""))
                    continue

                if self._depth:
                    continue
                yield token
                continue

            if self._depth:
                data = token.get("data", "")
                if self._active_range is not None and isinstance(data, str):
                    self._active_range["text"].append(data)
                continue

            yield token


def project_visible_text(tokens: Sequence[dict]) -> str:
    """Decode character/entity tokens without resolving markup tags."""
    parts: list[str] = []

    for token in tokens:
        token_type = token["type"]
        if token_type in (_CHARACTERS_TOKEN, _SPACE_CHARACTERS_TOKEN):
            parts.append(token.get("data", ""))
        elif token_type == _ENTITY_TOKEN:
            entity_name = token.get("name", "")
            decoded = html5lib_shim.convert_entity(entity_name)
            if decoded is not None:
                parts.append(decoded)
            else:
                parts.append(f"&{entity_name};")

    return "".join(parts)


def compare_text(expected: str, actual: str) -> TextComparison:
    """Compare code-point order and report only non-equal edit spans."""
    exact = expected == actual
    nfc_equivalent = unicodedata.normalize("NFC", expected) == unicodedata.normalize(
        "NFC", actual
    )

    if exact:
        verdict = "exact"
    elif nfc_equivalent:
        verdict = "nfc-equivalent"
    else:
        verdict = "mismatch"

    matcher = difflib.SequenceMatcher(a=expected, b=actual, autojunk=False)
    spans: list[DiffSpan] = []
    for (
        operation,
        expected_start,
        expected_end,
        actual_start,
        actual_end,
    ) in matcher.get_opcodes():
        if operation == "equal":
            continue
        spans.append(
            DiffSpan(
                operation=operation,
                expected_start=expected_start,
                expected_end=expected_end,
                actual_start=actual_start,
                actual_end=actual_end,
                expected_text=expected[expected_start:expected_end],
                actual_text=actual[actual_start:actual_end],
            )
        )

    return TextComparison(
        exact=exact,
        nfc_equivalent=nfc_equivalent,
        verdict=verdict,
        spans=tuple(spans),
    )


def run_pipeline(
    html: str,
    allowed_tags: frozenset[str] = FORMAT_TAGS,
    discard_tags: frozenset[str] = DISCARD_RANGE_TAGS,
) -> PipelineResult:
    """Run one HTML fragment through Bleach's token, filter and serializer path."""
    allowed = frozenset(tag.lower() for tag in allowed_tags)
    discarded = frozenset(tag.lower() for tag in discard_tags)

    parser = html5lib_shim.BleachHTMLParser(
        tags=allowed | discarded,
        strip=True,
        consume_entities=False,
        namespaceHTMLElements=False,
    )
    dom = parser.parseFragment(html)
    walker = html5lib_shim.getTreeWalker("etree")(dom)

    range_filter = EditorialRangeFilter(walker, discarded)
    sanitizer = BleachSanitizerFilter(
        source=range_filter,
        allowed_tags=allowed,
        attributes={},
        strip_disallowed_tags=True,
        strip_html_comments=True,
    )
    tokens = tuple(sanitizer)

    serializer = html5lib_shim.BleachHTMLSerializer(
        quote_attr_values="always",
        omit_optional_tags=False,
        escape_lt_in_attrs=True,
        resolve_entities=False,
        sanitize=False,
        alphabetical_attributes=False,
    )
    rendered = serializer.render(tokens)

    return PipelineResult(
        html=rendered,
        visible_text=project_visible_text(tokens),
        tokens=tokens,
        discarded_ranges=tuple(range_filter.ranges),
        serializer_errors=tuple(serializer.errors),
    )


DEFAULT_CASES: tuple[TextFidelityCase, ...] = (
    TextFidelityCase(
        case_id="entity-named-visible",
        title="Named entities decode to the expected code points",
        category="entity-equivalence",
        html="Caf&eacute; <em>na&iuml;ve</em> &amp; &copy;",
        expected_text="Café naïve & ©",
        equivalence_group="latin-entities",
    ),
    TextFidelityCase(
        case_id="entity-numeric-visible",
        title="Decimal and hexadecimal entities use the same order",
        category="entity-equivalence",
        html="Caf&#233; Na&#239;ve &#x20AC;",
        expected_text="Café Naïve €",
    ),
    TextFidelityCase(
        case_id="entity-encoded-markup",
        title="Entity-encoded tags are visible text, not formatting tags",
        category="entity-equivalence",
        html="&lt;em&gt;x&lt;/em&gt; &amp; &lt;",
        expected_text="<em>x</em> & <",
    ),
    TextFidelityCase(
        case_id="combining-literal-order",
        title="Combining marks remain attached in code-point order",
        category="combining-order",
        html=(
            "Cafe\u0301 Nai\u0308ve <strong>x\u0301</strong> \u0645\u064f \u0915\u0947"
        ),
        expected_text="Cafe\u0301 Nai\u0308ve x\u0301 \u0645\u064f \u0915\u0947",
    ),
    TextFidelityCase(
        case_id="combining-entity-nfc-equivalent",
        title="Decomposed numeric entity is NFC-equivalent to precomposed text",
        category="entity-equivalence",
        html="Cafe&#769;",
        expected_text="Café",
        equivalence_group="cafe-accent",
    ),
    TextFidelityCase(
        case_id="entity-named-composed",
        title="Named accent entity matches literal precomposed code point",
        category="entity-equivalence",
        html="Caf&eacute;",
        expected_text="Café",
        equivalence_group="cafe-accent",
    ),
    TextFidelityCase(
        case_id="literal-composed",
        title="Literal precomposed accent is the exact reference",
        category="combining-order",
        html="Café",
        expected_text="Café",
        equivalence_group="cafe-accent",
    ),
    TextFidelityCase(
        case_id="format-allowlist",
        title="Only the approved inline format group survives serialization",
        category="format-allowlist",
        html='<em title="ignored" lang="fr">Bonjour</em><strong>monde</strong>',
        expected_text="Bonjourmonde",
    ),
    TextFidelityCase(
        case_id="whitespace-inline-preserved",
        title="Inline spaces, tabs and line breaks are not collapsed",
        category="whitespace",
        html="a  b\t c\n d <em>x</em>  y",
        expected_text="a  b\t c\n d x  y",
    ),
    TextFidelityCase(
        case_id="whitespace-nbsp-entity",
        title="Non-breaking-space entities remain distinct from ASCII space",
        category="whitespace",
        html="A&nbsp;B&#160;C",
        expected_text="A\u00a0B\u00a0C",
    ),
    TextFidelityCase(
        case_id="whitespace-pre-preserved",
        title="Preformatted line breaks and indentation are preserved",
        category="whitespace",
        html="<pre>line1\n  line2\tkeep</pre>",
        expected_text="line1\n  line2\tkeep",
    ),
    TextFidelityCase(
        case_id="whitespace-block-newlines",
        title="Bleach inserts its block-level stripping newline rule",
        category="whitespace",
        html="<p>First</p><p>Second</p><div>Third</div>",
        expected_text="First\nSecond\nThird",
    ),
    TextFidelityCase(
        case_id="discard-comment-range",
        title="Comment ranges are recorded and removed by Bleach",
        category="explicit-discard",
        html="Before<!-- review note -->After <em>keep</em>",
        expected_text="BeforeAfter keep",
    ),
    TextFidelityCase(
        case_id="discard-script-style-ranges",
        title="Script and style contents are explicit non-visible ranges",
        category="explicit-discard",
        html=(
            "Before<script>alert(1)</script>Middle"
            "<style>body{color:red}</style>After<em>ok</em>"
        ),
        expected_text="BeforeMiddleAfterok",
    ),
)


def run_audit(cases: Sequence[TextFidelityCase] = DEFAULT_CASES) -> AuditReport:
    results: list[CaseResult] = []
    for case in cases:
        reviewed = run_pipeline(case.html, FORMAT_TAGS, case.discard_tags)
        native_strip = run_pipeline(case.html, FORMAT_TAGS, frozenset())
        comparison = compare_text(case.expected_text, reviewed.visible_text)
        results.append(
            CaseResult(
                case=case,
                reviewed=reviewed,
                native_strip=native_strip,
                comparison=comparison,
                verdict=comparison.verdict,
            )
        )

    groups: dict[str, list[CaseResult]] = {}
    for result in results:
        group_id = result.case.equivalence_group
        if group_id is not None:
            groups.setdefault(group_id, []).append(result)

    group_reports: list[EquivalenceGroupReport] = []
    for group_id, group_results in groups.items():
        nfc_texts = {
            unicodedata.normalize("NFC", result.reviewed.visible_text)
            for result in group_results
        }
        group_reports.append(
            EquivalenceGroupReport(
                group_id=group_id,
                case_ids=tuple(result.case.case_id for result in group_results),
                nfc_equivalent=len(nfc_texts) == 1,
                nfc_text=next(iter(nfc_texts)),
            )
        )

    return AuditReport(tuple(results), tuple(group_reports))


def _json_text(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _json_default(value):
    if isinstance(value, frozenset):
        return sorted(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _codepoint_sequence(text: str) -> str:
    return " ".join(f"U+{ord(character):04X}" for character in text)


def render_markdown(report: AuditReport) -> str:
    lines = [
        "# Multilingual markup text-fidelity review",
        "",
        f"Policy: allowed format tags `{', '.join(sorted(FORMAT_TAGS))}`; attributes removed.",
        f"Results: {report.counts['exact']} exact, "
        f"{report.counts['nfc-equivalent']} NFC-equivalent, "
        f"{report.counts['mismatch']} mismatch.",
        "",
        "| Case | Category | Verdict | Code points | Non-equal spans | Discarded ranges |",
        "| --- | --- | --- | ---: | ---: | ---: |",
    ]

    for result in report.results:
        case = result.case
        span_count = len(result.comparison.spans)
        range_count = len(result.reviewed.discarded_ranges)
        lines.append(
            f"| `{case.case_id}` | {case.category} | `{result.verdict}` | "
            f"{len(result.reviewed.visible_text)} | {span_count} | {range_count} |"
        )

    lines.extend(["", "## Locatable differences", ""])
    has_differences = False
    for result in report.results:
        if not result.comparison.spans:
            continue
        has_differences = True
        case = result.case
        lines.extend(
            [
                f"### `{case.case_id}` — {case.title}",
                "",
                f"- Expected offsets are zero-based Python code-point indices: "
                f"`{_codepoint_sequence(case.expected_text)}`",
                f"- Actual offsets are zero-based Python code-point indices: "
                f"`{_codepoint_sequence(result.reviewed.visible_text)}`",
                "",
                "| Operation | Expected offsets | Actual offsets | Expected fragment | Actual fragment |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for span in result.comparison.spans:
            lines.append(
                f"| `{span.operation}` | "
                f"[{span.expected_start}:{span.expected_end}] | "
                f"[{span.actual_start}:{span.actual_end}] | "
                f"`{json.dumps(span.expected_text, ensure_ascii=True)}` | "
                f"`{json.dumps(span.actual_text, ensure_ascii=True)}` |"
            )
        lines.append("")

    if not has_differences:
        lines.extend(["No non-equal code-point spans.", ""])

    lines.extend(["## Case evidence", ""])
    for result in report.results:
        case = result.case
        reviewed = result.reviewed
        lines.extend(
            [
                f"### `{case.case_id}`",
                "",
                f"Category: `{case.category}`; verdict: `{result.verdict}`.",
                "",
                "Source HTML:",
                "",
                "```html",
                case.html,
                "```",
                "",
                "Bleach token/serializer HTML after editorial range policy:",
                "",
                "```html",
                reviewed.html,
                "```",
                "",
                "Decoded visible text:",
                "",
                "```text",
                reviewed.visible_text,
                "```",
                "",
                f"Expected text: `{_json_text(case.expected_text)}`",
                f"Actual text: `{_json_text(reviewed.visible_text)}`",
            ]
        )
        lines.append("")

        if reviewed.discarded_ranges:
            lines.append("Discarded ranges:")
            lines.append("")
            for discarded in reviewed.discarded_ranges:
                lines.append(
                    f"- `{discarded.kind}` `<{discarded.name}>`: "
                    f"`{_json_text(discarded.text)}`"
                )
            lines.append("")

        if result.native_strip.visible_text != reviewed.visible_text:
            lines.extend(
                [
                    "Native Bleach `strip=True` projection (no audit range suppression):",
                    "",
                    "```text",
                    result.native_strip.visible_text,
                    "```",
                    "",
                ]
            )

        if reviewed.serializer_errors:
            lines.append(
                "Serializer notices from Bleach's literal-entity path: "
                + "; ".join(reviewed.serializer_errors)
            )
            lines.append("")

    lines.extend(["## Entity equivalence groups", ""])
    for group in report.equivalence_groups:
        status = "NFC-equivalent" if group.nfc_equivalent else "not equivalent"
        lines.append(
            f"- `{group.group_id}` ({status}): {', '.join(f'`{case_id}`' for case_id in group.case_ids)} "
            f"→ `{_json_text(group.nfc_text)}`"
        )

    lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m bleach.text_audit",
        description="Audit multilingual HTML text order with Bleach tokens and serializer.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument("--output", type=Path, help="Write the report to this path.")
    parser.add_argument(
        "--strict-exact",
        action="store_true",
        help="Return a failure when a case is only NFC-equivalent.",
    )
    args = parser.parse_args(argv)

    report = run_audit()
    if args.format == "json":
        output = json.dumps(
            report.to_dict(),
            ensure_ascii=False,
            indent=2,
            default=_json_default,
        )
    else:
        output = render_markdown(report)

    if args.output is not None:
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output)

    if not report.ok:
        return 1
    if args.strict_exact and report.counts["nfc-equivalent"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
