"""Budget-aware projections of Bleach-cleaned HTML.

Notification services usually limit the size of a body in UTF-8 bytes.  A
long, sanitized comment can be shown in several parts, but the parts must be
safe on their own: no tag may be cut in half, no entity may be split, and no
element (notably an anchor) may be left open in one part and closed in the
next.

This module builds a token-level projection of ``Cleaner.clean()`` output.
Boundaries are chosen between visible characters while the budget is measured
in UTF-8 bytes *including* the closing tags that are synthesized for each
part.  Every part is then run through the same cleaner again before it is
returned.

The public entry point is :func:`split_clean`.  The shorter aliases
:func:`split_html`, :func:`split_comment`, and :func:`project` all use the
same policy.
"""

import html
import re
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass

from bleach import html5lib_shim
from bleach.sanitizer import (
    ALLOWED_ATTRIBUTES,
    ALLOWED_PROTOCOLS,
    ALLOWED_TAGS,
    Cleaner,
)


__all__ = [
    "BudgetProjection",
    "Projection",
    "Segment",
    "SplitResult",
    "budgeted_split",
    "clean_and_split",
    "clean_segments",
    "clean_split",
    "fit",
    "fit_to_budget",
    "html_split",
    "project",
    "project_segments",
    "split",
    "split_budget",
    "split_clean",
    "split_comment",
    "split_html",
    "split_sanitized",
    "split_with_remainder",
    "truncate",
    "truncate_html",
    "visible_text",
]


# An entity is deliberately matched as one unit.  The sanitized output keeps
# entity spelling, so using the original slice as the output text preserves
# both the visible character and the number of UTF-8 bytes that will be sent.
_ENTITY_RE = re.compile(
    r"&(?:#[0-9]+|#[xX][0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);"
)

_VARIATION_SELECTORS = frozenset(
    list(range(0xFE00, 0xFE10)) + list(range(0xE0100, 0xE01F0))
)
_EMOJI_MODIFIERS = frozenset(range(0x1F3FB, 0x1F400))
_REGIONAL_INDICATORS = frozenset(range(0x1F1E6, 0x1F200))
_ZERO_WIDTH_JOINER = "\u200d"


@dataclass(frozen=True)
class _Unit:
    """One atomic token or visible character cluster."""

    kind: str
    raw: str = ""
    text: str = ""
    visible: int = 0
    name: str = ""


def _is_combining(character):
    return bool(unicodedata.combining(character))


def _grapheme_clusters(text):
    """Yield conservative grapheme-like clusters.

    This is not a full UAX #29 implementation.  It protects the sequences
    that matter for notification text: combining marks, variation selectors,
    emoji modifiers, flags, and ZWJ sequences.  Python strings are already
    indexed by code point, so this also prevents a split in the middle of a
    multi-byte code point.

    """
    cluster = ""
    regional_count = 0
    join_next = False

    for character in text:
        codepoint = ord(character)
        is_ri = codepoint in _REGIONAL_INDICATORS

        if not cluster:
            cluster = character
            regional_count = 1 if is_ri else 0
            join_next = character == _ZERO_WIDTH_JOINER
            continue

        if join_next:
            cluster += character
            join_next = character == _ZERO_WIDTH_JOINER
            regional_count = 1 if is_ri else 0
            continue

        if (
            _is_combining(character)
            or codepoint in _VARIATION_SELECTORS
            or codepoint in _EMOJI_MODIFIERS
            or character == _ZERO_WIDTH_JOINER
            or (is_ri and regional_count == 1)
        ):
            cluster += character
            if character == _ZERO_WIDTH_JOINER:
                join_next = True
            elif is_ri:
                regional_count = (regional_count + 1) % 2
            continue

        yield cluster
        cluster = character
        regional_count = 1 if is_ri else 0
        join_next = character == _ZERO_WIDTH_JOINER

    if cluster:
        yield cluster


def _text_units(raw):
    """Split serialized character data into entity and grapheme units."""
    position = 0
    for match in _ENTITY_RE.finditer(raw):
        if match.start() > position:
            for cluster in _grapheme_clusters(raw[position : match.start()]):
                yield _Unit(
                    kind="text",
                    raw=cluster,
                    text=html.unescape(cluster),
                    visible=1,
                )

        entity = match.group(0)
        decoded = html.unescape(entity)
        visible = sum(1 for _ in _grapheme_clusters(decoded)) if decoded else 1
        yield _Unit(kind="text", raw=entity, text=decoded, visible=visible)
        position = match.end()

    if position < len(raw):
        for cluster in _grapheme_clusters(raw[position:]):
            yield _Unit(
                kind="text", raw=cluster, text=html.unescape(cluster), visible=1
            )


def _token_units(cleaned, cleaner):
    """Convert sanitized HTML into a flat list of atomic units.

    Entities are not consumed by the parser.  That is important: it lets us
    keep ``&amp;``, ``&#38;``, and ``&nbsp;`` as indivisible units and lets us
    count their actual UTF-8 bytes rather than the bytes of their decoded
    form.

    """
    parser = html5lib_shim.BleachHTMLParser(
        tags=cleaner.tags,
        strip=cleaner.strip,
        consume_entities=False,
        namespaceHTMLElements=False,
    )
    serializer = html5lib_shim.BleachHTMLSerializer(
        quote_attr_values="always",
        omit_optional_tags=False,
        escape_lt_in_attrs=True,
        resolve_entities=False,
        sanitize=False,
        alphabetical_attributes=False,
    )

    units = []
    stacks = []
    stack = []
    character_buffer = []

    def flush_characters():
        if not character_buffer:
            return
        data = "".join(character_buffer)
        character_buffer.clear()
        for unit in _text_units(data):
            stacks.append(tuple(stack))
            units.append(unit)

    token_types = html5lib_shim.constants.tokenTypes
    void_elements = html5lib_shim.constants.voidElements

    tokenizer = html5lib_shim.BleachHTMLTokenizer(
        stream=cleaned,
        consume_entities=False,
        parser=parser,
    )
    for token in tokenizer:
        token_type = token.get("type")

        if token_type in (
            token_types["Characters"],
            token_types["SpaceCharacters"],
        ):
            character_buffer.append(token.get("data", ""))
            continue

        flush_characters()

        if token_type in (token_types["StartTag"], token_types["EmptyTag"]):
            name = token["name"]
            is_void = (
                token_type == token_types["EmptyTag"]
                or name in void_elements
                or token.get("selfClosing")
            )
            serializer_token = {
                "type": "EmptyTag" if is_void else "StartTag",
                "name": name,
                "data": OrderedDict(
                    ((None, key), value)
                    for key, value in token.get("data", {}).items()
                ),
            }
            raw = serializer.render([serializer_token])
            unit = _Unit(
                kind="empty" if is_void else "start",
                raw=raw,
                name=name,
            )
            stacks.append(tuple(stack))
            units.append(unit)
            if not is_void:
                stack.append(unit)

        elif token_type == token_types["EndTag"]:
            name = token["name"]
            stacks.append(tuple(stack))
            units.append(_Unit(kind="end", raw=f"</{name}>", name=name))
            for index in range(len(stack) - 1, -1, -1):
                if stack[index].name == name:
                    del stack[index:]
                    break

        elif token_type == token_types["Comment"]:
            stacks.append(tuple(stack))
            units.append(
                _Unit(kind="comment", raw=f"<!--{token.get('data', '')}-->")
            )

    flush_characters()

    stacks.append(tuple(stack))
    return units, stacks


def _byte_length(text):
    return len(text.encode("utf-8"))


class Segment(str):
    """A cleaned HTML segment that behaves like its string value.

    ``start`` and ``end`` are offsets in the visible text of the sanitized
    input.  ``byte_length`` is the length of this segment after encoding it as
    UTF-8, i.e. the quantity constrained by the budget.

    """

    def __new__(cls, value, *, start=0, end=0, text="", degraded=False):
        instance = str.__new__(cls, value)
        instance.start = start
        instance.end = end
        instance._text = text
        instance.byte_length = _byte_length(value)
        instance.degraded = degraded
        return instance

    @property
    def html(self):
        return str(self)

    @property
    def value(self):
        return str(self)

    @property
    def raw(self):
        return str(self)

    @property
    def text(self):
        return self._text

    @property
    def bytes(self):
        return self.byte_length

    @property
    def byte_size(self):
        return self.byte_length

    @property
    def visible_start(self):
        return self.start

    @property
    def visible_end(self):
        return self.end

    @property
    def is_degraded(self):
        return self.degraded


class SplitResult(list):
    """The result of a budgeted split.

    It is a list of :class:`Segment` values, so it can be used exactly like a
    list of strings.  The extra attributes describe the part that did not fit.
    ``remaining_range`` is expressed in visible-character offsets of the
    sanitized input; ``remaining`` is a balanced, cleaned HTML remainder.

    """

    def __init__(
        self,
        segments,
        *,
        remaining,
        remaining_range,
        remaining_text,
        minimum,
        minimum_range,
        budget,
        complete,
    ):
        super().__init__(segments)
        self.remaining = remaining
        self.remainder = remaining
        self.remaining_range = remaining_range
        self.remaining_span = (remaining_range.start, remaining_range.stop)
        self.remaining_text = remaining_text
        self.minimum = minimum
        self.minimum_bytes = _byte_length(minimum)
        self.minimum_range = minimum_range
        self.budget = budget
        self.complete = complete
        self.budget_sufficient = not minimum or self.minimum_bytes <= budget
        self.degraded = any(segment.degraded for segment in segments)

    @property
    def segments(self):
        return self

    @property
    def chunks(self):
        return self

    @property
    def text(self):
        return "".join(segment.text for segment in self)

    @property
    def over_budget(self):
        return not self.budget_sufficient

    @property
    def budget_satisfied(self):
        return self.budget_sufficient

    @property
    def remaining_start(self):
        return self.remaining_range.start

    @property
    def remaining_end(self):
        return self.remaining_range.stop

    def as_tuple(self):
        return list(self), self.remaining

    @property
    def shortest(self):
        return self.minimum

    def __eq__(self, other):
        if isinstance(other, tuple):
            return tuple(self) == other
        return super().__eq__(other)

    def __ne__(self, other):
        return not self == other

    def __repr__(self):
        return (
            f"SplitResult({list.__repr__(self)}, remaining={self.remaining!r}, "
            f"remaining_range={self.remaining_range!r})"
        )


def _make_cleaner(
    cleaner,
    tags,
    attributes,
    protocols,
    strip,
    strip_comments,
    css_sanitizer,
    filters,
):
    if cleaner is not None:
        return cleaner
    return Cleaner(
        tags=tags,
        attributes=attributes,
        protocols=protocols,
        strip=strip,
        strip_comments=strip_comments,
        filters=filters,
        css_sanitizer=css_sanitizer,
    )


def _visible_text_from_units(units):
    return "".join(unit.text for unit in units if unit.visible)


def _visible_text_of_cleaned(cleaned, cleaner):
    if not cleaned:
        return ""
    units, _stacks = _token_units(cleaned, cleaner)
    return _visible_text_from_units(units)


def visible_text(text, *, cleaner=None, **cleaner_kwargs):
    """Return the visible text of cleaned HTML.

    This is useful for checking that splitting did not lose or duplicate
    characters.  Entities are decoded and tags are ignored.

    """
    if cleaner is None:
        cleaner = _make_cleaner(
            None,
            cleaner_kwargs.pop("tags", ALLOWED_TAGS),
            cleaner_kwargs.pop("attributes", ALLOWED_ATTRIBUTES),
            cleaner_kwargs.pop("protocols", ALLOWED_PROTOCOLS),
            cleaner_kwargs.pop("strip", False),
            cleaner_kwargs.pop("strip_comments", True),
            cleaner_kwargs.pop("css_sanitizer", None),
            cleaner_kwargs.pop("filters", None),
        )
    cleaned = cleaner.clean(text)
    return _visible_text_of_cleaned(cleaned, cleaner)


def _render_range(units, stacks, start, end):
    parts = [unit.raw for unit in stacks[start]]
    parts.extend(unit.raw for unit in units[start:end])
    parts.extend(f"</{unit.name}>" for unit in reversed(stacks[end]))
    return "".join(parts)


def _clean_balanced(rendered, expected_visible, cleaner):
    """Re-clean a balanced projection without changing its visible order.

    Re-parsing a table fragment can foster-parent text that was emitted inside
    the table.  The projection itself is already built from sanitized units, so
    if the re-clean moves visible text, keep the balanced projection instead
    of publishing reordered content.
    """
    candidate = cleaner.clean(rendered)
    if _visible_text_of_cleaned(candidate, cleaner) != expected_visible:
        return rendered
    return candidate


def _plain_prefix(units, start, budget):
    """Return decoded text parts and unit indexes for a degraded run.

    The decoded form is only a lower-bound estimate; the caller re-cleans the
    candidate and trims it if escaping (for example ``&`` -> ``&amp;``) makes
    it larger than the budget.
    """
    parts = []
    indexes = []
    size = 0

    for index in range(start, len(units)):
        unit = units[index]
        if not unit.visible:
            continue
        unit_size = _byte_length(unit.text)
        if size + unit_size > budget:
            break
        parts.append(unit.text)
        indexes.append(index)
        size += unit_size

    return parts, indexes


def split_clean(
    text,
    budget=None,
    parts=2,
    *,
    max_bytes=None,
    byte_budget=None,
    limit=None,
    max_parts=None,
    cleaner=None,
    tags=ALLOWED_TAGS,
    attributes=ALLOWED_ATTRIBUTES,
    protocols=ALLOWED_PROTOCOLS,
    strip=False,
    strip_comments=True,
    css_sanitizer=None,
    filters=None,
    allow_degraded=True,
    protect_links=True,
    encoding="utf-8",
):
    """Split cleaned HTML into at most ``parts`` budgeted segments.

    :arg str text: HTML fragment to sanitize and split

    :arg int budget: maximum UTF-8 byte length of each returned segment

    :arg int parts: maximum number of segments to return; defaults to 2

    ``max_bytes``, ``byte_budget``, and ``limit`` are accepted as aliases for
    ``budget``; ``max_parts`` is accepted as an alias for ``parts``.

    :arg Cleaner cleaner: optional preconfigured cleaner.  If supplied, the
        same cleaner is used for the initial sanitation and for every
        returned segment.  Otherwise a ``Cleaner`` is built from the policy
        arguments below.

    :arg set tags: allowed tags; see :class:`bleach.sanitizer.Cleaner`
    :arg attributes: allowed attributes; see :class:`bleach.sanitizer.Cleaner`
    :arg protocols: allowed protocols; see :class:`bleach.sanitizer.Cleaner`
    :arg bool strip: strip disallowed tags instead of escaping them
    :arg bool strip_comments: strip HTML comments
    :arg css_sanitizer: CSS sanitizer instance
    :arg list filters: html5lib filters applied by the cleaner
    :arg bool allow_degraded: if the next structured part cannot fit even one
        visible character, return a plain-text part instead.  It is still
        cleaned with the same policy and contains no tags.
    :arg bool protect_links: prefer boundaries outside ``<a>`` elements so
        anchor text is kept whole whenever the budget permits it
    :arg str encoding: only UTF-8 is supported; present for explicitness

    :returns: :class:`SplitResult`

    """
    if budget is None:
        budget = max_bytes if max_bytes is not None else byte_budget
    if budget is None:
        budget = limit
    if max_parts is not None:
        parts = max_parts

    if encoding.lower().replace("-", "").replace("_", "") not in ("utf8",):
        raise ValueError("only UTF-8 byte budgets are supported")
    if not isinstance(budget, int) or isinstance(budget, bool) or budget < 0:
        raise ValueError("budget must be a non-negative integer")
    if not isinstance(parts, int) or isinstance(parts, bool) or parts < 0:
        raise ValueError("parts must be a non-negative integer")

    cleaner = _make_cleaner(
        cleaner,
        tags,
        attributes,
        protocols,
        strip,
        strip_comments,
        css_sanitizer,
        filters,
    )
    cleaned = cleaner.clean(text)
    units, stacks = _token_units(cleaned, cleaner)

    prefix_bytes = [0]
    prefix_visible = [0]
    for unit in units:
        prefix_bytes.append(prefix_bytes[-1] + _byte_length(unit.raw))
        prefix_visible.append(prefix_visible[-1] + unit.visible)

    total_visible = prefix_visible[-1]
    open_bytes = [
        sum(_byte_length(unit.raw) for unit in stack) for stack in stacks
    ]
    close_bytes = [
        sum(_byte_length(f"</{unit.name}>") for unit in stack) for stack in stacks
    ]
    anchor_depth = [
        sum(1 for unit in stack if unit.name == "a") for stack in stacks
    ]

    first_visible_index = next(
        (index for index, unit in enumerate(units) if unit.visible), None
    )
    if first_visible_index is None:
        minimum = ""
        minimum_range = range(0, 0)
    else:
        first_unit = units[first_visible_index]
        minimum = cleaner.clean(first_unit.text)
        minimum_range = range(
            prefix_visible[first_visible_index],
            prefix_visible[first_visible_index] + first_unit.visible,
        )

    def best_end(start, remaining_budget, prefer_links):
        best_any = None
        best_outside_link = None
        for end in range(start + 1, len(units) + 1):
            if prefix_visible[end] == prefix_visible[start]:
                continue
            size = (
                open_bytes[start]
                + prefix_bytes[end]
                - prefix_bytes[start]
                + close_bytes[end]
            )
            if size > remaining_budget:
                continue
            best_any = end
            if anchor_depth[end] == 0:
                best_outside_link = end
        if prefer_links and best_outside_link is not None:
            return best_outside_link
        return best_any

    segments = []
    cursor = 0
    while len(segments) < parts and cursor < len(units):
        end = best_end(cursor, budget, protect_links)
        rendered = None

        if end is not None:
            rendered = _render_range(units, stacks, cursor, end)
            expected_visible = _visible_text_from_units(units[cursor:end])
            candidate = _clean_balanced(rendered, expected_visible, cleaner)
            # Raw projection is usually already canonical.  If the re-clean
            # changes its size, move the boundary left until it fits.
            while _byte_length(candidate) > budget and end > cursor + 1:
                end -= 1
                if prefix_visible[end] == prefix_visible[cursor]:
                    continue
                rendered = _render_range(units, stacks, cursor, end)
                expected_visible = _visible_text_from_units(units[cursor:end])
                candidate = _clean_balanced(rendered, expected_visible, cleaner)
            if (
                _byte_length(candidate) <= budget
                and prefix_visible[end] > prefix_visible[cursor]
            ):
                segments.append(
                    Segment(
                        candidate,
                        start=prefix_visible[cursor],
                        end=prefix_visible[end],
                        text=expected_visible,
                        degraded=False,
                    )
                )
                cursor = end
                continue

        if not allow_degraded or budget == 0:
            break

        plain_parts, plain_indexes = _plain_prefix(units, cursor, budget)
        if not plain_indexes:
            break

        candidate = ""
        while plain_indexes:
            candidate = cleaner.clean("".join(plain_parts))
            if candidate and _byte_length(candidate) <= budget:
                break
            plain_parts.pop()
            plain_indexes.pop()

        if not plain_indexes or not candidate:
            break
        last_unit = plain_indexes[-1]
        segments.append(
            Segment(
                candidate,
                start=prefix_visible[cursor],
                end=prefix_visible[last_unit + 1],
                text=_visible_text_of_cleaned(candidate, cleaner),
                degraded=True,
            )
        )
        cursor = last_unit + 1

    remaining = ""
    remaining_text = ""
    if cursor < len(units):
        rendered = _render_range(units, stacks, cursor, len(units))
        remaining_text = _visible_text_from_units(units[cursor:])
        if remaining_text:
            remaining = _clean_balanced(rendered, remaining_text, cleaner)
    if not remaining_text:
        remaining = ""

    return SplitResult(
        segments,
        remaining=remaining,
        remaining_range=range(total_visible, total_visible)
        if not remaining_text
        else range(prefix_visible[cursor], total_visible),
        remaining_text=remaining_text,
        minimum=minimum,
        minimum_range=minimum_range,
        budget=budget,
        complete=not remaining_text,
    )


# Straightforward aliases.  They exist because callers describe this operation
# as splitting HTML, splitting a comment, or projecting a body onto a budget.
Projection = SplitResult
BudgetProjection = SplitResult
split_html = split_clean
split_comment = split_clean
split_sanitized = split_clean
clean_split = split_clean
clean_segments = split_clean
project = split_clean
project_segments = split_clean
fit = split_clean
fit_to_budget = split_clean
budgeted_split = split_clean
split_budget = split_clean
html_split = split_clean
clean_and_split = split_clean


def split_with_remainder(text, budget=None, parts=2, **kwargs):
    """Return ``(segments, remaining_html)``.

    This is a convenience wrapper for callers that prefer tuple unpacking.
    """
    result = split_clean(text, budget, parts=parts, **kwargs)
    return list(result), result.remaining


def truncate(text, budget=None, **kwargs):
    """Return only the first segment that fits, or an empty string."""
    result = split_clean(text, budget, parts=1, **kwargs)
    return str(result[0]) if result else ""


truncate_html = truncate
split = split_clean
