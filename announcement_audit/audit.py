"""Re-clean archived announcements with Bleach without re-exposing sources.

The audit is deliberately offline and deterministic.  A record can end up in
one of three evidence states:

* ``recreatable``: source HTML, cleaning configuration and the published copy
  are all present, so the cleaning can be re-run and compared with what was
  published.
* ``published_only``: the source HTML was collapsed/removed.  The published
  copy can still be inspected, but no complete conclusion is possible.
* ``config_missing``: the cleaning configuration was never declared.  Even
  with a source, the historical cleaning cannot be reconstructed.

Only material already visible in the published copy is reported verbatim.
Source-only material is represented by structural facts and SHA-256 hashes,
never by its text or markup.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any

import bleach
from bleach import html5lib_shim
from bleach._vendor.html5lib.filters.sanitizer import attr_val_is_uri
from bleach.sanitizer import (
    ALLOWED_ATTRIBUTES,
    ALLOWED_PROTOCOLS,
    ALLOWED_TAGS,
    Cleaner,
)

EVIDENCE_RECREATABLE = "recreatable"
EVIDENCE_PUBLISHED_ONLY = "published_only"
EVIDENCE_CONFIG_MISSING = "config_missing"

RENDER_EQUIVALENT = "render_equivalent"
RENDER_CHANGED = "render_changed"
RENDER_UNKNOWN = "render_unknown"

_WALKER = html5lib_shim.getTreeWalker("etree")
_NON_RENDERING_TAGS = frozenset(("head", "script", "style", "template", "title"))
_PRESENTATION_ATTRIBUTES = frozenset(("class", "style", "width", "height", "align"))
_FUNCTIONAL_ATTRIBUTES = frozenset(
    ("href", "src", "action", "formaction", "poster", "xlink:href")
)
_REQUIRED_CONFIG_KEYS = frozenset(
    ("tags", "attributes", "protocols", "strip", "strip_comments")
)


def sha256_text(value: str) -> str:
    """Return a stable hex digest for evidence that must not be quoted."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_serializer() -> html5lib_shim.BleachHTMLSerializer:
    # Match Bleach's Cleaner serializer so canonicalization and re-cleaning use
    # the same HTML serializer; only the sanitizer filter differs.
    return html5lib_shim.BleachHTMLSerializer(
        quote_attr_values="always",
        omit_optional_tags=False,
        escape_lt_in_attrs=True,
        resolve_entities=False,
        sanitize=False,
        alphabetical_attributes=False,
    )


def canonical_html(html: str) -> str:
    """Parse an HTML fragment and re-emit it with Bleach's HTML serializer.

    ``tags=None`` keeps the parser from escaping or dropping anything; this is
    a pure parse/serialize normalization pass.
    """
    parser = html5lib_shim.BleachHTMLParser(
        tags=None,
        strip=False,
        consume_entities=False,
        namespaceHTMLElements=False,
    )
    dom = parser.parseFragment(html)
    return _canonical_serializer().render(_WALKER(dom))


def _walk_tokens(html: str) -> list[dict[str, Any]]:
    parser = html5lib_shim.BleachHTMLParser(
        tags=None,
        strip=False,
        consume_entities=False,
        namespaceHTMLElements=False,
    )
    return list(_WALKER(parser.parseFragment(html)))


def _render_relevant_attributes(
    attributes: dict[Any, str]
) -> tuple[tuple[str, str], ...]:
    relevant: list[tuple[str, str]] = []
    for (_, name), value in attributes.items():
        if (
            name in _PRESENTATION_ATTRIBUTES
            or (None, name) in attr_val_is_uri
            or name in _FUNCTIONAL_ATTRIBUTES
        ):
            relevant.append((name, value))
    return tuple(sorted(relevant))


def render_view(html: str) -> list[Any]:
    """Return a nested, hashable view of what a browser renders.

    Comments and non-rendering elements are skipped.  Functional and
    presentation attributes are retained because they change the rendered or
    interactive result; bookkeeping attributes such as ``data-*`` and plain
    container element names without render-relevant attributes are ignored.
    """
    raw_view: list[Any] = []
    skip_depth = 0
    for token in _walk_tokens(html):
        token_type = token["type"]
        if token_type == "StartTag":
            name = token["name"]
            if name in _NON_RENDERING_TAGS:
                skip_depth += 1
                continue
            relevant_attributes = _render_relevant_attributes(token["data"])
            if relevant_attributes:
                raw_view.append(("element", name, relevant_attributes))
        elif token_type == "EndTag":
            if token["name"] in _NON_RENDERING_TAGS and skip_depth:
                skip_depth -= 1
        elif token_type == "Comment":
            continue
        elif skip_depth:
            continue
        elif token_type in ("Characters", "SpaceCharacters"):
            raw_view.append(("text", token["data"]))

    view: list[Any] = []
    text_buffer = []
    for item in raw_view:
        if item[0] == "text":
            text_buffer.append(item[1])
            continue
        if text_buffer:
            view.append(("text", "".join(text_buffer)))
            text_buffer = []
        view.append(item)
    if text_buffer:
        view.append(("text", "".join(text_buffer)))
    return view


def public_links(html: str) -> list[str]:
    """Extract ordinary, already-published link targets for spot checks."""
    links: list[str] = []
    for token in _walk_tokens(html):
        if token["type"] != "StartTag" or token["name"] != "a":
            continue
        href = token["data"].get((None, "href"))
        if href:
            links.append(href)
    return links


def _config_is_declared(config: Any) -> bool:
    return isinstance(config, dict) and _REQUIRED_CONFIG_KEYS.issubset(config)


def build_cleaner(config: dict[str, Any]) -> Cleaner:
    attributes = config.get("attributes", ALLOWED_ATTRIBUTES)
    return Cleaner(
        tags=frozenset(config.get("tags", ALLOWED_TAGS)),
        attributes=attributes,
        protocols=frozenset(config.get("protocols", ALLOWED_PROTOCOLS)),
        strip=config.get("strip", False),
        strip_comments=config.get("strip_comments", True),
        css_sanitizer=config.get("css_sanitizer"),
    )


def _structure(html: str) -> dict[str, Any]:
    tag_counts: Counter[str] = Counter()
    attribute_counts: Counter[str] = Counter()
    comment_count = 0
    for token in _walk_tokens(html):
        token_type = token["type"]
        if token_type in ("StartTag", "EmptyTag"):
            tag_counts[token["name"]] += 1
            for _, name in token["data"]:
                attribute_counts[name] += 1
        elif token_type == "Comment":
            comment_count += 1
    return {
        "tag_counts": dict(sorted(tag_counts.items())),
        "attribute_counts": dict(sorted(attribute_counts.items())),
        "comment_count": comment_count,
    }


def _attribute_effect(attribute: str) -> str:
    if attribute in _FUNCTIONAL_ATTRIBUTES or (None, attribute) in attr_val_is_uri:
        return "functional_render_change"
    if attribute in _PRESENTATION_ATTRIBUTES:
        return "visual_render_change"
    return "render_neutral"


def _structure_changes(source_html: str, cleaned_html: str) -> dict[str, Any]:
    """Diff element-level structural facts without quoting source values.

    Attribute names, tag names and counts are safe structural facts.  Values
    (including collapsed source-only tokens inside attributes) are never
    emitted; the callers can hash or compare them separately.
    """
    before = _element_index(source_html)
    after = _element_index(cleaned_html)
    removed_tag_counts: Counter[str] = Counter()
    removed_attribute_counts: Counter[str] = Counter()
    render_effects: Counter[str] = Counter()

    for (tag, ordinal), before_entry in before.items():
        after_entry = after.get((tag, ordinal))
        if after_entry is None:
            removed_tag_counts[tag] += 1
            for attribute in before_entry["attributes"]:
                removed_attribute_counts[attribute] += 1
                render_effects[_attribute_effect(attribute)] += 1
            continue
        for attribute in before_entry["attributes"] - after_entry["attributes"]:
            removed_attribute_counts[attribute] += 1
            render_effects[_attribute_effect(attribute)] += 1

    removed_comments = max(
        0,
        _structure(source_html)["comment_count"]
        - _structure(cleaned_html)["comment_count"],
    )
    has_render_effect = any(
        effect != "render_neutral" for effect in render_effects
    )
    return {
        "removed_tag_names": sorted(removed_tag_counts),
        "removed_tag_counts": dict(sorted(removed_tag_counts.items())),
        "removed_attribute_names": sorted(removed_attribute_counts),
        "removed_attribute_counts": dict(sorted(removed_attribute_counts.items())),
        "removed_comment_count": removed_comments,
        "attribute_render_effects": dict(sorted(render_effects.items())),
        "structural_render_change": has_render_effect,
        "before_structure": _structure(source_html),
        "after_structure": _structure(cleaned_html),
    }


def _element_index(html: str) -> dict[tuple[str, int], dict[str, Any]]:
    ordinals: Counter[str] = Counter()
    index: dict[tuple[str, int], dict[str, Any]] = {}
    for token in _walk_tokens(html):
        if token["type"] not in ("StartTag", "EmptyTag"):
            continue
        tag = token["name"]
        ordinal = ordinals[tag]
        ordinals[tag] += 1
        index[(tag, ordinal)] = {
            "attributes": {name for (_, name) in token["data"]},
        }
    return index


def _published_baseline(published_html: str, record_id: str, url: str | None) -> dict[str, Any]:
    published_canonical = canonical_html(published_html)
    view = render_view(published_html)
    return {
        "record_id": record_id,
        "announcement_url": url,
        "published_canonical_sha256": sha256_text(published_canonical),
        "published_render_view_sha256": sha256_text(
            json.dumps(view, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        ),
        "published_links": public_links(published_html),
        "published_visible_text": _visible_text(published_html),
        "published_structure": _structure(published_html),
    }


def _visible_text(html: str) -> str:
    parts = [item[1] for item in render_view(html) if item[0] == "text"]
    return "".join(parts).strip()


def audit_record(record: dict[str, Any]) -> dict[str, Any]:
    record_id = str(record["record_id"])
    url = record.get("announcement_url")
    source_html = record.get("source_html")
    published_html = record["published_html"]
    config = record.get("cleaning_config")

    result: dict[str, Any] = _published_baseline(published_html, record_id, url)

    if not source_html:
        result.update(
            {
                "evidence_state": EVIDENCE_PUBLISHED_ONLY,
                "complete_conclusion": False,
                "render_classification": RENDER_UNKNOWN,
                "limitation": (
                    "原文不可得；只能复查仍公布的副本，无法重做历史清洗。"
                ),
            }
        )
        return result

    result["source_sha256"] = sha256_text(source_html)
    if not _config_is_declared(config):
        result.update(
            {
                "evidence_state": EVIDENCE_CONFIG_MISSING,
                "complete_conclusion": False,
                "render_classification": RENDER_UNKNOWN,
                "limitation": (
                    "清洗配置缺失或不完整；无法构造 Cleaner 复现历史转换。"
                ),
            }
        )
        return result

    cleaner = build_cleaner(config)
    recleaned_html = cleaner.clean(source_html)
    recleaned_canonical = canonical_html(recleaned_html)
    published_canonical = canonical_html(published_html)
    source_view = render_view(source_html)
    recleaned_view = render_view(recleaned_html)
    published_view = render_view(published_html)

    cleaning_changed_render = source_view != recleaned_view
    matches_published = recleaned_canonical == published_canonical
    render_matches_published = recleaned_view == published_view
    changes = _structure_changes(source_html, recleaned_html)

    if cleaning_changed_render:
        render_classification = RENDER_CHANGED
    else:
        render_classification = RENDER_EQUIVALENT

    result.update(
        {
            "evidence_state": EVIDENCE_RECREATABLE,
            "complete_conclusion": True,
            "config": _public_config(config),
            "recleaned_canonical_sha256": sha256_text(recleaned_canonical),
            "recleaned_render_view_sha256": sha256_text(
                json.dumps(
                    recleaned_view,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
            ),
            "recleaned_matches_published_bytes": matches_published,
            "recleaned_matches_published_render": render_matches_published,
            "render_classification": render_classification,
            "sanitization_changes": changes,
        }
    )
    return result


def _public_config(config: dict[str, Any]) -> dict[str, Any]:
    """Return only declarative configuration, never announcement contents."""
    return {
        "tags": sorted(config["tags"]),
        "attributes": config["attributes"],
        "protocols": sorted(config["protocols"]),
        "strip": config["strip"],
        "strip_comments": config["strip_comments"],
    }


def load_records(path: str) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as handle:
        payload = json.load(handle)
    records = payload["records"]
    if not isinstance(records, list):
        raise ValueError("records must be a list")
    return records


def audit_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    results = [audit_record(record) for record in records]
    summary = Counter(result["evidence_state"] for result in results)
    render_summary = Counter(result["render_classification"] for result in results)
    return {
        "tool": {
            "name": "bleach",
            "version": bleach.__version__,
            "serializer": "bleach.html5lib_shim.BleachHTMLSerializer",
        },
        "record_count": len(results),
        "evidence_summary": dict(sorted(summary.items())),
        "render_summary": dict(sorted(render_summary.items())),
        "results": results,
    }
