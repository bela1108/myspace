"""Evidence extraction: exception reasons, resolver traces and node maps."""

from __future__ import annotations

import io
import traceback
from typing import Any

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from .paths import render_path, step_to_dict

STYLE_LABELS = {
    "": "plain",
    "'": "single-quoted",
    '"': "double-quoted",
    "|": "literal-block",
    ">": "folded-block",
}


def short_tag(tag: str | None) -> str | None:
    if not tag:
        return None
    prefix = "tag:yaml.org,2002:"
    if tag.startswith(prefix):
        return "!!" + tag[len(prefix):]
    return tag


def style_label(style: str | None) -> str | None:
    if style is None:
        return None
    return STYLE_LABELS.get(style, f"style:{style!r}")


def exception_info(exc: BaseException, stage: str) -> dict[str, Any]:
    """Preserve an exception's reason without swallowing its detail."""
    problem = getattr(exc, "problem", None)
    if problem:
        message = str(problem)
    else:
        raw = str(exc).strip()
        message = raw.splitlines()[0] if raw else ""
    info: dict[str, Any] = {
        "stage": stage,
        "type": type(exc).__name__,
        "message": message,
        "detail": str(exc),
    }
    if problem:
        info["problem"] = str(problem)
    mark = getattr(exc, "problem_mark", None) or getattr(exc, "start_mark", None)
    if mark is not None and hasattr(mark, "line"):
        info["line"] = mark.line + 1
        info["column"] = mark.column + 1
        info["snippet"] = getattr(mark, "get_snippet", lambda: "")()
    frames = traceback.format_exception(type(exc), exc, exc.__traceback__)
    tail = "".join(frames[-4:]).strip()
    info["traceback_tail"] = tail[-1200:]
    return info


def resolution_trace(loader_cls: type, value: str) -> dict[str, Any]:
    """Replay ``BaseResolver.resolve`` first-match logic for one scalar.

    Uses the selected loader's resolver table so the report can name the
    exact implicit rule (tag + compiled pattern) that rewrote a string.
    """
    table: dict[str, list[tuple[str, Any]]] = getattr(
        loader_cls, "yaml_implicit_resolvers", {}) or {}
    first_char = value[0] if value else ""
    bucket = list(table.get(first_char, []))
    wildcard = list(table.get(None, []))
    candidates = []
    matched_tag = None
    matched_pattern = None
    for tag, regexp in bucket + wildcard:
        matched = bool(regexp.match(value))
        candidates.append({
            "tag": short_tag(tag),
            "pattern": getattr(regexp, "pattern", str(regexp)),
            "matched": matched,
        })
        if matched and matched_tag is None:
            matched_tag = tag
            matched_pattern = getattr(regexp, "pattern", str(regexp))
    if matched_tag is None:
        matched_tag = "tag:yaml.org,2002:str"
        matched_pattern = None
    return {
        "value": value,
        "first_char": first_char,
        "matched_tag": short_tag(matched_tag),
        "matched_tag_full": matched_tag,
        "matched_pattern": matched_pattern,
        "candidates": candidates,
        "mechanism": "BaseResolver.resolve scans the first-character bucket "
                     "then wildcard resolvers and returns the first regex match",
    }


def compose_document(text: str, loader_cls: type):
    """Compose one document node with the selected loader (no construction)."""
    loader = loader_cls(io.StringIO(text))
    try:
        return loader.get_single_node()
    finally:
        loader.dispose()


def load_document(text: str, loader_cls: type):
    """Return ``(data, node)`` for a single YAML document.

    Construction errors are attached to the returned exception by the
    caller; composition is attempted separately when construction fails.
    """
    loader = loader_cls(io.StringIO(text))
    try:
        node = loader.get_single_node()
        data = loader.construct_document(node)
        return data, node
    finally:
        loader.dispose()


def _node_path_steps(node: Any) -> list[tuple[str, Any]]:
    """Best-effort path of a node is not needed; inventory walks explicitly."""
    return []


def node_inventory(root: Any) -> list[dict[str, Any]]:
    """Flatten scalar nodes with business paths derived from node structure.

    Mapping scalar keys contribute their raw YAML value as the path segment;
    non-scalar keys are rendered as composite segments.
    """
    rows: list[dict[str, Any]] = []

    def walk(node: Any, steps: list[tuple[str, Any]]) -> None:
        if node is None:
            return
        if isinstance(node, ScalarNode):
            rows.append({
                "path": render_path(steps),
                "path_steps": [step_to_dict(s) for s in steps],
                "value": node.value,
                "tag": short_tag(node.tag),
                "tag_full": node.tag,
                "style": style_label(node.style) or "plain",
                "line": (node.start_mark.line + 1
                         if getattr(node, "start_mark", None) is not None else None),
            })
        elif isinstance(node, SequenceNode):
            for index, child in enumerate(node.value):
                walk(child, steps + [("index", index)])
        elif isinstance(node, MappingNode):
            for key_node, value_node in node.value:
                if isinstance(key_node, ScalarNode):
                    key: Any = key_node.value
                else:
                    key = _composite_node_key(key_node)
                walk(value_node, steps + [("key", key)])
                if isinstance(key_node, (SequenceNode, MappingNode)):
                    walk(key_node, steps + [("key", _composite_node_key(key_node))])

    walk(root, [])
    return rows


def _composite_node_key(node: Any) -> Any:
    if isinstance(node, SequenceNode):
        return [_scalar_value(child) for child in node.value]
    if isinstance(node, MappingNode):
        return {_scalar_value(k): _scalar_value(v) for k, v in node.value}
    return getattr(node, "value", repr(node))


def _scalar_value(node: Any) -> Any:
    if isinstance(node, ScalarNode):
        return node.value
    return _composite_node_key(node)


def find_value_node(root: Any,
                    steps: list[tuple[str, Any]]) -> Any:
    """Descend a composed/represented node tree along business path steps.

    String key steps match scalar key nodes by raw value; index steps match
    sequence positions.  Returns the value node or ``None``.
    """
    node = root
    for kind, value in steps:
        if node is None:
            return None
        if kind == "index":
            if isinstance(node, SequenceNode) and 0 <= int(value) < len(node.value):
                node = node.value[int(value)]
            else:
                return None
        else:
            if not isinstance(node, MappingNode):
                return None
            next_node = None
            for key_node, value_node in node.value:
                if isinstance(key_node, ScalarNode) and key_node.value == value:
                    next_node = value_node
                    break
                if not isinstance(key_node, ScalarNode) and \
                        _composite_node_key(key_node) == value:
                    next_node = value_node
                    break
            node = next_node
    return node


def scalar_node_info(node: Any, *, plain_default: bool = False) -> dict[str, Any]:
    if not isinstance(node, ScalarNode):
        return {}
    return {"tag": short_tag(node.tag), "tag_full": node.tag,
            "style": (style_label(node.style)
                      or ("plain" if plain_default else None)),
            "value": node.value}


def yaml_available() -> bool:
    return True
