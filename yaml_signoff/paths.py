"""Shortest business-path rendering and small value helpers.

A path is a tuple of steps.  Each step is either:

* ``("key", key)``    -- a mapping key (any hashable Python value);
* ``("index", i)``     -- a sequence index.

The rendered string is the shortest path a ticket reader can act on:
identifier-like string keys join with dots (``guard.feature_toggle``),
other keys use bracket notation (``guard["x-y"]``) and composite keys are
rendered compactly (``[('route', 'v1')]``).
"""

from __future__ import annotations

import json
import re
from typing import Any

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# A scalar YAML/Python value that carries approved business semantics.
SCALAR_PRIMITIVES = (str, int, float, bool, type(None))


def is_composite_key(key: Any) -> bool:
    """True for mapping keys that are not plain scalar primitives."""
    return not isinstance(key, SCALAR_PRIMITIVES)


def jsonable_key(key: Any) -> Any:
    """Convert a (possibly composite) key into a JSON-safe structure."""
    if key is None or isinstance(key, (str, int, float, bool)):
        return key
    if isinstance(key, tuple):
        return {"__composite__": "tuple",
                "items": [jsonable_key(item) for item in key]}
    if isinstance(key, list):
        return {"__composite__": "list",
                "items": [jsonable_key(item) for item in key]}
    if isinstance(key, frozenset):
        return {"__composite__": "frozenset",
                "items": [jsonable_key(item) for item in sorted(key, key=repr)]}
    if isinstance(key, set):
        return {"__composite__": "set",
                "items": [jsonable_key(item) for item in sorted(key, key=repr)]}
    if isinstance(key, dict):
        return {"__composite__": "mapping",
                "items": [[jsonable_key(k), jsonable_key(v)]
                          for k, v in key.items()]}
    return repr(key)


def step_to_dict(step: tuple[str, Any]) -> dict[str, Any]:
    kind, value = step
    if kind == "index":
        return {"kind": "index", "index": int(value)}
    return {"kind": "key", "key": jsonable_key(value)}


def render_key_segment(key: Any) -> tuple[str, str]:
    """Return ``(rendered, form)`` where form is ident/bracket/composite."""
    if isinstance(key, str):
        if _IDENT_RE.match(key):
            return key, "ident"
        return json.dumps(key, ensure_ascii=False), "bracket"
    if key is None:
        return "null", "bracket"
    if isinstance(key, bool):
        return ("true" if key else "false"), "bracket"
    if isinstance(key, int):
        return str(key), "bracket"
    if isinstance(key, float):
        return repr(key), "bracket"
    if isinstance(key, (tuple, list, set, frozenset, dict)):
        # Python repr keeps scalar element quotes, so the ticket path is
        # unambiguous (e.g. [('route', 'v1')] rather than [(route, v1)]).
        return short_repr(key), "composite"
    return repr(key), "composite"


def render_path(steps: list[tuple[str, Any]] | tuple[tuple[str, Any], ...]) -> str:
    """Render path steps as the shortest ticket-business path."""
    if not steps:
        return "$"
    rendered = ""
    for position, (kind, value) in enumerate(steps):
        if kind == "index":
            rendered += f"[{int(value)}]"
            continue
        segment, form = render_key_segment(value)
        if form == "ident":
            if position == 0 and not rendered:
                rendered = segment
            else:
                rendered = f"{rendered}.{segment}"
        else:
            rendered += f"[{segment}]"
    return rendered


def short_repr(value: Any, limit: int = 120) -> str:
    """A one-line, length-capped ``repr`` for ticket display."""
    try:
        text = repr(value)
    except Exception as exc:  # pragma: no cover - defensive
        text = f"<unreprable {type(value).__name__}: {exc}>"
    text = text.replace("\n", "\\n")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def python_type_name(value: Any) -> str:
    if value is None:
        return "NoneType"
    return type(value).__name__


def find_composite_key_paths(obj: Any,
                             steps: list[tuple[str, Any]] | None = None
                             ) -> list[tuple[str, list[tuple[str, Any]]]]:
    """Return ``(rendered_path, steps)`` for every composite mapping key."""
    steps = list(steps or [])
    found: list[tuple[str, list[tuple[str, Any]]]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_steps = steps + [("key", key)]
            if is_composite_key(key):
                found.append((render_path(key_steps), key_steps))
            found.extend(find_composite_key_paths(value, key_steps))
    elif isinstance(obj, (list, tuple)):
        for index, item in enumerate(obj):
            found.extend(find_composite_key_paths(item, steps + [("index", index)]))
    return found
