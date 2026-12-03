from __future__ import annotations

import pytest

from csp.constants import HEADER, NONE, SELF
from csp.policies import (
    BASE_POLICIES,
    READ_ONLY_POLICY,
    STANDARD_POLICY,
    PolicyBase,
    PolicyConfigurationError,
    get_base_policy,
)
from csp.utils import build_policy


def test_standard_policy_resolves_same_origin_default() -> None:
    assert STANDARD_POLICY.resolved_directives() == {"default-src": [SELF]}
    assert build_policy(config=STANDARD_POLICY.resolved_directives()) == "default-src 'self'"


def test_read_only_policy_inherits_standard_and_adds_guards() -> None:
    resolved = READ_ONLY_POLICY.resolved_directives()
    assert resolved["default-src"] == [SELF]
    assert resolved["object-src"] == [NONE]
    assert resolved["base-uri"] == [SELF]
    assert resolved["form-action"] == [SELF]
    assert resolved["frame-ancestors"] == [SELF]
    assert READ_ONLY_POLICY.parent is STANDARD_POLICY


def test_named_base_policy_registry() -> None:
    assert get_base_policy("standard") is STANDARD_POLICY
    assert get_base_policy("read-only") is READ_ONLY_POLICY
    assert get_base_policy("readonly") is READ_ONLY_POLICY
    assert BASE_POLICIES["readonly"] is READ_ONLY_POLICY
    with pytest.raises(PolicyConfigurationError):
        get_base_policy("does-not-exist")


def test_inherit_replaces_only_declared_keys_and_keeps_parent() -> None:
    parent = PolicyBase.from_directives(
        {"default-src": [SELF], "script-src": [SELF, "https://cdn.example"]},
        name="parent",
    )
    child = parent.inherit(
        "child",
        directives={"default-src": ["https://app.example"]},
        updates={"img-src": ["https://img.example"]},
    )

    resolved = child.resolved_directives()
    assert resolved["default-src"] == ["https://app.example"]
    assert resolved["script-src"] == [SELF, "https://cdn.example"]
    assert resolved["img-src"] == ["https://img.example"]
    # The parent chain is untouched by derivation.
    assert parent.resolved_directives() == {
        "default-src": [SELF],
        "script-src": [SELF, "https://cdn.example"],
    }


def test_tighten_appends_without_mutating_base() -> None:
    base = PolicyBase.from_directives({"script-src": [SELF]}, name="app")
    tightened = base.tighten({"script-src": ["https://strict.example"], "frame-ancestors": [SELF]})

    assert tightened.resolved_directives()["script-src"] == [SELF, "https://strict.example"]
    assert tightened.resolved_directives()["frame-ancestors"] == [SELF]
    # Append-only derivation never mutates the shared base policy.
    assert base.resolved_directives() == {"script-src": [SELF]}
    assert "https://strict.example" not in base.resolved_directives()["script-src"]


def test_tighten_rejects_directive_outside_allow_list() -> None:
    base = PolicyBase.from_directives({"default-src": [SELF]})
    with pytest.raises(PolicyConfigurationError, match="outside the allowed tightening set"):
        base.tighten({"report-uri": ["https://report.example"]})


def test_tighten_rejects_disabling_boolean_directive() -> None:
    base = PolicyBase.from_directives({"default-src": [SELF]})
    with pytest.raises(PolicyConfigurationError, match="Boolean directive"):
        base.tighten({"upgrade-insecure-requests": False})


def test_tighten_rejects_empty_or_non_string_sources() -> None:
    base = PolicyBase.from_directives({"default-src": [SELF]})
    with pytest.raises(PolicyConfigurationError, match="non-empty source expressions"):
        base.tighten({"img-src": [""]})
    with pytest.raises(PolicyConfigurationError, match="non-empty source expressions"):
        base.tighten({"img-src": [123]})


def test_tighten_accepts_boolean_enable_and_set_values() -> None:
    base = PolicyBase.from_directives({"default-src": [SELF]})
    tightened = base.tighten(
        {"upgrade-insecure-requests": True, "img-src": {"data:", SELF}},
        allowed=frozenset({"upgrade-insecure-requests", "img-src"}),
    )
    resolved = tightened.resolved_directives()
    assert resolved["upgrade-insecure-requests"] == [True]
    assert set(resolved["img-src"]) == {"data:", SELF}


def test_resolved_directives_are_copies() -> None:
    policy = PolicyBase.from_directives({"img-src": [SELF]})
    resolved = policy.resolved_directives()
    resolved["img-src"].append("https://mutated.example")
    assert policy.resolved_directives()["img-src"] == [SELF]


def test_read_only_tightening_renders_through_builder() -> None:
    header = READ_ONLY_POLICY.build()
    directives = {}
    for part in header.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0]] = tokens[1:]
    assert directives["default-src"] == [SELF]
    assert directives["object-src"] == [NONE]
    assert set(directives["frame-ancestors"]) == {SELF}
    assert HEADER == "Content-Security-Policy"
