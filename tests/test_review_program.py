"""Tests for the purpose-scoped review program."""

from __future__ import annotations

import copy

import pytest
from review_program import Principal
from review_program import Purpose
from review_program import ReviewRequest
from werkzeug.exceptions import abort
from werkzeug.exceptions import Forbidden
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers import Request


def make_review(**kwargs) -> ReviewRequest:
    environ = EnvironBuilder(**kwargs).get_environ()
    return ReviewRequest(Request(environ))


def json_review() -> ReviewRequest:
    return make_review(
        path="/review",
        query_string="tag=a&tag=b",
        method="POST",
        json={"note": "hello"},
        headers={"Authorization": "Bearer secret", "X-Trace": "trace-1"},
    )


def alice_plugin(request: Request) -> Principal:
    return Principal("user-1", "Alice", {"role": "reviewer"})


def bob_plugin(request: Request) -> Principal:
    return Principal("user-2", "Bob", {"role": "admin"})


def test_derived_data_is_scoped_by_purpose() -> None:
    review = json_review()

    # The review program reads the anonymous state first.
    anon_headers = review.headers
    assert "Authorization" not in anon_headers
    assert anon_headers["X-Trace"] == "trace-1"
    first_values = review.values
    assert review.get_json() == {"note": "hello"}
    review.set_context("stage", "intake")

    # The approval plugin succeeds, then the authenticated view is read.
    assert review.approve(alice_plugin)
    assert review.purpose is Purpose.AUTHENTICATED

    # headers, values, get_json, and context coexist per purpose.
    assert review.headers["Authorization"] == "Bearer secret"
    assert review.values is first_values
    assert review.get_json() == {"note": "hello"}
    assert review.context == {}
    review.set_context("stage", "approved")

    # The anonymous cache is untouched by the authenticated reads.
    assert review.anonymous_exit()["context"] == {"stage": "intake"}
    assert review.debug_exit()["context"] == {"stage": "approved"}


def test_aborted_plugin_keeps_anonymous_state() -> None:
    review = json_review()
    review.set_context("stage", "intake")

    def rejecting_plugin(request: Request) -> Principal:
        abort(403)

    assert not review.approve(rejecting_plugin)
    assert review.purpose is Purpose.ANONYMOUS
    assert review.principal is None
    assert len(review.aborts) == 1
    assert review.aborts[0].code == 403

    # The anonymous cache survives the abort intact.
    assert review.context == {"stage": "intake"}

    # An anonymous request is not an authenticated application.
    with pytest.raises(Forbidden):
        review.debug_exit()


def test_json_parse_failure_is_recorded_per_purpose() -> None:
    review = make_review(
        path="/review",
        query_string="tag=a",
        method="POST",
        data="{not json",
        content_type="application/json",
    )

    assert review.get_json() is None
    assert review.json_error is not None
    assert review.json_error.startswith("400")

    # Other derived data still works after the parse failure.
    assert review.values["tag"] == "a"

    assert review.approve(alice_plugin)
    assert review.get_json() is None
    assert review.json_error is not None

    anon = review.anonymous_exit()
    assert anon["json"] is None
    assert anon["json_error"] is not None
    debug = review.debug_exit()
    assert debug["json"] is None
    assert debug["json_error"] is not None


def test_shallow_copy_shares_request_not_stores() -> None:
    review = json_review()
    review.set_context("stage", "intake")
    review.approve(alice_plugin)
    review.set_context("audit", "ok")

    clone = copy.copy(review)
    assert clone.request is review.request
    assert clone.values is review.values
    assert clone.principal is review.principal

    # The debug page works on the copy.
    assert clone.debug_exit()["principal"]["subject"] == "user-1"

    # But it cannot mutate the original's caches through the copy.
    clone.set_context("audit", "tampered")
    clone.headers["X-Injected"] = "1"
    assert review.context == {"audit": "ok"}
    assert "X-Injected" not in review.headers
    assert review.anonymous_exit()["context"] == {"stage": "intake"}


def test_two_principal_switches_keep_exits_disjoint() -> None:
    review = json_review()

    # Anonymous exit: disclosable fields only, never a principal.
    anon = review.anonymous_exit()
    assert anon["purpose"] == "anonymous"
    assert "Authorization" not in anon["headers"]
    assert anon["values"] == {"tag": ["a", "b"]}
    assert "principal" not in anon
    cached_values = review.values

    # First switch: anonymous -> authenticated (Alice).
    assert review.approve(alice_plugin)
    review.set_context("audit", "alice-was-here")
    debug = review.debug_exit()
    assert debug["principal"]["display_name"] == "Alice"
    assert debug["headers"]["Authorization"] == "Bearer secret"
    assert debug["values"] == {"tag": ["a", "b"]}

    # Rework: back to anonymous. The entity must not leak out.
    review.rework()
    anon = review.anonymous_exit()
    assert "principal" not in anon
    assert "Authorization" not in anon["headers"]
    assert review.principal is None
    with pytest.raises(Forbidden):
        review.debug_exit()

    # Second switch: anonymous -> authenticated (Bob).
    assert review.approve(bob_plugin)
    debug = review.debug_exit()
    assert debug["principal"]["display_name"] == "Bob"
    assert debug["principal"]["role"] == "admin"

    # Alice's authenticated context does not leak into Bob's view.
    assert debug["context"] == {}

    # The initially cached query parameters stay compatible throughout.
    assert review.values is cached_values
    assert review.anonymous_exit()["values"] == {"tag": ["a", "b"]}
