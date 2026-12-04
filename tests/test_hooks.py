from unittest.mock import Mock

import pytest

import requests
from requests import hooks
from requests.models import Response
from requests.sessions import merge_hooks


def hook(value):
    return value[1:]


@pytest.mark.parametrize(
    "hooks_list, result",
    (
        (hook, "ata"),
        ([hook, lambda x: None, hook], "ta"),
    ),
)
def test_hooks(hooks_list, result):
    assert hooks.dispatch_hook("response", {"response": hooks_list}, "Data") == result


def test_default_hooks():
    assert hooks.default_hooks() == {
        "response": [],
        "observe_response": [],
    }


class DummyRaw:
    def __init__(self, body):
        self.body = body
        self.reads = 0

    def read(self, chunk_size):
        self.reads += 1
        chunk = self.body[:chunk_size]
        self.body = self.body[chunk_size:]
        return chunk


def make_response(body=b"response body"):
    response = Response()
    response.status_code = 201
    response.reason = "Created"
    response.headers["Content-Type"] = "application/json"
    response.headers["X-Classification"] = "safe"
    response.url = "https://example.com/resource"
    response.encoding = "utf-8"
    response.raw = DummyRaw(body)
    return response


def test_observation_hooks_receive_independent_selected_views():
    response = make_response()
    observed_statuses = []
    observed_classifications = []

    def observe_status(view):
        observed_statuses.append((view.status_code, view.reason))
        with pytest.raises(AttributeError):
            view.headers

    def observe_classification(view):
        observed_classifications.append(view.headers["X-Classification"])
        with pytest.raises(AttributeError):
            view.status_code

    result = hooks.dispatch_hook(
        "response",
        {
            "observe_response": [
                hooks.observe_response(("status_code", "reason"), observe_status),
                hooks.observe_response(("headers",), observe_classification),
            ]
        },
        response,
    )

    assert result is response
    assert observed_statuses == [(201, "Created")]
    assert observed_classifications == ["safe"]
    assert response.raw.reads == 0
    assert response.content == b"response body"
    assert response.raw.reads == 2


def test_observation_view_cannot_access_response_body_or_raw_stream():
    response = make_response()
    view = hooks.ResponseView(
        response, ("status_code", "headers", "url", "encoding")
    )

    assert view.status_code == 201
    assert view.url == "https://example.com/resource"
    assert set(view) == {"status_code", "headers", "url", "encoding"}

    for field in ("content", "text", "json", "raw", "iter_content"):
        with pytest.raises(AttributeError):
            getattr(view, field)

    with pytest.raises(AttributeError):
        view.status_code = 200

    assert response.raw.reads == 0


def test_observation_view_copies_headers_and_blocks_mutation():
    response = make_response()
    view = hooks.ResponseView(response, ("headers",))

    with pytest.raises(TypeError):
        view.headers["X-Classification"] = "blocked"

    response.headers["X-Classification"] = "changed"
    assert view.headers["X-Classification"] == "safe"
    assert view.headers["x-classification"] == "safe"


def test_response_view_deduplicates_selected_fields():
    response = make_response()
    view = hooks.ResponseView(response, ("status_code", "status_code"))

    assert list(view) == ["status_code"]


def test_response_view_rejects_unselectable_fields():
    response = make_response()

    with pytest.raises(ValueError, match="Unsupported response fields: content, raw"):
        hooks.ResponseView(response, ("status_code", "content", "raw"))

    with pytest.raises(ValueError, match="At least one response field"):
        hooks.ResponseView(response, ())


def test_response_hook_keeps_response_contract_and_runs_observation_hooks():
    response = make_response()
    replacement = make_response(b"replacement body")
    observed = []

    def replace_response(value):
        return replacement

    result = hooks.dispatch_hook(
        "response",
        {
            "response": replace_response,
            "observe_response": hooks.observe_response(
                ("status_code",), lambda view: observed.append(view.status_code)
            ),
        },
        response,
    )

    assert result is replacement
    assert observed == [201]
    assert replacement.content == b"replacement body"
    assert response.raw.reads == 0


def test_urllib3_stream_remains_available_after_observation_hooks():
    response = make_response(b"stream body")
    raw = Mock()
    raw.stream.return_value = iter((b"stream ", b"body"))
    response.raw = raw

    hooks.dispatch_hook(
        "response",
        {
            "observe_response": hooks.observe_response(
                ("status_code", "headers"), lambda view: view.status_code
            )
        },
        response,
    )

    assert b"".join(response.iter_content(8)) == b"stream body"
    response.raw.stream.assert_called_once_with(8, decode_content=True)


def test_merge_hooks_combines_response_and_observation_hooks():
    def response_hook(value):
        return value

    def observation_hook(value):
        return None

    merged = merge_hooks(
        {"response": [], "observe_response": [observation_hook]},
        {"response": [response_hook], "observe_response": []},
    )

    assert merged["response"] == [response_hook]
    assert merged["observe_response"] == [observation_hook]


def test_session_observation_hook_does_not_consume_response_body():
    response = make_response(b"session body")
    adapter = Mock()
    adapter.send.return_value = response

    observed = []
    session = requests.Session()
    session.mount("https://", adapter)
    session.hooks["observe_response"].append(
        hooks.observe_response(
            ("status_code", "headers"),
            lambda view: observed.append(
                (view.status_code, view.headers["X-Classification"])
            ),
        )
    )

    request = session.prepare_request(
        requests.Request("GET", "https://example.com/resource")
    )
    result = session.send(request, stream=True, allow_redirects=False)

    assert result is response
    assert observed == [(201, "safe")]
    assert response.raw.reads == 0
    assert result.content == b"session body"
    assert response.raw.reads == 2


def test_observation_hooks_can_run_without_response_hooks():
    response = make_response()
    observed = []

    result = hooks.dispatch_hook(
        "response",
        {
            "response": [],
            "observe_response": hooks.observe_response(
                ("status_code",), lambda view: observed.append(view.status_code)
            ),
        },
        response,
    )

    assert result is response
    assert observed == [201]
    assert response.raw.reads == 0
