import pytest

import requests
from requests import hooks
from requests.models import PreparedRequest


class CountingStream:
    def __init__(self, name):
        self.name = name
        self.closed = False
        self.close_calls = 0
        self.stream_calls = 0
        self.data = [f"{name}-chunk".encode()]

    def stream(self, chunk_size=1, decode_content=True):
        self.stream_calls += 1
        while self.data:
            yield self.data.pop(0)

    def read(self, size=-1):
        if not self.data:
            return b""
        return self.data.pop(0)

    def close(self):
        self.closed = True
        self.close_calls += 1

    def release_conn(self):
        pass


class CountingReadableStream:
    def __init__(self, name):
        self.name = name
        self.closed = False
        self.close_calls = 0
        self.read_calls = 0
        self.data = [f"{name}-chunk".encode()]

    def read(self, size=-1):
        self.read_calls += 1
        if not self.data:
            return b""
        return self.data.pop(0)

    def close(self):
        self.closed = True
        self.close_calls += 1


class FakeTransport:
    def __init__(self):
        self.raw_responses = []
        self.close_order = []

    def send(self, request, **kwargs):
        name = f"raw-{len(self.raw_responses)}"
        raw = CountingStream(name)
        track_close(self, name, raw)
        response = requests.Response()
        response.status_code = 200
        response.raw = raw
        response.request = request
        self.raw_responses.append(raw)
        return response


def build_session():
    transport = FakeTransport()
    session = requests.Session()
    session.get_adapter = lambda url: transport
    request = PreparedRequest()
    request.prepare(method="GET", url="http://example.com/")
    request.hooks = hooks.default_hooks()
    return transport, session, request


def make_response(raw, request):
    response = requests.Response()
    response.status_code = 200
    response.raw = raw
    response.request = request
    return response


def track_close(transport, name, raw):
    close = raw.close

    def record_close():
        transport.close_order.append(name)
        close()

    raw.close = record_close
    return raw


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
    assert hooks.default_hooks() == {"response": []}


def test_ordinary_hook_does_not_receive_lifecycle():
    transport, session, request = build_session()
    seen_kwargs = []

    def ordinary_hook(response, **kwargs):
        seen_kwargs.append(kwargs)

    request.hooks["response"] = [ordinary_hook]
    session.send(request, stream=True, allow_redirects=False)

    assert "lifecycle" not in seen_kwargs[0]


def test_introspection_failure_falls_back_to_ordinary_hook_call(monkeypatch):
    transport, session, request = build_session()

    def ordinary_hook(response):
        response.callable_hook_called = True

    def fail_signature(hook):
        raise ValueError("introspection unavailable")

    monkeypatch.setattr(hooks.inspect, "signature", fail_signature)
    request.hooks["response"] = [ordinary_hook]
    with pytest.raises(TypeError, match="unexpected keyword argument 'stream'"):
        session.send(request, stream=True, allow_redirects=False)

    assert transport.raw_responses[0].closed is True


def test_lifecycle_keyword_rejection_falls_back_to_ordinary_hook_call():
    transport, session, request = build_session()
    calls = []

    def hook_with_lifecycle_signature(response, *, lifecycle=None, **kwargs):
        calls.append(kwargs)
        if lifecycle is not None:
            raise TypeError("got an unexpected keyword argument 'lifecycle'")

    request.hooks["response"] = [hook_with_lifecycle_signature]
    session.send(request, stream=True, allow_redirects=False)

    assert len(calls) == 2
    assert calls[1] == {
        "stream": True,
        "verify": True,
        "cert": None,
        "proxies": {},
    }
    assert transport.raw_responses[0].closed is False


def test_hook_stream_lifecycle_chain():
    transport, session, request = build_session()
    events = []

    def borrowing_hook(response, *, lifecycle, **kwargs):
        assert b"raw-0-chunk" == b"".join(lifecycle.stream())
        events.append("borrowed")
        return lifecycle.borrow()

    def takeover_hook(response, *, lifecycle, **kwargs):
        events.append("took-over")
        return lifecycle.take_over()

    def replacing_hook(response, *, lifecycle, **kwargs):
        assert response.raw is transport.raw_responses[0]
        replacement_raw = CountingStream("replacement")
        replacement = make_response(replacement_raw, response.request)
        events.append("replaced")
        return lifecycle.replace(replacement)

    def ordinary_hook(response, **kwargs):
        response.ordinary_hook_called = True

    request.hooks["response"] = [
        borrowing_hook,
        takeover_hook,
        replacing_hook,
        ordinary_hook,
    ]

    response = session.send(request, stream=True, allow_redirects=False)

    assert events == ["borrowed", "took-over", "replaced"]
    assert response.ordinary_hook_called is True
    assert transport.raw_responses[0].stream_calls == 1
    assert transport.raw_responses[0].closed is False
    assert response.raw.closed is False

    response.close()
    assert response.raw.closed is True


def test_hook_stream_lifecycle_with_non_streaming_request():
    transport, session, request = build_session()

    def borrowing_hook(response, *, lifecycle, **kwargs):
        next(lifecycle.stream())
        return lifecycle.borrow()

    request.hooks["response"] = [borrowing_hook]

    response = session.send(request, stream=False, allow_redirects=False)

    assert response.content == b""
    assert transport.raw_responses[0].stream_calls == 2
    assert transport.raw_responses[0].closed is False


def test_hook_lifecycle_stream_uses_read_without_native_stream():
    raw = CountingReadableStream("readable")
    response = make_response(raw, None)
    lifecycle = hooks.ResponseHookLifecycle(response)

    assert b"readable-chunk" == b"".join(lifecycle.stream())
    assert raw.read_calls == 2
    assert raw.closed is False


def test_hook_stream_lifecycle_closes_owned_stream_on_exception():
    transport, session, request = build_session()

    def failing_hook(response, *, lifecycle, **kwargs):
        raise RuntimeError("hook failed")

    request.hooks["response"] = [failing_hook]

    with pytest.raises(RuntimeError, match="hook failed"):
        session.send(request, stream=True, allow_redirects=False)

    assert transport.raw_responses[0].closed is True


def test_hook_stream_lifecycle_takeover_prevents_exception_cleanup():
    transport, session, request = build_session()

    def takeover_and_fail_hook(response, *, lifecycle, **kwargs):
        lifecycle.take_over()
        raise RuntimeError("hook failed after takeover")

    request.hooks["response"] = [takeover_and_fail_hook]

    with pytest.raises(RuntimeError, match="hook failed after takeover"):
        session.send(request, stream=True, allow_redirects=False)

    assert transport.raw_responses[0].closed is False
    transport.raw_responses[0].close()


def test_hook_replace_failed_closes_unowned_replacement():
    transport, session, request = build_session()
    replacement_raw = None

    def replace_failed_hook(response, *, lifecycle, **kwargs):
        nonlocal replacement_raw
        replacement_raw = CountingStream("failed-replacement")
        track_close(transport, "failed-replacement", replacement_raw)
        replacement = make_response(replacement_raw, response.request)
        return lifecycle.replace_failed(
            RuntimeError("replacement failed"), response=replacement
        )

    request.hooks["response"] = [replace_failed_hook]

    with pytest.raises(RuntimeError, match="replacement failed"):
        session.send(request, stream=True, allow_redirects=False)

    assert transport.raw_responses[0].closed is True
    assert replacement_raw.closed is True
    assert transport.close_order == ["raw-0", "failed-replacement"]


def test_hook_replace_failed_keeps_taken_over_replacement():
    transport, session, request = build_session()
    replacement_raw = None

    def replace_failed_hook(response, *, lifecycle, **kwargs):
        nonlocal replacement_raw
        replacement_raw = CountingStream("owned-replacement")
        track_close(transport, "owned-replacement", replacement_raw)
        replacement = make_response(replacement_raw, response.request)
        return lifecycle.replace_failed(
            RuntimeError("replacement failed"),
            response=replacement,
            take_ownership=True,
        )

    request.hooks["response"] = [replace_failed_hook]

    with pytest.raises(RuntimeError, match="replacement failed"):
        session.send(request, stream=True, allow_redirects=False)

    assert transport.raw_responses[0].closed is True
    assert transport.close_order == ["raw-0"]
    assert replacement_raw.closed is False
    replacement_raw.close()


def test_hook_replace_closes_old_stream_and_exception_closes_new_stream():
    transport, session, request = build_session()
    replacement_raw = None

    def replace_hook(response, *, lifecycle, **kwargs):
        nonlocal replacement_raw
        replacement_raw = CountingStream("replacement")
        track_close(transport, "replacement", replacement_raw)
        replacement = make_response(replacement_raw, response.request)
        return lifecycle.replace(replacement)

    def failing_hook(response, *, lifecycle, **kwargs):
        raise RuntimeError("hook failed after replacement")

    request.hooks["response"] = [replace_hook, failing_hook]

    with pytest.raises(RuntimeError, match="hook failed after replacement"):
        session.send(request, stream=True, allow_redirects=False)

    assert transport.raw_responses[0].closed is True
    assert replacement_raw.closed is True
    assert transport.close_order == ["raw-0", "replacement"]


def test_ordinary_hook_replacements_remain_supported_and_are_cleaned_up():
    transport, session, request = build_session()
    replacement_raw = None

    def replacing_hook(response, **kwargs):
        nonlocal replacement_raw
        replacement_raw = CountingStream("ordinary-replacement")
        return make_response(replacement_raw, response.request)

    def failing_hook(response, *, lifecycle, **kwargs):
        raise RuntimeError("hook failed after ordinary replacement")

    request.hooks["response"] = [replacing_hook, failing_hook]

    with pytest.raises(RuntimeError, match="hook failed after ordinary replacement"):
        session.send(request, stream=True, allow_redirects=False)

    assert replacement_raw.closed is True
