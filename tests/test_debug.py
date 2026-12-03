import io
import linecache
import re
import sys
from unittest import mock

import pytest
from conftest import mark_dev_server
from werkzeug.debug import console
from werkzeug.debug import DebuggedApplication
from werkzeug.debug import DebugTraceback
from werkzeug.debug import get_machine_id
from werkzeug.debug.console import HTMLStringO
from werkzeug.debug.repr import debug_repr
from werkzeug.debug.repr import DebugReprGenerator
from werkzeug.debug.repr import dump
from werkzeug.debug.repr import helper
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.test import Client
from werkzeug.test import create_environ
from werkzeug.test import run_wsgi_app
from werkzeug.wrappers import Request
from werkzeug.wrappers import Response


class TestDebugRepr:
    def test_basic_repr(self):
        assert debug_repr([]) == "[]"
        assert debug_repr([1, 2]) == (
            '[<span class="number">1</span>, <span class="number">2</span>]'
        )
        assert debug_repr([1, "test"]) == (
            '[<span class="number">1</span>,'
            ' <span class="string">&#39;test&#39;</span>]'
        )
        assert debug_repr([None]) == '[<span class="object">None</span>]'

    def test_string_repr(self):
        assert debug_repr("") == '<span class="string">&#39;&#39;</span>'
        assert debug_repr("foo") == '<span class="string">&#39;foo&#39;</span>'
        assert debug_repr("s" * 80) == (
            f'<span class="string">&#39;{"s" * 69}'
            f'<span class="extended">{"s" * 11}&#39;</span></span>'
        )
        assert debug_repr("<" * 80) == (
            f'<span class="string">&#39;{"&lt;" * 69}'
            f'<span class="extended">{"&lt;" * 11}&#39;</span></span>'
        )

    def test_string_subclass_repr(self):
        class Test(str):
            pass

        assert debug_repr(Test("foo")) == (
            '<span class="module">test_debug.</span>'
            'Test(<span class="string">&#39;foo&#39;</span>)'
        )

    def test_sequence_repr(self):
        assert debug_repr(list(range(20))) == (
            '[<span class="number">0</span>, <span class="number">1</span>, '
            '<span class="number">2</span>, <span class="number">3</span>, '
            '<span class="number">4</span>, <span class="number">5</span>, '
            '<span class="number">6</span>, <span class="number">7</span>, '
            '<span class="extended"><span class="number">8</span>, '
            '<span class="number">9</span>, <span class="number">10</span>, '
            '<span class="number">11</span>, <span class="number">12</span>, '
            '<span class="number">13</span>, <span class="number">14</span>, '
            '<span class="number">15</span>, <span class="number">16</span>, '
            '<span class="number">17</span>, <span class="number">18</span>, '
            '<span class="number">19</span></span>]'
        )

    def test_mapping_repr(self):
        assert debug_repr({}) == "{}"
        assert debug_repr({"foo": 42}) == (
            '{<span class="pair"><span class="key"><span class="string">&#39;foo&#39;'
            '</span></span>: <span class="value"><span class="number">42'
            "</span></span></span>}"
        )
        assert debug_repr(dict(zip(range(10), [None] * 10, strict=True))) == (
            '{<span class="pair"><span class="key"><span class="number">0'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span>, "
            '<span class="pair"><span class="key"><span class="number">1'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span>, "
            '<span class="pair"><span class="key"><span class="number">2'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span>, "
            '<span class="pair"><span class="key"><span class="number">3'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span>, "
            '<span class="extended">'
            '<span class="pair"><span class="key"><span class="number">4'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span>, "
            '<span class="pair"><span class="key"><span class="number">5'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span>, "
            '<span class="pair"><span class="key"><span class="number">6'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span>, "
            '<span class="pair"><span class="key"><span class="number">7'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span>, "
            '<span class="pair"><span class="key"><span class="number">8'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span>, "
            '<span class="pair"><span class="key"><span class="number">9'
            '</span></span>: <span class="value"><span class="object">None'
            "</span></span></span></span>}"
        )
        assert debug_repr((1, "zwei", "drei")) == (
            '(<span class="number">1</span>, <span class="string">&#39;'
            'zwei&#39;</span>, <span class="string">&#39;drei&#39;</span>)'
        )

    def test_custom_repr(self):
        class Foo:
            def __repr__(self):
                return "<Foo 42>"

        assert debug_repr(Foo()) == '<span class="object">&lt;Foo 42&gt;</span>'

    def test_list_subclass_repr(self):
        class MyList(list):
            pass

        assert debug_repr(MyList([1, 2])) == (
            '<span class="module">test_debug.</span>MyList(['
            '<span class="number">1</span>, <span class="number">2</span>])'
        )

    def test_regex_repr(self):
        assert (
            debug_repr(re.compile(r"foo\d"))
            == "re.compile(<span class=\"string regex\">r'foo\\d'</span>)"
        )

    def test_set_repr(self):
        assert (
            debug_repr(frozenset("x"))
            == 'frozenset([<span class="string">&#39;x&#39;</span>])'
        )
        assert debug_repr(set("x")) == (
            'set([<span class="string">&#39;x&#39;</span>])'
        )

    def test_recursive_repr(self):
        a = [1]
        a.append(a)
        assert debug_repr(a) == '[<span class="number">1</span>, [...]]'

    def test_broken_repr(self):
        class Foo:
            def __repr__(self):
                raise Exception("broken!")

        assert debug_repr(Foo()) == (
            '<span class="brokenrepr">&lt;broken repr (Exception: broken!)&gt;</span>'
        )


class Foo:
    x = 42
    y = 23

    def __init__(self):
        self.z = 15


class TestDebugHelpers:
    def test_object_dumping(self):
        drg = DebugReprGenerator()
        out = drg.dump_object(Foo())
        assert re.search("Details for test_debug.Foo object at", out)
        assert re.search('<th>x.*<span class="number">42</span>', out, flags=re.DOTALL)
        assert re.search('<th>y.*<span class="number">23</span>', out, flags=re.DOTALL)
        assert re.search('<th>z.*<span class="number">15</span>', out, flags=re.DOTALL)

        out = drg.dump_object({"x": 42, "y": 23})
        assert re.search("Contents of", out)
        assert re.search('<th>x.*<span class="number">42</span>', out, flags=re.DOTALL)
        assert re.search('<th>y.*<span class="number">23</span>', out, flags=re.DOTALL)

        out = drg.dump_object({"x": 42, "y": 23, 23: 11})
        assert not re.search("Contents of", out)

        out = drg.dump_locals({"x": 42, "y": 23})
        assert re.search("Local variables in frame", out)
        assert re.search('<th>x.*<span class="number">42</span>', out, flags=re.DOTALL)
        assert re.search('<th>y.*<span class="number">23</span>', out, flags=re.DOTALL)

    def test_debug_dump(self):
        old = sys.stdout
        sys.stdout = HTMLStringO()
        try:
            dump([1, 2, 3])
            x = sys.stdout.reset()
            dump()
            y = sys.stdout.reset()
        finally:
            sys.stdout = old

        assert "Details for list object at" in x
        assert '<span class="number">1</span>' in x
        assert "Local variables in frame" in y
        assert "<th>x" in y
        assert "<th>old" in y

    def test_debug_help(self):
        old = sys.stdout
        sys.stdout = HTMLStringO()
        try:
            helper([1, 2, 3])
            x = sys.stdout.reset()
        finally:
            sys.stdout = old

        assert "Help on list object" in x
        assert "__delitem__" in x

    def test_exc_divider_found_on_chained_exception(self):
        @Request.application
        def app(request):
            def do_something():
                raise ValueError("inner")

            try:
                do_something()
            except ValueError:
                raise KeyError("outer")  # noqa: B904

        debugged = DebuggedApplication(app)
        client = Client(debugged)
        response = client.get("/")
        data = response.text
        assert 'raise ValueError("inner")' in data
        assert '<div class="exc-divider">' in data
        assert 'raise KeyError("outer")' in data


def test_get_machine_id():
    rv = get_machine_id()
    assert isinstance(rv, bytes)


@pytest.mark.parametrize("crash", (True, False))
@mark_dev_server
def test_basic(dev_server, crash):
    c = dev_server(use_debugger=True)
    r = c.request("/crash" if crash else "")
    assert r.status == (500 if crash else 200)

    if crash:
        assert b"The debugger caught an exception in your WSGI application" in r.data
    else:
        assert r.json["PATH_INFO"] == "/"


def test_console_closure_variables(monkeypatch):
    # restore the original display hook
    monkeypatch.setattr(sys, "displayhook", console._displayhook)
    c = console.Console()
    c.eval("y = 5")
    c.eval("x = lambda: y")
    ret = c.eval("x()")
    assert ret == ">>> x()\n5\n"


@pytest.mark.timeout(2)
def test_chained_exception_cycle():
    try:
        try:
            raise ValueError()
        except ValueError:
            raise TypeError()  # noqa: B904
    except TypeError as e:
        # create a cycle and make it available outside the except block
        e.__context__.__context__ = error = e

    # if cycles aren't broken, this will time out
    tb = DebugTraceback(error)
    assert len(tb.all_tracebacks) == 2


def test_exception_without_traceback():
    try:
        raise Exception("msg1")
    except Exception as e:
        # filter_hidden_frames should skip this since it has no traceback
        e.__context__ = Exception("msg2")
        DebugTraceback(e)


@mock.patch.object(linecache, "getlines", autospec=True)
def test_missing_source_lines(mock_getlines: mock.Mock) -> None:
    """Rendering doesn't fail when the line number is beyond the available
    source lines.
    """
    mock_getlines.return_value = ["truncated"]

    try:
        raise ValueError()
    except ValueError as e:
        tb = DebugTraceback(e)

    html = tb.render_traceback_html()
    assert "test_debug.py" in html
    assert "truncated" not in html


def test_debugged_application_pin_security_false():
    """Test that DebuggedApplication can be initialized with pin_security=False."""

    @Request.application
    def app(request):
        return "OK"

    # This should not raise AttributeError
    debugged = DebuggedApplication(app, evalex=True, pin_security=False)
    assert debugged.pin is None


def test_debugger_scoped_to_trusted_host():
    @Request.application
    def app(request):
        raise ValueError("local failure")

    debugged = DebuggedApplication(app, evalex=True)
    debugged.trusted_hosts = ["local.example"]
    client = Client(debugged)

    response = client.get("/", headers={"Host": "local.example"})
    assert response.status_code == 500
    assert "local failure" in response.text
    assert "Werkzeug Debugger" in response.text

    response = client.get("/", headers={"Host": "public.example"})
    assert response.status_code == 500
    assert "local failure" not in response.text
    assert "Werkzeug Debugger" not in response.text

    response = client.get(
        "/?__debugger__=yes&cmd=resource&f=style.css",
        headers={"Host": "local.example"},
    )
    assert response.status_code == 200
    assert response.mimetype == "text/css"

    response = client.get(
        "/?__debugger__=yes&cmd=resource&f=style.css",
        headers={"Host": "public.example"},
    )
    assert response.status_code == 400
    assert response.mimetype != "text/css"

    response = client.get("/console", headers={"Host": "public.example"})
    assert response.status_code == 400


def test_debugger_per_app_boundary_alternating_requests():
    @Request.application
    def local_app(request):
        raise ValueError("only local content")

    @Request.application
    def demo_app(request):
        raise ValueError("only demo content")

    local = DebuggedApplication(local_app, evalex=True)
    local.trusted_hosts = ["local.example"]
    demo = DebuggedApplication(demo_app, evalex=True)
    demo.trusted_hosts = ["demo.example"]
    client = Client(DispatcherMiddleware(local, {"/demo": demo}))

    for host, path, own, other in (
        ("local.example", "/", "only local content", "only demo content"),
        ("demo.example", "/demo", "only demo content", "only local content"),
    ):
        response = client.get(path, headers={"Host": host})
        assert response.status_code == 500
        assert own in response.text
        assert f"ValueError: {other}" not in response.text

        response = client.get(path, headers={"Host": "other.example"})
        assert response.status_code == 500
        assert own not in response.text
        assert other not in response.text
        assert "Werkzeug Debugger" not in response.text

        response = client.get(
            f"{path}?__debugger__=yes&cmd=resource&f=style.css",
            headers={"Host": "other.example"},
        )
        assert response.status_code == 400
        assert response.mimetype != "text/css"


def test_trusted_host_keeps_existing_pin_authorization(monkeypatch):
    monkeypatch.delenv("WERKZEUG_DEBUG_PIN", raising=False)

    @Request.application
    def app(request):
        return "OK"

    debugged = DebuggedApplication(app, evalex=True)
    debugged.trusted_hosts = ["local.example"]
    client = Client(debugged)
    url = f"/?__debugger__=yes&cmd=pinauth&pin={debugged.pin}&s={debugged.secret}"

    response = client.get(url, headers={"Host": "local.example"})
    assert response.json["auth"] is True
    assert response.status_code == 200

    response = client.get(url, headers={"Host": "public.example"})
    assert response.status_code == 400
    assert response.json is None


def test_streaming_error_after_response_started():
    calls = []

    class Stream:
        def __iter__(self):
            return self

        def __next__(self):
            if not calls:
                calls.append("yield")
                return b"partial"

            raise ValueError("after start")

        def close(self):
            calls.append("close")

    @Request.application
    def app(request):
        return Response(Stream())

    debugged = DebuggedApplication(app)
    environ = create_environ("/", headers={"Host": "localhost"})
    errors = io.StringIO()
    environ["wsgi.errors"] = errors
    app_iter, status, headers = run_wsgi_app(debugged, environ)
    assert status == "200 OK"
    chunks = []

    with pytest.raises(ValueError, match="after start"):
        for chunk in app_iter:
            chunks.append(chunk)

    assert chunks == [b"partial"]
    assert calls == ["yield", "close"]
    assert "response headers were already sent" in errors.getvalue()
    assert "Werkzeug Debugger" not in b"".join(chunks).decode()


def test_debug_can_be_disabled_per_request():
    calls = []

    @Request.application
    def app(request):
        calls.append(request.path)
        raise ValueError("not disclosed")

    debugged = DebuggedApplication(
        app, evalex=True, debug=lambda environ: environ["PATH_INFO"] == "/local"
    )
    client = Client(debugged)

    response = client.get("/local")
    assert "not disclosed" in response.text

    response = client.get("/demo")
    assert response.status_code == 500
    assert "not disclosed" not in response.text
    assert "Werkzeug Debugger" not in response.text
    assert calls == ["/local", "/demo"]

    response = client.get("/local", environ_overrides={"werkzeug.debug": False})
    assert response.status_code == 500
    assert "not disclosed" not in response.text
    assert "Werkzeug Debugger" not in response.text
    assert calls == ["/local", "/demo", "/local"]
