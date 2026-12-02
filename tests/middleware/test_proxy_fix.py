import pytest
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.middleware.proxy_fix import ProxyFixStatus
from werkzeug.routing import Map
from werkzeug.routing import Rule
from werkzeug.test import Client
from werkzeug.test import create_environ
from werkzeug.test import run_wsgi_app
from werkzeug.utils import redirect
from werkzeug.wrappers import Request
from werkzeug.wrappers import Response


@pytest.mark.parametrize(
    ("kwargs", "base", "url_root"),
    (
        pytest.param(
            {},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1",
                "HTTP_X_FORWARDED_PROTO": "https",
            },
            "https://spam/",
            id="for",
        ),
        pytest.param(
            {"x_proto": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_PROTO": "https"},
            "https://spam/",
            id="proto",
        ),
        pytest.param(
            {"x_host": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_HOST": "eggs"},
            "http://eggs/",
            id="host",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://spam:8080/",
            id="port, host without port",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "spam:9000", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://spam:8080/",
            id="port, host with port",
        ),
        pytest.param(
            {"x_port": 1},
            {
                "SERVER_NAME": "spam",
                "SERVER_PORT": "9000",
                "HTTP_X_FORWARDED_PORT": "8080",
            },
            "http://spam:9000/",
            id="port, no host",
        ),
        pytest.param(
            {"x_prefix": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_PREFIX": "/eggs"},
            "http://spam/eggs/",
            id="prefix",
        ),
        pytest.param(
            {"x_for": 1, "x_proto": 1, "x_host": 1, "x_port": 1, "x_prefix": 1},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam:9000",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1",
                "HTTP_X_FORWARDED_PROTO": "https",
                "HTTP_X_FORWARDED_HOST": "eggs",
                "HTTP_X_FORWARDED_PORT": "443",
                "HTTP_X_FORWARDED_PREFIX": "/ham",
            },
            "https://eggs/ham/",
            id="all",
        ),
        pytest.param(
            {"x_for": 2},
            {
                "REMOTE_ADDR": "192.168.0.3",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1, 192.168.0.2",
            },
            "http://spam/",
            id="multiple for",
        ),
        pytest.param(
            {"x_for": 0},
            {
                "REMOTE_ADDR": "192.168.0.1",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.2",
            },
            "http://spam/",
            id="ignore 0",
        ),
        pytest.param(
            {"x_for": 3},
            {
                "REMOTE_ADDR": "192.168.0.1",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.3, 192.168.0.2",
            },
            "http://spam/",
            id="ignore len < trusted",
        ),
        pytest.param(
            {},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.3, 192.168.0.1",
            },
            "http://spam/",
            id="ignore untrusted",
        ),
        pytest.param(
            {"x_for": 2},
            {
                "REMOTE_ADDR": "192.168.0.1",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": ", 192.168.0.3",
            },
            "http://spam/",
            id="ignore empty",
        ),
        pytest.param(
            {"x_for": 2, "x_prefix": 1},
            {
                "REMOTE_ADDR": "192.168.0.2",
                "HTTP_HOST": "spam",
                "HTTP_X_FORWARDED_FOR": "192.168.0.1, 192.168.0.3",
                "HTTP_X_FORWARDED_PREFIX": "/ham, /eggs",
            },
            "http://spam/eggs/",
            id="prefix < for",
        ),
        pytest.param(
            {"x_host": 1},
            {"HTTP_HOST": "spam", "HTTP_X_FORWARDED_HOST": "[2001:db8::a]"},
            "http://[2001:db8::a]/",
            id="ipv6 host",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "[2001:db8::a]", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://[2001:db8::a]:8080/",
            id="ipv6 port, host without port",
        ),
        pytest.param(
            {"x_port": 1},
            {"HTTP_HOST": "[2001:db8::a]:9000", "HTTP_X_FORWARDED_PORT": "8080"},
            "http://[2001:db8::a]:8080/",
            id="ipv6 - port, host with port",
        ),
    ),
)
def test_proxy_fix(monkeypatch, kwargs, base, url_root):
    monkeypatch.setattr(Response, "autocorrect_location_header", True)

    @Request.application
    def app(request):
        # for header
        assert request.remote_addr == "192.168.0.1"
        # proto, host, port, prefix headers
        assert request.url_root == url_root

        urls = url_map.bind_to_request(request)
        parrot_url = urls.build("parrot")
        # build includes prefix
        assert urls.build("parrot") == "/".join((request.script_root, "parrot"))
        # match doesn't include prefix
        assert urls.match("/parrot")[0] == "parrot"

        # With autocorrect_location_header enabled, location header will
        # start with url_root
        return redirect(parrot_url)

    url_map = Map([Rule("/parrot", endpoint="parrot")])
    app = ProxyFix(app, **kwargs)

    base.setdefault("REMOTE_ADDR", "192.168.0.1")
    environ = create_environ(environ_overrides=base)

    # host is always added, remove it if the test doesn't set it
    if "HTTP_HOST" not in base:
        del environ["HTTP_HOST"]

    with pytest.deprecated_call():
        response = Client(app).open(Request(environ))

    assert response.location == f"{url_root}parrot"


def test_audit_records_selected_values_and_partial_status():
    captured = []

    def app(environ, start_response):
        captured.append(environ)
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    environ = create_environ(
        environ_overrides={
            "REMOTE_ADDR": "10.0.0.1",
            "HTTP_HOST": "app.invalid",
            "HTTP_X_FORWARDED_FOR": "203.0.113.10, 198.51.100.5",
            "HTTP_X_FORWARDED_PROTO": "https",
            "HTTP_X_FORWARDED_PREFIX": "/one",
        }
    )
    wrapped = ProxyFix(app, x_for=2, x_proto=1, x_host=1, x_port=1, x_prefix=2)
    run_wsgi_app(wrapped, environ)

    audit = captured[0]["werkzeug.proxy_fix.audit"][0]
    decisions = {decision.field: decision for decision in audit.decisions}

    assert audit.trusted == {
        "for": 2,
        "proto": 1,
        "host": 1,
        "port": 1,
        "prefix": 2,
    }
    assert decisions["for"].status is ProxyFixStatus.SELECTED
    assert decisions["for"].value == "203.0.113.10"
    assert decisions["proto"].status is ProxyFixStatus.SELECTED
    assert decisions["proto"].value == "https"
    assert decisions["host"].status is ProxyFixStatus.MISSING
    assert decisions["host"].value is None
    assert decisions["port"].status is ProxyFixStatus.MISSING
    assert decisions["prefix"].status is ProxyFixStatus.INSUFFICIENT_VALUES
    assert decisions["prefix"].value is None
    assert "198.51.100.5" not in repr(audit.decisions)
    assert "/one" not in repr(audit.decisions)


def test_audit_keeps_outer_snapshot_when_proxy_fix_is_repeated():
    seen = []

    def app(environ, start_response):
        seen.append(environ)
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    environ = create_environ(
        environ_overrides={
            "REMOTE_ADDR": "10.0.1.1",
            "HTTP_HOST": "inner.invalid",
            "SCRIPT_NAME": "/inner",
            "HTTP_X_FORWARDED_FOR": "203.0.113.10, 198.51.100.5",
            "HTTP_X_FORWARDED_HOST": "edge.invalid, middle.invalid",
            "HTTP_X_FORWARDED_PREFIX": "/edge, /middle",
        }
    )
    wrapped = ProxyFix(
        ProxyFix(app, x_for=1, x_host=1, x_prefix=1),
        x_for=2,
        x_host=2,
        x_prefix=2,
    )
    run_wsgi_app(wrapped, environ)

    request_environ = seen[0]
    audit_entries = request_environ["werkzeug.proxy_fix.audit"]
    outer_original = request_environ["werkzeug.proxy_fix.orig"]

    assert len(audit_entries) == 2
    assert outer_original == {
        "REMOTE_ADDR": "10.0.1.1",
        "wsgi.url_scheme": "http",
        "HTTP_HOST": "inner.invalid",
        "SCRIPT_NAME": "/inner",
    }
    assert all(entry.original is outer_original for entry in audit_entries)
    with pytest.raises(TypeError):
        outer_original["REMOTE_ADDR"] = "changed"
    with pytest.raises(TypeError):
        audit_entries[0].trusted["for"] = 1
    assert [entry.trusted["for"] for entry in audit_entries] == [2, 1]
    assert [entry.decisions[0].value for entry in audit_entries] == [
        "203.0.113.10",
        "198.51.100.5",
    ]
    assert request_environ["REMOTE_ADDR"] == "198.51.100.5"
    assert request_environ["HTTP_HOST"] == "middle.invalid"
    assert request_environ["SCRIPT_NAME"] == "/middle"


def test_port_decision_is_not_applied_without_host():
    captured = []

    def app(environ, start_response):
        captured.append(environ)
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    environ = create_environ(environ_overrides={"HTTP_X_FORWARDED_PORT": "8443"})
    del environ["HTTP_HOST"]
    run_wsgi_app(ProxyFix(app, x_proto=0, x_port=1), environ)

    decision = captured[0]["werkzeug.proxy_fix.audit"][0].decisions[3]
    assert decision.status is ProxyFixStatus.NOT_APPLIED
    assert decision.value == "8443"
    assert "HTTP_HOST" not in captured[0]


def test_redirect_and_test_client_use_consistent_accounting(monkeypatch):
    monkeypatch.setattr(Response, "autocorrect_location_header", True)
    seen = []

    @Request.application
    def app(request):
        seen.append(dict(request.environ))

        if request.path == "/first":
            return redirect("/second")

        return Response("done")

    client = Client(ProxyFix(app, x_prefix=1))
    with pytest.deprecated_call():
        response = client.get(
            "/first",
            headers={"X-Forwarded-Prefix": "/mount"},
            follow_redirects=True,
        )

    assert response.status_code == 200
    assert len(seen) == 2
    assert all(
        environ["werkzeug.proxy_fix.orig"]["SCRIPT_NAME"] == "" for environ in seen
    )
    assert all(
        environ["werkzeug.proxy_fix.audit"][0].decisions[4].value == "/mount"
        for environ in seen
    )
    assert all(environ["SCRIPT_NAME"] == "/mount" for environ in seen)
    assert seen[0] is not seen[1]


def test_internal_dispatch_keeps_proxy_fix_accounting():
    seen = []

    def mounted_app(environ, start_response):
        seen.append(environ)
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"mounted"]

    app = DispatcherMiddleware(
        mounted_app,
        {"/dispatch": mounted_app},
    )
    environ = create_environ(
        "/dispatch/resource",
        environ_overrides={"HTTP_X_FORWARDED_PREFIX": "/mount"},
    )
    run_wsgi_app(ProxyFix(app, x_prefix=1), environ)

    request_environ = seen[0]
    assert request_environ["SCRIPT_NAME"] == "/mount/dispatch"
    assert request_environ["werkzeug.proxy_fix.orig"]["SCRIPT_NAME"] == ""
    decision = request_environ["werkzeug.proxy_fix.audit"][0].decisions[4]
    assert decision.status is ProxyFixStatus.SELECTED
    assert decision.value == "/mount"


def test_same_request_has_different_decision_under_two_proxy_topologies():
    headers = {
        "X-Forwarded-For": "203.0.113.10, 198.51.100.5",
        "X-Forwarded-Proto": "http, https",
        "X-Forwarded-Prefix": "/old, /new",
    }

    captured = []

    def capture_app(environ, start_response):
        captured.append(environ)
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"ok"]

    one_proxy = create_environ(
        environ_overrides={
            "REMOTE_ADDR": "10.0.0.1",
            "HTTP_X_FORWARDED_FOR": headers["X-Forwarded-For"],
            "HTTP_X_FORWARDED_PROTO": headers["X-Forwarded-Proto"],
            "HTTP_X_FORWARDED_PREFIX": headers["X-Forwarded-Prefix"],
        }
    )
    run_wsgi_app(ProxyFix(capture_app, x_for=1, x_proto=1, x_prefix=1), one_proxy)

    two_proxies = create_environ(
        environ_overrides={
            "REMOTE_ADDR": "10.0.0.2",
            "HTTP_X_FORWARDED_FOR": headers["X-Forwarded-For"],
            "HTTP_X_FORWARDED_PROTO": headers["X-Forwarded-Proto"],
            "HTTP_X_FORWARDED_PREFIX": headers["X-Forwarded-Prefix"],
        }
    )
    run_wsgi_app(ProxyFix(capture_app, x_for=2, x_proto=2, x_prefix=2), two_proxies)

    one_audit = captured[0]["werkzeug.proxy_fix.audit"][0]
    two_audit = captured[1]["werkzeug.proxy_fix.audit"][0]
    one_decisions = {decision.field: decision for decision in one_audit.decisions}
    two_decisions = {decision.field: decision for decision in two_audit.decisions}

    assert [decision.value for decision in one_audit.decisions if decision.value] == [
        "198.51.100.5",
        "https",
        "/new",
    ]
    assert [decision.value for decision in two_audit.decisions if decision.value] == [
        "203.0.113.10",
        "http",
        "/old",
    ]
    assert one_decisions["for"].trusted == 1
    assert two_decisions["for"].trusted == 2
    assert all(decision.value != "203.0.113.10" for decision in one_audit.decisions)
    assert all(decision.value != "198.51.100.5" for decision in two_audit.decisions)
    assert all(decision.value != "https" for decision in two_audit.decisions)
    assert all(decision.value != "/new" for decision in two_audit.decisions)
    assert captured[0]["REMOTE_ADDR"] == "198.51.100.5"
    assert captured[1]["REMOTE_ADDR"] == "203.0.113.10"
    assert captured[0]["wsgi.url_scheme"] == "https"
    assert captured[1]["wsgi.url_scheme"] == "http"
    assert captured[0]["SCRIPT_NAME"] == "/new"
    assert captured[1]["SCRIPT_NAME"] == "/old"
