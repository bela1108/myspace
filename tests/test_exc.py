import json

import pytest

from webob import exc as webob_exc
from webob import Response
from webob.dec import wsgify
from webob.request import Request


def make_environ(accept=None, **environ):
    headers = {}
    if accept is not None:
        headers["Accept"] = accept
    return Request.blank("/error", environ=environ, headers=headers).environ


@wsgify
def method_not_allowed_app(req):
    if req.method != "GET":
        raise webob_exc.HTTPMethodNotAllowed()

    return "hello!"


def test_noescape_null():
    assert webob_exc.no_escape(None) == ""


def test_noescape_not_basestring():
    assert webob_exc.no_escape(42) == "42"


def test_noescape_unicode():
    class DummyUnicodeObject:
        def __str__(self):
            return "42"

    duo = DummyUnicodeObject()
    assert webob_exc.no_escape(duo) == "42"


def test_noescape_bytes():
    assert webob_exc.no_escape(b"test") == "test"


def test_strip_tags_empty():
    assert webob_exc.strip_tags("") == ""


def test_strip_tags_newline_to_space():
    assert webob_exc.strip_tags("a\nb") == "a b"


def test_strip_tags_zaps_carriage_return():
    assert webob_exc.strip_tags("a\rb") == "ab"


def test_strip_tags_br_to_newline():
    assert webob_exc.strip_tags("a<br/>b") == "a\nb"


def test_strip_tags_zaps_comments():
    assert webob_exc.strip_tags("a<!--b-->") == "ab"


def test_strip_tags_zaps_tags():
    assert webob_exc.strip_tags("foo<bar>baz</bar>") == "foobaz"


def test_HTTPException():
    _called = []
    _result = object()

    def _response(environ, start_response):
        _called.append((environ, start_response))

        return _result

    environ = {}
    start_response = object()
    exc = webob_exc.HTTPException("testing", _response)
    assert exc.wsgi_response is _response
    result = exc(environ, start_response)
    assert result is result
    assert _called == [(environ, start_response)]


def test_exception_with_unicode_data():
    req = Request.blank("/", method="POST")
    res = req.get_response(method_not_allowed_app)
    assert res.status_code == 405


def test_WSGIHTTPException_headers():
    exc = webob_exc.WSGIHTTPException(
        headers=[("Set-Cookie", "a=1"), ("Set-Cookie", "a=2")]
    )
    mixed = exc.headers.mixed()
    assert mixed["set-cookie"] == ["a=1", "a=2"]


def test_WSGIHTTPException_w_body_template():
    from string import Template

    TEMPLATE = "$foo: $bar"
    exc = webob_exc.WSGIHTTPException(body_template=TEMPLATE)
    assert exc.body_template == TEMPLATE
    assert isinstance(exc.body_template_obj, Template)
    assert exc.body_template_obj.substitute({"foo": "FOO", "bar": "BAR"}) == "FOO: BAR"


def test_WSGIHTTPException_w_empty_body():
    class EmptyOnly(webob_exc.WSGIHTTPException):
        empty_body = True

    exc = EmptyOnly(content_type="text/plain", content_length=234)
    assert "content_type" not in exc.__dict__
    assert "content_length" not in exc.__dict__


def test_WSGIHTTPException___str__():
    exc1 = webob_exc.WSGIHTTPException(detail="Detail")
    assert str(exc1) == "Detail"

    class Explain(webob_exc.WSGIHTTPException):
        explanation = "Explanation"

    assert str(Explain()) == "Explanation"


def test_WSGIHTTPException_plain_body_no_comment():
    class Explain(webob_exc.WSGIHTTPException):
        code = "999"
        title = "Testing"
        explanation = "Explanation"

    exc = Explain(detail="Detail")
    assert exc.plain_body({}) == "999 Testing\n\nExplanation\n\n Detail  "


def test_WSGIHTTPException_html_body_w_comment():
    class Explain(webob_exc.WSGIHTTPException):
        code = "999"
        title = "Testing"
        explanation = "Explanation"

    exc = Explain(detail="Detail", comment="Comment")
    assert exc.html_body({}) == (
        "<html>\n"
        " <head>\n"
        "  <title>999 Testing</title>\n"
        " </head>\n"
        " <body>\n"
        "  <h1>999 Testing</h1>\n"
        "  Explanation<br /><br />\n"
        "Detail\n"
        "<!-- Comment -->\n\n"
        " </body>\n"
        "</html>"
    )


def test_WSGIHTTPException_json_body_no_comment():
    class ValidationError(webob_exc.WSGIHTTPException):
        code = "422"
        title = "Validation Failed"
        explanation = "Validation of an attribute failed."

    exc = ValidationError(detail='Attribute "xyz" is invalid.')
    body = exc.json_body({})
    assert json.loads(body) == {
        "code": "422 Validation Failed",
        "title": "Validation Failed",
        "message": "Validation of an attribute failed.<br /><br />\nAttribute"
        ' "xyz" is invalid.\n\n',
    }


def test_WSGIHTTPException_respects_application_json():
    class ValidationError(webob_exc.WSGIHTTPException):
        code = "422"
        title = "Validation Failed"
        explanation = "Validation of an attribute failed."

    def start_response(status, headers, exc_info=None):
        # check that json doesn't contain a charset
        assert ("Content-Type", "application/json") in headers
        pass

    exc = ValidationError(detail='Attribute "xyz" is invalid.')
    resp = exc.generate_response(
        environ={
            "wsgi.url_scheme": "HTTP",
            "SERVER_NAME": "localhost",
            "SERVER_PORT": "80",
            "REQUEST_METHOD": "PUT",
            "HTTP_ACCEPT": "application/json",
        },
        start_response=start_response,
    )
    assert json.loads(resp[0].decode("utf-8")) == {
        "code": "422 Validation Failed",
        "title": "Validation Failed",
        "message": "Validation of an attribute failed.<br /><br />\nAttribute"
        ' "xyz" is invalid.\n\n',
    }


def test_WSGIHTTPException_respects_accept_text_html():
    def start_response(status, headers, exc_info=None):
        for header in headers:
            if header[0] == "Content-Type":
                assert header[1].startswith("text/html")

    exc = webob_exc.WSGIHTTPException()
    exc.generate_response(
        environ={
            "wsgi.url_scheme": "HTTP",
            "SERVER_NAME": "localhost",
            "SERVER_PORT": "80",
            "REQUEST_METHOD": "GET",
            "HTTP_ACCEPT": "text/html",
        },
        start_response=start_response,
    )


def test_WSGIHTTPException_respects_accept_text_plain():
    def start_response(status, headers, exc_info=None):
        for header in headers:
            if header[0] == "Content-Type":
                assert header[1].startswith("text/plain")

    exc = webob_exc.WSGIHTTPException()
    exc.generate_response(
        environ={
            "wsgi.url_scheme": "HTTP",
            "SERVER_NAME": "localhost",
            "SERVER_PORT": "80",
            "REQUEST_METHOD": "GET",
            "HTTP_ACCEPT": "text/plain",
        },
        start_response=start_response,
    )


def test_WSGIHTTPException_respects_accept_star_star():
    def start_response(status, headers, exc_info=None):
        for header in headers:
            if header[0] == "Content-Type":
                assert header[1].startswith("text/html")

    exc = webob_exc.WSGIHTTPException()
    exc.generate_response(
        environ={
            "wsgi.url_scheme": "HTTP",
            "SERVER_NAME": "localhost",
            "SERVER_PORT": "80",
            "REQUEST_METHOD": "GET",
            "HTTP_ACCEPT": "*/*",
        },
        start_response=start_response,
    )


def test_WSGIHTTPException_allows_custom_json_formatter():
    def json_formatter(body, status, title, environ):
        return {"fake": True}

    class ValidationError(webob_exc.WSGIHTTPException):
        code = "422"
        title = "Validation Failed"
        explanation = "Validation of an attribute failed."

    exc = ValidationError(
        detail='Attribute "xyz" is invalid.', json_formatter=json_formatter
    )
    body = exc.json_body({})
    assert json.loads(body) == {"fake": True}


def test_wsgi_http_exception_disclosure_layers_have_separate_documents():
    error = webob_exc.HTTPBadRequest(
        detail="private detail", comment="private comment"
    )
    environ = make_environ("application/json")

    status_body, content_type = error.disclosure_document(
        environ, webob_exc.DISCLOSURE_STATUS
    )
    public_body, _ = error.disclosure_document(
        environ, webob_exc.DISCLOSURE_PUBLIC
    )
    restricted_body, _ = error.disclosure_document(
        environ, webob_exc.DISCLOSURE_RESTRICTED
    )

    status_document = json.loads(status_body)
    public_document = json.loads(public_body)
    restricted_document = json.loads(restricted_body)

    assert content_type == "application/json"
    assert status_document == {
        "error_id": error.error_id,
        "status": "400 Bad Request",
        "code": 400,
        "title": "Bad Request",
    }
    assert "message" not in status_document
    assert public_document["message"] == error.explanation
    assert "private detail" not in public_body
    assert "private comment" not in public_body
    assert restricted_document["detail"] == "private detail"
    assert restricted_document["comment"] == "private comment"
    assert restricted_document["diagnostics"]["error_id"] == error.error_id


def test_wsgi_http_exception_disclosure_identity_passes_to_subrequest():
    error = webob_exc.HTTPBadRequest()
    outer_environ = make_environ()
    identity = error.bind_identity(outer_environ)
    subrequest_environ = make_environ()
    subrequest_environ[webob_exc.ERROR_ID_ENVIRON_KEY] = outer_environ[
        webob_exc.ERROR_ID_ENVIRON_KEY
    ]

    subrequest_error = webob_exc.HTTPBadRequest()
    subrequest_identity = subrequest_error.bind_identity(subrequest_environ)

    assert identity == subrequest_identity
    assert outer_environ[webob_exc.ERROR_ID_ENVIRON_KEY] == identity


@pytest.mark.parametrize(
    ("accept", "content_type"),
    [
        ("application/json", "application/json"),
        ("text/html", "text/html; charset=UTF-8"),
    ],
)
def test_wsgi_http_exception_json_and_html_explain_same_thing(
    accept, content_type
):
    error = webob_exc.HTTPBadRequest(detail="private detail")
    environ = make_environ(accept)
    response = error.disclosed_response(
        environ, webob_exc.DISCLOSURE_PUBLIC
    )

    assert response.status == "400 Bad Request"
    assert response.headers["Content-Type"] == content_type
    assert "private detail" not in response.text
    assert error.error_id in response.text
    assert error.explanation in response.text


def test_wsgi_http_exception_rewrite_exception_keeps_identity():
    error = webob_exc.HTTPBadRequest(
        detail="private detail", comment="private comment"
    )
    identity = error.bind_identity(make_environ())

    public_error = error.rewrite_exception(webob_exc.DISCLOSURE_PUBLIC)

    assert public_error is not error
    assert public_error.error_id == identity
    assert public_error.disclosure == webob_exc.DISCLOSURE_PUBLIC
    assert public_error.detail == "private detail"

    public_environ = make_environ("text/html")
    public_environ[webob_exc.ERROR_ID_ENVIRON_KEY] = identity
    public_response = public_error.disclosed_response(public_environ)

    assert public_response.content_type == "text/html"
    assert identity in public_response.text


def test_wsgi_http_exception_plain_text_disclosure():
    error = webob_exc.HTTPBadRequest(error_id="plain-identity")
    response = error.disclosed_response(
        make_environ("text/plain"), webob_exc.DISCLOSURE_STATUS
    )

    assert response.content_type == "text/plain"
    assert response.text == (
        "error_id: plain-identity\n"
        "status: 400 Bad Request\n"
        "code: 400\n"
        "title: Bad Request"
    )


def test_wsgi_http_exception_named_disclosure_documents():
    error = webob_exc.HTTPBadRequest(detail="private")
    environ = make_environ("application/json")

    assert json.loads(error.status_document(environ)[0])["status"] == (
        "400 Bad Request"
    )
    assert "private" not in error.public_document(environ)[0]
    assert (
        json.loads(error.restricted_document(environ)[0])["detail"]
        == "private"
    )


def test_wsgi_http_exception_restricted_document_omits_empty_diagnostics():
    error = webob_exc.HTTPBadRequest()
    document = json.loads(
        error.restricted_document(make_environ("application/json"))[0]
    )

    assert "detail" not in document
    assert "comment" not in document
    assert document["diagnostics"]["message"] == error.explanation


def test_wsgi_http_exception_rejects_unknown_disclosure_layer():
    error = webob_exc.HTTPBadRequest()
    with pytest.raises(ValueError):
        error.disclosure_document(make_environ(), "internal")


def test_WSGIHTTPException_generate_response():
    def start_response(status, headers, exc_info=None):
        assert ("Content-Type", "text/html; charset=UTF-8") in headers
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "PUT",
        "HTTP_ACCEPT": "text/html",
    }
    excep = webob_exc.WSGIHTTPException()
    assert excep(environ, start_response) == [
        b"<html>\n"
        b" <head>\n"
        b"  <title>500 Internal Server Error</title>\n"
        b" </head>\n"
        b" <body>\n"
        b"  <h1>500 Internal Server Error</h1>\n"
        b"  <br /><br />\n"
        b"\n"
        b"\n\n"
        b" </body>\n"
        b"</html>"
    ]


def test_WSGIHTTPException_call_w_body():
    def start_response(status, headers, exc_info=None):
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "PUT",
    }
    excep = webob_exc.WSGIHTTPException()
    excep.body = b"test"
    assert excep(environ, start_response) == [b"test"]


def test_WSGIHTTPException_wsgi_response():
    def start_response(status, headers, exc_info=None):
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "HEAD",
    }
    excep = webob_exc.WSGIHTTPException()
    assert excep.wsgi_response(environ, start_response) == []


def test_WSGIHTTPException_exception_newstyle():
    def start_response(status, headers, exc_info=None):
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "HEAD",
    }
    excep = webob_exc.WSGIHTTPException()
    webob_exc.newstyle_exceptions = True
    assert excep(environ, start_response) == []


def test_WSGIHTTPException_exception_no_newstyle():
    def start_response(status, headers, exc_info=None):
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "HEAD",
    }
    excep = webob_exc.WSGIHTTPException()
    webob_exc.newstyle_exceptions = False
    assert excep(environ, start_response) == []


def test_HTTPOk_head_of_proxied_head():
    # first set up a response to a HEAD request
    HELLO_WORLD = "Hi!\n"
    CONTENT_TYPE = "application/hello"

    def head_app(environ, start_response):
        """An application object that understands HEAD"""
        status = "200 OK"
        response_headers = [
            ("Content-Type", CONTENT_TYPE),
            ("Content-Length", len(HELLO_WORLD)),
        ]
        start_response(status, response_headers)

        if environ["REQUEST_METHOD"] == "HEAD":
            return []
        else:
            return [HELLO_WORLD]

    def verify_response(resp, description):
        assert resp.content_type == CONTENT_TYPE, description
        assert resp.content_length == len(HELLO_WORLD), description
        assert resp.body == b"", description

    req = Request.blank("/", method="HEAD")
    resp1 = req.get_response(head_app)
    verify_response(resp1, "first response")

    # Copy the response like a proxy server would.
    # Copying an empty body has set content_length
    # so copy the headers only afterwards.
    resp2 = webob_exc.status_map[resp1.status_int](request=req)
    resp2.body = resp1.body
    resp2.headerlist = resp1.headerlist
    verify_response(resp2, "copied response")

    # evaluate it again
    resp3 = req.get_response(resp2)
    verify_response(resp3, "evaluated copy")


def test_HTTPMove():
    def start_response(status, headers, exc_info=None):
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "HEAD",
        "PATH_INFO": "/",
    }
    m = webob_exc._HTTPMove()
    assert m(environ, start_response) == []


def test_HTTPMove_location_not_none():
    def start_response(status, headers, exc_info=None):
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "HEAD",
        "PATH_INFO": "/",
    }
    m = webob_exc._HTTPMove(location="http://example.com")
    assert m(environ, start_response) == []


def test_HTTPMove_location_newlines():
    with pytest.raises(ValueError):
        webob_exc._HTTPMove(location="http://example.com\r\nX-Test: false")


def test_HTTPMove_add_slash_and_location():
    def start_response(status, headers, exc_info=None):
        pass

    with pytest.raises(TypeError):
        webob_exc._HTTPMove(location="http://example.com", add_slash=True)


def test_HTTPMove_call_add_slash():
    def start_response(status, headers, exc_info=None):
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "HEAD",
        "PATH_INFO": "/",
    }
    m = webob_exc._HTTPMove()
    m.add_slash = True
    assert m(environ, start_response) == []


def test_HTTPMove_call_query_string():
    def start_response(status, headers, exc_info=None):
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "HEAD",
    }
    m = webob_exc._HTTPMove()
    m.add_slash = True
    environ["QUERY_STRING"] = "querystring"
    environ["PATH_INFO"] = "/"
    assert m(environ, start_response) == []


@pytest.mark.parametrize(
    "location, expected",
    [
        # protocol-relative URLs must not redirect off-host, just like
        # Response.location (CVE-2024-42353)
        ("//www.example.com/test", "http://localhost/%2fwww.example.com/test"),
        # whitespace must not be usable to smuggle a protocol-relative or
        # absolute URL past the checks (GHSA-fh3h-vg37-cc95 and
        # GHSA-6hx8-3wjj-gr8g)
        ("/\t/www.example.com/test", "http://localhost/%2fwww.example.com/test"),
        (" //www.example.com/test", "http://localhost/ //www.example.com/test"),
        (
            " https://www.example.com/test",
            "http://localhost/ https://www.example.com/test",
        ),
        # relative and absolute locations keep working
        ("test", "http://localhost/test"),
        ("/test", "http://localhost/test"),
        ("https://www.example.com/test", "https://www.example.com/test"),
    ],
)
def test_HTTPMove_location_no_open_redirect(location, expected):
    headers = []

    def start_response(status, response_headers, exc_info=None):
        headers[:] = response_headers

    environ = {
        "wsgi.url_scheme": "http",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "HEAD",
        "PATH_INFO": "/",
    }
    m = webob_exc._HTTPMove(location=location)
    assert m(environ, start_response) == []
    assert dict(headers)["Location"] == expected
    assert m.location == expected


def test_HTTPMove_location_none_defaults_to_request_url():
    headers = []

    def start_response(status, response_headers, exc_info=None):
        headers[:] = response_headers

    environ = {
        "wsgi.url_scheme": "http",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "HEAD",
        "PATH_INFO": "/",
    }
    m = webob_exc._HTTPMove()
    assert m(environ, start_response) == []
    assert dict(headers)["Location"] == "http://localhost/"


def test_HTTPFound_unused_environ_variable():
    class Crashy:
        def __str__(self):
            raise Exception("I crashed!")

    def start_response(status, headers, exc_info=None):
        pass

    environ = {
        "wsgi.url_scheme": "HTTP",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/",
        "HTTP_ACCEPT": "text/html",
        "crashy": Crashy(),
    }

    m = webob_exc._HTTPMove(location="http://www.example.com")
    assert m(environ, start_response) == [
        b"<html>\n"
        b" <head>\n"
        b"  <title>500 Internal Server Error</title>\n"
        b" </head>\n"
        b" <body>\n"
        b"  <h1>500 Internal Server Error</h1>\n"
        b"  The resource has been moved to "
        b'<a href="http://www.example.com">'
        b"http://www.example.com</a>;\n"
        b"you should be redirected automatically.\n"
        b"\n\n"
        b" </body>\n"
        b"</html>"
    ]


def test_HTTPExceptionMiddleware_ok():
    def app(environ, start_response):
        return "123"

    application = app
    m = webob_exc.HTTPExceptionMiddleware(application)
    environ = {}
    start_response = None
    res = m(environ, start_response)
    assert res == "123"


def test_HTTPExceptionMiddleware_exception():
    def wsgi_response(environ, start_response):
        return "123"

    def app(environ, start_response):
        raise webob_exc.HTTPException(None, wsgi_response)

    application = app
    m = webob_exc.HTTPExceptionMiddleware(application)
    environ = {}
    start_response = None
    res = m(environ, start_response)
    assert res == "123"


def test_HTTPExceptionMiddleware_exception_exc_info_none():
    class DummySys:
        def exc_info(self):
            return None

    def wsgi_response(environ, start_response):
        return start_response("200 OK", [], exc_info=None)

    def app(environ, start_response):
        raise webob_exc.HTTPException(None, wsgi_response)

    application = app
    m = webob_exc.HTTPExceptionMiddleware(application)
    environ = {}

    def start_response(status, headers, exc_info):
        pass

    try:
        old_sys = webob_exc.sys
        res = m(environ, start_response)
        assert res is None
    finally:
        webob_exc.sys = old_sys


def test_error_disclosure_middleware_rewrites_local_response_in_two_stages():
    def application(environ, start_response):
        response = Response(
            "database password=secret",
            status="500 Internal Server Error",
            content_type="text/plain",
        )
        return response(environ, start_response)

    events = []
    request = Request.blank(
        "/local-error", headers={"Accept": "application/json"}
    )
    middleware = webob_exc.ErrorDisclosureMiddleware(application, events)
    response = request.get_response(middleware)

    assert response.status_int == 500
    assert response.content_type == "application/json"
    assert "database password=secret" not in response.text
    document = response.json
    assert document["title"] == "Internal Server Error"
    assert document["message"] == "Internal Server Error"
    assert [event["stage"] for event in events] == [
        "public",
        "restricted",
    ]
    assert events[0]["identity"] == events[1]["identity"]
    assert events[0]["identity"] == document["error_id"]
    assert events[0]["body"] == response.text
    assert "database password=secret" in events[1]["body"]


def test_error_disclosure_middleware_json_and_html_are_consistent():
    def application(environ, start_response):
        response = Response(
            "database password=secret", status="500 Internal Server Error"
        )
        return response(environ, start_response)

    json_request = Request.blank(
        "/local-error", headers={"Accept": "application/json"}
    )
    json_request.environ[webob_exc.ERROR_ID_ENVIRON_KEY] = "shared-identity"
    json_response = json_request.get_response(
        webob_exc.ErrorDisclosureMiddleware(application)
    )
    html_request = Request.blank(
        "/local-error", headers={"Accept": "text/html"}
    )
    html_request.environ[webob_exc.ERROR_ID_ENVIRON_KEY] = "shared-identity"
    html_response = html_request.get_response(
        webob_exc.ErrorDisclosureMiddleware(application)
    )

    assert html_response.content_type == "text/html"
    for key, value in json_response.json.items():
        assert f"<dt>{key}</dt><dd>{value}</dd>" in html_response.text
    assert "database password=secret" not in html_response.text


def test_error_disclosure_middleware_rewrites_raised_exception():
    def application(environ, start_response):
        raise webob_exc.HTTPBadRequest(
            detail="request secret", comment="diagnostic secret"
        )

    events = []
    request = Request.blank(
        "/raised-error", headers={"Accept": "application/json"}
    )
    response = request.get_response(
        webob_exc.ErrorDisclosureMiddleware(application, events)
    )

    assert response.status_int == 400
    assert response.content_type == "application/json"
    assert "request secret" not in response.text
    assert "diagnostic secret" not in response.text
    assert [event["stage"] for event in events] == [
        "status",
        "public",
        "restricted",
    ]
    assert len({event["identity"] for event in events}) == 1
    assert events[1]["detail"] == "request secret"
    assert events[2]["comment"] == "diagnostic secret"


def test_error_disclosure_middleware_rewrites_generic_http_exception():
    def wsgi_response(environ, start_response):
        return Response(
            "generic secret",
            status="503 Service Unavailable",
            content_type="text/plain",
        )(environ, start_response)

    def application(environ, start_response):
        raise webob_exc.HTTPException(None, wsgi_response)

    events = []
    request = Request.blank(
        "/generic-error", headers={"Accept": "application/json"}
    )
    response = request.get_response(
        webob_exc.ErrorDisclosureMiddleware(application, events)
    )

    assert response.status_int == 503
    assert "generic secret" not in response.text
    assert [event["stage"] for event in events] == [
        "public",
        "restricted",
    ]
    assert "generic secret" in events[1]["body"]


def test_error_disclosure_middleware_composes_with_exception_middleware():
    def application(environ, start_response):
        raise webob_exc.HTTPBadRequest(detail="wrapped secret")

    wrapped = webob_exc.HTTPExceptionMiddleware(application)
    events = []
    request = Request.blank(
        "/wrapped-error", headers={"Accept": "application/json"}
    )
    response = request.get_response(
        webob_exc.ErrorDisclosureMiddleware(wrapped, events)
    )

    assert response.status_int == 400
    assert "wrapped secret" not in response.text
    assert [event["stage"] for event in events] == [
        "public",
        "restricted",
    ]


def test_error_disclosure_middleware_preserves_identity_for_subrequests():
    seen = []

    def application(environ, start_response):
        seen.append(environ[webob_exc.ERROR_ID_ENVIRON_KEY])
        response = Response("failure", status="502 Bad Gateway")
        return response(environ, start_response)

    request = Request.blank(
        "/subrequest", headers={"Accept": "application/json"}
    )
    request.environ[webob_exc.ERROR_ID_ENVIRON_KEY] = "request-identity"
    response = request.get_response(
        webob_exc.ErrorDisclosureMiddleware(application, [])
    )

    assert seen == ["request-identity"]
    assert response.json["error_id"] == "request-identity"


def test_error_disclosure_middleware_restricted_mode_returns_diagnostics():
    def application(environ, start_response):
        response = Response(
            "database password=secret", status="500 Internal Server Error"
        )
        return response(environ, start_response)

    events = []
    request = Request.blank(
        "/local-error", headers={"Accept": "application/json"}
    )
    middleware = webob_exc.ErrorDisclosureMiddleware(
        application,
        events,
        disclosure=webob_exc.DISCLOSURE_RESTRICTED,
    )
    response = request.get_response(middleware)

    assert response.json["detail"] == "database password=secret"
    assert response.json["comment"] == "database password=secret"
    assert [event["stage"] for event in events] == [
        "public",
        "restricted",
    ]


def test_error_disclosure_middleware_leaves_success_response_alone():
    def application(environ, start_response):
        response = Response("ok")
        return response(environ, start_response)

    events = []
    response = Request.blank("/ok").get_response(
        webob_exc.ErrorDisclosureMiddleware(application, events)
    )

    assert response.text == "ok"
    assert events == []


def test_error_disclosure_middleware_accepts_callable_recorder():
    def application(environ, start_response):
        return Response("failure", status="500 Internal Server Error")(
            environ, start_response
        )

    events = []
    request = Request.blank(
        "/callable-recorder", headers={"Accept": "application/json"}
    )
    middleware = webob_exc.ErrorDisclosureMiddleware(
        application, lambda event: events.append(event)
    )
    request.get_response(middleware)

    assert [event["stage"] for event in events] == [
        "public",
        "restricted",
    ]


def test_error_disclosure_middleware_rejects_status_layer():
    with pytest.raises(ValueError):
        webob_exc.ErrorDisclosureMiddleware(
            None, disclosure=webob_exc.DISCLOSURE_STATUS
        )

    with pytest.raises(ValueError):
        webob_exc.ErrorDisclosureMiddleware(None, disclosure="internal")


def test_status_map_is_deterministic():
    for code, cls in (
        (200, webob_exc.HTTPOk),
        (201, webob_exc.HTTPCreated),
        (202, webob_exc.HTTPAccepted),
        (203, webob_exc.HTTPNonAuthoritativeInformation),
        (204, webob_exc.HTTPNoContent),
        (205, webob_exc.HTTPResetContent),
        (206, webob_exc.HTTPPartialContent),
        (300, webob_exc.HTTPMultipleChoices),
        (301, webob_exc.HTTPMovedPermanently),
        (302, webob_exc.HTTPFound),
        (303, webob_exc.HTTPSeeOther),
        (304, webob_exc.HTTPNotModified),
        (305, webob_exc.HTTPUseProxy),
        (307, webob_exc.HTTPTemporaryRedirect),
        (308, webob_exc.HTTPPermanentRedirect),
        (400, webob_exc.HTTPBadRequest),
        (401, webob_exc.HTTPUnauthorized),
        (402, webob_exc.HTTPPaymentRequired),
        (403, webob_exc.HTTPForbidden),
        (404, webob_exc.HTTPNotFound),
        (405, webob_exc.HTTPMethodNotAllowed),
        (406, webob_exc.HTTPNotAcceptable),
        (407, webob_exc.HTTPProxyAuthenticationRequired),
        (408, webob_exc.HTTPRequestTimeout),
        (409, webob_exc.HTTPConflict),
        (410, webob_exc.HTTPGone),
        (411, webob_exc.HTTPLengthRequired),
        (412, webob_exc.HTTPPreconditionFailed),
        (413, webob_exc.HTTPRequestEntityTooLarge),
        (414, webob_exc.HTTPRequestURITooLong),
        (415, webob_exc.HTTPUnsupportedMediaType),
        (416, webob_exc.HTTPRequestRangeNotSatisfiable),
        (417, webob_exc.HTTPExpectationFailed),
        (422, webob_exc.HTTPUnprocessableEntity),
        (423, webob_exc.HTTPLocked),
        (424, webob_exc.HTTPFailedDependency),
        (428, webob_exc.HTTPPreconditionRequired),
        (429, webob_exc.HTTPTooManyRequests),
        (431, webob_exc.HTTPRequestHeaderFieldsTooLarge),
        (451, webob_exc.HTTPUnavailableForLegalReasons),
        (500, webob_exc.HTTPInternalServerError),
        (501, webob_exc.HTTPNotImplemented),
        (502, webob_exc.HTTPBadGateway),
        (503, webob_exc.HTTPServiceUnavailable),
        (504, webob_exc.HTTPGatewayTimeout),
        (505, webob_exc.HTTPVersionNotSupported),
        (511, webob_exc.HTTPNetworkAuthenticationRequired),
    ):
        assert webob_exc.status_map[code] == cls
