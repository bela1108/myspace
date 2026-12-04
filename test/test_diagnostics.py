from __future__ import annotations

import json

import pytest

import urllib3
from urllib3 import exceptions as urllib3_exceptions
from urllib3.diagnostics import (
    AddressScope,
    DiagnosticProjector,
    DiagnosticProjection,
    Disposition,
    HealthReport,
    HostRole,
    RedactionPolicy,
    attach_projection,
    classify_address_scope,
    classify_host,
    get_projection,
    project_exception,
    scrub_text,
    summarize_projections,
)
from urllib3.util.retry import Retry

try:  # Support running the file directly as well as via the test package.
    from .diagnostic_cases import (
        DEMO_PROXY_PASSWORD,
        DEMO_PROXY_USERNAME,
        DEMO_PROXY_HOST,
        DEMO_PROXY_PORT,
        DEMO_PROXY_URL,
        DEMO_TARGET_HOST,
        PROXY_URL,
        ProxyFirstHopFailureConnection,
        assert_repr_safe,
        build_origin_second_hop_case,
        build_proxy_first_hop_case,
        build_two_failure_cases,
        two_projections,
    )
except ImportError:  # pragma: no cover
    from diagnostic_cases import (  # type: ignore[no-redef]
        DEMO_PROXY_PASSWORD,
        DEMO_PROXY_USERNAME,
        DEMO_PROXY_HOST,
        DEMO_PROXY_PORT,
        DEMO_PROXY_URL,
        DEMO_TARGET_HOST,
        PROXY_URL,
        ProxyFirstHopFailureConnection,
        assert_repr_safe,
        build_origin_second_hop_case,
        build_proxy_first_hop_case,
        build_two_failure_cases,
        two_projections,
    )


SECRET_MARKERS = (DEMO_PROXY_PASSWORD, DEMO_PROXY_USERNAME)


def _all_rendered_objects(projection: DiagnosticProjection):
    objects = [projection, projection.policy]
    objects.extend(projection.nodes)
    objects.extend(projection.attempts)
    objects.extend(projection.endpoints)
    for endpoint in projection.endpoints:
        if endpoint.credentials is not None:
            objects.append(endpoint.credentials)
    return objects


@pytest.mark.parametrize(
    ("host", "scope"),
    [
        ("127.0.0.1", AddressScope.LOOPBACK),
        ("localhost", AddressScope.LOOPBACK),
        ("::1", AddressScope.LOOPBACK),
        ("10.1.2.3", AddressScope.PRIVATE),
        ("192.168.0.10", AddressScope.PRIVATE),
        ("172.16.4.5", AddressScope.PRIVATE),
        ("169.254.1.1", AddressScope.LINK_LOCAL),
        ("fc00::1", AddressScope.UNIQUE_LOCAL),
        ("8.8.8.8", AddressScope.PUBLIC),
        ("origin-demo.example", AddressScope.HOSTNAME),
        (None, AddressScope.UNKNOWN),
    ],
)
def test_classify_address_scope(host, scope):
    assert classify_address_scope(host) is scope


def test_classify_host_combines_role_and_scope():
    classification = classify_host("127.0.0.1", 3128, role=HostRole.PROXY)
    assert classification.role is HostRole.PROXY
    assert classification.scope is AddressScope.LOOPBACK
    assert classification.category == "proxy"
    assert classification.label == "proxy/loopback"
    assert classification.to_dict() == {
        "category": "proxy",
        "role": "proxy",
        "scope": "loopback",
        "label": "proxy/loopback",
    }
    assert str(classification) == "proxy/loopback"


def test_proxy_first_hop_projection_preserves_chain_and_correlation():
    case = build_proxy_first_hop_case()
    projection = case.projection

    assert isinstance(projection, DiagnosticProjection)
    assert projection.root_type == "MaxRetryError"
    assert projection.method == "GET"
    assert projection.request_url == "http://origin-demo.example/health"
    assert projection.primary_host_class.role is HostRole.PROXY
    assert projection.primary_host_class.scope is AddressScope.LOOPBACK
    assert projection.primary_disposition is Disposition.PROXY_UNREACHABLE

    # The same request correlation id is carried by every branch/node.
    assert projection.correlation_id.startswith("req-")
    assert all(
        node.correlation_id == projection.correlation_id for node in projection.nodes
    )
    assert all(
        attempt.correlation_id == projection.correlation_id
        for attempt in projection.attempts
    )

    node_types = {node.exception_type for node in projection.nodes}
    assert {
        "MaxRetryError",
        "ProxyError",
        "NewConnectionError",
        "ConnectionRefusedError",
    } <= node_types

    relations = {edge[2] for edge in projection.edges}
    assert projection.nodes[0].relation == "root"
    assert {
        "reason",
        "original_error",
        "cause",
        "history",
    } <= relations

    # Every history branch resolves to a real projected node.
    assert len(projection.attempts) == 2
    for attempt in projection.attempts:
        assert attempt.disposition is Disposition.PROXY_UNREACHABLE
        assert attempt.host_class is not None
        assert attempt.host_class.role is HostRole.PROXY
        assert projection.node(attempt.node_id) is not None

    # The original exception types and object links are untouched.
    assert isinstance(case.exc, urllib3_exceptions.MaxRetryError)
    assert isinstance(case.exc.reason, urllib3_exceptions.ProxyError)
    assert isinstance(
        case.exc.reason.original_error, urllib3_exceptions.NewConnectionError
    )
    assert isinstance(case.exc.reason.original_error.__cause__, ConnectionRefusedError)
    conn = case.exc.reason.original_error.conn
    assert isinstance(conn, ProxyFirstHopFailureConnection)
    assert conn.has_connected_to_proxy is False
    assert conn.proxy.auth == "demo-user:demo-pass-087"


def test_origin_second_hop_projection_classifies_origin_tls():
    case = build_origin_second_hop_case()
    projection = case.projection

    assert projection.root_type == "MaxRetryError"
    assert projection.request_url == "https://origin-demo.example/health"
    assert projection.primary_host_class.role is HostRole.ORIGIN
    assert projection.primary_host_class.scope is AddressScope.HOSTNAME
    assert projection.primary_disposition is Disposition.ORIGIN_TLS_FAILURE

    node_types = {node.exception_type for node in projection.nodes}
    assert "SSLError" in node_types

    proxy_endpoints = [
        endpoint for endpoint in projection.endpoints if endpoint.role is HostRole.PROXY
    ]
    assert proxy_endpoints, "proxy hop endpoint must be retained"
    proxy = next(
        endpoint
        for endpoint in proxy_endpoints
        if endpoint.host == DEMO_PROXY_HOST and endpoint.port == DEMO_PROXY_PORT
    )
    assert proxy.credentials is not None
    assert proxy.credentials.present is True

    assert len(projection.attempts) == 2
    assert all(
        attempt.disposition is Disposition.ORIGIN_TLS_FAILURE
        for attempt in projection.attempts
    )
    assert all(
        node.correlation_id == projection.correlation_id for node in projection.nodes
    )

    # The raw chain still uses the original urllib3 types.
    assert isinstance(case.exc, urllib3_exceptions.MaxRetryError)
    assert isinstance(case.exc.reason, urllib3_exceptions.SSLError)


def test_two_projections_power_classification_statistics():
    proxy_case, origin_case = build_two_failure_cases()
    projections = [proxy_case.projection, origin_case.projection]

    report = summarize_projections(projections)
    assert isinstance(report, HealthReport)
    assert report.total == 2
    assert report.by_host_class == {"proxy": 1, "origin": 1}
    assert report.by_address_scope == {"loopback": 1, "hostname": 1}
    assert report.by_disposition == {
        "proxy_unreachable": 1,
        "origin_tls_failure": 1,
    }
    assert report.by_host_disposition == {
        "proxy|proxy_unreachable": 1,
        "origin|origin_tls_failure": 1,
    }
    assert report.count("proxy", "proxy_unreachable") == 1
    assert report.count("origin", "origin_tls_failure") == 1
    assert report.count("proxy", "origin_tls_failure") == 0

    report_dict = report.to_dict()
    assert json.loads(report.to_json()) == report_dict
    assert report_dict["by_host_class"] == {"proxy": 1, "origin": 1}

    first, second = two_projections()
    assert first.primary_disposition is Disposition.PROXY_UNREACHABLE
    assert second.primary_disposition is Disposition.ORIGIN_TLS_FAILURE


@pytest.mark.parametrize(
    "builder", [build_proxy_first_hop_case, build_origin_second_hop_case]
)
def test_every_projection_repr_is_credential_free(builder):
    case = builder()
    assert_repr_safe(case)

    projection = case.projection
    for obj in _all_rendered_objects(projection):
        rendered = repr(obj)
        for marker in SECRET_MARKERS:
            assert marker not in rendered

    # The default human rendering and structured JSON are safe too.
    for rendered in (str(projection), projection.render(), projection.to_json()):
        for marker in SECRET_MARKERS:
            assert marker not in rendered
    assert SECRET_MARKERS[1] not in json.dumps(projection.to_dict())

    # The raw urllib3 proxy Url repr is exactly the leak the projection hides.
    raw_proxy_url_repr = repr(PROXY_URL)
    assert DEMO_PROXY_PASSWORD in raw_proxy_url_repr
    assert DEMO_PROXY_URL.startswith("http://demo-user:demo-pass-087@")


def test_policy_gates_addresses_and_credentials_in_dict_only():
    strict_case = build_proxy_first_hop_case(RedactionPolicy.strict())
    strict_projection = strict_case.projection
    strict_dict = strict_projection.to_dict()
    strict_blob = json.dumps(strict_dict)
    for marker in SECRET_MARKERS:
        assert marker not in strict_blob

    strict_proxy = next(
        endpoint for endpoint in strict_dict["endpoints"] if endpoint["role"] == "proxy"
    )
    assert strict_proxy["host"] is None
    assert strict_proxy["port"] is None
    assert strict_proxy["credentials"] == {
        "present": True,
        "username": "***",
        "password": "***",
    }

    reveal_case = build_proxy_first_hop_case(RedactionPolicy.reveal())
    reveal_projection = reveal_case.projection
    reveal_dict = reveal_projection.to_dict()
    reveal_blob = json.dumps(reveal_dict)
    assert DEMO_PROXY_PASSWORD in reveal_blob
    assert DEMO_PROXY_USERNAME in reveal_blob

    reveal_proxy = next(
        endpoint for endpoint in reveal_dict["endpoints"] if endpoint["role"] == "proxy"
    )
    assert reveal_proxy["host"] == DEMO_PROXY_HOST
    assert reveal_proxy["port"] == DEMO_PROXY_PORT
    assert reveal_proxy["credentials"]["username"] == DEMO_PROXY_USERNAME
    assert reveal_proxy["credentials"]["password"] == DEMO_PROXY_PASSWORD

    # Even a revealing policy never leaks credentials through repr/str.
    assert_repr_safe(reveal_case)
    for node in reveal_projection.nodes:
        assert DEMO_PROXY_PASSWORD not in repr(node)
    assert DEMO_PROXY_PASSWORD not in repr(reveal_projection)
    assert DEMO_PROXY_PASSWORD not in str(reveal_projection)

    # A per-call policy override re-projects the retained raw views.
    overridden = strict_projection.to_dict(RedactionPolicy.reveal())
    assert DEMO_PROXY_PASSWORD in json.dumps(overridden)

    # Explicit report rendering follows the policy; str() stays safe.
    assert "127.0.0.1:3128" in reveal_projection.render(RedactionPolicy.reveal())
    assert DEMO_PROXY_PASSWORD in reveal_projection.render(RedactionPolicy.reveal())
    assert DEMO_PROXY_PASSWORD not in str(reveal_projection)


def test_strict_report_masks_addresses_in_text_until_policy_reveals():
    case = build_proxy_first_hop_case()
    projection = case.projection

    strict_report = projection.render()
    strict_json = projection.to_json()
    assert DEMO_PROXY_HOST not in strict_report
    assert DEMO_PROXY_HOST not in strict_json
    assert DEMO_TARGET_HOST not in strict_report
    assert "<redacted-address>" in strict_report
    # Classification labels remain available for the health report.
    assert "proxy/loopback" in strict_report
    assert "proxy_unreachable" in strict_report

    revealed = build_proxy_first_hop_case(RedactionPolicy.reveal()).projection
    revealed_report = revealed.render(RedactionPolicy.reveal())
    assert DEMO_PROXY_HOST in revealed_report
    assert DEMO_TARGET_HOST in revealed_report
    assert DEMO_PROXY_PASSWORD in revealed_report


def test_old_exception_types_still_caught_directly():
    pool = urllib3.HTTPConnectionPool(
        host=DEMO_PROXY_HOST,
        port=DEMO_PROXY_PORT,
        retries=Retry(total=False, backoff_factor=0),
        _proxy=PROXY_URL,
    )
    pool.ConnectionCls = ProxyFirstHopFailureConnection
    with pytest.raises(urllib3_exceptions.ProxyError) as exc_info:
        pool.urlopen(
            "GET",
            "http://origin-demo.example/health",
            retries=pool.retries,
            assert_same_host=False,
        )
    proxy_error = exc_info.value
    assert isinstance(proxy_error, urllib3_exceptions.ProxyError)
    assert isinstance(proxy_error.original_error, urllib3_exceptions.NewConnectionError)
    assert isinstance(proxy_error.original_error.__cause__, ConnectionRefusedError)

    # The same original chain is projectable from the directly raised branch.
    projection = project_exception(proxy_error)
    assert projection.primary_disposition is Disposition.PROXY_UNREACHABLE
    assert projection.primary_host_class.role is HostRole.PROXY
    assert any(node.exception_type == "ProxyError" for node in projection.nodes)


def test_attach_and_get_projection_is_additive():
    case = build_proxy_first_hop_case()
    assert get_projection(case.exc) is None
    attached = attach_projection(case.exc)
    assert get_projection(case.exc) is attached
    assert attached.correlation_id == case.projection.correlation_id
    assert isinstance(case.exc, urllib3_exceptions.MaxRetryError)
    # Attaching never changes the raised exception's type.
    assert type(case.exc) is urllib3_exceptions.MaxRetryError


def test_project_hand_built_chain_without_traceback_or_history():
    conn = ProxyFirstHopFailureConnection(
        DEMO_PROXY_HOST, DEMO_PROXY_PORT, proxy=PROXY_URL
    )
    leaf = urllib3_exceptions.NewConnectionError(
        conn, "Failed to establish a new connection: Connection refused"
    )
    proxy_error = urllib3_exceptions.ProxyError("Unable to connect to proxy", leaf)
    proxy_error.__cause__ = leaf
    pool = urllib3.HTTPConnectionPool(
        DEMO_PROXY_HOST, DEMO_PROXY_PORT, _proxy=PROXY_URL
    )
    root = urllib3_exceptions.MaxRetryError(
        pool, "http://origin-demo.example/health", proxy_error
    )

    projection = project_exception(root)
    assert projection.attempts == ()
    assert projection.primary_disposition is Disposition.PROXY_UNREACHABLE
    assert projection.primary_host_class.role is HostRole.PROXY
    assert {node.exception_type for node in projection.nodes} == {
        "MaxRetryError",
        "ProxyError",
        "NewConnectionError",
    }
    proxy_endpoint = next(
        endpoint
        for endpoint in projection.endpoints
        if endpoint.role is HostRole.PROXY and endpoint.port == DEMO_PROXY_PORT
    )
    assert proxy_endpoint.credentials is not None
    assert DEMO_PROXY_PASSWORD not in repr(projection)


def test_project_plain_exception_and_input_validation():
    projection = project_exception(ValueError("something went wrong"))
    assert projection.root_type == "ValueError"
    assert projection.primary_disposition is Disposition.UNKNOWN
    assert len(projection.nodes) == 1
    assert projection.nodes[0].message == "something went wrong"

    fixed = project_exception(RuntimeError(), correlation_id="req-fixed")
    assert fixed.correlation_id == "req-fixed"

    projector = DiagnosticProjector(RedactionPolicy.reveal())
    projected = projector.project(ValueError())
    assert projected.policy.show_credentials is True

    with pytest.raises(TypeError):
        project_exception("not an exception")  # type: ignore[arg-type]


def test_scrub_text_redacts_userinfo_and_known_secrets():
    scrubbed = scrub_text(
        "proxy http://alice:supersecret@proxy.example:8080 failed",
        secrets=["supersecret", "alice"],
    )
    assert "supersecret" not in scrubbed
    assert "alice:supersecret" not in scrubbed
    assert "proxy.example:8080" in scrubbed
    assert scrub_text(None) == ""


def test_public_api_is_exported_from_urllib3_package():
    assert urllib3.DiagnosticProjection is DiagnosticProjection
    assert urllib3.RedactionPolicy is RedactionPolicy
    assert urllib3.HealthReport is HealthReport
    assert urllib3.project_exception is project_exception
    assert urllib3.summarize_projections is summarize_projections

    import urllib3.diagnostic_projection as shim

    assert shim.DiagnosticProjection is DiagnosticProjection
    assert shim.project_exception is project_exception

    import urllib3.diagnostic as singular_shim

    assert singular_shim.DiagnosticProjection is DiagnosticProjection

    case = build_proxy_first_hop_case()
    assert case.projection.request_id == case.projection.correlation_id
    assert case.projection.disposition_label == "proxy_unreachable"
    assert case.projection.host_category == "proxy"
    assert case.projection.nodes[0].disposition_label == (
        case.projection.nodes[0].disposition.value
    )


def test_health_report_repr_and_render_are_label_only():
    proxy_case, origin_case = build_two_failure_cases()
    report = summarize_projections([proxy_case.projection, origin_case.projection])
    rendered = report.render()
    for marker in SECRET_MARKERS:
        assert marker not in repr(report)
        assert marker not in rendered
        assert marker not in report.to_json()
    assert "proxy=1" in rendered
    assert "origin=1" in rendered
