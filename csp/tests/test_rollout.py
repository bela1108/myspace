from __future__ import annotations

import json
import threading
from dataclasses import FrozenInstanceError
from typing import Any

from django.http import HttpResponse
from django.test import Client, RequestFactory, override_settings
from django.urls import path

import pytest

from csp.constants import HEADER, HEADER_REPORT_ONLY
from csp.policy_compiler import (
    MODE_REPORT_ONLY,
    PROVENANCE_EXPLICIT,
    PROVENANCE_FALLBACK,
    compile_policy,
    source_set_relation,
    verify_policies,
)
from csp.rollout import GENERATION_HEADER, PolicyGenerationRegistry, SnapshotCSPMiddleware


def _stage_config(host: str) -> dict[str, Any]:
    return {
        "default-src": ["'self'"],
        "script-src": ["'self'", f"https://{host}"],
        "object-src": ["'none'"],
    }


def _snapshot_view(request: Any) -> HttpResponse:
    snapshot = getattr(request, "csp_snapshot", None)
    return HttpResponse(
        json.dumps({"generation": snapshot.generation if snapshot is not None else None}),
        content_type="application/json",
    )


# Used by the full-stack middleware test via ROOT_URLCONF = csp.tests.test_rollout.
urlpatterns = [
    path("snapshot-view/", _snapshot_view, name="snapshot-view"),
]


def test_compile_classifies_explicit_and_fallback_directives() -> None:
    snapshot = compile_policy(
        {
            "default-src": ["'self'"],
            "script-src": ["'self'", "https://cdn.example.com"],
            "worker-src": ["'self'"],
        },
        stage="classification",
    )

    assert snapshot.header_name == HEADER
    assert snapshot.mode == "enforce"

    script_src = snapshot.effective["script-src"]
    assert script_src.provenance == PROVENANCE_EXPLICIT
    assert script_src.sources == ("'self'", "https://cdn.example.com")

    img_src = snapshot.effective["img-src"]
    assert img_src.provenance == PROVENANCE_FALLBACK
    assert img_src.fallback_chain == ("default-src",)
    assert img_src.sources == ("'self'",)

    worker_src = snapshot.effective["worker-src"]
    assert worker_src.provenance == PROVENANCE_EXPLICIT

    frame_src = snapshot.effective["frame-src"]
    assert frame_src.provenance == PROVENANCE_FALLBACK
    assert frame_src.fallback_chain == ("child-src", "default-src")
    assert frame_src.sources == ("'self'",)

    chained = compile_policy({"default-src": ["'self'"], "child-src": ["'self'", "https://child.example.com"]})
    assert chained.effective["frame-src"].sources == ("'self'", "https://child.example.com")
    assert chained.effective["worker-src"].sources == ("'self'", "https://child.example.com")
    assert chained.effective["frame-src"].fallback_chain == ("child-src", "default-src")


def test_compile_raw_string_report_only_and_boolean_directive() -> None:
    snapshot = compile_policy(
        "default-src 'self'; script-src 'self' https://x.test; upgrade-insecure-requests",
        mode=MODE_REPORT_ONLY,
        stage="dry-run",
    )

    assert snapshot.header_name == HEADER_REPORT_ONLY
    assert snapshot.is_report_only is True
    assert snapshot.effective["script-src"].sources == ("'self'", "https://x.test")
    assert snapshot.effective["upgrade-insecure-requests"].boolean is True
    assert "upgrade-insecure-requests" in snapshot.policy_header


def test_snapshot_and_mappings_are_immutable() -> None:
    snapshot = compile_policy({"default-src": ["'self'"], "script-src": ["'self'"]})

    with pytest.raises(FrozenInstanceError):
        snapshot.generation = 99  # type: ignore[misc]
    with pytest.raises(TypeError):
        snapshot.effective["img-src"] = None  # type: ignore[index]
    with pytest.raises(TypeError):
        snapshot.explicit["default-src"] = ("*",)  # type: ignore[index]


def test_surface_source_deletion_via_fallback_is_semantic_relaxation() -> None:
    # Baseline stage: a broad default plus a narrow EXPLICIT script-src.
    baseline = compile_policy(
        {
            "default-src": ["'self'", "https://cdn.example.com"],
            "script-src": ["'self'"],
        },
        stage="stage-a",
        generation=1,
    )
    # Candidate stage: the explicit script-src line is deleted on the surface;
    # script-src now resolves through the broader default-src fallback.
    candidate = compile_policy(
        {"default-src": ["'self'", "https://cdn.example.com"]},
        stage="stage-b",
        generation=2,
    )

    assert "script-src" in baseline.policy_header
    assert "script-src" not in candidate.policy_header

    report = verify_policies(baseline, candidate)
    assert report.is_relaxed is True
    assert report.verdict == "relaxed"

    script_diff = next(diff for diff in report.directive_diffs if diff.directive == "script-src")
    assert script_diff.relation == "relaxed"
    assert script_diff.baseline_provenance == PROVENANCE_EXPLICIT
    assert script_diff.candidate_provenance == PROVENANCE_FALLBACK
    assert script_diff.baseline_sources == ("'self'",)
    assert script_diff.candidate_sources == ("'self'", "https://cdn.example.com")

    codes = {finding.code for finding in report.findings}
    assert "SEMANTIC_RELAXATION_VIA_FALLBACK" in codes
    assert "EXPLICIT_DIRECTIVE_REMOVED_BUT_FALLBACK_APPLIES" in codes

    # The report must be JSON-serializable for the HTTP interface.
    json.dumps(report.to_dict(), ensure_ascii=False)


def test_report_only_surface_source_removal_still_relaxed() -> None:
    baseline = compile_policy(
        "default-src 'self'; script-src 'self' https://cdn.example.com; object-src 'none'",
        generation=1,
    )
    # The candidate text actually drops the CDN source (looks tighter), but the
    # whole stage is delivered as report-only, so enforcement is switched off.
    candidate = compile_policy(
        "default-src 'self'; script-src 'self'; object-src 'none'",
        mode=MODE_REPORT_ONLY,
        generation=2,
    )

    assert "https://cdn.example.com" in baseline.policy_header
    assert "https://cdn.example.com" not in candidate.policy_header

    report = verify_policies(baseline, candidate)
    assert report.is_relaxed is True
    assert report.enforcement_mode_change == "enforce->report-only"
    assert any(finding.code == "ENFORCEMENT_DISABLED_REPORT_ONLY" and finding.severity == "critical" for finding in report.findings)

    script_diff = next(diff for diff in report.directive_diffs if diff.directive == "script-src")
    assert script_diff.relation == "tightened"
    assert script_diff.removed_tokens == ("https://cdn.example.com",)
    assert report.verdict == "mixed"


def test_plain_tightening_and_equivalence() -> None:
    baseline = compile_policy({"script-src": ["'self'", "https://cdn.example.com"]})
    tightened = compile_policy({"script-src": ["'self'"]})
    report = verify_policies(baseline, tightened)
    assert report.is_tightened is True
    assert report.is_relaxed is False
    assert report.verdict == "tightened"

    equivalent_a = compile_policy("script-src 'Self' https://Example.COM")
    equivalent_b = compile_policy("script-src https://example.com 'self'")
    equivalent_report = verify_policies(equivalent_a, equivalent_b)
    assert equivalent_report.is_equivalent is True

    assert source_set_relation(["https://cdn.example.com"], ["https://*.example.com"]) == "relaxed"
    assert source_set_relation(["https://*.example.com"], ["https://cdn.example.com"]) == "tightened"


def test_two_hot_reloads_interleave_each_response_uses_complete_generation() -> None:
    registry = PolicyGenerationRegistry()
    generation_one = registry.publish(_stage_config("gen1.example"), stage="stage-1")
    middleware = SnapshotCSPMiddleware(lambda request: HttpResponse("ok"), registry=registry)
    request_factory = RequestFactory()

    entered_view = threading.Event()
    allow_inspect = threading.Event()
    inspected = threading.Event()
    release_view = threading.Event()
    observed: dict[str, Any] = {}
    thread_errors: list[BaseException] = []
    results: dict[str, Any] = {}

    def interleaved_view(request: Any) -> HttpResponse:
        snapshot = request.csp_snapshot
        observed["bound_on_entry"] = snapshot.generation
        entered_view.set()

        assert allow_inspect.wait(timeout=10), "orchestration: inspect gate was not opened"
        observed["bound_during_reloads"] = request.csp_snapshot.generation
        observed["current_during_reloads"] = registry.current().generation
        observed["bound_header_during_reloads"] = request.csp_snapshot.policy_header
        inspected.set()

        assert release_view.wait(timeout=10), "orchestration: release gate was not opened"
        payload = {
            "generation": snapshot.generation,
            "stage": snapshot.stage,
            "mode": snapshot.mode,
            "header": snapshot.policy_header,
            "effective": {
                name: {
                    "sources": list(directive.sources),
                    "provenance": directive.provenance,
                }
                for name, directive in snapshot.effective.items()
            },
        }
        return HttpResponse(json.dumps(payload), content_type="application/json")

    def serve_first_request() -> None:
        try:
            request = request_factory.get("/rollout/stage/")
            middleware.process_request(request)
            response = interleaved_view(request)
            middleware.process_response(request, response)
            results["first_response"] = response
            results["first_request_generation"] = request.csp_generation
        except BaseException as exc:  # pragma: no cover - reported via assertion below
            thread_errors.append(exc)

    worker = threading.Thread(target=serve_first_request, name="csp-in-flight-request")
    worker.start()
    assert entered_view.wait(timeout=10), "in-flight view never entered"

    # Two hot reloads happen while request 1 is paused inside its view.
    generation_two = registry.publish(_stage_config("gen2.example"), stage="stage-2")
    generation_three = registry.publish(_stage_config("gen3.example"), stage="stage-3")

    assert registry.generations() == (1, 2, 3)
    assert registry.current().generation == 3
    assert registry.get(1).policy_header == generation_one.policy_header
    assert "https://gen2.example" in generation_two.policy_header

    allow_inspect.set()
    assert inspected.wait(timeout=10), "in-flight view never inspected mid-reload state"
    assert observed == {
        "bound_on_entry": 1,
        "bound_during_reloads": 1,
        "current_during_reloads": 3,
        "bound_header_during_reloads": generation_one.policy_header,
    }

    release_view.set()
    worker.join(timeout=10)
    assert not worker.is_alive(), "in-flight request thread did not finish"
    assert not thread_errors, f"in-flight request failed: {thread_errors!r}"

    first_response = results["first_response"]
    first_body = json.loads(first_response.content)

    # Response 1 was produced from the complete generation 1 snapshot.
    assert results["first_request_generation"] == 1
    assert first_body["generation"] == 1
    assert first_body["stage"] == "stage-1"
    assert first_body["mode"] == "enforce"
    assert first_response[GENERATION_HEADER] == "1"
    assert first_response[HEADER] == generation_one.policy_header
    assert first_body["header"] == generation_one.policy_header
    assert "https://gen1.example" in first_response[HEADER]
    assert "gen2.example" not in first_response[HEADER]
    assert "gen3.example" not in first_response[HEADER]

    # The body embeds the whole compiled generation, not a partially reloaded one.
    assert first_body["effective"]["script-src"] == {
        "sources": ["'self'", "https://gen1.example"],
        "provenance": PROVENANCE_EXPLICIT,
    }
    assert first_body["effective"]["object-src"] == {
        "sources": ["'none'"],
        "provenance": PROVENANCE_EXPLICIT,
    }
    assert first_body["effective"]["img-src"] == {
        "sources": ["'self'"],
        "provenance": PROVENANCE_FALLBACK,
    }

    # Request 2 starts after both reloads and binds the complete generation 3.
    second_request = request_factory.get("/rollout/stage/")
    middleware.process_request(second_request)
    second_response = HttpResponse("second")
    middleware.process_response(second_request, second_response)

    assert second_request.csp_generation == 3
    assert second_response[GENERATION_HEADER] == "3"
    assert second_response[HEADER] == generation_three.policy_header
    assert "https://gen3.example" in second_response[HEADER]
    assert "gen1.example" not in second_response[HEADER]
    assert "gen2.example" not in second_response[HEADER]


def test_middleware_writes_report_only_header_from_bound_snapshot() -> None:
    registry = PolicyGenerationRegistry()
    middleware = SnapshotCSPMiddleware(lambda request: HttpResponse(), registry=registry)
    request_factory = RequestFactory()

    enforced = registry.publish({"default-src": ["'self'"]}, stage="enforced")
    request = request_factory.get("/")
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)
    assert response[HEADER] == enforced.policy_header
    assert response[GENERATION_HEADER] == "1"

    report_only = registry.publish(
        {"default-src": ["'self'"], "script-src": ["'none'"]},
        mode=MODE_REPORT_ONLY,
        stage="dry-run",
    )
    second_request = request_factory.get("/")
    middleware.process_request(second_request)
    second_response = HttpResponse()
    middleware.process_response(second_request, second_response)
    assert second_response[HEADER_REPORT_ONLY] == report_only.policy_header
    assert HEADER not in second_response
    assert second_response[GENERATION_HEADER] == "2"


@override_settings(ROOT_URLCONF="csp.urls")
def test_compile_endpoint_returns_provenance_snapshot() -> None:
    client = Client()
    payload = {
        "mode": "enforce",
        "stage": "canary",
        "config": {
            "default-src": ["'self'"],
            "script-src": ["'self'", "https://cdn.example.com"],
        },
    }
    response = client.post("/compile/", data=json.dumps(payload), content_type="application/json")

    assert response.status_code == 200
    snapshot = response.json()["snapshot"]
    assert snapshot["mode"] == "enforce"
    assert snapshot["stage"] == "canary"
    assert snapshot["header_name"] == HEADER
    assert snapshot["effective"]["script-src"]["provenance"] == PROVENANCE_EXPLICIT
    assert snapshot["effective"]["img-src"]["provenance"] == PROVENANCE_FALLBACK
    assert snapshot["effective"]["img-src"]["fallback_chain"] == ["default-src"]


@override_settings(ROOT_URLCONF="csp.urls")
def test_verify_endpoint_flags_surface_deletion_relaxation() -> None:
    client = Client()
    payload = {
        "baseline": {
            "stage": "stage-a",
            "config": {
                "default-src": ["'self'", "https://cdn.example.com"],
                "script-src": ["'self'"],
            },
        },
        "candidate": {
            "stage": "stage-b",
            "config": {"default-src": ["'self'", "https://cdn.example.com"]},
        },
    }
    response = client.post("/verify/", data=json.dumps(payload), content_type="application/json")

    assert response.status_code == 200
    report = response.json()["report"]
    assert report["is_relaxed"] is True
    assert report["verdict"] == "relaxed"
    codes = {finding["code"] for finding in report["findings"]}
    assert "EXPLICIT_DIRECTIVE_REMOVED_BUT_FALLBACK_APPLIES" in codes


@override_settings(ROOT_URLCONF="csp.urls")
def test_verify_endpoint_report_only_and_error_handling() -> None:
    client = Client()
    payload = {
        "baseline": {"policy": "default-src 'self'; script-src 'self' https://cdn.example.com"},
        "candidate": {"mode": MODE_REPORT_ONLY, "policy": "default-src 'self'; script-src 'self'"},
    }
    response = client.post("/verify/", data=json.dumps(payload), content_type="application/json")
    assert response.status_code == 200
    report = response.json()["report"]
    assert report["is_relaxed"] is True
    assert report["enforcement_mode_change"] == "enforce->report-only"

    bad_json = client.post("/compile/", data="{not-json", content_type="application/json")
    assert bad_json.status_code == 400
    assert "error" in bad_json.json()

    missing_config = client.post("/compile/", data=json.dumps({"mode": "enforce"}), content_type="application/json")
    assert missing_config.status_code == 400

    get_response = client.get("/compile/")
    assert get_response.status_code == 405


@override_settings(
    ROOT_URLCONF="csp.tests.test_rollout",
    MIDDLEWARE=["csp.rollout.SnapshotCSPMiddleware"],
)
def test_full_django_request_completes_with_published_generation() -> None:
    from csp.rollout import default_registry

    default_registry.reset()
    snapshot = default_registry.publish(_stage_config("fullstack.example"), stage="full-stack")
    try:
        client = Client()
        response = client.get("/snapshot-view/")
        assert response.status_code == 200
        assert response.json() == {"generation": 1}
        assert response[HEADER] == snapshot.policy_header
        assert response[GENERATION_HEADER] == "1"
        assert "https://fullstack.example" in response[HEADER]
    finally:
        default_registry.reset()
