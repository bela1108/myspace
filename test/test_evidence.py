"""
Tests for the provider evidence subsystem: evidence model, adapter recording,
Auditor aggregation with partial-failure capture, JSON rendering, offline
reconciliation and the two-package fake-provider failure/recovery demo.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import requests
from packaging.version import Version

import pip_audit._cli as cli
import pip_audit._service as service
from pip_audit._audit import Auditor
from pip_audit._evidence import reconcile
from pip_audit._format.json import JsonFormat
from pip_audit._service.evidence import (
    EvidenceReport,
    EvidenceStatus,
    ReadScopePolicy,
    RequestEvidence,
    RunStatus,
    sanitize_error_message,
)
from pip_audit._service.interface import (
    Dependency,
    ResolvedDependency,
    ServiceError,
    VulnerabilityResult,
    VulnerabilityService,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeResponse:
    def __init__(
        self,
        payload: Any = None,
        status_code: int = 200,
        raise_error: bool = False,
    ):
        self._payload = payload if payload is not None else {}
        self.status_code = status_code
        self._raise_error = raise_error

    def raise_for_status(self) -> None:
        if self._raise_error:
            error = requests.HTTPError("mock HTTP error")
            error.response = self
            raise error

    def json(self) -> Any:
        return self._payload


class _MockSession:
    def __init__(self, response: _FakeResponse | None = None, **_kwargs: Any) -> None:
        self._response = response or _FakeResponse({})
        self.post_calls: list[dict[str, Any]] = []
        self.get_calls: list[dict[str, Any]] = []

    def post(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.post_calls.append({"url": url, **kwargs})
        return self._response

    def get(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.get_calls.append({"url": url, **kwargs})
        return self._response


def _dep(name: str = "pkg", version: str = "1.0.0") -> ResolvedDependency:
    return ResolvedDependency(name=name, version=Version(version))


def test_request_evidence_is_redacted_but_digest_is_stable():
    url = "https://provider.example/v1/query?api_key=SECRET-KEY"
    body = json.dumps({"package": {"name": "pkg"}, "secret": "TOPSECRET"})

    request = RequestEvidence.capture("POST", url, body)
    assert request is not None
    assert request.method == "POST"
    assert request.endpoint == "https://provider.example/v1/query"
    serialized = json.dumps(request.to_dict())
    assert "SECRET-KEY" not in serialized
    assert "TOPSECRET" not in serialized
    assert "api_key" not in serialized
    assert request.digest is not None and request.digest.startswith("sha256:")

    assert RequestEvidence.capture("POST", url, body).digest == request.digest
    different_body = RequestEvidence.capture("POST", url, body.replace("pkg", "other"))
    assert different_body.digest != request.digest


def test_evidence_report_overall_status_taxonomy():
    complete = EvidenceReport(provider="p")
    complete.record(package="a", status=EvidenceStatus.FOUND, version="1.0")
    complete.record(package="b", status=EvidenceStatus.EMPTY, version="1.0")
    assert complete.overall_status() is RunStatus.COMPLETE

    partial = EvidenceReport(provider="p")
    partial.record(package="a", status=EvidenceStatus.EMPTY, version="1.0")
    partial.record(package="b", status=EvidenceStatus.ERROR, version="1.0")
    assert partial.overall_status() is RunStatus.PARTIAL_FAILURE

    failed = EvidenceReport(provider="p")
    failed.record(package="a", status=EvidenceStatus.ERROR, version="1.0")
    failed.record(package="b", status=EvidenceStatus.ERROR, version="1.0")
    assert failed.overall_status() is RunStatus.FAILED

    legacy = EvidenceReport(provider="legacy-report")
    legacy.record(package="a", status=EvidenceStatus.UNKNOWN)
    assert legacy.overall_status() is RunStatus.UNKNOWN

    assert EvidenceReport(provider="p").overall_status() is RunStatus.UNKNOWN


def test_evidence_report_upserts_one_record_per_package_key():
    report = EvidenceReport(provider="p")
    report.record(package="Foo.Bar", status=EvidenceStatus.EMPTY, version="1.0")
    report.record(package="foo-bar", status=EvidenceStatus.FOUND, version="1.0", vuln_count=2)
    assert len(report.records) == 1
    assert report.records[0].status is EvidenceStatus.FOUND
    assert report.get("foo.bar", "1.0").vuln_count == 2
    assert report.counts()["found"] == 1


def test_evidence_report_json_roundtrip_and_unknown_status_fallback():
    report = EvidenceReport(provider="p")
    report.record(
        package="pkg",
        status=EvidenceStatus.OUT_OF_SCOPE,
        version="1.0",
        reason="policy",
        request=RequestEvidence(method="GET", endpoint="https://p.example/x", digest="sha256:ab"),
    )
    data = report.to_dict()
    restored = EvidenceReport.from_dict(data)
    assert restored.overall_status() is RunStatus.COMPLETE
    record = restored.get("pkg", "1.0")
    assert record is not None and record.status is EvidenceStatus.OUT_OF_SCOPE
    assert record.request is not None and record.request.digest == "sha256:ab"

    corrupted = {"provider": "p", "records": [{"package": "x", "status": "future-status"}]}
    restored_corrupt = EvidenceReport.from_dict(corrupted)
    assert restored_corrupt.records[0].status is EvidenceStatus.UNKNOWN


def test_read_scope_policy_classifies_out_of_scope():
    policy = ReadScopePolicy(allowed_packages=frozenset({"allowed-pkg"}))
    assert policy.violation_reason(_dep("allowed-pkg")) is None
    reason = policy.violation_reason(_dep("blocked-pkg"))
    assert reason is not None and "outside the allowed read scope" in reason

    ecosystem_policy = ReadScopePolicy(allowed_ecosystems=frozenset({"pypi"}))
    assert ecosystem_policy.violation_reason(_dep(), ecosystem="pypi") is None
    assert ecosystem_policy.violation_reason(_dep(), ecosystem="npm") is not None


def test_sanitize_error_message_strips_query_and_truncates():
    message = "ConnectionError: GET https://provider.example/q?token=SECRET&a=1 failed"
    sanitized = sanitize_error_message(message)
    assert "SECRET" not in sanitized and "token" not in sanitized
    assert "https://provider.example/q" in sanitized
    assert len(sanitize_error_message("x" * 500, limit=10)) == 13


def test_evidence_matches_skipped_dependency_without_version():
    report = EvidenceReport(provider="p")
    report.record(package="jinja2", status=EvidenceStatus.NO_RECORD, version="2.4.1")
    skipped = service.SkippedDependency(name="jinja2", skip_reason="not found")
    assert report.for_dep(skipped) is not None
    assert report.for_dep(_dep("jinja2", "2.4.1")) is not None
    assert report.for_dep(_dep("jinja2", "9.9.9")) is None


class _FlakyService(VulnerabilityService):
    provider_name = "flaky"

    def __init__(self, failing: set[str]) -> None:
        self._failing = failing

    def query(self, spec: Dependency):
        if spec.canonical_name in self._failing:
            self._record_query_evidence(
                spec,
                EvidenceStatus.ERROR,
                reason=f"boom for {spec.canonical_name}",
            )
            raise ServiceError(f"boom for {spec.canonical_name}")
        self._record_query_evidence(spec, EvidenceStatus.EMPTY, reason="no vulnerabilities")
        return spec, []


def test_query_all_captures_partial_failures_when_enabled():
    svc = _FlakyService(failing={"beta"})
    report = EvidenceReport(provider="flaky", capture_failures=True)
    svc.evidence_report = report

    outcomes = list(svc.query_all(iter([_dep("alpha"), _dep("beta")])))

    assert [(dep.canonical_name, vulns) for dep, vulns in outcomes] == [
        ("alpha", []),
        ("beta", []),
    ]
    assert report.overall_status() is RunStatus.PARTIAL_FAILURE
    errors = report.error_records()
    assert len(errors) == 1 and errors[0].package == "beta"
    assert "boom for beta" in (errors[0].reason or "")


def test_query_all_still_raises_without_capture():
    svc = _FlakyService(failing={"beta"})
    with pytest.raises(ServiceError, match="boom for beta"):
        list(svc.query_all(iter([_dep("alpha"), _dep("beta")])))


def test_osv_empty_response_records_empty_evidence(monkeypatch):
    osv = service.OsvService()
    session = _MockSession(_FakeResponse({}))
    monkeypatch.setattr(osv.session, "post", session.post)

    report = EvidenceReport(provider="osv")
    osv.evidence_report = report
    dep = _dep("foo", "1.0")
    returned_dep, vulns = osv.query(dep)

    assert returned_dep is dep and vulns == []
    record = report.for_dep(dep)
    assert record is not None and record.status is EvidenceStatus.EMPTY
    assert record.request is not None and record.request.method == "POST"
    assert record.request.endpoint == service.OsvService.DEFAULT_OSV_URL
    assert record.request.digest is not None
    assert session.post_calls[0]["data"]


def test_osv_http_error_records_error_evidence_and_reraises(monkeypatch):
    osv = service.OsvService()
    session = _MockSession(_FakeResponse(status_code=503, raise_error=True))
    monkeypatch.setattr(osv.session, "post", session.post)

    report = EvidenceReport(provider="osv")
    osv.evidence_report = report
    dep = _dep("foo", "1.0")

    with pytest.raises(service.ServiceError):
        osv.query(dep)

    record = report.for_dep(dep)
    assert record is not None and record.status is EvidenceStatus.ERROR
    assert record.http_status == 503
    assert record.reason and "http_error" in record.reason


def test_osv_generic_connection_error_records_clean_evidence(monkeypatch):
    osv = service.OsvService()

    def _raise_connection(*_args: Any, **_kwargs: Any) -> _FakeResponse:
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr(osv.session, "post", _raise_connection)
    report = EvidenceReport(provider="osv")
    osv.evidence_report = report

    with pytest.raises(service.ConnectionError, match="Could not connect to OSV"):
        osv.query(_dep("foo", "1.0"))

    record = report.get("foo", "1.0")
    assert record is not None and record.status is EvidenceStatus.ERROR
    assert record.request is not None and record.request.digest is not None
    assert "connection_error" in (record.reason or "")


def test_osv_scope_policy_blocks_without_request(monkeypatch):
    osv = service.OsvService(scope_policy=ReadScopePolicy(allowed_packages=frozenset({"other"})))

    def _forbidden_post(*_args: Any, **_kwargs: Any) -> _FakeResponse:
        raise AssertionError("no request should be issued for out-of-scope package")

    monkeypatch.setattr(osv.session, "post", _forbidden_post)
    report = EvidenceReport(provider="osv")
    osv.evidence_report = report

    dep = _dep("blocked", "1.0")
    returned_dep, vulns = osv.query(dep)
    assert returned_dep is dep and vulns == []
    record = report.for_dep(dep)
    assert record is not None and record.status is EvidenceStatus.OUT_OF_SCOPE


def test_pypi_404_records_no_record_and_returns_skipped(monkeypatch, cache_dir):
    session = _MockSession(_FakeResponse(status_code=404, raise_error=True))
    monkeypatch.setattr(service.pypi, "caching_session", lambda _cache: session)

    pypi = service.PyPIService(cache_dir)
    report = EvidenceReport(provider="pypi")
    pypi.evidence_report = report
    dep = _dep("jinja2", "2.4.1")

    returned_dep, vulns = pypi.query(dep)
    assert returned_dep.is_skipped() and vulns == []

    record = report.for_dep(dep)
    assert record is not None and record.status is EvidenceStatus.NO_RECORD
    assert record.http_status == 404
    assert record.request is not None and record.request.method == "GET"
    assert record.request.endpoint == "https://pypi.org/pypi/jinja2/2.4.1/json"
    assert "?" not in (record.request.endpoint or "")
    assert session.get_calls[0]["url"].endswith("/pypi/jinja2/2.4.1/json")


def test_pypi_missing_vulnerabilities_key_records_empty(monkeypatch, cache_dir):
    session = _MockSession(_FakeResponse({"other": True}))
    monkeypatch.setattr(service.pypi, "caching_session", lambda _cache: session)

    pypi = service.PyPIService(cache_dir)
    report = EvidenceReport(provider="pypi")
    pypi.evidence_report = report
    pypi.query(_dep("foo", "1.0"))

    record = report.get("foo", "1.0")
    assert record is not None and record.status is EvidenceStatus.EMPTY
    assert record.detail.get("response_shape") == "missing_vulnerabilities_key"


def test_pypi_success_records_found(monkeypatch, cache_dir):
    payload = {
        "vulnerabilities": [
            {
                "id": "VULN-0",
                "aliases": ["CVE-0"],
                "summary": "demo",
                "fixed_in": ["1.1"],
            }
        ]
    }
    session = _MockSession(_FakeResponse(payload))
    monkeypatch.setattr(service.pypi, "caching_session", lambda _cache: session)

    pypi = service.PyPIService(cache_dir)
    report = EvidenceReport(provider="pypi")
    pypi.evidence_report = report
    _, vulns = pypi.query(_dep("foo", "1.0"))

    assert len(vulns) == 1
    record = report.get("foo", "1.0")
    assert record is not None and record.status is EvidenceStatus.FOUND
    assert record.vuln_count == 1


def test_esms_empty_list_records_empty(monkeypatch):
    esms = service.EcosystemsService()
    session = _MockSession(_FakeResponse([]))
    monkeypatch.setattr(esms.session, "get", session.get)

    report = EvidenceReport(provider="esms")
    esms.evidence_report = report
    esms.query(_dep("foo", "1.0"))

    record = report.get("foo", "1.0")
    assert record is not None and record.status is EvidenceStatus.EMPTY
    assert record.detail.get("response_shape") == "empty_list"


def test_esms_http_error_records_error(monkeypatch):
    esms = service.EcosystemsService()
    session = _MockSession(_FakeResponse(status_code=500, raise_error=True))
    monkeypatch.setattr(esms.session, "get", session.get)

    report = EvidenceReport(provider="esms")
    esms.evidence_report = report
    with pytest.raises(service.ServiceError):
        esms.query(_dep("foo", "1.0"))
    record = report.get("foo", "1.0")
    assert record is not None and record.status is EvidenceStatus.ERROR
    assert record.http_status == 500


class TwoPackageFakeProvider(VulnerabilityService):
    """A fake provider handling exactly alpha-pkg and beta-pkg."""

    provider_name = "two-package-test-fake"

    def __init__(self, failing: bool = False) -> None:
        self.failing = failing

    def query(self, spec: Dependency):
        if spec.canonical_name == "alpha-pkg":
            return spec, []
        if spec.canonical_name == "beta-pkg":
            if self.failing:
                raise ServiceError("simulated provider outage")
            risk = VulnerabilityResult.create(
                ids=["PYSEC-TEST-0001", "CVE-TEST-0001"],
                description="registered test risk",
                fix_versions=[Version("2.0.0")],
                published=None,
            )
            return spec, [risk]
        raise AssertionError("the fake provider handles only the two demo packages")


class _TwoPackageSource:
    def collect(self):
        yield _dep("alpha-pkg")
        yield _dep("beta-pkg")

    def fix(self, _fix_version: Any) -> None:
        raise NotImplementedError


def _audit_fake(
    failing: bool,
) -> tuple[dict[Any, list[VulnerabilityResult]], EvidenceReport]:
    provider = TwoPackageFakeProvider(failing=failing)
    report = EvidenceReport(provider=provider.provider_name, capture_failures=True)
    provider.evidence_report = report
    auditor = Auditor(provider, evidence=report)
    result = dict(auditor.audit(_TwoPackageSource()))
    return result, report


def test_fake_provider_failure_then_recovery_emits_evidence_and_risk():
    failed_result, failed_report = _audit_fake(failing=True)
    assert failed_report.overall_status() is RunStatus.PARTIAL_FAILURE
    assert {r.package: r.status for r in failed_report.records} == {
        "alpha-pkg": EvidenceStatus.EMPTY,
        "beta-pkg": EvidenceStatus.ERROR,
    }

    failed_payload = json.loads(
        JsonFormat(True, True, evidence=failed_report).format(failed_result, [])
    )
    assert failed_payload["evidence"]["overall_status"] == "partial_failure"
    beta_dep = next(d for d in failed_payload["dependencies"] if d["name"] == "beta-pkg")
    assert beta_dep["vulns"] == []

    recovered_result, recovered_report = _audit_fake(failing=False)
    assert recovered_report.overall_status() is RunStatus.COMPLETE
    recovered_payload = json.loads(
        JsonFormat(True, True, evidence=recovered_report).format(recovered_result, [])
    )
    beta_dep = next(d for d in recovered_payload["dependencies"] if d["name"] == "beta-pkg")
    assert [v["id"] for v in beta_dep["vulns"]] == ["PYSEC-TEST-0001"]
    assert recovered_payload["evidence"]["counts"]["found"] == 1

    reconciliation = reconcile(
        recovered_payload, failed_payload, label_a="recovered", label_b="failed"
    )
    conclusions = {(f.vuln_id, f.conclusion, f.evidence_status) for f in reconciliation.findings}
    assert ("PYSEC-TEST-0001", "request_failed", "error") in conclusions
    assert ("CVE-TEST-0001", "request_failed", "error") in conclusions


def test_reconcile_marks_legacy_report_evidence_unknown():
    recovered = {
        "dependencies": [
            {
                "name": "beta-pkg",
                "version": "1.0.0",
                "vulns": [
                    {
                        "id": "PYSEC-TEST-0001",
                        "fix_versions": ["2.0.0"],
                        "aliases": ["CVE-TEST-0001"],
                        "description": "x",
                    }
                ],
            }
        ],
        "fixes": [],
        "evidence": EvidenceReport(provider="fake").to_dict(),
    }
    legacy = {
        "dependencies": [{"name": "beta-pkg", "version": "1.0.0", "vulns": []}],
        "fixes": [],
    }
    result = reconcile(recovered, legacy, "new", "old-legacy")
    assert result.legacy["old-legacy"] is True
    assert result.overall_status["old-legacy"] == RunStatus.UNKNOWN.value
    assert all(f.conclusion == "unknown" for f in result.findings)
    assert all(f.evidence_status == "unknown" for f in result.findings)


@pytest.mark.parametrize(
    "status,expected_conclusion",
    [
        (EvidenceStatus.ERROR, "request_failed"),
        (EvidenceStatus.NO_RECORD, "no_record"),
        (EvidenceStatus.EMPTY, "empty"),
        (EvidenceStatus.OUT_OF_SCOPE, "out_of_scope"),
        (EvidenceStatus.UNKNOWN, "unknown"),
    ],
)
def test_reconcile_classifies_each_provider_evidence_state(status, expected_conclusion):
    good = {
        "dependencies": [
            {"name": "pkg", "version": "1.0", "vulns": [{"id": "PYSEC-X", "fix_versions": []}]}
        ],
        "fixes": [],
    }
    missing = {
        "dependencies": [{"name": "pkg", "version": "1.0", "vulns": []}],
        "fixes": [],
        "evidence": {
            "schema": "pip-audit.provider-evidence",
            "records": [
                {
                    "provider": "p",
                    "package": "pkg",
                    "status": status.value,
                    "recorded_at": "2026-01-01T00:00:00Z",
                    "version": "1.0",
                }
            ],
        },
    }
    result = reconcile(good, missing, "good", "missing")
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.vuln_id == "PYSEC-X"
    assert finding.conclusion == expected_conclusion
    assert finding.evidence_status == status.value


def test_json_format_without_evidence_keeps_legacy_shape():
    formatted = JsonFormat(True, True).format({}, [])
    payload = json.loads(formatted)
    assert set(payload) == {"dependencies", "fixes"}


def test_cli_json_run_wires_evidence_and_exits_nonzero_on_partial_failure(
    tmp_path, monkeypatch, capsys
):
    req_file = tmp_path / "requirements.txt"
    req_file.write_text(
        os.linesep.join(["alpha-pkg==1.0.0", "beta-pkg==1.0.0"]) + os.linesep,
        encoding="utf-8",
    )
    output_file = tmp_path / "report.json"

    fake_service = TwoPackageFakeProvider(failing=True)

    def _fake_osv_factory(**_kwargs: Any) -> TwoPackageFakeProvider:
        return fake_service

    # The CLI parser reads OsvService.DEFAULT_OSV_URL for the --osv-url default.
    _fake_osv_factory.DEFAULT_OSV_URL = service.OsvService.DEFAULT_OSV_URL
    monkeypatch.setattr(cli, "OsvService", _fake_osv_factory)
    monkeypatch.setattr(
        cli,
        "RequirementSource",
        lambda *_args, **_kwargs: _TwoPackageSource(),
    )

    parser = cli._parser()
    argv = [
        "-f",
        "json",
        "-s",
        "osv",
        "-r",
        str(req_file),
        "--no-deps",
        "--disable-pip",
        "--progress-spinner",
        "off",
        "--output",
        str(output_file),
    ]
    monkeypatch.setattr(cli, "_parse_args", lambda *_a: parser.parse_args(argv))

    with pytest.raises(SystemExit) as exc_info:
        cli.audit()
    assert exc_info.value.code == 1

    report = json.loads(output_file.read_text(encoding="utf-8"))
    assert report["evidence"]["overall_status"] == "partial_failure"
    assert report["evidence"]["counts"]["error"] == 1
    captured = capsys.readouterr()
    assert "provider query(ies) failed" in captured.err


def test_demo_script_simulates_failure_then_recovery(tmp_path):
    script = REPO_ROOT / "examples" / "provider_evidence_demo.py"
    output_dir = tmp_path / "demo-output"
    env = dict(os.environ)
    completed = subprocess.run(
        [sys.executable, str(script), "--output-dir", str(output_dir)],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr

    failed = json.loads((output_dir / "report-1-failed.json").read_text(encoding="utf-8"))
    recovered = json.loads((output_dir / "report-2-recovered.json").read_text(encoding="utf-8"))
    assert failed["evidence"]["overall_status"] == "partial_failure"
    assert recovered["evidence"]["overall_status"] == "complete"

    recovered_ids = {
        vuln["id"] for dep in recovered["dependencies"] for vuln in dep.get("vulns", [])
    }
    assert "PYSEC-DEMO-2026-0001" in recovered_ids
    assert "request_failed" in completed.stdout
    assert "unknown" in completed.stdout
