from __future__ import annotations

import pytest
from packaging.version import Version

from pip_audit._audit import Auditor
from pip_audit._dependency_source.interface import DependencySource
from pip_audit._service import (
    OfflineVulnerabilityRecord,
    OfflineVulnerabilityService,
    ResolvedDependency,
    SkippedDependency,
    VulnerabilityResult,
)


def _vulnerability(vulnerability_id: str) -> VulnerabilityResult:
    return VulnerabilityResult(
        id=vulnerability_id,
        description="offline finding",
        fix_versions=[Version("2.0.0")],
        aliases=set(),
    )


def test_offline_service_returns_only_exact_canonical_name_and_version_match():
    finding = _vulnerability("PYSEC-1")
    service = OfflineVulnerabilityService(
        [
            OfflineVulnerabilityRecord(
                name="Example_Pkg",
                version=Version("1.0.0"),
                result=finding,
            )
        ]
    )
    dependency = ResolvedDependency("example.pkg", Version("1.0.0"))

    audited_dependency, vulnerabilities = service.query(dependency)

    assert audited_dependency == dependency
    assert vulnerabilities == [finding]


def test_offline_service_skips_dependencies_without_local_evidence():
    service = OfflineVulnerabilityService()
    dependency = ResolvedDependency("pkg", Version("1.0.0"))

    audited_dependency, vulnerabilities = service.query(dependency)

    assert vulnerabilities == []
    assert isinstance(audited_dependency, SkippedDependency)
    assert audited_dependency.name == "pkg"
    assert "manual review required" in audited_dependency.skip_reason


def test_offline_service_does_not_apply_finding_to_another_version():
    service = OfflineVulnerabilityService(
        [
            {
                "name": "pkg",
                "version": "1.0.0",
                "result": _vulnerability("PYSEC-1"),
            }
        ]
    )

    audited_dependency, vulnerabilities = service.query(
        ResolvedDependency("pkg", Version("1.1.0"))
    )

    assert vulnerabilities == []
    assert isinstance(audited_dependency, SkippedDependency)


def test_offline_service_preserves_skipped_dependency():
    skipped = SkippedDependency("pkg", "no version specified")
    service = OfflineVulnerabilityService()

    assert service.query(skipped) == (skipped, [])


def test_offline_service_rejects_invalid_record_version():
    with pytest.raises(Exception, match="invalid version"):
        OfflineVulnerabilityService(
            [
                {
                    "name": "pkg",
                    "version": "not-a-version",
                    "result": _vulnerability("PYSEC-1"),
                }
            ]
        )


def test_offline_service_works_with_auditor():
    finding = _vulnerability("PYSEC-1")

    class Source(DependencySource):
        def collect(self):
            yield ResolvedDependency("pkg", Version("1.0.0"))

        def fix(self, _fix_version):
            raise NotImplementedError

    service = OfflineVulnerabilityService(
        [OfflineVulnerabilityRecord("pkg", Version("1.0.0"), finding)]
    )

    results = list(Auditor(service).audit(Source()))

    assert results == [(ResolvedDependency("pkg", Version("1.0.0")), [finding])]
