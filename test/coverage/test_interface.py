from __future__ import annotations

import pytest
from packaging.version import Version

from pip_audit._coverage import (
    CoverageEvidence,
    CoverageReconciler,
    CoverageStatus,
)
from pip_audit._dependency_source.interface import DependencySource
from pip_audit._service.interface import ResolvedDependency, SkippedDependency


def test_reconcile_matches_canonical_names_at_same_path():
    reconciler = CoverageReconciler()

    records = reconciler.reconcile(
        scanned=[
            {
                "name": "Example.Package",
                "version": "1.2.3",
                "path": "/opt/app/site-packages",
                "source": "pip-audit-scan",
            }
        ],
        manifest=[
            {
                "name": "example_package",
                "version": "1.2.3",
                "path": "/opt/app/site-packages/",
                "source": "image-lockfile",
            }
        ],
    )

    assert len(records) == 1
    record = records[0]
    assert record.canonical_name == "example-package"
    assert record.display_names == {"Example.Package", "example_package"}
    assert record.path == "/opt/app/site-packages"
    assert record.status == CoverageStatus.matched
    assert record.versions == {Version("1.2.3")}
    assert record.review_paths == frozenset()


def test_reconcile_normalizes_relative_paths_without_stripping_name_characters():
    reconciler = CoverageReconciler()

    records = reconciler.reconcile(
        scanned=[{"name": "pkg", "version": "1.0.0", "path": "./dotenv"}],
        manifest=[{"name": "pkg", "version": "1.0.0", "path": "dotenv/"}],
    )

    assert len(records) == 1
    assert records[0].path == "/dotenv"
    assert records[0].status == CoverageStatus.matched


def test_reconcile_keeps_same_package_in_application_and_system_paths_separate():
    reconciler = CoverageReconciler()

    records = reconciler.reconcile(
        scanned=[
            CoverageEvidence("shared", "/app/lib", Version("1.0.0"), "app-scan"),
            CoverageEvidence("Shared", "/usr/lib/python", Version("2.0.0"), "system-scan"),
        ],
        manifest=[
            CoverageEvidence("shared", "/app/lib", Version("1.0.0"), "app-lock"),
            CoverageEvidence("shared", "/usr/lib/python", Version("2.0.0"), "system-lock"),
        ],
    )

    assert [record.path for record in records] == ["/app/lib", "/usr/lib/python"]
    assert {record.status for record in records} == {CoverageStatus.matched}
    assert {record.scan_evidence[0].source for record in records} == {
        "app-scan",
        "system-scan",
    }
    assert {record.manifest_evidence[0].source for record in records} == {
        "app-lock",
        "system-lock",
    }


def test_reconcile_flags_version_conflict_only_within_path():
    reconciler = CoverageReconciler()

    records = reconciler.reconcile(
        scanned=[CoverageEvidence("pkg", "/app", Version("1.0.0"))],
        manifest=[CoverageEvidence("pkg", "/app", Version("1.0.1"))],
    )

    assert len(records) == 1
    assert records[0].status == CoverageStatus.conflicting
    assert records[0].versions == {Version("1.0.0"), Version("1.0.1")}
    assert records[0].review_paths == frozenset({"/app"})


def test_reconcile_preserves_missing_version_for_manual_review():
    reconciler = CoverageReconciler()

    records = reconciler.reconcile(
        scanned=[CoverageEvidence("pkg", "/app", None, skipped_reason="no version")],
        manifest=[CoverageEvidence("pkg", "/app", Version("1.0.0"))],
    )

    assert len(records) == 1
    assert records[0].status == CoverageStatus.missing_version
    assert records[0].review_paths == frozenset({"/app"})
    assert records[0].versions == {Version("1.0.0")}


def test_reconcile_flags_duplicate_observations_even_when_versions_agree():
    reconciler = CoverageReconciler()

    records = reconciler.reconcile(
        scanned=[
            CoverageEvidence("pkg", "/app", Version("1.0.0"), "first-scan"),
            CoverageEvidence("pkg", "/app", Version("1.0.0"), "second-scan"),
        ],
        manifest=[CoverageEvidence("pkg", "/app", Version("1.0.0"))],
    )

    assert len(records) == 1
    assert records[0].status == CoverageStatus.review_required
    assert len(records[0].scan_evidence) == 2


def test_reconcile_reports_scan_only_and_manifest_only_evidence():
    reconciler = CoverageReconciler()

    records = reconciler.reconcile(
        scanned=[CoverageEvidence("scanned-pkg", "/app", Version("1.0.0"))],
        manifest=[CoverageEvidence("manifest-pkg", "/app", Version("2.0.0"))],
    )

    statuses = {record.canonical_name: record.status for record in records}
    assert statuses == {
        "scanned-pkg": CoverageStatus.scan_only,
        "manifest-pkg": CoverageStatus.manifest_only,
    }


def test_reconcile_accepts_pip_audit_dependency_objects():
    reconciler = CoverageReconciler()

    records = reconciler.reconcile(
        scanned=[ResolvedDependency("pkg", Version("1.0.0"))],
        manifest=[
            SkippedDependency("other", "no version specified"),
            ResolvedDependency("pkg", Version("1.0.0")),
        ],
    )

    assert [record.canonical_name for record in records] == ["other", "pkg"]
    assert records[1].status == CoverageStatus.matched
    assert records[1].path == "/"
    assert records[0].status == CoverageStatus.manifest_only


def test_reconcile_source_uses_dependency_source_collection_interface():
    class LocalSource(DependencySource):
        def collect(self):
            yield ResolvedDependency("pkg", Version("1.0.0"))

        def fix(self, _fix_version):
            raise NotImplementedError

    records = CoverageReconciler().reconcile_source(
        LocalSource(),
        [CoverageEvidence("pkg", "/", Version("1.0.0"))],
    )

    assert len(records) == 1
    assert records[0].status == CoverageStatus.matched


def test_reconcile_rejects_invalid_evidence_version():
    reconciler = CoverageReconciler()

    with pytest.raises(ValueError, match="valid PEP 440 version"):
        list(
            reconciler.reconcile(
                scanned=[{"name": "pkg", "version": "not-a-version", "path": "/app"}],
                manifest=[],
            )
        )
