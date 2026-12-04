import datetime

import pytest
import pytz

from taxii2client import (
    ArchiveStatus, MEDIA_TYPE_TAXII_V21, ManifestVerificationReport,
    verify_manifest
)
from taxii2client.exceptions import InvalidArgumentsError

MEDIA_TYPE_STIX_V21 = "application/stix+json;version=2.1"

OK_ID = "indicator--11111111-1111-4111-8111-111111111111"
MISSING_ID = "indicator--22222222-2222-4222-8222-222222222222"
UNSAMPLED_ID = "indicator--33333333-3333-4333-8333-333333333333"
PARTIAL_ID = "indicator--44444444-4444-4444-8444-444444444444"
WRONG_VERSION_ID = "indicator--55555555-5555-4555-8555-555555555555"

V1 = "2026-11-01T00:00:00Z"
V2 = "2026-11-08T00:00:00Z"
V3 = "2026-11-15T00:00:00Z"
WRONG_V = "2026-10-01T00:00:00Z"


def _stix_object(obj_id, modified):
    return {
        "type": "indicator",
        "id": obj_id,
        "created": modified,
        "modified": modified,
    }


@pytest.fixture
def manifest():
    return {
        "objects": [
            {"id": OK_ID, "date_added": V3, "version": V2,
             "media_type": MEDIA_TYPE_STIX_V21},
            {"id": MISSING_ID, "date_added": V3, "version": V1,
             "media_type": MEDIA_TYPE_STIX_V21},
            # manifest item explicitly not sampled by the collection run
            {"id": UNSAMPLED_ID, "date_added": V3, "version": V1,
             "media_type": MEDIA_TYPE_STIX_V21},
            # TAXII 2.0 style entry: two versions, only one collected
            {"id": PARTIAL_ID, "date_added": V3,
             "versions": [V1, V2], "media_types": [MEDIA_TYPE_STIX_V21]},
            # archived response assigned the wrong object version
            {"id": WRONG_VERSION_ID, "date_added": V3, "version": V2,
             "media_type": MEDIA_TYPE_STIX_V21},
        ]
    }


@pytest.fixture
def archive():
    return {
        OK_ID: [{"object": _stix_object(OK_ID, V2),
                 "media_type": MEDIA_TYPE_STIX_V21}],
        UNSAMPLED_ID: [{"object": _stix_object(UNSAMPLED_ID, V1),
                        "sampled": False}],
        PARTIAL_ID: [_stix_object(PARTIAL_ID, V1)],
        WRONG_VERSION_ID: [{"object": _stix_object(WRONG_VERSION_ID, V2),
                            "version": WRONG_V}],
    }


def test_supported_entry(manifest, archive):
    report = verify_manifest(manifest, archive)
    finding = report[OK_ID]
    assert finding.status == ArchiveStatus.SUPPORTED
    assert finding.supported
    assert finding.media_type == MEDIA_TYPE_STIX_V21
    assert finding.expected_versions == [V2]
    assert finding.archived_versions == [V2]
    assert finding.evidence["missing_versions"] == []
    assert finding.evidence["mismatches"] == []


def test_missing_reference(manifest, archive):
    report = verify_manifest(manifest, archive)
    assert report.status_of(MISSING_ID) == ArchiveStatus.MISSING_REFERENCE
    evidence = report.evidence_of(MISSING_ID)
    assert evidence["reason"] == "manifest reference not present in archive"
    assert evidence["missing_versions"] == [V1]
    assert evidence["archived_versions"] == []


def test_manifest_item_not_sampled(manifest, archive):
    report = verify_manifest(manifest, archive)
    assert report.status_of(UNSAMPLED_ID) == ArchiveStatus.SAMPLE_INCOMPLETE
    evidence = report.evidence_of(UNSAMPLED_ID)
    assert evidence["not_sampled_versions"] == [V1]
    assert evidence["missing_versions"] == [V1]


def test_partially_sampled_versions(manifest, archive):
    report = verify_manifest(manifest, archive)
    assert report.status_of(PARTIAL_ID) == ArchiveStatus.SAMPLE_INCOMPLETE
    evidence = report.evidence_of(PARTIAL_ID)
    assert evidence["expected_versions"] == [V1, V2]
    assert evidence["missing_versions"] == [V2]


def test_wrong_object_version_is_identity_mismatch(manifest, archive):
    report = verify_manifest(manifest, archive)
    assert report.status_of(WRONG_VERSION_ID) == ArchiveStatus.IDENTITY_MISMATCH
    evidence = report.evidence_of(WRONG_VERSION_ID)
    mismatch = evidence["mismatches"][0]
    assert mismatch["detail"] == \
        "archived record version does not match object version"
    assert mismatch["expected"] == V2
    assert mismatch["actual"] == WRONG_V


def test_statuses_are_queryable_per_item(manifest, archive):
    report = verify_manifest(manifest, archive)
    assert isinstance(report, ManifestVerificationReport)
    assert len(report) == 5
    assert not report.supported
    statuses = {finding.object_id: finding.status for finding in report}
    assert statuses == {
        OK_ID: ArchiveStatus.SUPPORTED,
        MISSING_ID: ArchiveStatus.MISSING_REFERENCE,
        UNSAMPLED_ID: ArchiveStatus.SAMPLE_INCOMPLETE,
        PARTIAL_ID: ArchiveStatus.SAMPLE_INCOMPLETE,
        WRONG_VERSION_ID: ArchiveStatus.IDENTITY_MISMATCH,
    }
    grouped = report.by_status(ArchiveStatus.SAMPLE_INCOMPLETE)
    assert {f.object_id for f in grouped} == {UNSAMPLED_ID, PARTIAL_ID}
    assert len(report.by_status(ArchiveStatus.MISSING_REFERENCE)) == 1
    assert report.get("indicator--does-not-exist") is None
    with pytest.raises(KeyError):
        report["indicator--does-not-exist"]
    with pytest.raises(InvalidArgumentsError):
        report.by_status("not-a-status")


def test_media_type_mismatch_is_identity_mismatch():
    manifest = [{"id": OK_ID, "version": V1,
                 "media_type": MEDIA_TYPE_STIX_V21}]
    archive = {OK_ID: [{"object": _stix_object(OK_ID, V1),
                        "media_type": "application/stix+json;version=2.0"}]}
    report = verify_manifest(manifest, archive)
    assert report.status_of(OK_ID) == ArchiveStatus.IDENTITY_MISMATCH
    mismatch = report.evidence_of(OK_ID)["mismatches"][0]
    assert mismatch["detail"] == \
        "archived media type does not match manifest entry"


def test_wrong_object_id_is_identity_mismatch():
    other_id = "indicator--99999999-9999-4999-8999-999999999999"
    manifest = [{"id": OK_ID, "version": V1}]
    archive = {OK_ID: [_stix_object(other_id, V1)]}
    report = verify_manifest(manifest, archive)
    assert report.status_of(OK_ID) == ArchiveStatus.IDENTITY_MISMATCH
    mismatch = report.evidence_of(OK_ID)["mismatches"][0]
    assert mismatch["expected"] == OK_ID
    assert mismatch["actual"] == other_id


def test_datetime_versions_use_client_representation():
    version = datetime.datetime(2026, 11, 1, tzinfo=pytz.utc)
    manifest = [{"id": OK_ID, "version": version}]
    archive = {OK_ID: [_stix_object(OK_ID, V1)]}
    report = verify_manifest(manifest, archive)
    assert report.status_of(OK_ID) == ArchiveStatus.SUPPORTED
    assert report[OK_ID].expected_versions == [V1]


def test_flat_iterable_archive_and_default_media_type():
    manifest = [{"id": OK_ID, "version": V1}]
    archive = [_stix_object(OK_ID, V1)]
    report = verify_manifest(manifest, archive)
    assert report.status_of(OK_ID) == ArchiveStatus.SUPPORTED
    assert report[OK_ID].media_type == MEDIA_TYPE_TAXII_V21


def test_manifest_entry_without_id_raises():
    with pytest.raises(InvalidArgumentsError):
        verify_manifest([{"version": V1}], {})


def test_archive_record_without_id_raises():
    with pytest.raises(InvalidArgumentsError):
        verify_manifest([], [{"version": V1, "sampled": True}])
