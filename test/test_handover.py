import json
from pathlib import Path

import pytest
from packaging.version import Version

from pip_audit._audit import Auditor
from pip_audit._dependency_source.pylock import PyLockSource
from pip_audit._handover import (
    HandoverError,
    HandoverStatus,
    TransferRecord,
    load_transfer_records,
    reconcile,
    render_text,
)
from pip_audit._service.interface import (
    ResolvedDependency,
    SkippedDependency,
    VulnerabilityResult,
    VulnerabilityService,
)

_ASSETS = Path(__file__).parent / "assets"


class _FictionalService(VulnerabilityService):
    # Fictional advisories: each package is affected on [introduced, fixed).
    _ADVISORIES = {
        "foo": ("FAKE-100", Version("1.0.0"), Version("1.1.0")),
        "bar": ("FAKE-200", Version("2.0.0"), Version("2.1.0")),
        "baz": ("FAKE-300", Version("3.0.0"), Version("3.1.0")),
    }

    def query(self, spec):
        advisory = self._ADVISORIES.get(spec.name)
        if advisory is None:
            return spec, []

        vuln_id, introduced, fixed = advisory
        if introduced <= spec.version < fixed:
            return spec, [
                VulnerabilityResult(
                    id=vuln_id,
                    description="a fictional advisory for testing",
                    aliases=set(),
                    fix_versions=[fixed],
                )
            ]
        return spec, []


def _audit_group(filename):
    auditor = Auditor(_FictionalService())
    return dict(auditor.audit(PyLockSource([_ASSETS / filename])))


@pytest.fixture
def group_audits():
    # Two dependency groups pinned at different real versions: group-a carries
    # affected versions of foo and bar, while group-b has already moved bar
    # past its affected range. Both groups carry a fixed version of baz.
    return {
        "group-a": _audit_group("pylock.handover-a.toml"),
        "group-b": _audit_group("pylock.handover-b.toml"),
    }


@pytest.fixture
def transfer_records():
    return [
        TransferRecord(package="foo", vulnerability="FAKE-100", source="team-a", to="team-b"),
        TransferRecord(
            package="bar",
            vulnerability="FAKE-200",
            source="team-b",
            to="team-a",
            scope=frozenset({"group-a"}),
        ),
        TransferRecord(package="baz", vulnerability="FAKE-300", source="team-a", to="team-b"),
    ]


class TestTransferRecord:
    def test_package_is_canonicalized(self):
        record = TransferRecord(package="Foo.Bar", to="team-b")
        assert record.package == "foo-bar"

    def test_covers(self):
        record = TransferRecord(package="foo", to="team-b")
        assert record.covers("group-a")
        assert record.covers("anything")

        scoped = TransferRecord(package="foo", to="team-b", scope=frozenset({"group-a"}))
        assert scoped.covers("group-a")
        assert not scoped.covers("group-b")

    def test_matches(self):
        record = TransferRecord(package="foo", vulnerability="FAKE-100", to="team-b")
        assert record.matches("foo", {"FAKE-100"})
        assert not record.matches("foo", {"FAKE-999"})
        assert not record.matches("bar", {"FAKE-100"})

        package_only = TransferRecord(package="foo", to="team-b")
        assert package_only.matches("foo", {"FAKE-100", "FAKE-999"})


class TestLoadTransferRecords:
    def test_loads_transfers_object(self, tmp_path):
        record_file = tmp_path / "transfers.json"
        record_file.write_text(
            json.dumps(
                {
                    "transfers": [
                        {
                            "package": "Foo",
                            "vulnerability": "FAKE-100",
                            "from": "team-a",
                            "to": "team-b",
                            "scope": ["group-a", "group-b"],
                        }
                    ]
                }
            )
        )

        (record,) = load_transfer_records(record_file)
        assert record.package == "foo"
        assert record.vulnerability == "FAKE-100"
        assert record.source == "team-a"
        assert record.to == "team-b"
        assert record.scope == frozenset({"group-a", "group-b"})

    def test_loads_bare_list(self, tmp_path):
        record_file = tmp_path / "transfers.json"
        record_file.write_text(json.dumps([{"package": "foo", "to": "team-b"}]))

        (record,) = load_transfer_records(record_file)
        assert record.package == "foo"
        assert record.vulnerability is None
        assert record.scope is None

    def test_missing_file(self, tmp_path):
        with pytest.raises(HandoverError, match="not found"):
            load_transfer_records(tmp_path / "missing.json")

    def test_invalid_json(self, tmp_path):
        record_file = tmp_path / "transfers.json"
        record_file.write_text("not json")
        with pytest.raises(HandoverError, match="invalid JSON"):
            load_transfer_records(record_file)

    @pytest.mark.parametrize(
        "payload",
        [
            {"not-transfers": []},
            {"transfers": "not-a-list"},
            {"transfers": ["not-an-object"]},
            {"transfers": [{"to": "team-b"}]},
            {"transfers": [{"package": "foo"}]},
            {"transfers": [{"package": "foo", "to": "team-b", "vulnerability": 1}]},
            {"transfers": [{"package": "foo", "to": "team-b", "from": 1}]},
            {"transfers": [{"package": "foo", "to": "team-b", "scope": "group-a"}]},
            {"transfers": [{"package": "foo", "to": "team-b", "scope": [1]}]},
        ],
    )
    def test_malformed_records(self, tmp_path, payload):
        record_file = tmp_path / "transfers.json"
        record_file.write_text(json.dumps(payload))
        with pytest.raises(HandoverError):
            load_transfer_records(record_file)


class TestReconcile:
    def test_shared_outstanding_and_migrated(self, group_audits, transfer_records):
        report = reconcile(group_audits, transfer_records)

        assert report.groups == ["group-a", "group-b"]
        assert len(report.items) == 3

        # foo's affected version is present in both groups at once.
        (shared,) = report.shared
        assert shared.package == "foo"
        assert shared.vulnerability == "FAKE-100"
        assert shared.status is HandoverStatus.Shared
        assert shared.affected == {"group-a": "1.0.0", "group-b": "1.0.0"}
        assert shared.responsibility == {"group-a": "team-b", "group-b": "team-b"}
        assert shared.recorded

        # bar's affected version has only been cleared in group-b.
        (outstanding,) = report.outstanding
        assert outstanding.package == "bar"
        assert outstanding.vulnerability == "FAKE-200"
        assert outstanding.status is HandoverStatus.Outstanding
        assert outstanding.affected == {"group-a": "2.0.0"}
        assert outstanding.responsibility == {"group-a": "team-a"}

        # baz's affected version has migrated out of every group.
        (migrated,) = report.migrated
        assert migrated.package == "baz"
        assert migrated.vulnerability == "FAKE-300"
        assert migrated.status is HandoverStatus.Migrated
        assert migrated.affected == {}
        assert migrated.responsibility == {}
        assert migrated.recorded

    def test_scope_of_historical_disposition_is_preserved(self, group_audits):
        # The transfer of bar is only effective for group-b, so the
        # outstanding item in group-a remains group-a's own responsibility.
        records = [
            TransferRecord(
                package="bar",
                vulnerability="FAKE-200",
                to="team-b",
                scope=frozenset({"group-b"}),
            )
        ]
        report = reconcile(group_audits, records)

        (outstanding,) = report.outstanding
        assert outstanding.package == "bar"
        assert outstanding.responsibility == {"group-a": "group-a"}

    def test_ignored_vulnerabilities_stay_suppressed(self, group_audits, transfer_records):
        report = reconcile(group_audits, transfer_records, ignore_vulns={"FAKE-100"})

        # foo's only vulnerability is historically ignored in both groups, so
        # the item reconciles as migrated and the suppressions are counted.
        assert report.ignored == 2
        assert report.shared == []
        foo = next(item for item in report.items if item.package == "foo")
        assert foo.status is HandoverStatus.Migrated
        assert foo.affected == {}

    def test_unrecorded_vulnerability_defaults_to_owning_group(self, group_audits):
        report = reconcile(group_audits, records=[])

        bar = next(item for item in report.items if item.package == "bar")
        assert not bar.recorded
        assert bar.responsibility == {"group-a": "group-a"}

        foo = next(item for item in report.items if item.package == "foo")
        assert not foo.recorded
        assert foo.responsibility == {"group-a": "group-a", "group-b": "group-b"}

    def test_record_matches_vulnerability_alias(self):
        audits = {
            "group-a": {
                ResolvedDependency(name="foo", version=Version("1.0.0")): [
                    VulnerabilityResult(
                        id="FAKE-100",
                        description="a fictional advisory for testing",
                        aliases={"CVE-0000-0001"},
                        fix_versions=[Version("1.1.0")],
                    )
                ]
            }
        }
        records = [TransferRecord(package="foo", vulnerability="CVE-0000-0001", to="team-b")]
        report = reconcile(audits, records)

        (item,) = report.items
        assert item.recorded
        assert item.responsibility == {"group-a": "team-b"}

    def test_skipped_dependencies_are_ignored(self):
        audits = {
            "group-a": {SkippedDependency(name="foo", skip_reason="no version specified"): []},
            "group-b": {},
        }
        report = reconcile(audits, records=[])
        assert report.items == []


class TestHandoverReport:
    def test_to_json(self, group_audits, transfer_records):
        report = reconcile(group_audits, transfer_records)
        payload = report.to_json()

        assert payload["groups"] == ["group-a", "group-b"]
        assert payload["summary"] == {"shared": 1, "outstanding": 1, "migrated": 1, "ignored": 0}

        items = {(item["package"], item["vulnerability"]): item for item in payload["items"]}
        assert items[("foo", "FAKE-100")]["status"] == "shared"
        assert items[("foo", "FAKE-100")]["responsibility"] == {
            "group-a": "team-b",
            "group-b": "team-b",
        }
        assert items[("bar", "FAKE-200")]["status"] == "outstanding"
        assert items[("bar", "FAKE-200")]["affected"] == {"group-a": "2.0.0"}
        assert items[("baz", "FAKE-300")]["status"] == "migrated"

        # The payload must be JSON-serializable for machine consumption.
        json.dumps(payload)

    def test_render_text_attributes_owners(self, group_audits, transfer_records):
        report = reconcile(group_audits, transfer_records)
        rendered = render_text(report)

        assert "group-a" in rendered and "group-b" in rendered
        assert "shared" in rendered and "outstanding" in rendered and "migrated" in rendered
        assert "foo" in rendered and "FAKE-100" in rendered
        assert "group-a=2.0.0" in rendered
        assert "group-a: team-a" in rendered
        assert "Summary: 1 shared, 1 outstanding, 1 migrated" in rendered

    def test_render_text_empty_report(self):
        rendered = render_text(reconcile({"group-a": {}, "group-b": {}}, records=[]))
        assert "Summary: 0 shared, 0 outstanding, 0 migrated" in rendered
