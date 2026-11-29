from __future__ import annotations

from types import SimpleNamespace

import pytest

from dissect.etl.compare import compare_descriptor, compare_manifests
from dissect.etl.exceptions import ManifestComparisonError

OLD_MANIFEST = """
<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <instrumentation>
    <events>
      <provider name="Provider" guid="{00000000-0000-0000-0000-000000000001}" source="old-device">
        <tasks>
          <task name="TaskA" value="1"/>
          <task name="TaskB" value="2"/>
        </tasks>
        <events>
          <event value="10" version="0" task="TaskA" symbol="Started" opcode="1" level="4"/>
          <event value="11" version="0" task="TaskA" symbol="Moved" opcode="1" level="4"/>
          <event value="12" version="0" task="TaskA" symbol="Both" opcode="1" level="4"/>
          <event value="12" version="0" task="TaskB" symbol="Both" opcode="1" level="4"/>
        </events>
      </provider>
    </events>
  </instrumentation>
</instrumentationManifest>
"""

NEW_MANIFEST = """
<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <instrumentation>
    <events>
      <provider name="Provider" guid="{00000000-0000-0000-0000-000000000001}" source="new-device">
        <tasks>
          <task name="TaskA" value="1"/>
          <task name="TaskC" value="3"/>
        </tasks>
        <events>
          <event value="10" version="0" task="TaskA" symbol="Renamed" opcode="1" level="4"/>
          <event value="11" version="0" task="TaskC" symbol="Moved" opcode="1" level="4"/>
          <event value="12" version="0" task="TaskA" symbol="Both" opcode="1" level="4"/>
          <event value="12" version="0" task="TaskC" symbol="Both" opcode="1" level="4"/>
        </events>
      </provider>
    </events>
  </instrumentation>
</instrumentationManifest>
"""


def test_accepted_display_name_change_keeps_both_names_and_sources() -> None:
    report = compare_manifests(
        OLD_MANIFEST,
        NEW_MANIFEST,
        accepted_name_changes={"Started": "Renamed"},
        device_sources={"Provider": ("device-old", "device-new")},
    )

    entry = next(entry for entry in report if entry.value == 10)
    assert entry.kind == "renamed"
    assert entry.accepted_name_change is True
    assert entry.old_name == "Started"
    assert entry.new_name == "Renamed"
    assert entry.old_source == "device-old"
    assert entry.new_source == "device-new"
    assert entry.version_link == (0, 0)
    assert entry.version_link.reason == "display_name"
    assert entry.provider == "Provider"
    assert entry.version == 0
    assert entry.task == "TaskA"


def test_same_value_with_different_task_has_independent_testimonies() -> None:
    report = compare_manifests(OLD_MANIFEST, NEW_MANIFEST)

    entry = next(entry for entry in report if entry.value == 11)
    assert entry.kind == "task_changed"
    assert entry.independent_testimonies is True
    assert [testimony.side for testimony in entry.testimonies] == ["old", "new"]
    assert [testimony.task for testimony in entry.testimonies] == ["TaskA", "TaskC"]
    assert entry.old_name == entry.new_name == "Moved"


def test_same_value_in_two_tasks_does_not_merge_records() -> None:
    report = compare_manifests(OLD_MANIFEST, NEW_MANIFEST)

    entries = [entry for entry in report if entry.value == 12]
    assert len(entries) == 2
    assert {entry.old_task for entry in entries} == {"TaskA", "TaskB"}
    assert {entry.new_task for entry in entries} == {"TaskA", "TaskC"}
    assert sum(len(entry.testimonies) for entry in entries) == 4


def test_descriptor_comparison_reports_actual_attribution() -> None:
    descriptor = SimpleNamespace(id=11, version=0, task=1)
    entry = compare_descriptor(descriptor, OLD_MANIFEST, NEW_MANIFEST)

    assert entry.kind == "task_changed"
    assert entry.provider == "Provider"
    assert entry.used_version == 0
    assert entry.used_task == "TaskC"
    assert entry.task_field == "TaskC"
    assert len(entry.testimonies) == 2


def test_descriptors_can_be_the_first_positional_argument() -> None:
    descriptor = SimpleNamespace(id=10, version=0, task=1)
    report = compare_manifests(
        [descriptor],
        OLD_MANIFEST,
        NEW_MANIFEST,
        accepted_name_changes={"Started": "Renamed"},
    )

    assert len(report) == 1
    assert report[0].kind == "renamed"


def test_invalid_manifest_is_rejected() -> None:
    with pytest.raises(ManifestComparisonError):
        compare_manifests("<broken>", NEW_MANIFEST)


def test_regression_report_is_traceable_to_provider_version_and_task() -> None:
    report = compare_manifests(OLD_MANIFEST, NEW_MANIFEST, accepted_name_changes={("Started", "Renamed")})

    for entry in report:
        assert entry.provider in {None, "Provider"}
        assert entry.version in {None, 0}
        assert entry.task in {None, "TaskA", "TaskB", "TaskC"}
