from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import Mock
from uuid import UUID

import pytest

from dissect.etl import manifest
from dissect.etl.etl import Event, EventRecord
from dissect.etl.exceptions import ManifestVersionConflictError, ReferenceResolutionError
from dissect.etl.headers.event import EventHeader
from dissect.etl.headers.headers import Marker
from dissect.etl.references import FieldDictionary, FieldReference
from tests.test_event_header import EVENT_HEADER_EVENT

if TYPE_CHECKING:
    from pathlib import Path

PROVIDER = "11111111-1111-1111-1111-111111111111"

MANIFEST_V1 = f"""<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <instrumentation><events><provider name="Demo" guid="{{{PROVIDER}}}">
    <events><event value="1" version="0" symbol="DemoEvent" template="Args"/></events>
    <templates><template tid="Args">
      <data name="ProcessId" inType="win:UInt32"/>
      <data name="ImageName" inType="win:UnicodeString"/>
    </template></templates>
  </provider></events></instrumentation>
</instrumentationManifest>"""

MANIFEST_V2 = MANIFEST_V1.replace("ImageName", "CommandLine")


def test_manifest_records_ordered_fields() -> None:
    info = manifest.parse_manifest(MANIFEST_V1, version="2024.1")
    event = info.event(1, 0)

    assert info.provider_id == UUID(PROVIDER)
    assert info.version == "2024.1"
    assert info.digest.startswith("sha256:")
    assert [(field.index, field.name) for field in event.fields] == [(0, "ProcessId"), (1, "ImageName")]


def test_same_field_ordinal_in_different_manifest_versions() -> None:
    dictionary = FieldDictionary()
    v1 = dictionary.register(MANIFEST_V1, version="2024.1")
    v2 = dictionary.register(MANIFEST_V2, version="2024.2")

    old_reference = dictionary.reference(v1, 1, 1)
    new_reference = dictionary.reference(v2, 1, 1)

    assert old_reference.manifest_version != new_reference.manifest_version
    assert old_reference.manifest_digest != new_reference.manifest_digest
    assert dictionary.resolve(old_reference).field.name == "ImageName"
    assert dictionary.resolve(new_reference).field.name == "CommandLine"
    assert old_reference.field_index == new_reference.field_index == 1


def test_annotation_update_keeps_original_explanation() -> None:
    dictionary = FieldDictionary()
    info = dictionary.register(MANIFEST_V1, version="2024.1")
    reference = dictionary.reference(info, 1, 1)

    original = dictionary.annotate(reference, "First interpretation")
    updated = dictionary.annotate(original, "Corrected interpretation")

    assert dictionary.resolve(original).text == "First interpretation"
    assert dictionary.resolve(original).original_text == "First interpretation"
    assert dictionary.resolve(updated).text == "Corrected interpretation"
    assert dictionary.resolve(updated).original_text == "First interpretation"
    assert dictionary.resolve(dictionary.reference(info, 1, 1)).text == "Corrected interpretation"
    assert [item.version for item in dictionary.history(updated)] == [1, 2]


def test_reference_created_before_annotation_stays_empty() -> None:
    dictionary = FieldDictionary()
    info = dictionary.register(MANIFEST_V1, version="2024.1")
    before = dictionary.reference(info, 1, 1)

    dictionary.annotate(before, "Added later")

    assert before.annotation_version == 0
    assert dictionary.resolve(before).text is None
    assert dictionary.reference(info, 1, 1).annotation_version == 1


def test_old_report_reference_survives_dictionary_update(tmp_path: Path) -> None:
    dictionary = FieldDictionary()
    v1 = dictionary.register(MANIFEST_V1, version="2024.1")
    old_reference = dictionary.annotate(dictionary.reference(v1, 1, 1), "Original note")
    dictionary.save(tmp_path / "dictionary.json")

    restored = FieldDictionary.load(tmp_path / "dictionary.json")
    v2 = restored.register(MANIFEST_V2, version="2024.2")
    restored.annotate(restored.reference(v1, 1, 1), "Updated note")

    old_reference = FieldReference.from_dict(old_reference.to_dict())
    assert restored.resolve(old_reference).field.name == "ImageName"
    assert restored.resolve(old_reference).text == "Original note"
    assert restored.resolve(restored.reference(v1, 1, 1)).text == "Updated note"
    assert restored.resolve(restored.reference(v2, 1, 1)).field.name == "CommandLine"


def test_export_contains_manifest_version_field_index_and_location() -> None:
    provider = "{a7ceddb8-20b5-0949-bceb-e0170c9f0e99}"
    xml = f"""<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
      <instrumentation><events><provider name="Demo" guid="{provider}">
        <events><event value="0" version="0" symbol="DemoEvent" template="Args"/></events>
        <templates><template tid="Args"><data name="Value" inType="win:UInt32"/></template></templates>
      </provider></events></instrumentation>
    </instrumentationManifest>"""
    module = manifest.compile_xml(UUID(provider.strip("{}")), xml, version="v1")
    header = EventHeader(Marker(0xC000A0112), memoryview(EVENT_HEADER_EVENT), Mock())
    record = EventRecord(buffer_index=3, offset=0x120, file_offset=0x180)
    record._header = header
    event = Event(header, module, record=record)
    dictionary = FieldDictionary()
    reference = event.field_references(dictionary)[0]
    dictionary.annotate(reference, "Value is the service host process")

    exported = event.export(dictionary)
    field = exported["fields"][0]

    assert exported["event"]["buffer_index"] == 3
    assert exported["event"]["offset"] == 0x120
    assert exported["event"]["file_offset"] == 0x180
    assert exported["manifest"]["version"] == "v1"
    assert field["index"] == 0
    assert field["reference"]["manifest_version"] == "v1"
    assert field["reference"]["field_index"] == 0
    assert field["annotation"]["text"] == "Value is the service host process"


def test_unregistered_manifest_version_is_reported() -> None:
    dictionary = FieldDictionary()
    info = dictionary.register(MANIFEST_V1, version="2024.1")
    reference = dictionary.reference(info, 1, 1)
    reference = FieldReference.from_dict({**reference.to_dict(), "manifest_version": "missing"})

    with pytest.raises(ReferenceResolutionError):
        dictionary.resolve(reference)


def test_reusing_version_label_with_other_content_is_rejected() -> None:
    dictionary = FieldDictionary()
    dictionary.register(MANIFEST_V1, version="2024.1")

    with pytest.raises(ManifestVersionConflictError):
        dictionary.register(MANIFEST_V2, version="2024.1")
