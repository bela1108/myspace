from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID

from dissect.etl import manifest
from dissect.etl.etl import Event
from dissect.etl.projection import EventProjection, ProjectionStatus

PROVIDER_GUID = UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")

# Two synthetic events sharing the same event id (42) but with different
# versions, so the field "Secret" lives at a different offset per version.
MANIFEST_XML = """<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
 <instrumentation xmlns:win="http://manifests.microsoft.com/win/2004/08/windows/events">
  <events>
   <provider name="Synthetic Provider" guid="{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}" symbol="SYNTH">
    <events>
     <event value="42" symbol="Synth/Transfer" version="1" task="Synth" opcode="Transfer" template="TransferV1"/>
     <event value="42" symbol="Synth/Transfer" version="2" task="Synth" opcode="Transfer" template="TransferV2"/>
    </events>
    <templates>
     <template tid="TransferV1">
      <data name="Sequence" inType="win:UInt32"/>
      <data name="Secret" inType="win:UInt32"/>
      <data name="Label" inType="win:WString"/>
     </template>
     <template tid="TransferV2">
      <data name="Sequence" inType="win:UInt32"/>
      <data name="Flags" inType="win:UInt16"/>
      <data name="Reserved" inType="win:UInt16"/>
      <data name="Secret" inType="win:UInt32"/>
      <data name="Label" inType="win:WString"/>
     </template>
    </templates>
   </provider>
  </events>
 </instrumentation>
</instrumentationManifest>
"""

SECRET_VALUE = 0xDEADBEEF
SECRET_LABEL = "hunter2"


def compile_manifest() -> object:
    return manifest.compile_xml(PROVIDER_GUID, MANIFEST_XML)


def make_payload(version: int) -> bytes:
    payload = (7).to_bytes(4, "little")
    if version == 2:
        payload += (1).to_bytes(2, "little") + (0).to_bytes(2, "little")
    payload += SECRET_VALUE.to_bytes(4, "little")
    payload += SECRET_LABEL.encode("utf-16-le") + b"\x00\x00"
    return payload


def make_event(module: object, version: int) -> Event:
    header = Mock()
    header.payload = make_payload(version)
    # The event lookup key is (opcode, version), matching the manifest
    # EVENTS key of (value, version).
    header.opcode = 42
    header.version = version
    header.provider_id = PROVIDER_GUID
    return Event(header, module)


def test_projection_same_event_id_different_versions() -> None:
    module = compile_manifest()
    projection_v1 = make_event(module, 1).project()
    projection_v2 = make_event(module, 2).project()

    # Both events share the same event id, but the projection records the
    # version and template as independent evidence of the field layout.
    assert projection_v1.event_id == projection_v2.event_id == 42
    assert projection_v1.version == 1
    assert projection_v2.version == 2
    assert projection_v1.template == "TransferV1"
    assert projection_v2.template == "TransferV2"
    assert projection_v1.provider_id == PROVIDER_GUID

    # The same field lives at a different offset per event version.
    assert projection_v1.located["Secret"] == 4
    assert projection_v2.located["Secret"] == 8
    assert projection_v1.located["Sequence"] == 0
    assert projection_v2.located["Flags"] == 4


def test_projection_locates_all_fields_by_default() -> None:
    projection = make_event(compile_manifest(), 1).project()

    assert [field.name for field in projection.fields] == ["Sequence", "Secret", "Label"]
    assert projection.located == {"Sequence": 0, "Secret": 4, "Label": 8}
    label = projection.field("Label")
    assert label.size == (len(SECRET_LABEL) + 1) * 2
    assert label.type_name is not None


def test_projection_requested_fields_only() -> None:
    projection = make_event(compile_manifest(), 2).project(["Secret"])

    assert [field.name for field in projection.fields] == ["Secret"]
    assert projection.field("Secret").offset == 8


def test_projection_missing_field_has_explanatory_summary() -> None:
    projection = make_event(compile_manifest(), 1).project(["DoesNotExist"])

    field = projection.field("DoesNotExist")
    assert field.status is ProjectionStatus.MISSING
    assert not field.located
    assert "DoesNotExist" in field.reason
    assert "TransferV1" in field.reason
    assert "42" in field.reason


def test_projection_field_lost_from_parsed_data() -> None:
    event = make_event(compile_manifest(), 1)
    # Simulate a parse result that lost the "Secret" field.
    event._struct = SimpleNamespace(
        __values__={"Sequence": 7, "Label": SECRET_LABEL},
        __sizes__={"Sequence": 4, "Label": (len(SECRET_LABEL) + 1) * 2},
    )

    projection = event.project()

    secret = projection.field("Secret")
    assert secret.status is ProjectionStatus.MISSING
    assert "absent from the parsed event data" in secret.reason

    # Fields after the lost field can no longer be located, with an explanation.
    label = projection.field("Label")
    assert label.status is ProjectionStatus.UNKNOWN
    assert "Secret" in label.reason


def test_projection_unknown_field_type_has_explanatory_summary() -> None:
    event = make_event(compile_manifest(), 1)
    # Simulate a dynamic field whose byte size can no longer be determined.
    event._struct.__values__["Label"] = object()
    event._struct.__sizes__["Label"] = None

    projection = event.project()

    label = projection.field("Label")
    assert label.status is ProjectionStatus.UNKNOWN
    assert "cannot determine byte size" in label.reason
    assert "Label" in label.reason

    # Fields before the unsizable field are still located.
    assert projection.field("Secret").located


def test_projection_without_manifest_has_explanatory_summary() -> None:
    header = Mock()
    header.id = 42
    header.provider_id = PROVIDER_GUID
    header.version = 1
    event = Event(header, None)

    projection = event.project(["Secret"])

    assert projection.note is not None
    assert "no manifest available" in projection.note
    field = projection.field("Secret")
    assert field.status is ProjectionStatus.UNKNOWN
    assert field.reason == projection.note


def test_projection_event_not_in_manifest_has_explanatory_summary() -> None:
    module = compile_manifest()
    header = Mock()
    header.payload = b""
    header.id = 42
    header.opcode = 42
    header.version = 9
    header.provider_id = PROVIDER_GUID
    event = Event(header, module)

    projection = event.project()

    assert "not found in manifest" in projection.note
    assert projection.fields == []


def test_projection_hides_values_by_default() -> None:
    projection = make_event(compile_manifest(), 1).project()

    exported = projection.export()
    assert all("value" not in field for field in exported["fields"])

    # No sensitive data may leak into debug output or the public export.
    for sensitive in (str(SECRET_VALUE), hex(SECRET_VALUE), SECRET_LABEL):
        assert sensitive not in repr(projection)
        assert sensitive not in str(projection)
        assert sensitive not in json.dumps(exported)
        for field in projection.fields:
            assert sensitive not in repr(field)


def test_projection_values_only_when_explicitly_allowed() -> None:
    event = make_event(compile_manifest(), 1)

    projection = event.project(include_values=True)
    exported = projection.export(include_values=True)
    assert exported["fields"][1]["value"] == SECRET_VALUE
    assert exported["fields"][2]["value"] == SECRET_LABEL

    # The default export still hides values, even if they were captured.
    assert all("value" not in field for field in projection.export()["fields"])

    # Values are never captured unless requested, so they cannot be exported.
    projection = event.project()
    assert all("value" not in field for field in projection.export(include_values=True)["fields"])


def test_projection_repr_contains_provenance_only() -> None:
    projection = make_event(compile_manifest(), 2).project()

    assert isinstance(projection, EventProjection)
    output = repr(projection)
    assert "event_id=42" in output
    assert "version=2" in output
    assert "located=5/5" in output
