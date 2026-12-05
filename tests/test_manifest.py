from __future__ import annotations

import uuid
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from dissect.etl import manifest
from dissect.etl.etl import Event, parse_payload
from dissect.etl.exceptions import ManifestNotFoundError

GUID = "{12345678-1234-1234-1234-123456789012}"

MANIFEST = """
<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <instrumentation>
    <events>
      <provider name="TestProvider" guid="{guid}" symbol="TestProvider">
        <templates>
          <template tid="TestArgs">
            <data name="FileTime" inType="win:FILETIME"/>
            <data name="HexValue" inType="win:HexInt32"/>
            <data name="Fraction" inType="win:Float"/>
            <data name="BinaryValue" inType="win:GUID"/>
          </template>
        </templates>
        <events>
          <event value="10" symbol="TestEvent" version="2" opcode="win:Info" level="win:Informational"
                 template="TestArgs"/>
        </events>
      </provider>
    </events>
  </instrumentation>
</instrumentationManifest>
""".format(guid=GUID)

MALFORMED_MANIFEST = """
<instrumentationManifest xmlns="http://schemas.microsoft.com/win/2004/08/events">
  <instrumentation>
    <events>
      <provider name="MalformedProvider" guid="{guid}" symbol="MalformedProvider">
        <templates>
          <template tid="Bad.Args">
            <data name="Value" inType="win:UInt32"/>
          </template>
        </templates>
        <events>
          <event value="1" symbol="BadEvent" version="0" template="Bad.Args"/>
        </events>
      </provider>
    </events>
  </instrumentation>
</instrumentationManifest>
""".format(guid=GUID)


def test_manifest_common_input_types() -> None:
    module = manifest.compile_xml(uuid.UUID(GUID), MANIFEST)

    event = module.EVENTS[(10, 2)]
    assert event.symbol == "TestEvent"
    assert event.template is module.c_parser.TestArgs


def test_manifest_variable_length_input_type_mapping() -> None:
    variable_manifest = MANIFEST.replace(
        '<data name="BinaryValue" inType="win:GUID"/>',
        '<data name="BinaryValue" inType="win:Binary"/>'
        '<data name="StringValue" inType="win:AnsiString"/>',
    )

    generated = manifest.generate_from_xml(variable_manifest)

    assert "char BinaryValue[];" in generated
    assert "char StringValue[];" in generated


def test_event_uses_identifier_and_version_as_manifest_key() -> None:
    module = manifest.compile_xml(uuid.UUID(GUID), MANIFEST)
    header = SimpleNamespace(id=10, version=2, opcode=0, payload=b"\x00" * 32)

    event = Event(header, module)

    assert event.symbol() == "TestEvent"
    assert event.provider_name() == "TestProvider"


def test_parse_payload_supports_32_and_64_bit_manifests() -> None:
    module = manifest.compile_xml(uuid.UUID(GUID), MANIFEST)

    for is_64bit in (False, True):
        header = SimpleNamespace(
            provider_id=uuid.UUID(GUID),
            id=10,
            version=2,
            opcode=0,
            is_64bit=is_64bit,
            payload=b"\x01" * 32,
            additional_header_fields=lambda: {},
        )
        with patch.object(manifest, "lookup", return_value=module):
            event = parse_payload(header)

        assert event.symbol() == "TestEvent"
        assert {"FileTime", "HexValue", "Fraction", "BinaryValue"}.issubset(event.event_values())


def test_unknown_event_identifier_degrades_without_payload() -> None:
    module = manifest.compile_xml(uuid.UUID(GUID), MANIFEST)
    header = SimpleNamespace(id=999, version=2, opcode=0, payload=b"")

    event = Event(header, module)

    assert event.symbol() is None
    assert event.provider_name() == "TestProvider"


def test_lookup_malformed_manifest_degrades_to_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    guid = uuid.UUID(GUID)
    manifest.CACHE.clear()
    monkeypatch.setattr(manifest, "get_resource_string", lambda path: MALFORMED_MANIFEST)
    monkeypatch.setattr(manifest.importlib, "import_module", Mock(side_effect=ImportError))

    with pytest.raises(ManifestNotFoundError) as exc_info:
        manifest.lookup(guid)

    assert isinstance(exc_info.value.__cause__, Exception)


def test_parse_payload_keeps_header_when_manifest_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    header = Mock(provider_id=uuid.UUID(GUID))
    monkeypatch.setattr(manifest, "lookup", Mock(side_effect=ManifestNotFoundError(uuid.UUID(GUID))))

    event = parse_payload(header)

    assert event.provider_name() is None
