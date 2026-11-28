from __future__ import annotations

import hashlib
import importlib
import importlib.resources
import types
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from string import Formatter
from typing import Any, BinaryIO
from uuid import UUID

from defusedxml import ElementTree
from dissect import cstruct

from dissect.etl.exceptions import ManifestNotFoundError

MODPATH = "dissect.etl.manifests"

NS = "{http://schemas.microsoft.com/win/2004/08/events}"

STRUCT_FMT = """
struct {name} {{
{fields}
}};
"""

CLASS_FMT = """
from uuid import UUID
from collections import namedtuple

from dissect import cstruct
from dissect.cstruct import BaseType, MetaType, Structure

Structure._calc_offsets = lambda _: None
Keyword = namedtuple('Keyword', ['name', 'message', 'mask'])
Task = namedtuple('Task', ['name', 'message', 'value'])
Event = namedtuple('Event', ['symbol', 'value', 'version', 'opcode', 'level', 'task', 'keywords', 'template'])


class VariableType(BaseType):
    type: MetaType
    size: int

    @classmethod
    def as_64bit(cls):
        raise NotImplementedError()

    @classmethod
    def as_32bit(cls):
        raise NotImplementedError()

    @classmethod
    def _read(cls, stream, context=None):
        return cls.type._read(stream, context)

    @classmethod
    def _read_0(cls, stream, context=None):
        return cls.type._read_0(stream, context)

    @classmethod
    def _write(cls, stream, data):
        return cls.type._write(stream, data)


class EtwPointer(VariableType):
    @classmethod
    def as_64bit(cls):
        if cls.size == 8:
            return
        cls.size = 8
        cls.type = cls.cs.uint64

    def as_32bit(cls):
        if cls.size == 4:
            return
        cls.size = 4
        cls.type = cls.cs.uint32


class UserSID_blob(VariableType):
    @classmethod
    def as_64bit(cls):
        if cls.size == 16:
            return
        cls.size = 16
        cls.type = cls.cs.char[16]

    @classmethod
    def as_32bit(cls):
        if cls.size == 8:
            return
        cls.size = 8
        cls.type = cls.cs.char[8]


PROVIDER_NAME = {provider_name!r}
PROVIDER_GUID = UUID({provider_guid!r})
PROVIDER_SYMBOL = {provider_symbol!r}

c_parser = cstruct.cstruct()
c_parser.add_custom_type("EtwPointer", EtwPointer)
c_parser.add_custom_type("UserSID_blob", UserSID_blob)
c_parser.load(\"\"\"
struct SYSTEMTIME {{
    WORD    wYear;
    WORD    wMonth;
    WORD    wDayOfWeek;
    WORD    wDay;
    WORD    wHour;
    WORD    wMinute;
    WORD    wSecond;
    WORD    wMilliseconds;
}};

struct UserSID {{
    uint8 revision;
    uint8 subAuthorityCount;
    char authority[6];
    uint32 subAuthorities[subAuthorityCount];
}};

struct SID {{
    UserSID_blob    blob;
    UserSID         sid;
}};

{templates}
\"\"\")

STRINGS = {{
{strings}
}}

KEYWORDS = {{
{keywords}
}}

EVENTS = {{
{events}
}}

MANIFEST = {manifest}
"""

FIELD_MAP = {
    "Boolean": "uint8 {name}",
    "GUID": "char {name}[16]",
    "IPAddrV4": "uint32 {name}",
    "IPAddrV6": "char {name}[16]",
    "Pointer": "EtwPointer {name}",
    "SInt8": "int8 {name}",
    "SInt16": "int16 {name}",
    "SInt32": "int32 {name}",
    "SInt64": "int64 {name}",
    "SizeT": "uint32 {name}",
    "Struct": "KAPUT",
    "String": "char {name}[]",
    "SYSTEMTIME": "SYSTEMTIME {name}",
    "SID": "SID {name}",
    "WString": "wchar {name}[]",
    "UnicodeString": "wchar {name}[]",
}


@dataclass(frozen=True)
class ManifestField:
    """A single field inside an event template.

    The index is the position of the field in the template and is stable for a
    given manifest version, even when a later manifest renames the field.
    """

    index: int
    name: str
    type: str

    def to_dict(self) -> dict[str, Any]:
        return {"index": self.index, "name": self.name, "type": self.type}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ManifestField:
        return cls(index=int(data["index"]), name=str(data["name"]), type=str(data.get("type", "")))


@dataclass(frozen=True)
class ManifestEvent:
    """An event definition from one manifest version."""

    id: int
    version: int
    opcode: str | int | None
    symbol: str | None
    template: str | None
    fields: tuple[ManifestField, ...]

    def field(self, index: int) -> ManifestField:
        try:
            return self.fields[index]
        except IndexError:
            raise KeyError(f"event {self.id} version {self.version} has no field {index}") from None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "version": self.version,
            "opcode": self.opcode,
            "symbol": self.symbol,
            "template": self.template,
            "fields": [field.to_dict() for field in self.fields],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ManifestEvent:
        return cls(
            id=int(data["id"]),
            version=int(data["version"]),
            opcode=data.get("opcode"),
            symbol=data.get("symbol"),
            template=data.get("template"),
            fields=tuple(ManifestField.from_dict(field) for field in data.get("fields", [])),
        )


@dataclass(frozen=True)
class ManifestInfo:
    """Identity and field definitions for one version of a provider manifest.

    ``version`` is the caller supplied label (the content digest is used when no
    label is given). ``digest`` identifies the exact manifest bytes, so two
    manifests that share a provider GUID can still be told apart.
    """

    provider_id: UUID
    provider_name: str
    version: str
    digest: str
    events: dict[tuple[int, int], ManifestEvent]

    def event(self, event_id: int, event_version: int = 0) -> ManifestEvent:
        try:
            return self.events[(event_id, event_version)]
        except KeyError:
            raise KeyError(
                f"manifest {self.provider_id} version {self.version} has no event {event_id}:{event_version}"
            ) from None

    def field(self, event_id: int, event_version: int, index: int) -> ManifestField:
        return self.event(event_id, event_version).field(index)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": str(self.provider_id),
            "provider_name": self.provider_name,
            "version": self.version,
            "digest": self.digest,
            "events": {
                f"{event_id}:{event_version}": event.to_dict()
                for (event_id, event_version), event in self.events.items()
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ManifestInfo:
        events = {}
        for event in data.get("events", {}).values():
            event_obj = ManifestEvent.from_dict(event)
            events[(event_obj.id, event_obj.version)] = event_obj
        return cls(
            provider_id=UUID(data["provider_id"]),
            provider_name=str(data.get("provider_name", "")),
            version=str(data["version"]),
            digest=str(data["digest"]),
            events=events,
        )

    @classmethod
    def from_module(cls, module: types.ModuleType) -> ManifestInfo:
        try:
            data = module.MANIFEST
        except AttributeError:
            raise ValueError("manifest module does not expose field definitions") from None
        return cls.from_dict(data)


CACHE: dict[UUID | tuple[UUID, str], types.ModuleType] = {}

c_parser = cstruct.cstruct()


def _matches_version(module: types.ModuleType, version: str | None) -> bool:
    if version is None:
        return True
    data = getattr(module, "MANIFEST", None)
    return data is not None and version in (data.get("version"), data.get("digest"))


def lookup(guid: UUID, version: str | None = None) -> types.ModuleType:
    global CACHE

    cache_key: UUID | tuple[UUID, str] = guid if version is None else (guid, version)

    try:
        return CACHE[cache_key]
    except KeyError:
        pass

    try:
        mod = importlib.import_module(f"{MODPATH}.{{{guid}}}")
    except ImportError:
        pass
    else:
        if not _matches_version(mod, version):
            raise ManifestNotFoundError(f"{guid} version {version}")
        CACHE[cache_key] = mod
        return mod

    try:
        mod = compile_xml(guid, get_resource_string(f"manifests/xml/{{{guid}}}.xml"))
    except IOError:
        pass
    else:
        if not _matches_version(mod, version):
            raise ManifestNotFoundError(f"{guid} version {version}")
        CACHE[cache_key] = mod
        return mod

    raise ManifestNotFoundError(f"{guid} version {version}" if version is not None else guid)


def compile_file(guid: UUID, path: str, version: str | None = None) -> types.ModuleType:
    return compile_xml(guid, Path(path).read_text(), version=version)


def compile_xml(guid: UUID, s: str, version: str | None = None) -> types.ModuleType:
    generated = generate_from_xml(s, version=version)
    # print generated
    code = compile(generated, f"<manifest {guid}>", "exec")
    module = types.ModuleType(str(guid))
    exec(code, module.__dict__)
    return module


def generate_from_file(path: str, version: str | None = None) -> str:
    return generate_from_xml(Path(path).read_text(), version=version)


def generate_from_xml(s: str, version: str | None = None) -> str:
    e = ElementTree.fromstring(s)
    formatter = Formatter()
    manifest = parse_manifest(s, version=version)

    strings = [
        "    '{id}': '{value}',".format(**string.attrib)
        for string in e.iter("{http://schemas.microsoft.com/win/2004/08/events}string")
    ]

    keywords = []
    for keyword in e.iter("{http://schemas.microsoft.com/win/2004/08/events}keyword"):
        attr = keyword.attrib
        attr["message"] = attr["message"].split(".")[1][:-1]
        keywords.append("    '{name}': Keyword('{name}', STRINGS['{message}'], {mask}),".format(**attr))

    templates = []
    for template in e.iter("{http://schemas.microsoft.com/win/2004/08/events}template"):
        sname = template.attrib["tid"]

        if sname.startswith("0x"):
            sname = sname.replace("0x", "NULLx")

        fields = []
        for field in template:
            fattr = field.attrib
            fname = fattr["name"]
            ftype = fattr["inType"].split(":")[1]

            if ftype.lower() in c_parser.typedefs:
                ctype = ftype.lower()
                line = f"{ctype} {{name}}"
            else:
                line = FIELD_MAP[ftype]

            if "max" in fattr:
                line = "{}[{}]".format(line, fattr["max"])

            fields.append(line.format(name=fname))

        templates.append(
            STRUCT_FMT.format(
                name=sname,
                fields="\n".join([f"    {field};" for field in fields]),
            )
        )

    events = []
    for event in e.iter("{http://schemas.microsoft.com/win/2004/08/events}event"):
        attr = defaultdict(lambda: None)
        attr.update(event.attrib)

        if not attr["template"]:
            continue

        if attr["template"].startswith("0x"):
            attr["template"] = attr["template"].replace("0x", "NULLx")

        events.append(
            formatter.vformat(
                "    ({value}, {version}): Event('{symbol}', {value}, {version}, {opcode!r}, "
                "{level!r}, {task!r}, {keyword!r}, c_parser.{template}),",
                (),
                attr,
            )
        )

    provider = next(e.iter("{http://schemas.microsoft.com/win/2004/08/events}provider"))

    return CLASS_FMT.format(
        provider_name=provider.attrib["name"],
        provider_guid=provider.attrib["guid"],
        provider_symbol=provider.attrib.get("symbol"),
        templates="\n".join(templates),
        strings="\n".join(strings),
        keywords="\n".join(keywords),
        events="\n".join(events),
        manifest=manifest.to_dict(),
    )


def parse_manifest(s: str, version: str | None = None) -> ManifestInfo:
    """Parse the stable field metadata from an ETW instrumentation manifest."""
    e = ElementTree.fromstring(s)

    templates: dict[str, tuple[ManifestField, ...]] = {}
    for template in e.iter(f"{NS}template"):
        fields = []
        for field in template:
            attr = field.attrib
            name = attr.get("name")
            if not name:
                continue
            in_type = attr.get("inType", "")
            field_type = in_type.split(":", 1)[1] if ":" in in_type else in_type
            fields.append(ManifestField(index=len(fields), name=name, type=field_type))
        templates[template.attrib["tid"]] = tuple(fields)

    events: dict[tuple[int, int], ManifestEvent] = {}
    for event in e.iter(f"{NS}event"):
        attr = event.attrib
        if "value" not in attr:
            continue
        event_id = int(attr["value"])
        event_version = int(attr.get("version", 0))
        template = attr.get("template")
        events[(event_id, event_version)] = ManifestEvent(
            id=event_id,
            version=event_version,
            opcode=attr.get("opcode"),
            symbol=attr.get("symbol"),
            template=template,
            fields=templates.get(template, ()),
        )

    provider = next(e.iter(f"{NS}provider"))
    digest = "sha256:" + hashlib.sha256(s.encode("utf-8")).hexdigest()
    return ManifestInfo(
        provider_id=UUID(provider.attrib["guid"]),
        provider_name=provider.attrib.get("name", ""),
        version=version or digest,
        digest=digest,
        events=events,
    )


def get_resource_string(path: str) -> str:
    return _get_resource_path(path).read_text()


def get_resource_stream(path: str) -> BinaryIO:
    return _get_resource_path(path).open("rb")


def _get_resource_path(path: str) -> Path:
    root = importlib.resources.files(__package__) if __package__ else Path(__file__).parent
    fpath = root.joinpath(path)

    if not fpath.exists():
        raise IOError(f"Can't find resource {path}")

    return fpath
