"""Authorized excerpting of expanded BinXML event records.

An investigation collaborator may be granted access to one specific field of
specific events. Field names are not unique inside an event: the same name can
appear on multiple nodes (for example a 'State' data item under 'EventData'
and a 'State' element under 'UserData'). This module therefore identifies a
field by the combination of its *structural path* and its *template position*
(the substitution slot inside the BinXML template), and every Grant is scoped
to an *event source* (the provider name).

Only granted fields end up in the public artifact. Same-named fields at other
locations are never copied into the public body, and public error messages are
static strings that cannot carry unauthorized values. The internal index maps
every public item back to the record (and byte range) it was excerpted from.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from io import BytesIO
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.eventlog.bxml import Bxml, BxmlSub, BxmlToken, EvtxNameReader, Template
from dissect.eventlog.bxml.bxml import BxmlTag, BxmlTemplateDescriptor, _read_descriptor_value
from dissect.eventlog.evtx.c_evtx import c_evtx

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

CHUNK_SIZE = 0x10000
RECORD_HEADER_SIZE = 24


class ExcerptBxml(Bxml):
    """Bxml parser that additionally records the byte range of every substitution value."""

    def __init__(self, bxml_stream: BytesIO, elf_chunk_stream: BytesIO) -> None:
        super().__init__(bxml_stream, elf_chunk_stream)
        self.value_offsets: dict[tuple[int, int], tuple[int, int]] = {}

    def read_template_instance(self) -> Template:
        template = self._read_template_reference_and_data()

        descriptors = list(BxmlTemplateDescriptor.read_descriptors_from_stream(self.bxml_stream))

        for index, descriptor in enumerate(descriptors):
            self.value_offsets[(id(template), index)] = (self.current_offset, descriptor.size)

            value = _read_descriptor_value(self, descriptor)

            if isinstance(value, Template):
                template.add_child_template(value)

            if index in template.subs:
                template.subs[index].set(value)

        return template


@dataclass
class RecordEnvelope:
    """The raw BinXML of a single event record plus its location in the source file."""

    record_offset: int
    data: bytes
    data_offset: int | None = None
    elf_chunk: bytes = b""
    templates: dict[int, Template] = field(default_factory=dict)

    @property
    def parse_offset(self) -> int:
        """Offset frame the BinXML parser uses: chunk-relative for EVTX records."""
        return self.record_offset if self.data_offset is None else self.data_offset


@dataclass
class ExpandedField:
    """A single field of an expanded record, identified by path and template position."""

    source: str | None
    name: str | None
    path: str
    position: tuple[int, ...] | None
    value: Any
    value_offset: int | None
    value_size: int | None


@dataclass(frozen=True)
class Grant:
    """Permission to excerpt one field occurrence, scoped to an event source."""

    source: str
    path: str
    position: tuple[int, ...] | None = None


@dataclass
class ExcerptResult:
    """The outcome of an authorized excerpt run."""

    public: dict[str, Any]
    index: list[dict[str, Any]]


def iter_envelopes(fh: BinaryIO) -> Iterator[RecordEnvelope]:
    """Yield record envelopes from an EVTX file-like object."""
    header = c_evtx.EVTX_HEADER(fh)

    skip = header.header_block_size - len(c_evtx.EVTX_HEADER)
    if skip > 0:
        fh.read(skip)

    chunk_offset = header.header_block_size
    while True:
        chunk = fh.read(CHUNK_SIZE)
        if len(chunk) != CHUNK_SIZE:
            break

        yield from _iter_chunk_envelopes(chunk, chunk_offset)
        chunk_offset += CHUNK_SIZE


def _iter_chunk_envelopes(chunk: bytes, chunk_offset: int) -> Iterator[RecordEnvelope]:
    stream = BytesIO(chunk)
    header = c_evtx.EVTX_CHUNK(stream)
    if header.magic != b"ElfChnk\x00":
        return

    templates: dict[int, Template] = {}
    while True:
        offset = stream.tell()
        try:
            record = c_evtx.EVTX_RECORD(stream)
        except EOFError:
            break

        if record.signature != 0x2A2A:
            break

        # Truncated or partially written record
        if record.size != record.size_copy:
            continue

        yield RecordEnvelope(
            record_offset=chunk_offset + offset + RECORD_HEADER_SIZE,
            data=record.data,
            data_offset=offset + RECORD_HEADER_SIZE,
            elf_chunk=chunk,
            templates=templates,
        )


def expand_envelope(envelope: RecordEnvelope) -> list[ExpandedField]:
    """Expand the BinXML of one record into fields with structural paths and template positions."""
    bxml = ExcerptBxml(BytesIO(envelope.data), BytesIO(envelope.elf_chunk))
    bxml.data_offset = envelope.parse_offset
    bxml.templates = envelope.templates
    bxml.template = None
    bxml.set_name_reader(EvtxNameReader(bxml))

    template = None
    while template is None:
        token = bxml.read_token()
        if token == BxmlToken.BXML_FRAGMENT_HEADER:
            continue
        if isinstance(token, Template):
            template = token
        else:
            raise TypeError("Record does not contain a BinXML template instance")

    fields: list[ExpandedField] = []
    _walk_template(template, "", (), bxml, fields)

    source = _find_source(template)
    for expanded_field in fields:
        expanded_field.source = source

    return fields


def _find_source(template: Template) -> str | None:
    """Read the event source (provider name) straight from the element tree.

    The provider name can be a template substitution or a literal template
    string, so it cannot reliably be found through the flattened field paths.
    """
    root = template.element
    if root is None or root.name != "Event":
        return None

    for child in root.children:
        if not isinstance(child, BxmlTag) or child.name != "System":
            continue
        for node in child.children:
            if not isinstance(node, BxmlTag) or node.name != "Provider":
                continue
            value = node.attributes.get("Name")
            if isinstance(value, BxmlSub):
                value = value.get()
            return value if isinstance(value, str) else None
    return None


def _walk_template(
    template: Template, path: str, prefix: tuple[int, ...], bxml: ExcerptBxml, fields: list[ExpandedField]
) -> None:
    _walk_tag(template.element, f"{path}/{template.element.name}", prefix, template, bxml, fields)


def _walk_tag(
    tag: BxmlTag,
    path: str,
    prefix: tuple[int, ...],
    template: Template,
    bxml: ExcerptBxml,
    fields: list[ExpandedField],
) -> None:
    for attribute_name, attribute_value in tag.attributes.items():
        attribute_path = f"{path}/@{attribute_name}"
        if isinstance(attribute_value, BxmlSub):
            fields.append(_sub_field(attribute_path, attribute_name, prefix, template, attribute_value, bxml))
        else:
            fields.append(ExpandedField(None, attribute_name, attribute_path, None, attribute_value, None, None))

    for child in tag.children:
        if isinstance(child, BxmlTag):
            _walk_tag(child, f"{path}/{_segment(child, tag.children)}", prefix, template, bxml, fields)
        elif isinstance(child, BxmlSub):
            value = child.get()
            if isinstance(value, Template):
                _walk_template(value, path, (*prefix, child.sub_id), bxml, fields)
            else:
                name = tag.attributes.get("Name")
                fields.append(
                    _sub_field(path, name if isinstance(name, str) else tag.name, prefix, template, child, bxml)
                )


def _sub_field(
    path: str,
    name: str | None,
    prefix: tuple[int, ...],
    template: Template,
    sub: BxmlSub,
    bxml: ExcerptBxml,
) -> ExpandedField:
    offset, size = bxml.value_offsets.get((id(template), sub.sub_id), (None, None))
    return ExpandedField(None, name, path, (*prefix, sub.sub_id), sub.get(), offset, size)


def _segment(tag: BxmlTag, siblings: list) -> str:
    name_attribute = tag.attributes.get("Name")
    if isinstance(name_attribute, str):
        return f"{tag.name}[@Name='{name_attribute}']"

    same = [
        sibling
        for sibling in siblings
        if isinstance(sibling, BxmlTag) and sibling.name == tag.name and "Name" not in sibling.attributes
    ]
    if len(same) > 1:
        return f"{tag.name}[{same.index(tag) + 1}]"
    return tag.name


def authorized_excerpt(envelopes: Iterable[RecordEnvelope], grants: Iterable[Grant]) -> ExcerptResult:
    """Excerpt granted field occurrences from records.

    A record only contributes to the public artifact when its event source is
    covered by a grant, and only the field identified by the grant's structural
    path and template position is copied. Same-named fields at other locations
    are never included, and public error entries are static messages.
    """
    grants_by_source: dict[str, list[Grant]] = {}
    for grant in grants:
        grants_by_source.setdefault(grant.source, []).append(grant)

    items: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    index: list[dict[str, Any]] = []

    for record_index, envelope in enumerate(envelopes):
        fields = expand_envelope(envelope)

        source = fields[0].source if fields else None
        if not isinstance(source, str) or source not in grants_by_source:
            continue

        for grant in grants_by_source[source]:
            match = next(
                (field for field in fields if field.path == grant.path and field.position == grant.position),
                None,
            )
            if match is None:
                errors.append(
                    {
                        "record": record_index,
                        "source": source,
                        "path": grant.path,
                        "position": _format_position(grant.position),
                        "error": "authorized field not present in record",
                    }
                )
                continue

            items.append(
                {
                    "record": record_index,
                    "source": source,
                    "name": match.name,
                    "path": match.path,
                    "position": _format_position(match.position),
                    "value": _render_value(match.value),
                }
            )
            index.append(
                {
                    "item": len(items) - 1,
                    "record_index": record_index,
                    "record_offset": envelope.record_offset,
                    "value_offset": _file_offset(envelope, match.value_offset),
                    "value_size": match.value_size,
                }
            )

    return ExcerptResult(public={"items": items, "errors": errors}, index=index)


def _file_offset(envelope: RecordEnvelope, value_offset: int | None) -> int | None:
    """Translate a parser-frame offset to an absolute offset in the source file."""
    if value_offset is None:
        return None
    return value_offset - envelope.parse_offset + envelope.record_offset


def _format_position(position: tuple[int, ...] | None) -> str | None:
    if position is None:
        return None
    return ".".join(str(part) for part in position)


def _render_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, BxmlSub):
        return _render_value(value.get())
    if isinstance(value, list):
        return [_render_value(item) for item in value]
    return str(value)
