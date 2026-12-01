# ruff: noqa: SLF001
"""Offline field provenance for parsed LNK files.

The normal parser exposes decoded strings.  For evidence hand-over it is often
necessary to know more than the text: which bytes produced it, where those
bytes live in the original file, and why a particular encoding was chosen.

This module builds :class:`FieldSource` records that answer those questions.
Field identity is a stable *path* (for example
``link_info.local_base_path_unicode``), not just the decoded text.  Therefore
two fields that happen to contain the same name keep their own role and their
own byte range.
"""

import contextlib
from dataclasses import dataclass
from struct import unpack

from LnkParse3.text_processor import TextProcessor
from LnkParse3.utils import parse_uuid


class AmbiguousFieldError(LookupError):
    """Raised when a bare field role matches more than one source field."""

    def __init__(self, selector, candidates):
        self.selector = selector
        self.candidates = list(candidates)
        joined = ", ".join(self.candidates)
        super().__init__(f"Field {selector!r} is ambiguous; use one of: {joined}")


@dataclass(frozen=True)
class FieldSource:
    """One string field, its exact bytes, and the rationale for its encoding."""

    path: str
    role: str
    structure: str
    text: str | None
    offset: int
    length: int
    raw: bytes
    encoding: str | None
    reason: str | None
    evidence: str | None
    terminated: bool = True
    spec_name: str | None = None

    @property
    def source_bytes(self):
        return self.raw

    @property
    def byte_offset(self):
        return self.offset

    @property
    def byte_length(self):
        return self.length

    @property
    def source_offset(self):
        return self.offset

    @property
    def source_length(self):
        return self.length

    @property
    def encoding_reason(self):
        return self.reason

    def as_dict(self, include_raw=False):
        """Return a JSON-friendly representation of this source record."""
        result = {
            "path": self.path,
            "role": self.role,
            "structure": self.structure,
            "spec_name": self.spec_name,
            "text": self.text,
            "offset": self.offset,
            "length": self.length,
            "source_offset": self.offset,
            "source_length": self.length,
            "encoding": self.encoding,
            "reason": self.reason,
            "encoding_reason": self.reason,
            "evidence": self.evidence,
            "terminated": self.terminated,
            "raw_hex": self.raw.hex(),
        }
        if include_raw:
            result["raw"] = self.raw
        return result


def _slice_raw(source, start, end, unicode):
    """Return value bytes up to and including the terminator, if present."""
    start = max(0, min(start, len(source)))
    end = max(start, min(end, len(source)))

    if unicode:
        index = start
        while index + 1 < end:
            if source[index] == 0x00 and source[index + 1] == 0x00:
                return source[start : index + 2], True
            index += 2
        return source[start:end], False

    index = source.find(b"\x00", start, end)
    if index >= 0:
        return source[start : index + 1], True
    return source[start:end], False


def _make_source(
    processor,
    source,
    path,
    role,
    structure,
    start,
    end,
    unicode=False,
    spec_name=None,
):
    raw, terminated = _slice_raw(source, start, end, unicode)
    width = 2 if unicode else 1
    payload = raw[:-width] if terminated else raw
    if unicode:
        decoded = processor.decode_unicode(payload, field_path=path)
    else:
        decoded = processor.decode_ansi(payload, field_path=path)

    return FieldSource(
        path=path,
        role=role,
        structure=structure,
        text=decoded.text,
        offset=max(0, min(start, len(source))),
        length=len(raw),
        raw=raw,
        encoding=decoded.encoding,
        reason=decoded.reason,
        evidence=decoded.evidence,
        terminated=terminated,
        spec_name=spec_name,
    )


def _component_bases(lnk):
    targets_base = lnk.header.size()
    targets_size = lnk.targets.size() if lnk.targets else 0
    info_base = targets_base + targets_size
    info_size = lnk.info.size() if lnk.info else 0
    string_data_base = info_base + info_size
    extra_base = string_data_base + lnk.string_data.size()
    return targets_base, info_base, string_data_base, extra_base


_STRING_DATA_FIELDS = (
    ("description", "has_name", True, "NAME_STRING"),
    ("relative_path", "has_relative_path", True, "RELATIVE_PATH"),
    ("working_directory", "has_working_dir", True, "WORKING_DIR"),
    ("command_line_arguments", "has_arguments", False, "COMMAND_LINE_ARGUMENTS"),
    ("icon_location", "has_icon_location", False, "ICON_LOCATION"),
)


def _string_data_sources(lnk, source, processor, base):
    string_data = lnk.string_data
    raw = string_data._raw or b""
    unicode = lnk.is_unicode()
    cursor = 0
    result = []

    for role, predicate, limit_length, spec_name in _STRING_DATA_FIELDS:
        if not getattr(lnk, predicate)():
            continue
        if cursor + 2 > len(raw):
            break

        char_count = unpack("<H", raw[cursor : cursor + 2])[0]
        length = 260 if limit_length and char_count > 260 else char_count
        width = 2 if unicode else 1
        payload_length = length * width

        start = base + cursor + 2
        result.append(
            _make_source(
                processor,
                source,
                path=f"data.{role}",
                role=role,
                structure="data",
                start=start,
                end=start + payload_length,
                unicode=unicode,
                spec_name=spec_name,
            )
        )
        cursor += 2 + payload_length

    return result


def _info_sources(lnk, source, processor, base):
    info = lnk.info
    if not info:
        return []

    limit = base + info.size()
    result = []

    def add(role, start, end, unicode=False, spec_name=None):
        result.append(
            _make_source(
                processor,
                source,
                path=f"link_info.{role}",
                role=role,
                structure="link_info",
                start=start,
                end=end,
                unicode=unicode,
                spec_name=spec_name,
            )
        )

    if info.local_base_path_offset():
        start = base + info.local_base_path_offset()
        add("local_base_path", start, limit, spec_name="LocalBasePath")

    if info.common_path_suffix_offset():
        start = base + info.common_path_suffix_offset()
        add("common_path_suffix", start, limit, spec_name="CommonPathSuffix")

    offset = info.local_base_path_offset_unicode()
    if offset:
        start = base + offset
        add("local_base_path_unicode", start, limit, True, "LocalBasePathUnicode")

    offset = info.common_path_suffix_offset_unicode()
    if offset:
        # The parser treats CommonPathSuffixUnicode as starting four bytes
        # after the recorded offset; mirror that so text and bytes agree.
        start = base + offset + 4
        add("common_path_suffix_unicode", start, limit, True, "CommonPathSuffixUnicode")

    class_name = type(info).__name__
    if class_name == "Local":
        volume_start = base + info.volume_id_offset()
        volume_end = volume_start + info.volume_id_size()
        volume_end = min(volume_end, limit)

        if not info._has_volume_label_offset_unicode():
            start = volume_start + info.volume_label_offset()
            add("volume_label", start, volume_end, spec_name="VolumeLabel")
        else:
            offset = info.volume_label_unicode_offset()
            if offset:
                start = volume_start + offset
                add(
                    "volume_label_unicode",
                    start,
                    volume_end,
                    True,
                    "VolumeLabelUnicode",
                )

    elif class_name == "Network":
        link_start = base + info.common_network_relative_link_offset()
        link_end = min(link_start + info.common_network_relative_link_size(), limit)

        if info.net_name_offset() <= 20:
            start = link_start + info.net_name_offset()
            add("net_name", start, link_end, spec_name="NetName")
            start = link_start + info.device_name_offset()
            add("device_name", start, link_end, spec_name="DeviceName")
        else:
            offset = info.net_name_offset_unicode()
            if offset:
                add(
                    "net_name_unicode",
                    link_start + offset,
                    link_end,
                    True,
                    "NetNameUnicode",
                )
            offset = info.device_name_offset_unicode()
            if offset:
                add(
                    "device_name_unicode",
                    link_start + offset,
                    link_end,
                    True,
                    "DeviceNameUnicode",
                )

    return result


def _ansi_end(source, start, limit):
    index = source.find(b"\x00", max(0, start), max(0, limit))
    if index < 0:
        return limit
    return index + 1


def _target_sources(lnk, source, processor, base):
    targets = lnk.targets
    if not targets:
        return []

    result = []
    cursor = base + 2

    for index, target in enumerate(targets):
        size = target.size()
        target_start = cursor
        target_end = target_start + size
        cursor += size
        prefix = f"target[{index}]"
        class_name = type(target).__name__
        data_start = target_start + 2

        if class_name == "NetworkLocation":
            position = data_start + 3
            for role, present in (
                ("location", True),
                ("description", target._has_description()),
                ("comments", target._has_comments()),
            ):
                if not present:
                    continue
                end = _ansi_end(source, position, target_end)
                result.append(
                    _make_source(
                        processor,
                        source,
                        path=f"{prefix}.{role}",
                        role=role,
                        structure="target",
                        start=position,
                        end=end,
                        spec_name=role.upper(),
                    )
                )
                position = end

        elif class_name == "ShellFSFolder":
            start = data_start + 12
            result.append(
                _make_source(
                    processor,
                    source,
                    path=f"{prefix}.primary_name",
                    role="primary_name",
                    structure="target",
                    start=start,
                    end=target_end,
                    unicode=target.has_unicode_strings(),
                    spec_name="PrimaryName",
                )
            )

        elif class_name == "MyComputer" and target._has_name():
            start = data_start + 1
            result.append(
                _make_source(
                    processor,
                    source,
                    path=f"{prefix}.volume_name",
                    role="volume_name",
                    structure="target",
                    start=start,
                    end=start + 20,
                    spec_name="VolumeName",
                )
            )

        elif class_name == "ControlPanelCPL":
            unicode = target._is_unicode()
            strings_start = data_start + (22 if unicode else 10)
            width = 2 if unicode else 1

            result.append(
                _make_source(
                    processor,
                    source,
                    path=f"{prefix}.cpl_file_path",
                    role="cpl_file_path",
                    structure="target",
                    start=strings_start,
                    end=target_end,
                    unicode=unicode,
                    spec_name="CplFilePath",
                )
            )

            name_start = strings_start + target._name_offset() * width
            result.append(
                _make_source(
                    processor,
                    source,
                    path=f"{prefix}.name",
                    role="name",
                    structure="target",
                    start=name_start,
                    end=target_end,
                    unicode=unicode,
                    spec_name="Name",
                )
            )

            comments_offset = target._comments_offset()
            if comments_offset:
                result.append(
                    _make_source(
                        processor,
                        source,
                        path=f"{prefix}.comments",
                        role="comments",
                        structure="target",
                        start=strings_start + comments_offset * width,
                        end=target_end,
                        unicode=unicode,
                        spec_name="Comments",
                    )
                )

    return result


def _fixed_source(
    processor, source, prefix, role, structure, base, relative, length, unicode, spec_name=None
):
    start = base + relative
    return _make_source(
        processor,
        source,
        path=f"{prefix}.{role}",
        role=role,
        structure=structure,
        start=start,
        end=start + length,
        unicode=unicode,
        spec_name=spec_name,
    )


def _metadata_sources(source, processor, base, prefix):
    """Best-effort provenance for typed property values inside metadata."""
    result = []
    store_relative = 8
    store_index = 0

    while True:
        store_start = base + store_relative
        if store_start + 4 > len(source):
            break
        store_size = unpack("<I", source[store_start : store_start + 4])[0]
        if store_size == 0:
            break

        try:
            format_id = parse_uuid(source[store_start + 8 : store_start + 24])
        except Exception:
            format_id = None
        string_names = format_id == "D5CDD505-2E9C-101B-9397-08002B2CF9AE"

        value_relative = 24
        value_index = 0
        while True:
            value_start = store_start + value_relative
            if value_start + 4 > len(source):
                break
            value_size = unpack("<I", source[value_start : value_start + 4])[0]
            if value_size == 0:
                break

            typed_start = value_start + 9
            if string_names and value_start + 9 <= len(source):
                name_size = unpack("<I", source[value_start + 4 : value_start + 8])[0]
                name_start = value_start + 9
                result.append(
                    _make_source(
                        processor,
                        source,
                        path=(
                            f"{prefix}.property_store[{store_index}]"
                            f".serialized_property_values[{value_index}].name"
                        ),
                        role="name",
                        structure="extra",
                        start=name_start,
                        end=name_start + int(name_size),
                        unicode=True,
                        spec_name="Name",
                    )
                )
                typed_start = name_start + int(name_size)

            if typed_start + 8 <= len(source):
                value_type = unpack("<H", source[typed_start : typed_start + 2])[0]
                if value_type == 0x001F:
                    char_count = unpack("<I", source[typed_start + 4 : typed_start + 8])[0]
                    text_start = typed_start + 8
                    result.append(
                        _make_source(
                            processor,
                            source,
                            path=(
                                f"{prefix}.property_store[{store_index}]"
                                f".serialized_property_values[{value_index}].value"
                            ),
                            role="value",
                            structure="extra",
                            start=text_start,
                            end=text_start + char_count * 2,
                            unicode=True,
                            spec_name="VT_LPWSTR",
                        )
                    )

            value_relative += value_size
            value_index += 1

        store_relative += store_size
        store_index += 1

    return result


def _extra_sources(lnk, source, processor, base):
    extras = list(lnk.extras)
    result = []
    cursor = base

    for extra in extras:
        size = extra.size()
        block_base = cursor
        cursor += size

        prefix = extra.field_prefix
        class_name = type(extra).__name__

        if class_name in ("Environment", "Icon"):
            result.append(
                _fixed_source(
                    processor,
                    source,
                    prefix,
                    "target_ansi",
                    "extra",
                    block_base,
                    8,
                    260,
                    False,
                    "TargetAnsi",
                )
            )
            result.append(
                _fixed_source(
                    processor,
                    source,
                    prefix,
                    "target_unicode",
                    "extra",
                    block_base,
                    268,
                    520,
                    True,
                    "TargetUnicode",
                )
            )

        elif class_name == "Darwin":
            result.append(
                _fixed_source(
                    processor,
                    source,
                    prefix,
                    "darwin_data_ansi",
                    "extra",
                    block_base,
                    8,
                    260,
                    False,
                    "DarwinDataAnsi",
                )
            )
            result.append(
                _fixed_source(
                    processor,
                    source,
                    prefix,
                    "darwin_data_unicode",
                    "extra",
                    block_base,
                    268,
                    520,
                    True,
                    "DarwinDataUnicode",
                )
            )

        elif class_name == "ShimLayer":
            start = block_base + 8
            result.append(
                _make_source(
                    processor,
                    source,
                    path=f"{prefix}.layer_name",
                    role="layer_name",
                    structure="extra",
                    start=start,
                    end=block_base + size,
                    spec_name="LayerName",
                )
            )

        elif class_name == "DistributedTracker":
            result.append(
                _fixed_source(
                    processor,
                    source,
                    prefix,
                    "machine_identifier",
                    "extra",
                    block_base,
                    16,
                    16,
                    False,
                    "MachineID",
                )
            )

        elif class_name == "Console":
            result.append(
                _fixed_source(
                    processor,
                    source,
                    prefix,
                    "face_name",
                    "extra",
                    block_base,
                    44,
                    64,
                    True,
                    "FaceName",
                )
            )

        elif class_name == "Metadata":
            with contextlib.suppress(Exception):
                result.extend(_metadata_sources(source, processor, block_base, prefix))

    return result


def collect_field_sources(lnk):
    """Collect provenance for every string field of a parsed :class:`LnkFile`."""
    source = lnk.indata
    processor = TextProcessor(cp=lnk.cp, encoding_evidence=lnk.encoding_evidence)
    targets_base, info_base, string_data_base, extra_base = _component_bases(lnk)

    result = []
    result.extend(_string_data_sources(lnk, source, processor, string_data_base))
    result.extend(_info_sources(lnk, source, processor, info_base))
    result.extend(_target_sources(lnk, source, processor, targets_base))
    result.extend(_extra_sources(lnk, source, processor, extra_base))
    return result
