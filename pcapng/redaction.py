import hashlib
import json

from pcapng import blocks
from pcapng.scanner import FileScanner
from pcapng.structs import Options
from pcapng.writer import FileWriter


SENSITIVE_OPTION_CODES = frozenset((1, 2988, 2989, 19372, 19373))
PACKET_HASH_OPTION_CODE = 3


def packet_digest(packet_data, algorithm="sha256"):
    """Return a stable digest used by the controlled index."""
    digest = hashlib.new(algorithm)
    digest.update(packet_data)
    return digest.hexdigest()


def sanitized_options(block):
    """Return block options without comments, custom data, or payload hashes."""
    if not any(name == "options" for name, field, default in block.schema):
        return None

    source = block.options
    safe_values = []
    for code, values in source.data.items():
        if code not in source.schema or code in SENSITIVE_OPTION_CODES:
            continue
        if isinstance(block, blocks.BasePacketBlock):
            if code == PACKET_HASH_OPTION_CODE:
                continue
        safe_values.extend((code, value) for value in values)

    result = Options(
        schema=list(source.schema.values()),
        data=[],
        endianness=source.endianness,
    )
    for code, value in safe_values:
        result.data[code].append(value)
    return result


def sensitive_options(block):
    """Return comments and custom options for the controlled index only."""
    if not any(name == "options" for name, field, default in block.schema):
        return {}

    result = {}
    for code, values in block.options.data.items():
        if code in SENSITIVE_OPTION_CODES:
            result[block.options._get_name_alias(code)] = list(values)
    return result


def sanitized_copy(block, section=None):
    """Create a non-packet block copy using sanitized options."""
    section = section or block.section
    values = {
        name: getattr(block, name)
        for name, field, default in block.schema
        if name != "options"
    }
    options = sanitized_options(block)
    if options is not None:
        values["options"] = options
    return section.new_member(type(block), **values)


def _json_safe(value):
    if isinstance(value, bytes):
        return {"encoding": "hex", "data": value.hex()}
    if isinstance(value, tuple):
        return {"encoding": "tuple", "items": [_json_safe(item) for item in value]}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    return value


def _from_json_safe(value):
    if isinstance(value, list):
        return [_from_json_safe(item) for item in value]
    if isinstance(value, dict):
        if value.get("encoding") == "tuple" and set(value) == {"encoding", "items"}:
            return tuple(_from_json_safe(item) for item in value["items"])
        if value.get("encoding") == "hex" and set(value) == {"encoding", "data"}:
            return bytes.fromhex(value["data"])
        result = {key: _from_json_safe(item) for key, item in value.items()}
        return result
    return value


class RedactionIndex(object):
    """JSON-serializable mapping from public packet numbers to originals."""
    __slots__ = ["algorithm", "entries"]

    def __init__(self, entries=None, algorithm="sha256"):
        self.algorithm = algorithm
        self.entries = list(entries or [])

    def add_packet(self, **entry):
        self.entries.append(entry)

    def by_digest(self, digest):
        return [entry for entry in self.entries if entry["digest"] == digest]

    def by_public_packet_number(self, number):
        for entry in self.entries:
            if entry["public_packet_number"] == number:
                return entry
        raise KeyError(number)

    def to_dict(self):
        return {
            "version": 1,
            "algorithm": self.algorithm,
            "entries": [_json_safe(entry) for entry in self.entries],
        }

    def dump(self, stream, **kwargs):
        json.dump(self.to_dict(), stream, **kwargs)

    def dumps(self, **kwargs):
        return json.dumps(self.to_dict(), **kwargs)

    @classmethod
    def load(cls, stream):
        return cls.from_dict(json.load(stream))

    @classmethod
    def loads(cls, text):
        return cls.from_dict(json.loads(text))

    @classmethod
    def from_dict(cls, data):
        return cls(
            entries=[_from_json_safe(entry) for entry in data["entries"]],
            algorithm=data["algorithm"],
        )

    def find_original_packet(self, source, public_packet_number):
        entry = self.by_public_packet_number(public_packet_number)
        return find_original_packet(source, entry)


def find_original_packet(source, entry):
    """Reopen a source capture and return the packet described by an entry."""
    section_number = 0
    packet_number = 0
    for block in FileScanner(source):
        if type(block) is blocks.SectionHeader:
            section_number += 1
            packet_number = 0
        elif isinstance(block, blocks.BasePacketBlock):
            packet_number += 1
            if (
                section_number == entry["section_number"]
                and packet_number == entry["original_packet_number"]
            ):
                return block
    raise KeyError(entry)


def redact_pcapng(source, target, index_stream=None, algorithm="sha256"):
    """Write a payload-free public preview and optionally a controlled index."""
    scanner = FileScanner(source)
    index = RedactionIndex(algorithm=algorithm)
    writer = None
    section_number = 0
    section_packet_numbers = {}
    public_packet_number = 0
    original_global_packet_number = 0

    for block in scanner:
        if type(block) is blocks.SectionHeader:
            section_number += 1
            section_packet_numbers[section_number] = 0
            public_section = blocks.SectionHeader(
                endianness=block.endianness,
                version_major=block.version_major,
                version_minor=block.version_minor,
                section_length=block.section_length,
                options=sanitized_options(block),
            )
            writer = FileWriter(target, public_section)
            continue

        if writer is None:
            raise ValueError("File not starting with a proper section header")

        if type(block) is blocks.InterfaceDescription:
            writer.write_block(sanitized_copy(block, writer.current_section))
            continue

        if isinstance(block, blocks.BasePacketBlock):
            section_packet_numbers[section_number] += 1
            public_packet_number += 1
            original_global_packet_number += 1
            original_packet_number = section_packet_numbers[section_number]
            digest = packet_digest(block.packet_data, algorithm)
            public_options = sanitized_options(block) or {}

            if type(block) is blocks.ObsoletePacket:
                public_options["epb_dropcount"] = block.drops_count

            public_block = writer.current_section.new_member(
                blocks.EnhancedPacket,
                interface_id=block.interface_id,
                timestamp_high=getattr(block, "timestamp_high", 0),
                timestamp_low=getattr(block, "timestamp_low", 0),
                packet_len=block.packet_len,
                packet_data=b"",
                options=public_options,
            )
            writer.write_block(public_block)

            index.add_packet(
                section_number=section_number,
                original_global_packet_number=original_global_packet_number,
                original_packet_number=original_packet_number,
                public_packet_number=public_packet_number,
                interface_id=block.interface_id,
                original_block_type=block.magic_number,
                packet_len=block.packet_len,
                captured_len=block.captured_len,
                digest=digest,
                annotations=sensitive_options(block),
            )
            continue

        if isinstance(block, blocks.UnknownBlock):
            continue

        writer.write_block(sanitized_copy(block, writer.current_section))

    if index_stream is not None:
        index.dump(index_stream, sort_keys=True)

    return index
