import struct

from pcapng.constants.attribution import (
    ATTRIBUTION_VERSION,
    INTERFACE_ATTRIBUTION_OPTION,
    INTERFACE_HANDOFF_OPTION,
    SECTION_ATTRIBUTION_OPTION,
)
from pcapng.blocks import (
    BlockWithInterfaceMixin,
    InterfaceDescription,
    SectionHeader,
)


UNKNOWN_SENSOR = None


def _u32(value):
    if not isinstance(value, int) or value < 0 or value > 0xFFFFFFFF:
        raise ValueError("expected an unsigned 32-bit integer")
    return value


def _text(value):
    if value is None:
        return b""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return str(value).encode("utf-8")


def _decode_text(value):
    if not value:
        return None
    return value.decode("utf-8")


def _check_version(payload):
    if len(payload) < 1 or payload[0] != ATTRIBUTION_VERSION:
        raise ValueError("unsupported attribution record version")


def pack_section_attribution(section_id, sensor_id=None, proven=False):
    section_id = _u32(section_id)
    sensor = _text(sensor_id)
    if len(sensor) > 0xFFFF:
        raise ValueError("sensor identity is too large")
    return struct.pack(
        ">BIB?", ATTRIBUTION_VERSION, section_id, len(sensor), bool(proven)
    ) + sensor


def unpack_section_attribution(payload):
    _check_version(payload)
    header_size = 7
    if len(payload) < header_size:
        raise ValueError("truncated section attribution record")
    version, section_id, sensor_length, proven_byte = struct.unpack(
        ">BIB?", payload[:header_size]
    )
    if proven_byte not in (0, 1):
        raise ValueError("invalid provenance flag")
    if len(payload) != header_size + sensor_length:
        raise ValueError("section attribution record length mismatch")
    sensor = _decode_text(payload[header_size:])
    return {
        "version": version,
        "section_id": section_id,
        "sensor_id": sensor,
        "proven": bool(proven_byte),
    }


def pack_interface_attribution(
    section_id,
    interface_id,
    sensor_id=None,
    proven=False,
    timestamp_resolution=b"\x06",
):
    section_id = _u32(section_id)
    interface_id = _u32(interface_id)
    sensor = _text(sensor_id)
    if not isinstance(timestamp_resolution, (bytes, bytearray)):
        raise TypeError("timestamp_resolution must be the raw if_tsresol byte")
    if len(timestamp_resolution) != 1:
        raise ValueError("timestamp_resolution must contain exactly one byte")
    if len(sensor) > 0xFFFF:
        raise ValueError("sensor identity is too large")
    return (
        struct.pack(
            ">BIIB?B",
            ATTRIBUTION_VERSION,
            section_id,
            interface_id,
            len(sensor),
            bool(proven),
            timestamp_resolution[0],
        )
        + sensor
    )


def unpack_interface_attribution(payload):
    _check_version(payload)
    header_size = 12
    if len(payload) < header_size:
        raise ValueError("truncated interface attribution record")
    (
        version,
        section_id,
        interface_id,
        sensor_length,
        proven_byte,
        tsresol,
    ) = struct.unpack(">BIIB?B", payload[:header_size])
    if proven_byte not in (0, 1):
        raise ValueError("invalid provenance flag")
    if len(payload) != header_size + sensor_length:
        raise ValueError("interface attribution record length mismatch")
    return {
        "version": version,
        "section_id": section_id,
        "interface_id": interface_id,
        "sensor_id": _decode_text(payload[header_size:]),
        "proven": bool(proven_byte),
        "timestamp_resolution": bytes((tsresol,)),
    }


def pack_interface_handoff(
    from_section_id,
    from_interface_id,
    to_section_id,
    to_interface_id,
    from_timestamp_resolution,
    to_timestamp_resolution,
):
    if len(from_timestamp_resolution) != 1 or len(to_timestamp_resolution) != 1:
        raise ValueError("timestamp resolutions must contain exactly one byte")
    return struct.pack(
        ">BIIIIBB",
        ATTRIBUTION_VERSION,
        _u32(from_section_id),
        _u32(from_interface_id),
        _u32(to_section_id),
        _u32(to_interface_id),
        from_timestamp_resolution[0],
        to_timestamp_resolution[0],
    )


def unpack_interface_handoff(payload):
    _check_version(payload)
    if len(payload) != 19:
        raise ValueError("interface handoff record length mismatch")
    (
        version,
        from_section_id,
        from_interface_id,
        to_section_id,
        to_interface_id,
        from_tsresol,
        to_tsresol,
    ) = struct.unpack(">BIIIIBB", payload)
    return {
        "version": version,
        "from_section_id": from_section_id,
        "from_interface_id": from_interface_id,
        "to_section_id": to_section_id,
        "to_interface_id": to_interface_id,
        "from_timestamp_resolution": bytes((from_tsresol,)),
        "to_timestamp_resolution": bytes((to_tsresol,)),
    }


class AttributionIndex(object):
    __slots__ = [
        "sections",
        "interfaces",
        "handoffs",
        "_section_ordinal",
        "_section_objects",
    ]

    def __init__(self):
        self.sections = {}
        self.interfaces = {}
        self.handoffs = []
        self._section_ordinal = 0
        self._section_objects = {}

    def begin_section(self, section):
        if not isinstance(section, SectionHeader):
            raise TypeError("expected a SectionHeader")
        ordinal = self._section_ordinal
        self._section_ordinal += 1
        payload = (
            section.options.get_raw(SECTION_ATTRIBUTION_OPTION)
            if SECTION_ATTRIBUTION_OPTION in section.options
            else None
        )
        record = unpack_section_attribution(payload) if payload else {
            "version": ATTRIBUTION_VERSION,
            "section_id": ordinal,
            "sensor_id": UNKNOWN_SENSOR,
            "proven": False,
        }
        section_id = record["section_id"]
        if section_id in self.sections:
            raise ValueError("duplicate section_id {}".format(section_id))
        self.sections[section_id] = record
        self._section_objects[id(section)] = record
        return record

    def register_interface(self, interface):
        if not isinstance(interface, InterfaceDescription):
            raise TypeError("expected an InterfaceDescription")
        section_record = self._section_objects[id(interface.section)]
        ordinal = section_record["section_id"]
        local_id = interface.interface_id
        payload = (
            interface.options.get_raw(INTERFACE_ATTRIBUTION_OPTION)
            if INTERFACE_ATTRIBUTION_OPTION in interface.options
            else None
        )
        if payload:
            record = unpack_interface_attribution(payload)
        else:
            record = {
                "version": ATTRIBUTION_VERSION,
                "section_id": ordinal,
                "interface_id": local_id,
                "sensor_id": UNKNOWN_SENSOR,
                "proven": False,
                "timestamp_resolution": interface.options.get_raw("if_tsresol")
                if "if_tsresol" in interface.options
                else b"\x06",
            }
        interface_key = (record["section_id"], record["interface_id"])
        if interface_key in self.interfaces:
            raise ValueError(
                "duplicate interface attribution {}".format(interface_key)
            )
        self.interfaces[interface_key] = record
        return record

    def add_handoff(self, payload):
        record = unpack_interface_handoff(payload)
        self.handoffs.append(record)
        return record

    def register_block_interface(self, block):
        if not isinstance(block, BlockWithInterfaceMixin):
            raise TypeError("block has no interface attribution")
        section_record = self._section_objects[id(block.section)]
        section_id = section_record["section_id"]
        interface_id = block.interface_id
        key = (section_id, interface_id)
        if key in self.interfaces:
            return self.interfaces[key]
        record = {
            "version": ATTRIBUTION_VERSION,
            "section_id": section_id,
            "interface_id": interface_id,
            "sensor_id": UNKNOWN_SENSOR,
            "proven": False,
            "timestamp_resolution": None,
        }
        self.interfaces[key] = record
        return record

    def section_identity(self, section_id):
        return self.sections[section_id]

    def interface_identity(self, section_id, interface_id):
        return self.interfaces[(section_id, interface_id)]

    def block_identity(self, block):
        if isinstance(block, SectionHeader):
            record = self._section_objects[id(block)]
            return {
                "section_id": record["section_id"],
                "sensor_id": record["sensor_id"],
                "proven": record["proven"],
            }
        if not isinstance(block, BlockWithInterfaceMixin):
            raise TypeError("block has no interface attribution")
        section_record = self._section_objects[id(block.section)]
        interface_record = self.interfaces[
            (section_record["section_id"], block.interface_id)
        ]
        return {
            "section_id": section_record["section_id"],
            "interface_id": interface_record["interface_id"],
            "sensor_id": interface_record["sensor_id"],
            "proven": interface_record["proven"],
            "timestamp_resolution": interface_record["timestamp_resolution"],
        }


def set_section_attribution(section, section_id, sensor_id=None, proven=False):
    section.options[SECTION_ATTRIBUTION_OPTION] = pack_section_attribution(
        section_id, sensor_id, proven
    )


def set_interface_attribution(
    interface, section_id, interface_id, sensor_id=None, proven=False
):
    interface.options[INTERFACE_ATTRIBUTION_OPTION] = pack_interface_attribution(
        section_id,
        interface_id,
        sensor_id,
        proven,
        interface.options.get_raw("if_tsresol")
        if "if_tsresol" in interface.options
        else b"\x06",
    )


def build_handoff_map(index, mappings):
    handoffs = []
    for mapping in mappings:
        source = index.interface_identity(
            mapping["from_section_id"], mapping["from_interface_id"]
        )
        destination = index.interface_identity(
            mapping["to_section_id"], mapping["to_interface_id"]
        )
        handoffs.append(
            pack_interface_handoff(
                mapping["from_section_id"],
                mapping["from_interface_id"],
                mapping["to_section_id"],
                mapping["to_interface_id"],
                source["timestamp_resolution"],
                destination["timestamp_resolution"],
            )
        )
    return handoffs
