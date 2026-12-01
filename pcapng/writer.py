from pcapng.attribution import (
    build_handoff_map,
    INTERFACE_ATTRIBUTION_OPTION,
    INTERFACE_HANDOFF_OPTION,
    SECTION_ATTRIBUTION_OPTION,
    set_interface_attribution,
    set_section_attribution,
    unpack_interface_handoff,
    unpack_section_attribution,
)
import pcapng.blocks as blocks
from pcapng.exceptions import PcapngDumpError


class FileWriter(object):
    """
    pcap-ng file writer.
    """

    __slots__ = [
        "stream",
        "interfaces",
        "current_section",
    ]

    def __init__(self, stream, shb):
        """
        Start writing a new pcap-ng section to the given stream. Writes the
        :py:class:`SectionHeader` immediately. Also writes any
        :py:class:`InterfaceDescription` blocks that have been created for
        the section.

        :param stream:
            a file-like object to which to write the data.

        :param shb:
            a :py:class:`pcapng.blocks.SectionHeader` to start the section.
        """
        self.stream = stream
        self.interfaces = set()
        if not isinstance(shb, blocks.SectionHeader):
            raise TypeError("not a SectionHeader")
        self.current_section = shb
        shb._write(self.stream)
        for iface in sorted(shb.interfaces.keys()):
            self.interfaces.add(iface)
            shb.interfaces[iface]._write(stream)

    def write_block(self, blk):
        """
        Write the given block to this stream.

        If the block is a :py:class:`pcapng.blocks.SectionHeader`, then a new
        section will be started in the same output stream, along with any
        :py:class:`InterfaceDescription` blocks that have been created for the section.

        :param blk:
            a :py:class:`pcapng.blocks.Block` to write.
        """
        if not isinstance(blk, blocks.Block):
            raise TypeError("not a pcapng block")

        if type(blk) is blocks.SectionHeader:
            # Starting a new section, so re-initialize
            self.__init__(self.stream, blk)
            return

        if blk.section is not self.current_section:
            raise PcapngDumpError("block not from current section")

        if type(blk) is blocks.InterfaceDescription:
            # Have we already written this interface?
            if blk.interface_id in self.interfaces:
                # We have. Should this be an error?
                raise PcapngDumpError(
                    "duplicate interface_id {}".format(blk.interface_id)
                )
            # No, so add it
            self.interfaces.add(blk.interface_id)
        elif isinstance(blk, blocks.BlockWithInterfaceMixin):
            # Check that we've written the interface for this block
            if blk.interface.interface_id not in self.interfaces:
                raise PcapngDumpError("no matching interface written for block")

        blk._write(self.stream)


def write_pcapng(stream, sections, section_order=None, handoff_mappings=None):
    sections = list(sections)
    if not sections:
        raise PcapngDumpError("at least one section is required")
    for section in sections:
        if not isinstance(section, blocks.SectionHeader):
            raise TypeError("not a SectionHeader")

    section_ids = {}
    for ordinal, section in enumerate(sections):
        if section.options and SECTION_ATTRIBUTION_OPTION in section.options:
            try:
                record = unpack_section_attribution(
                    section.options.get_raw(SECTION_ATTRIBUTION_OPTION)
                )
            except ValueError as exc:
                raise PcapngDumpError(str(exc)) from exc
            section_id = record["section_id"]
            if section_id in section_ids:
                raise PcapngDumpError(
                    "duplicate section_id {}".format(section_id)
                )
        else:
            record = {
                "section_id": ordinal,
                "sensor_id": None,
                "proven": False,
            }
            set_section_attribution(
                section,
                record["section_id"],
                record["sensor_id"],
                record["proven"],
            )
        section_ids[record["section_id"]] = section

        for interface_id, interface in section.interfaces.items():
            if (
                interface.options
                and INTERFACE_ATTRIBUTION_OPTION not in interface.options
            ):
                set_interface_attribution(
                    interface,
                    record["section_id"],
                    interface_id,
                    sensor_id=record["sensor_id"],
                    proven=record["proven"],
                )

    if section_order is None:
        ordered_sections = sections
    else:
        ordered_sections = []
        for section_id in section_order:
            if section_id not in section_ids:
                raise PcapngDumpError(
                    "unknown section_id {}".format(section_id)
                )
            ordered_sections.append(section_ids[section_id])
        if (
            len(ordered_sections) != len(sections)
            or len(set(section_order)) != len(section_order)
        ):
            raise PcapngDumpError("section_order must contain every section once")

    handoff_mappings = handoff_mappings or []
    handoffs_by_target = {}
    if handoff_mappings:
        try:
            index = _build_attribution_index(sections)
            payloads = build_handoff_map(index, handoff_mappings)
        except (KeyError, ValueError) as exc:
            raise PcapngDumpError(str(exc)) from exc
        for payload in payloads:
            record = _unpack_handoff_header(payload)
            handoffs_by_target.setdefault(
                record["to_section_id"], []
            ).append(payload)

    writer = None
    for section in ordered_sections:
        section_record = unpack_section_attribution(
            section.options.get_raw(SECTION_ATTRIBUTION_OPTION)
        )
        for payload in handoffs_by_target.get(section_record["section_id"], ()):
            existing = section.options.get_all_raw(INTERFACE_HANDOFF_OPTION)
            if payload not in existing:
                section.options.add(INTERFACE_HANDOFF_OPTION, payload)
        writer = FileWriter(stream, section)
        for block in _section_member_blocks(section):
            writer.write_block(block)
    return writer


def _build_attribution_index(sections):
    from pcapng.attribution import AttributionIndex

    index = AttributionIndex()
    for section in sections:
        index.begin_section(section)
        for interface in section.interfaces.values():
            index.register_interface(interface)
    return index


def _unpack_handoff_header(payload):
    return unpack_interface_handoff(payload)


def _section_member_blocks(section):
    return [
        block
        for block in getattr(section, "member_blocks", [])
        if type(block) is not blocks.InterfaceDescription
    ]
