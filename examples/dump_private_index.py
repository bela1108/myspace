#!/usr/bin/env python
"""
Read-only demonstration of the organization private-block registry and
source index (``pcapng.private``).

With no arguments it builds a small two-organization, two-section capture
in memory and prints the provenance index.  With a pcapng path it indexes
that file instead::

    python examples/dump_private_index.py capture.pcapng --authorize 1001,2002
    python examples/dump_private_index.py capture.pcapng --json

The analysis never modifies the input stream; unknown private blocks are
reported as preserved raw blocks.
"""

from __future__ import print_function

import io
import json
import struct
import sys

from pcapng.private import (
    build_record_block,
    build_spec_block,
    frame_private_block,
    index_file,
    index_stream,
)


PEN_ALPHA = 1001
PEN_BETA = 2002
CODE_SHARED = 0x2001


def section_header(endianness="<"):
    body = (
        struct.pack(endianness + "I", 0x1A2B3C4D)
        + struct.pack(endianness + "HH", 1, 0)
        + struct.pack(endianness + "q", -1)
        + struct.pack(endianness + "HH", 0, 0)
    )
    return frame_private_block(0x0A0D0D0A, body, endianness)


def build_demo_capture():
    """Two authorized orgs share a code; a third org and a new section."""
    return b"".join([
        section_header(),
        build_spec_block(
            PEN_ALPHA, CODE_SHARED,
            description="Alpha 机构：0x2001 是温度遥测记录",
            name="alpha-temperature",
        ),
        build_spec_block(
            PEN_BETA, CODE_SHARED,
            description="Beta 机构：同一代码 0x2001 表示链路质量",
            name="beta-link-quality",
        ),
        build_record_block(PEN_ALPHA, CODE_SHARED, b"ALPHA-RECORD"),
        build_record_block(PEN_BETA, CODE_SHARED, b"BETA-RECORD"),
        build_record_block(4004, CODE_SHARED, b"UNREGISTERED-ORG"),
        section_header(),
        build_spec_block(
            PEN_ALPHA, CODE_SHARED,
            description="Alpha 在新 section 重新登记的说明",
        ),
        build_record_block(PEN_ALPHA, CODE_SHARED, b"ALPHA-SECTION-2"),
    ])


def parse_args(argv):
    path = None
    authorize = [PEN_ALPHA, PEN_BETA]
    as_json = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--json":
            as_json = True
        elif arg == "--authorize":
            i += 1
            authorize = [int(part) for part in argv[i].split(",") if part]
        elif not arg.startswith("--") and path is None:
            path = arg
        i += 1
    return path, authorize, as_json


def print_report(result):
    print("sections={0} sources={1} annotations={2} preserved={3}".format(
        len(result.sections),
        len(result.source_index),
        len(result.annotations),
        len(result.preserved),
    ))
    print("\n[source index]")
    for ref in result.source_index:
        print(
            "  {sid} section={section} block=#{idx} type={bt} "
            "offset={offset} org={org} code=0x{code:04X}".format(
                sid=ref.source_id,
                section=ref.section,
                idx=ref.stream_index,
                bt="0x{0:08X}".format(ref.block_type or 0),
                offset=ref.offset,
                org=ref.org_label,
                code=ref.code or 0,
            )
        )
    print("\n[annotations]")
    for ann in result.annotations:
        print(
            "  org={org} code=0x{code:04X} record_section={rsec} "
            "record_block=#{ridx} <- source={sid}\n    {desc}".format(
                org=ann.organization.label,
                code=ann.code,
                rsec=ann.record.section if ann.record else None,
                ridx=ann.record.stream_index if ann.record else None,
                sid=ann.source.source_id if ann.source else None,
                desc=ann.description,
            )
        )
    print("\n[preserved unknown / unauthorized blocks]")
    for item in result.preserved:
        print(
            "  type={bt} reason={reason} org={org} bytes={n}".format(
                bt="0x{0:08X}".format(item.block_type or 0),
                reason=item.reason,
                org=item.organization.label if item.organization else None,
                n=len(item.data),
            )
        )


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    path, authorize, as_json = parse_args(argv)
    if path:
        result = index_file(path, authorized_orgs=authorize)
    else:
        result = index_stream(
            io.BytesIO(build_demo_capture()), authorized_orgs=authorize
        )
    if as_json:
        json.dump(result.to_dict(), sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        print_report(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
