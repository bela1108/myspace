"""Deterministic builder for the trimming-review demonstration pair.

Small offline PE/CLI metadata writer (ECMA-335 tables plus minimal PE
headers). Emits three real managed DLLs parseable by dnfile without any
.NET toolchain:

* fixtures/refs/TrimAudit.Contracts.dll -- role contract: resolvable
  contract with IReportSink and generic Envelope<T>.
* fixtures/Publisher.Metrics.Before.dll -- role component_before: full.
* fixtures/Publisher.Metrics.After.dll -- role component_after: trimmed
  small assembly with reordered/compacted rows plus a real deletion.

The module also writes the caller trimming declaration (JSON) and an
ILLink-style root descriptor (XML). Row order is part of the fixture so
token renumbering is reproducible.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

ZERO = bytes([0])
ZERO_TWO = bytes([0, 0])
ZERO_THREE = bytes([0, 0, 0])

VOID = bytes([0x01])
BOOL = bytes([0x02])
I4 = bytes([0x08])
I8 = bytes([0x0A])
R8 = bytes([0x0D])
STRING = bytes([0x0E])
VAR0 = bytes([0x13, 0x00])
MVAR0 = bytes([0x1E, 0x00])

PUBLIC_CLASS = 0x00000001
PUBLIC_SEALED_CLASS = 0x00000101
INTERNAL_CLASS = 0x00000000
PUBLIC_INTERFACE = 0x000000A1

METHOD_PUBLIC_HIDEBYSIG = 0x0086
METHOD_PUBLIC_SPECIAL = 0x0886
METHOD_INTERFACE_ABSTRACT = 0x0DC6
METHOD_STATIC_PUBLIC = 0x0096
FIELD_PRIVATE = 0x0001

HAS_THIS = 0x20
CALLCONV_GENERIC = 0x10


def compress_uint(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    if value < 0x4000:
        return bytes([0x80 | (value >> 8), value & 0xFF])
    if value < 0x20000000:
        return bytes([0xC0 | (value >> 24), (value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF])
    raise ValueError("compressed integer too large")


def coded_typedeforref_typeref(type_ref_rid: int) -> int:
    return (type_ref_rid << 2) | 1


def coded_type_or_method_def(typedef_rid: int) -> int:
    return typedef_rid << 1


def coded_type_or_method_for_method(method_rid: int) -> int:
    return (method_rid << 1) | 1


def coded_memberref_parent_typeref(type_ref_rid: int) -> int:
    return (type_ref_rid << 3) | 1


def coded_resolution_scope_assemblyref(assembly_ref_rid: int) -> int:
    return (assembly_ref_rid << 2) | 2


def method_sig(return_type: bytes, param_types: Sequence[bytes] = (), instance: bool = True, generic: bool = False) -> bytes:
    callconv = (HAS_THIS if instance else 0) | (CALLCONV_GENERIC if generic else 0)
    return bytes([callconv]) + compress_uint(len(param_types)) + return_type + b"".join(param_types)


def field_sig(type_bytes: bytes) -> bytes:
    return bytes([0x06]) + type_bytes


def property_sig(type_bytes: bytes, param_types: Sequence[bytes] = ()) -> bytes:
    return bytes([0x28]) + compress_uint(len(param_types)) + type_bytes + b"".join(param_types)


def generic_inst_class(type_ref_coded: int, arg_types: Sequence[bytes]) -> bytes:
    return (
        bytes([0x15, 0x12])
        + compress_uint(type_ref_coded)
        + compress_uint(len(arg_types))
        + b"".join(arg_types)
    )


class HeapBuilder:
    def __init__(self, blob: bool = False) -> None:
        self.blob = blob
        self.data = bytearray(1)

    def add(self, value: str | bytes) -> int:
        if isinstance(value, str):
            raw = value.encode("utf-8") + ZERO
        elif self.blob:
            raw = compress_uint(len(value)) + value
        else:
            raw = value
        offset = len(self.data)
        self.data.extend(raw)
        return offset


ROW_FORMATS: Dict[int, str] = {
    0: "<HHHHH",
    1: "<HHH",
    2: "<IHHHHH",
    4: "<HHH",
    6: "<IHHHHH",
    9: "<HH",
    10: "<HHH",
    21: "<HH",
    23: "<HHH",
    24: "<HHH",
    25: "<HHH",
    32: "<IHHHHIHHH",
    35: "<HHHHIHHHH",
    42: "<HHHH",
}

VERSION_STRING = b"v4.0.30319" + ZERO_TWO


class MetadataBuilder:
    def __init__(self, assembly_name: str) -> None:
        self.assembly_name = assembly_name
        self.strings = HeapBuilder()
        self.blobs = HeapBuilder(blob=True)
        self.guids = bytearray(16)
        self.tables: Dict[int, List[tuple]] = {number: [] for number in ROW_FORMATS}
        self.il_entries: List[Tuple[int, bytes]] = []
        self._il_cursor = 0x1000

    def string_index(self, value: str) -> int:
        return 0 if not value else self.strings.add(value)

    def blob_index(self, value: bytes) -> int:
        return 0 if not value else self.blobs.add(value)

    def add_row(self, table: int, values: tuple) -> int:
        rows = self.tables[table]
        rows.append(values)
        return len(rows)

    def add_module(self, name: str) -> int:
        return self.add_row(0, (0, self.string_index(name), 0, 0, 0))

    def add_assembly(self, name: str, version: Tuple[int, int, int, int] = (1, 0, 0, 0)) -> int:
        major, minor, build, revision = version
        return self.add_row(32, (0x8004, major, minor, build, revision, 0, 0, self.string_index(name), 0))

    def add_assembly_ref(self, name: str, version: Tuple[int, int, int, int] = (4, 0, 0, 0)) -> int:
        major, minor, build, revision = version
        return self.add_row(35, (major, minor, build, revision, 0, 0, self.string_index(name), 0, 0))

    def add_type_ref(self, name: str, namespace: str, scope_coded: int) -> int:
        return self.add_row(1, (scope_coded, self.string_index(name), self.string_index(namespace)))

    def add_object_typeref(self, assembly_ref_rid: int = 1) -> int:
        return self.add_type_ref("Object", "System", coded_resolution_scope_assemblyref(assembly_ref_rid))

    def add_type(self, name: str, namespace: str, flags: int, extends_coded: int = 0) -> int:
        field_start = len(self.tables[4]) + 1
        method_start = len(self.tables[6]) + 1
        return self.add_row(2, (flags, self.string_index(name), self.string_index(namespace), extends_coded, field_start, method_start))

    def add_field(self, name: str, signature: bytes, flags: int = FIELD_PRIVATE) -> int:
        return self.add_row(4, (flags, self.string_index(name), self.blob_index(signature)))

    def add_method(self, name: str, signature: bytes, flags: int, il_code: bytes | None = None, impl_flags: int = 0) -> int:
        rva = 0
        if il_code is not None:
            body = bytes([(len(il_code) << 2) | 0x02]) + il_code
            offset = self._il_cursor
            self.il_entries.append((offset, body))
            self._il_cursor += max(8, (len(body) + 3) & ~3)
            rva = 0x2000 + offset
        return self.add_row(6, (rva, impl_flags, flags, self.string_index(name), self.blob_index(signature), 1))

    def add_generic_param(self, number: int, name: str, owner_coded: int, flags: int = 0) -> int:
        return self.add_row(42, (number, flags, owner_coded, self.string_index(name)))

    def add_member_ref(self, class_coded: int, name: str, signature: bytes) -> int:
        return self.add_row(10, (class_coded, self.string_index(name), self.blob_index(signature)))

    def add_property(self, name: str, signature: bytes, flags: int = 0) -> int:
        return self.add_row(23, (flags, self.string_index(name), self.blob_index(signature)))

    def add_property_map(self, parent_rid: int, first_property_rid: int) -> int:
        return self.add_row(21, (parent_rid, first_property_rid))

    def add_method_semantics(self, semantics: int, method_rid: int, property_rid: int) -> int:
        association = (property_rid << 1) | 1
        return self.add_row(24, (semantics, method_rid, association))

    def add_interface_impl(self, type_rid: int, interface_coded: int) -> int:
        return self.add_row(9, (type_rid, interface_coded))

    def metadata_bytes(self) -> bytes:
        table_stream = self._table_stream_bytes()
        streams: List[Tuple[str, bytes]] = [
            ("#~", table_stream),
            ("#Strings", bytes(self.strings.data)),
            ("#Blob", bytes(self.blobs.data)),
            ("#GUID", bytes(self.guids)),
        ]
        padded: List[Tuple[str, bytes]] = []
        for name, data in streams:
            if len(data) % 4:
                data = data + ZERO * (4 - len(data) % 4)
            padded.append((name, data))

        stream_headers = b""
        data_offset = 32
        header_positions: Dict[str, int] = {}
        for name, data in padded:
            name_bytes = name.encode("ascii") + ZERO
            name_bytes += ZERO * ((4 - len(name_bytes) % 4) % 4)
            header_positions[name] = len(stream_headers) + 32
            stream_headers += struct.pack("<II", 0, len(data)) + name_bytes
            data_offset += 8 + len(name_bytes)

        root = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(VERSION_STRING))
        root += VERSION_STRING
        root += struct.pack("<HH", 0, len(padded))

        result = bytearray(root + stream_headers)
        for name, data in padded:
            offset = data_offset
            pos = header_positions[name]
            struct.pack_into("<II", result, pos, offset, len(data))
            result.extend(data)
            data_offset += len(data)
        return bytes(result)

    def _table_stream_bytes(self) -> bytes:
        present = [number for number, rows in sorted(self.tables.items()) if rows]
        valid_mask = 0
        row_counts: List[bytes] = []
        row_data = b""
        for number in present:
            valid_mask |= 1 << number
            rows = self.tables[number]
            row_counts.append(struct.pack("<I", len(rows)))
            for row in rows:
                row_data += struct.pack(ROW_FORMATS[number], *row)
        header = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid_mask, 0)
        return header + b"".join(row_counts) + row_data


def build_pe(metadata: bytes, il_entries: Sequence[Tuple[int, bytes]], section_size: int = 0x2000) -> bytes:
    if 0x80 + len(metadata) >= 0x1000:
        raise ValueError("metadata overlaps the IL region")

    section = bytearray(section_size)
    cli_header = struct.pack(
        "<IHH" + "I" * 16,
        72, 2, 5,
        0x2080, len(metadata),
        0x1, 0,
        *([0] * 12),
    )
    section[0:len(cli_header)] = cli_header
    section[0x80:0x80 + len(metadata)] = metadata
    for offset, body in il_entries:
        section[offset:offset + len(body)] = body

    headers = bytearray(0x200)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x82] = b"PE"
    headers[0x82:0x84] = ZERO_TWO
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, 0x2102)
    headers[0x84:0x84 + len(coff)] = coff

    optional = bytearray(224)
    optional_fields = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 14, 0,
        section_size, section_size,
        0, 0, 0x2000, 0x2000,
        0x10000000, 0x2000, 0x200,
        6, 0, 0, 0, 6, 0,
        0, 0x4000, 0x200, 0,
        3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    optional[0:len(optional_fields)] = optional_fields
    struct.pack_into("<II", optional, 96 + 14 * 8, 0x2000, 72)
    headers[0x98:0x98 + 224] = optional

    section_header = b".text" + ZERO_THREE
    section_header += struct.pack("<IIIIIIHHI", section_size, 0x2000, section_size, 0x200, 0, 0, 0, 0, 0x60000020)
    headers[0x178:0x178 + 40] = section_header
    return bytes(headers) + bytes(section)


def write_assembly(builder: MetadataBuilder, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(build_pe(builder.metadata_bytes(), builder.il_entries))


RET = bytes([0x2A])

CONTRACT_ASM = "TrimAudit.Contracts"
COMPONENT_ASM = "Publisher.Metrics"
NS_METRICS = "Publisher.Metrics"
NS_INTERNAL = "Publisher.Metrics.Internal"
NS_CONTRACTS = "TrimAudit.Contracts"
NS_VENDOR = "Vendor.Legacy.Telemetry"

COLLECTOR = NS_METRICS + ".MetricCollector"
OPTIONS = NS_METRICS + ".MetricOptions"
BUCKET = NS_METRICS + ".Bucket"
HELPER = NS_INTERNAL + ".LegacyHelper"
SINK = NS_CONTRACTS + ".IReportSink"
ENVELOPE = NS_CONTRACTS + ".Envelope"
LEGACY_CLIENT = NS_VENDOR + ".LegacyClient"


def object_extends_coded() -> int:
    return coded_typedeforref_typeref(1)


def build_contract(path: Path) -> None:
    mb = MetadataBuilder(CONTRACT_ASM)
    mb.add_module("TrimAudit.Contracts.dll")
    mb.add_assembly(CONTRACT_ASM, (1, 0, 0, 0))
    mb.add_assembly_ref("mscorlib", (4, 0, 0, 0))
    mb.add_object_typeref(1)
    mb.add_type("<Module>", "", 0, 0)

    mb.add_type("IReportSink", NS_CONTRACTS, PUBLIC_INTERFACE, 0)
    mb.add_method("Emit", method_sig(VOID, [STRING], instance=True), METHOD_INTERFACE_ABSTRACT, il_code=None)

    envelope = mb.add_type("Envelope", NS_CONTRACTS, PUBLIC_CLASS, object_extends_coded())
    mb.add_generic_param(0, "T", coded_type_or_method_def(envelope))
    mb.add_field("_payload", field_sig(VAR0))
    mb.add_method(".ctor", method_sig(VOID, [], instance=True), METHOD_PUBLIC_SPECIAL, il_code=RET)
    write_assembly(mb, path)


def build_options(mb: MetadataBuilder) -> int:
    options = mb.add_type("MetricOptions", NS_METRICS, PUBLIC_SEALED_CLASS, object_extends_coded())
    mb.add_field("_enabled", field_sig(BOOL))
    mb.add_field("_retryCount", field_sig(I4))
    mb.add_method(".ctor", method_sig(VOID, [], True), METHOD_PUBLIC_SPECIAL, il_code=RET)
    get_enabled = mb.add_method("get_Enabled", method_sig(BOOL, [], True), METHOD_PUBLIC_SPECIAL, il_code=RET)
    set_enabled = mb.add_method("set_Enabled", method_sig(VOID, [BOOL], True), METHOD_PUBLIC_SPECIAL, il_code=RET)
    get_retry = mb.add_method("get_RetryCount", method_sig(I4, [], True), METHOD_PUBLIC_SPECIAL, il_code=RET)
    set_retry = mb.add_method("set_RetryCount", method_sig(VOID, [I4], True), METHOD_PUBLIC_SPECIAL, il_code=RET)
    prop_enabled = mb.add_property("Enabled", property_sig(BOOL))
    prop_retry = mb.add_property("RetryCount", property_sig(I4))
    mb.add_property_map(options, prop_enabled)
    mb.add_method_semantics(0x0002, get_enabled, prop_enabled)
    mb.add_method_semantics(0x0001, set_enabled, prop_enabled)
    mb.add_method_semantics(0x0002, get_retry, prop_retry)
    mb.add_method_semantics(0x0001, set_retry, prop_retry)
    return options


def build_bucket(mb: MetadataBuilder) -> int:
    bucket = mb.add_type("Bucket", NS_METRICS, PUBLIC_CLASS, object_extends_coded())
    mb.add_generic_param(0, "T", coded_type_or_method_def(bucket))
    mb.add_field("_value", field_sig(VAR0))
    mb.add_method(".ctor", method_sig(VOID, [], True), METHOD_PUBLIC_SPECIAL, il_code=RET)
    mb.add_method("Add", method_sig(VOID, [VAR0], True), METHOD_PUBLIC_HIDEBYSIG, il_code=RET)
    mb.add_method("GetValue", method_sig(VAR0, [], True), METHOD_PUBLIC_HIDEBYSIG, il_code=RET)
    return bucket


def build_internal_helper(mb: MetadataBuilder) -> int:
    helper = mb.add_type("LegacyHelper", NS_INTERNAL, INTERNAL_CLASS, object_extends_coded())
    mb.add_method("LegacyProbe", method_sig(VOID, [], instance=False), METHOD_STATIC_PUBLIC, il_code=RET)
    return helper


def build_collector(
    mb: MetadataBuilder,
    call_emit_token: int,
    call_send_token: int,
    tr_emit_iface: int,
    tr_envelope: int,
    include_legacy: bool,
) -> int:
    collector = mb.add_type("MetricCollector", NS_METRICS, PUBLIC_CLASS, object_extends_coded())
    mb.add_method(".ctor", method_sig(VOID, [], True), METHOD_PUBLIC_SPECIAL, il_code=RET)
    mb.add_method("Emit", method_sig(VOID, [STRING], True), METHOD_PUBLIC_HIDEBYSIG, il_code=RET)

    record_code = bytes([0x02, 0x03, 0x6F]) + struct.pack("<I", call_emit_token) + RET
    mb.add_method("Record", method_sig(VOID, [STRING, I8], True), METHOD_PUBLIC_HIDEBYSIG, il_code=record_code)

    if include_legacy:
        mb.add_method("FormatLegacy", method_sig(STRING, [R8], True), METHOD_PUBLIC_HIDEBYSIG, il_code=RET)

    flush_code = bytes([0x28]) + struct.pack("<I", call_send_token) + RET
    mb.add_method("Flush", method_sig(VOID, [], True), METHOD_PUBLIC_HIDEBYSIG, il_code=flush_code)

    envelope_coded = coded_typedeforref_typeref(tr_envelope)
    wrap_return = generic_inst_class(envelope_coded, [MVAR0])
    wrap_rid = mb.add_method(
        "Wrap",
        method_sig(wrap_return, [MVAR0], instance=True, generic=True),
        METHOD_PUBLIC_HIDEBYSIG,
        il_code=RET,
    )
    mb.add_generic_param(0, "U", coded_type_or_method_for_method(wrap_rid))

    mb.add_interface_impl(collector, coded_typedeforref_typeref(tr_emit_iface))
    return collector


def build_component(path: Path, trimmed: bool) -> None:
    mb = MetadataBuilder(COMPONENT_ASM)
    mb.add_module("Publisher.Metrics.dll")
    mb.add_assembly(COMPONENT_ASM, (1, 4, 2, 0))

    ar_mscorlib = mb.add_assembly_ref("mscorlib", (4, 0, 0, 0))
    if not trimmed:
        ar_contract = mb.add_assembly_ref(CONTRACT_ASM, (1, 0, 0, 0))
        ar_vendor = mb.add_assembly_ref("Vendor.Legacy", (2, 1, 0, 0))
    else:
        ar_vendor = mb.add_assembly_ref("Vendor.Legacy", (2, 1, 0, 0))
        ar_contract = mb.add_assembly_ref(CONTRACT_ASM, (1, 0, 0, 0))

    mb.add_object_typeref(ar_mscorlib)
    if not trimmed:
        tr_emit_iface = mb.add_type_ref("IReportSink", NS_CONTRACTS, coded_resolution_scope_assemblyref(ar_contract))
        tr_envelope = mb.add_type_ref("Envelope", NS_CONTRACTS, coded_resolution_scope_assemblyref(ar_contract))
        tr_legacy = mb.add_type_ref("LegacyClient", NS_VENDOR, coded_resolution_scope_assemblyref(ar_vendor))
    else:
        tr_legacy = mb.add_type_ref("LegacyClient", NS_VENDOR, coded_resolution_scope_assemblyref(ar_vendor))
        tr_emit_iface = mb.add_type_ref("IReportSink", NS_CONTRACTS, coded_resolution_scope_assemblyref(ar_contract))
        tr_envelope = mb.add_type_ref("Envelope", NS_CONTRACTS, coded_resolution_scope_assemblyref(ar_contract))

    emit_sig = method_sig(VOID, [STRING], instance=True)
    send_sig = method_sig(VOID, [STRING], instance=False)
    if not trimmed:
        mr_emit = mb.add_member_ref(coded_memberref_parent_typeref(tr_emit_iface), "Emit", emit_sig)
        mr_send = mb.add_member_ref(coded_memberref_parent_typeref(tr_legacy), "Send", send_sig)
    else:
        mr_send = mb.add_member_ref(coded_memberref_parent_typeref(tr_legacy), "Send", send_sig)
        mr_emit = mb.add_member_ref(coded_memberref_parent_typeref(tr_emit_iface), "Emit", emit_sig)

    call_emit_token = 0x0A000000 | mr_emit
    call_send_token = 0x0A000000 | mr_send

    mb.add_type("<Module>", "", 0, 0)
    if not trimmed:
        build_collector(mb, call_emit_token, call_send_token, tr_emit_iface, tr_envelope, include_legacy=True)
        build_options(mb)
        build_bucket(mb)
        build_internal_helper(mb)
    else:
        build_options(mb)
        build_bucket(mb)
        build_collector(mb, call_emit_token, call_send_token, tr_emit_iface, tr_envelope, include_legacy=False)

    write_assembly(mb, path)


XML_ROOTS = """<linker>
  <assembly fullname="Publisher.Metrics">
    <type fullname="Publisher.Metrics.MetricCollector">
      <method name=".ctor" />
      <method name="Emit" />
      <method name="Record" />
      <method name="Flush" />
      <method name="Wrap" />
    </type>
    <type fullname="Publisher.Metrics.MetricOptions" preserve="all" />
  </assembly>
</linker>
"""


def write_declarations(base: Path) -> Dict[str, Path]:
    declaration = {
        "schema": "trim-audit.caller-declaration/v1",
        "caller": {"name": "Publisher.OpsConsole", "role": "caller", "note": "调用方提供的裁剪根清单与预期删项"},
        "target_assembly": COMPONENT_ASM,
        "artifacts": {
            "before": {"path": "Publisher.Metrics.Before.dll", "role": "component_before"},
            "after": {"path": "Publisher.Metrics.After.dll", "role": "component_after"},
            "contract_refs": [{"path": "refs/TrimAudit.Contracts.dll", "role": "contract"}],
            "illink_roots": {"path": "caller-trim-roots.xml", "role": "trim_roots"},
        },
        "roots": [
            {"type": COLLECTOR, "members": [".ctor", "Emit", "Record", "Flush", "Wrap"],
             "source": "caller-trim-roots.xml#/linker/assembly/type[MetricCollector]"},
            {"type": OPTIONS, "preserve": "all",
             "source": "caller-trim-roots.xml#/linker/assembly/type[MetricOptions]"},
        ],
        "declared_removals": [
            {
                "type": COLLECTOR,
                "member": "FormatLegacy",
                "kind": "method",
                "basis": "legacy numeric formatter is not rooted by the caller; the trimmer removed the member",
                "source": "caller-trim-declaration.json#/declared_removals/0",
            },
            {
                "type": HELPER,
                "member": None,
                "kind": "type",
                "basis": "internal helper has no root and no surviving caller path",
                "source": "caller-trim-declaration.json#/declared_removals/1",
            },
        ],
        "unresolved_policy": "mark_unproven",
    }
    json_path = base / "caller-trim-declaration.json"
    json_path.write_text(json.dumps(declaration, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8")
    xml_path = base / "caller-trim-roots.xml"
    xml_path.write_text(XML_ROOTS, encoding="utf-8")
    return {"declaration": json_path, "roots_xml": xml_path}


def build_all(base_dir: str | Path) -> Dict[str, Path]:
    base = Path(base_dir)
    refs = base / "refs"
    refs.mkdir(parents=True, exist_ok=True)
    paths = {
        "contract": refs / "TrimAudit.Contracts.dll",
        "before": base / "Publisher.Metrics.Before.dll",
        "after": base / "Publisher.Metrics.After.dll",
    }
    build_contract(paths["contract"])
    build_component(paths["before"], trimmed=False)
    build_component(paths["after"], trimmed=True)
    paths.update(write_declarations(base))
    return paths


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Build the trimming-review fixture pair")
    default_out = Path(__file__).resolve().parent / "fixtures"
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args(argv)
    paths = build_all(args.out)
    for key, path in paths.items():
        print(key + " -> " + str(path) + " (" + str(path.stat().st_size) + " bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
