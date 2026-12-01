"""Offline metadata review for before/after .NET managed components.

Load-free trimming review built on dnfile. Assemblies are never loaded and
IL is never executed; every conclusion is backed by metadata rows, tokens
and file offsets.

Discipline:
* Cross-version identity is semantic (namespace, name, generic arity and a
  token-independent canonical signature); MetadataToken/RID values are
  evidence of renumbering only and never used for matching.
* Signature blobs, including shared generic signatures and generic
  instantiations, are decoded into semantic trees and compared structurally.
* References are traced through caller-supplied assembly roles and
  cross-checked against the caller-provided trimming declaration.
* External members that cannot be resolved from supplied role assemblies are
  reported as unproven rather than guessed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import dnfile

__all__ = [
    "AssemblyModel",
    "Declaration",
    "ReferenceRegistry",
    "load_declaration",
    "load_illink_roots",
    "review_pair",
    "render_text_report",
    "main",
]

NL = chr(10)

TABLE_MODULE = 0
TABLE_TYPEREF = 1
TABLE_TYPEDEF = 2
TABLE_FIELD = 4
TABLE_METHODDEF = 6
TABLE_INTERFACEIMPL = 9
TABLE_MEMBERREF = 10
TABLE_GENERICPARAM = 42
TABLE_PROPERTYMAP = 21
TABLE_PROPERTY = 23
TABLE_METHODSEMANTICS = 24
TABLE_METHODIMPL = 25
TABLE_ASSEMBLY = 32
TABLE_ASSEMBLYREF = 35

TABLE_NAMES = {
    TABLE_MODULE: "Module",
    TABLE_TYPEREF: "TypeRef",
    TABLE_TYPEDEF: "TypeDef",
    TABLE_FIELD: "Field",
    TABLE_METHODDEF: "MethodDef",
    TABLE_INTERFACEIMPL: "InterfaceImpl",
    TABLE_MEMBERREF: "MemberRef",
    TABLE_GENERICPARAM: "GenericParam",
    TABLE_PROPERTYMAP: "PropertyMap",
    TABLE_PROPERTY: "Property",
    TABLE_METHODSEMANTICS: "MethodSemantics",
    TABLE_METHODIMPL: "MethodImpl",
    TABLE_ASSEMBLY: "Assembly",
    TABLE_ASSEMBLYREF: "AssemblyRef",
}

ELEMENT_VOID = 0x01
ELEMENT_BOOLEAN = 0x02
ELEMENT_CHAR = 0x03
ELEMENT_I1 = 0x04
ELEMENT_U1 = 0x05
ELEMENT_I2 = 0x06
ELEMENT_U2 = 0x07
ELEMENT_I4 = 0x08
ELEMENT_U4 = 0x09
ELEMENT_I8 = 0x0A
ELEMENT_U8 = 0x0B
ELEMENT_R4 = 0x0C
ELEMENT_R8 = 0x0D
ELEMENT_STRING = 0x0E
ELEMENT_PTR = 0x0F
ELEMENT_BYREF = 0x10
ELEMENT_VALUETYPE = 0x11
ELEMENT_CLASS = 0x12
ELEMENT_VAR = 0x13
ELEMENT_ARRAY = 0x14
ELEMENT_GENERICINST = 0x15
ELEMENT_TYPEDBYREF = 0x16
ELEMENT_I = 0x18
ELEMENT_U = 0x19
ELEMENT_FNPTR = 0x1B
ELEMENT_OBJECT = 0x1C
ELEMENT_SZARRAY = 0x1D
ELEMENT_MVAR = 0x1E
ELEMENT_CMOD_REQD = 0x1F
ELEMENT_CMOD_OPT = 0x20
ELEMENT_SENTINEL = 0x41

PRIMITIVE_CANON = {
    ELEMENT_VOID: "void",
    ELEMENT_BOOLEAN: "bool",
    ELEMENT_CHAR: "char",
    ELEMENT_I1: "int8",
    ELEMENT_U1: "uint8",
    ELEMENT_I2: "int16",
    ELEMENT_U2: "uint16",
    ELEMENT_I4: "int32",
    ELEMENT_U4: "uint32",
    ELEMENT_I8: "int64",
    ELEMENT_U8: "uint64",
    ELEMENT_R4: "float32",
    ELEMENT_R8: "float64",
    ELEMENT_STRING: "string",
    ELEMENT_TYPEDBYREF: "typedref",
    ELEMENT_I: "nativeint",
    ELEMENT_U: "nativeuint",
    ELEMENT_OBJECT: "object",
}

FRAMEWORK_ASSEMBLY_PREFIXES = (
    "mscorlib",
    "system",
    "netstandard",
    "microsoft.",
    "windowsbase",
    "presentationframework",
    "presentationcore",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def text_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    inner = getattr(value, "value", None)
    if isinstance(inner, str):
        return inner
    if isinstance(inner, bytes):
        return inner.decode("utf-8", "replace")
    return str(value)


def struct_int(struct: Any, *names: str, default: int = 0) -> int:
    for name in names:
        value = getattr(struct, name, None)
        if value is not None:
            try:
                return int(value)
            except (TypeError, ValueError):
                continue
    return default


def row_file_offset(row: Any) -> Optional[int]:
    struct = getattr(row, "struct", None)
    if struct is None:
        return None
    getter = getattr(struct, "get_file_offset", None)
    if callable(getter):
        try:
            offset = getter()
            if offset is not None:
                return int(offset)
        except Exception:
            pass
    for attr in ("file_offset", "__file_offset__"):
        offset = getattr(struct, attr, None)
        if offset is not None:
            try:
                return int(offset)
            except (TypeError, ValueError):
                continue
    return None


def token_hex(table_number: int, rid: int) -> str:
    return "0x" + format((int(table_number) << 24) | int(rid), "08X")


def evidence(table_name: str, rid: int, row: Any = None, label: str = "") -> Dict[str, Any]:
    table_number = next((num for num, name in TABLE_NAMES.items() if name == table_name), None)
    return {
        "label": label,
        "table": table_name,
        "row": int(rid),
        "entry": table_name + "[" + str(int(rid)) + "]",
        "token": token_hex(table_number, rid) if table_number is not None else None,
        "file_offset": row_file_offset(row) if row is not None else None,
    }


def coded_info(coded: Any) -> Tuple[Optional[str], int]:
    if coded is None:
        return None, 0
    rid = int(getattr(coded, "row_index", 0) or 0)
    table = getattr(coded, "table", None)
    table_name = getattr(table, "name", None)
    if not table_name:
        row = getattr(coded, "row", None)
        table_name = getattr(getattr(row, "table", None), "name", None)
    return table_name, rid


def table_rows(mdtables: Any, name: str) -> List[Tuple[int, Any]]:
    table = getattr(mdtables, name, None)
    if table is None:
        return []
    return list(enumerate(getattr(table, "rows", []) or [], start=1))


def blob_bytes(pe: dnfile.dnPE, blob_index: int) -> Optional[bytes]:
    if not blob_index:
        return None
    heaps = getattr(pe.net, "blobs", None)
    if heaps is not None:
        getter = getattr(heaps, "get_bytes", None)
        if callable(getter):
            try:
                data = getter(blob_index)
                if data is not None:
                    return bytes(data)
            except Exception:
                pass
    for stream in getattr(pe.net.metadata, "streams_list", []) or []:
        try:
            name = bytes(stream.struct.Name)
            if name.rstrip(bytes([0])) == b"#Blob":
                data = stream.get_data_at_offset(blob_index, 1 << 20)
                if data:
                    return bytes(data)
        except Exception:
            continue
    return None


def read_compressed_u32(data: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(data):
        raise ValueError("truncated compressed integer")
    first = data[pos]
    if first & 0x80 == 0:
        return first, pos + 1
    if first & 0xC0 == 0x80:
        if pos + 1 >= len(data):
            raise ValueError("truncated 2-byte compressed integer")
        return ((first & 0x3F) << 8) | data[pos + 1], pos + 2
    if pos + 3 >= len(data):
        raise ValueError("truncated 4-byte compressed integer")
    value = ((first & 0x1F) << 24) | (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3]
    return value, pos + 4


class SignatureDecoder:
    """Decode signature blobs into token-independent semantic trees."""

    def __init__(self, model: "AssemblyModel") -> None:
        self.model = model

    def decode_type(self, data: bytes, pos: int) -> Tuple[Any, int]:
        code = data[pos]
        pos += 1
        if code in PRIMITIVE_CANON:
            return ("prim", PRIMITIVE_CANON[code]), pos
        if code == ELEMENT_VAR:
            index, pos = read_compressed_u32(data, pos)
            return ("var", index), pos
        if code == ELEMENT_MVAR:
            index, pos = read_compressed_u32(data, pos)
            return ("mvar", index), pos
        if code in (ELEMENT_CLASS, ELEMENT_VALUETYPE):
            coded, pos = read_compressed_u32(data, pos)
            node = self.model.resolve_coded_type(coded)
            kind = "class" if code == ELEMENT_CLASS else "valuetype"
            return ("type", kind, node), pos
        if code == ELEMENT_GENERICINST:
            base, pos = self.decode_type(data, pos)
            arg_count, pos = read_compressed_u32(data, pos)
            args = []
            for _ in range(arg_count):
                arg, pos = self.decode_type(data, pos)
                args.append(arg)
            return ("geninst", base, args), pos
        if code == ELEMENT_SZARRAY:
            inner, pos = self.decode_type(data, pos)
            return ("szarray", inner), pos
        if code == ELEMENT_PTR:
            inner, pos = self.decode_type(data, pos)
            return ("ptr", inner), pos
        if code == ELEMENT_BYREF:
            inner, pos = self.decode_type(data, pos)
            return ("byref", inner), pos
        if code == ELEMENT_ARRAY:
            inner, pos = self.decode_type(data, pos)
            rank, pos = read_compressed_u32(data, pos)
            num_sizes, pos = read_compressed_u32(data, pos)
            sizes = []
            for _ in range(num_sizes):
                size, pos = read_compressed_u32(data, pos)
                sizes.append(size)
            num_lower, pos = read_compressed_u32(data, pos)
            lower = []
            for _ in range(num_lower):
                bound, pos = read_compressed_u32(data, pos)
                lower.append(bound)
            return ("array", inner, rank, sizes, lower), pos
        if code in (ELEMENT_CMOD_REQD, ELEMENT_CMOD_OPT):
            _coded, pos = read_compressed_u32(data, pos)
            return self.decode_type(data, pos)
        if code == ELEMENT_FNPTR:
            return ("fnptr",), pos
        if code == ELEMENT_SENTINEL:
            return ("sentinel",), pos
        return ("unknown", code), pos

    def decode_method_sig(self, blob: bytes) -> Dict[str, Any]:
        data = bytes(blob)
        pos = 0
        callconv = data[pos]
        pos += 1
        has_this = bool(callconv & 0x20)
        is_generic = bool(callconv & 0x10)
        param_count, pos = read_compressed_u32(data, pos)
        return_type, pos = self.decode_type(data, pos)
        params = []
        for _ in range(param_count):
            param, pos = self.decode_type(data, pos)
            params.append(param)
        return {"has_this": has_this, "generic": is_generic, "return": return_type, "params": params}

    def decode_field_sig(self, blob: bytes) -> Dict[str, Any]:
        data = bytes(blob)
        node, _pos = self.decode_type(data, 1)
        return {"type": node}

    def decode_property_sig(self, blob: bytes) -> Dict[str, Any]:
        data = bytes(blob)
        pos = 1
        param_count, pos = read_compressed_u32(data, pos)
        prop_type, pos = self.decode_type(data, pos)
        params = []
        for _ in range(param_count):
            param, pos = self.decode_type(data, pos)
            params.append(param)
        return {"type": prop_type, "params": params}


def canonical_node(node: Any) -> str:
    if not isinstance(node, tuple):
        return repr(node)
    kind = node[0]
    if kind == "prim":
        return str(node[1])
    if kind == "var":
        return "T#" + str(node[1])
    if kind == "mvar":
        return "M#" + str(node[1])
    if kind == "type":
        return str(node[2])
    if kind == "geninst":
        return canonical_node(node[1]) + "<" + ",".join(canonical_node(arg) for arg in node[2]) + ">"
    if kind == "szarray":
        return canonical_node(node[1]) + "[]"
    if kind == "ptr":
        return canonical_node(node[1]) + "*"
    if kind == "byref":
        return "&" + canonical_node(node[1])
    if kind == "array":
        inner, rank, sizes = node[1], node[2], node[3]
        shape = ",".join(str(s) if s else "*" for s in (sizes or [0] * rank))
        return canonical_node(inner) + "[" + shape + "]"
    if kind == "fnptr":
        return "fnptr"
    if kind == "sentinel":
        return "..."
    if kind == "unknown":
        return "<unknown:0x" + format(node[1], "02X") + ">"
    return repr(node)


def canonical_method_signature(sig: Optional[Dict[str, Any]]) -> Optional[str]:
    if sig is None:
        return None
    static = "instance" if sig.get("has_this") else "static"
    generic = ",generic" if sig.get("generic") else ""
    ret = canonical_node(sig["return"])
    params = ",".join(canonical_node(p) for p in sig["params"])
    return static + generic + " " + ret + "(" + params + ")"




class AssemblyModel:
    """Token-indexed parse of one managed assembly with semantic views."""

    def __init__(self, path: str | Path, role: str = "", label: str = "") -> None:
        self.path = Path(path)
        self.role = role
        self.label = label or role or self.path.name
        self.sha256 = sha256_file(self.path)
        self.errors: List[str] = []
        self.warnings: List[str] = []
        self.table_counts: Dict[str, int] = {}
        self.assembly_name = self.path.stem
        self.assembly_version = ""
        self.assembly_ev: Optional[Dict[str, Any]] = None
        self.assembly_refs: Dict[int, Dict[str, Any]] = {}
        self.type_refs: Dict[int, Dict[str, Any]] = {}
        self.type_defs: Dict[int, Dict[str, Any]] = {}
        self.fields: Dict[int, Dict[str, Any]] = {}
        self.methods: Dict[int, Dict[str, Any]] = {}
        self.member_refs: Dict[int, Dict[str, Any]] = {}
        self.generic_params: Dict[int, Dict[str, Any]] = {}
        self.properties: Dict[int, Dict[str, Any]] = {}
        self.property_maps: List[Dict[str, Any]] = []
        self.method_semantics: List[Dict[str, Any]] = []
        self.interface_impls: List[Dict[str, Any]] = []
        self.method_impls: List[Dict[str, Any]] = []
        self._type_specs: Dict[int, str] = {}
        self._pe: Optional[dnfile.dnPE] = None
        self._decode()

    def type_identity(self, assembly: str, namespace: str, name: str, arity: Optional[int] = None) -> str:
        ns = namespace + "." if namespace else ""
        arity_suffix = "#" + str(arity) if arity else ""
        return assembly + "!" + ns + name + arity_suffix

    def resolve_coded_type(self, coded: int) -> str:
        tag = coded & 0x3
        rid = coded >> 2
        if tag == 0:
            td = self.type_defs.get(rid)
            if td:
                return self.type_identity(self.assembly_name, td["namespace"], td["name"], td.get("generic_arity"))
            return self.assembly_name + "!TypeDef[" + str(rid) + "]"
        if tag == 1:
            tr = self.type_refs.get(rid)
            if tr:
                return self.type_identity(tr["scope_assembly"] or "?", tr["namespace"], tr["name"])
            return "? !TypeRef[" + str(rid) + "]"
        if tag == 2:
            return self._type_specs.get(rid, "? !TypeSpec[" + str(rid) + "]")
        return "? !coded[" + str(coded) + "]"

    def _decode(self) -> None:
        try:
            pe = dnfile.dnPE(str(self.path))
        except Exception as exc:
            self.errors.append("dnfile_open_failed: " + type(exc).__name__ + ": " + str(exc))
            return
        self._pe = pe
        try:
            self.warnings.extend(str(w) for w in pe.get_warnings())
            if pe.net is None or pe.net.metadata is None or pe.net.mdtables is None:
                self.errors.append("clr_metadata_tables_unavailable")
                return
            mdtables = pe.net.mdtables
            self.table_counts = {
                table.name: int(getattr(table, "num_rows", 0) or len(getattr(table, "rows", []) or []))
                for table in mdtables.tables_list
                if getattr(table, "num_rows", 0) or getattr(table, "rows", None)
            }
            decoder = SignatureDecoder(self)
            self._read_assembly(mdtables)
            self._read_assembly_refs(mdtables)
            self._read_type_refs(mdtables)
            self._read_generic_params(mdtables)
            self._read_type_defs(mdtables)
            self._read_fields(pe, mdtables, decoder)
            self._read_methods(pe, mdtables, decoder)
            self._read_member_refs(pe, mdtables, decoder)
            self._read_properties(pe, mdtables, decoder)
            self._read_property_maps(mdtables)
            self._read_method_semantics(mdtables)
            self._read_interface_impls(mdtables)
            self._read_method_impls(mdtables)
        except Exception as exc:
            self.errors.append("metadata_decode_failed: " + type(exc).__name__ + ": " + str(exc))
        finally:
            try:
                pe.close()
            except Exception:
                pass
            self._pe = None

    def _read_assembly(self, mdtables: Any) -> None:
        rows = table_rows(mdtables, "Assembly")
        if not rows:
            return
        rid, row = rows[0]
        st = row.struct
        self.assembly_name = text_value(row.Name) or self.path.stem
        major = struct_int(st, "MajorVersion")
        minor = struct_int(st, "MinorVersion")
        build = struct_int(st, "BuildNumber", "Build")
        revision = struct_int(st, "RevisionNumber", "Revision")
        self.assembly_version = str(major) + "." + str(minor) + "." + str(build) + "." + str(revision)
        self.assembly_ev = evidence("Assembly", rid, row, self.label)

    def _read_assembly_refs(self, mdtables: Any) -> None:
        for rid, row in table_rows(mdtables, "AssemblyRef"):
            st = row.struct
            name = text_value(row.Name)
            major = struct_int(st, "MajorVersion")
            minor = struct_int(st, "MinorVersion")
            build = struct_int(st, "BuildNumber", "Build")
            revision = struct_int(st, "RevisionNumber", "Revision")
            self.assembly_refs[rid] = {
                "rid": rid,
                "name": name,
                "version": str(major) + "." + str(minor) + "." + str(build) + "." + str(revision),
                "ev": evidence("AssemblyRef", rid, row, self.label),
            }

    def _read_type_refs(self, mdtables: Any) -> None:
        for rid, row in table_rows(mdtables, "TypeRef"):
            namespace = text_value(row.TypeNamespace)
            name = text_value(row.TypeName)
            scope_table, scope_rid = coded_info(getattr(row, "ResolutionScope", None))
            scope_assembly = None
            if scope_table == "AssemblyRef" and scope_rid in self.assembly_refs:
                scope_assembly = self.assembly_refs[scope_rid]["name"]
            elif scope_table == "TypeRef" and scope_rid in self.type_refs:
                scope_assembly = self.type_refs[scope_rid]["scope_assembly"]
            self.type_refs[rid] = {
                "rid": rid,
                "name": name,
                "namespace": namespace,
                "full_name": (namespace + "." + name) if namespace else name,
                "scope_table": scope_table,
                "scope_rid": scope_rid,
                "scope_assembly": scope_assembly,
                "ev": evidence("TypeRef", rid, row, self.label),
            }

    def _read_generic_params(self, mdtables: Any) -> None:
        for rid, row in table_rows(mdtables, "GenericParam"):
            st = row.struct
            owner_table, owner_rid = coded_info(getattr(row, "Owner", None))
            self.generic_params[rid] = {
                "rid": rid,
                "number": struct_int(st, "Number"),
                "flags": struct_int(st, "Flags"),
                "name": text_value(row.Name),
                "owner_table": owner_table,
                "owner_rid": owner_rid,
                "ev": evidence("GenericParam", rid, row, self.label),
            }

    def _generic_arity(self, owner_table: str, owner_rid: int) -> int:
        return sum(
            1
            for gp in self.generic_params.values()
            if gp["owner_table"] == owner_table and gp["owner_rid"] == owner_rid
        )

    def _read_type_defs(self, mdtables: Any) -> None:
        for rid, row in table_rows(mdtables, "TypeDef"):
            flags = struct_int(row.struct, "Flags")
            namespace = text_value(row.TypeNamespace)
            name = text_value(row.TypeName)
            extends_table, extends_rid = coded_info(getattr(row, "Extends", None))
            field_rids = [
                int(idx.row_index)
                for idx in (getattr(row, "FieldList", []) or [])
                if getattr(idx, "row_index", 0)
            ]
            method_rids = [
                int(idx.row_index)
                for idx in (getattr(row, "MethodList", []) or [])
                if getattr(idx, "row_index", 0)
            ]
            visibility = flags & 0x00000007
            self.type_defs[rid] = {
                "rid": rid,
                "name": name,
                "namespace": namespace,
                "full_name": (namespace + "." + name) if namespace else name,
                "flags": flags,
                "visibility": visibility,
                "is_public": visibility == 0x1,
                "is_interface": bool(flags & 0x00000020),
                "is_abstract": bool(flags & 0x00000080),
                "is_sealed": bool(flags & 0x00000100),
                "extends_table": extends_table,
                "extends_rid": extends_rid,
                "field_rids": field_rids,
                "method_rids": method_rids,
                "generic_arity": self._generic_arity("TypeDef", rid),
                "ev": evidence("TypeDef", rid, row, self.label),
            }

    def _decode_sig(self, decoder: SignatureDecoder, blob_index: int, kind: str) -> Optional[Dict[str, Any]]:
        if not blob_index:
            return None
        pe = self._pe
        if pe is None:
            return None
        blob = blob_bytes(pe, blob_index)
        if blob is None:
            return None
        try:
            if kind == "method":
                sig = decoder.decode_method_sig(blob)
            elif kind == "field":
                sig = decoder.decode_field_sig(blob)
            else:
                sig = decoder.decode_property_sig(blob)
            sig["raw_hex"] = blob.hex()
            return sig
        except Exception as exc:
            return {"raw_hex": blob.hex(), "decode_error": type(exc).__name__ + ": " + str(exc)}

    def _read_fields(self, pe: dnfile.dnPE, mdtables: Any, decoder: SignatureDecoder) -> None:
        owner_by_field: Dict[int, int] = {}
        for td in self.type_defs.values():
            for field_rid in td["field_rids"]:
                owner_by_field[field_rid] = td["rid"]
        for rid, row in table_rows(mdtables, "Field"):
            blob_index = struct_int(row.struct, "Signature_BlobIndex", "Type_BlobIndex")
            sig = self._decode_sig(decoder, blob_index, "field")
            field_type_canon = canonical_node(sig["type"]) if sig and "type" in sig else None
            self.fields[rid] = {
                "rid": rid,
                "name": text_value(row.Name),
                "flags": struct_int(row.struct, "Flags"),
                "blob_index": blob_index,
                "signature": sig,
                "type_canonical": field_type_canon,
                "owner_typedef": owner_by_field.get(rid),
                "ev": evidence("Field", rid, row, self.label),
            }

    def _read_methods(self, pe: dnfile.dnPE, mdtables: Any, decoder: SignatureDecoder) -> None:
        owner_by_method: Dict[int, int] = {}
        for td in self.type_defs.values():
            for method_rid in td["method_rids"]:
                owner_by_method[method_rid] = td["rid"]
        for rid, row in table_rows(mdtables, "MethodDef"):
            flags = struct_int(row.struct, "Flags")
            blob_index = struct_int(row.struct, "Signature_BlobIndex")
            sig = self._decode_sig(decoder, blob_index, "method")
            canonical = canonical_method_signature(sig) if sig and "return" in sig else None
            rva = int(getattr(row, "Rva", 0) or 0)
            calls = self._extract_il_calls(pe, rva)
            self.methods[rid] = {
                "rid": rid,
                "name": text_value(row.Name),
                "flags": flags,
                "access": flags & 0x0007,
                "static": bool(flags & 0x0010),
                "virtual": bool(flags & 0x0040),
                "abstract": bool(flags & 0x0400),
                "special_name": bool(flags & 0x0800),
                "rva": rva,
                "blob_index": blob_index,
                "signature": sig,
                "canonical": canonical,
                "generic_arity": self._generic_arity("MethodDef", rid),
                "owner_typedef": owner_by_method.get(rid),
                "il_calls": calls,
                "ev": evidence("MethodDef", rid, row, self.label),
            }

    def _extract_il_calls(self, pe: dnfile.dnPE, rva: int) -> List[Dict[str, Any]]:
        if not rva:
            return []
        try:
            raw = pe.get_data(rva, 64)
        except Exception:
            return []
        if not raw:
            return []
        try:
            first = raw[0]
            if (first & 0x03) == 0x02:
                code_size = first >> 2
                code_start = 1
                code = raw[1:1 + code_size]
            elif (first & 0x03) == 0x03:
                header_word = struct.unpack_from("<H", raw, 0)[0]
                header_dwords = (header_word >> 12) & 0x0F
                header_size = header_dwords * 4
                code_size = struct.unpack_from("<I", raw, 4)[0]
                code_start = header_size
                code = raw[code_start:code_start + code_size]
            else:
                return []
            calls: List[Dict[str, Any]] = []
            pos = 0
            while pos < len(code) - 4:
                opcode = code[pos]
                if opcode in (0x28, 0x6F, 0x73):
                    token = struct.unpack_from("<I", code, pos + 1)[0]
                    table_number = token >> 24
                    target_rid = token & 0x00FFFFFF
                    calls.append({
                        "opcode": {0x28: "call", 0x6F: "callvirt", 0x73: "newobj"}[opcode],
                        "token": token_hex(table_number, target_rid),
                        "table": TABLE_NAMES.get(table_number, "Table" + str(table_number)),
                        "table_number": table_number,
                        "rid": target_rid,
                        "il_rva": rva + code_start + pos,
                    })
                    pos += 5
                else:
                    pos += 1
            return calls
        except Exception:
            return []

    def _read_member_refs(self, pe: dnfile.dnPE, mdtables: Any, decoder: SignatureDecoder) -> None:
        for rid, row in table_rows(mdtables, "MemberRef"):
            blob_index = struct_int(row.struct, "Signature_BlobIndex")
            sig = self._decode_sig(decoder, blob_index, "method")
            canonical = canonical_method_signature(sig) if sig and "return" in sig else None
            class_table, class_rid = coded_info(getattr(row, "Class", None))
            class_identity = None
            class_ev = None
            if class_table == "TypeRef" and class_rid in self.type_refs:
                tr = self.type_refs[class_rid]
                class_identity = self.type_identity(tr["scope_assembly"] or "?", tr["namespace"], tr["name"])
                class_ev = tr["ev"]
            elif class_table == "TypeDef" and class_rid in self.type_defs:
                td = self.type_defs[class_rid]
                class_identity = self.type_identity(self.assembly_name, td["namespace"], td["name"])
                class_ev = td["ev"]
            self.member_refs[rid] = {
                "rid": rid,
                "name": text_value(row.Name),
                "class_table": class_table,
                "class_rid": class_rid,
                "class_identity": class_identity,
                "class_ev": class_ev,
                "blob_index": blob_index,
                "signature": sig,
                "canonical": canonical,
                "ev": evidence("MemberRef", rid, row, self.label),
            }

    def _read_properties(self, pe: dnfile.dnPE, mdtables: Any, decoder: SignatureDecoder) -> None:
        for rid, row in table_rows(mdtables, "Property"):
            blob_index = struct_int(row.struct, "Type_BlobIndex", "Signature_BlobIndex")
            sig = self._decode_sig(decoder, blob_index, "property")
            prop_type = canonical_node(sig["type"]) if sig and "type" in sig else None
            self.properties[rid] = {
                "rid": rid,
                "name": text_value(row.Name),
                "flags": struct_int(row.struct, "Flags"),
                "blob_index": blob_index,
                "signature": sig,
                "type_canonical": prop_type,
                "ev": evidence("Property", rid, row, self.label),
            }

    def _read_property_maps(self, mdtables: Any) -> None:
        for rid, row in table_rows(mdtables, "PropertyMap"):
            parent_table, parent_rid = coded_info(getattr(row, "Parent", None))
            prop_rids = [
                int(idx.row_index)
                for idx in (getattr(row, "PropertyList", []) or [])
                if getattr(idx, "row_index", 0)
            ]
            self.property_maps.append({
                "rid": rid,
                "parent_table": parent_table,
                "parent_rid": parent_rid,
                "property_rids": prop_rids,
                "ev": evidence("PropertyMap", rid, row, self.label),
            })

    def _read_method_semantics(self, mdtables: Any) -> None:
        for rid, row in table_rows(mdtables, "MethodSemantics"):
            method_table, method_rid = coded_info(getattr(row, "Method", None))
            assoc_table, assoc_rid = coded_info(getattr(row, "Association", None))
            self.method_semantics.append({
                "rid": rid,
                "semantics": struct_int(row.struct, "Semantics"),
                "method_table": method_table,
                "method_rid": method_rid,
                "association_table": assoc_table,
                "association_rid": assoc_rid,
                "ev": evidence("MethodSemantics", rid, row, self.label),
            })

    def _read_interface_impls(self, mdtables: Any) -> None:
        for rid, row in table_rows(mdtables, "InterfaceImpl"):
            class_table, class_rid = coded_info(getattr(row, "Class", None))
            iface_table, iface_rid = coded_info(getattr(row, "Interface", None))
            self.interface_impls.append({
                "rid": rid,
                "class_table": class_table,
                "class_rid": class_rid,
                "interface_table": iface_table,
                "interface_rid": iface_rid,
                "ev": evidence("InterfaceImpl", rid, row, self.label),
            })

    def _read_method_impls(self, mdtables: Any) -> None:
        for rid, row in table_rows(mdtables, "MethodImpl"):
            class_table, class_rid = coded_info(getattr(row, "Class", None))
            body_table, body_rid = coded_info(getattr(row, "MethodBody", None))
            decl_table, decl_rid = coded_info(getattr(row, "MethodDeclaration", None))
            self.method_impls.append({
                "rid": rid,
                "class_table": class_table,
                "class_rid": class_rid,
                "body_table": body_table,
                "body_rid": body_rid,
                "declaration_table": decl_table,
                "declaration_rid": decl_rid,
                "ev": evidence("MethodImpl", rid, row, self.label),
            })

    def public_types(self) -> List[Dict[str, Any]]:
        return [
            td for td in self.type_defs.values()
            if td["is_public"] and not td["name"].startswith("<")
        ]

    def find_type(self, full_name: str) -> Optional[Dict[str, Any]]:
        for td in self.type_defs.values():
            if td["full_name"] == full_name:
                return td
        return None

    def methods_of(self, type_rid: int) -> List[Dict[str, Any]]:
        td = self.type_defs.get(type_rid)
        if not td:
            return []
        return [self.methods[rid] for rid in td["method_rids"] if rid in self.methods]

    def fields_of(self, type_rid: int) -> List[Dict[str, Any]]:
        td = self.type_defs.get(type_rid)
        if not td:
            return []
        return [self.fields[rid] for rid in td["field_rids"] if rid in self.fields]

    def close(self) -> None:
        if self._pe is not None:
            try:
                self._pe.close()
            except Exception:
                pass
            self._pe = None




class Declaration:
    """Caller-provided trimming declaration (JSON review manifest)."""

    def __init__(self, data: Dict[str, Any], source_path: Optional[Path] = None) -> None:
        self.data = data or {}
        self.source_path = source_path
        self.caller = self.data.get("caller") or {}
        self.target_assembly = self.data.get("target_assembly", "")
        self.artifacts = self.data.get("artifacts") or {}
        self.roots: List[Dict[str, Any]] = list(self.data.get("roots") or [])
        self.declared_removals: List[Dict[str, Any]] = list(self.data.get("declared_removals") or [])
        self.unresolved_policy = self.data.get("unresolved_policy", "mark_unproven")

    def root_type_names(self) -> List[str]:
        return [str(r.get("type")) for r in self.roots if r.get("type")]


def load_declaration(path: str | Path) -> Declaration:
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    return Declaration(data, p)


def load_illink_roots(path: str | Path) -> List[Dict[str, Any]]:
    """Parse a minimal ILLink/TrimmerRootDescriptor XML into root entries."""
    root = ET.parse(Path(path)).getroot()
    entries: List[Dict[str, Any]] = []
    for assembly in root.iter("assembly"):
        assembly_name = assembly.attrib.get("fullname", "")
        for type_elem in assembly.iter("type"):
            members = [
                m.attrib.get("name", "")
                for m in type_elem.iter("method")
                if m.attrib.get("name")
            ]
            entries.append({
                "assembly": assembly_name,
                "type": type_elem.attrib.get("fullname", ""),
                "preserve": type_elem.attrib.get("preserve", ""),
                "members": members,
                "source": Path(path).name + "#/linker/assembly/type",
            })
    return entries


class ReferenceRegistry:
    """Role-labeled supplied assemblies used to resolve external references."""

    def __init__(self) -> None:
        self.by_assembly: Dict[str, AssemblyModel] = {}
        self.role_by_assembly: Dict[str, str] = {}

    def add(self, model: AssemblyModel, role: str = "contract") -> None:
        self.by_assembly[model.assembly_name] = model
        self.role_by_assembly[model.assembly_name] = role

    def resolve_type(self, assembly_name: Optional[str], namespace: str, name: str) -> Optional[Dict[str, Any]]:
        if not assembly_name:
            return None
        model = self.by_assembly.get(assembly_name)
        if model is None:
            return None
        return model.find_type((namespace + "." + name) if namespace else name)

    def resolve_member(
        self,
        assembly_name: Optional[str],
        namespace: str,
        type_name: str,
        member_name: str,
        canonical_sig: Optional[str],
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], str]:
        model = self.by_assembly.get(assembly_name or "")
        owner = self.resolve_type(assembly_name, namespace, type_name)
        if model is None or owner is None:
            return owner, None, "contract_type_not_found"
        for method in model.methods_of(owner["rid"]):
            if method["name"] != member_name:
                continue
            if canonical_sig is not None and method.get("canonical") == canonical_sig:
                return owner, method, "semantic_signature"
        for field_rid in owner.get("field_rids", []):
            field_row = model.fields.get(field_rid)
            if field_row and field_row["name"] == member_name:
                return owner, field_row, "field_name"
        return owner, None, "member_not_found_in_contract"

    def close(self) -> None:
        for model in self.by_assembly.values():
            model.close()


def type_semantic_key(td: Dict[str, Any]) -> Tuple[str, str, int]:
    return (td["namespace"], td["name"], int(td.get("generic_arity", 0)))


def method_semantic_key(method: Dict[str, Any]) -> Tuple[str, str, int, Tuple[str, ...]]:
    sig = method.get("signature") or {}
    params = tuple(canonical_node(p) for p in sig.get("params", [])) if sig else ()
    return (method["name"], int(method.get("generic_arity", 0)), params)


def field_semantic_key(field: Dict[str, Any]) -> Tuple[str, str]:
    return (field["name"], field.get("type_canonical") or "")


def property_semantic_key(prop: Dict[str, Any]) -> Tuple[str, str]:
    return (prop["name"], prop.get("type_canonical") or "")


def map_entities(
    before_rows: Dict[int, Dict[str, Any]],
    after_rows: Dict[int, Dict[str, Any]],
    key_fn,
    kind: str,
) -> List[Dict[str, Any]]:
    """Match rows by semantic key; emit mapping records with both evidences."""
    before_by_key: Dict[Any, List[Dict[str, Any]]] = {}
    for row in before_rows.values():
        before_by_key.setdefault(key_fn(row), []).append(row)
    after_by_key: Dict[Any, List[Dict[str, Any]]] = {}
    for row in after_rows.values():
        after_by_key.setdefault(key_fn(row), []).append(row)

    records: List[Dict[str, Any]] = []
    used_after: set = set()
    for key, b_rows in before_by_key.items():
        a_rows = after_by_key.get(key, [])
        pair_count = min(len(b_rows), len(a_rows))
        for index in range(pair_count):
            b = b_rows[index]
            a = a_rows[index]
            used_after.add(a["rid"])
            token_changed = b["ev"]["token"] != a["ev"]["token"]
            records.append({
                "kind": kind,
                "semantic_key": list(key) if isinstance(key, tuple) else key,
                "status": "matched_token_renumbered" if token_changed else "matched_token_unchanged",
                "token_changed": token_changed,
                "before": b["ev"],
                "after": a["ev"],
                "before_name": b.get("name"),
                "after_name": a.get("name"),
            })
        for extra in b_rows[pair_count:]:
            records.append({
                "kind": kind,
                "semantic_key": list(key) if isinstance(key, tuple) else key,
                "status": "deleted",
                "token_changed": False,
                "before": extra["ev"],
                "after": None,
                "before_name": extra.get("name"),
                "after_name": None,
            })
    for key, a_rows in after_by_key.items():
        for a in a_rows:
            if a["rid"] in used_after:
                continue
            records.append({
                "kind": kind,
                "semantic_key": list(key) if isinstance(key, tuple) else key,
                "status": "added",
                "token_changed": False,
                "before": None,
                "after": a["ev"],
                "before_name": None,
                "after_name": a.get("name"),
            })
    return records


def compare_type_members(
    before_td: Dict[str, Any], after_td: Dict[str, Any],
    before_model: AssemblyModel, after_model: AssemblyModel,
) -> Dict[str, List[Dict[str, Any]]]:
    before_methods = {rid: before_model.methods[rid] for rid in before_td["method_rids"] if rid in before_model.methods}
    after_methods = {rid: after_model.methods[rid] for rid in after_td["method_rids"] if rid in after_model.methods}
    method_maps = map_entities(before_methods, after_methods, method_semantic_key, "method")
    for record in method_maps:
        if record["status"].startswith("matched"):
            bm = before_model.methods[record["before"]["row"]]
            am = after_model.methods[record["after"]["row"]]
            record["semantic_signature_equal"] = bm.get("canonical") == am.get("canonical")
            record["canonical_signature"] = bm.get("canonical")
            record["raw_blob_before"] = (bm.get("signature") or {}).get("raw_hex")
            record["raw_blob_after"] = (am.get("signature") or {}).get("raw_hex")
            if not record["semantic_signature_equal"]:
                record["status"] = "signature_changed"

    before_fields = {rid: before_model.fields[rid] for rid in before_td["field_rids"] if rid in before_model.fields}
    after_fields = {rid: after_model.fields[rid] for rid in after_td["field_rids"] if rid in after_model.fields}
    field_maps = map_entities(before_fields, after_fields, field_semantic_key, "field")

    before_prop_rids = [rid for mp in before_model.property_maps if mp["parent_rid"] == before_td["rid"] for rid in mp["property_rids"]]
    after_prop_rids = [rid for mp in after_model.property_maps if mp["parent_rid"] == after_td["rid"] for rid in mp["property_rids"]]
    before_props = {rid: before_model.properties[rid] for rid in before_prop_rids if rid in before_model.properties}
    after_props = {rid: after_model.properties[rid] for rid in after_prop_rids if rid in after_model.properties}
    prop_maps = map_entities(before_props, after_props, property_semantic_key, "property")
    return {"methods": method_maps, "fields": field_maps, "properties": prop_maps}


def token_identity_index(model: AssemblyModel) -> Dict[str, Tuple[str, str]]:
    index: Dict[str, Tuple[str, str]] = {}
    for td in model.type_defs.values():
        index[td["ev"]["token"]] = ("TypeDef", td["full_name"])
    for m in model.methods.values():
        owner = model.type_defs.get(m["owner_typedef"]) if m.get("owner_typedef") else None
        index[m["ev"]["token"]] = ("MethodDef", (owner["full_name"] if owner else "?") + "::" + m["name"])
    for mr in model.member_refs.values():
        index[mr["ev"]["token"]] = ("MemberRef", (mr["class_identity"] or "?") + "::" + mr["name"])
    for tr in model.type_refs.values():
        index[tr["ev"]["token"]] = ("TypeRef", tr["full_name"])
    return index


def trace_references(model: AssemblyModel, registry: ReferenceRegistry) -> List[Dict[str, Any]]:
    traces: List[Dict[str, Any]] = []
    for mr in sorted(model.member_refs.values(), key=lambda x: x["rid"]):
        asm_name = None
        tr = None
        if mr["class_table"] == "TypeRef":
            tr = model.type_refs.get(mr["class_rid"])
            if tr:
                asm_name = tr["scope_assembly"]
        assembly_ref_ev = None
        if tr is not None and tr["scope_table"] == "AssemblyRef":
            ar = model.assembly_refs.get(tr["scope_rid"])
            if ar:
                assembly_ref_ev = ar["ev"]

        category = "external"
        resolution: Dict[str, Any] = {"status": "unresolved_external", "disposition": "unproven"}
        if asm_name and asm_name in registry.by_assembly:
            category = "contract_reference"
            target_owner, target_member, match_basis = registry.resolve_member(
                asm_name, tr["namespace"] if tr else "", tr["name"] if tr else "",
                mr["name"], mr.get("canonical"),
            )
            if target_member is not None:
                resolution = {
                    "status": "resolved_to_role_assembly",
                    "disposition": "proven",
                    "role": registry.role_by_assembly.get(asm_name, "contract"),
                    "match_basis": match_basis,
                    "target_assembly": asm_name,
                    "target_owner": target_owner["ev"] if target_owner else None,
                    "target_member": target_member.get("ev"),
                }
            else:
                resolution = {
                    "status": "contract_type_or_member_not_found",
                    "disposition": "unproven",
                    "role": registry.role_by_assembly.get(asm_name, "contract"),
                }
        elif asm_name and any(asm_name.lower().startswith(prefix) for prefix in FRAMEWORK_ASSEMBLY_PREFIXES):
            category = "framework"
            resolution = {
                "status": "framework_name_only",
                "disposition": "external_framework_not_in_bundle",
                "note": "framework assembly is not in the supplied role set; identity is recorded but rows are not re-resolved",
            }
        else:
            resolution = {
                "status": "unresolved_external",
                "disposition": "unproven",
                "note": "no role-labeled assembly in the bundle provides this reference; the external member cannot be verified offline",
            }

        call_sites: List[Dict[str, Any]] = []
        for method in model.methods.values():
            for call in method.get("il_calls", []):
                if call["table_number"] == TABLE_MEMBERREF and call["rid"] == mr["rid"]:
                    owner_td = model.type_defs.get(method["owner_typedef"]) if method.get("owner_typedef") else None
                    call_sites.append({
                        "caller_method": method["ev"],
                        "caller_owner": owner_td["ev"] if owner_td else None,
                        "opcode": call["opcode"],
                        "il_rva": call["il_rva"],
                        "call_token": call["token"],
                    })
        traces.append({
            "category": category,
            "member_ref": mr["ev"],
            "member_name": mr["name"],
            "canonical_signature": mr.get("canonical"),
            "class_identity": mr.get("class_identity"),
            "class_type_ref": mr.get("class_ev"),
            "assembly_ref": assembly_ref_ev,
            "resolution": resolution,
            "call_sites": call_sites,
        })
    return traces


def crosscheck_declaration(
    declaration: Optional[Declaration],
    before: AssemblyModel,
    after: AssemblyModel,
) -> List[Dict[str, Any]]:
    checks: List[Dict[str, Any]] = []
    if declaration is None:
        return checks
    for root in declaration.roots:
        full_name = str(root.get("type", ""))
        after_td = after.find_type(full_name)
        before_td = before.find_type(full_name)
        member_checks: List[Dict[str, Any]] = []
        wanted_members = list(root.get("members") or [])
        if root.get("preserve") == "all" and after_td:
            wanted_members = [m["name"] for m in after.methods_of(after_td["rid"])]
        for member_name in wanted_members:
            found_after = [m for m in after.methods_of(after_td["rid"]) if m["name"] == member_name] if after_td else []
            found_before = [m for m in before.methods_of(before_td["rid"]) if m["name"] == member_name] if before_td else []
            member_checks.append({
                "member": member_name,
                "observed_in_after": bool(found_after),
                "after_evidence": found_after[0]["ev"] if found_after else None,
                "before_evidence": found_before[0]["ev"] if found_before else None,
                "status": "root_present" if found_after else "root_missing_in_after",
            })
        checks.append({
            "kind": "root",
            "type": full_name,
            "preserve": root.get("preserve"),
            "declaration_source": root.get("source") or str(declaration.source_path or "declaration"),
            "type_before": before_td["ev"] if before_td else None,
            "type_after": after_td["ev"] if after_td else None,
            "type_status": "present" if after_td else "missing",
            "members": member_checks,
        })
    for index, removal in enumerate(declaration.declared_removals):
        full_name = str(removal.get("type", ""))
        member = removal.get("member")
        kind = str(removal.get("kind", "method"))
        before_td = before.find_type(full_name)
        after_td = after.find_type(full_name)
        source = removal.get("source") or str(declaration.source_path) + "#/declared_removals/" + str(index)
        item: Dict[str, Any] = {
            "kind": "declared_removal",
            "removal_kind": kind,
            "type": full_name,
            "member": member,
            "basis": removal.get("basis", ""),
            "declaration_source": source,
            "before_type": before_td["ev"] if before_td else None,
            "after_type": after_td["ev"] if after_td else None,
        }
        if kind == "type":
            item["before_evidence"] = before_td["ev"] if before_td else None
            item["observed_removed"] = before_td is not None and after_td is None
            item["status"] = (
                "declared_removal_observed"
                if item["observed_removed"]
                else "mismatch_type_still_present_or_absent_before"
            )
        else:
            before_member = None
            after_member = None
            if before_td and member:
                before_member = next((m for m in before.methods_of(before_td["rid"]) if m["name"] == member), None)
            if after_td and member:
                after_member = next((m for m in after.methods_of(after_td["rid"]) if m["name"] == member), None)
            item["before_member_evidence"] = before_member["ev"] if before_member else None
            item["after_member_evidence"] = after_member["ev"] if after_member else None
            item["before_signature"] = before_member.get("canonical") if before_member else None
            item["observed_removed"] = before_member is not None and after_member is None
            item["status"] = (
                "declared_removal_observed"
                if item["observed_removed"]
                else "mismatch_member_still_present_or_absent_before"
            )
        checks.append(item)
    return checks


def is_public_evidence(model: AssemblyModel, ev: Optional[Dict[str, Any]]) -> bool:
    if not ev or ev["table"] != "TypeDef":
        return False
    td = model.type_defs.get(ev["row"])
    return bool(td and td["is_public"])


def mapping_semantic_name(m: Dict[str, Any]) -> str:
    key = m.get("semantic_key")
    if isinstance(key, list) and len(key) >= 2:
        namespace, name = key[0], key[1]
        return (namespace + "." + name) if namespace else str(name)
    return str(m.get("before_name") or m.get("after_name") or key)


def deleted_canonical(model: AssemblyModel, ev: Dict[str, Any]) -> Optional[str]:
    if ev["table"] == "MethodDef":
        row = model.methods.get(ev["row"])
        return row.get("canonical") if row else None
    if ev["table"] == "Field":
        row = model.fields.get(ev["row"])
        return row.get("type_canonical") if row else None
    return None


def find_declaration_for_deletion(
    declaration_checks: List[Dict[str, Any]],
    owner_name: Optional[str],
    member_name: Optional[str],
    group_kind: str,
    owner_type_name: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    for check in declaration_checks:
        if check.get("kind") != "declared_removal":
            continue
        if check.get("type") != owner_name:
            continue
        if group_kind == "method" and check.get("removal_kind") == "method" and check.get("member") == member_name:
            return {
                "declaration_source": check["declaration_source"],
                "basis": check.get("basis"),
                "status": check.get("status"),
            }
        if group_kind == "type" and check.get("removal_kind") == "type" and owner_type_name == check.get("type", "").rsplit(".", 1)[-1]:
            return {
                "declaration_source": check["declaration_source"],
                "basis": check.get("basis"),
                "status": check.get("status"),
            }
    return None


def token_reuse(before: AssemblyModel, after: AssemblyModel) -> List[Dict[str, Any]]:
    before_index = token_identity_index(before)
    after_index = token_identity_index(after)
    reuse = []
    for token, after_identity in sorted(after_index.items()):
        if token in before_index and before_index[token] != after_identity:
            reuse.append({
                "token": token,
                "before_identity": {"table": before_index[token][0], "semantic": before_index[token][1]},
                "after_identity": {"table": after_index[token][0], "semantic": after_index[token][1]},
                "interpretation": "same numeric token/rid reused by a different semantic row after compaction/reordering; token equality is not identity",
            })
    return reuse


def build_verdict(
    before: AssemblyModel,
    after: AssemblyModel,
    type_maps: List[Dict[str, Any]],
    member_findings: Dict[int, Dict[str, List[Dict[str, Any]]]],
    traces_after: List[Dict[str, Any]],
    declaration_checks: List[Dict[str, Any]],
    deleted_type_maps: List[Dict[str, Any]],
) -> Dict[str, Any]:
    public_maps = [m for m in type_maps if m["before"] and is_public_evidence(before, m["before"])]
    public_matched = [m for m in public_maps if m["status"].startswith("matched")]
    public_deleted = [m for m in public_maps if m["status"] == "deleted"]
    public_added = [m for m in type_maps if m["status"] == "added" and is_public_evidence(after, m["after"])]
    token_renumbered_types = [m for m in public_matched if m["token_changed"]]

    real_member_deletions: List[Dict[str, Any]] = []
    member_token_renumbers = 0
    generic_semantic_comparisons: List[Dict[str, Any]] = []
    for td_rid, groups in member_findings.items():
        td_before = before.type_defs.get(td_rid)
        owner_name = td_before["full_name"] if td_before else None
        for group_kind, records in groups.items():
            for rec in records:
                if rec["status"] == "deleted":
                    real_member_deletions.append({
                        "owner": owner_name,
                        "member_kind": rec.get("kind", group_kind),
                        "name": rec["before_name"],
                        "before": rec["before"],
                        "canonical_signature": deleted_canonical(before, rec["before"]),
                        "declaration": find_declaration_for_deletion(
                            declaration_checks, owner_name, rec["before_name"], rec.get("kind", group_kind)
                        ),
                    })
                elif rec["status"].startswith("matched") and rec.get("token_changed"):
                    member_token_renumbers += 1
                canonical = rec.get("canonical_signature") or ""
                if (
                    rec.get("kind") == "method"
                    and rec["status"].startswith("matched")
                    and rec.get("semantic_signature_equal")
                    and ("T#" in canonical or "M#" in canonical or "<" in canonical)
                ):
                    generic_semantic_comparisons.append({
                        "owner": owner_name,
                        "name": rec["before_name"],
                        "canonical_signature": canonical,
                        "raw_blob_before": rec.get("raw_blob_before"),
                        "raw_blob_after": rec.get("raw_blob_after"),
                        "before_token": rec["before"]["token"],
                        "after_token": rec["after"]["token"],
                        "blob_bytes_differ": rec.get("raw_blob_before") != rec.get("raw_blob_after"),
                        "semantic_equal": True,
                    })

    deleted_types = []
    for rec in deleted_type_maps:
        td_before = before.type_defs.get(rec["before"]["row"]) if rec.get("before") else None
        deleted_types.append({
            "name": mapping_semantic_name(rec),
            "before": rec["before"],
            "arity": td_before.get("generic_arity") if td_before else 0,
            "public": bool(td_before and td_before["is_public"]),
            "declaration": find_declaration_for_deletion(
                declaration_checks, mapping_semantic_name(rec), None, "type",
                owner_type_name=(td_before["name"] if td_before else None),
            ),
        })

    unproven = [
        {
            "member_ref": t["member_ref"],
            "class_identity": t["class_identity"],
            "signature": t["canonical_signature"],
            "resolution": t["resolution"],
            "call_sites": t["call_sites"],
        }
        for t in traces_after
        if t["resolution"].get("disposition") == "unproven"
    ]
    resolved_chains = [
        {
            "member_ref": t["member_ref"],
            "class_identity": t["class_identity"],
            "signature": t["canonical_signature"],
            "resolution": t["resolution"],
            "call_sites": t["call_sites"],
        }
        for t in traces_after
        if t["resolution"].get("status") == "resolved_to_role_assembly"
    ]

    public_type_semantic_change = bool(
        public_deleted or public_added or any(m["status"] == "signature_changed" for m in public_maps)
    )
    if not public_type_semantic_change and public_matched:
        headline = "public_types_semantically_unchanged_token_renumbered"
        answer = (
            "公开类型集合未发生语义变化：" + str(len(public_matched)) + " 个公开类型全部按 "
            "命名空间+名称+泛型元数 配对成功，两侧差异仅为 MetadataToken/RID 重排；其中 "
            + str(len(token_renumbered_types)) + " 个类型 token 改变，"
            + str(len(public_matched) - len(token_renumbered_types)) + " 个 token 不变。"
        )
    else:
        headline = "public_types_semantically_changed"
        answer = "公开类型存在语义级增删或签名变化，不能归因于 token 换号。"

    return {
        "headline": headline,
        "audit_question": "裁剪后的小程序集里，公开类型是真的变了，还是只是 token 换号？",
        "answer": answer,
        "public_type_counts": {"before": len(before.public_types()), "after": len(after.public_types())},
        "public_type_mappings": [
            {
                "semantic_name": mapping_semantic_name(m),
                "status": m["status"],
                "token_changed": m["token_changed"],
                "before": m["before"],
                "after": m["after"],
            }
            for m in sorted(public_maps, key=lambda x: (x["before"] or x["after"])["entry"])
        ],
        "deleted_types": deleted_types,
        "real_member_deletions": real_member_deletions,
        "member_token_renumber_count": member_token_renumbers,
        "generic_signature_semantic_comparisons": generic_semantic_comparisons,
        "resolved_reference_chains": resolved_chains,
        "unproven_external_members": unproven,
        "declaration_checks": declaration_checks,
        "co_occurrence": {
            "token_rearrangement_present": any(m["token_changed"] for m in type_maps) or member_token_renumbers > 0,
            "real_member_deletion_present": bool(real_member_deletions) or bool(deleted_types),
            "note": (
                "小程序集中 token 重排与真实成员/类型删去同时成立；"
                "前者出处是行位置/token 映射，后者出处是裁剪前行证据加调用方声明对账。"
            ),
        },
    }


def review_pair(
    before_path: str | Path,
    after_path: str | Path,
    declaration_path: Optional[str | Path] = None,
    ref_paths: Optional[Sequence[str | Path]] = None,
    before_role: str = "component_before",
    after_role: str = "component_after",
) -> Dict[str, Any]:
    before = AssemblyModel(before_path, role=before_role, label="before")
    after = AssemblyModel(after_path, role=after_role, label="after")
    declaration = load_declaration(declaration_path) if declaration_path else None
    registry = ReferenceRegistry()
    role_models: List[AssemblyModel] = []
    for ref_path in ref_paths or []:
        model = AssemblyModel(ref_path, role="contract", label="contract:" + Path(ref_path).name)
        role_models.append(model)
        registry.add(model, role="contract")
    try:
        type_maps = map_entities(before.type_defs, after.type_defs, type_semantic_key, "type")
        deleted_type_maps = [m for m in type_maps if m["status"] == "deleted"]
        member_findings: Dict[int, Dict[str, List[Dict[str, Any]]]] = {}
        for tmap in type_maps:
            if not tmap["status"].startswith("matched"):
                continue
            before_rid = tmap["before"]["row"]
            after_rid = tmap["after"]["row"]
            member_findings[before_rid] = compare_type_members(
                before.type_defs[before_rid], after.type_defs[after_rid], before, after
            )

        traces_after = trace_references(after, registry)
        traces_before = trace_references(before, registry)
        declaration_checks = crosscheck_declaration(declaration, before, after)
        verdict = build_verdict(
            before, after, type_maps, member_findings, traces_after, declaration_checks, deleted_type_maps
        )

        token_renumbering_evidence = [
            {
                "kind": m["kind"],
                "semantic_name": mapping_semantic_name(m),
                "before": m["before"],
                "after": m["after"],
                "token_changed": m["token_changed"],
            }
            for m in type_maps
            if m["status"].startswith("matched") and m["token_changed"]
        ]
        for td_rid, groups in member_findings.items():
            owner_name = before.type_defs.get(td_rid, {}).get("full_name")
            for records in groups.values():
                for rec in records:
                    if rec["status"].startswith("matched") and rec["token_changed"]:
                        token_renumbering_evidence.append({
                            "kind": rec["kind"],
                            "semantic_name": rec.get("before_name"),
                            "owner": owner_name,
                            "before": rec["before"],
                            "after": rec["after"],
                            "token_changed": True,
                        })

        report = {
            "schema": "dnfile.trim_review/v1",
            "analysis_mode": "static dnfile metadata review; assemblies are never loaded or executed",
            "dnfile_version": getattr(dnfile, "__version__", "unknown"),
            "inputs": {
                "before": {"path": str(before.path), "role": before.role, "sha256": before.sha256, "errors": before.errors},
                "after": {"path": str(after.path), "role": after.role, "sha256": after.sha256, "errors": after.errors},
                "declaration": {
                    "path": str(declaration.source_path) if declaration and declaration.source_path else None,
                    "caller": declaration.caller if declaration else None,
                    "target_assembly": declaration.target_assembly if declaration else None,
                },
                "role_assemblies": [
                    {"path": str(m.path), "role": m.role, "sha256": m.sha256, "errors": m.errors}
                    for m in role_models
                ],
            },
            "table_counts": {"before": before.table_counts, "after": after.table_counts},
            "type_row_order": {
                "before": [
                    {"rid": rid, "token": td["ev"]["token"], "name": td["full_name"], "arity": td["generic_arity"], "public": td["is_public"]}
                    for rid, td in sorted(before.type_defs.items())
                ],
                "after": [
                    {"rid": rid, "token": td["ev"]["token"], "name": td["full_name"], "arity": td["generic_arity"], "public": td["is_public"]}
                    for rid, td in sorted(after.type_defs.items())
                ],
            },
            "type_mappings": type_maps,
            "member_findings": {str(rid): groups for rid, groups in member_findings.items()},
            "token_renumbering_evidence": token_renumbering_evidence,
            "token_reuse": token_reuse(before, after),
            "reference_trace_after": traces_after,
            "reference_trace_before": traces_before,
            "declaration_checks": declaration_checks,
            "verdict": verdict,
            "errors": before.errors + after.errors + [e for m in role_models for e in m.errors],
        }
        return report
    finally:
        registry.close()
        before.close()
        after.close()


def fmt_ev(ev: Optional[Dict[str, Any]]) -> str:
    if not ev:
        return "-"
    offset = " file_offset=0x" + format(ev["file_offset"], "X") if ev.get("file_offset") is not None else ""
    label = "[" + ev["label"] + "] " if ev.get("label") else ""
    return label + ev["entry"] + " token=" + str(ev.get("token")) + offset


def render_text_report(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    add = lines.append
    inputs = report["inputs"]
    add("# 离线裁剪元数据复核报告 (dnfile.trim_review)")
    add("")
    add("模式: " + report["analysis_mode"])
    add("dnfile: " + str(report["dnfile_version"]))
    add("")
    add("## 输入与程序集角色")
    add("- 裁剪前 (component_before): " + inputs["before"]["path"])
    add("  sha256=" + inputs["before"]["sha256"])
    add("- 裁剪后/小程序集 (component_after): " + inputs["after"]["path"])
    add("  sha256=" + inputs["after"]["sha256"])
    decl = inputs.get("declaration") or {}
    if decl.get("path"):
        caller = (decl.get("caller") or {}).get("name", "?")
        add("- 调用方裁剪声明: " + decl["path"] + " (caller=" + str(caller) + ", target=" + str(decl.get("target_assembly")) + ")")
    for role_file in inputs.get("role_assemblies", []):
        add("- 角色程序集 (contract): " + role_file["path"] + " sha256=" + role_file["sha256"][:16] + "...")
    add("")
    verdict = report["verdict"]
    add("## 审计结论")
    add("- 判定: " + verdict["headline"])
    add("- " + verdict["answer"])
    co = verdict["co_occurrence"]
    add("- 同现核对: token 重排=" + str(co["token_rearrangement_present"]) + "; 真实删去=" + str(co["real_member_deletion_present"]))
    add("  " + co["note"])
    add("")
    add("## 公开类型逐对核对（语义匹配，token 仅作出处）")
    for item in verdict["public_type_mappings"]:
        flag = "TOKEN 重排" if item["token_changed"] else "token 不变"
        add("- " + item["semantic_name"] + " [" + item["status"] + "/" + flag + "]")
        add("    before: " + fmt_ev(item["before"]))
        add("    after : " + fmt_ev(item["after"]))
    add("")
    add("## 出处 A：token 重排（行位置变化，语义同一）")
    evidence_list = report["token_renumbering_evidence"]
    for ev_item in evidence_list[:46]:
        owner = ev_item.get("owner") + "::" if ev_item.get("owner") else ""
        add("- [" + ev_item["kind"] + "] " + owner + str(ev_item.get("semantic_name")))
        add("    before: " + fmt_ev(ev_item["before"]))
        add("    after : " + fmt_ev(ev_item["after"]))
    if len(evidence_list) > 46:
        add("  ... 其余 " + str(len(evidence_list) - 46) + " 条见 evidence JSON")
    add("")
    add("## token 数值复用（同号不同行，禁止按 token 判同一）")
    for reuse in report["token_reuse"]:
        add(
            "- " + reuse["token"]
            + ": before=" + reuse["before_identity"]["table"] + ":" + reuse["before_identity"]["semantic"]
            + " -> after=" + reuse["after_identity"]["table"] + ":" + reuse["after_identity"]["semantic"]
        )
    add("")
    add("## 出处 B：真实删去（语义缺失 + 裁剪声明对账）")
    for dtype in verdict.get("deleted_types", []):
        add("- [type" + (" public" if dtype["public"] else " non-public") + "] " + dtype["name"])
        add("    裁剪前出处: " + fmt_ev(dtype["before"]))
        decl_ref = dtype.get("declaration") or {}
        add("    裁剪声明: " + str(decl_ref.get("declaration_source")) + " status=" + str(decl_ref.get("status")) + " basis=" + str(decl_ref.get("basis")))
    for deletion in verdict["real_member_deletions"]:
        add("- [" + deletion["member_kind"] + "] " + str(deletion["owner"]) + "::" + str(deletion["name"]))
        add("    裁剪前出处: " + fmt_ev(deletion["before"]))
        add("    语义签名: " + str(deletion.get("canonical_signature")))
        decl_ref = deletion.get("declaration") or {}
        add("    裁剪声明: " + str(decl_ref.get("declaration_source")) + " status=" + str(decl_ref.get("status")) + " basis=" + str(decl_ref.get("basis")))
    add("")
    add("## 共享泛型签名语义比较（blob 字节可不同，语义树相等）")
    for gen in verdict["generic_signature_semantic_comparisons"]:
        add("- " + str(gen["owner"]) + "::" + str(gen["name"]) + " 语义签名: " + str(gen["canonical_signature"]))
        add("    blob before: " + str(gen["raw_blob_before"]) + "  (" + str(gen["before_token"]) + ")")
        add("    blob after : " + str(gen["raw_blob_after"]) + "  (" + str(gen["after_token"]) + ")")
        add("    结论: semantic_equal=" + str(gen["semantic_equal"]) + " blob_bytes_differ=" + str(gen["blob_bytes_differ"]))
    add("")
    add("## 引用回查（按程序集角色）")
    for chain in verdict["resolved_reference_chains"]:
        res = chain["resolution"]
        add("- [已解析/" + str(res.get("role")) + "] " + str(chain["class_identity"]) + "::" + chain["member_ref"]["entry"] + " " + str(chain.get("signature")))
        add("    引用行: " + fmt_ev(chain["member_ref"]))
        add("    目标: " + fmt_ev(res.get("target_member")) + " (owner " + fmt_ev(res.get("target_owner")) + ") match=" + str(res.get("match_basis")))
        for site in chain.get("call_sites", []):
            add("    调用点: " + str(site["opcode"]) + " " + str(site["call_token"]) + " @IL RVA 0x" + format(site["il_rva"], "X") + " from " + fmt_ev(site["caller_method"]))
    for unproven in verdict["unproven_external_members"]:
        res = unproven["resolution"]
        add("- [未证/" + str(res.get("status")) + "] " + str(unproven["class_identity"]) + "::" + unproven["member_ref"]["entry"] + " " + str(unproven.get("signature")))
        add("    引用行: " + fmt_ev(unproven["member_ref"]))
        add("    处置: " + str(res.get("disposition")) + "；" + str(res.get("note", "")))
        for site in unproven.get("call_sites", []):
            add("    调用点: " + str(site["opcode"]) + " " + str(site["call_token"]) + " @IL RVA 0x" + format(site["il_rva"], "X") + " from " + fmt_ev(site["caller_method"]))
    add("")
    add("## 调用方裁剪声明对账")
    for check in report["declaration_checks"]:
        if check.get("kind") == "root":
            add(
                "- ROOT " + str(check["type"])
                + " (" + str(check.get("preserve") or "members") + ") type_status="
                + str(check["type_status"]) + " src=" + str(check["declaration_source"])
            )
            for mc in check["members"]:
                add("    - " + str(mc["member"]) + ": " + str(mc["status"]) + " " + fmt_ev(mc.get("after_evidence")))
        else:
            add("- REMOVAL [" + str(check.get("removal_kind")) + "] " + str(check["type"]) + "::" + str(check.get("member") or "") + " status=" + str(check["status"]))
            add("    before: " + fmt_ev(check.get("before_member_evidence") or check.get("before_evidence") or check.get("before_type")))
            if check.get("after_member_evidence"):
                add("    after : " + fmt_ev(check.get("after_member_evidence")))
            elif check.get("removal_kind") == "method":
                add("    after : <no semantic member in small assembly>; owner type still present: " + fmt_ev(check.get("after_type")))
            else:
                add("    after : " + fmt_ev(check.get("after_evidence") or check.get("after_type")))
            add("    src: " + str(check["declaration_source"]) + " basis=" + str(check.get("basis")))
    add("")
    if report.get("errors"):
        add("## 解析错误")
        for error in report["errors"]:
            add("- " + str(error))
        add("")
    return NL.join(lines) + NL


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Offline before/after .NET trimming metadata review")
    parser.add_argument("--before", required=True)
    parser.add_argument("--after", required=True)
    parser.add_argument("--declaration")
    parser.add_argument("--ref", action="append", default=[], help="role/contract assembly (repeatable)")
    parser.add_argument("--json-out")
    parser.add_argument("--text-out")
    args = parser.parse_args(argv)
    report = review_pair(args.before, args.after, args.declaration, args.ref)
    text = render_text_report(report)
    if args.text_out:
        Path(args.text_out).write_text(text, encoding="utf-8")
    else:
        print(text)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if not report.get("errors") else 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
