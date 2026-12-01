# -*- coding: utf-8 -*-
import struct

from dnfile import mdtable
from dnfile.stream import BlobHeap, StringsHeap
from dnfile.attributes import AttributeProvenance, attribute_report, resolve_attribute_origin


class _FakeStreamStruct:
    # minimal stand-in for the stream-list entry structure used by heaps
    def __init__(self, name=b"#Strings", offset=0):
        self.Name = name
        self.Offset = offset
        self.Size = 0

    def sizeof(self):
        return 12


class _FakeMetaDataTables:
    # minimal stand-in for the MetaDataTables stream object that
    # ClrMetaDataTable expects during construction
    def __init__(self):
        self.rva = 0
        self.tables_list = []

    def sizeof(self):
        return 1 << 20


def _build_strings_heap(values):
    data = bytearray(b"\x00")
    offsets = {}
    for value in values:
        offsets[value] = len(data)
        data.extend(value.encode("utf-8") + b"\x00")
    heap = StringsHeap(0, _FakeStreamStruct(), bytes(data))
    return heap, offsets


def _make_table(row_class, rowcounts, strings, blob, mdtables, data):
    table = row_class(rowcounts, False, 2, 2, 2, strings, None, blob, mdtables)
    table.parse_rows(0, data)
    return table


def _build_fixture_tables():
    """Build in-memory metadata tables with:

    * two constructors with the same name (".ctor"): MethodDef row 1 and
      MethodDef row 2, the latter declaring a lookalike
      "System.Security.Permissions.SecurityPermissionAttribute" type defined
      by the current module,
    * one MemberRef ".ctor" for the lookalike's namesake in mscorlib,
    * one custom attribute whose constructor reference cannot be resolved
      (MemberRef row index out of range).
    """
    strings, off = _build_strings_heap(
        [
            "fixture.exe",
            "C",
            "SecurityPermissionAttribute",
            "System.Security.Permissions",
            ".ctor",
            "fixture",
            "mscorlib",
        ]
    )
    blob = BlobHeap(0, _FakeStreamStruct(b"#Blob"), b"\x00")
    mdtables = _FakeMetaDataTables()

    rowcounts = [0] * 64
    rowcounts[0] = 1   # Module
    rowcounts[1] = 1   # TypeRef
    rowcounts[2] = 2   # TypeDef
    rowcounts[6] = 2   # MethodDef
    rowcounts[10] = 1  # MemberRef
    rowcounts[12] = 3  # CustomAttribute
    rowcounts[32] = 1  # Assembly
    rowcounts[35] = 1  # AssemblyRef

    # coded index tags
    has_ca_typedef = 3
    has_ca_assembly = 14
    ca_type_methoddef = 2
    ca_type_memberref = 3
    scope_assemblyref = 2
    memberrefparent_typeref = 1

    def has_ca(row_index, tag):
        return (row_index << 5) | tag

    def ca_type(row_index, tag):
        return (row_index << 3) | tag

    tables_data = [
        # Module: Generation, Name, Mvid, EncId, EncBaseId
        (mdtable.Module, struct.pack("<HHHHH", 0, off["fixture.exe"], 0, 0, 0)),
        # TypeRef: ResolutionScope=AssemblyRef(1), TypeName, TypeNamespace
        (
            mdtable.TypeRef,
            struct.pack(
                "<HHH",
                (1 << 2) | scope_assemblyref,
                off["SecurityPermissionAttribute"],
                off["System.Security.Permissions"],
            ),
        ),
        # TypeDef x2: Flags, TypeName, TypeNamespace, Extends, FieldList, MethodList
        (
            mdtable.TypeDef,
            struct.pack("<IHHHHH", 0, off["C"], 0, 0, 1, 1)
            + struct.pack(
                "<IHHHHH",
                0,
                off["SecurityPermissionAttribute"],
                off["System.Security.Permissions"],
                0,
                1,
                2,
            ),
        ),
        # MethodDef x2: two constructors with the same name
        (
            mdtable.MethodDef,
            struct.pack("<IHHHHH", 0, 0, 0, off[".ctor"], 0, 1)
            + struct.pack("<IHHHHH", 0, 0, 0, off[".ctor"], 0, 1),
        ),
        # MemberRef: Class=TypeRef(1), Name=".ctor", Signature
        (
            mdtable.MemberRef,
            struct.pack("<HHH", (1 << 3) | memberrefparent_typeref, off[".ctor"], 0),
        ),
        # CustomAttribute x3: Parent, Type, Value
        (
            mdtable.CustomAttribute,
            # external attribute, applied to TypeDef(1)
            struct.pack("<HHH", has_ca(1, has_ca_typedef), ca_type(1, ca_type_memberref), 0)
            # module-defined attribute, applied to TypeDef(1)
            + struct.pack("<HHH", has_ca(1, has_ca_typedef), ca_type(2, ca_type_methoddef), 0)
            # unresolvable constructor reference, applied to Assembly(1)
            + struct.pack("<HHH", has_ca(1, has_ca_assembly), ca_type(15, ca_type_memberref), 0),
        ),
        # Assembly: HashAlgId, versions, Flags, PublicKey, Name, Culture
        (mdtable.Assembly, struct.pack("<IHHHHIHHH", 0, 0, 0, 0, 0, 0, 0, off["fixture"], 0)),
        # AssemblyRef: versions, Flags, PublicKey, Name, Culture, HashValue
        (mdtable.AssemblyRef, struct.pack("<HHHHIHHHH", 0, 0, 0, 0, 0, 0, off["mscorlib"], 0, 0)),
    ]

    tables = []
    for table_class, data in tables_data:
        table = _make_table(table_class, rowcounts, strings, blob, mdtables, data)
        tables.append(table)
        mdtables.tables_list.append(table)
    for table in tables:
        table.parse(tables)
    return tables, mdtables


def test_report_preserves_parent_and_scope():
    tables, mdtables = _build_fixture_tables()

    report = attribute_report(mdtables)
    assert len(report) == 3

    external, module_defined, name_only = report

    # the external attribute resolves through MemberRef -> TypeRef -> AssemblyRef
    assert external.provenance is AttributeProvenance.EXTERNAL_REFERENCE
    assert external.type_name == "SecurityPermissionAttribute"
    assert external.full_type_name == "System.Security.Permissions.SecurityPermissionAttribute"
    assert external.constructor_name == ".ctor"
    assert external.scope_table == "AssemblyRef"
    assert external.scope_name == "mscorlib"
    # the report preserves the real parent object
    typedef_table = [t for t in tables if t.name == "TypeDef"][0]
    assert external.parent is typedef_table.get_with_row_index(1)
    assert external.parent_table == "TypeDef"
    assert external.parent_row_index == 1

    # the module-defined attribute resolves to the second same-named constructor
    methoddef_table = [t for t in tables if t.name == "MethodDef"][0]
    assert module_defined.provenance is AttributeProvenance.MODULE_DEFINED
    assert module_defined.constructor is methoddef_table.get_with_row_index(2)
    assert module_defined.constructor_name == ".ctor"
    assert module_defined.type_name == "SecurityPermissionAttribute"
    assert module_defined.type_namespace == "System.Security.Permissions"
    assert module_defined.scope_table == "Module"
    assert module_defined.scope_name == "fixture.exe"
    assert module_defined.parent is typedef_table.get_with_row_index(1)

    # the unresolvable attribute falls back to name-only, but the report
    # still preserves its real parent object
    assembly_table = [t for t in tables if t.name == "Assembly"][0]
    assert name_only.provenance is AttributeProvenance.NAME_ONLY
    assert name_only.constructor is None
    assert name_only.type_name is None
    assert name_only.scope is None
    assert name_only.parent is assembly_table.get_with_row_index(1)
    assert name_only.parent_table == "Assembly"
    assert name_only.parent_row_index == 1


def test_same_named_constructors_are_distinguished():
    tables, mdtables = _build_fixture_tables()

    report = attribute_report(mdtables)
    external, module_defined, _ = report

    # both constructors are named ".ctor" and both attribute types are named
    # "SecurityPermissionAttribute", but the provenance tells the publishers
    # apart: one comes from mscorlib, the other is defined by this module.
    assert external.constructor_name == module_defined.constructor_name == ".ctor"
    assert external.type_name == module_defined.type_name == "SecurityPermissionAttribute"
    assert external.constructor is not module_defined.constructor
    assert external.scope_name == "mscorlib"
    assert module_defined.scope_name == "fixture.exe"

    # a name-only query would conflate the two; the report keeps them distinct
    matches = report.query(name="SecurityPermissionAttribute")
    assert len(matches) == 2
    assert {m.provenance for m in matches} == {
        AttributeProvenance.EXTERNAL_REFERENCE,
        AttributeProvenance.MODULE_DEFINED,
    }


def test_query_by_provenance_and_full_name():
    tables, mdtables = _build_fixture_tables()

    report = attribute_report(mdtables)

    name_only = report.by_provenance(AttributeProvenance.NAME_ONLY)
    assert len(name_only) == 1
    assert name_only[0].parent_table == "Assembly"

    full_name = "System.Security.Permissions.SecurityPermissionAttribute"
    matches = report.query(name=full_name, provenance=AttributeProvenance.EXTERNAL_REFERENCE)
    assert len(matches) == 1
    assert matches[0].scope_name == "mscorlib"

    # unresolvable attributes never match a name query
    assert all(m.type_name is not None for m in report.query(name="SecurityPermissionAttribute"))


def test_resolve_single_row_without_tables():
    tables, mdtables = _build_fixture_tables()
    custom_attribute_table = [t for t in tables if t.name == "CustomAttribute"][0]

    # resolution works row-centric, without the table list; the module scope
    # and declaring type are simply left unresolved
    origin = resolve_attribute_origin(custom_attribute_table.get_with_row_index(2))
    assert origin.provenance is AttributeProvenance.MODULE_DEFINED
    assert origin.constructor_name == ".ctor"
    assert origin.type_name is None
    assert origin.scope is None
    assert origin.parent_table == "TypeDef"


def test_report_accepts_table_list_source():
    tables, mdtables = _build_fixture_tables()

    report = attribute_report(tables)
    assert len(report) == 3
    assert [o.provenance for o in report] == [
        AttributeProvenance.EXTERNAL_REFERENCE,
        AttributeProvenance.MODULE_DEFINED,
        AttributeProvenance.NAME_ONLY,
    ]


def test_report_without_custom_attributes():
    assert attribute_report(None) == []
    assert attribute_report([]) == []
