# -*- coding: utf-8 -*-
"""
.NET Custom Attribute provenance tracking.

Forensics workflows often match custom attributes (e.g. security permission
attributes) by name alone.  That is unreliable: a module may define its own
type with the very same name as a well-known library attribute, and a naive
name match would then misidentify the publisher of the attribute.

This module resolves each CustomAttribute table row back to its constructor
and records *where* the constructor comes from:

* MODULE_DEFINED        the constructor is a MethodDef in the current
                        module, i.e. the attribute type is defined by the
                        parsed file itself.
* EXTERNAL_REFERENCE    the constructor is a MemberRef that resolves
                        through a TypeRef to an external scope (AssemblyRef
                        or ModuleRef), i.e. the attribute type is supplied
                        by another assembly or module.
* NAME_ONLY             the constructor reference cannot be resolved from
                        the metadata of the parsed file, so only a name (if
                        any) is known and the publisher cannot be trusted.

All resolution is purely static: it only follows indexes within the metadata
tables of the parsed file and never loads any assembly.

Copyright (c) 2020-2024 MalwareFrank
"""

import enum
import logging
from typing import TYPE_CHECKING, Any, Iterator, List, Optional, Sequence

if TYPE_CHECKING:
    from .base import CodedIndex, MDTableIndex, MDTableRow
    from .mdtable import CustomAttributeRow


logger = logging.getLogger(__name__)


class AttributeProvenance(enum.Enum):
    """Where the constructor of a custom attribute comes from."""

    # the attribute constructor is defined by the current module.
    MODULE_DEFINED = "module-defined"
    # the attribute constructor is resolved through an external reference
    # (e.g. MemberRef -> TypeRef -> AssemblyRef).
    EXTERNAL_REFERENCE = "external-reference"
    # the attribute constructor reference cannot be resolved; only a name
    # (if anything) is known, so the publisher cannot be determined.
    NAME_ONLY = "name-only"


class AttributeOrigin:
    """Provenance record for a single CustomAttribute row.

    Attributes:
        attribute           the CustomAttributeRow this record describes.
        provenance          AttributeProvenance of the attribute constructor.
        parent              the real parent row object the attribute is
                            attached to, or None if it cannot be resolved.
        parent_table        name of the metadata table of the parent row.
        parent_row_index    1-based row index of the parent row.
        constructor         the MethodDefRow or MemberRefRow of the attribute
                            constructor, or None if it cannot be resolved.
        constructor_name    name of the constructor method, if known.
        type_name           name of the attribute type, if known.
        type_namespace      namespace of the attribute type, if known.
        scope               the row object of the resolution scope (e.g. an
                            AssemblyRefRow for an external reference, or the
                            ModuleRow for a module-defined attribute), or
                            None if it cannot be resolved.
        scope_table         name of the metadata table of the scope row.
        scope_name          name of the resolution scope (e.g. the referenced
                            assembly name), if known.
    """

    def __init__(self, attribute: "CustomAttributeRow"):
        self.attribute: "CustomAttributeRow" = attribute
        self.provenance: AttributeProvenance = AttributeProvenance.NAME_ONLY
        self.parent: Optional["MDTableRow"] = None
        self.parent_table: Optional[str] = None
        self.parent_row_index: Optional[int] = None
        self.constructor: Optional["MDTableRow"] = None
        self.constructor_name: Optional[str] = None
        self.type_name: Optional[str] = None
        self.type_namespace: Optional[str] = None
        self.scope: Optional["MDTableRow"] = None
        self.scope_table: Optional[str] = None
        self.scope_name: Optional[str] = None

    @property
    def full_type_name(self) -> Optional[str]:
        """Namespace-qualified attribute type name, if known."""
        if self.type_name is None:
            return None
        if self.type_namespace:
            return self.type_namespace + "." + self.type_name
        return self.type_name

    def __repr__(self):
        return (
            f"{self.__class__.__name__}(provenance={self.provenance.value!r}, "
            f"type={self.full_type_name!r}, scope={self.scope_name!r}, "
            f"parent={self.parent_table!r}:{self.parent_row_index!r})"
        )


class AttributeReport(List[AttributeOrigin]):
    """A list of AttributeOrigin records with query helpers.

    Queries only inspect metadata already parsed from the file; they never
    load any assembly.
    """

    def query(
        self,
        name: Optional[str] = None,
        provenance: Optional[AttributeProvenance] = None,
    ) -> "AttributeReport":
        """Return the records matching the given attribute type name and/or provenance.

        "name" matches either the simple type name or the namespace-qualified
        type name.  Records whose type name cannot be resolved (NAME_ONLY)
        never match a name query.
        """
        results = AttributeReport()
        for origin in self:
            if provenance is not None and origin.provenance is not provenance:
                continue
            if name is not None and name not in (origin.type_name, origin.full_type_name):
                continue
            results.append(origin)
        return results

    def by_provenance(self, provenance: AttributeProvenance) -> "AttributeReport":
        """Return the records with the given provenance."""
        return self.query(provenance=provenance)


def _safe_index_row(index: Optional["MDTableIndex"]) -> Optional["MDTableRow"]:
    """Fetch the row referenced by a (coded) table index, or None.

    Row indexes in a .NET file are 1-based; 0 means nil.  A malformed or
    unresolvable reference (nil, missing table, out-of-range index) yields
    None instead of raising.
    """
    if index is None or index.table is None:
        return None
    row_index = index.row_index
    if row_index is None or row_index < 1:
        return None
    try:
        return index.table.get_with_row_index(row_index)
    except (IndexError, TypeError):
        return None


def _as_str(value: Any) -> Optional[str]:
    """Normalize a heap string value to a plain str, or None.

    Row string attributes are usually HeapItemString objects; on invalid
    encodings they may be bytes instead.
    """
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    item_value = getattr(value, "value", None)
    if isinstance(item_value, str):
        return item_value
    return str(value)


def _find_table(tables: Optional[Sequence[Any]], name: str):
    if not tables:
        return None
    for table in tables:
        if getattr(table, "name", None) == name:
            return table
    return None


def _module_row(tables: Optional[Sequence[Any]]) -> Optional["MDTableRow"]:
    table = _find_table(tables, "Module")
    if table is None:
        return None
    try:
        return table.get_with_row_index(1)
    except (IndexError, TypeError):
        return None


def _set_module_scope(origin: AttributeOrigin, tables: Optional[Sequence[Any]]):
    module = _module_row(tables)
    if module is not None:
        origin.scope = module
        origin.scope_table = "Module"
        origin.scope_name = _as_str(getattr(module, "Name", None))


def _find_declaring_typedef(
    constructor_index: "CodedIndex",
    tables: Optional[Sequence[Any]],
) -> Optional["MDTableRow"]:
    """Find the TypeDef row whose MethodList contains the given constructor."""
    typedef_table = _find_table(tables, "TypeDef")
    if typedef_table is None:
        return None
    for typedef in typedef_table.rows:
        if typedef is None:
            continue
        for method_index in getattr(typedef, "MethodList", None) or []:
            if method_index.row_index == constructor_index.row_index:
                return typedef
    return None


def _resolve_scope_chain(typeref: "MDTableRow") -> Optional["MDTableRow"]:
    """Follow the ResolutionScope chain of a TypeRef to its terminal scope row.

    Nested types have a ResolutionScope that points to another TypeRef; the
    chain is followed until a Module, ModuleRef, or AssemblyRef row is
    reached.  Returns None if the chain cannot be resolved.
    """
    seen = set()
    row = typeref
    while True:
        scope_index = getattr(row, "ResolutionScope", None)
        target = _safe_index_row(scope_index)
        if target is None or scope_index is None or scope_index.table is None:
            return None
        if scope_index.table.name != "TypeRef":
            return target
        if id(target) in seen:
            logger.warning("resolution scope cycle detected")
            return None
        seen.add(id(target))
        row = target


def _find_scope_table(tables: Optional[Sequence[Any]], scope_row: "MDTableRow") -> Optional[str]:
    """Identify the metadata table a scope row belongs to, by identity."""
    if not tables:
        return None
    for table in tables:
        rows = getattr(table, "rows", None)
        if not rows:
            continue
        for row in rows:
            if row is scope_row:
                return getattr(table, "name", None)
    return None


def _resolve_memberref(
    origin: AttributeOrigin,
    constructor: "MDTableRow",
    tables: Optional[Sequence[Any]],
):
    """Resolve the declaring type and scope of a MemberRef constructor."""
    class_index = getattr(constructor, "Class", None)
    class_row = _safe_index_row(class_index)
    if class_index is None or class_index.table is None or class_row is None:
        # the declaring type reference cannot be resolved.
        origin.provenance = AttributeProvenance.NAME_ONLY
        return

    class_table_name = class_index.table.name

    if class_table_name == "TypeRef":
        origin.type_name = _as_str(getattr(class_row, "TypeName", None))
        origin.type_namespace = _as_str(getattr(class_row, "TypeNamespace", None))
        scope_row = _resolve_scope_chain(class_row)
        if scope_row is None:
            origin.provenance = AttributeProvenance.NAME_ONLY
            return
        origin.scope = scope_row
        origin.scope_name = _as_str(getattr(scope_row, "Name", None))
        # find the terminal scope table name from the resolved row's chain
        scope_table = _find_scope_table(tables, scope_row)
        origin.scope_table = scope_table
        if scope_table in ("AssemblyRef", "ModuleRef"):
            origin.provenance = AttributeProvenance.EXTERNAL_REFERENCE
        elif scope_table == "Module":
            # the referenced type is defined by the current module.
            origin.provenance = AttributeProvenance.MODULE_DEFINED
        else:
            origin.provenance = AttributeProvenance.NAME_ONLY
    elif class_table_name == "TypeDef":
        # the referenced type is defined by the current module.
        origin.provenance = AttributeProvenance.MODULE_DEFINED
        origin.type_name = _as_str(getattr(class_row, "TypeName", None))
        origin.type_namespace = _as_str(getattr(class_row, "TypeNamespace", None))
        _set_module_scope(origin, tables)
    elif class_table_name == "ModuleRef":
        # the referenced type lives in another module of the same assembly.
        origin.provenance = AttributeProvenance.EXTERNAL_REFERENCE
        origin.scope = class_row
        origin.scope_table = "ModuleRef"
        origin.scope_name = _as_str(getattr(class_row, "Name", None))
    elif class_table_name == "MethodDef":
        # vararg-style reference into the current module's MethodDef table.
        origin.provenance = AttributeProvenance.MODULE_DEFINED
        _set_module_scope(origin, tables)
    else:
        # e.g. TypeSpec: the underlying type is only described by a
        # signature blob, which cannot be resolved to a publisher here.
        origin.provenance = AttributeProvenance.NAME_ONLY


def resolve_attribute_origin(
    attribute: "CustomAttributeRow",
    tables: Optional[Sequence[Any]] = None,
) -> AttributeOrigin:
    """Resolve the provenance of a single CustomAttribute row.

    "tables", when given, is the list of metadata tables of the parsed file
    and is used to enrich the record (declaring type and module scope).
    Resolution is purely static and never loads any assembly.
    """
    origin = AttributeOrigin(attribute)

    # preserve the real parent object the attribute is attached to.
    parent_index = getattr(attribute, "Parent", None)
    if parent_index is not None:
        origin.parent_row_index = parent_index.row_index
        if parent_index.table is not None:
            origin.parent_table = parent_index.table.name
        origin.parent = _safe_index_row(parent_index)

    # resolve the attribute constructor reference.
    type_index = getattr(attribute, "Type", None)
    constructor = _safe_index_row(type_index)
    if type_index is None or type_index.table is None or constructor is None:
        # the constructor reference cannot be resolved; anything else would
        # be a name-only guess.
        origin.provenance = AttributeProvenance.NAME_ONLY
        return origin

    origin.constructor = constructor
    origin.constructor_name = _as_str(getattr(constructor, "Name", None))

    constructor_table_name = type_index.table.name
    if constructor_table_name == "MethodDef":
        # the attribute constructor is defined by the current module.
        origin.provenance = AttributeProvenance.MODULE_DEFINED
        typedef = _find_declaring_typedef(type_index, tables)
        if typedef is not None:
            origin.type_name = _as_str(getattr(typedef, "TypeName", None))
            origin.type_namespace = _as_str(getattr(typedef, "TypeNamespace", None))
        _set_module_scope(origin, tables)
    elif constructor_table_name == "MemberRef":
        _resolve_memberref(origin, constructor, tables)
    else:
        origin.provenance = AttributeProvenance.NAME_ONLY

    return origin


def _coerce_tables(source: Any) -> List[Any]:
    """Extract the metadata table list from a dnPE, MetaDataTables, or table list."""
    if source is None:
        return []
    # a MetaDataTables stream (or any object exposing tables_list).
    tables_list = getattr(source, "tables_list", None)
    if tables_list is not None:
        return list(tables_list)
    # a dnPE object.
    net = getattr(source, "net", None)
    if net is not None:
        mdtables = getattr(net, "mdtables", None)
        if mdtables is not None:
            return list(getattr(mdtables, "tables_list", None) or [])
        return []
    # otherwise assume it is already an iterable of tables.
    return list(source)


def iter_attribute_origins(source: Any) -> Iterator[AttributeOrigin]:
    """Yield an AttributeOrigin for each row of the CustomAttribute table.

    "source" may be a dnPE object, a MetaDataTables stream, or a list of
    metadata tables.  Resolution is purely static and never loads any
    assembly.
    """
    tables = _coerce_tables(source)
    custom_attribute_table = _find_table(tables, "CustomAttribute")
    if custom_attribute_table is None:
        return
    for row in custom_attribute_table.rows:
        if row is None:
            continue
        yield resolve_attribute_origin(row, tables)


def attribute_report(source: Any) -> AttributeReport:
    """Build an AttributeReport for the given dnPE, MetaDataTables, or table list.

    Each record preserves the real parent object of the attribute and the
    resolution scope of its constructor.  The report is built purely from
    static metadata and never loads any assembly.
    """
    return AttributeReport(iter_attribute_origins(source))
