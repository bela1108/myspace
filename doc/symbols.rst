:mod:`macholib.symbols` --- Read-only symbol observations and comparisons
==========================================================================

.. module:: macholib.symbols
   :synopsis: Read-only symbol observations and comparisons

The :mod:`macholib.symbols` module exposes lightweight, read-only queries
for Mach-O symbol tables.  Every observation keeps its slice, symbol index,
record offset, name offset and section index so the record can be looked up
again in the original file.

.. function:: read_symbol_slices(source)

   Return a list of :class:`SymbolSlice` values, one for each slice in a
   Mach-O path, :class:`~macholib.MachO.MachO` object or header.

.. function:: observe_symbols(source[, header])

   Return a list of :class:`SymbolObservation` values.  The optional
   *header* limits the result to one slice.

.. function:: compare_symbols(old, new[, openfile])

   Compare symbols from two artifacts.  Slices are matched by CPU type and
   subtype; a symbol from one slice is never used as evidence for a
   same-named symbol in another slice.

   The result is a :class:`SymbolComparison`.  Results are grouped by:

   * ``changed``: the symbol exists in both slices but a field differs.
   * ``stripped``: the symbol exists only in the original artifact and the
     other slice has no usable symbol table for that symbol.
   * ``incomplete``: a slice or symbol provenance cannot be resolved.  Do
     not treat this as a change or as a removed symbol.
   * ``added`` / ``removed`` / ``unchanged``: ordinary set and field
     differences.

.. class:: SymbolObservation

   Mapping-like object with the fields ``name``, ``arch``, ``symbol_index``,
   ``record_offset``, ``name_offset``, ``slice_offset``, ``section``,
   ``symbol_class``, ``provenance_ok`` and the raw ``nlist`` fields
   ``n_type``, ``n_sect``, ``n_desc`` and ``n_value``.

.. class:: SymbolSlice

   Mapping-like object describing one slice, including ``is_stripped``,
   ``has_symtab``, ``provenance_issues`` and its ``observations``.

.. class:: SymbolComparison

   Iterable collection of comparison entries.  Use ``comparison.changed``,
   ``comparison.stripped``, ``comparison.incomplete`` or
   ``comparison.by_status(status)`` to select entries.  Each entry has
   ``old_location``/``new_location`` (and the direct
   ``old_record_offset``/``new_record_offset`` fields) for traceability.
