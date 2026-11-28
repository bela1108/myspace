:mod:`macholib.SymbolTable` --- Class to read the symbol table from a Mach-O header
===================================================================================

.. module:: macholib.SymbolTable
   :synopsis: Class to read the symbol table from a Mach-O header

This module is deprecated because it is not by the author
and likely contains bugs. It also does not work for 64-bit binaries.

.. class:: SymbolTable(macho[, openfile])

   Reads the SymbolTable for the given Mach-O object.

   The option argument *openfile* specifies the
   function to use to open the file, defaulting to
   the builtin :func:`open` function.

   .. warning:: As far as we know this class is not used
      by any user of the modulegraph package, and the code
      has not been updated after the initial implementation.

      The end result of this is that the code does not
      support 64-bit code at all and likely doesn't work
      properly for 32-bit code as well.

Public interface audit
----------------------

.. method:: SymbolTable.audit_public_interface([approved])

   Returns a :class:`macholib.SymbolTable.PublicInterfaceAudit` for the
   architecture of this symbol table.  Only linkable exports are credited;
   local symbols, debugging symbols (``N_STAB``), private externals, and
   undefined imports are reported separately and are never counted as public
   entry points.

   Indirect (``N_INDR``) entries and separate names at the same address share
   one :class:`macholib.SymbolTable.SymbolDefinition`.  The alias entry's
   ``definition`` and ``resolved_name`` show the definition that is actually
   shared.  Entries whose target cannot be resolved are placed in the
   audit's ``review`` list rather than being counted.

   The *approved* argument is an optional iterable of public names that
   partners are allowed to link.  When given, only approved entries are
   included in ``count`` and approved names without a verified public
   definition are added to ``review``.

.. function:: audit_public_interface(nlists, strtab=None, approved=None,
      architecture=None)

   Module-level form of the audit for callers that already have an ``nlists``
   sequence and its string table.
