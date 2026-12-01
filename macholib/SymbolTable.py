"""
Class to read the symbol table from a Mach-O header
"""

from __future__ import with_statement

import sys

from macholib.mach_o import (
    MH_CIGAM_64,
    MH_MAGIC_64,
    dylib_module,
    dylib_reference,
    dylib_table_of_contents,
    nlist,
    nlist_64,
    relocation_info,
)
from macholib.symbols import (
    STATUS_ADDED,
    STATUS_CHANGED,
    STATUS_INCOMPLETE,
    STATUS_REMOVED,
    STATUS_STRIPPED,
    STATUS_UNCHANGED,
    SymbolComparison,
    SymbolObservation,
    SymbolSlice,
    compare_symbol_observations,
    compare_symbols,
    diff_symbols,
    iter_symbols,
    observe_symbols,
    read_symbol_slices,
)

__all__ = [
    "SymbolTable",
    "SymbolComparison",
    "SymbolObservation",
    "SymbolSlice",
    "compare_symbol_observations",
    "compare_symbols",
    "compare",
    "diff_symbols",
    "iter_symbols",
    "observe_symbols",
    "read_symbol_slices",
    "symbols",
    "STATUS_ADDED",
    "STATUS_CHANGED",
    "STATUS_INCOMPLETE",
    "STATUS_REMOVED",
    "STATUS_STRIPPED",
    "STATUS_UNCHANGED",
]

compare_symbol_tables = compare_symbols
symbol_diff = compare_symbols
compare = compare_symbols
symbols = observe_symbols

if sys.version_info[0] == 2:
    range = xrange  # noqa: F821


class SymbolTable(object):
    def __init__(self, macho, header=None, openfile=None):
        if openfile is None:
            openfile = open
        if header is None:
            header = macho.headers[0]
        self.macho = macho
        self.macho_header = header
        self.openfile = openfile
        self.nlists = []
        self.localsyms = []
        self.extdefsyms = []
        self.undefsyms = []
        self.symoff = None
        self.stroff = None
        self.strsize = None
        self.nsyms = 0
        self.entry_size = None
        with openfile(macho.filename, "rb") as fh:
            self.symtab = header.getSymbolTableCommand()
            self.dysymtab = header.getDynamicSymbolTableCommand()

            if self.symtab is not None:
                self.symoff = int(self.symtab.symoff)
                self.stroff = int(self.symtab.stroff)
                self.strsize = int(self.symtab.strsize)
                self.nsyms = int(self.symtab.nsyms)
                if self.macho_header.MH_MAGIC in [MH_MAGIC_64, MH_CIGAM_64]:
                    self.entry_size = nlist_64._size_
                else:
                    self.entry_size = nlist._size_
                self.nlists = self.readSymbolTable(fh)

            if self.dysymtab is not None:
                self.readDynamicSymbolTable(fh)

    @property
    def is_stripped(self):
        """True when the slice has no usable static symbol table."""
        return self.symtab is None or self.nsyms == 0

    @property
    def stripped(self):
        """Alias for :attr:`is_stripped`."""
        return self.is_stripped

    @property
    def has_symtab(self):
        """True when the slice has an LC_SYMTAB command."""
        return self.symtab is not None

    @property
    def slice_index(self):
        """Index of this slice in the containing Mach-O file, if known."""
        return getattr(self.macho_header, "slice_index", None)

    @property
    def symbols(self):
        """Read-only symbol observations for this slice."""
        return self.observations()

    def iter_symbol_observations(self):
        """Yield symbol observations with file locations and provenance."""
        return iter_symbols(self, openfile=self.openfile)

    def observations(self):
        """Return symbol observations for this slice."""
        return list(self.iter_symbol_observations())

    def symbol_slices(self):
        """Return the read-only slice description for this table."""
        return read_symbol_slices(self, openfile=self.openfile)

    def compare(self, other, openfile=None):
        """Compare this symbol table with another table, header or Mach-O."""
        if openfile is None:
            openfile = self.openfile
        return compare_symbols(self, other, openfile=openfile)

    def diff(self, other, openfile=None):
        """Alias for :meth:`compare`."""
        return self.compare(other, openfile=openfile)

    def compare_symbols(self, other, openfile=None):
        """Alias for :meth:`compare`."""
        return self.compare(other, openfile=openfile)

    def iter_symbols(self):
        """Alias for :meth:`iter_symbol_observations`."""
        return self.iter_symbol_observations()

    def readSymbolTable(self, fh):
        cmd = self.symtab
        fh.seek(self.macho_header.offset + cmd.stroff)
        strtab = fh.read(cmd.strsize)
        fh.seek(self.macho_header.offset + cmd.symoff)
        nlists = []

        if self.macho_header.MH_MAGIC in [MH_MAGIC_64, MH_CIGAM_64]:
            cls = nlist_64
        else:
            cls = nlist

        for _i in range(cmd.nsyms):
            cmd = cls.from_fileobj(fh, _endian_=self.macho_header.endian)
            if cmd.n_un == 0:
                nlists.append((cmd, ""))
            else:
                nlists.append(
                    (
                        cmd,
                        strtab[cmd.n_un : strtab.find(b"\x00", cmd.n_un)],  # noqa: E203
                    )
                )
        return nlists

    def readDynamicSymbolTable(self, fh):
        cmd = self.dysymtab
        nlists = self.nlists

        self.localsyms = nlists[
            cmd.ilocalsym : cmd.ilocalsym + cmd.nlocalsym  # noqa: E203
        ]
        self.extdefsyms = nlists[
            cmd.iextdefsym : cmd.iextdefsym + cmd.nextdefsym  # noqa: E203
        ]
        self.undefsyms = nlists[
            cmd.iundefsym : cmd.iundefsym + cmd.nundefsym  # noqa: E203
        ]
        if cmd.tocoff == 0:
            self.toc = None
        else:
            self.toc = self.readtoc(fh, cmd.tocoff, cmd.ntoc)

    def readtoc(self, fh, off, n):
        fh.seek(self.macho_header.offset + off)
        return [dylib_table_of_contents.from_fileobj(fh) for i in range(n)]

    def readmodtab(self, fh, off, n):
        fh.seek(self.macho_header.offset + off)
        return [dylib_module.from_fileobj(fh) for i in range(n)]

    def readsym(self, fh, off, n):
        fh.seek(self.macho_header.offset + off)
        refs = []
        for _i in range(n):
            ref = dylib_reference.from_fileobj(fh)
            isym, flags = divmod(ref.isym_flags, 256)
            refs.append((self.nlists[isym], flags))
        return refs

    def readrel(self, fh, off, n):
        fh.seek(self.macho_header.offset + off)
        return [relocation_info.from_fileobj(fh) for i in range(n)]
