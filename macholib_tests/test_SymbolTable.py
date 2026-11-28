import contextlib
import os
import struct
import sys
import tempfile

from macholib import MachO, SymbolTable
from macholib.mach_o import (
    LC_DYSYMTAB,
    LC_SYMTAB,
    MH_MAGIC_64,
    N_EXT,
    N_INDR,
    N_SECT,
    N_STAB,
)

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest


CPU_TYPE_ARM64 = 0x0100000C
MH_FILETYPE_DYLIB = 0x6


def _symbol_record(name_offset, n_type, n_sect, n_value):
    # struct nlist_64: n_un, n_type, n_sect, n_desc, n_value
    return struct.pack(">IBBHq", name_offset, n_type, n_sect, 0, n_value)


@contextlib.contextmanager
def temporary_symbol_macho(symbols, nlocalsym, nextdefsym, nundefsym=0):
    """Build a minimal one-architecture Mach-O with a symbol table.

    Each item in *symbols* is ``(name, n_type, n_sect, n_value)``.  When
    ``n_value`` is the string ``"@alias:<target>"`` the entry is an indirect
    symbol whose value is the string-table offset of *target*.
    """

    strtab = bytearray(b"\x00")
    offsets = {}

    def name_offset(name):
        if name not in offsets:
            offsets[name] = len(strtab)
            strtab.extend(name.encode("utf-8"))
            strtab.append(0)
        return offsets[name]

    for name, _n_type, _n_sect, n_value in symbols:
        name_offset(name)
        if isinstance(n_value, str) and n_value.startswith("@alias:"):
            name_offset(n_value[len("@alias:") :])

    records = []
    for name, n_type, n_sect, n_value in symbols:
        if isinstance(n_value, str) and n_value.startswith("@alias:"):
            n_value = offsets[n_value[len("@alias:") :]]
        records.append(_symbol_record(name_offset(name), n_type, n_sect, n_value))

    symoff = 32 + 24 + 80
    stroff = symoff + len(records) * 16
    nsyms = len(records)
    strsize = len(strtab)

    header = struct.pack(
        ">IIIIIIII",
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0,
        MH_FILETYPE_DYLIB,
        2,
        24 + 80,
        0,
        0,
    )
    symtab = struct.pack(">IIIIII", LC_SYMTAB, 24, symoff, nsyms, stroff, strsize)

    dysymtab_fields = [
        0,
        nlocalsym,
        nlocalsym,
        nextdefsym,
        nlocalsym + nextdefsym,
        nundefsym,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
    dysymtab = struct.pack(
        ">II" + "I" * len(dysymtab_fields), LC_DYSYMTAB, 80, *dysymtab_fields
    )

    with tempfile.NamedTemporaryFile(delete=False) as macho_file:
        macho_file.write(header)
        macho_file.write(symtab)
        macho_file.write(dysymtab)
        macho_file.write(b"".join(records))
        macho_file.write(bytes(strtab))
        macho_file.close()
        yield macho_file.name
        os.unlink(macho_file.name)


class TestSymbolTable(unittest.TestCase):
    def test_same_named_local_symbol_is_not_credited(self):
        symbols = [
            ("shared_name", N_SECT, 1, 0x1000),
            ("shared_name", N_SECT | N_EXT, 1, 0x2000),
        ]
        with temporary_symbol_macho(symbols, 1, 1) as filename:
            macho = MachO.MachO(filename)
            symtab = SymbolTable.SymbolTable(macho)
            audit = symtab.audit_public_interface(approved=["shared_name"])
            interfaces = macho.public_interface(approved=["shared_name"])

        self.assertEqual(audit.count, 1)
        self.assertEqual(audit.public_count, 1)
        self.assertEqual([entry.name for entry in audit.public], ["shared_name"])
        self.assertEqual(audit.public[0].address, 0x2000)
        self.assertEqual(audit.public[0].definition.name, "shared_name")
        self.assertEqual(1, len([e for e in audit.excluded if e.status == "local"]))
        self.assertEqual(["ARM64"], list(interfaces))
        self.assertEqual(interfaces["ARM64"].count, 1)

    def test_debug_symbol_is_not_a_public_export(self):
        symbols = [
            ("debug_helper", N_STAB | N_SECT, 1, 0x10),
            ("debug_helper", N_SECT | N_EXT, 1, 0x20),
        ]
        with temporary_symbol_macho(symbols, 1, 1) as filename:
            macho = MachO.MachO(filename)
            audit = SymbolTable.SymbolTable(macho).audit_public_interface()

        self.assertEqual(audit.public_count, 1)
        self.assertEqual(audit.public[0].status, "public")
        self.assertEqual(audit.public[0].address, 0x20)
        self.assertEqual(1, len([e for e in audit.excluded if e.status == "debug"]))

    def test_alias_displays_the_definition_it_shares(self):
        symbols = [
            ("real_entry", N_SECT | N_EXT, 2, 0x3000),
            ("public_alias", N_INDR | N_EXT, 0, "@alias:real_entry"),
        ]
        with temporary_symbol_macho(symbols, 0, 2) as filename:
            macho = MachO.MachO(filename)
            audit = SymbolTable.SymbolTable(macho).audit_public_interface()

        self.assertEqual(audit.public_count, 2)
        self.assertEqual(audit.definition_count, 1)
        alias = audit.symbols["public_alias"]
        self.assertTrue(alias.is_alias)
        self.assertTrue(alias.shared_definition)
        self.assertEqual(alias.alias_of, "real_entry")
        self.assertEqual(alias.resolved_name, "real_entry")
        self.assertEqual(alias.address, 0x3000)
        self.assertEqual(alias.section, 2)
        self.assertIs(alias.definition, audit.symbols["real_entry"].definition)
        self.assertIn("public public_alias -> real_entry @ 0x3000", str(audit))

    def test_alias_with_unverifiable_target_goes_to_review(self):
        symbols = [
            ("dangling_alias", N_INDR | N_EXT, 0, "@alias:missing_target"),
        ]
        with temporary_symbol_macho(symbols, 0, 1) as filename:
            macho = MachO.MachO(filename)
            audit = SymbolTable.SymbolTable(macho).audit_public_interface()

        self.assertEqual(audit.public_count, 0)
        self.assertEqual(audit.count, 0)
        self.assertEqual(audit.review_count, 1)
        self.assertTrue(audit.review[0].needs_review)
        self.assertEqual(audit.review[0].name, "dangling_alias")
        self.assertIn("no verified public definition", audit.review[0].reason)

    def test_symbols_at_the_same_address_share_one_definition(self):
        symbols = [
            ("canonical_name", N_SECT | N_EXT, 1, 0x4000),
            ("same_address_alias", N_SECT | N_EXT, 1, 0x4000),
        ]
        with temporary_symbol_macho(symbols, 0, 2) as filename:
            macho = MachO.MachO(filename)
            audit = SymbolTable.SymbolTable(macho).audit_public_interface()

        self.assertEqual(audit.public_count, 2)
        self.assertEqual(audit.definition_count, 1)
        self.assertEqual(
            audit.symbols["same_address_alias"].resolved_name, "canonical_name"
        )
        self.assertIs(
            audit.symbols["same_address_alias"].definition,
            audit.symbols["canonical_name"].definition,
        )

    def test_alias_to_a_local_symbol_goes_to_review(self):
        symbols = [
            ("local_target", N_SECT, 1, 0x1000),
            ("local_alias", N_INDR | N_EXT, 0, "@alias:local_target"),
        ]
        with temporary_symbol_macho(symbols, 1, 1) as filename:
            macho = MachO.MachO(filename)
            audit = SymbolTable.SymbolTable(macho).audit_public_interface()

        self.assertEqual(audit.count, 0)
        self.assertEqual(audit.review_count, 1)
        self.assertEqual(audit.review[0].alias_of, "local_target")
        self.assertTrue(audit.review[0].needs_review)


if __name__ == "__main__":
    unittest.main()
