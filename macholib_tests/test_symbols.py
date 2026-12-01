import contextlib
import os
import struct
import sys
import tempfile

from macholib import MachO, mach_o
from macholib.SymbolTable import SymbolTable
from macholib.symbols import (
    STATUS_CHANGED,
    STATUS_INCOMPLETE,
    STATUS_REMOVED,
    STATUS_STRIPPED,
    STATUS_UNCHANGED,
    compare_symbols,
    lookup_symbol,
    observe_symbols,
    read_symbol_slices,
)

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest


ARM64 = (0x0100000C, 0)
X86_64 = (0x01000007, 3)

SECT_TEXT = 1
SECT_DATA = 2

N_DEBUG = mach_o.N_STAB | mach_o.N_SECT
N_LOCAL = mach_o.N_SECT
N_EXTDEF = mach_o.N_SECT | mach_o.N_EXT
N_UNDEF = mach_o.N_UNDF | mach_o.N_EXT


def _section_64(sectname, segname, addr=0, size=0):
    return struct.pack(
        ">16s16sQQIIIIIIII",
        sectname,
        segname,
        addr,
        size,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )


def _segment_64():
    cmdsize = 8 + 64 + 2 * 80
    sections = _section_64(b"__text", b"__TEXT") + _section_64(
        b"__data", b"__DATA"
    )
    return (
        struct.pack(
            ">II16sQQQQiiII",
            mach_o.LC_SEGMENT_64,
            cmdsize,
            b"__TEXT",
            0,
            0,
            0,
            0,
            7,
            7,
            2,
            0,
        )
        + sections
    )


def _symbol_bytes(symbols, nsyms_override=None):
    names = {}
    strtab = b"\x00"
    offset = 1
    for symbol in symbols:
        name = symbol["name"]
        if name not in names:
            names[name] = offset
            strtab += name + b"\x00"
            offset += len(name) + 1

    records = []
    for symbol in symbols:
        name_offset = symbol.get("n_un", names.get(symbol["name"], 0))
        records.append(
            struct.pack(
                ">iBBhq",
                name_offset,
                symbol.get("n_type", N_LOCAL),
                symbol.get("n_sect", SECT_TEXT),
                symbol.get("n_desc", 0),
                symbol.get("n_value", 0),
            )
        )
    nsyms = len(records) if nsyms_override is None else nsyms_override
    return b"".join(records), strtab, nsyms


def _thin_slice(
    cputype, cpusubtype, symbols=None, strip_mode=None, nsyms_override=None
):
    symbols = list(symbols or ())
    segment = _segment_64()
    symtab_size = 24
    sizeofcmds = len(segment) + (symtab_size if strip_mode != "no-command" else 0)
    symoff = 32 + sizeofcmds

    symbol_bytes, strtab, nsyms = _symbol_bytes(symbols, nsyms_override=nsyms_override)
    if strip_mode == "no-command":
        symtab = b""
        stroff = 0
        strsize = 0
        symbol_bytes = b""
    elif strip_mode == "zero-symbols":
        nsyms = 0
        symbol_bytes = b""
        stroff = 0
        strsize = 0
    else:
        stroff = symoff + nsyms * 16
        strsize = len(strtab)

    symtab_command = (
        struct.pack(
            ">IIIIII",
            mach_o.LC_SYMTAB,
            symtab_size,
            0 if strip_mode == "zero-symbols" else symoff,
            nsyms,
            stroff,
            strsize,
        )
        if strip_mode != "no-command"
        else b""
    )

    header = struct.pack(
        ">IIIIIIII",
        mach_o.MH_MAGIC_64,
        cputype,
        cpusubtype,
        mach_o.MH_EXECUTE,
        1 if strip_mode == "no-command" else 2,
        sizeofcmds,
        0,
        0,
    )
    return header + segment + symtab_command + symbol_bytes + strtab


def _fat_slices(slices):
    header_size = 8 + 20 * len(slices)
    data_start = (header_size + 0xFFF) & ~0xFFF
    archs = []
    payload = b""
    for cputype, cpusubtype, thin in slices:
        offset = data_start + len(payload)
        payload += thin
        aligned = (len(payload) + 0xFFF) & ~0xFFF
        payload += b"\x00" * (aligned - len(payload))
        archs.append(struct.pack(">IIIII", cputype, cpusubtype, offset, len(thin), 12))
    return (
        struct.pack(">II", 0xCAFEBABE, len(slices))
        + b"".join(archs)
        + b"\x00" * (data_start - header_size)
        + payload
    )


@contextlib.contextmanager
def _temporary_binary(data):
    handle = tempfile.NamedTemporaryFile(delete=False)
    try:
        handle.write(data)
        handle.close()
        yield handle.name
    finally:
        if os.path.exists(handle.name):
            os.unlink(handle.name)


def _symbol(name, n_type=N_LOCAL, n_sect=SECT_TEXT, n_value=0, n_desc=0):
    result = {
        "name": name.encode("utf-8") if isinstance(name, str) else name,
        "n_type": n_type,
        "n_sect": n_sect,
        "n_desc": n_desc,
        "n_value": n_value,
    }
    return result


class TestSymbolObservations(unittest.TestCase):
    def test_observation_offsets_can_be_read_back(self):
        symbols = [
            _symbol("_local", N_LOCAL, SECT_TEXT, 0x100),
            _symbol("_main", N_EXTDEF, SECT_TEXT, 0x200),
            _symbol("_data", N_EXTDEF, SECT_DATA, 0x300),
            _symbol("_undef", N_UNDEF, 0, 0, n_desc=1),
        ]
        with _temporary_binary(_thin_slice(*ARM64, symbols=symbols)) as path:
            slices = read_symbol_slices(path)
            self.assertEqual(len(slices), 1)
            observations = slices[0]["observations"]
            self.assertEqual(len(observations), 4)

            main = [obs for obs in observations if obs["name"] == "_main"][0]
            data = [obs for obs in observations if obs["name"] == "_data"][0]
            undef = [obs for obs in observations if obs["name"] == "_undef"][0]

            with open(path, "rb") as fh:
                fh.seek(main["record_offset"])
                raw = fh.read(16)
                n_un, n_type, n_sect, n_desc, n_value = struct.unpack(">iBBhq", raw)
                self.assertEqual(n_value, 0x200)
                self.assertEqual(n_type, N_EXTDEF)
                self.assertEqual(n_sect, SECT_TEXT)

                fh.seek(main["name_offset"])
                self.assertEqual(fh.read(len(b"_main")), b"_main")

            self.assertEqual(main["section"], "__text")
            self.assertEqual(data["section"], "__data")
            self.assertIsNone(undef["section"])
            self.assertEqual(main["symbol_class"], "external_defined")
            self.assertEqual(main["slice_offset"], 0)

    def test_symbol_table_exposes_observations(self):
        symbols = [_symbol("_local", N_LOCAL, SECT_TEXT, 0x100)]
        with _temporary_binary(_thin_slice(*ARM64, symbols=symbols)) as path:
            slate = SymbolTable(MachO.MachO(path))
            self.assertFalse(slate.is_stripped)
            observations = slate.observations()
            self.assertEqual(len(observations), 1)
            self.assertEqual(observations[0]["name"], "_local")

    def test_record_offset_can_be_used_to_look_the_symbol_up_again(self):
        symbols = [_symbol("_main", N_EXTDEF, SECT_TEXT, 0x200)]
        with _temporary_binary(_thin_slice(*ARM64, symbols=symbols)) as path:
            observation = observe_symbols(path)[0]
            found = lookup_symbol(path, record_offset=observation["record_offset"])
            self.assertEqual(found["name"], "_main")
            self.assertEqual(found["symbol_index"], observation["symbol_index"])

    def test_macho_and_header_expose_symbol_queries(self):
        symbols = [_symbol("_main", N_EXTDEF, SECT_TEXT, 0x200)]
        with _temporary_binary(_thin_slice(*ARM64, symbols=symbols)) as path:
            macho = MachO.MachO(path)
            self.assertEqual(len(macho.symbols()), 1)
            self.assertEqual(len(macho.headers[0].symbols()), 1)
            self.assertEqual(macho.symbols()[0]["name"], "_main")


class TestSymbolComparison(unittest.TestCase):
    def test_changed_symbols_are_separate_from_unchanged(self):
        old_symbols = [
            _symbol("_same", N_EXTDEF, SECT_TEXT, 0x100),
            _symbol("_moved", N_EXTDEF, SECT_TEXT, 0x200),
        ]
        new_symbols = [
            _symbol("_same", N_EXTDEF, SECT_TEXT, 0x100),
            _symbol("_moved", N_EXTDEF, SECT_TEXT, 0x250),
        ]
        with _temporary_binary(_thin_slice(*ARM64, symbols=old_symbols)) as old:
            with _temporary_binary(_thin_slice(*ARM64, symbols=new_symbols)) as new:
                comparison = compare_symbols(old, new)

        self.assertEqual(comparison.summary[STATUS_UNCHANGED], 1)
        self.assertEqual(comparison.summary[STATUS_CHANGED], 1)
        changed = comparison.changed[0]
        self.assertEqual(changed["name"], "_moved")
        self.assertEqual(changed["changes"]["n_value"]["old"], 0x200)
        self.assertEqual(changed["changes"]["n_value"]["new"], 0x250)
        self.assertIsNotNone(changed["old_record_offset"])
        self.assertIsNotNone(changed["new_record_offset"])

    def test_stripped_release_is_not_reported_as_changed(self):
        old_symbols = [
            _symbol("_local", N_LOCAL, SECT_TEXT, 0x100),
            _symbol("_main", N_EXTDEF, SECT_TEXT, 0x200),
        ]
        with _temporary_binary(_thin_slice(*ARM64, symbols=old_symbols)) as old:
            with _temporary_binary(
                _thin_slice(*ARM64, strip_mode="no-command")
            ) as new:
                comparison = compare_symbols(old, new)

        self.assertEqual(comparison.summary[STATUS_CHANGED], 0)
        self.assertEqual(comparison.summary[STATUS_REMOVED], 0)
        self.assertEqual(comparison.summary[STATUS_STRIPPED], 2)
        for entry in comparison.stripped:
            self.assertIsNotNone(entry["old_record_offset"])
            self.assertIsNone(entry["new_record_offset"])

    def test_zero_symbol_symtab_is_a_strip(self):
        old_symbols = [_symbol("_local", N_LOCAL, SECT_TEXT, 0x100)]
        with _temporary_binary(_thin_slice(*ARM64, symbols=old_symbols)) as old:
            with _temporary_binary(
                _thin_slice(*ARM64, strip_mode="zero-symbols")
            ) as new:
                comparison = compare_symbols(old, new)
        self.assertEqual(comparison.summary[STATUS_STRIPPED], 1)

    def test_local_symbols_can_be_stripped_without_calling_others_removed(self):
        old_symbols = [
            _symbol("_local", N_LOCAL, SECT_TEXT, 0x100),
            _symbol("_external", N_EXTDEF, SECT_TEXT, 0x200),
            _symbol("_external_gone", N_EXTDEF, SECT_TEXT, 0x300),
        ]
        new_symbols = [_symbol("_external", N_EXTDEF, SECT_TEXT, 0x200)]
        with _temporary_binary(_thin_slice(*ARM64, symbols=old_symbols)) as old:
            with _temporary_binary(_thin_slice(*ARM64, symbols=new_symbols)) as new:
                comparison = compare_symbols(old, new)
        statuses = [entry["status"] for entry in comparison]
        self.assertEqual(statuses.count(STATUS_STRIPPED), 1)
        self.assertEqual(statuses.count(STATUS_REMOVED), 1)
        self.assertEqual(comparison.summary[STATUS_UNCHANGED], 1)

    def test_missing_slice_is_incomplete_not_cross_substituted(self):
        old_fat = _fat_slices(
            [
                (
                    X86_64[0],
                    X86_64[1],
                    _thin_slice(
                        *X86_64,
                        symbols=[_symbol("_shared", N_EXTDEF, SECT_TEXT, 0x100)]
                    ),
                ),
                (
                    ARM64[0],
                    ARM64[1],
                    _thin_slice(
                        *ARM64,
                        symbols=[_symbol("_shared", N_EXTDEF, SECT_TEXT, 0x200)]
                    ),
                ),
            ]
        )
        new_arm64 = _thin_slice(
            *ARM64, symbols=[_symbol("_shared", N_EXTDEF, SECT_TEXT, 0x200)]
        )
        with _temporary_binary(old_fat) as old:
            with _temporary_binary(new_arm64) as new:
                comparison = compare_symbols(old, new)

        self.assertEqual(len(comparison), 2)
        self.assertEqual(comparison.summary[STATUS_UNCHANGED], 1)
        self.assertEqual(comparison.summary[STATUS_INCOMPLETE], 1)
        unchanged = comparison.unchanged[0]
        incomplete = comparison.incomplete[0]
        self.assertEqual(unchanged["arch"], "ARM64")
        self.assertEqual(incomplete["arch"], "x86_64")
        self.assertEqual(unchanged["name"], "_shared")
        self.assertEqual(incomplete["name"], "_shared")
        self.assertIsNone(incomplete["new"])

    def test_same_name_in_two_slices_is_compared_per_slice(self):
        old_fat = _fat_slices(
            [
                (
                    X86_64[0],
                    X86_64[1],
                    _thin_slice(
                        *X86_64,
                        symbols=[_symbol("_shared", N_EXTDEF, SECT_TEXT, 0x100)]
                    ),
                ),
                (
                    ARM64[0],
                    ARM64[1],
                    _thin_slice(
                        *ARM64,
                        symbols=[_symbol("_shared", N_EXTDEF, SECT_TEXT, 0x200)]
                    ),
                ),
            ]
        )
        new_fat = _fat_slices(
            [
                (
                    X86_64[0],
                    X86_64[1],
                    _thin_slice(
                        *X86_64,
                        symbols=[_symbol("_shared", N_EXTDEF, SECT_TEXT, 0x300)]
                    ),
                ),
                (
                    ARM64[0],
                    ARM64[1],
                    _thin_slice(
                        *ARM64,
                        symbols=[_symbol("_shared", N_EXTDEF, SECT_TEXT, 0x400)]
                    ),
                ),
            ]
        )
        with _temporary_binary(old_fat) as old:
            with _temporary_binary(new_fat) as new:
                comparison = compare_symbols(old, new)

        self.assertEqual(comparison.summary[STATUS_CHANGED], 2)
        archs = sorted(entry["arch"] for entry in comparison.changed)
        self.assertEqual(archs, ["ARM64", "x86_64"])
        self.assertEqual(len(comparison), 2)

    def test_same_name_in_two_sections_is_not_cross_matched(self):
        old_symbols = [
            _symbol("_dup", N_EXTDEF, SECT_TEXT, 0x100),
            _symbol("_dup", N_EXTDEF, SECT_DATA, 0x200),
        ]
        new_symbols = [_symbol("_dup", N_EXTDEF, SECT_DATA, 0x200)]
        with _temporary_binary(_thin_slice(*ARM64, symbols=old_symbols)) as old:
            with _temporary_binary(_thin_slice(*ARM64, symbols=new_symbols)) as new:
                comparison = compare_symbols(old, new)

        self.assertEqual(comparison.summary[STATUS_UNCHANGED], 1)
        self.assertEqual(comparison.summary[STATUS_REMOVED], 1)
        self.assertEqual(comparison.summary[STATUS_CHANGED], 0)
        unchanged = comparison.unchanged[0]
        self.assertEqual(unchanged["new"]["section"], "__data")

    def test_incomplete_symbol_provenance_is_not_changed(self):
        old_symbols = [_symbol("_bad", N_EXTDEF, 3, 0x100)]
        new_symbols = [_symbol("_bad", N_EXTDEF, SECT_TEXT, 0x200)]
        with _temporary_binary(_thin_slice(*ARM64, symbols=old_symbols)) as old:
            with _temporary_binary(_thin_slice(*ARM64, symbols=new_symbols)) as new:
                comparison = compare_symbols(old, new)

        self.assertEqual(len(comparison), 1)
        entry = comparison[0]
        self.assertEqual(entry["status"], STATUS_INCOMPLETE)
        self.assertFalse(entry["old"]["provenance_ok"])
        self.assertIn("section index", entry["old"]["provenance_issues"][0])

    def test_truncated_symtab_is_incomplete(self):
        old_symbols = [_symbol("_truncated", N_EXTDEF, SECT_TEXT, 0x100)]
        with _temporary_binary(
            _thin_slice(*ARM64, symbols=old_symbols, nsyms_override=2)
        ) as old:
            with _temporary_binary(
                _thin_slice(
                    *ARM64, symbols=[_symbol("_truncated", N_EXTDEF, SECT_TEXT, 0x200)]
                )
            ) as new:
                comparison = compare_symbols(old, new)
        self.assertEqual(comparison.summary[STATUS_INCOMPLETE], 2)


class TestReadOnly(unittest.TestCase):
    def test_reading_does_not_modify_the_file(self):
        symbols = [_symbol("_local", N_LOCAL, SECT_TEXT, 0x100)]
        with _temporary_binary(_thin_slice(*ARM64, symbols=symbols)) as path:
            with open(path, "rb") as fh:
                before = fh.read()
            observe_symbols(path)
            with open(path, "rb") as fh:
                after = fh.read()
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
