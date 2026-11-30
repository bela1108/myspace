#-------------------------------------------------------------------------------
# elftools tests
#
# Differential checks for location-list interval splitting and recombination.
# The samples are valid, short, in-memory DWARF sections. Location expressions
# are opaque byte strings and are never evaluated.
#-------------------------------------------------------------------------------
from __future__ import annotations

import io
import random
import struct
import types
import unittest

from elftools.dwarf.die import AttributeValue
from elftools.dwarf.locationlists import (
    BaseAddressEntry,
    LocationEntry,
    LocationLists,
    LocationViewPair,
)
from elftools.dwarf.structs import DWARFStructs


STRUCTS = DWARFStructs(True, 32, 4, 5)
ORIGIN = 0x1000
SPAN = 24


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _v4_bytes(segments: list[tuple[int, int, bytes]]) -> bytes:
    """Encode absolute segments as a v4 .debug_loc list."""
    base = ORIGIN
    raw = bytearray(struct.pack('<II', 0xFFFFFFFF, base))
    for begin, end, expr in segments:
        raw += struct.pack('<IIH', begin - base, end - base, len(expr))
        raw += expr
    raw += struct.pack('<II', 0, 0)
    return bytes(raw)


def _v5_entry(begin: int, end: int, expr: bytes, kind: str) -> bytes:
    if kind == 'pair':
        return bytes([4]) + _uleb128(begin - ORIGIN) + _uleb128(end - ORIGIN)
    if kind == 'start_length':
        return bytes([8]) + struct.pack('<I', begin) + _uleb128(end - begin)
    if kind == 'start_end':
        return bytes([7]) + struct.pack('<II', begin, end)
    raise ValueError(kind)


def _v5_bytes(segments: list[tuple[int, int, bytes]], kind: str) -> bytes:
    raw = bytearray()
    if kind == 'pair':
        raw += bytes([6]) + struct.pack('<I', ORIGIN)  # DW_LLE_base_address
    for begin, end, expr in segments:
        raw += _v5_entry(begin, end, expr, kind)
        raw += _uleb128(len(expr)) + expr
    raw += bytes([0])  # DW_LLE_end_of_list
    return bytes(raw)


def _parse(raw: bytes, version: int) -> list[BaseAddressEntry | LocationEntry]:
    section = LocationLists(io.BytesIO(raw), STRUCTS, version)
    die = types.SimpleNamespace(cu=None)
    return section.get_location_list_at_offset(0, die if version >= 5 else None)


def _resolve(
    entries: list[BaseAddressEntry | LocationEntry],
    origin: int,
) -> list[tuple[int, int, bytes, int]]:
    """Return (begin, end, expression, entry_offset) for visible entries."""
    resolved: list[tuple[int, int, bytes, int]] = []
    base = origin
    for entry in entries:
        if isinstance(entry, BaseAddressEntry):
            base = entry.base_address
        elif isinstance(entry, LocationEntry):
            if entry.begin_offset == -1 and entry.end_offset == -1:
                continue  # DW_LLE_default_location is not a concrete range.
            begin = entry.begin_offset if entry.is_absolute else base + entry.begin_offset
            end = entry.end_offset if entry.is_absolute else base + entry.end_offset
            resolved.append((begin, end, bytes(entry.loc_expr), entry.entry_offset))
    return resolved


def _winner(
    segments: list[tuple[int, int, bytes, int]],
    address: int,
    policy: str,
) -> tuple[int, int, bytes, int] | None:
    hits = [segment for segment in segments if segment[0] <= address < segment[1]]
    if not hits:
        return None
    return hits[0] if policy == 'first' else hits[-1]


def _testimony(
    segments: list[tuple[int, int, bytes, int]],
    probes: range,
    policy: str = 'last',
) -> list[bytes | None]:
    result: list[bytes | None] = []
    for address in probes:
        winner = _winner(segments, address, policy)
        result.append(None if winner is None else winner[2])
    return result


def _atoms(seed: int) -> list[tuple[int, int, bytes]]:
    rnd = random.Random(seed)
    cuts = sorted(rnd.sample(range(1, SPAN), rnd.randint(2, 5)))
    edges = [0, *cuts, SPAN]
    return [
        (ORIGIN + edges[i], ORIGIN + edges[i + 1], bytes([0x50 + rnd.randrange(4)]))
        for i in range(len(edges) - 1)
    ]


def _coarse(atoms: list[tuple[int, int, bytes]]) -> list[tuple[int, int, bytes]]:
    """Recombine adjacent atoms that carry identical testimony."""
    merged: list[tuple[int, int, bytes]] = []
    for begin, end, expr in atoms:
        if merged and merged[-1][1] == begin and merged[-1][2] == expr:
            merged[-1] = (merged[-1][0], end, expr)
        else:
            merged.append((begin, end, expr))
    return merged


def _fine(
    coarse: list[tuple[int, int, bytes]],
    seed: int,
) -> list[tuple[int, int, bytes]]:
    """Split coarse intervals at seeded interior breakpoints."""
    rnd = random.Random(seed ^ 0x5EED)
    split: list[tuple[int, int, bytes]] = []
    for begin, end, expr in coarse:
        points = [begin]
        points.extend(address for address in range(begin + 1, end) if rnd.random() < 0.35)
        points.append(end)
        split.extend((points[i], points[i + 1], expr) for i in range(len(points) - 1))
    return split


def _expected(atoms: list[tuple[int, int, bytes]], probes: range) -> list[bytes | None]:
    expected: list[bytes | None] = []
    for address in probes:
        expected.append(next((expr for begin, end, expr in atoms if begin <= address < end), None))
    return expected


class TestLoclistIntervalDiff(unittest.TestCase):
    def test_seeded_split_and_recombine_keep_visible_positions(self) -> None:
        probes = range(ORIGIN, ORIGIN + SPAN)
        for seed in range(200):
            atoms = _atoms(seed)
            coarse = _coarse(atoms)
            fine = _fine(coarse, seed)
            expected = _expected(atoms, probes)
            for form, segments in (('coarse', coarse), ('fine', fine)):
                encodings = [
                    ('v4', _parse(_v4_bytes(segments), 4)),
                    ('v5-offset-pair', _parse(_v5_bytes(segments, 'pair'), 5)),
                    ('v5-start-length', _parse(_v5_bytes(segments, 'start_length'), 5)),
                    ('v5-start-end', _parse(_v5_bytes(segments, 'start_end'), 5)),
                ]
                for encoding, entries in encodings:
                    resolved = _resolve(entries, ORIGIN)
                    self.assertEqual(
                        _testimony(resolved, probes),
                        expected,
                        msg=f'seed={seed} form={form} encoding={encoding}',
                    )
                    for address in probes:
                        winner = _winner(resolved, address, 'last')
                        if winner is None:
                            continue
                        begin, end, expr, entry_offset = winner
                        self.assertLessEqual(begin, address)
                        self.assertLess(address, end)
                        self.assertIn(entry_offset, [entry.entry_offset for entry in entries])
                        self.assertEqual(bytes(expr), expected[address - ORIGIN])

    def test_overlap_policy_is_stable_across_encodings(self) -> None:
        base = [
            (ORIGIN + 0, ORIGIN + 4, b'\x50'),
            (ORIGIN + 4, ORIGIN + 8, b'\x51'),
            (ORIGIN + 8, ORIGIN + 12, b'\x52'),
        ]
        overlap = (ORIGIN + 5, ORIGIN + 10, b'\x53')
        probes = range(ORIGIN, ORIGIN + 12)
        for order in (base + [overlap], [overlap, *base]):
            parsed = {
                'v4': _resolve(_parse(_v4_bytes(order), 4), ORIGIN),
                'v5': _resolve(_parse(_v5_bytes(order, 'pair'), 5), ORIGIN),
            }
            for policy in ('first', 'last'):
                v4 = _testimony(parsed['v4'], probes, policy)
                v5 = _testimony(parsed['v5'], probes, policy)
                self.assertEqual(v4, v5)
                self.assertEqual(len(v4), len(probes))
            for address in range(ORIGIN + 5, ORIGIN + 8):
                first = _winner(parsed['v4'], address, 'first')
                last = _winner(parsed['v4'], address, 'last')
                assert first is not None and last is not None
                if order[0] is not overlap:  # overlap was appended last
                    self.assertEqual(first[2], b'\x51')
                    self.assertEqual(last[2], b'\x53')
                else:
                    self.assertEqual(first[2], b'\x53')
                    self.assertEqual(last[2], b'\x51')

    def test_v5_iteration_skips_trailing_contribution_padding(self) -> None:
        body = _v5_bytes([(ORIGIN, ORIGIN + 4, b'\x50')], 'pair')
        section = _cl_block(body + b'\x00')
        lists = _iter_v5(section, [12])
        self.assertEqual(len(lists), 1)
        self.assertEqual(bytes(lists[0][1].loc_expr), b'\x50')

    def test_v5_iteration_accepts_empty_contribution(self) -> None:
        section = _cl_block(b'')
        self.assertEqual(_iter_v5(section, []), [])

    def test_v5_iteration_keeps_empty_list(self) -> None:
        first = _v5_bytes([(ORIGIN, ORIGIN + 4, b'\x50')], 'pair')
        body = first + bytes([0])
        lists = _iter_v5(_cl_block(body), [12, 12 + len(first)])
        self.assertEqual(len(lists), 2)
        self.assertEqual(lists[1], [])


def _cl_block(body: bytes) -> bytes:
    """One DWARFv5 loclists CU contribution, 32-bit format."""
    header_after_length = struct.pack('<HBB', 5, 4, 0) + struct.pack('<I', 0)
    return struct.pack('<I', len(header_after_length) + len(body)) + header_after_length + body


def _iter_v5(section: bytes, loclist_offsets: list[int]):
    class _Die:
        def __init__(self, offset: int) -> None:
            self.attributes = {
                'DW_AT_location': AttributeValue(
                    'DW_AT_location', 'DW_FORM_sec_offset', offset, offset, 0, 0
                )
            }

    class _CU:
        header = types.SimpleNamespace(version=5)

        def __getitem__(self, key: str) -> int:
            assert key == 'version'
            return 5

        def iter_DIEs(self):
            return iter([_Die(offset) for offset in loclist_offsets])

    class _DwarfInfo:
        def iter_CUs(self):
            return iter([_CU()])

    section_obj = LocationLists(io.BytesIO(section), STRUCTS, 5, _DwarfInfo())
    return [
        [entry for entry in entries if not isinstance(entry, LocationViewPair)]
        for entries in section_obj.iter_location_lists()
    ]


if __name__ == '__main__':
    unittest.main()
