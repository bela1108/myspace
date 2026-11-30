import json
import os
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from struct import pack

from elftools.dwarf.lineindex import (
    APPROVALS_FILENAME,
    INDEX_FILENAME,
    ORIGINAL_PATHS_FILENAME,
    ApprovalStore,
    ArchiveStatus,
    EntrySource,
    EvidenceIndexBundle,
    MappingApproval,
    PathStatus,
    build_line_table_index,
    build_line_table_index_from_sources,
    LineTableSource,
)
from elftools.dwarf.lineprogram import LineProgram
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile


def _uleb128(value):
    result = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        if value:
            result.append(byte | 0x80)
        else:
            result.append(byte)
            return bytes(result)


def _make_v4_line_program(directories, files, program):
    """Build a tiny DWARFv4 line program from table entries and bytecode."""

    structs = DWARFStructs(little_endian=True, dwarf_format=32, address_size=4)
    directory_bytes = b''.join(
        name.encode() + b'\x00' for name in directories) + b'\x00'
    file_bytes = b''.join(
        name.encode() + b'\x00' + _uleb128(dir_index) + b'\x00\x00'
        for name, dir_index in files) + b'\x00'
    fixed = (
        b'\x01\x01\x01\xfb\x0e\x0d'
        b'\x00\x01\x01\x01\x01\x00\x00\x00\x01\x00\x00\x01')
    body = fixed + directory_bytes + file_bytes
    header_bytes = (
        pack('<I', 6 + len(body)) + pack('<H', 4) + pack('<I', len(body)) + body)
    data = header_bytes + program
    header = structs.Dwarf_lineprog_header.parse(data)
    stream = BytesIO(data)
    return LineProgram(
        header, stream, structs, len(header_bytes), len(data))


def _program_for_files(*file_numbers):
    program = bytearray()
    for file_number in file_numbers:
        program += b'\x04' + _uleb128(file_number) + b'\x01'
    program += b'\x00\x01\x01'
    return bytes(program)


class TestLineTableEvidenceIndex(unittest.TestCase):
    def _team_fixture(self):
        # Two teams retained debug info for the same artifact.  Their CUs use
        # different compile directories, but both are approved into one
        # archive.  File #1 is reused for different files in the two CUs.
        team_a = _make_v4_line_program(
            ['src', 'vendor'],
            [('util.c', 1), ('util.c', 2), ('orphan.c', 9)],
            _program_for_files(1, 2, 3))
        team_b = _make_v4_line_program(
            ['src', 'tools'],
            [('main.c', 1), ('util.c', 2)],
            _program_for_files(1, 2, 3))
        source_a = LineTableSource(
            team_a,
            comp_dir='/srv/team-a/work',
            cu_offset=0,
            stmt_list_offset=0x10,
            cu_name='a.c',
            index=0)
        source_b = LineTableSource(
            team_b,
            comp_dir='/archive/team-b',
            cu_offset=0x100,
            stmt_list_offset=0x80,
            cu_name='b.c',
            index=1)
        approvals = [
            MappingApproval('team-a', '/srv/team-a/work', 'release'),
            MappingApproval('team-b', '/archive/team-b', 'release'),
        ]
        return (
            build_line_table_index_from_sources(
                [source_a, source_b], approvals, artifact_id='artifact:demo'),
            team_a,
            team_b)

    def test_same_display_name_has_distinct_archive_identities(self):
        index, _, _ = self._team_fixture()

        util_entries = index.evidence_for_display('util.c')
        self.assertEqual(len(util_entries), 3)
        self.assertEqual(
            {entry.archive_path for entry in util_entries},
            {
                'release/src/util.c',
                'release/vendor/util.c',
                'release/tools/util.c',
            })
        self.assertEqual(len({entry.archive_id for entry in util_entries}), 3)
        self.assertEqual(len({entry.evidence_id for entry in util_entries}), 3)

        conflict = [
            item for item in index.conflicts
            if item.kind == 'display_path' and item.key == 'display:util.c'
        ]
        self.assertEqual(len(conflict), 1)
        self.assertEqual(len(conflict[0].archive_ids), 3)
        self.assertEqual(
            set(conflict[0].evidence_ids),
            {entry.evidence_id for entry in util_entries})

    def test_same_archive_path_keeps_team_provenance_separate(self):
        team_a = _make_v4_line_program(
            ['src'], [('util.c', 1)], _program_for_files(1))
        team_b = _make_v4_line_program(
            ['src'], [('util.c', 1)], _program_for_files(1))
        index = build_line_table_index_from_sources(
            [
                LineTableSource(
                    team_a, comp_dir='/old/team-a', stmt_list_offset=1,
                    index=0),
                LineTableSource(
                    team_b, comp_dir='/old/team-b', stmt_list_offset=2,
                    index=1),
            ],
            [
                MappingApproval('a', '/old/team-a', 'release'),
                MappingApproval('b', '/old/team-b', 'release'),
            ],
            artifact_id='artifact:demo')

        first, second = index.entries
        self.assertEqual(first.archive_path, 'release/src/util.c')
        self.assertEqual(second.archive_path, 'release/src/util.c')
        self.assertEqual(first.archive_id, second.archive_id)
        self.assertNotEqual(first.evidence_id, second.evidence_id)
        self.assertNotEqual(first.original_path_id, second.original_path_id)
        identity = index.archive_identity(first.archive_id)
        self.assertEqual(
            set(identity.evidence_ids),
            {first.evidence_id, second.evidence_id})
        self.assertTrue(any(
            conflict.kind == 'archive_provenance'
            for conflict in index.conflicts))

    def test_reused_file_number_is_scoped_to_its_cu(self):
        index, _, _ = self._team_fixture()

        team_a_file_one = [
            entry for entry in index.entries
            if entry.cu_index == 0 and entry.file_number == 1
        ]
        team_b_file_one = [
            entry for entry in index.entries
            if entry.cu_index == 1 and entry.file_number == 1
        ]
        self.assertEqual(len(team_a_file_one), 1)
        self.assertEqual(len(team_b_file_one), 1)
        self.assertNotEqual(
            team_a_file_one[0].evidence_id, team_b_file_one[0].evidence_id)
        self.assertEqual(
            index.original_for_evidence(
                team_a_file_one[0].evidence_id).path,
            '/srv/team-a/work/src/util.c')
        self.assertEqual(
            index.original_for_evidence(
                team_b_file_one[0].evidence_id).path,
            '/archive/team-b/src/main.c')

    def test_define_file_appends_a_new_generation(self):
        define_entry = b'second.c\x00\x01\x00\x00'
        program = (
            b'\x00' + _uleb128(1 + len(define_entry)) + b'\x03' + define_entry
            + b'\x04\x02\x01'       # set_file 2; copy
            + b'\x00\x01\x01')      # end_sequence
        line_program = _make_v4_line_program(
            ['src'], [('first.c', 1)], program)
        index = build_line_table_index_from_sources(
            [LineTableSource(
                line_program,
                comp_dir='/old/work',
                stmt_list_offset=0)],
            [MappingApproval('root', '/old/work', 'archive')],
            artifact_id='artifact:demo')

        self.assertEqual(len(index.entries), 2)
        first, second = index.entries
        self.assertEqual(first.file_number, 1)
        self.assertEqual(first.source, EntrySource.HEADER)
        self.assertEqual(first.generation, 0)
        self.assertEqual(second.file_number, 2)
        self.assertEqual(second.source, EntrySource.DEFINE_FILE)
        self.assertEqual(second.generation, 1)
        self.assertEqual(
            index.original_for_evidence(second.evidence_id).path,
            '/old/work/src/second.c')
        self.assertEqual(second.archive_path, 'archive/src/second.c')
        self.assertTrue(second.row_ids)
        self.assertFalse(first.row_ids)

    def test_unknown_directory_and_unknown_file_are_explicit(self):
        index, _, _ = self._team_fixture()

        orphan = index.evidence_for_display('orphan.c')[0]
        orphan_path = index.original_for_evidence(orphan.evidence_id)
        self.assertEqual(orphan_path.status, PathStatus.UNKNOWN_DIRECTORY)
        self.assertIsNone(orphan_path.path)
        self.assertEqual(orphan_path.file_name, 'orphan.c')
        self.assertEqual(orphan_path.directory_index, 9)
        self.assertEqual(orphan.archive_status, ArchiveStatus.UNKNOWN_ORIGINAL)
        self.assertIsNone(orphan.archive_id)

        missing = [
            entry for entry in index.entries
            if entry.cu_index == 1 and entry.file_number == 3
        ][0]
        missing_path = index.original_for_evidence(missing.evidence_id)
        self.assertEqual(missing.source, EntrySource.IMPLICIT)
        self.assertEqual(missing_path.status, PathStatus.UNKNOWN_FILE_NUMBER)
        self.assertTrue(missing.row_ids)
        self.assertEqual(
            {row.evidence_id for row in index.rows
             if row.row_id in missing.row_ids},
            {missing.evidence_id})

    def test_equally_specific_approvals_keep_candidates(self):
        line_program = _make_v4_line_program(
            ['src'], [('util.c', 1)], _program_for_files(1))
        index = build_line_table_index_from_sources(
            [LineTableSource(
                line_program, comp_dir='/old/work', stmt_list_offset=4)],
            [
                MappingApproval('one', '/old/work', 'archive-one'),
                MappingApproval('two', '/old/work', 'archive-two'),
            ],
            artifact_id='artifact:demo')

        entry = index.entries[0]
        self.assertEqual(entry.archive_status, ArchiveStatus.AMBIGUOUS_APPROVAL)
        self.assertIsNone(entry.archive_id)
        self.assertEqual(
            {candidate.archive_path for candidate in entry.archive_candidates},
            {'archive-one/src/util.c', 'archive-two/src/util.c'})
        self.assertEqual(len(index.candidate_conflicts), 1)
        self.assertEqual(
            len(index.candidate_conflicts[0].archive_ids), 2)

    def test_original_paths_and_approvals_are_separate_documents(self):
        index, _, _ = self._team_fixture()
        with tempfile.TemporaryDirectory() as tmpdir:
            written = EvidenceIndexBundle(index).write(tmpdir)
            self.assertEqual(len(written), 3)
            index_text = (Path(tmpdir) / INDEX_FILENAME).read_text()
            originals_text = (Path(tmpdir) / ORIGINAL_PATHS_FILENAME).read_text()
            approvals_text = (Path(tmpdir) / APPROVALS_FILENAME).read_text()

            self.assertNotIn('/srv/team-a/work', index_text)
            self.assertNotIn('/archive/team-b', index_text)
            self.assertIn('/srv/team-a/work', originals_text)
            self.assertIn('/archive/team-b', originals_text)
            self.assertIn('team-a', approvals_text)
            self.assertIn('team-b', approvals_text)

            loaded = EvidenceIndexBundle.read(tmpdir)
            loaded.index.verify_integrity()
            self.assertEqual(loaded.index.entries, index.entries)
            self.assertEqual(loaded.index.rows, index.rows)
            self.assertEqual(loaded.index.originals, index.originals)
            self.assertEqual(loaded.index.identities, index.identities)
            self.assertEqual(loaded.index.conflicts, index.conflicts)
            self.assertEqual(loaded.index.approvals, index.approvals)

    def test_remap_changes_archive_only(self):
        team_a = _make_v4_line_program(
            ['src'], [('util.c', 1)], _program_for_files(1))
        team_b = _make_v4_line_program(
            ['tools'], [('util.c', 1)], _program_for_files(1))
        index = build_line_table_index_from_sources(
            [
                LineTableSource(team_a, comp_dir='/old/a', stmt_list_offset=1),
                LineTableSource(team_b, comp_dir='/old/b', stmt_list_offset=2),
            ],
            [MappingApproval('a', '/old/a', 'archive-a')],
            artifact_id='artifact:demo')
        unmapped = [
            entry for entry in index.entries
            if index.original_for_evidence(entry.evidence_id).comp_dir == '/old/b'
        ][0]
        self.assertEqual(unmapped.archive_status, ArchiveStatus.UNMAPPED)

        remapped = index.remap([
            MappingApproval('a', '/old/a', 'archive-a'),
            MappingApproval('b', '/old/b', 'archive-b'),
        ])
        remapped_entry = [
            entry for entry in remapped.entries
            if entry.evidence_id == unmapped.evidence_id
        ][0]
        self.assertEqual(remapped_entry.archive_status, ArchiveStatus.MAPPED)
        self.assertEqual(remapped_entry.archive_path, 'archive-b/tools/util.c')
        self.assertEqual(
            remapped.original_for_evidence(unmapped.evidence_id),
            index.original_for_evidence(unmapped.evidence_id))
        self.assertEqual(
            remapped.evidence_for_id(unmapped.evidence_id).row_ids,
            unmapped.row_ids)

    def test_building_does_not_mutate_line_program_header(self):
        line_program = _make_v4_line_program(
            ['src'], [('util.c', 1)], _program_for_files(1))
        before = list(line_program.header.file_entry)
        build_line_table_index_from_sources(
            [LineTableSource(line_program, comp_dir='/old', stmt_list_offset=0)],
            [MappingApproval('a', '/old', 'archive')],
            artifact_id='artifact:demo')
        self.assertEqual(list(line_program.header.file_entry), before)

    def test_dwarf5_real_elf(self):
        path = os.path.join(
            'test', 'testfiles_for_unittests', 'dwarfv5_basic.elf')
        with open(path, 'rb') as stream:
            index = build_line_table_index(
                ELFFile(stream),
                [MappingApproval('junk', '/junk', 'built')],
                artifact_id='artifact:dwarfv5')

        self.assertEqual(len(index.entries), 1)
        entry = index.entries[0]
        self.assertEqual(entry.dwarf_version, 5)
        self.assertEqual(entry.file_number, 0)
        self.assertEqual(entry.table_index, 0)
        self.assertEqual(entry.source, EntrySource.HEADER)
        self.assertEqual(entry.archive_path, 'built/hello.c')
        self.assertEqual(
            index.original_for_evidence(entry.evidence_id).path,
            '/junk/hello.c')
        self.assertTrue(index.rows)
        self.assertEqual(
            {row.evidence_id for row in index.rows}, {entry.evidence_id})

    def test_reverse_lookup_is_consistent(self):
        index, _, _ = self._team_fixture()
        for entry in index.entries:
            resolution = index.resolve(entry.evidence_id)
            self.assertEqual(resolution.evidence, entry)
            self.assertEqual(
                resolution.original.original_path_id,
                index.reverse_mapping[entry.evidence_id])
            if entry.archive_id is not None:
                self.assertIn(
                    entry.evidence_id,
                    index.archive_to_evidence[entry.archive_id])
        for row in index.rows:
            if row.evidence_id is not None:
                self.assertEqual(
                    index.evidence_for_id(row.evidence_id).evidence_id,
                    row.evidence_id)

    def test_approval_roots_must_not_escape_archive(self):
        with self.assertRaises(ValueError):
            MappingApproval('bad', '/old', '/absolute')
        with self.assertRaises(ValueError):
            MappingApproval('bad', '/old', '../outside')
        with self.assertRaises(ValueError):
            ApprovalStore([
                MappingApproval('same', '/old', 'a'),
                MappingApproval('same', '/other', 'b'),
            ])


if __name__ == '__main__':
    unittest.main()
