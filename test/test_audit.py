import io
import json
import os
import struct
import tempfile
import unittest

from elftools.audit import (
    ArchiveError,
    Registry,
    RegistryEntry,
    audit_archive,
    certified_paths,
    iter_archive_members,
    registry_from_mapping,
)


def _uleb128(value: int) -> bytes:
    encoded = []
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            encoded.append(byte | 0x80)
        else:
            encoded.append(byte)
            return bytes(encoded)


def _compile_unit_header(payload_length: int) -> bytes:
    return struct.pack('<IHIB', payload_length + 7, 4, 0, 8)


def _make_elf(debug_info: bytes, debug_abbrev: bytes, debug_strings: bytes) -> bytes:
    sections = [
        ('.debug_info', debug_info),
        ('.debug_abbrev', debug_abbrev),
        ('.debug_str', debug_strings),
    ]
    section_names = [name for name, _ in sections]
    section_header_string_table = (
        b'\0' + b'\0'.join(name.encode() for name in section_names) +
        b'\0.shstrtab\0')
    sections.append(('.shstrtab', section_header_string_table))

    offsets = []
    current_offset = 64
    for _, data in sections:
        offsets.append(current_offset)
        current_offset += len(data)

    section_header_offset = current_offset
    section_count = len(sections) + 1
    header = bytearray(64)
    header[:4] = b'\x7fELF'
    header[4] = 2
    header[5] = 1
    header[6] = 1
    struct.pack_into(
        '<HHIQQQIHHHHHH', header, 16, 1, 62, 1, 0, 0,
        section_header_offset, 0, 64, 0, 0, 64,
        section_count, section_count - 1)

    output = bytearray(header)
    for _, data in sections:
        output.extend(data)

    name_offsets = {}
    name_offset = 1
    for name in section_names:
        name_offsets[name] = name_offset
        name_offset += len(name) + 1
    name_offsets['.shstrtab'] = name_offset

    output.extend(b'\0' * 64)
    for (name, data), offset in zip(sections, offsets):
        section_type = 3 if name == '.shstrtab' else 1
        output.extend(struct.pack(
            '<IIQQQQIIQQ', name_offsets[name], section_type, 0, 0,
            offset, len(data), 0, 0, 1, 0))
    return bytes(output)


def _cross_unit_elf() -> bytes:
    strings = b'\0inline_helper\0/build/source.c\0/build\0'
    function_name_offset = 1
    source_path_offset = 15
    build_directory_offset = 29
    abbreviations = b''.join((
        _uleb128(1), _uleb128(0x11), b'\x01',
        _uleb128(0x03), _uleb128(0x0E),
        _uleb128(0x1B), _uleb128(0x0E), b'\0\0',
        _uleb128(2), _uleb128(0x2E), b'\0',
        _uleb128(0x03), _uleb128(0x0E), b'\0\0',
        _uleb128(3), _uleb128(0x1D), b'\0',
        _uleb128(0x31), _uleb128(0x10), b'\0\0', b'\0',
    ))
    origin_payload = (
        _uleb128(1) +
        struct.pack('<II', source_path_offset, build_directory_offset) +
        _uleb128(2) + struct.pack('<I', function_name_offset))
    inline_payload = (
        _uleb128(1) +
        struct.pack('<II', source_path_offset, build_directory_offset) +
        _uleb128(3) + struct.pack('<I', 20))
    debug_info = (
        _compile_unit_header(len(origin_payload)) + origin_payload +
        _compile_unit_header(len(inline_payload)) + inline_payload)
    return _make_elf(debug_info, abbreviations, strings)


def _identityless_elf() -> bytes:
    abbreviations = b''.join((
        _uleb128(1), _uleb128(0x11), b'\0', b'\0\0',
        _uleb128(2), _uleb128(0x2E), b'\0', b'\0\0',
        _uleb128(3), _uleb128(0x1D), b'\0',
        _uleb128(0x31), _uleb128(0x10), b'\0\0', b'\0',
    ))
    origin_payload = _uleb128(1) + _uleb128(2)
    inline_payload = _uleb128(1) + _uleb128(3) + struct.pack('<I', 12)
    debug_info = (
        _compile_unit_header(len(origin_payload)) + origin_payload +
        _compile_unit_header(len(inline_payload)) + inline_payload)
    return _make_elf(debug_info, abbreviations, b'\0')


def _unresolved_elf() -> bytes:
    abbreviations = b''.join((
        _uleb128(1), _uleb128(0x11), b'\x01',
        _uleb128(0x03), _uleb128(0x0E),
        _uleb128(0x1B), _uleb128(0x0E), b'\0\0',
        _uleb128(3), _uleb128(0x1D), b'\0',
        _uleb128(0x31), _uleb128(0x10), b'\0\0', b'\0',
    ))
    payload = (
        _uleb128(1) + struct.pack('<II', 15, 29) +
        _uleb128(3) + struct.pack('<I', 999))
    debug_info = _compile_unit_header(len(payload)) + payload
    strings = b'\0inline_helper\0/build/source.c\0/build\0'
    return _make_elf(debug_info, abbreviations, strings)


def _archive_header(name: str, size: int) -> bytes:
    return (
        name.ljust(16).encode('ascii') +
        b'0           0     0     100644  ' +
        str(size).rjust(10).encode('ascii') + b'`\n')


def _make_archive(members: list[tuple[str, bytes]]) -> bytes:
    output = bytearray(b'!<arch>\n')
    for name, data in members:
        output.extend(_archive_header(name + '/', len(data)))
        output.extend(data)
        if len(data) % 2:
            output.extend(b'\n')
    return bytes(output)


class TestAuditArchive(unittest.TestCase):
    def setUp(self) -> None:
        self.good_elf = _cross_unit_elf()
        self.identityless_elf = _identityless_elf()
        self.archive_data = _make_archive([
            ('debug.o', self.good_elf),
            ('debug.o', self.identityless_elf),
            ('unauthorized.o', self.good_elf),
            ('broken.o', _unresolved_elf()),
            ('text.txt', b'not an ELF member'),
        ])
        self.registry = Registry(frozenset((
            RegistryEntry(
                archive_path='audit.a', member_name='debug.o',
                member_occurrence=0, role='replacement',
                allowed_references=frozenset(('inline_helper',)),
                source_identity='/build/source.c'),
            RegistryEntry(
                archive_path='audit.a', member_name='debug.o',
                member_occurrence=1, role='replacement',
                allowed_references=frozenset(('inline_helper',)),
                source_identity='/build/source.c'),
            RegistryEntry(
                archive_path='audit.a', member_name='unauthorized.o',
                member_occurrence=0, role='replacement',
                allowed_references=frozenset(),
                source_identity='/build/source.c'),
            RegistryEntry(
                archive_path='audit.a', member_name='broken.o',
                member_occurrence=0, role='replacement',
                allowed_references=frozenset(('inline_helper',)),
                source_identity='/build/source.c'),
        )))

    def test_archive_preserves_repeated_member_references(self) -> None:
        members = iter_archive_members(io.BytesIO(self.archive_data))
        self.assertEqual(
            [(member.name, member.occurrence) for member in members],
            [('debug.o', 0), ('debug.o', 1), ('unauthorized.o', 0),
             ('broken.o', 0), ('text.txt', 0)])

    def test_only_resolvable_authorized_reference_is_certified(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            archive_path = os.path.join(directory, 'audit.a')
            with open(archive_path, 'wb') as stream:
                stream.write(self.archive_data)
            paths = audit_archive(archive_path, self.registry)

        self.assertEqual(len(paths), 5)
        good, identityless, unauthorized, unresolved, non_elf = paths
        self.assertEqual(good.member_occurrence, 0)
        self.assertEqual(good.member_name, 'debug.o')
        self.assertEqual(good.reference_name, 'inline_helper')
        self.assertEqual(good.reference_form, 'DW_FORM_ref_addr')
        self.assertEqual(good.origin_compile_unit_offset, 25)
        self.assertEqual(good.target_compile_unit_offset, 0)
        self.assertNotEqual(good.origin_compile_unit_offset,
                            good.target_compile_unit_offset)
        self.assertEqual(good.target_identity.compilation_path,
                         '/build/source.c')
        self.assertTrue(good.certified)
        self.assertEqual(good.reasons, ())

        self.assertEqual(identityless.member_name, 'debug.o')
        self.assertFalse(identityless.certified)
        self.assertIn('debug artifact lacks source identity material',
                      identityless.reasons)

        self.assertEqual(unauthorized.member_name, 'unauthorized.o')
        self.assertFalse(unauthorized.certified)
        self.assertIn('replacement artifact may not provide this reference',
                      unauthorized.reasons)

        self.assertEqual(unresolved.member_name, 'broken.o')
        self.assertIsNone(unresolved.target_identity)
        self.assertFalse(unresolved.certified)
        self.assertTrue(any('unresolvable cross-unit reference' in reason
                            for reason in unresolved.reasons))
        self.assertEqual(non_elf.member_name, 'text.txt')
        self.assertFalse(non_elf.parseable_elf)
        self.assertFalse(non_elf.certified)
        self.assertEqual([path.member_name for path in certified_paths(paths)],
                         ['debug.o'])


    def test_identity_mismatch_and_unregistered_members_are_rejected(self) -> None:
        registry = Registry(frozenset((
            RegistryEntry(
                archive_path='audit.a', member_name='debug.o',
                member_occurrence=0, role='replacement',
                allowed_references=frozenset(('inline_helper',)),
                source_identity='/build/other.c'),
        )))
        with tempfile.TemporaryDirectory() as directory:
            archive_path = os.path.join(directory, 'audit.a')
            with open(archive_path, 'wb') as stream:
                stream.write(self.archive_data)
            paths = audit_archive(archive_path, registry)

        mismatched, identityless, unauthorized, unresolved, non_elf = paths
        self.assertFalse(mismatched.certified)
        self.assertIn('resolved source identity does not match registry',
                      mismatched.reasons)
        self.assertFalse(identityless.certified)
        self.assertIn('debug artifact is not registered', identityless.reasons)
        self.assertFalse(unauthorized.certified)
        self.assertIn('debug artifact is not registered',
                      unauthorized.reasons)
        self.assertFalse(unresolved.certified)
        self.assertIn('debug artifact is not registered', unresolved.reasons)
        self.assertFalse(non_elf.certified)
        self.assertIn('debug artifact is not registered', non_elf.reasons)
        self.assertEqual(certified_paths(paths), [])

    def test_replacement_registry_requires_authorization_and_identity(self) -> None:
        with self.assertRaisesRegex(ValueError, 'allowed_references'):
            registry_from_mapping({'debug_artifacts': [{
                'archive_path': 'audit.a',
                'member_name': 'debug.o',
                'role': 'replacement',
                'allowed_references': [],
                'source_identity': '/build/source.c',
            }]})

        with self.assertRaisesRegex(ValueError, 'source_identity'):
            registry_from_mapping({'debug_artifacts': [{
                'archive_path': 'audit.a',
                'member_name': 'debug.o',
                'role': 'replacement',
                'allowed_references': ['inline_helper'],
            }]})

    def test_original_artifact_does_not_need_replacement_authorization(self) -> None:
        registry = Registry(frozenset((
            RegistryEntry(
                archive_path='audit.a',
                member_name='debug.o',
                member_occurrence=0,
                role='original',
                allowed_references=frozenset(),
                source_identity='/build/source.c'),
        )))

        with tempfile.TemporaryDirectory() as directory:
            archive_path = os.path.join(directory, 'audit.a')
            with open(archive_path, 'wb') as stream:
                stream.write(self.archive_data)
            paths = audit_archive(archive_path, registry)

        self.assertTrue(paths[0].certified)
        self.assertEqual(paths[0].role, 'original')
        self.assertEqual(
            [path.member_name for path in certified_paths(paths)],
            ['debug.o'])

    def test_registry_can_be_loaded_as_json(self) -> None:
        payload = {'debug_artifacts': [{
            'archive_path': 'audit.a',
            'member_name': 'debug.o',
            'member_occurrence': 0,
            'role': 'replacement',
            'allowed_references': ['inline_helper'],
            'source_identity': '/build/source.c',
        }]}
        with tempfile.TemporaryDirectory() as directory:
            archive_path = os.path.join(directory, 'audit.a')
            registry_path = os.path.join(directory, 'registry.json')
            with open(archive_path, 'wb') as stream:
                stream.write(self.archive_data)
            with open(registry_path, 'w', encoding='utf-8') as stream:
                json.dump(payload, stream)
            paths = audit_archive(archive_path, registry_path)
        self.assertTrue(any(path.certified for path in paths))


    def test_gnu_and_bsd_long_archive_names_are_decoded(self) -> None:
        elf_data = self.good_elf
        long_name = 'a-very-long-debug-artifact-name.o'
        gnu_long_names = long_name.encode() + b'/\n'
        gnu_archive = b'!<arch>\n' + _archive_header('//', len(gnu_long_names))
        gnu_archive += gnu_long_names
        if len(gnu_long_names) % 2:
            gnu_archive += b'\n'
        gnu_archive += _archive_header('/0', len(elf_data)) + elf_data
        if len(elf_data) % 2:
            gnu_archive += b'\n'

        gnu_members = iter_archive_members(io.BytesIO(gnu_archive))
        self.assertEqual([member.name for member in gnu_members], [long_name])
        self.assertEqual(gnu_members[0].data, elf_data)

        name_bytes = long_name.encode() + b'\0'
        bsd_data = name_bytes + elf_data
        bsd_archive = (
            b'!<arch>\n' +
            _archive_header('#1/' + str(len(name_bytes)), len(bsd_data)) +
            bsd_data)
        if len(bsd_data) % 2:
            bsd_archive += b'\n'

        bsd_members = iter_archive_members(io.BytesIO(bsd_archive))
        self.assertEqual([member.name for member in bsd_members], [long_name])
        self.assertEqual(bsd_members[0].data, elf_data)

    def test_rejects_non_archive(self) -> None:
        with self.assertRaises(ArchiveError):
            iter_archive_members(io.BytesIO(b'not an archive'))


if __name__ == '__main__':
    unittest.main()
