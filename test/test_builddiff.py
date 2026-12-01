import os
import unittest

from elftools.elf.builddiff import (
    collect_elf_evidence,
    compare_elf_evidence,
    compare_elf_files,
)


def _symbol(name, value, size, debug_ranges=None, aranges=None,
            tables=('.symtab',)):
    return {
        'name': name,
        'value': value,
        'size': size,
        'type': 'STT_FUNC',
        'bind': 'STB_GLOBAL',
        'visibility': 'STV_DEFAULT',
        'shndx': 1,
        'tables': list(tables),
        'aliases': [],
        'debug_ranges': list(debug_ranges or []),
        'aranges': list(aranges or []),
        'range': [],
        'range_source': None,
    }


def _evidence(symbols, observations=None):
    return {
        'identity': {'path': 'fixture'},
        'observations': observations or {
            'symbol_tables': ['.symtab'],
            'partial_strip': False,
        },
        'symbols': {symbol['name']: symbol for symbol in symbols},
    }


class TestBuildDiff(unittest.TestCase):
    def test_absolute_layout_shift_is_not_a_range_change(self):
        left = _evidence([_symbol('main', 0x1000, 0x20)])
        right = _evidence([_symbol('main', 0x2000, 0x20)])
        report = compare_elf_evidence(left, right, include_unchanged=True)
        self.assertEqual(report['summary']['changed'], 0)
        self.assertEqual(report['summary']['unchanged'], 1)
        self.assertEqual(report['unchanged'][0]['name'], 'main')

    def test_size_change_is_reported(self):
        left = _evidence([_symbol('grow', 0x1000, 0x10)])
        right = _evidence([_symbol('grow', 0x2000, 0x20)])
        report = compare_elf_evidence(left, right)
        self.assertEqual(report['summary']['changed'], 1)
        self.assertEqual(report['changed'][0]['name'], 'grow')
        self.assertEqual(report['changed'][0]['left']['source'], 'symbol_size')

    def test_debug_ranges_are_compared_like_for_like(self):
        left = _evidence([_symbol(
            'cold_hot', 0x1000, 0x10,
            debug_ranges=[(0x1000, 0x1010), (0x1100, 0x1110)])])
        shifted = _evidence([_symbol(
            'cold_hot', 0x2000, 0x10,
            debug_ranges=[(0x2000, 0x2010), (0x2100, 0x2110)])])
        repacked = _evidence([_symbol(
            'cold_hot', 0x2000, 0x10,
            debug_ranges=[(0x2000, 0x2010), (0x2090, 0x20a0)])])

        shifted_report = compare_elf_evidence(left, shifted, include_unchanged=True)
        self.assertEqual(shifted_report['summary']['changed'], 0)
        self.assertEqual(shifted_report['summary']['unchanged'], 1)

        repacked_report = compare_elf_evidence(left, repacked)
        self.assertEqual(repacked_report['summary']['changed'], 1)
        self.assertEqual(repacked_report['changed'][0]['left']['source'],
                         'debug_ranges')

    def test_missing_symbol_does_not_stop_other_comparisons(self):
        left = _evidence([
            _symbol('same', 0x1000, 0x10),
            _symbol('gone', 0x1010, 0x10),
        ])
        right = _evidence([_symbol('same', 0x2000, 0x10)])
        report = compare_elf_evidence(left, right, include_unchanged=True)
        self.assertEqual(report['summary']['missing'], 1)
        self.assertEqual(report['summary']['unchanged'], 1)
        self.assertEqual(report['missing'][0]['name'], 'gone')
        self.assertEqual(report['missing'][0]['present_in'], 'left')

    def test_partial_strip_is_missing_and_remaining_symbols_compare(self):
        left = _evidence([
            _symbol('shared', 0x1000, 0x10),
            _symbol('local_only', 0x1010, 0x10),
        ])
        right = _evidence(
            [_symbol('shared', 0x2000, 0x10, tables=('.dynsym',))],
            observations={
                'symbol_tables': ['.dynsym'],
                'partial_strip': True,
            })
        report = compare_elf_evidence(left, right, include_unchanged=True)
        self.assertEqual(report['summary']['missing'], 1)
        self.assertEqual(report['missing'][0]['name'], 'local_only')
        self.assertTrue(report['missing'][0]['absent_observations']['partial_strip'])
        self.assertEqual(report['summary']['unchanged'], 1)
        self.assertEqual(report['unchanged'][0]['name'], 'shared')

    def test_both_symbols_but_no_range_evidence_is_insufficient(self):
        left = _evidence([_symbol('opaque', 0x1000, 0)])
        right = _evidence([_symbol('opaque', 0x2000, 0)])
        report = compare_elf_evidence(left, right)
        self.assertEqual(report['summary']['insufficient'], 1)
        self.assertEqual(report['insufficient'][0]['name'], 'opaque')
        self.assertEqual(report['summary']['changed'], 0)

    def test_collects_both_symbol_tables_and_debug_evidence(self):
        path = os.path.join('examples', 'sample_exe64.elf')
        evidence = collect_elf_evidence(path)
        self.assertEqual(evidence['observations']['symbol_tables'],
                         ['.dynsym', '.symtab'])
        self.assertEqual(evidence['identity']['sha256'], 'ed962e720936')
        self.assertTrue(evidence['identity']['build_id'])
        self.assertIn('main', evidence['symbols'])
        main = evidence['symbols']['main']
        self.assertIn('.symtab', main['tables'])
        self.assertEqual(main['range_source'], 'debug_ranges')
        self.assertGreater(len(main['debug_ranges']), 0)

    def test_real_partial_aranges_does_not_create_false_changes(self):
        base = os.path.join('test', 'testfiles_for_unittests')
        report = compare_elf_files(
            os.path.join(base, 'aranges_complete.so.elf'),
            os.path.join(base, 'aranges_partial.so.elf'))
        self.assertEqual(report['summary']['changed'], 0)
        self.assertEqual(report['summary']['missing'], 0)


if __name__ == '__main__':
    unittest.main()
