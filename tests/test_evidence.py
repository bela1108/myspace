#!/usr/bin/env python3
#
# End-to-end test for the dual-source device-info evidence model:
# a minimal dump plus two conflicting submission annotations are
# persisted, an interpretation is selected, then undone, and the
# facts are restored from the original evidence.

import io
import json
import os
import shutil
import struct
import tempfile
import unittest

from minidump.minidumpfile import MinidumpFile
from minidump.evidence import DeviceInfoEvidence, DUMP_SOURCE_ID


def build_minimal_dump(build_number=19045, csd=''):
	"""Minimal valid minidump: header + SystemInfo stream only."""
	csd_bytes = csd.encode('utf-16-le')
	header = b'MDMP' + struct.pack('<HHIIIII', 0xA793, 0, 1, 28, 0, 0, 0)
	dir_rva = len(header)
	sysinfo_rva = dir_rva + 12  # header + one directory entry
	csd_rva = sysinfo_rva + 48

	sysinfo = struct.pack('<HHHBB', 9, 6, 0x1A01, 8, 1)  # AMD64, 8 CPUs, workstation
	sysinfo += struct.pack('<IIII', 10, 0, build_number, 2)  # Win10, VER_PLATFORM_WIN32_NT
	sysinfo += struct.pack('<I', csd_rva)
	sysinfo += struct.pack('<HH', 0x100, 0)  # SuiteMask, Reserved2
	sysinfo += struct.pack('<QQ', 0, 0)  # ProcessorFeatures (non-INTEL branch)
	assert len(sysinfo) == 48

	directory = struct.pack('<III', 7, len(sysinfo), sysinfo_rva)  # SystemInfoStream
	return header + directory + sysinfo + struct.pack('<I', len(csd_bytes)) + csd_bytes


class TestDualSourceEvidence(unittest.TestCase):
	def setUp(self):
		self.tmpdir = tempfile.mkdtemp(prefix='minidump-evidence-')
		self.dump_path = os.path.join(self.tmpdir, 'crash.mdmp')
		self.anno_a_path = os.path.join(self.tmpdir, 'annotation-a.json')
		self.anno_b_path = os.path.join(self.tmpdir, 'annotation-b.json')
		self.evidence_path = os.path.join(self.tmpdir, 'evidence.json')

		with open(self.dump_path, 'wb') as f:
			f.write(build_minimal_dump(build_number=19045))
		# Two conflicting submission annotations: they disagree with the
		# dump (and each other) on BuildNumber, and each carries facts
		# the other sources lack.
		with open(self.anno_a_path, 'w') as f:
			json.dump({'BuildNumber': 19045, 'DeviceModel': 'Surface Pro 9'}, f)
		with open(self.anno_b_path, 'w') as f:
			json.dump({'BuildNumber': 22621, 'DeviceVendor': 'Contoso'}, f)

	def tearDown(self):
		shutil.rmtree(self.tmpdir, ignore_errors=True)

	def _collect_evidence(self):
		mf = MinidumpFile.parse(self.dump_path)
		self.addCleanup(mf.file_handle.close)
		ev = DeviceInfoEvidence.from_minidump(mf)
		with open(self.anno_a_path) as f:
			ev.add_annotation(json.load(f), 'submission-a', origin=self.anno_a_path)
		with open(self.anno_b_path) as f:
			ev.add_annotation(json.load(f), 'submission-b', origin=self.anno_b_path)
		return mf, ev

	def test_merging_never_overwrites(self):
		mf, ev = self._collect_evidence()
		# evidence is attached to the read result
		self.assertIs(mf.device_info_evidence, ev)
		# all three claims for BuildNumber survive side by side
		self.assertEqual(
			ev.values_by_source('BuildNumber'),
			{DUMP_SOURCE_ID: 19045, 'submission-a': 19045, 'submission-b': 22621},
		)
		self.assertEqual(len(ev.claims_for('BuildNumber')), 3)
		# the conflict is reported, not merged away
		self.assertIn('BuildNumber', ev.conflicts())
		rows = {row['field']: row for row in ev.side_by_side()}
		self.assertTrue(rows['BuildNumber']['conflict'])
		self.assertEqual(rows['BuildNumber']['values']['submission-b'], 22621)

	def test_missing_field_points_to_supplement(self):
		mf, ev = self._collect_evidence()
		# the dump has no DeviceModel; the evidence says where to get it
		self.assertIn(DUMP_SOURCE_ID, ev.missing_in('DeviceModel'))
		supplements = ev.supplement_for('DeviceModel')
		self.assertEqual(len(supplements), 1)
		self.assertEqual(supplements[0].source_id, 'submission-a')
		self.assertEqual(supplements[0].locator, 'DeviceModel')
		# explain() carries the same guidance plus every claim
		info = ev.explain('DeviceVendor')
		self.assertEqual(info['missing_in'], [DUMP_SOURCE_ID, 'submission-a'])
		self.assertEqual(info['supplements'][0]['source_id'], 'submission-b')
		# selecting from a source that lacks the field fails with guidance
		with self.assertRaises(KeyError) as ctx:
			ev.adopt({'DeviceModel': DUMP_SOURCE_ID}, label='bad-pick')
		self.assertIn('submission-a', str(ctx.exception))

	def test_interpretations_coexist_and_undo_restores(self):
		mf, ev = self._collect_evidence()
		ev.adopt({'BuildNumber': DUMP_SOURCE_ID}, label='trust-dump')
		self.assertEqual(ev.resolve('BuildNumber'), 19045)
		# a rival interpretation is layered on top, not merged destructively
		ev.adopt({'BuildNumber': 'submission-b'}, label='trust-uploader')
		self.assertEqual(ev.resolve('BuildNumber'), 22621)
		# undo the second interpretation: the first one is back
		ev.undo()
		self.assertEqual(ev.current.label, 'trust-dump')
		self.assertEqual(ev.resolve('BuildNumber'), 19045)
		# undo again: no interpretation, but the raw evidence is intact
		ev.undo()
		self.assertIsNone(ev.current)
		self.assertIsNone(ev.resolve('BuildNumber'))
		self.assertEqual(len(ev.claims_for('BuildNumber')), 3)
		self.assertIsNone(ev.undo())  # undo on empty history is a no-op

	def test_persisted_evidence_supports_undo_after_reload(self):
		mf, ev = self._collect_evidence()
		ev.adopt({'BuildNumber': 'submission-b'}, label='trust-uploader')
		ev.save(self.evidence_path)

		# everything is on disk now: minimal dump, two annotations, evidence
		loaded = DeviceInfoEvidence.load(self.evidence_path)
		self.assertEqual(loaded.current.label, 'trust-uploader')
		self.assertEqual(loaded.resolve('BuildNumber'), 22621)
		# undo the previously selected interpretation after reload
		loaded.undo()
		self.assertIsNone(loaded.current)
		# and restore a fresh interpretation from the original evidence
		self.assertEqual(len(loaded.claims_for('BuildNumber')), 3)
		loaded.adopt({'BuildNumber': DUMP_SOURCE_ID}, label='restored-from-dump')
		self.assertEqual(loaded.resolve('BuildNumber'), 19045)
		# the dump file itself still parses to the same facts
		mf2 = MinidumpFile.parse(self.dump_path)
		self.addCleanup(mf2.file_handle.close)
		self.assertEqual(mf2.sysinfo.BuildNumber, 19045)
		self.assertEqual(mf2.sysinfo.OperatingSystem, 'Windows 10 - 22H2')


if __name__ == '__main__':
	unittest.main()
