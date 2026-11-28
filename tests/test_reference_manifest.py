import json
import os
import shutil
import tempfile
import unittest

from minidump.manifest import (
	RangeLedger,
	build_reference_manifest,
	main,
	verify_receipt,
	verify_reference_manifest,
)
from minidump.minidumpfile import MinidumpFile
from tests.fixture import MODULE_BASE, MODULE_END, MODULE_SIZE, build_demo_dump


class ReferenceManifestTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		cls.tmpdir = tempfile.mkdtemp(prefix='minidump-manifest-')
		cls.dump_path = os.path.join(cls.tmpdir, 'demo.dmp')
		build_demo_dump(cls.dump_path)
		cls.minidump = MinidumpFile.parse(cls.dump_path)
		cls.reader = cls.minidump.get_reader()

	@classmethod
	def tearDownClass(cls):
		cls.minidump.file_handle.close()
		shutil.rmtree(cls.tmpdir)

	def test_manifest_uses_directory_and_reader_and_clips_to_module(self):
		manifest = build_reference_manifest(self.reader, module='demo.dll')
		self.assertEqual(manifest['format'], 'minidump.reference-manifest')
		self.assertEqual(manifest['sample']['artifact'], 'demo.dmp')
		self.assertEqual(manifest['module']['base_address'], MODULE_BASE)
		self.assertEqual(manifest['module']['end_address'], MODULE_END)
		self.assertEqual(manifest['range_count'], 4)
		self.assertEqual([item['range_id'] for item in manifest['ranges']], ['r0000', 'r0001', 'r0002', 'r0003'])
		streams = {item['stream_type'] for item in manifest['directories']}
		self.assertIn('ModuleListStream', streams)
		self.assertIn('MemoryListStream', streams)
		# The range which starts inside the module but extends past it is clipped.
		last = manifest['ranges'][-1]
		self.assertEqual((last['start'], last['end'], last['size']), (0x3700, MODULE_END, 0x100))
		self.assertNotEqual(last['file_offset'], 0)
		for item in manifest['ranges']:
			self.assertLessEqual(item['start'], MODULE_END)
			self.assertLessEqual(item['size'], item['source']['segment_size'])
			self.assertFalse(item['content']['embedded'])

	def test_manifest_never_embeds_memory_content(self):
		manifest = build_reference_manifest(self.minidump, module='demo.dll')
		text = json.dumps(manifest, sort_keys=True)
		self.assertNotIn('ALPHA_MEMORY_CONTENT', text)
		self.assertNotIn('OUTSIDE_SECRET_CONTENT', text)
		self.assertNotIn('BETA_MEMORY_CONTENT', text)

	def test_manifest_verifies_against_the_sampling(self):
		manifest = build_reference_manifest(self.dump_path, module='demo.dll')
		report = verify_reference_manifest(manifest, sample=self.dump_path)
		self.assertTrue(report['ok'], report)
		self.assertTrue(report['manifest_sha256_ok'])
		self.assertTrue(report['sample_sha256_ok'])
		self.assertEqual(report['checked_ranges'], 4)

		tampered = json.loads(json.dumps(manifest))
		tampered['ranges'][0]['start'] += 1
		report = verify_reference_manifest(tampered, sample=self.dump_path)
		self.assertFalse(report['manifest_sha256_ok'])

		other = os.path.join(self.tmpdir, 'other.dmp')
		with open(self.dump_path, 'rb') as fin, open(other, 'wb') as fout:
			data = bytearray(fin.read())
			data[-1] ^= 0xFF
			fout.write(data)
		report = verify_reference_manifest(manifest, sample=other)
		self.assertFalse(report['ok'])
		self.assertFalse(report['sample_sha256_ok'])

	def test_third_cumulative_record_keeps_the_rejected_interval(self):
		manifest = build_reference_manifest(self.minidump, module='demo.dll')
		ledger = RangeLedger(manifest)
		ledger.accept('r0000')
		ledger.reject('r0001')
		ledger.accept('r0002')
		receipt = ledger.export()

		self.assertEqual(receipt['sequence'], 3)
		self.assertEqual([item['sequence'] for item in receipt['decisions']], [1, 2, 3])
		self.assertEqual(receipt['accepted'], [
			{'start': 0x1000, 'end': 0x1800, 'size': 0x800},
			{'start': 0x3000, 'end': 0x3600, 'size': 0x600},
		])
		self.assertEqual(receipt['rejected'], [{'start': 0x2000, 'end': 0x2400, 'size': 0x400}])
		self.assertEqual(receipt['rejected_history'], receipt['rejected'])
		self.assertEqual(receipt['pending'], [{'start': 0x3700, 'end': 0x3800, 'size': 0x100}])
		statuses = {item['range_id']: item['status'] for item in receipt['ranges']}
		self.assertEqual(statuses, {'r0000': 'accepted', 'r0001': 'rejected', 'r0002': 'accepted', 'r0003': 'pending'})

	def test_partial_rejection_is_an_exact_hole_after_later_accept(self):
		manifest = build_reference_manifest(self.minidump, module='demo.dll')
		ledger = RangeLedger(manifest)
		ledger.accept('r0002')
		ledger.reject('r0002', start=0x3100, end=0x3200)
		ledger.accept('r0003')
		receipt = ledger.export()

		self.assertEqual(receipt['accepted'], [
			{'start': 0x3000, 'end': 0x3100, 'size': 0x100},
			{'start': 0x3200, 'end': 0x3600, 'size': 0x400},
			{'start': 0x3700, 'end': 0x3800, 'size': 0x100},
		])
		self.assertEqual(receipt['rejected'], [{'start': 0x3100, 'end': 0x3200, 'size': 0x100}])
		range_row = [item for item in receipt['ranges'] if item['range_id'] == 'r0002'][0]
		self.assertEqual(range_row['status'], 'partial')
		self.assertEqual(range_row['rejected'], [{'start': 0x3100, 'end': 0x3200, 'size': 0x100}])
		self.assertEqual(range_row['accepted'], [
			{'start': 0x3000, 'end': 0x3100, 'size': 0x100},
			{'start': 0x3200, 'end': 0x3600, 'size': 0x400},
		])

	def test_accept_does_not_silently_undo_prior_rejection(self):
		manifest = build_reference_manifest(self.minidump, module='demo.dll')
		ledger = RangeLedger(manifest)
		ledger.accept('r0001')
		ledger.reject('r0001')
		ledger.accept('r0001')
		receipt = ledger.export()
		self.assertEqual(receipt['accepted'], [])
		self.assertEqual(receipt['rejected'], [{'start': 0x2000, 'end': 0x2400, 'size': 0x400}])
		self.assertEqual(receipt['rejected_history'], receipt['rejected'])

		# Reinstatement is explicit and remains visible in the rejection history.
		ledger.reinstate('r0001')
		receipt = ledger.export()
		self.assertEqual(receipt['accepted'], [{'start': 0x2000, 'end': 0x2400, 'size': 0x400}])
		self.assertEqual(receipt['rejected'], [])
		self.assertEqual(receipt['rejected_history'], [{'start': 0x2000, 'end': 0x2400, 'size': 0x400}])

	def test_ledger_and_receipt_are_replayable_and_tamper_evident(self):
		manifest = build_reference_manifest(self.minidump, module='demo.dll')
		ledger = RangeLedger(manifest)
		ledger.accept('r0000')
		ledger.reject('r0001')
		receipt = ledger.export()
		self.assertTrue(verify_receipt(receipt, manifest=manifest)['ok'])

		ledger2 = RangeLedger.from_dict(manifest, ledger.to_dict())
		self.assertEqual(ledger2.export(), receipt)
		changed = json.loads(json.dumps(receipt))
		changed['rejected'] = []
		self.assertFalse(verify_receipt(changed, manifest=manifest)['ok'])

	def test_cli_build_accept_reject_export(self):
		manifest_path = os.path.join(self.tmpdir, 'manifest.json')
		ledger_path = os.path.join(self.tmpdir, 'ledger.json')
		receipt_path = os.path.join(self.tmpdir, 'receipt.json')
		self.assertEqual(main(['build', self.dump_path, '--module', 'demo.dll', '-o', manifest_path]), 0)
		self.assertEqual(main(['accept', manifest_path, 'r0000', '--ledger', ledger_path]), 0)
		self.assertEqual(main(['reject', manifest_path, 'r0001', '--ledger', ledger_path]), 0)
		self.assertEqual(main(['accept', manifest_path, 'r0002', '--ledger', ledger_path]), 0)
		self.assertEqual(main(['export', manifest_path, '--ledger', ledger_path, '-o', receipt_path]), 0)
		with open(receipt_path, 'r', encoding='utf-8') as fin:
			receipt = json.load(fin)
		self.assertEqual(receipt['sequence'], 3)
		self.assertEqual(receipt['rejected'], [{'start': 0x2000, 'end': 0x2400, 'size': 0x400}])
		self.assertEqual(main(['verify', manifest_path, '--sample', self.dump_path, '-o', os.path.join(self.tmpdir, 'verify.json')]), 0)


if __name__ == '__main__':
	unittest.main()
