#!/usr/bin/env python3
"""Reproduce the reference-manifest acceptance scenario.

The generated dump is synthetic.  The receipt demonstrates that after
accept(r0000), reject(r0001), accept(r0002), the cumulative export still keeps
the exact rejected interval from the second decision.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
	sys.path.insert(0, ROOT)

from minidump.manifest import RangeLedger, build_reference_manifest, verify_receipt, verify_reference_manifest
from minidump.minidumpfile import MinidumpFile
from tests.fixture import build_demo_dump


def main():
	acceptance_dir = os.path.dirname(os.path.abspath(__file__))
	dump_path = os.path.join(acceptance_dir, 'demo.dmp')
	build_demo_dump(dump_path)

	minidump = MinidumpFile.parse(dump_path)
	reader = minidump.get_reader()
	manifest = build_reference_manifest(reader, module='demo.dll')
	with open(os.path.join(acceptance_dir, 'manifest.json'), 'w', encoding='utf-8') as fout:
		json.dump(manifest, fout, indent=2, sort_keys=True)
		fout.write('\n')

	ledger = RangeLedger(manifest)
	ledger.accept('r0000')
	ledger.reject('r0001')
	ledger.accept('r0002')
	ledger.save(os.path.join(acceptance_dir, 'ledger.json'))
	receipt = ledger.export()
	with open(os.path.join(acceptance_dir, 'receipt.json'), 'w', encoding='utf-8') as fout:
		json.dump(receipt, fout, indent=2, sort_keys=True)
		fout.write('\n')

	manifest_report = verify_reference_manifest(manifest, sample=dump_path)
	assert manifest_report['ok'], manifest_report
	assert receipt['sequence'] == 3
	assert receipt['rejected'] == [{'start': 0x2000, 'end': 0x2400, 'size': 0x400}]
	assert receipt['accepted'] == [
		{'start': 0x1000, 'end': 0x1800, 'size': 0x800},
		{'start': 0x3000, 'end': 0x3600, 'size': 0x600},
	]
	assert verify_receipt(receipt, manifest=manifest)['ok']

	minidump.file_handle.close()
	print(json.dumps({
		'sample_id': manifest['sample_id'],
		'manifest_sha256': manifest['manifest_sha256'],
		'range_count': manifest['range_count'],
		'sequence': receipt['sequence'],
		'accepted': receipt['accepted'],
		'rejected': receipt['rejected'],
		'pending': receipt['pending'],
		'manifest_verified': manifest_report['ok'],
		'receipt_verified': True,
	}, indent=2, sort_keys=True))
	return 0


if __name__ == '__main__':
	sys.exit(main())
