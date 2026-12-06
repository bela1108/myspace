#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#

import logging
import sys

from minidump.minidumpfile import MinidumpFile
from minidump.common_structs import hexdump
from minidump.minidumpshell import MinidumpShell
from minidump._version import __banner__


def build_parser():
	import argparse

	parser = argparse.ArgumentParser(description='A parser for minidump files')
	parser.add_argument('minidumpfile', nargs='?', help='path to the minidump file')
	parser.add_argument('-v', '--verbose', action='count', default=0)
	parser.add_argument('-i', '--interactive', action='store_true', help='Interactive minidump shell')
	parser.add_argument('--header', action='store_true', help='File header info')
	parser.add_argument('--modules', action='store_true', help='List modules')
	parser.add_argument('--threads', action='store_true', help='List threads')
	parser.add_argument('--memory', action='store_true', help='List memory')
	parser.add_argument('--sysinfo', action='store_true', help='Show sysinfo')
	parser.add_argument('--comments', action='store_true', help='Show comments')
	parser.add_argument('--exception', action='store_true', help='Show exception records')
	parser.add_argument('--handles', action='store_true', help='List handles')
	parser.add_argument('--misc', action='store_true', help='Show misc info')
	parser.add_argument('--peb', action='store_true', help='Show PEB info')
	parser.add_argument('--all', action='store_true', help='Show all info')
	parser.add_argument('-r', '--read-addr', type=lambda x: int(x, 0), help='Dump a memory region from the process address space')
	parser.add_argument('-s', '--read-size', type=lambda x: int(x, 0), default=0x20, help='Dump a memory region size')

	parser.add_argument('--read-route', action='store_true',
	                    help='Build the source-attested exception/context/memory read route')
	parser.add_argument('--route-case-id', default='', help='Case identifier for the route report')
	parser.add_argument('--route-collection-id', default=None, help='Shared collection identity for same-source gating')
	parser.add_argument('--route-note', action='append', default=[], help='Case note rendered in the report (repeatable)')
	parser.add_argument('--route-manifest', default=None,
	                    help='JSON manifest listing external evidence artifacts (paths/base addresses)')
	parser.add_argument('--route-grant', default=None, help='Custody/preservation grant JSON gating external evidence')
	parser.add_argument('--route-out', default=None, help='Write the Markdown route report to this path (default: stdout)')
	parser.add_argument('--route-json', default=None, help='Write the structured JSON route report to this path')
	parser.add_argument('--route-instruction-bytes', type=lambda x: int(x, 0), default=16,
	                    help='Number of exception-instruction bytes to read')
	parser.add_argument('--route-stack-window', type=lambda x: int(x, 0), default=256,
	                    help='Local stack window bytes read above RSP for cited fragments')
	parser.add_argument('--route-scan-bytes', type=lambda x: int(x, 0), default=8192,
	                    help='Stack scan range bytes for raw return-address candidates')
	return parser


def run_read_route(args):
	from minidump.read_route import CustodyGrant, build_read_route, load_route_manifest

	external = []
	grant = CustodyGrant.from_json(args.route_grant) if args.route_grant else None
	collection_id = args.route_collection_id
	if args.route_manifest:
		manifest_collection, artifacts, manifest_grant, _manifest = load_route_manifest(args.route_manifest)
		external.extend(artifacts)
		if collection_id is None:
			collection_id = manifest_collection
		if grant is None and manifest_grant is not None:
			grant = manifest_grant

	mf = MinidumpFile.parse(args.minidumpfile) if args.minidumpfile else None
	report = build_read_route(
		mf,
		external=external,
		grant=grant,
		collection_id=collection_id,
		case_id=args.route_case_id,
		case_notes=args.route_note,
		instruction_bytes=args.route_instruction_bytes,
		stack_window=args.route_stack_window,
		scan_bytes=args.route_scan_bytes,
	)
	if args.route_json:
		report.write_json(args.route_json)
	markdown = report.render_markdown()
	if args.route_out:
		with open(args.route_out, 'w', encoding='utf-8') as handle:
			handle.write(markdown)
	else:
		print(markdown)
	return 0


def run(argv=None):
	parser = build_parser()
	args = parser.parse_args(argv)
	if args.verbose == 0:
		logging.basicConfig(level=logging.INFO)
	elif args.verbose == 1:
		logging.basicConfig(level=logging.DEBUG)
	else:
		logging.basicConfig(level=1)

	print(__banner__)

	if args.read_route:
		return run_read_route(args)

	if args.interactive:
		if not args.minidumpfile:
			parser.error('the following arguments are required: minidumpfile')
		shell = MinidumpShell()
		shell.do_open(args.minidumpfile)
		shell.cmdloop()
		return 0

	if not args.minidumpfile:
		parser.error('the following arguments are required: minidumpfile')

	mf = MinidumpFile.parse(args.minidumpfile)
	reader = mf.get_reader()

	if args.all or args.threads:
		if mf.threads is not None:
			print(str(mf.threads))
		if mf.threads_ex is not None:
			print(str(mf.threads_ex))
		if mf.thread_info is not None:
			print(str(mf.thread_info))
	if args.all or args.modules:
		if mf.modules is not None:
			print(str(mf.modules))
		if mf.unloaded_modules is not None:
			print(str(mf.unloaded_modules))
	if args.all or args.memory:
		if mf.memory_segments is not None:
			print(str(mf.memory_segments))
		if mf.memory_segments_64 is not None:
			print(str(mf.memory_segments_64))
		if mf.memory_info is not None:
			print(str(mf.memory_info))
	if args.all or args.sysinfo:
		if mf.sysinfo is not None:
			print(str(mf.sysinfo))
	if args.all or args.exception:
		if mf.exception is not None:
			print(str(mf.exception))
	if args.all or args.comments:
		if mf.comment_a is not None:
			print(str(mf.comment_a))
		if mf.comment_w is not None:
			print(str(mf.comment_w))
	if args.all or args.handles:
		if mf.handles is not None:
			print(str(mf.handles))
	if args.all or args.misc:
		if mf.misc_info is not None:
			print(str(mf.misc_info))
	if args.all or args.header:
		print(str(mf.header))

	if args.all or args.peb:
		if mf.peb is not None:
			print(str(mf.peb))

	if args.read_addr:
		buff_reader = reader.get_buffered_reader()
		buff_reader.move(args.read_addr)
		data = buff_reader.peek(args.read_size)
		print(hexdump(data, start=args.read_addr))
	return 0


if __name__ == '__main__':
	sys.exit(run())
