#!/usr/bin/env python3
"""Reference-only memory manifests and cumulative review receipts.

This module deliberately never serializes process memory.  A manifest contains
address ranges, their locations inside the sampled minidump, and provenance
digests.  Review decisions are kept as an ordered ledger so that an exported
receipt can be replayed and checked against the original sampling.
"""

import argparse
import copy
import hashlib
import io
import json
import os
import sys

from minidump.minidumpfile import MinidumpFile
from minidump.minidumpreader import MinidumpFileReader


MANIFEST_FORMAT = 'minidump.reference-manifest'
LEDGER_FORMAT = 'minidump.review-ledger'
RECEIPT_FORMAT = 'minidump.reference-receipt'
FORMAT_VERSION = 1


class ManifestError(Exception):
	"""Base error for manifest, ledger, and receipt operations."""


class ManifestVerificationError(ManifestError):
	"""Raised when a manifest or receipt cannot be verified."""


class RangeSelectionError(ManifestError):
	"""Raised when a module or covered range cannot be resolved."""


def canonical_json(value):
	"""Return stable JSON suitable for hashing and reproducible exports."""
	return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def _sha256_json(value):
	return hashlib.sha256(canonical_json(value).encode('utf-8')).hexdigest()


def _as_int(value):
	if value is None:
		return None
	if isinstance(value, bool):
		return int(value)
	if isinstance(value, int):
		return value
	if isinstance(value, str):
		return int(value, 0)
	return int(value)


def _read_json(value):
	if isinstance(value, dict):
		return copy.deepcopy(value)
	if hasattr(value, 'read'):
		return json.load(value)
	with open(os.fspath(value), 'r', encoding='utf-8') as fin:
		return json.load(fin)


def _write_json(value, destination=None):
	text = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)
	if destination is None or destination == '-':
		sys.stdout.write(text + '\n')
		return
	if hasattr(destination, 'write'):
		destination.write(text)
		return
	with open(os.fspath(destination), 'w', encoding='utf-8') as fout:
		fout.write(text + '\n')


def _is_path(value):
	return isinstance(value, (str, bytes)) or hasattr(value, '__fspath__')


def _hash_handle(handle):
	"""Hash from the beginning of a seekable handle without moving its cursor."""
	position = handle.tell()
	try:
		handle.seek(0, io.SEEK_SET)
		digest = hashlib.sha256()
		size = 0
		while True:
			chunk = handle.read(1024 * 1024)
			if not chunk:
				break
			digest.update(chunk)
			size += len(chunk)
		return digest.hexdigest(), size
	finally:
		handle.seek(position, io.SEEK_SET)


def _hash_range(handle, offset, size):
	if offset < 0 or size < 0:
		raise ManifestError('Invalid range location: offset=%r size=%r' % (offset, size))
	position = handle.tell()
	try:
		handle.seek(offset, io.SEEK_SET)
		data = handle.read(size)
	finally:
		handle.seek(position, io.SEEK_SET)
	if len(data) != size:
		raise ManifestError('Short read at file offset 0x%x: wanted %d, got %d' % (offset, size, len(data)))
	return hashlib.sha256(data).hexdigest()


def _sample_handle(source):
	"""Return (handle, should_close) for a sample path or minidump object."""
	if _is_path(source):
		return open(os.fspath(source), 'rb'), True
	if isinstance(source, MinidumpFile):
		return source.file_handle, False
	if isinstance(source, MinidumpFileReader):
		return source.file_handle, False
	if hasattr(source, 'file_handle'):
		return source.file_handle, False
	if hasattr(source, 'read') and hasattr(source, 'seek'):
		return source, False
	raise TypeError('Cannot obtain a file handle from %r' % (type(source),))


class _ReaderView:
	"""Minimal reader-shaped view used when a dump has no SystemInfoStream."""
	def __init__(self, minidump):
		self.minidumpfile = minidump
		self.modules = minidump.modules.modules if minidump.modules is not None else []
		if minidump.memory_segments_64 is not None:
			self.memory_segments = minidump.memory_segments_64.memory_segments
			self.is_fulldump = True
		elif minidump.memory_segments is not None:
			self.memory_segments = minidump.memory_segments.memory_segments
			self.is_fulldump = False
		else:
			self.memory_segments = []
			self.is_fulldump = False
		self.file_handle = minidump.file_handle
		self.filename = minidump.filename
		self.sysinfo = minidump.sysinfo


def _reader_from_source(source):
	if isinstance(source, MinidumpFileReader):
		return source, getattr(source, 'minidumpfile', None)
	if isinstance(source, MinidumpFile):
		try:
			return source.get_reader(), source
		except Exception:
			return _ReaderView(source), source
	if hasattr(source, 'memory_segments') and hasattr(source, 'file_handle'):
		return source, getattr(source, 'minidumpfile', None)
	raise TypeError('Expected a MinidumpFile, MinidumpFileReader, or path; got %r' % (type(source),))


def _module_name(module):
	name = getattr(module, 'name', None)
	if name is None:
		name = getattr(module, 'ModuleName', None)
	if name is None:
		return ''
	return str(name)


def _module_bounds(module):
	base = getattr(module, 'baseaddress', None)
	if base is None:
		base = getattr(module, 'BaseOfImage', None)
	size = getattr(module, 'size', None)
	if size is None:
		size = getattr(module, 'SizeOfImage', None)
	end = getattr(module, 'endaddress', None)
	if base is None or size is None:
		raise RangeSelectionError('Module %r has no base address or size' % (_module_name(module),))
	base = _as_int(base)
	size = _as_int(size)
	if end is None:
		end = base + size
	return base, size, _as_int(end)


def _select_module(reader, module):
	modules = list(getattr(reader, 'modules', []) or [])
	if not modules:
		raise RangeSelectionError('The sample contains no module list')
	if module is None:
		if len(modules) == 1:
			return modules[0]
		raise RangeSelectionError('A module name is required when the sample has multiple modules')
	if isinstance(module, str):
		needle = module.lower()
		exact = []
		partial = []
		for candidate in modules:
			name = _module_name(candidate)
			lower = name.lower()
			base_name = lower.replace('\\', '/').rsplit('/', 1)[-1]
			if lower == needle or base_name == needle:
				exact.append(candidate)
			if needle in lower:
				partial.append(candidate)
		matches = exact if exact else partial
		if not matches:
			raise RangeSelectionError('No module matches %r' % (module,))
		if len(matches) > 1:
			names = sorted(_module_name(item) for item in matches)
			raise RangeSelectionError('Module name %r is ambiguous: %s' % (module, ', '.join(names)))
		return matches[0]
	if isinstance(module, dict):
		class _ModuleFromMap(object):
			pass
		view = _ModuleFromMap()
		view.name = module.get('name') or ''
		view.baseaddress = module.get('base_address', module.get('baseaddress'))
		view.size = module.get('size')
		view.endaddress = module.get('end_address', module.get('endaddress'))
		view.timestamp = module.get('timestamp')
		view.checksum = module.get('checksum')
		return view
	return module


def _directories_from(minidump):
	if minidump is None:
		return []
	result = []
	for entry in getattr(minidump, 'directories', []) or []:
		stream_type = getattr(entry, 'StreamType', None)
		location = getattr(entry, 'Location', None)
		result.append({
			'stream_type': getattr(stream_type, 'name', str(stream_type)),
			'stream_value': int(getattr(stream_type, 'value', 0) or 0),
			'rva': _as_int(getattr(location, 'Rva', None)),
			'size': _as_int(getattr(location, 'DataSize', None)),
		})
	return result


def _header_from(minidump):
	header = getattr(minidump, 'header', None)
	if header is None:
		return None
	flags = getattr(header, 'Flags', None)
	return {
		'version': _as_int(getattr(header, 'Version', None)),
		'implementation_version': _as_int(getattr(header, 'ImplementationVersion', None)),
		'stream_directory_rva': _as_int(getattr(header, 'StreamDirectoryRva', None)),
		'checksum': _as_int(getattr(header, 'CheckSum', None)),
		'timestamp': _as_int(getattr(header, 'TimeDateStamp', None)),
		'flags': _as_int(getattr(flags, 'value', flags)),
	}


def _module_dict(module):
	base, size, end = _module_bounds(module)
	return {
		'name': _module_name(module),
		'base_address': base,
		'size': size,
		'end_address': end,
		'timestamp': _as_int(getattr(module, 'timestamp', None)),
		'checksum': _as_int(getattr(module, 'checksum', None)),
	}


def _build_reference_manifest(reader, minidump, module, include_content_digests=True, sample_label=None):
	selected = _select_module(reader, module)
	module_info = _module_dict(selected)
	base = module_info['base_address']
	end = module_info['end_address']
	if end <= base:
		raise RangeSelectionError('Module %r has an empty address range' % (module_info['name'],))

	handle = reader.file_handle
	sample_sha256, sample_size = _hash_handle(handle)
	header_info = _header_from(minidump)
	sample_id = 'sha256:' + sample_sha256
	if sample_label is None:
		filename = getattr(reader, 'filename', None)
		if filename is None and minidump is not None:
			filename = getattr(minidump, 'filename', None)
		if filename:
			filename = os.fsdecode(os.fspath(filename))
			sample_label = os.path.basename(filename)
		else:
			sample_label = ''

	stream_name = 'Memory64ListStream' if getattr(reader, 'is_fulldump', False) else 'MemoryListStream'
	ranges = []
	for segment_index, segment in enumerate(getattr(reader, 'memory_segments', []) or []):
		segment_start = _as_int(getattr(segment, 'start_virtual_address', None))
		segment_end = _as_int(getattr(segment, 'end_virtual_address', None))
		segment_file = _as_int(getattr(segment, 'start_file_address', None))
		if segment_start is None or segment_end is None or segment_file is None:
			raise ManifestError('Memory segment %d is missing address or file information' % (segment_index,))
		covered_start = max(segment_start, base)
		covered_end = min(segment_end, end)
		if covered_start >= covered_end:
			continue
		file_offset = segment_file + (covered_start - segment_start)
		covered_size = covered_end - covered_start
		entry = {
			'range_id': '',
			'kind': 'reference',
			'sample_id': sample_id,
			'start': covered_start,
			'end': covered_end,
			'size': covered_size,
			'file_offset': file_offset,
			'source': {
				'stream': stream_name,
				'segment_index': segment_index,
				'segment_start': segment_start,
				'segment_size': segment_end - segment_start,
			},
			'content': {'embedded': False},
		}
		if include_content_digests:
			entry['content']['sha256'] = _hash_range(handle, file_offset, covered_size)
		ranges.append(entry)

	ranges.sort(key=lambda item: (item['start'], item['file_offset']))
	for index, entry in enumerate(ranges):
		entry['range_id'] = 'r%04d' % (index,)

	manifest = {
		'format': MANIFEST_FORMAT,
		'version': FORMAT_VERSION,
		'reference_only': True,
		'contains_memory_content': False,
		'sample_id': sample_id,
		'sample': {
			'id': sample_id,
			'sha256': sample_sha256,
			'size': sample_size,
			'artifact': sample_label,
			'header': header_info,
		},
		'module': module_info,
		'directories': _directories_from(minidump),
		'range_count': len(ranges),
		'ranges': ranges,
	}
	manifest['manifest_sha256'] = _sha256_json(manifest)
	return manifest


def build_reference_manifest(source, module=None, include_content_digests=True, sample_label=None):
	"""Build a reference-only manifest of the ranges covered by one module.

	``source`` may be a minidump path, a :class:`MinidumpFile`, or a
	:class:`MinidumpFileReader`.  Only address ranges and provenance digests are
	serialized; memory bytes are read transiently to compute hashes and are never
	placed in the manifest.
	"""
	if _is_path(source):
		path = os.fsdecode(os.fspath(source))
		with open(path, 'rb') as handle:
			minidump = MinidumpFile.parse_external(handle, path)
			# Some parsers require a real seekable handle for lazily read strings.
			reader, minidump = _reader_from_source(minidump)
			return _build_reference_manifest(reader, minidump, module, include_content_digests, sample_label)
	reader, minidump = _reader_from_source(source)
	return _build_reference_manifest(reader, minidump, module, include_content_digests, sample_label)


def verify_reference_manifest(manifest, sample=None, verify_ranges=True):
	"""Verify the manifest digest, sample identity, and range content digests.

	Passing ``sample`` proves that the manifest came from that exact sampling.
	Without a sample only the manifest's internal integrity is checked.
	"""
	manifest = _read_json(manifest)
	errors = []
	if manifest.get('format') != MANIFEST_FORMAT:
		errors.append('unexpected manifest format')
	if manifest.get('version') != FORMAT_VERSION:
		errors.append('unsupported manifest version')
	if manifest.get('contains_memory_content') is not False:
		errors.append('manifest does not declare memory content exclusion')
	for entry in manifest.get('ranges', []):
		if (entry.get('content') or {}).get('embedded') is not False:
			errors.append('%s: range content is embedded' % (entry.get('range_id'),))
	stored_manifest_digest = manifest.get('manifest_sha256')
	body = copy.deepcopy(manifest)
	body.pop('manifest_sha256', None)
	manifest_digest_ok = stored_manifest_digest == _sha256_json(body)
	if not manifest_digest_ok:
		errors.append('manifest_sha256 mismatch')

	sample_info = manifest.get('sample') or {}
	sample_sha256_ok = None
	sample_id_ok = None
	range_digests_ok = None
	checked_ranges = 0
	if sample is not None:
		handle, should_close = _sample_handle(sample)
		try:
			sample_sha256, sample_size = _hash_handle(handle)
			sample_sha256_ok = sample_sha256 == sample_info.get('sha256')
			if not sample_sha256_ok:
				errors.append('sample_sha256 mismatch')
			sample_id = 'sha256:' + sample_sha256
			sample_id_ok = sample_id == manifest.get('sample_id') == sample_info.get('id')
			if not sample_id_ok:
				errors.append('sample id mismatch')
			if sample_info.get('size') is not None and sample_info.get('size') != sample_size:
				errors.append('sample size mismatch')
			range_digests_ok = True
			if verify_ranges:
				for entry in manifest.get('ranges', []):
					digest = (entry.get('content') or {}).get('sha256')
					if digest is None:
						continue
					try:
						actual = _hash_range(handle, entry['file_offset'], entry['size'])
					except Exception as exc:
						range_digests_ok = False
						errors.append('%s: %s' % (entry.get('range_id'), exc))
						continue
					checked_ranges += 1
					if actual != digest:
						range_digests_ok = False
						errors.append('%s: content digest mismatch' % (entry.get('range_id'),))
		finally:
			if should_close:
				handle.close()

	ok = manifest_digest_ok and not errors
	return {
		'ok': ok,
		'manifest_sha256_ok': manifest_digest_ok,
		'sample_verified': sample is not None,
		'sample_sha256_ok': sample_sha256_ok,
		'sample_id_ok': sample_id_ok,
		'checked_ranges': checked_ranges,
		'range_digests_ok': range_digests_ok,
		'errors': errors,
	}


def _normalize_intervals(intervals):
	cleaned = []
	for start, end in intervals:
		start = _as_int(start)
		end = _as_int(end)
		if start is not None and end is not None and start < end:
			cleaned.append((start, end))
	cleaned.sort()
	merged = []
	for start, end in cleaned:
		if not merged or start > merged[-1][1]:
			merged.append([start, end])
		elif end > merged[-1][1]:
			merged[-1][1] = end
	return [(start, end) for start, end in merged]


def _intersect_intervals(left, right):
	left = _normalize_intervals(left)
	right = _normalize_intervals(right)
	result = []
	i = 0
	j = 0
	while i < len(left) and j < len(right):
		start = max(left[i][0], right[j][0])
		end = min(left[i][1], right[j][1])
		if start < end:
			result.append((start, end))
		if left[i][1] <= right[j][1]:
			i += 1
		else:
			j += 1
	return result


def _subtract_intervals(left, right):
	left = _normalize_intervals(left)
	right = _normalize_intervals(right)
	result = []
	for start, end in left:
		cursor = start
		for cut_start, cut_end in right:
			if cut_end <= cursor:
				continue
			if cut_start >= end:
				break
			if cut_start > cursor:
				result.append((cursor, min(cut_start, end)))
			cursor = max(cursor, cut_end)
			if cursor >= end:
				break
		if cursor < end:
			result.append((cursor, end))
	return _normalize_intervals(result)


def _coverage(intervals, start, end):
	return sum(item_end - item_start for item_start, item_end in _intersect_intervals([(start, end)], intervals))


def _total_size(intervals):
	return sum(end - start for start, end in intervals)


def _interval_rows(intervals):
	return [{'start': start, 'end': end, 'size': end - start} for start, end in intervals]


class RangeLedger(object):
	"""Ordered accept/reject decisions over one reference manifest.

	The ledger stores decisions, not precomputed spans.  A receipt is always
	replayed from the decisions.  A rejection occupies an exact interval; normal
	accepts are clipped by prior rejections, and only ``reinstate`` can explicitly
	revisit that interval.
	"""

	def __init__(self, manifest, decisions=None, strict=True):
		self.manifest = _read_json(manifest)
		self.strict = strict
		if self.manifest.get('format') != MANIFEST_FORMAT and strict:
			raise ManifestError('Unexpected manifest format: %r' % (self.manifest.get('format'),))
		body = copy.deepcopy(self.manifest)
		stored_digest = body.pop('manifest_sha256', None)
		if stored_digest is None:
			if strict:
				raise ManifestVerificationError('Manifest has no manifest_sha256')
			self.manifest['manifest_sha256'] = _sha256_json(body)
		elif stored_digest != _sha256_json(body):
			raise ManifestVerificationError('Manifest digest mismatch')

		self._ranges = []
		for index, entry in enumerate(self.manifest.get('ranges', [])):
			item = copy.deepcopy(entry)
			item.setdefault('range_id', 'r%04d' % (index,))
			item['start'] = _as_int(item['start'])
			item['end'] = _as_int(item['end'])
			if item['start'] is None or item['end'] is None or item['start'] >= item['end']:
				raise ManifestError('Invalid range %r' % (item.get('range_id'),))
			self._ranges.append(item)
		self._by_id = {item['range_id']: item for item in self._ranges}
		if len(self._by_id) != len(self._ranges):
			raise ManifestError('Manifest contains duplicate range ids')

		self._spans = []
		self._decisions = []
		for index, decision in enumerate(decisions or []):
			try:
				self._apply_decision_dict(decision)
			except Exception as exc:
				raise ManifestError('Invalid decision %d: %s' % (index + 1, exc))

	def _range_ref(self, range_id):
		if isinstance(range_id, dict):
			range_id = range_id.get('range_id')
		range_ref = None
		if isinstance(range_id, int) and not isinstance(range_id, bool):
			if 0 <= range_id < len(self._ranges):
				range_ref = self._ranges[range_id]
		else:
			range_ref = self._by_id.get(range_id)
			if range_ref is None and isinstance(range_id, str) and range_id.isdigit():
				index = int(range_id)
				if 0 <= index < len(self._ranges):
					range_ref = self._ranges[index]
		if range_ref is None:
			raise ManifestError('Unknown range id: %r' % (range_id,))
		return range_ref

	def _resolve(self, range_id, start=None, end=None):
		range_ref = self._range_ref(range_id)
		range_id = range_ref['range_id']
		start = range_ref['start'] if start is None else _as_int(start)
		end = range_ref['end'] if end is None else _as_int(end)
		if start < range_ref['start'] or end > range_ref['end']:
			raise ManifestError('Decision interval [0x%x, 0x%x) lies outside range %s' % (start, end, range_id))
		if start >= end:
			raise ManifestError('Decision interval must have positive size')
		return range_id, start, end

	def _apply_decision_dict(self, decision):
		action = decision.get('action')
		if action not in ('accept', 'reject', 'reinstate'):
			raise ManifestError('Unknown action: %r' % (action,))
		sequence = _as_int(decision.get('sequence'))
		if sequence != len(self._decisions) + 1:
			raise ManifestError('Decision sequence must be contiguous; expected %d' % (len(self._decisions) + 1,))
		range_id = decision.get('range_id')
		range_id, start, end = self._resolve(range_id, decision.get('start'), decision.get('end'))
		note = decision.get('note')
		self._record(action, range_id, start, end, note=note, sequence=sequence)

	def _record(self, action, range_id, start, end, note=None, sequence=None):
		if sequence is None:
			sequence = len(self._decisions) + 1
		decision = {
			'sequence': sequence,
			'action': action,
			'range_id': range_id,
			'start': start,
			'end': end,
			'size': end - start,
		}
		if note is not None:
			decision['note'] = str(note)
		self._decisions.append(decision)
		if action == 'reject':
			self._apply_span(start, end, 'rejected', sequence, range_id)
		elif action == 'reinstate':
			self._apply_span(start, end, 'accepted', sequence, range_id)
		else:
			# A normal accept cannot silently turn a prior rejection into an
			# acceptance.  Use reinstate() to explicitly revisit that interval.
			for piece_start, piece_end in _subtract_intervals([(start, end)], self._state_intervals('rejected')):
				self._apply_span(piece_start, piece_end, 'accepted', sequence, range_id)
		return copy.deepcopy(decision)

	def _apply_span(self, start, end, state, sequence, range_id):
		remaining = []
		for span in self._spans:
			if span['end'] <= start or span['start'] >= end:
				remaining.append(span)
				continue
			if span['start'] < start:
				left = dict(span)
				left['end'] = start
				remaining.append(left)
			if span['end'] > end:
				right = dict(span)
				right['start'] = end
				remaining.append(right)
		remaining.append({
			'start': start,
			'end': end,
			'state': state,
			'sequence': sequence,
			'range_id': range_id,
		})
		remaining.sort(key=lambda item: (item['start'], item['end'], item['sequence']))
		self._spans = remaining

	def accept(self, range_id, start=None, end=None, note=None):
		range_id, start, end = self._resolve(range_id, start, end)
		return self._record('accept', range_id, start, end, note=note)

	def reject(self, range_id, start=None, end=None, note=None):
		range_id, start, end = self._resolve(range_id, start, end)
		return self._record('reject', range_id, start, end, note=note)

	def reinstate(self, range_id, start=None, end=None, note=None):
		"""Explicitly accept an interval that a previous decision rejected."""
		range_id, start, end = self._resolve(range_id, start, end)
		return self._record('reinstate', range_id, start, end, note=note)

	accept_range = accept
	reject_range = reject
	reinstate_range = reinstate

	def _state_intervals(self, state):
		return _normalize_intervals((span['start'], span['end']) for span in self._spans if span['state'] == state)

	def export(self):
		"""Return a cumulative, replayable receipt for all decisions so far."""
		accepted = self._state_intervals('accepted')
		rejected = self._state_intervals('rejected')
		rejected_history = _normalize_intervals(
			(decision['start'], decision['end']) for decision in self._decisions if decision['action'] == 'reject'
		)
		manifest_intervals = _normalize_intervals((item['start'], item['end']) for item in self._ranges)
		pending = _subtract_intervals(_subtract_intervals(manifest_intervals, accepted), rejected)

		range_rows = []
		for item in self._ranges:
			span = [(item['start'], item['end'])]
			accepted_here = _intersect_intervals(span, accepted)
			rejected_here = _intersect_intervals(span, rejected)
			pending_here = _intersect_intervals(span, pending)
			size = item['end'] - item['start']
			accepted_size = _coverage(accepted_here, item['start'], item['end'])
			rejected_size = _coverage(rejected_here, item['start'], item['end'])
			if accepted_size == size:
				status = 'accepted'
			elif rejected_size == size:
				status = 'rejected'
			elif accepted_size == 0 and rejected_size == 0:
				status = 'pending'
			else:
				status = 'partial'
			range_rows.append({
				'range_id': item['range_id'],
				'start': item['start'],
				'end': item['end'],
				'size': size,
				'status': status,
				'accepted': _interval_rows(accepted_here),
				'rejected': _interval_rows(rejected_here),
				'pending': _interval_rows(pending_here),
			})

		receipt = {
			'format': RECEIPT_FORMAT,
			'version': FORMAT_VERSION,
			'reference_only': True,
			'contains_memory_content': False,
			'sample_id': self.manifest.get('sample_id'),
			'manifest_sha256': self.manifest.get('manifest_sha256'),
			'module': self.manifest.get('module'),
			'sequence': len(self._decisions),
			'decision_count': len(self._decisions),
			'decisions': copy.deepcopy(self._decisions),
			'accepted': _interval_rows(accepted),
			'rejected': _interval_rows(rejected),
			'rejected_history': _interval_rows(rejected_history),
			'pending': _interval_rows(pending),
			'accepted_size': _total_size(accepted),
			'rejected_size': _total_size(rejected),
			'ranges': range_rows,
		}
		receipt['receipt_sha256'] = _sha256_json(receipt)
		return receipt

	def dumps(self):
		return json.dumps(self.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + '\n'

	def to_dict(self):
		return {
			'format': LEDGER_FORMAT,
			'version': FORMAT_VERSION,
			'manifest_sha256': self.manifest.get('manifest_sha256'),
			'sample_id': self.manifest.get('sample_id'),
			'decisions': copy.deepcopy(self._decisions),
		}

	def save(self, destination):
		_write_json(self.to_dict(), destination)

	export_receipt = export

	@classmethod
	def from_dict(cls, manifest, data, strict=True):
		data = _read_json(data)
		if data.get('format') != LEDGER_FORMAT:
			raise ManifestError('Unexpected ledger format: %r' % (data.get('format'),))
		ref = cls(manifest, strict=strict)
		if data.get('manifest_sha256') not in (None, ref.manifest.get('manifest_sha256')):
			raise ManifestVerificationError('Ledger belongs to a different manifest')
		for decision in data.get('decisions', []):
			ref._apply_decision_dict(decision)
		return ref

	@classmethod
	def load(cls, manifest, path, strict=True):
		return cls.from_dict(manifest, _read_json(path), strict=strict)


def verify_receipt(receipt, manifest=None):
	"""Check a receipt seal and, optionally, replay it against a manifest."""
	receipt = _read_json(receipt)
	errors = []
	if receipt.get('format') != RECEIPT_FORMAT:
		errors.append('unexpected receipt format')
	stored = receipt.get('receipt_sha256')
	body = copy.deepcopy(receipt)
	body.pop('receipt_sha256', None)
	seal_ok = stored == _sha256_json(body)
	if not seal_ok:
		errors.append('receipt_sha256 mismatch')
	replay_ok = None
	if manifest is not None:
		ledger = RangeLedger(manifest, strict=True)
		if receipt.get('manifest_sha256') != ledger.manifest.get('manifest_sha256'):
			errors.append('receipt references a different manifest')
		if receipt.get('sample_id') != ledger.manifest.get('sample_id'):
			errors.append('receipt references a different sampling')
		for decision in receipt.get('decisions', []):
			ledger._apply_decision_dict(decision)
		replayed = ledger.export()
		for field in ('accepted', 'rejected', 'rejected_history', 'pending', 'sequence', 'decisions'):
			if receipt.get(field) != replayed.get(field):
				errors.append('receipt field %s does not match replay' % (field,))
		replay_ok = not errors
	return {
		'ok': seal_ok and replay_ok is not False,
		'seal_ok': seal_ok,
		'replayed': manifest is not None,
		'replay_ok': replay_ok,
		'errors': errors,
	}


def _load_ledger_for(manifest, path):
	if path is None or not os.path.exists(os.fspath(path)):
		return RangeLedger(manifest, strict=True)
	return RangeLedger.load(manifest, path, strict=True)


def _cmd_build(args):
	manifest = build_reference_manifest(
		args.sample,
		module=args.module,
		include_content_digests=not args.no_content_digests,
		sample_label=args.sample_label,
	)
	_write_json(manifest, args.output)
	return 0


def _cmd_decide(args, action):
	manifest = _read_json(args.manifest)
	ledger = _load_ledger_for(manifest, args.ledger)
	range_id = args.range_opt or args.range_id
	if range_id is None:
		raise ManifestError('A range id is required')
	if action == 'accept':
		decision = ledger.accept(range_id, args.start, args.end, args.note)
	elif action == 'reject':
		decision = ledger.reject(range_id, args.start, args.end, args.note)
	else:
		decision = ledger.reinstate(range_id, args.start, args.end, args.note)
	ledger.save(args.ledger)
	if args.output:
		_write_json(decision, args.output)
	else:
		_write_json(decision, None)
	return 0


def _cmd_export(args):
	manifest = _read_json(args.manifest)
	ledger = _load_ledger_for(manifest, args.ledger)
	receipt = ledger.export()
	_write_json(receipt, args.output)
	return 0


def _cmd_verify(args):
	manifest = _read_json(args.manifest)
	report = verify_reference_manifest(manifest, sample=args.sample, verify_ranges=not args.skip_ranges)
	_write_json(report, args.output)
	return 0 if report['ok'] else 1


def _cmd_verify_receipt(args):
	manifest = _read_json(args.manifest) if args.manifest else None
	report = verify_receipt(_read_json(args.receipt), manifest=manifest)
	_write_json(report, args.output)
	return 0 if report['ok'] else 1


def _build_parser():
	parser = argparse.ArgumentParser(description='Build reference-only minidump range manifests and review receipts')
	subparsers = parser.add_subparsers(dest='command')

	build = subparsers.add_parser('build', help='build a reference manifest for one module')
	build.add_argument('sample', help='minidump file')
	build.add_argument('--module', '-m', help='module name (required if the dump has multiple modules)')
	build.add_argument('--sample-label', help='artifact label stored in the manifest')
	build.add_argument('--no-content-digests', action='store_true', help='omit per-range content hashes')
	build.add_argument('--output', '-o', default='-', help='output file, or - for stdout')
	build.set_defaults(func=_cmd_build)

	for action in ('accept', 'reject', 'reinstate'):
		command = subparsers.add_parser(action, help='%s a range reference' % (action,))
		command.add_argument('manifest', help='reference manifest JSON')
		command.add_argument('range_id', nargs='?', help='range id (for example r0000)')
		command.add_argument('--range', dest='range_opt', help='range id')
		command.add_argument('--start', type=_as_int, help='optional interval start, inside the range')
		command.add_argument('--end', type=_as_int, help='optional interval end, inside the range')
		command.add_argument('--note', help='optional reviewer note')
		command.add_argument('--ledger', required=True, help='ledger JSON to create or update')
		command.add_argument('--output', '-o', help='write the decision JSON here')
		command.set_defaults(func=lambda args, act=action: _cmd_decide(args, act))

	export = subparsers.add_parser('export', help='export a cumulative receipt')
	export.add_argument('manifest', help='reference manifest JSON')
	export.add_argument('--ledger', required=True, help='ledger JSON')
	export.add_argument('--output', '-o', default='-', help='output file, or - for stdout')
	export.set_defaults(func=_cmd_export)

	verify = subparsers.add_parser('verify', help='verify a manifest against its sampling')
	verify.add_argument('manifest', help='reference manifest JSON')
	verify.add_argument('--sample', help='original minidump file')
	verify.add_argument('--skip-ranges', action='store_true', help='do not re-hash range content')
	verify.add_argument('--output', '-o', default='-', help='output file, or - for stdout')
	verify.set_defaults(func=_cmd_verify)

	verify_receipt_parser = subparsers.add_parser('verify-receipt', help='verify a receipt seal and optional replay')
	verify_receipt_parser.add_argument('receipt', help='receipt JSON')
	verify_receipt_parser.add_argument('--manifest', help='reference manifest JSON for replay')
	verify_receipt_parser.add_argument('--output', '-o', default='-', help='output file, or - for stdout')
	verify_receipt_parser.set_defaults(func=_cmd_verify_receipt)

	return parser


def main(argv=None):
	parser = _build_parser()
	args = parser.parse_args(argv)
	if not getattr(args, 'func', None):
		parser.print_help()
		return 2
	try:
		return args.func(args)
	except ManifestError as exc:
		parser.error(str(exc))
	except (IOError, OSError, ValueError) as exc:
		parser.error(str(exc))


def run():
	sys.exit(main())


build_manifest = build_reference_manifest
verify_manifest = verify_reference_manifest


if __name__ == '__main__':
	run()
