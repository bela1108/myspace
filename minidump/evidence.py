#!/usr/bin/env python3
#
# Evidence provenance registry for minidump files.
#
# A single fault code can be referenced by two fundamentally different kinds
# of evidence inside the same minidump:
#
#   * the ExceptionStream, written by the process/dumping machinery while the
#     incident was captured (a machine-produced record stream marker);
#   * the CommentStreamA/CommentStreamW entry, attached later by an on-site
#     person (a post-incident human annotation).
#
# Both are indexed under the same fault code so a case-wide lookup finds them
# together, but the registry keeps their origin, acquisition phase, author
# identity and evidentiary weight separate. Matching code text alone is never
# treated as mutual corroboration: a comment can only provide human testimony,
# whereas a stream marker can be located byte-for-byte back to the original
# exception record in the source file.
#

import re
import enum

from minidump.constants import MINIDUMP_STREAM_TYPE
from minidump.streams.ExceptionStream import ExceptionCode


# MINIDUMP_EXCEPTION_STREAM layout (all integers little-endian):
#   ThreadId                 4 bytes
#   alignment                4 bytes
#   MINIDUMP_EXCEPTION       152 bytes (fixed size, 15 x 8 byte parameters)
#   ThreadContext descriptor  8 bytes
EXCEPTION_STREAM_HEADER_SIZE = 8
EXCEPTION_RECORD_SIZE = 152
EXCEPTION_STREAM_RECORD_SIZE = 168
EXCEPTION_CODE_OFFSET_IN_RECORD = 0

# Fault codes as written by people. Matches both the canonical Windows form
# ("0xC0000005") and bare 8-digit hex tokens ("C0000005"). Enum names such as
# EXCEPTION_ACCESS_VIOLATION are accepted as well.
_HEX_CODE_RE = re.compile(r'0[xX][0-9a-fA-F]{1,8}|(?<![0-9a-fA-F])[0-9a-fA-F]{8}(?![0-9a-fA-F])')


class EvidenceOrigin(enum.Enum):
	# Where the record physically comes from inside the minidump.
	EXCEPTION_STREAM = 'exception_stream'
	COMMENT_STREAM_A = 'comment_stream_a'
	COMMENT_STREAM_W = 'comment_stream_w'


class AcquisitionPhase(enum.Enum):
	# When the record was produced relative to the incident.
	CAPTURE_TIME = 'capture_time'	# written by the process/dumper at capture
	POST_INCIDENT = 'post_incident'	# attached by a person after the fact


class EvidentiaryWeight(enum.Enum):
	# What the record is allowed to prove.
	STREAM_MARKER = 'stream_marker'	# locatable back to a concrete stream record
	HUMAN_TESTIMONY = 'human_testimony'	# narrative only, cannot verify itself


def normalize_code(value):
	"""Returns the canonical uppercase 0x-prefixed 8-digit hex fault code."""
	if isinstance(value, ExceptionCode):
		value = value.value
	if isinstance(value, int):
		return '0x%08X' % (value & 0xFFFFFFFF)
	if isinstance(value, str):
		token = value.strip()
		if token in ExceptionCode.__members__:
			return '0x%08X' % (ExceptionCode[token].value & 0xFFFFFFFF)
		if token[:2].upper() == '0X':
			token = '0x' + token[2:]
		return '0x%08X' % (int(token, 16) & 0xFFFFFFFF)
	raise TypeError('Fault code must be an int, hex string or ExceptionCode, got %r' % type(value))


def extract_codes_from_text(text):
	"""Extracts fault codes mentioned in free-form annotation text."""
	codes = []
	seen = set()
	for match in _HEX_CODE_RE.finditer(text or ''):
		code = normalize_code(match.group(0))
		if code not in seen:
			seen.add(code)
			codes.append(code)
	for name in ExceptionCode.__members__:
		if re.search(r'(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])' % re.escape(name), text or ''):
			code = normalize_code(name)
			if code not in seen:
				seen.add(code)
				codes.append(code)
	return codes


class EvidenceRecord:
	"""A single fault-code observation with full provenance metadata."""

	def __init__(self, code, origin, phase, weight):
		self.code = code						# canonical normalized fault code
		self.origin = origin					# EvidenceOrigin
		self.phase = phase					# AcquisitionPhase
		self.weight = weight					# EvidentiaryWeight
		self.stream_type = None				# MINIDUMP_STREAM_TYPE of the source stream
		self.stream_rva = None				# directory RVA of the source stream
		self.stream_size = None				# directory data size of the source stream
		self.record_offset = None			# absolute file offset of the concrete record
		self.record_index = None			# exception record index inside its stream
		self.thread_id = None				# exception stream only
		self.exception_address = None		# exception stream only
		self.exception_code_raw = None		# raw uint32 read from the stream
		self.text_excerpt = None			# comment stream only
		self.annotator = None				# comment stream only: author identity
		self.attribution = None			# free-form attribution details, if supplied

	def is_stream_marker(self):
		return self.weight == EvidentiaryWeight.STREAM_MARKER

	def is_human_testimony(self):
		return self.weight == EvidentiaryWeight.HUMAN_TESTIMONY

	def to_row(self):
		return [
			self.code,
			self.origin.value,
			self.phase.value,
			self.weight.value,
			'-' if self.record_offset is None else '0x%x' % self.record_offset,
			'-' if self.annotator is None else self.annotator,
		]

	@staticmethod
	def get_header():
		return ['Code', 'Origin', 'Phase', 'Weight', 'RecordOffset', 'Annotator']

	def __str__(self):
		t = '== EvidenceRecord %s ==\n' % self.code
		t += 'Origin: %s\n' % self.origin.value
		t += 'Phase: %s\n' % self.phase.value
		t += 'Weight: %s\n' % self.weight.value
		t += 'Stream: %s @0x%x (size %d)\n' % (self.stream_type.name, self.stream_rva, self.stream_size)
		if self.is_stream_marker():
			t += 'RecordIndex: %s\n' % self.record_index
			t += 'RecordOffset: 0x%x\n' % self.record_offset
			t += 'ThreadId: 0x%08x\n' % self.thread_id
			t += 'ExceptionAddress: 0x%x\n' % self.exception_address
			t += 'ExceptionCodeRaw: 0x%08X\n' % self.exception_code_raw
		else:
			t += 'Annotator: %s\n' % self.annotator
			if self.attribution:
				t += 'Attribution: %s\n' % self.attribution
			t += 'Excerpt: %s\n' % (self.text_excerpt or '')
		return t


class EvidenceRegistry:
	"""Fault-code index that keeps stream markers and human testimony apart."""

	def __init__(self, filename=None):
		self.filename = filename
		self.records = []
		self._by_code = {}

	def add(self, record):
		self.records.append(record)
		self._by_code.setdefault(record.code, []).append(record)

	def codes(self):
		return sorted(self._by_code.keys())

	def search(self, code=None):
		"""Case-wide lookup. No code returns every indexed record."""
		if code is None:
			return list(self.records)
		return list(self._by_code.get(normalize_code(code), []))

	def stream_markers(self, code=None):
		return [r for r in self.search(code) if r.is_stream_marker()]

	def human_testimony(self, code=None):
		return [r for r in self.search(code) if r.is_human_testimony()]

	def corroboration_report(self):
		"""Lists codes seen by both origins without elevating either one.

		A shared code is reported as co-occurrence only. The testimony record
		is never considered proof of the stream record and vice versa.
		"""
		report = {}
		for code in self.codes():
			markers = self.stream_markers(code)
			testimony = self.human_testimony(code)
			if markers and testimony:
				report[code] = {
					'stream_markers': markers,
					'human_testimony': testimony,
					'mutually_corroborated': False,
					'note': 'Identical code text is not mutual corroboration; '
					       'the comment is human testimony only.',
				}
		return report

	def verify_record(self, record, file_handle):
		"""Re-reads the source bytes to prove a stream marker's origin.

		Only stream markers are independently verifiable. Human testimony has
		no bytes that could confirm the fault code, so it never self-verifies.
		"""
		if record.is_human_testimony():
			return {
				'verifiable': False,
				'reason': 'human_testimony_not_self_verifying',
				'code': record.code,
			}
		file_handle.seek(record.record_offset + EXCEPTION_CODE_OFFSET_IN_RECORD)
		raw = int.from_bytes(file_handle.read(4), byteorder='little', signed=False)
		actual = normalize_code(raw)
		return {
			'verifiable': True,
			'code': record.code,
			'raw_code': '0x%08X' % raw,
			'record_offset': '0x%x' % record.record_offset,
			'matches': actual == record.code,
		}

	def to_table(self):
		table = [EvidenceRecord.get_header()]
		for record in self.records:
			table.append(record.to_row())
		return table

	def __len__(self):
		return len(self.records)

	def __iter__(self):
		return iter(self.records)

	def __str__(self):
		from minidump.common_structs import construct_table
		return '== Evidence Registry (%d records) ==\n' % len(self.records) + \
			construct_table(self.to_table())


def _find_directory(mf, stream_type):
	for directory in mf.directories:
		if directory.StreamType == stream_type:
			return directory
	return None


def _index_exception_stream(mf, registry):
	directory = _find_directory(mf, MINIDUMP_STREAM_TYPE.ExceptionStream)
	if directory is None or mf.exception is None:
		return
	for index, stream_record in enumerate(mf.exception.exception_records):
		exception = stream_record.ExceptionRecord
		code = normalize_code(exception.ExceptionCode_raw)
		record = EvidenceRecord(
			code,
			EvidenceOrigin.EXCEPTION_STREAM,
			AcquisitionPhase.CAPTURE_TIME,
			EvidentiaryWeight.STREAM_MARKER,
		)
		record.stream_type = MINIDUMP_STREAM_TYPE.ExceptionStream
		record.stream_rva = directory.Location.Rva
		record.stream_size = directory.Location.DataSize
		record.record_index = index
		record.record_offset = directory.Location.Rva + \
			EXCEPTION_STREAM_HEADER_SIZE + index * EXCEPTION_STREAM_RECORD_SIZE
		record.thread_id = stream_record.ThreadId
		record.exception_address = exception.ExceptionAddress
		record.exception_code_raw = exception.ExceptionCode_raw
		registry.add(record)


def _index_comment_stream(mf, registry, stream_type, comment, annotators, default_annotator):
	if comment is None or not comment.data:
		return
	directory = _find_directory(mf, stream_type)
	if directory is None:
		return
	annotator = None
	if annotators is not None:
		annotator = annotators.get(stream_type)
		if annotator is None:
			annotator = annotators.get(stream_type.name)
	if annotator is None:
		annotator = default_annotator
	for code in extract_codes_from_text(comment.data):
		origin = EvidenceOrigin.COMMENT_STREAM_W if stream_type == MINIDUMP_STREAM_TYPE.CommentStreamW \
			else EvidenceOrigin.COMMENT_STREAM_A
		record = EvidenceRecord(
			code,
			origin,
			AcquisitionPhase.POST_INCIDENT,
			EvidentiaryWeight.HUMAN_TESTIMONY,
		)
		record.stream_type = stream_type
		record.stream_rva = directory.Location.Rva
		record.stream_size = directory.Location.DataSize
		record.text_excerpt = comment.data.strip()
		record.annotator = annotator
		if annotator is not None:
			record.attribution = 'post-incident annotation attributed to %s' % annotator
		registry.add(record)


def build_evidence_registry(mf, annotator=None, comment_annotators=None):
	"""Builds a provenance-preserving fault-code index from a parsed minidump.

	Args:
		mf: a parsed MinidumpFile.
		annotator: default identity of the person who attached the comment
			streams (minidump comments carry no native author field).
		comment_annotators: optional per-stream override mapping, keyed by
			MINIDUMP_STREAM_TYPE.CommentStreamA/CommentStreamW or their names.
	"""
	registry = EvidenceRegistry(filename=getattr(mf, 'filename', None))
	_index_exception_stream(mf, registry)
	_index_comment_stream(mf, registry, MINIDUMP_STREAM_TYPE.CommentStreamA,
		mf.comment_a, comment_annotators, annotator)
	_index_comment_stream(mf, registry, MINIDUMP_STREAM_TYPE.CommentStreamW,
		mf.comment_w, comment_annotators, annotator)
	return registry
