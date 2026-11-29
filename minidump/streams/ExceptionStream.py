#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#
# TODO: implement this better, the ExceptionInformation definition is missing on msdn :(

import io
import enum
from types import MappingProxyType
from typing import List
from minidump.common_structs import *

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680368(v=vs.85).aspx
class MINIDUMP_EXCEPTION_STREAM:
	def __init__(self):
		self.ThreadId:int = None
		self.alignment:int = None
		self.ExceptionRecord:MINIDUMP_EXCEPTION = None
		self.ThreadContext:MINIDUMP_LOCATION_DESCRIPTOR = None

	@staticmethod
	def parse(buff):
		mes = MINIDUMP_EXCEPTION_STREAM()
		mes.ThreadId = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mes.alignment = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mes.ExceptionRecord = MINIDUMP_EXCEPTION.parse(buff)
		mes.ThreadContext = MINIDUMP_LOCATION_DESCRIPTOR.parse(buff)
		return mes

	def __str__(self):
		t  = '== MINIDUMP_EXCEPTION_STREAM ==\n'
		t += 'ThreadId: %s\n' % self.ThreadId
		# t += 'alignment: %s\n' % self.alignment
		t += 'ExceptionRecord:\n %s\n' % str(self.ExceptionRecord)
		t += 'ThreadContext: %s\n' % str(self.ThreadContext)
		return t

	@staticmethod
	def get_header():
		return [
			'ThreadId',
			*MINIDUMP_EXCEPTION.get_header()
		]


	def to_row(self):
		return [
			'0x%08x' % self.ThreadId,
			*self.ExceptionRecord.to_row()
		]


class ExceptionCode(enum.Enum):
	# Not a real exception code, it's just a placeholder to prevent the parser from raising an error
	EXCEPTION_UNKNOWN               = 'EXCEPTION_UNKNOWN_CHECK_RAW'
	EXCEPTION_NONE 					= 0x00

	# Linux SIG values (for crashpad generated dumps)
	EXCEPTION_SIGHUP    			= 0x00000001    # Hangup (POSIX)
	EXCEPTION_SIGINT    			= 0x00000002    # Terminal interrupt (ANSI)
	EXCEPTION_SIGQUIT   			= 0x00000003    # Terminal quit (POSIX)
	EXCEPTION_SIGILL    			= 0x00000004    # Illegal instruction (ANSI)
	EXCEPTION_SIGTRAP   			= 0x00000005    # Trace trap (POSIX)
	EXCEPTION_SIGIOT    			= 0x00000006    # IOT Trap (4.2 BSD)
	EXCEPTION_SIGBUS    			= 0x00000007    # BUS error (4.2 BSD)
	EXCEPTION_SIGFPE    			= 0x00000008    # Floating point exception (ANSI)
	EXCEPTION_SIGKILL   			= 0x00000009    # Kill(can't be caught or ignored) (POSIX)
	EXCEPTION_SIGUSR1   			= 0x0000000A   # User defined signal 1 (POSIX)
	EXCEPTION_SIGSEGV   			= 0x0000000B   # Invalid memory segment access (ANSI)
	EXCEPTION_SIGUSR2   			= 0x0000000C   # User defined signal 2 (POSIX)
	EXCEPTION_SIGPIPE   			= 0x0000000D   # Write on a pipe with no reader, Broken pipe (POSIX)
	EXCEPTION_SIGALRM   			= 0x0000000E   # Alarm clock (POSIX)
	EXCEPTION_SIGTERM   			= 0x0000000F   # Termination (ANSI)
	EXCEPTION_SIGSTKFLT 			= 0x00000010   # Stack fault
	EXCEPTION_SIGCHLD   			= 0x00000011   # Child process has stopped or exited, changed (POSIX)
	EXCEPTION_SIGCONTV  			= 0x00000012   # Continue executing, if stopped (POSIX)
	EXCEPTION_SIGSTOP   			= 0x00000013   # Stop executing(can't be caught or ignored) (POSIX)
	EXCEPTION_SIGTSTP   			= 0x00000014   # Terminal stop signal (POSIX)
	EXCEPTION_SIGTTIN   			= 0x00000015   # Background process trying to read, from TTY (POSIX)
	EXCEPTION_SIGTTOU   			= 0x00000016   # Background process trying to write, to TTY (POSIX)
	EXCEPTION_SIGURG    			= 0x00000017   # Urgent condition on socket (4.2 BSD)
	EXCEPTION_SIGXCPU   			= 0x00000018   # CPU limit exceeded (4.2 BSD)
	EXCEPTION_SIGXFSZ   			= 0x00000019   # File size limit exceeded (4.2 BSD)
	EXCEPTION_SIGVTALRM 			= 0x0000001A   # Virtual alarm clock (4.2 BSD)
	EXCEPTION_SIGPROF   			= 0x0000001B   # Profiling alarm clock (4.2 BSD)
	EXCEPTION_SIGWINCH  			= 0x0000001C   # Window size change (4.3 BSD, Sun)
	EXCEPTION_SIGIO     			= 0x0000001D   # I/O now possible (4.2 BSD)
	EXCEPTION_SIGPWR    			= 0x0000001E   # Power failure restart (System V)

	# Standard Windows exception values
	EXCEPTION_ACCESS_VIOLATION 		= 0xC0000005 	# The thread tried to read from or write to a virtual address for which it does not have the appropriate access.
	EXCEPTION_ARRAY_BOUNDS_EXCEEDED = 0xC000008C 	# The thread tried to access an array element that is out of bounds and the underlying hardware supports bounds checking.
	EXCEPTION_BREAKPOINT 			= 0x80000003 	# A breakpoint was encountered.
	EXCEPTION_DATATYPE_MISALIGNMENT = 0x80000002 	# The thread tried to read or write data that is misaligned on hardware that does not provide alignment. For example, 16-bit values must be aligned on 2-byte boundaries; 32-bit values on 4-byte boundaries, and so on.
	EXCEPTION_FLT_DENORMAL_OPERAND 	= 0xC000008D 	# One of the operands in a floating-point operation is denormal. A denormal value is one that is too small to represent as a standard floating-point value.
	EXCEPTION_FLT_DIVIDE_BY_ZERO 	= 0xC000008E	# The thread tried to divide a floating-point value by a floating-point divisor of zero.
	EXCEPTION_FLT_INEXACT_RESULT 	= 0xC000008F	# The result of a floating-point operation cannot be represented exactly as a decimal fraction.
	EXCEPTION_FLT_INVALID_OPERATION = 0xC0000090	# This exception represents any floating-point exception not included in this list.
	EXCEPTION_FLT_OVERFLOW 			= 0xC0000091 	# The exponent of a floating-point operation is greater than the magnitude allowed by the corresponding type.
	EXCEPTION_FLT_STACK_CHECK 		= 0xC0000092	# The stack overflowed or underflowed as the result of a floating-point operation.
	EXCEPTION_FLT_UNDERFLOW 		= 0xC0000093	# The exponent of a floating-point operation is less than the magnitude allowed by the corresponding type.
	EXCEPTION_ILLEGAL_INSTRUCTION 	= 0xC000001D	# The thread tried to execute an invalid instruction.
	EXCEPTION_IN_PAGE_ERROR 		= 0xC0000006	# The thread tried to access a page that was not present, and the system was unable to load the page. For example, this exception might occur if a network connection is lost while running a program over the network.
	EXCEPTION_INT_DIVIDE_BY_ZERO 	= 0xC0000094	# The thread tried to divide an integer value by an integer divisor of zero.
	EXCEPTION_INT_OVERFLOW 			= 0xC0000095	# The result of an integer operation caused a carry out of the most significant bit of the result.
	EXCEPTION_INVALID_DISPOSITION 	= 0xC0000026	# An exception handler returned an invalid disposition to the exception dispatcher. Programmers using a high-level language such as C should never encounter this exception.
	EXCEPTION_NONCONTINUABLE_EXCEPTION =0xC0000025  # The thread tried to continue execution after a noncontinuable exception occurred.
	EXCEPTION_PRIV_INSTRUCTION 		= 0xC0000096	# The thread tried to execute an instruction whose operation is not allowed in the current machine mode.
	EXCEPTION_SINGLE_STEP 			= 0x80000004	# A trace trap or other single-instruction mechanism signaled that one instruction has been executed.
	EXCEPTION_STACK_OVERFLOW 		= 0xC00000FD	# The thread used up its stack.

#https://msdn.microsoft.com/en-us/library/windows/desktop/ms680367(v=vs.85).aspx
class MINIDUMP_EXCEPTION:
	EXCEPTION_MAXIMUM_PARAMETERS = 15

	def __init__(self):
		self.ExceptionCode = None
		self.ExceptionFlags = None
		self.ExceptionRecord = None
		self.ExceptionAddress = None
		self.NumberParameters = None
		self.__unusedAlignment = None
		self.ExceptionInformation = []
		self.ExceptionCode_raw = None

	@staticmethod
	def parse(buff):
		me = MINIDUMP_EXCEPTION()
		me.ExceptionCode_raw = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		try:
			me.ExceptionCode = ExceptionCode(me.ExceptionCode_raw)
		except:
			me.ExceptionCode = ExceptionCode.EXCEPTION_UNKNOWN

		me.ExceptionFlags = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		me.ExceptionRecord = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		me.ExceptionAddress = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		me.NumberParameters = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		me.__unusedAlignment = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		for _ in range(MINIDUMP_EXCEPTION.EXCEPTION_MAXIMUM_PARAMETERS):
			me.ExceptionInformation.append(int.from_bytes(buff.read(8), byteorder = 'little', signed = False))

		me.ExceptionInformation = me.ExceptionInformation[:me.NumberParameters]
		return me

	def __str__(self):
		t  = '== MINIDUExceptionInformationMP_EXCEPTION ==\n'
		t += "ExceptionCode : %s\n" % self.ExceptionCode
		t += "ExceptionFlags : %s\n" % self.ExceptionFlags
		t += "ExceptionRecord : %s\n" % self.ExceptionRecord
		t += "ExceptionAddress : 0x%x\n" % self.ExceptionAddress
		t += "NumberParameters : %s\n" % self.NumberParameters
		# t += "__unusedAlignment : %s\n" % self.__unusedAlignment
		t += "ExceptionInformation : %s\n" % ";".join("0x%x" % info for info in self.ExceptionInformation)
		return t

	@staticmethod
	def get_header():
		return [
			'ExceptionCode',
			'ExceptionFlags',
			'ExceptionRecord',
			'ExceptionAddress',
			'ExceptionInformation'
		]


	def to_row(self):
		return [
			str(self.ExceptionCode),
			'0x%08x' % self.ExceptionFlags,
			'0x%08x' % self.ExceptionRecord,
			'0x%08x' % self.ExceptionAddress,
			str(self.ExceptionInformation)
		]


class ExceptionReference:
	"""One caller-authorized nested exception reference and its evidence."""

	__slots__ = ('source', 'target', 'evidence', 'label')

	def __init__(self, source, target=None, evidence=None, label=None):
		object.__setattr__(self, 'source', source)
		object.__setattr__(self, 'target', target)
		object.__setattr__(self, 'evidence', evidence)
		object.__setattr__(self, 'label', label)

	def __setattr__(self, key, value):
		if key in self.__slots__:
			raise AttributeError('ExceptionReference is read-only')
		object.__setattr__(self, key, value)

	def __delattr__(self, key):
		raise AttributeError('ExceptionReference is read-only')

	@staticmethod
	def from_value(value):
		if isinstance(value, ExceptionReference):
			return value
		if isinstance(value, dict):
			source = _first_present(value, ('source', 'source_id', 'source_address', 'from', 'parent'), required=True)
			target = _first_present(value, ('target', 'target_id', 'target_address', 'to', 'child', 'address'))
			evidence = _first_present(value, ('evidence', 'evidence_id', 'exhibit', 'artifact', 'attachment', 'owner'))
			label = _first_present(value, ('label', 'name', 'reference_id'))
			return ExceptionReference(source, target, evidence, label)
		if isinstance(value, (list, tuple)):
			if len(value) < 2 or len(value) > 4:
				raise ValueError('Tuple reference must contain (source, target, evidence[, label])')
			return ExceptionReference(*value)
		raise TypeError('Unsupported exception reference type: %s' % type(value).__name__)

	def __repr__(self):
		return 'ExceptionReference(source=%r, target=%r, evidence=%r)' % (self.source, self.target, self.evidence)


class ExceptionReferenceReview:
	"""Read-only graph built exclusively from caller-authorized references."""

	__slots__ = (
		'_nodes', '_references', '_edges_by_source', '_parents', '_evidence_by_node',
		'_cycles', '_cycle_nodes', '_missing_locations', '_missing_references',
		'_convergence_points', '_chain_ends', '_terminal_nodes', '_roots',
		'_unreferenced_nodes', '_null_targets', '_shared_evidence', '_evidence_nodes',
		'_evidence_convergence'
	)

	def __init__(self, nodes, references):
		node_values = list(nodes or ())
		normalized_nodes = []
		seen_nodes = set()
		for node in node_values:
			node_id = _node_id(node)
			if node_id in seen_nodes:
				continue
			seen_nodes.add(node_id)
			normalized_nodes.append(node_id)

		normalized_references = []
		edge_keys = set()
		for reference in references or ():
			normalized = ExceptionReference.from_value(reference)
			source_id = _node_id(normalized.source)
			target_id = None if not hasattr(normalized, 'target') or normalized.target is None else _node_id(normalized.target)
			evidence_id = None if normalized.evidence is None else _identity(normalized.evidence)
			edge_key = (source_id, target_id, evidence_id, _identity(normalized.label))
			if edge_key in edge_keys:
				continue
			edge_keys.add(edge_key)
			normalized_references.append(ExceptionReference(source_id, target_id, evidence_id, normalized.label))

		references_by_source = {}
		parents = {}
		evidence_by_node = {}
		evidence_references = {}
		missing_locations = []
		missing_references = []
		null_targets = []
		referenced_nodes = set()
		missing_edge_sources = set()

		for reference in normalized_references:
			referenced_nodes.add(reference.source)
			references_by_source.setdefault(reference.source, []).append(reference)
			if reference.evidence is not None:
				evidence_by_node.setdefault(reference.source, set()).add(reference.evidence)
				evidence_references.setdefault(reference.evidence, []).append(reference)
			if reference.target is None:
				null_targets.append(reference)
				continue
			referenced_nodes.add(reference.target)
			parents.setdefault(reference.target, []).append(reference)
			if reference.evidence is not None:
				evidence_by_node.setdefault(reference.target, set()).add(reference.evidence)
				evidence_references.setdefault(reference.evidence, []).append(reference)
			if reference.target not in seen_nodes:
				missing_locations.append(reference.target)
				missing_references.append(reference)
				if reference.source in seen_nodes:
					missing_edge_sources.add(reference.source)
			if reference.source not in seen_nodes:
				missing_locations.append(reference.source)
				missing_references.append(reference)

		missing_locations = tuple(_deduplicate(missing_locations))
		missing_references = tuple(_deduplicate(missing_references))
		references_by_source = MappingProxyType({
			source: tuple(refs) for source, refs in references_by_source.items()
		})
		parents = MappingProxyType({
			target: tuple(refs) for target, refs in parents.items()
		})

		adjacency = {}
		for source, refs in references_by_source.items():
			adjacency[source] = [ref.target for ref in refs if ref.target is not None and ref.target in seen_nodes]
		cycles, cycle_nodes = _find_cycles(adjacency)

		convergence_points = tuple(
			node_id for node_id in normalized_nodes
			if len({ref.source for ref in parents.get(node_id, ())}) > 1
		)
		terminal_nodes = tuple(
			node_id for node_id in normalized_nodes
			if node_id not in cycle_nodes
			and node_id in referenced_nodes
			and node_id not in missing_edge_sources
			and not adjacency.get(node_id)
		)
		chain_ends = frozenset(terminal_nodes)
		roots = tuple(
			node_id for node_id in normalized_nodes
			if node_id not in parents and node_id not in cycle_nodes
		)
		unreferenced_nodes = tuple(node_id for node_id in normalized_nodes if node_id not in referenced_nodes)
		evidence_nodes = {}
		for node_id, evidence_ids in evidence_by_node.items():
			for evidence_id in evidence_ids:
				evidence_nodes.setdefault(evidence_id, set()).add(node_id)
		shared_evidence = {
			evidence_id: frozenset(node_ids)
			for evidence_id, node_ids in evidence_nodes.items()
			if len({(reference.source, reference.target, reference.label) for reference in evidence_references.get(evidence_id, ())}) > 1
		}
		evidence_convergence = {}
		for evidence_id, refs in evidence_references.items():
			targets = {reference.target for reference in refs if reference.target is not None}
			sources = {reference.source for reference in refs}
			if len(targets) == 1 and len(sources) > 1:
				evidence_convergence[evidence_id] = next(iter(targets))

		object.__setattr__(self, '_nodes', tuple(normalized_nodes))
		object.__setattr__(self, '_references', tuple(normalized_references))
		object.__setattr__(self, '_edges_by_source', MappingProxyType(references_by_source))
		object.__setattr__(self, '_parents', MappingProxyType(parents))
		object.__setattr__(self, '_evidence_by_node', MappingProxyType({
			node_id: frozenset(evidence_ids) for node_id, evidence_ids in evidence_by_node.items()
		}))
		object.__setattr__(self, '_cycles', tuple(tuple(cycle) for cycle in cycles))
		object.__setattr__(self, '_cycle_nodes', frozenset(cycle_nodes))
		object.__setattr__(self, '_missing_locations', missing_locations)
		object.__setattr__(self, '_missing_references', missing_references)
		object.__setattr__(self, '_convergence_points', convergence_points)
		object.__setattr__(self, '_chain_ends', chain_ends)
		object.__setattr__(self, '_terminal_nodes', terminal_nodes)
		object.__setattr__(self, '_roots', roots)
		object.__setattr__(self, '_unreferenced_nodes', unreferenced_nodes)
		object.__setattr__(self, '_null_targets', tuple(_deduplicate(null_targets)))
		object.__setattr__(self, '_shared_evidence', MappingProxyType(shared_evidence))
		object.__setattr__(self, '_evidence_nodes', MappingProxyType(evidence_nodes))
		object.__setattr__(self, '_evidence_convergence', MappingProxyType(evidence_convergence))

	def __setattr__(self, key, value):
		raise AttributeError('ExceptionReferenceReview is read-only')

	@property
	def nodes(self):
		return self._nodes

	@property
	def references(self):
		return self._references

	@property
	def cycles(self):
		return self._cycles

	@property
	def cycle_nodes(self):
		return self._cycle_nodes

	@property
	def missing_locations(self):
		return self._missing_locations

	@property
	def uncollected_locations(self):
		return self._missing_locations

	@property
	def missing_references(self):
		return self._missing_references

	@property
	def collection_gaps(self):
		return self._missing_references

	@property
	def dependency_cycles(self):
		return self._cycles

	@property
	def convergence_points(self):
		return self._convergence_points

	@property
	def chain_ends(self):
		return self._chain_ends

	@property
	def terminal_nodes(self):
		return self._terminal_nodes

	@property
	def observed_chain_ends(self):
		return self._chain_ends

	@property
	def roots(self):
		return self._roots

	@property
	def unreferenced_nodes(self):
		return self._unreferenced_nodes

	@property
	def null_targets(self):
		return self._null_targets

	@property
	def shared_evidence(self):
		return self._shared_evidence

	@property
	def evidence_convergence_points(self):
		return self._evidence_convergence

	def references_from(self, source):
		return tuple(self._edges_by_source.get(_node_id(source), ()))

	def references_to(self, target):
		return tuple(self._parents.get(_node_id(target), ()))

	def evidence_for(self, node):
		return frozenset(self._evidence_by_node.get(_node_id(node), ()))

	def nodes_for_evidence(self, evidence):
		return frozenset(self._evidence_nodes.get(_identity(evidence), ()))

	def references_for_evidence(self, evidence):
		evidence_id = _identity(evidence)
		return tuple(reference for reference in self._references if reference.evidence == evidence_id)

	def is_chain_end(self, node):
		return _node_id(node) in self._chain_ends

	def is_cycle_member(self, node):
		return _node_id(node) in self._cycle_nodes

	def is_collection_gap(self, location):
		return _node_id(location) in self._missing_locations

	def review_reference(self, source, target=None, evidence=None, label=None):
		source_id = _node_id(source)
		target_id = None if target is None else _node_id(target)
		evidence_id = None if evidence is None else _identity(evidence)
		label_id = _identity(label)
		for reference in self._edges_by_source.get(source_id, ()):
			label_matches = label is None or reference.label == label_id
			if reference.target == target_id and reference.evidence == evidence_id and label_matches:
				return reference
		raise KeyError('Authorized reference was not found')


def _first_present(value, names, required=False):
	for name in names:
		if name in value:
			return value[name]
	if required:
		raise ValueError('Reference source is required')
	return None


def _identity(value):
	if isinstance(value, dict):
		return ('dict', tuple(sorted((key, _identity(item)) for key, item in value.items())))
	if isinstance(value, (list, tuple)):
		return (type(value).__name__, tuple(_identity(item) for item in value))
	if isinstance(value, set):
		return ('set', tuple(sorted(_identity(item) for item in value)))
	return value


def _deduplicate(values):
	seen = set()
	result = []
	for value in values:
		try:
			value_id = _identity(value)
			if value_id in seen:
				continue
			seen.add(value_id)
		except TypeError:
			for existing in result:
				if existing == value:
					break
			else:
				result.append(value)
			continue
		result.append(value)
	return result


def _node_id(value):
	if hasattr(value, 'ExceptionAddress'):
		return value.ExceptionAddress
	if isinstance(value, dict):
		for name in ('id', 'node_id', 'address', 'virtual_address', 'ExceptionAddress'):
			if name in value:
				return value[name]
	return _identity(value)


def _find_cycles(adjacency):
	index = 0
	indices = {}
	low_links = {}
	stack = []
	on_stack = set()
	components = []

	def visit(node):
		nonlocal index
		indices[node] = index
		low_links[node] = index
		index += 1
		stack.append(node)
		on_stack.add(node)

		for neighbor in adjacency.get(node, ()):
			if neighbor not in indices:
				visit(neighbor)
				low_links[node] = min(low_links[node], low_links[neighbor])
			elif neighbor in on_stack:
				low_links[node] = min(low_links[node], indices[neighbor])

		if low_links[node] == indices[node]:
			component = []
			while True:
				member = stack.pop()
				on_stack.remove(member)
				component.append(member)
				if member == node:
					break
			if len(component) > 1 or node in adjacency.get(node, ()):
				components.append(tuple(reversed(component)))

	for node in adjacency:
		if node not in indices:
			visit(node)

	cycle_nodes = []
	for component in components:
		cycle_nodes.extend(component)
	return components, cycle_nodes


class ExceptionList:
	def __init__(self):
		self.exception_records:List[MINIDUMP_EXCEPTION_STREAM] = []

	@staticmethod
	def parse(dir, buff):
		t = ExceptionList()

		buff.seek(dir.Location.Rva)
		chunk = io.BytesIO(buff.read(dir.Location.DataSize))

		# Unfortunately, we don't have a certain way to figure out how many exception records
		# there is in the stream, so we have to fallback on heuristics (EOF or bad data read)
		#
		# NB : 	some tool only read one exception record : https://github.com/GregTheDev/MinidumpExplorer/blob/a6dd974757c16142eefcfff7d99be10b14f87eaf/MinidumpExplorer/MinidumpExplorer/MainForm.cs#L257
		#		but it's incorrect since we can have an exception chain (double fault, exception catched and re-raised, etc.)
		while chunk.tell() < dir.Location.DataSize:
			mes = MINIDUMP_EXCEPTION_STREAM.parse(chunk)

			# a minidump exception stream is usally padded with zeroes
			# so whenever we parse an exception record with the code EXCEPTION_NONE
			# we can stop.
			if mes.ExceptionRecord.ExceptionCode == ExceptionCode.EXCEPTION_NONE:
				break

			t.exception_records.append(mes)

		return t

	@staticmethod
	async def aparse(dir, buff):
		t = ExceptionList()

		await buff.seek(dir.Location.Rva)
		chunk_data = await buff.read(dir.Location.DataSize)
		chunk = io.BytesIO(chunk_data)

		# Unfortunately, we don't have a certain way to figure out how many exception records
		# there is in the stream, so we have to fallback on heuristics (EOF or bad data read)
		#
		# NB : 	some tool only read one exception record : https://github.com/GregTheDev/MinidumpExplorer/blob/a6dd974757c16142eefcfff7d99be10b14f87eaf/MinidumpExplorer/MinidumpExplorer/MainForm.cs#L257
		#		but it's incorrect since we can have an exception chain (double fault, exception catched and re-raised, etc.)
		while chunk.tell() < dir.Location.DataSize:
			mes = MINIDUMP_EXCEPTION_STREAM.parse(chunk)

			# a minidump exception stream is usally padded with zeroes
			# so whenever we parse an exception record with the code EXCEPTION_NONE
			# we can stop.
			if mes.ExceptionRecord.ExceptionCode == ExceptionCode.EXCEPTION_NONE:
				break

			t.exception_records.append(mes)

		return t

	def to_table(self):
		t = []
		t.append(MINIDUMP_EXCEPTION_STREAM.get_header())
		for ex_record in self.exception_records:
			t.append(ex_record.to_row())
		return t

	def nested_references(self):
		return [
			(record.ExceptionRecord.ExceptionAddress, record.ExceptionRecord.ExceptionRecord)
			for record in self.exception_records
			if record.ExceptionRecord.ExceptionRecord != 0
		]

	def review_nested_references(self, nodes, references):
		"""Review only the nested references explicitly authorized by the caller."""
		return ExceptionReferenceReview(nodes, references)

	def review_references(self, nodes, references):
		"""Review only the references explicitly authorized by the caller."""
		return ExceptionReferenceReview(nodes, references)

	def __str__(self):
		return '== ExceptionList ==\n' + construct_table(self.to_table())
